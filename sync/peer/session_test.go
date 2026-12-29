package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// freshIdentity returns the identity of a new device of a new group.
func freshIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := Create(t.Context(), newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// memPipe holds the two directions of an in-memory connection.
type memPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    [2][]byte // buf[i] holds the bytes that end i reads
	closed [2]bool
}

// memConn is one end of a memPipe. End 0 reads buf[0] and writes buf[1], and end 1 does the opposite.
// Writes never block, so both sides of a handshake can write at once. After a Close the peer reads
// the bytes that were written and then gets io.EOF, as with a TCP connection closed after its last write.
type memConn struct {
	net.Conn
	pipe *memPipe
	end  int
}

// pipeConns returns the two ends of a new in-memory connection.
func pipeConns() (net.Conn, net.Conn) {
	p := &memPipe{}
	p.cond = sync.NewCond(&p.mu)
	return &memConn{pipe: p, end: 0}, &memConn{pipe: p, end: 1}
}

func (c *memConn) Read(b []byte) (int, error) {
	p := c.pipe
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.closed[c.end] {
			return 0, net.ErrClosed
		}
		if len(p.buf[c.end]) > 0 {
			n := copy(b, p.buf[c.end])
			p.buf[c.end] = p.buf[c.end][n:]
			return n, nil
		}
		if p.closed[1-c.end] {
			return 0, io.EOF
		}
		p.cond.Wait()
	}
}

func (c *memConn) Write(b []byte) (int, error) {
	p := c.pipe
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed[c.end] || p.closed[1-c.end] {
		return 0, io.ErrClosedPipe
	}
	p.buf[1-c.end] = append(p.buf[1-c.end], b...)
	p.cond.Broadcast()
	return len(b), nil
}

func (c *memConn) Close() error {
	p := c.pipe
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed[c.end] = true
	p.cond.Broadcast()
	return nil
}

// The deadlines do nothing: writes never block, and reads end when the connection is closed.
// crypto/tls sets a write deadline before it sends close_notify, so the method must exist.
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

// connection is the outcome of connectConns.
type connection struct {
	dialer, listener   *Session
	dialErr, acceptErr error
}

// connectConns runs Accept on lconn and Dial on dconn at the same time. The dialler
// expects expected, and the listener accepts the devices in accepted.
func connectConns(ctx context.Context, dconn, lconn net.Conn, dialID, listenID *Identity, expected DeviceID, accepted []DeviceID) connection {
	var listener *Session
	var acceptErr error
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		listener, acceptErr = Accept(ctx, lconn, listenID, accepted)
	}()
	dialer, dialErr := Dial(ctx, dconn, dialID, expected)
	<-accepting
	return connection{dialer: dialer, listener: listener, dialErr: dialErr, acceptErr: acceptErr}
}

// closeConnection closes the sessions of c that exist.
func closeConnection(c connection) {
	if c.dialer != nil {
		_ = c.dialer.Close()
	}
	if c.listener != nil {
		_ = c.listener.Close()
	}
}

// mustConnect opens a session in which a dials and b accepts a. The sessions are
// closed when the test ends.
func mustConnect(t *testing.T, a, b *Identity, accepted []DeviceID) (*Session, *Session) {
	t.Helper()
	dconn, lconn := pipeConns()
	c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), accepted)
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	t.Cleanup(func() { closeConnection(c) })
	return c.dialer, c.listener
}

// checkCode fails the test unless err is an *Error with the code.
func checkCode(t *testing.T, err error, want Code) {
	t.Helper()
	if got := codeOf(err); got != want {
		t.Errorf("error %v has code %q, want %q", err, got, want)
	}
}

// frameWithVersion returns the bytes of a frame whose version byte is version.
func frameWithVersion(kind frameType, payload []byte, version byte) []byte {
	b := encodeFrame(kind, payload)
	b[0] = version
	return b
}

// deliver writes raw bytes from one session to the other. It returns the error of the
// receiving side and the error of the sending side, which reads the answer, if any.
func deliver(t *testing.T, from, to *Session, raw []byte) (toErr, fromErr error) {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		_, err := to.Receive()
		got <- err
	}()
	if _, err := from.tls.Write(raw); err != nil {
		t.Fatal(err)
	}
	_, fromErr = from.Receive()
	return <-got, fromErr
}

// silentConn is a connection that never delivers a byte. Its reads end when it is closed.
type silentConn struct {
	net.Conn
	done   chan struct{}
	once   sync.Once
	closed atomic.Bool
}

func (c *silentConn) Read(p []byte) (int, error) {
	<-c.done
	return 0, net.ErrClosed
}

func (c *silentConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *silentConn) Close() error {
	c.closed.Store(true)
	c.once.Do(func() { close(c.done) })
	return nil
}

// closeRecorder records whether its connection was closed.
type closeRecorder struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// tamperConn changes the last byte of each write once it is armed, as an attacker on the path could.
type tamperConn struct {
	net.Conn
	armed atomic.Bool
}

func (c *tamperConn) Write(p []byte) (int, error) {
	if c.armed.Load() && len(p) > 0 {
		q := bytes.Clone(p)
		q[len(q)-1] ^= 0x01
		return c.Conn.Write(q)
	}
	return c.Conn.Write(p)
}

// TestSessionLoopback pins criteria 1 and 2: two devices exchange data over a session
// that checks the identifiers of both, and the limits of a message are enforced.
func TestSessionLoopback(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	if d.Peer() != b.DeviceID() || l.Peer() != a.DeviceID() {
		t.Errorf("peers are %v and %v, want %v and %v", d.Peer(), l.Peer(), b.DeviceID(), a.DeviceID())
	}

	big := bytes.Repeat([]byte("0123456789abcdef"), MaxDataLength/16)
	for _, msg := range [][]byte{[]byte("hello"), big} {
		if err := d.Send(msg); err != nil {
			t.Fatal(err)
		}
		got, err := l.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Errorf("received %d bytes, want %d", len(got), len(msg))
		}
	}
	if err := l.Send([]byte("back")); err != nil {
		t.Fatal(err)
	}
	if got, err := d.Receive(); err != nil || string(got) != "back" {
		t.Errorf("Receive = %q, %v; want \"back\"", got, err)
	}

	// A message of 0 bytes or above the limit is refused, and the session stays open.
	for _, n := range []int{0, MaxDataLength + 1} {
		checkCode(t, d.Send(make([]byte, n)), CodeInvalidArgument)
	}
	if err := d.Send([]byte("again")); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Receive(); err != nil || string(got) != "again" {
		t.Errorf("Receive after refused sends = %q, %v; want \"again\"", got, err)
	}

	// close_notify ends the other side with SESSION_CLOSED, caused by io.EOF.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := l.Receive()
	checkCode(t, err, CodeSessionClosed)
	if !errors.Is(err, io.EOF) {
		t.Errorf("error %v does not wrap io.EOF", err)
	}
}

// TestSessionConcurrentUse checks that several goroutines may send at once, and that
// the frames arrive whole.
func TestSessionConcurrentUse(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	const senders, each = 4, 10
	var wg sync.WaitGroup
	errs := make(chan error, senders*each)
	for range senders {
		wg.Go(func() {
			for range each {
				if err := d.Send([]byte("m")); err != nil {
					errs <- err
				}
			}
		})
	}
	for range senders * each {
		got, err := l.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "m" {
			t.Errorf("received %q, want \"m\"", got)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent send: %v", err)
	}
}

// TestSessionWhileLocked pins criterion 4 for the session: a locked group still opens a
// session, because the transport key may be read while locked (P-01).
func TestSessionWhileLocked(t *testing.T) {
	ctx := t.Context()
	storeA := newMemoryStore()
	a, err := Create(ctx, storeA, 1)
	if err != nil {
		t.Fatal(err)
	}
	storeA.lock()
	b := freshIdentity(t)
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	if err := d.Send([]byte("locked")); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Receive(); err != nil || string(got) != "locked" {
		t.Errorf("Receive = %q, %v; want \"locked\"", got, err)
	}
}

// TestWrongDeviceKey pins criterion 3: a dialler that finds another device at the
// address refuses it, with WRONG_DEVICE_KEY, and gets no session.
func TestWrongDeviceKey(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	dconn, lconn := pipeConns()
	c := connectConns(t.Context(), dconn, lconn, a, b, DeviceID{0xee}, []DeviceID{a.DeviceID()})
	t.Cleanup(func() { closeConnection(c) })
	checkCode(t, c.dialErr, CodeWrongDeviceKey)
	if c.dialer != nil {
		t.Error("the dialler got a session with another device")
	}
	if c.acceptErr == nil || c.listener != nil {
		t.Errorf("the listener got a session: %v", c.acceptErr)
	}
}

// TestAnyConn pins the accepted set of the listener (P-15, P-16): only the listed devices get a session.
func TestAnyConn(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	other := freshIdentity(t)
	tests := []struct {
		name     string
		accepted []DeviceID
		wantOK   bool
	}{
		{name: "dialler among several", accepted: []DeviceID{other.DeviceID(), a.DeviceID()}, wantOK: true},
		{name: "other devices only", accepted: []DeviceID{other.DeviceID()}, wantOK: false},
		{name: "nobody", accepted: nil, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dconn, lconn := pipeConns()
			c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), tt.accepted)
			t.Cleanup(func() { closeConnection(c) })
			if tt.wantOK {
				if c.dialErr != nil || c.acceptErr != nil {
					t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
				}
				return
			}
			checkCode(t, c.acceptErr, CodeWrongDeviceKey)
			if c.dialErr != nil {
				return
			}
			// TLS 1.3 lets the dialler finish before the listener checks it, so the refusal
			// shows on the first Receive of the dialler, as HANDSHAKE_FAILED (P-17).
			_, err := c.dialer.Receive()
			checkCode(t, err, CodeHandshakeFailed)
		})
	}
}

// TestClassicalPeer pins criterion 8: a client that offers no X25519MLKEM768 or no TLS 1.3
// is refused with PEER_CLASSICAL_ONLY, and the checks of the two sides refuse other
// versions, groups, protocols and identifiers.
func TestClassicalPeer(t *testing.T) {
	t.Run("listener refuses a classical client", func(t *testing.T) {
		// ServerName is set only so that crypto/tls starts the handshake. The refusal comes
		// before the server certificate, so no name is checked.
		configs := map[string]*tls.Config{
			"X25519 only": {
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
				NextProtos:       []string{alpn},
				ServerName:       testServerName,
			},
			"TLS 1.2 only": {
				MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12,
				NextProtos: []string{alpn},
				ServerName: testServerName,
			},
		}
		for name, cfg := range configs {
			t.Run(name, func(t *testing.T) {
				id := freshIdentity(t)
				dconn, lconn := pipeConns()
				defer func() { _ = dconn.Close() }()
				result := make(chan error, 1)
				go func() {
					s, err := Accept(t.Context(), lconn, id, []DeviceID{{}})
					if s != nil {
						_ = s.Close()
					}
					result <- err
				}()
				client := tls.Client(dconn, cfg)
				if err := client.Handshake(); err == nil {
					t.Error("the classical client completed a handshake")
				}
				checkCode(t, <-result, CodePeerClassicalOnly)
			})
		}
	})

	t.Run("listener's hello check", func(t *testing.T) {
		tests := []struct {
			name    string
			info    *tls.ClientHelloInfo
			refused bool
		}{
			{
				name:    "TLS 1.3 with X25519MLKEM768",
				info:    &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SupportedCurves: []tls.CurveID{tls.X25519MLKEM768}},
				refused: false,
			},
			{
				name:    "TLS 1.2 only",
				info:    &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}, SupportedCurves: []tls.CurveID{tls.X25519MLKEM768}},
				refused: true,
			},
			{
				name:    "X25519 only",
				info:    &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SupportedCurves: []tls.CurveID{tls.X25519}},
				refused: true,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cfg, err := refuseClassical(tt.info)
				if tt.refused {
					checkCode(t, err, CodePeerClassicalOnly)
					return
				}
				if err != nil || cfg != nil {
					t.Errorf("refuseClassical = %v, %v; want nil and nil", cfg, err)
				}
			})
		}
	})

	t.Run("dialler's peer check", func(t *testing.T) {
		id := freshIdentity(t)
		key, err := id.signingKey(t.Context(), KeyTransport)
		if err != nil {
			t.Fatal(err)
		}
		_, leaf := selfSigned(t, key)
		good := tls.ConnectionState{
			PeerCertificates:   []*x509.Certificate{leaf},
			NegotiatedProtocol: alpn,
			Version:            tls.VersionTLS13,
			CurveID:            tls.X25519MLKEM768,
		}
		allowed := map[DeviceID]bool{id.DeviceID(): true}
		if err := checkPeer(good, allowed); err != nil {
			t.Fatalf("a good peer is refused: %v", err)
		}

		classical := good
		classical.CurveID = tls.X25519
		checkCode(t, checkPeer(classical, allowed), CodePeerClassicalOnly)

		oldVersion := good
		oldVersion.Version = tls.VersionTLS12
		checkCode(t, checkPeer(oldVersion, allowed), CodePeerClassicalOnly)

		otherProtocol := good
		otherProtocol.NegotiatedProtocol = "h2"
		checkCode(t, checkPeer(otherProtocol, allowed), CodeHandshakeFailed)

		checkCode(t, checkPeer(good, map[DeviceID]bool{}), CodeWrongDeviceKey)
		checkCode(t, checkPeer(tls.ConnectionState{NegotiatedProtocol: alpn}, allowed), CodeHandshakeFailed)
	})
}

// TestUnknownVersion pins criterion 9 for versions: a frame of another version is
// answered with REFUSE, which tells the other side the versions of both devices (P-21).
func TestUnknownVersion(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	toErr, fromErr := deliver(t, d, l, frameWithVersion(frameData, []byte("x"), 2))

	checkCode(t, toErr, CodeUnknownVersion)
	var ve *VersionError
	if !errors.As(toErr, &ve) || ve.Other != 2 || ve.Own != frameVersion {
		t.Errorf("the listener's error does not name the versions: %v", toErr)
	}
	checkCode(t, fromErr, CodeUnknownVersion)
	if !errors.Is(fromErr, ErrRefused) {
		t.Errorf("the dialler's error does not wrap ErrRefused: %v", fromErr)
	}
	_, again := d.Receive()
	checkCode(t, again, CodeUnknownVersion)
}

// TestChangedOrCutStream pins the reading of a stream that changed or ended early: a
// changed record is a CONNECTION_FAILED, and a stream cut without close_notify is not
// a clean end.
func TestChangedOrCutStream(t *testing.T) {
	t.Run("changed record", func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		dconn, lconn := pipeConns()
		tc := &tamperConn{Conn: dconn}
		c := connectConns(t.Context(), tc, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
		t.Cleanup(func() { closeConnection(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		tc.armed.Store(true)
		if err := c.dialer.Send([]byte("changed")); err != nil {
			t.Fatal(err)
		}
		_, err := c.listener.Receive()
		checkCode(t, err, CodeConnectionFailed)
	})

	t.Run("cut without close_notify", func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
		_ = d.raw.Close()
		_, err := l.Receive()
		checkCode(t, err, CodeConnectionFailed)
		if !errors.Is(err, errCut) {
			t.Errorf("error %v does not wrap errCut", err)
		}
	})

	t.Run("cut during the handshake", func(t *testing.T) {
		dconn, lconn := pipeConns()
		rec := &closeRecorder{Conn: dconn}
		_ = lconn.Close()
		s, err := Dial(t.Context(), rec, freshIdentity(t), DeviceID{1})
		if s != nil {
			t.Error("a session with a cut peer")
		}
		checkCode(t, err, CodeHandshakeFailed)
		if !rec.closed.Load() {
			t.Error("the connection was not closed after the failed handshake")
		}
	})
}

// TestOutOfOrderAndMalformed pins the protocol errors of a frame that arrives in the data
// stage (P-24). Each error is answered with REFUSE, except a REFUSE that is itself broken
// (P-74), and a REFUSE with an unknown number is only received.
func TestOutOfOrderAndMalformed(t *testing.T) {
	tests := []struct {
		name     string
		raw      []byte
		code     Code
		answered bool
	}{
		{name: "DATA without payload", raw: encodeFrame(frameData, nil), code: CodeMalformedMessage, answered: true},
		{name: "PROOF after the handshake", raw: encodeFrame(frameProof, make([]byte, 36)), code: CodeMessageOutOfOrder, answered: true},
		{name: "unknown type", raw: encodeFrame(0x20, nil), code: CodeMalformedMessage, answered: true},
		{name: "DATA above the limit", raw: []byte{frameVersion, byte(frameData), 0, 1, 0, 1}, code: CodeMessageTooLong, answered: true},
		{name: "REFUSE with one byte", raw: encodeFrame(frameRefuse, []byte{0}), code: CodeMalformedMessage, answered: false},
		{name: "REFUSE with an unknown number", raw: encodeRefuse(99), code: CodeRefused, answered: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := freshIdentity(t)
			b := freshIdentity(t)
			d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
			toErr, fromErr := deliver(t, d, l, tt.raw)
			checkCode(t, toErr, tt.code)
			if tt.answered {
				checkCode(t, fromErr, tt.code)
				if !errors.Is(fromErr, ErrRefused) {
					t.Errorf("the answer does not wrap ErrRefused: %v", fromErr)
				}
			} else if errors.Is(fromErr, ErrRefused) {
				t.Errorf("a broken or unanswered REFUSE was answered: %v", fromErr)
			}
		})
	}
}

// TestCancelLoopback pins criterion 10 in real time: cancelling the context ends a
// blocked Receive on both sides with CANCELED, and a later Send gives the same code.
func TestCancelLoopback(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dconn, lconn := pipeConns()
	c := connectConns(ctx, dconn, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
	t.Cleanup(func() { closeConnection(c) })
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}

	got := make(chan error, 2)
	go func() {
		_, err := c.listener.Receive()
		got <- err
	}()
	go func() {
		_, err := c.dialer.Receive()
		got <- err
	}()
	cancel()
	for range 2 {
		select {
		case err := <-got:
			checkCode(t, err, CodeCanceled)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("error %v does not wrap context.Canceled", err)
			}
		case <-time.After(10 * time.Second): // a failure guard, not a wait
			t.Fatal("Receive did not return after the context was cancelled")
		}
	}
	checkCode(t, c.dialer.Send([]byte("x")), CodeCanceled)
}

// TestCancelDuringHandshake pins criterion 10 for the handshake: cancelling the context
// stops a Dial at once, closes the connection and gives CANCELED.
func TestCancelDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := freshIdentity(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		conn := &silentConn{done: make(chan struct{})}
		start := time.Now()
		s, err := Dial(ctx, conn, id, DeviceID{1})
		if s != nil {
			t.Error("a session with a silent peer")
		}
		checkCode(t, err, CodeCanceled)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error %v does not wrap context.Canceled", err)
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("Dial returned after %v, want 1s", got)
		}
		if !conn.closed.Load() {
			t.Error("the connection was not closed")
		}
	})
}

// TestSessionHandshakeLimit pins P-12: a peer that never answers ends the handshake
// after handshakeLimit, with HANDSHAKE_FAILED, and the connection is closed.
func TestSessionHandshakeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := freshIdentity(t)
		conn := &silentConn{done: make(chan struct{})}
		start := time.Now()
		s, err := Dial(t.Context(), conn, id, DeviceID{1})
		if s != nil {
			t.Error("a session with a silent peer")
		}
		checkCode(t, err, CodeHandshakeFailed)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v does not wrap context.DeadlineExceeded", err)
		}
		if got := time.Since(start); got != handshakeLimit {
			t.Errorf("Dial returned after %v, want %v", got, handshakeLimit)
		}
		if !conn.closed.Load() {
			t.Error("the connection was not closed")
		}
	})
}

// TestSessionDrainLimit pins P-41: after REFUSE and close_notify, the listener reads
// and discards data for closeLimit at most, even when the other side never closes.
func TestSessionDrainLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		dconn, lconn := pipeConns()
		c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		// The dialler sends a DATA frame without payload and never reads the answer.
		if _, err := c.dialer.tls.Write(encodeFrame(frameData, nil)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err := c.listener.Receive()
		checkCode(t, err, CodeMalformedMessage)
		if got := time.Since(start); got != closeLimit {
			t.Errorf("the listener waited %v for the other side to close, want %v", got, closeLimit)
		}
		closeConnection(c)
	})
}

// TestSessionCloseUnblocksReceive checks that Close ends a blocked Receive with
// SESSION_CLOSED, that Close may be called again, and that later calls give the same code.
func TestSessionCloseUnblocksReceive(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	_, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})

	got := make(chan error, 1)
	go func() {
		_, err := l.Receive()
		got <- err
	}()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		checkCode(t, err, CodeSessionClosed)
	case <-time.After(10 * time.Second): // a failure guard, not a wait
		t.Fatal("Receive did not return after Close")
	}
	if err := l.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
	_, err := l.Receive()
	checkCode(t, err, CodeSessionClosed)
	checkCode(t, l.Send([]byte("x")), CodeSessionClosed)
}

// TestSessionInvalidArguments checks the arguments of Dial and Accept. Each refusal closes the connection.
func TestSessionInvalidArguments(t *testing.T) {
	ctx := t.Context()
	var nilCtx context.Context
	var nilConn net.Conn
	id := freshIdentity(t)

	t.Run("nil connection", func(t *testing.T) {
		s, err := Dial(ctx, nilConn, id, DeviceID{1})
		checkCode(t, err, CodeInvalidArgument)
		if s != nil {
			t.Error("a session without a connection")
		}
	})

	t.Run("nil context", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := Accept(nilCtx, rec, id, nil)
		checkCode(t, err, CodeInvalidArgument)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("nil identity", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := Dial(ctx, rec, nil, DeviceID{1})
		checkCode(t, err, CodeInvalidArgument)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("identity without store", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		_, err := Accept(ctx, rec, &Identity{}, nil)
		checkCode(t, err, CodeInvalidArgument)
		if !rec.closed.Load() {
			t.Error("the connection was not closed")
		}
	})

	t.Run("transport key missing", func(t *testing.T) {
		store := newMemoryStore()
		made, err := Create(ctx, store, 1)
		if err != nil {
			t.Fatal(err)
		}
		store.remove(nameOf(KeyTransport, false, 1))
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := Dial(ctx, rec, made, DeviceID{1})
		checkCode(t, err, CodeKeyMissing)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})
}

// TestSessionFailureCodes checks how a failed read or write is named, and that the
// final error of a session is kept.
func TestSessionFailureCodes(t *testing.T) {
	live := t.Context()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		s    *Session
		want Code
	}{
		{name: "cancelled", s: &Session{ctx: canceled}, want: CodeCanceled},
		{name: "closed", s: &Session{ctx: live, closed: true}, want: CodeSessionClosed},
		{name: "dialler before a valid frame", s: &Session{ctx: live, dialler: true}, want: CodeHandshakeFailed},
		{name: "dialler after a valid frame", s: &Session{ctx: live, dialler: true, valid: true}, want: CodeConnectionFailed},
		{name: "listener", s: &Session{ctx: live}, want: CodeConnectionFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkCode(t, tt.s.transportError(errCut), tt.want)
		})
	}

	s := &Session{ctx: live, final: &Error{Code: CodeRefused, Err: ErrRefused}}
	checkCode(t, s.ended(), CodeRefused)
	if got := s.record(&Error{Code: CodeTimedOut, Err: ErrRefused}); codeOf(got) != CodeRefused {
		t.Errorf("record replaced the final error: %v", got)
	}
}

// TestSessionMatchesSpec pins the limits of the session to PEER_SPEC.md (P-11, P-12,
// P-41), so that a change of one of them shows in both places.
func TestSessionMatchesSpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "PEER_SPEC.md")) // #nosec G304 -- fixed path of a committed document
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, row := range []string{"| ALPN | `krypton-peer` |", "| Handshake time limit | 10 s |"} {
		if !strings.Contains(text, row) {
			t.Errorf("PEER_SPEC.md has no row %q", row)
		}
	}
	if !strings.Contains(text, "until 2 s have passed") {
		t.Error("PEER_SPEC.md does not give the 2 s drain limit of P-41")
	}
	if handshakeLimit != 10*time.Second {
		t.Errorf("handshakeLimit = %v, want 10s", handshakeLimit)
	}
	if closeLimit != 2*time.Second {
		t.Errorf("closeLimit = %v, want 2s", closeLimit)
	}
	if alpn != "krypton-peer" {
		t.Errorf("alpn = %q, want krypton-peer", alpn)
	}
}
