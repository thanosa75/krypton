package peer

// The tests of this file pin the acceptance criteria of KR-028, by their numbers in the ticket:
//
//	1  two devices exchange 1 MiB in both directions over loopback TCP
//	2  a device with another identifier is refused, and only the accepted devices get a session
//	3  a classical peer, which lacks TLS 1.3 or X25519MLKEM768, is refused
//	4  a frame of another version is refused, and the answer is REFUSE of version 1 with code 2
//	5  a changed or cut stream ends the session, and later calls give the same error
//	6  the session works over any net.Conn
//	7  cancelling the context, or a time limit, ends the session at once
//
// The tests also pin the acceptance criteria of KR-030 (doc/stories/phase-2.md):
//
//	1  two devices with the same group key open a session (every session test; the vectors are in proof_test.go;
//	   TestProofOpensSession with a raw peer, in both roles)
//	2  different group keys are refused by both sides with WRONG_GROUP_KEY, not WRONG_DEVICE_KEY (TestOtherGroupKey,
//	   TestOtherGroupKeyRaw)
//	3  a proof of another session, or one sent back to its author, is refused (TestReplayedProof, TestReflectedProof,
//	   TestReflectedProofAtListener)
//	4  a peer whose first message is not PROOF gets MESSAGE_OUT_OF_ORDER, and a silent peer is cut after 10 s
//	   (TestFirstMessageIsProof, TestSilentPeer; TestBlockedProofWrite for a write that does not return)
//	5  a locked group opens a session with the session part (TestSessionOfLockedGroup)
//	6  the comparison is constant-time (crypto/hmac.Equal in proof.go); a review check, not a test
//
// Other tests name the rule of PEER_SPEC.md that they pin.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// networkLimit bounds each network operation of a test, so that a fault ends the test
// instead of hanging it. A passing test does not reach it.
const networkLimit = 20 * time.Second

// freshIdentity returns the identity of a new device of a new group, with key number 1 and
// the test session part.
func freshIdentity(t *testing.T) *Identity {
	t.Helper()
	return identityWithKey(t, 1, testSessionPart())
}

// identityWithKey returns the identity of a new device whose group key number is keyNumber,
// with part as the session part of that number. keyNumber must not be 0.
func identityWithKey(t *testing.T, keyNumber uint32, part []byte) *Identity {
	t.Helper()
	ctx := t.Context()
	id, err := Create(ctx, newMemoryStore(), keyNumber)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.StoreSessionPart(ctx, keyNumber, part); err != nil {
		t.Fatal(err)
	}
	return id
}

// testSessionPart is the session part of the test groups. Devices that are meant to talk to each
// other hold the same one, so that their proofs match.
func testSessionPart() []byte {
	return pattern(0x21, sessionPartLength)
}

// rawProof returns the PROOF frame that id sends on a connection with the TLS state cs, in the
// role of dialler or listener, to the device other (P-57). It is for raw peers of the tests.
func rawProof(ctx context.Context, id *Identity, cs tls.ConnectionState, dialler bool, other DeviceID) ([]byte, error) {
	key, err := id.sessionProofKey(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	exporter, err := exporterValue(cs)
	if err != nil {
		return nil, err
	}
	defer clear(exporter)
	p := &groupProof{key: key, keyNumber: id.keyNumber, exporter: exporter}
	label := labelProofListener
	if dialler {
		p.dialler, p.listener = id.DeviceID(), other
		label = labelProofDialler
	} else {
		p.dialler, p.listener = other, id.DeviceID()
	}
	return encodeFrame(frameProof, p.payload(label)), nil
}

// dialProof returns the proof function of acceptRawPeer for a raw dialler with identity id that
// proves to the listener other. It must be called on the test goroutine.
func dialProof(t *testing.T, id *Identity, other DeviceID) func(tls.ConnectionState) []byte {
	return func(cs tls.ConnectionState) []byte {
		frame, err := rawProof(t.Context(), id, cs, true, other)
		if err != nil {
			t.Error(err)
			return nil
		}
		return frame
	}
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

// connection is the outcome of connectSides.
type connection struct {
	dialer, listener   *Session
	dialErr, acceptErr error
}

// connectSides runs Accept on lconn with lctx and Dial on dconn with dctx at the same time.
// The dialler expects expected, and the listener accepts the devices in accepted. opts go to both sides.
func connectSides(dctx, lctx context.Context, dconn, lconn net.Conn, dialID, listenID *Identity, expected DeviceID, accepted []DeviceID, opts ...SessionOption) connection {
	var listener *Session
	var acceptErr error
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		listener, acceptErr = acceptSession(lctx, lconn, listenID, accepted, opts...)
	}()
	dialer, dialErr := dialSession(dctx, dconn, dialID, expected, opts...)
	<-accepting
	return connection{dialer: dialer, listener: listener, dialErr: dialErr, acceptErr: acceptErr}
}

// connectConns is connectSides with one context for both sides.
func connectConns(ctx context.Context, dconn, lconn net.Conn, dialID, listenID *Identity, expected DeviceID, accepted []DeviceID, opts ...SessionOption) connection {
	return connectSides(ctx, ctx, dconn, lconn, dialID, listenID, expected, accepted, opts...)
}

// closeSessions closes the sessions of c that exist.
func closeSessions(c connection) {
	if c.dialer != nil {
		_ = c.dialer.Close()
	}
	if c.listener != nil {
		_ = c.listener.Close()
	}
}

// mustConnect opens a session in which a dials and b accepts a, over memory pipes. The sessions
// are closed when the test ends.
func mustConnect(t *testing.T, a, b *Identity, accepted []DeviceID) (*Session, *Session) {
	t.Helper()
	dconn, lconn := pipeConns()
	c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), accepted)
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	t.Cleanup(func() { closeSessions(c) })
	return c.dialer, c.listener
}

// tcpConns returns the two ends of a loopback TCP connection, the dialler's end first. Both ends
// have a deadline of networkLimit, and the listening socket is closed when the test ends.
func tcpConns(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	deadline := time.Now().Add(networkLimit)
	if err := ln.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	type accepted struct {
		conn net.Conn
		err  error
	}
	acceptedCh := async(func() accepted {
		c, err := ln.AcceptTCP()
		if err != nil {
			return accepted{err: err}
		}
		return accepted{conn: c}
	})
	ctx, cancel := context.WithTimeout(t.Context(), networkLimit)
	defer cancel()
	dialled, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialled.Close() })
	got := within(t, acceptedCh, networkLimit)
	if got.err != nil {
		t.Fatal(got.err)
	}
	t.Cleanup(func() { _ = got.conn.Close() })
	if err := dialled.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := got.conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return dialled, got.conn
}

// tcpSessions opens a session from a to b over loopback TCP. The sessions are closed when the test ends.
func tcpSessions(t *testing.T, a, b *Identity, accepted []DeviceID) (*Session, *Session) {
	t.Helper()
	dconn, lconn := tcpConns(t)
	c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), accepted)
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	t.Cleanup(func() { closeSessions(c) })
	return c.dialer, c.listener
}

// async runs f in a goroutine and returns a channel that receives its result.
func async[T any](f func() T) <-chan T {
	ch := make(chan T, 1)
	go func() { ch <- f() }()
	return ch
}

// within waits for a result on ch. It fails the test when none comes within limit of real time.
func within[T any](t *testing.T, ch <-chan T, limit time.Duration) T {
	t.Helper()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatalf("no result within %v", limit)
		var zero T
		return zero
	}
}

// checkCode fails the test unless err is an *Error with the code.
func checkCode(t *testing.T, err error, want Code) {
	t.Helper()
	if got := codeOf(err); got != want {
		t.Errorf("error %v has code %q, want %q", err, got, want)
	}
}

// checkCanceled fails the test unless err is CANCELED and wraps context.Canceled.
func checkCanceled(t *testing.T, err error) {
	t.Helper()
	checkCode(t, err, CodeCanceled)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v does not wrap context.Canceled", err)
	}
}

// watchConn reports when its Close has returned. The session closes its connection in a
// context.AfterFunc, which runs after the Receive that saw the cancellation may have returned.
type watchConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func watch(c net.Conn) *watchConn {
	return &watchConn{Conn: c, closed: make(chan struct{})}
}

func (c *watchConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// checkClosed waits until conn is closed, then fails the test unless a read shows net.ErrClosed.
func checkClosed(t *testing.T, conn *watchConn) {
	t.Helper()
	timer := time.NewTimer(networkLimit)
	defer timer.Stop()
	select {
	case <-conn.closed:
	case <-timer.C:
		t.Fatal("the connection was not closed")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a read of the connection gives %v, want net.ErrClosed", err)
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
	got := async(func() error {
		_, err := to.Receive()
		return err
	})
	if _, err := from.tls.Write(raw); err != nil {
		t.Fatal(err)
	}
	_, fromErr = from.Receive()
	return within(t, got, networkLimit), fromErr
}

// sendAll sends data as DATA frames of MaxDataLength bytes, the last one shorter if needed.
func sendAll(s *Session, data []byte) error {
	for len(data) > 0 {
		n := min(len(data), MaxDataLength)
		if err := s.Send(data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// receiveAll receives DATA frames until total bytes have arrived, and returns the SHA-256 of their payloads.
func receiveAll(s *Session, total int) ([]byte, error) {
	h := sha256.New()
	for got := 0; got < total; {
		p, err := s.Receive()
		if err != nil {
			return nil, err
		}
		h.Write(p)
		got += len(p)
	}
	return h.Sum(nil), nil
}

// sessionRandomBytes returns n random bytes.
func sessionRandomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatal(err)
	}
	return b
}

// transportCertificate returns the certificate of the transport key of id, as a session sends it.
func transportCertificate(t *testing.T, id *Identity) tls.Certificate {
	t.Helper()
	key, err := id.signingKey(t.Context(), KeyTransport)
	if err != nil {
		t.Fatal(err)
	}
	der, err := certificateDER(rand.Reader, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// signedCertificate returns a certificate of key that signs itself, with the extra extensions.
func signedCertificate(t *testing.T, key crypto.Signer, extra []pkix.Extension) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: certificateName},
		NotBefore:       time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:        time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: extra,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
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

// cutWriter ends its connection in the middle of a write once it is armed. The other side reads
// the first half of a record and then the end, as after a cut in the middle of a record.
type cutWriter struct {
	net.Conn
	armed atomic.Bool
}

func (c *cutWriter) Write(p []byte) (int, error) {
	if !c.armed.Load() {
		return c.Conn.Write(p)
	}
	n, _ := c.Conn.Write(p[:len(p)/2])
	_ = c.Close()
	return n, io.ErrClosedPipe
}

// blockConn holds back the writes once it is armed. A held write returns when the connection is
// closed or when a write deadline has passed, as a write to a full network buffer does.
type blockConn struct {
	net.Conn
	armed      atomic.Bool
	entered    chan struct{} // closed when the first write is held
	enterOnce  sync.Once
	expired    chan struct{} // closed when a deadline has passed
	expireOnce sync.Once
	done       chan struct{} // closed by Close
	closeOnce  sync.Once
}

func newBlockConn(c net.Conn) *blockConn {
	return &blockConn{Conn: c, entered: make(chan struct{}), expired: make(chan struct{}), done: make(chan struct{})}
}

func (c *blockConn) Write(p []byte) (int, error) {
	if !c.armed.Load() {
		return c.Conn.Write(p)
	}
	c.enterOnce.Do(func() { close(c.entered) })
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case <-c.expired:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *blockConn) SetDeadline(t time.Time) error {
	c.expire(t)
	return c.Conn.SetDeadline(t)
}

func (c *blockConn) SetWriteDeadline(t time.Time) error {
	c.expire(t)
	return c.Conn.SetWriteDeadline(t)
}

// expire closes expired when t is not in the future. The zero time is no deadline.
func (c *blockConn) expire(t time.Time) {
	if !t.IsZero() && !t.After(time.Now()) {
		c.expireOnce.Do(func() { close(c.expired) })
	}
}

func (c *blockConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// bareConn implements the methods of net.Conn and no others, over two io pipes. It has no
// CloseWrite, no addresses and no deadlines, so the session may not rely on any of them.
type bareConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

// bareConns returns the two ends of a pair of bareConns.
func bareConns() (net.Conn, net.Conn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &bareConn{r: r1, w: w2}, &bareConn{r: r2, w: w1}
}

func (c *bareConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *bareConn) Write(p []byte) (int, error) { return c.w.Write(p) }

// Close ends both directions: the other end reads io.EOF, and its writes fail.
func (c *bareConn) Close() error {
	_ = c.r.Close()
	return c.w.Close()
}

func (c *bareConn) LocalAddr() net.Addr              { return nil }
func (c *bareConn) RemoteAddr() net.Addr             { return nil }
func (c *bareConn) SetDeadline(time.Time) error      { return nil }
func (c *bareConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bareConn) SetWriteDeadline(time.Time) error { return nil }

// rawClientConfig is the configuration of a raw TLS client that offers the profile of the session.
// The listener checks the certificate, so the client does not.
func rawClientConfig(certs []tls.Certificate, protos []string) *tls.Config {
	return &tls.Config{
		Certificates:       certs,
		NextProtos:         protos,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: true, // #nosec G402 -- the test client; the listener checks the certificate (P-07, P-08)
	}
}

// acceptRawPeer runs Accept of listenID over memory pipes while a raw TLS client with cfg runs its
// handshake. After a successful handshake, the client writes the frame that proof returns for its
// connection state, if proof is not nil, and then plays the clock stage with answerClock. It returns the
// result of Accept. It must be called on the test goroutine, because proof may call t.
func acceptRawPeer(t *testing.T, cfg *tls.Config, listenID *Identity, accepted []DeviceID, proof func(tls.ConnectionState) []byte) (*Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), networkLimit)
	t.Cleanup(cancel)
	dconn, lconn := pipeConns()
	t.Cleanup(func() { _ = dconn.Close() })
	type outcome struct {
		s   *Session
		err error
	}
	accepting := async(func() outcome {
		s, err := acceptSession(ctx, lconn, listenID, accepted)
		return outcome{s: s, err: err}
	})
	client := tls.Client(dconn, cfg)
	if err := client.HandshakeContext(ctx); err == nil && proof != nil {
		if frame := proof(client.ConnectionState()); frame != nil {
			_, _ = client.Write(frame)
			// A refused listener sends REFUSE here, which answerClock reports and this helper ignores.
			_ = answerClock(client)
		}
	}
	// The raw peer closes when the listener has ended its direction, so that a refusing
	// listener does not wait for closeLimit.
	go func() {
		_, _ = io.Copy(io.Discard, client)
		_ = client.Close()
	}()
	got := within(t, accepting, networkLimit)
	if got.s != nil {
		t.Cleanup(func() { _ = got.s.Close() })
	}
	return got.s, got.err
}

// roleName names the role of the local side in the names of subtests.
func roleName(dialler bool) string {
	if dialler {
		return "dial"
	}
	return "accept"
}

// refuseBytes returns the REFUSE frame of code, as it is on the wire.
func refuseBytes(t *testing.T, code Code) []byte {
	t.Helper()
	number, ok := wireCode(code)
	if !ok {
		t.Fatalf("%s has no number on the wire", code)
	}
	return encodeRefuse(number)
}

// rawConn runs the TLS handshake of a raw peer over conn, with the certificate cert and the profile of a
// session. The raw peer is the listener when the local side dials, and the dialler when it accepts.
func rawConn(ctx context.Context, conn net.Conn, cert tls.Certificate, localDialler bool) (*tls.Conn, error) {
	var tc *tls.Conn
	if localDialler {
		tc = tls.Server(conn, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			NextProtos:       []string{alpn},
		})
	} else {
		tc = tls.Client(conn, rawClientConfig([]tls.Certificate{cert}, []string{alpn}))
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tc, nil
}

// sideResult is the outcome of the local side of a test, which is Dial or Accept.
type sideResult struct {
	s   *Session
	err error
}

// startSide runs Dial, or Accept when dialler is false, of the identity local on conn, in a goroutine.
// The other device is peer, and Accept accepts only that device.
func startSide(ctx context.Context, conn net.Conn, local *Identity, dialler bool, peer DeviceID, opts ...SessionOption) <-chan sideResult {
	return async(func() sideResult {
		var s *Session
		var err error
		if dialler {
			s, err = dialSession(ctx, conn, local, peer, opts...)
		} else {
			s, err = acceptSession(ctx, conn, local, []DeviceID{peer}, opts...)
		}
		return sideResult{s: s, err: err}
	})
}

// TestSessionLoopback pins criterion 1: two devices exchange 1 MiB of random bytes in both directions
// at once over loopback TCP, in frames of MaxDataLength bytes, and each side gets the bytes of the
// other. Each session has TLS 1.3 with X25519MLKEM768, and each side knows the identifier of the other.
func TestSessionLoopback(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	d, l := tcpSessions(t, a, b, []DeviceID{a.DeviceID()})
	if d.Peer() != b.DeviceID() || l.Peer() != a.DeviceID() {
		t.Errorf("peers are %v and %v, want %v and %v", d.Peer(), l.Peer(), b.DeviceID(), a.DeviceID())
	}
	for _, side := range []struct {
		name string
		s    *Session
	}{{"dialler", d}, {"listener", l}} {
		cs := side.s.tls.ConnectionState()
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
			t.Errorf("the %s has version %#x and group %v, want TLS 1.3 and X25519MLKEM768", side.name, cs.Version, cs.CurveID)
		}
	}

	toListener := sessionRandomBytes(t, 1<<20)
	toDialler := sessionRandomBytes(t, 1<<20)
	type digest struct {
		sum []byte
		err error
	}
	atListener := async(func() digest {
		sum, err := receiveAll(l, len(toListener))
		return digest{sum: sum, err: err}
	})
	atDialler := async(func() digest {
		sum, err := receiveAll(d, len(toDialler))
		return digest{sum: sum, err: err}
	})
	sentToListener := async(func() error { return sendAll(d, toListener) })
	sentToDialler := async(func() error { return sendAll(l, toDialler) })
	for _, sent := range []<-chan error{sentToListener, sentToDialler} {
		if err := within(t, sent, networkLimit); err != nil {
			t.Errorf("send: %v", err)
		}
	}
	for _, got := range []struct {
		name string
		ch   <-chan digest
		want []byte
	}{
		{"listener", atListener, sha256Of(toListener)},
		{"dialler", atDialler, sha256Of(toDialler)},
	} {
		r := within(t, got.ch, networkLimit)
		if r.err != nil {
			t.Errorf("the %s receives: %v", got.name, r.err)
		} else if !bytes.Equal(r.sum, got.want) {
			t.Errorf("the %s has other bytes than were sent", got.name)
		}
	}
}

// sha256Of returns the SHA-256 digest of b as a slice.
func sha256Of(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// TestSessionLimitsAndClose checks the frame limits of a message (P-19), and that close_notify ends the
// other side with SESSION_CLOSED, caused by io.EOF. It runs over memory pipes.
func TestSessionLimitsAndClose(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	if err := d.Send([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Receive(); err != nil || string(got) != "hello" {
		t.Errorf("Receive = %q, %v; want \"hello\"", got, err)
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

// TestSessionOfLockedGroup pins criterion 5 of KR-030: a locked group opens a session with its session part,
// which stays readable while the group is locked, and its group key stays out of reach (CodeLocked).
func TestSessionOfLockedGroup(t *testing.T) {
	ctx := t.Context()
	storeA := newMemoryStore()
	g, err := CreateGroup(ctx, storeA, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	a := g.Identity()
	part, err := readItem(ctx, storeA, nameOf(KeySessionPart, false, a.keyNumber), sessionPartLength)
	if err != nil {
		t.Fatal(err)
	}
	b := identityWithKey(t, a.keyNumber, part)
	storeA.lock()
	d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
	if err := d.Send([]byte("locked")); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Receive(); err != nil || string(got) != "locked" {
		t.Errorf("Receive = %q, %v; want \"locked\"", got, err)
	}
	_, err = readItem(ctx, storeA, nameOf(KeyGroup, false, a.keyNumber), secretLength)
	checkCode(t, err, CodeLocked)
}

// TestWrongDeviceKey pins criterion 2: a dialler that finds another device at the address
// refuses it, with WRONG_DEVICE_KEY, and gets no session.
func TestWrongDeviceKey(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	dconn, lconn := pipeConns()
	c := connectConns(t.Context(), dconn, lconn, a, b, DeviceID{0xee}, []DeviceID{a.DeviceID()})
	t.Cleanup(func() { closeSessions(c) })
	checkCode(t, c.dialErr, CodeWrongDeviceKey)
	if c.dialer != nil {
		t.Error("the dialler got a session with another device")
	}
	if c.acceptErr == nil || c.listener != nil {
		t.Errorf("the listener got a session: %v", c.acceptErr)
	}
}

// TestAcceptedList pins criterion 2 for the listener (P-15, P-16): only the listed devices get a session.
func TestAcceptedList(t *testing.T) {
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
			t.Cleanup(func() { closeSessions(c) })
			if tt.wantOK {
				if c.dialErr != nil || c.acceptErr != nil {
					t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
				}
				return
			}
			checkCode(t, c.acceptErr, CodeWrongDeviceKey)
			// TLS 1.3 lets the dialler finish the handshake before the listener checks it. The
			// dialler then sends its PROOF and gets no answer, so Dial fails with HANDSHAKE_FAILED (P-17).
			checkCode(t, c.dialErr, CodeHandshakeFailed)
			if c.dialer != nil {
				t.Error("the dialler got a session with a listener that refused it")
			}
		})
	}
}

// TestSessionOverOtherConns pins criterion 6: the session works over any net.Conn. A net.Pipe end and
// a connection with only the methods of net.Conn carry the same exchange as TCP does.
func TestSessionOverOtherConns(t *testing.T) {
	tests := []struct {
		name  string
		conns func() (net.Conn, net.Conn)
	}{
		{name: "net.Pipe", conns: net.Pipe},
		{name: "minimal net.Conn", conns: bareConns},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := freshIdentity(t)
			b := freshIdentity(t)
			p1, p2 := tt.conns()
			deadline := time.Now().Add(networkLimit)
			_ = p1.SetDeadline(deadline)
			_ = p2.SetDeadline(deadline)
			c := connectConns(t.Context(), newAsyncConn(p1), newAsyncConn(p2), a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
			t.Cleanup(func() { closeSessions(c) })
			if c.dialErr != nil || c.acceptErr != nil {
				t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
			}
			if c.dialer.Peer() != b.DeviceID() || c.listener.Peer() != a.DeviceID() {
				t.Error("the sessions name the wrong devices")
			}
			if err := c.dialer.Send([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if got, err := c.listener.Receive(); err != nil || string(got) != "hello" {
				t.Errorf("Receive = %q, %v; want \"hello\"", got, err)
			}
			if err := c.listener.Send([]byte("back")); err != nil {
				t.Fatal(err)
			}
			if got, err := c.dialer.Receive(); err != nil || string(got) != "back" {
				t.Errorf("Receive = %q, %v; want \"back\"", got, err)
			}
		})
	}
}

// TestClassicalPeer pins criterion 3: a client that offers no X25519MLKEM768 or no TLS 1.3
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
					s, err := acceptSession(t.Context(), lconn, id, []DeviceID{{}})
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

// TestJoinProfileALPN pins that a join and a session refuse each other by protocol name (PEER_GROUPS_SPEC
// section 12). A join takes the certificate of any device, because the newcomer does not know the
// inviter's key before the handshake; a session takes only the devices it allows.
func TestJoinProfileALPN(t *testing.T) {
	t.Parallel()
	id := freshIdentity(t)
	key, err := id.signingKey(t.Context(), KeyTransport)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf := selfSigned(t, key)
	joinState := tls.ConnectionState{
		PeerCertificates:   []*x509.Certificate{leaf},
		NegotiatedProtocol: joinALPN,
		Version:            tls.VersionTLS13,
		CurveID:            tls.X25519MLKEM768,
	}
	sessionState := joinState
	sessionState.NegotiatedProtocol = alpn
	allowed := map[DeviceID]bool{id.DeviceID(): true}

	if err := checkProfile(joinState, joinProfile()); err != nil {
		t.Fatalf("a join is refused: %v", err)
	}
	checkCode(t, checkProfile(joinState, sessionProfile(allowed)), CodeHandshakeFailed)
	checkCode(t, checkProfile(sessionState, joinProfile()), CodeHandshakeFailed)
	if err := checkProfile(sessionState, sessionProfile(allowed)); err != nil {
		t.Fatalf("a session of an allowed device is refused: %v", err)
	}
	checkCode(t, checkProfile(sessionState, sessionProfile(map[DeviceID]bool{})), CodeWrongDeviceKey)
}

// TestJoinAndSessionRefuseEachOther runs real handshakes: a join client against a session listener,
// and a session client against a join listener. Neither handshake may succeed.
func TestJoinAndSessionRefuseEachOther(t *testing.T) {
	t.Parallel()
	joiner, member := freshIdentity(t), freshIdentity(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cases := []struct {
		name          string
		dialID, lisID *Identity
		dialP, lisP   tlsProfile
	}{
		{
			name:   "join client, session listener",
			dialID: joiner, lisID: member,
			dialP: joinProfile(),
			lisP:  sessionProfile(map[DeviceID]bool{joiner.DeviceID(): true}),
		},
		{
			name:   "session client, join listener",
			dialID: member, lisID: joiner,
			dialP: sessionProfile(map[DeviceID]bool{joiner.DeviceID(): true}),
			lisP:  joinProfile(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close() }()
			defer func() { _ = b.Close() }()
			done := make(chan error, 2)
			go func() {
				_, _, err := negotiateWith(ctx, a, tc.dialID, true, tc.dialP)
				if err != nil {
					_ = a.Close()
				}
				done <- err
			}()
			go func() {
				_, _, err := negotiateWith(ctx, b, tc.lisID, false, tc.lisP)
				if err != nil {
					_ = b.Close()
				}
				done <- err
			}()
			for range 2 {
				if err := <-done; err == nil {
					t.Error("a handshake between a join and a session succeeded")
				}
			}
		})
	}
}

// TestClassicalServers pins criterion 3 for the dialler: a real listener that offers only X25519,
// or TLS 1.2 at most, makes Dial fail with HANDSHAKE_FAILED. The control is a listener of the
// profile with the same identity certificate, which must succeed, so that the refusals come from
// the protocol and not from the certificate.
func TestClassicalServers(t *testing.T) {
	server := freshIdentity(t)
	cert := transportCertificate(t, server)
	tests := []struct {
		name string
		cfg  *tls.Config
		want Code // empty for a session
	}{
		{
			name: "X25519 only",
			cfg:  &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}},
			want: CodeHandshakeFailed,
		},
		{
			name: "TLS 1.2 at most",
			cfg:  &tls.Config{MaxVersion: tls.VersionTLS12}, // #nosec G402 -- test server that offers TLS 1.2 to check that the dialler refuses it (P-12)
			want: CodeHandshakeFailed,
		},
		{
			name: "profile",
			cfg:  &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.Certificates = []tls.Certificate{cert}
			cfg.NextProtos = []string{alpn}
			dconn, sconn := tcpConns(t)
			ctx := t.Context()
			client := freshIdentity(t)
			// The raw listener sends its own PROOF after the handshake, and then reads until
			// the dialler closes, so that the control session can finish.
			served := async(func() error {
				defer func() { _ = sconn.Close() }()
				tc := tls.Server(sconn, cfg)
				if err := tc.HandshakeContext(ctx); err != nil {
					return err
				}
				proof, err := rawProof(ctx, server, tc.ConnectionState(), false, client.DeviceID())
				if err != nil {
					return err
				}
				if _, err := tc.Write(proof); err != nil {
					return err
				}
				_ = answerClock(tc)
				_, _ = io.Copy(io.Discard, tc)
				return nil
			})
			s, err := dialSession(ctx, dconn, client, server.DeviceID())
			if tt.want == "" {
				if err != nil {
					t.Fatalf("the control was refused: %v", err)
				}
				if s.Peer() != server.DeviceID() {
					t.Error("the control session names the wrong device")
				}
				if err := s.Close(); err != nil {
					t.Error(err)
				}
				if err := within(t, served, networkLimit); err != nil {
					t.Errorf("the raw listener failed: %v", err)
				}
				return
			}
			checkCode(t, err, tt.want)
			if s != nil {
				t.Error("a session with a classical listener")
			}
			if serverErr := within(t, served, networkLimit); serverErr == nil {
				t.Error("the listener completed a handshake with a classical client")
			}
		})
	}
}

// TestRawPeers pins the checks of the listener on the certificate and the ALPN of a peer, which run
// before a session is accepted (P-06, P-07, P-08). The profile is a control: the same client with
// the right certificate gets a session.
func TestRawPeers(t *testing.T) {
	peer := freshIdentity(t)
	listenID := freshIdentity(t)
	good := transportCertificate(t, peer)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaCert := signedCertificate(t, ecKey, nil)
	mldsaKey, err := peer.signingKey(t.Context(), KeyTransport)
	if err != nil {
		t.Fatal(err)
	}
	oversized := signedCertificate(t, mldsaKey, []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
		Value: make([]byte, maxCertificateLength),
	}})
	if len(oversized.Certificate[0]) <= maxCertificateLength {
		t.Fatalf("the test certificate has %d bytes, want more than %d", len(oversized.Certificate[0]), maxCertificateLength)
	}
	twice := tls.Certificate{Certificate: [][]byte{good.Certificate[0], good.Certificate[0]}, PrivateKey: good.PrivateKey}
	accepted := []DeviceID{peer.DeviceID()}
	tests := []struct {
		name   string
		certs  []tls.Certificate
		protos []string
		want   Code // empty for a session
	}{
		{name: "profile", certs: []tls.Certificate{good}, protos: []string{alpn}},
		{name: "ECDSA certificate", certs: []tls.Certificate{ecdsaCert}, protos: []string{alpn}, want: CodeWrongDeviceKey},
		{name: "no certificate", protos: []string{alpn}, want: CodeHandshakeFailed},
		{name: "certificate above the limit", certs: []tls.Certificate{oversized}, protos: []string{alpn}, want: CodeMessageTooLong},
		{name: "two certificates", certs: []tls.Certificate{twice}, protos: []string{alpn}, want: CodeHandshakeFailed},
		{name: "other ALPN", certs: []tls.Certificate{good}, protos: []string{"h2"}, want: CodeHandshakeFailed},
		{name: "no ALPN", certs: []tls.Certificate{good}, want: CodeHandshakeFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := acceptRawPeer(t, rawClientConfig(tt.certs, tt.protos), listenID, accepted, dialProof(t, peer, listenID.DeviceID()))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("the listener refused the control: %v", err)
				}
				if s.Peer() != peer.DeviceID() {
					t.Error("the control session names the wrong device")
				}
				return
			}
			checkCode(t, err, tt.want)
			if s != nil {
				t.Error("a session with a refused peer")
			}
		})
	}
}

// TestUnknownVersion pins criterion 4: a frame of another version is answered with REFUSE, which
// tells the other side the versions of both devices (P-21).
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

// TestVersionRefusal pins criterion 4 in both directions. A REFUSE of version 2 with code 2, sent by a
// raw peer, gives UNKNOWN_VERSION with ErrRefused and both versions. A DATA frame of version 2 is
// answered with the bytes of a REFUSE of version 1 with code 2, which is followed by close_notify.
func TestVersionRefusal(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)

	t.Run("REFUSE from the other side", func(t *testing.T) {
		d, l := tcpSessions(t, a, b, []DeviceID{a.DeviceID()})
		toErr, _ := deliver(t, d, l, frameWithVersion(frameRefuse, []byte{0, 2}, 2))
		checkCode(t, toErr, CodeUnknownVersion)
		if !errors.Is(toErr, ErrRefused) {
			t.Errorf("the error does not wrap ErrRefused: %v", toErr)
		}
		var ve *VersionError
		if !errors.As(toErr, &ve) || ve.Own != 1 || ve.Other != 2 {
			t.Errorf("the error does not name the versions 1 and 2: %v", toErr)
		}
	})

	t.Run("bytes of the answer", func(t *testing.T) {
		d, l := tcpSessions(t, a, b, []DeviceID{a.DeviceID()})
		got := async(func() error {
			_, err := l.Receive()
			return err
		})
		if _, err := d.tls.Write(frameWithVersion(frameData, []byte("x"), 2)); err != nil {
			t.Fatal(err)
		}
		answer := make([]byte, 8)
		if _, err := io.ReadFull(d.tls, answer); err != nil {
			t.Fatal(err)
		}
		if want := []byte{frameVersion, byte(frameRefuse), 0, 0, 0, 2, 0, 2}; !bytes.Equal(answer, want) {
			t.Errorf("the answer is % x, want % x", answer, want)
		}
		if _, err := d.tls.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("after the REFUSE the read gives %v, want io.EOF from close_notify", err)
		}
		checkCode(t, within(t, got, networkLimit), CodeUnknownVersion)
		_ = d.Close()
	})
}

// TestChangedOrCutStream pins criterion 5: a stream that changes or ends early ends the session.
// The good message before the damage still arrives, and each later call returns the first error.
// A changed record is CONNECTION_FAILED, and a stream cut without close_notify is not a clean end.
func TestChangedOrCutStream(t *testing.T) {
	t.Run("changed record", func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		dconn, lconn := pipeConns()
		tc := &tamperConn{Conn: dconn}
		c := connectConns(t.Context(), tc, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
		t.Cleanup(func() { closeSessions(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		if err := c.dialer.Send([]byte("good")); err != nil {
			t.Fatal(err)
		}
		if got, err := c.listener.Receive(); err != nil || string(got) != "good" {
			t.Fatalf("Receive = %q, %v; want \"good\"", got, err)
		}
		tc.armed.Store(true)
		if err := c.dialer.Send([]byte("changed")); err != nil {
			t.Fatal(err)
		}
		_, first := c.listener.Receive()
		checkCode(t, first, CodeConnectionFailed)
		_, again := c.listener.Receive()
		checkCode(t, again, CodeConnectionFailed)
		if !errors.Is(again, first) {
			t.Errorf("the later Receive gives %v, not the first error %v", again, first)
		}
	})

	t.Run("cut without close_notify", func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		d, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})
		if err := d.Send([]byte("good")); err != nil {
			t.Fatal(err)
		}
		if got, err := l.Receive(); err != nil || string(got) != "good" {
			t.Fatalf("Receive = %q, %v; want \"good\"", got, err)
		}
		_ = d.raw.Close()
		_, first := l.Receive()
		checkCode(t, first, CodeConnectionFailed)
		if !errors.Is(first, errCut) {
			t.Errorf("error %v does not wrap errCut", first)
		}
		_, again := l.Receive()
		if !errors.Is(again, first) {
			t.Errorf("the later Receive gives %v, not the first error %v", again, first)
		}
	})

	t.Run("cut during a send", func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		dconn, lconn := pipeConns()
		cw := &cutWriter{Conn: dconn}
		c := connectConns(t.Context(), cw, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
		t.Cleanup(func() { closeSessions(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		if err := c.dialer.Send([]byte("good")); err != nil {
			t.Fatal(err)
		}
		if got, err := c.listener.Receive(); err != nil || string(got) != "good" {
			t.Fatalf("Receive = %q, %v; want \"good\"", got, err)
		}
		cw.armed.Store(true)
		// The dialler has had a valid frame (the PROOF of the listener), so a failed write is CONNECTION_FAILED.
		checkCode(t, c.dialer.Send(bytes.Repeat([]byte("m"), 100)), CodeConnectionFailed)
		got, first := c.listener.Receive()
		if got != nil {
			t.Errorf("half a record delivered %d bytes", len(got))
		}
		checkCode(t, first, CodeConnectionFailed)
		_, again := c.listener.Receive()
		checkCode(t, again, CodeConnectionFailed)
		if !errors.Is(again, first) {
			t.Errorf("the later Receive gives %v, not the first error %v", again, first)
		}
	})

	t.Run("cut during the handshake", func(t *testing.T) {
		dconn, lconn := pipeConns()
		rec := &closeRecorder{Conn: dconn}
		_ = lconn.Close()
		s, err := dialSession(t.Context(), rec, freshIdentity(t), DeviceID{1})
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
	t.Parallel()
	tests := []struct {
		name     string
		raw      []byte
		code     Code
		answered bool
	}{
		{name: "DATA without payload", raw: encodeFrame(frameData, nil), code: CodeMalformedMessage, answered: true},
		{name: "second PROOF", raw: encodeFrame(frameProof, make([]byte, 36)), code: CodeMessageOutOfOrder, answered: true},
		// 0x20 to 0x26 are the frames of a join (frame.go), which a session refuses as out of order.
		{name: "unknown type", raw: encodeFrame(0x30, nil), code: CodeMalformedMessage, answered: true},
		{name: "join frame in a session", raw: encodeFrame(frameJoinProof, make([]byte, 32)), code: CodeMessageOutOfOrder, answered: true},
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

// TestCancelLoopback pins criterion 7 over loopback TCP. Cancelling the context of both sides ends
// their blocked Receive calls within a second of real time with CANCELED, and both connections are
// closed. Cancelling the dialler alone ends its Receive with CANCELED, and the listener ends too,
// with CONNECTION_FAILED, because the stream ends without close_notify.
func TestCancelLoopback(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	accepted := []DeviceID{a.DeviceID()}

	t.Run("both sides", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		rawD, rawL := tcpConns(t)
		dconn, lconn := watch(rawD), watch(rawL)
		c := connectConns(ctx, dconn, lconn, a, b, b.DeviceID(), accepted)
		t.Cleanup(func() { closeSessions(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		dGot := async(func() error {
			_, err := c.dialer.Receive()
			return err
		})
		lGot := async(func() error {
			_, err := c.listener.Receive()
			return err
		})
		cancel()
		checkCanceled(t, within(t, dGot, time.Second))
		checkCanceled(t, within(t, lGot, time.Second))
		checkClosed(t, dconn)
		checkClosed(t, lconn)
		checkCode(t, c.dialer.Send([]byte("x")), CodeCanceled)
	})

	t.Run("dialler only", func(t *testing.T) {
		dctx, dcancel := context.WithCancel(t.Context())
		defer dcancel()
		rawD, rawL := tcpConns(t)
		dconn, lconn := watch(rawD), watch(rawL)
		c := connectSides(dctx, t.Context(), dconn, lconn, a, b, b.DeviceID(), accepted)
		t.Cleanup(func() { closeSessions(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		dGot := async(func() error {
			_, err := c.dialer.Receive()
			return err
		})
		lGot := async(func() error {
			_, err := c.listener.Receive()
			return err
		})
		dcancel()
		checkCanceled(t, within(t, dGot, time.Second))
		checkCode(t, within(t, lGot, time.Second), CodeConnectionFailed)
		checkClosed(t, dconn)
		checkClosed(t, lconn)
	})
}

// TestCancelDuringSend pins criterion 7 for a blocked Send: a write that waits for the network
// returns when the context is cancelled, and Send gives CANCELED.
func TestCancelDuringSend(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dconn, lconn := pipeConns()
	bc := newBlockConn(dconn)
	c := connectSides(ctx, t.Context(), bc, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
	t.Cleanup(func() { closeSessions(c) })
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	bc.armed.Store(true)
	sent := async(func() error { return c.dialer.Send([]byte("held")) })
	_ = within(t, bc.entered, networkLimit)
	cancel()
	checkCanceled(t, within(t, sent, time.Second))
}

// TestSessionCloseWhileRunning pins criterion 7 for Close: while a Send is blocked in a write and a
// Receive waits for data, Close ends both with SESSION_CLOSED, and the sessions stay closed.
func TestSessionCloseWhileRunning(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	dconn, lconn := tcpConns(t)
	bc := newBlockConn(dconn)
	c := connectConns(t.Context(), bc, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()})
	t.Cleanup(func() { closeSessions(c) })
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	bc.armed.Store(true)
	sent := async(func() error { return c.dialer.Send([]byte("held")) })
	_ = within(t, bc.entered, networkLimit)
	received := async(func() error {
		_, err := c.dialer.Receive()
		return err
	})
	if err := c.dialer.Close(); err != nil {
		t.Fatal(err)
	}
	checkCode(t, within(t, sent, networkLimit), CodeSessionClosed)
	checkCode(t, within(t, received, networkLimit), CodeSessionClosed)
	checkCode(t, c.dialer.Send([]byte("x")), CodeSessionClosed)
}

// TestCancelDuringHandshake pins criterion 7 for the handshake: cancelling the context
// stops a Dial at once, closes the connection and gives CANCELED.
func TestCancelDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := freshIdentity(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		conn := &silentConn{done: make(chan struct{})}
		start := time.Now()
		s, err := dialSession(ctx, conn, id, DeviceID{1})
		if s != nil {
			t.Error("a session with a silent peer")
		}
		checkCanceled(t, err)
		if got := time.Since(start); got != time.Second {
			t.Errorf("Dial returned after %v, want 1s", got)
		}
		if !conn.closed.Load() {
			t.Error("the connection was not closed")
		}
	})
}

// TestCancelDuringAccept pins criterion 7 for the handshake of Accept: cancelling the context
// stops an Accept at once, closes the connection and gives CANCELED.
func TestCancelDuringAccept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := freshIdentity(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		conn := &silentConn{done: make(chan struct{})}
		start := time.Now()
		s, err := acceptSession(ctx, conn, id, []DeviceID{{1}})
		if s != nil {
			t.Error("a session with a silent peer")
		}
		checkCanceled(t, err)
		if got := time.Since(start); got != time.Second {
			t.Errorf("Accept returned after %v, want 1s", got)
		}
		if !conn.closed.Load() {
			t.Error("the connection was not closed")
		}
	})
}

// TestAcceptHandshakeLimit pins P-12 for Accept: a peer that never sends its hello ends the
// handshake after handshakeLimit, with HANDSHAKE_FAILED, and the connection is closed.
func TestAcceptHandshakeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := freshIdentity(t)
		conn := &silentConn{done: make(chan struct{})}
		start := time.Now()
		s, err := acceptSession(t.Context(), conn, id, []DeviceID{{1}})
		if s != nil {
			t.Error("a session with a silent peer")
		}
		checkCode(t, err, CodeHandshakeFailed)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v does not wrap context.DeadlineExceeded", err)
		}
		if got := time.Since(start); got != handshakeLimit {
			t.Errorf("Accept returned after %v, want %v", got, handshakeLimit)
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
		s, err := dialSession(t.Context(), conn, id, DeviceID{1})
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
		c := connectConns(t.Context(), dconn, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()}, withClock(bubbleClock(0)))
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
		closeSessions(c)
	})
}

// TestCancelDuringDrain pins criterion 7 for the drain after a refusal: cancelling the context
// closes the connection at once, with no simulated time passed, and Receive returns the reason of
// the refusal, MALFORMED_MESSAGE, which the listener already had.
func TestCancelDuringDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := freshIdentity(t)
		b := freshIdentity(t)
		dconn, lconn := pipeConns()
		lctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := connectSides(t.Context(), lctx, dconn, lconn, a, b, b.DeviceID(), []DeviceID{a.DeviceID()}, withClock(bubbleClock(0)))
		t.Cleanup(func() { closeSessions(c) })
		if c.dialErr != nil || c.acceptErr != nil {
			t.Fatalf("dial: %v; accept: %v", c.dialErr, c.acceptErr)
		}
		// The dialler sends a DATA frame without payload and never closes, so the listener drains.
		if _, err := c.dialer.tls.Write(encodeFrame(frameData, nil)); err != nil {
			t.Fatal(err)
		}
		got := async(func() error {
			_, err := c.listener.Receive()
			return err
		})
		synctest.Wait()
		start := time.Now()
		cancel()
		err := within(t, got, networkLimit)
		checkCode(t, err, CodeMalformedMessage)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("the drain ended after %v of simulated time, want none", elapsed)
		}
		if !lconn.(*memConn).pipe.closed[1] {
			t.Error("the connection of the listener was not closed")
		}
	})
}

// TestSessionCloseUnblocksReceive checks that Close ends a blocked Receive with
// SESSION_CLOSED, that Close may be called again, and that later calls give the same code.
func TestSessionCloseUnblocksReceive(t *testing.T) {
	a := freshIdentity(t)
	b := freshIdentity(t)
	_, l := mustConnect(t, a, b, []DeviceID{a.DeviceID()})

	got := async(func() error {
		_, err := l.Receive()
		return err
	})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	checkCode(t, within(t, got, networkLimit), CodeSessionClosed)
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
		s, err := dialSession(ctx, nilConn, id, DeviceID{1})
		checkCode(t, err, CodeInvalidArgument)
		if s != nil {
			t.Error("a session without a connection")
		}
	})

	t.Run("nil context", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := acceptSession(nilCtx, rec, id, nil)
		checkCode(t, err, CodeInvalidArgument)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("nil identity", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := dialSession(ctx, rec, nil, DeviceID{1})
		checkCode(t, err, CodeInvalidArgument)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("identity without store", func(t *testing.T) {
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		_, err := acceptSession(ctx, rec, &Identity{}, nil)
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
		if err := made.StoreSessionPart(ctx, 1, testSessionPart()); err != nil {
			t.Fatal(err)
		}
		store.remove(nameOf(KeyTransport, false, 1))
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := dialSession(ctx, rec, made, DeviceID{1})
		checkCode(t, err, CodeKeyMissing)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("session part missing", func(t *testing.T) {
		made, err := Create(ctx, newMemoryStore(), 1)
		if err != nil {
			t.Fatal(err)
		}
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := dialSession(ctx, rec, made, DeviceID{1})
		checkCode(t, err, CodeKeyMissing)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})

	t.Run("key number 0", func(t *testing.T) {
		made, err := Create(ctx, newMemoryStore(), 0)
		if err != nil {
			t.Fatal(err)
		}
		dconn, lconn := pipeConns()
		defer func() { _ = lconn.Close() }()
		rec := &closeRecorder{Conn: dconn}
		s, err := dialSession(ctx, rec, made, DeviceID{1})
		checkCode(t, err, CodeInvalidArgument)
		if s != nil || !rec.closed.Load() {
			t.Errorf("session %v, closed %t; want no session and a closed connection", s, rec.closed.Load())
		}
	})
}

// TestSessionFailureCodes checks how a failed read or write is named, and that the
// final error of a session is kept and comes first.
func TestSessionFailureCodes(t *testing.T) {
	live := t.Context()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		s    *Session
		want Code
	}{
		{name: "final error before a cancelled context", s: &Session{ctx: canceled, final: &Error{Code: CodeTimedOut, Err: ErrRefused}}, want: CodeTimedOut},
		{name: "final error before a closed session", s: &Session{ctx: live, closed: true, final: &Error{Code: CodeRefused, Err: ErrRefused}}, want: CodeRefused},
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

	final := &Error{Code: CodeRefused, Err: ErrRefused}
	s := &Session{ctx: live, final: final}
	if got := s.transportError(errCut); !errors.Is(got, final) {
		t.Errorf("transportError returned %v, not the final error %v", got, final)
	}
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
	if !strings.Contains(text, "within 10 s after the handshake") {
		t.Error("PEER_SPEC.md does not give the 10 s limit of the proof stage (Table 4)")
	}
	if handshakeLimit != 10*time.Second {
		t.Errorf("handshakeLimit = %v, want 10s", handshakeLimit)
	}
	if proofLimit != 10*time.Second {
		t.Errorf("proofLimit = %v, want 10s", proofLimit)
	}
	if closeLimit != 2*time.Second {
		t.Errorf("closeLimit = %v, want 2s", closeLimit)
	}
	if alpn != "krypton-peer" {
		t.Errorf("alpn = %q, want krypton-peer", alpn)
	}
}

// TestOtherGroupKey pins criterion 2 of KR-030: devices with different group keys refuse each other
// with WRONG_GROUP_KEY (4). That is not WRONG_DEVICE_KEY, which an unknown identifier gives.
func TestOtherGroupKey(t *testing.T) {
	a := freshIdentity(t)
	tests := []struct {
		name string
		b    *Identity
	}{
		{name: "other session part", b: identityWithKey(t, 1, pattern(0x55, sessionPartLength))},
		{name: "other key number", b: identityWithKey(t, 2, testSessionPart())},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dconn, lconn := pipeConns()
			c := connectConns(t.Context(), dconn, lconn, a, tt.b, tt.b.DeviceID(), []DeviceID{a.DeviceID()})
			t.Cleanup(func() { closeSessions(c) })
			checkCode(t, c.dialErr, CodeWrongGroupKey)
			checkCode(t, c.acceptErr, CodeWrongGroupKey)
			if c.dialer != nil || c.listener != nil {
				t.Error("a session with another group key")
			}
		})
	}
}

// TestOtherGroupKeyRaw pins criterion 2 of KR-030 with a raw peer, in both roles: the local side sends its
// own PROOF, refuses the other one with WRONG_GROUP_KEY (4), and sends nothing else. The raw peer reads
// that PROOF and the REFUSE, and then the end of the stream. The cases are another session part, and a key
// number below and above the local one.
func TestOtherGroupKeyRaw(t *testing.T) {
	tests := []struct {
		name  string
		local *Identity
		raw   *Identity
	}{
		{name: "other session part", local: freshIdentity(t), raw: identityWithKey(t, 1, pattern(0x55, sessionPartLength))},
		{name: "lower key number", local: identityWithKey(t, 2, testSessionPart()), raw: identityWithKey(t, 1, testSessionPart())},
		{name: "higher key number", local: identityWithKey(t, 2, testSessionPart()), raw: identityWithKey(t, 3, testSessionPart())},
	}
	for _, dialler := range []bool{true, false} {
		for _, tt := range tests {
			t.Run(roleName(dialler)+"/"+tt.name, func(t *testing.T) {
				ctx := t.Context()
				lconn, rconn := pipeConns()
				t.Cleanup(func() { _ = rconn.Close() })
				done := startSide(ctx, lconn, tt.local, dialler, tt.raw.DeviceID())
				tc, err := rawConn(ctx, rconn, transportCertificate(t, tt.raw), dialler)
				if err != nil {
					t.Fatal(err)
				}
				mine, err := rawProof(ctx, tt.local, tc.ConnectionState(), dialler, tt.raw.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				theirs, err := rawProof(ctx, tt.raw, tc.ConnectionState(), !dialler, tt.local.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tc.Write(theirs); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(tc)
				_ = tc.Close()
				res := within(t, done, networkLimit)
				if res.s != nil {
					_ = res.s.Close()
					t.Error("a session with another group key")
				}
				checkCode(t, res.err, CodeWrongGroupKey)
				if err != nil {
					t.Errorf("the raw peer read: %v", err)
				}
				if want := slices.Concat(mine, refuseBytes(t, CodeWrongGroupKey)); !bytes.Equal(got, want) {
					t.Errorf("the raw peer read % x, want % x", got, want)
				}
			})
		}
	}
}

// TestProofOpensSession pins criterion 1 of KR-030 with a raw peer, in both roles: the first message that the
// local side sends is the PROOF that rawProof computes for its role (P-27, P-57), and then the session opens.
func TestProofOpensSession(t *testing.T) {
	for _, dialler := range []bool{true, false} {
		t.Run(roleName(dialler), func(t *testing.T) {
			local := freshIdentity(t)
			raw := freshIdentity(t)
			ctx := t.Context()
			lconn, rconn := pipeConns()
			t.Cleanup(func() { _ = rconn.Close() })
			done := startSide(ctx, lconn, local, dialler, raw.DeviceID())
			tc, err := rawConn(ctx, rconn, transportCertificate(t, raw), dialler)
			if err != nil {
				t.Fatal(err)
			}
			want, err := rawProof(ctx, local, tc.ConnectionState(), dialler, raw.DeviceID())
			if err != nil {
				t.Fatal(err)
			}
			ours, err := rawProof(ctx, raw, tc.ConnectionState(), !dialler, local.DeviceID())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tc.Write(ours); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(tc, got); err != nil {
				t.Fatalf("the raw peer read: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the first message is % x, want the PROOF % x", got, want)
			}
			if err := answerClock(tc); err != nil {
				t.Fatalf("the clock stage: %v", err)
			}
			res := within(t, done, networkLimit)
			if res.err != nil {
				t.Fatalf("the session was refused: %v", res.err)
			}
			if res.s.Peer() != raw.DeviceID() {
				t.Error("the session names the wrong device")
			}
			_ = res.s.Close()
		})
	}
}

// TestReplayedProof pins criterion 3 of KR-030: a PROOF recorded in one session is refused in another,
// because the TLS exporter of each connection differs (P-56, P-57).
func TestReplayedProof(t *testing.T) {
	peer := freshIdentity(t)
	listenID := freshIdentity(t)
	cfg := rawClientConfig([]tls.Certificate{transportCertificate(t, peer)}, []string{alpn})
	accepted := []DeviceID{peer.DeviceID()}
	prove := dialProof(t, peer, listenID.DeviceID())
	var recorded []byte
	first, err := acceptRawPeer(t, cfg, listenID, accepted, func(cs tls.ConnectionState) []byte {
		recorded = prove(cs)
		return recorded
	})
	if err != nil || first == nil {
		t.Fatalf("the control session was refused: %v", err)
	}
	s, err := acceptRawPeer(t, cfg, listenID, accepted, func(tls.ConnectionState) []byte { return recorded })
	checkCode(t, err, CodeWrongGroupKey)
	if s != nil {
		t.Error("a session with a replayed proof")
	}
}

// TestReflectedProof pins criterion 3 of KR-030 for the dialler: a listener that sends back the PROOF
// of the dialler instead of its own is refused, because the labels of the two roles differ (P-57).
func TestReflectedProof(t *testing.T) {
	server := freshIdentity(t)
	client := freshIdentity(t)
	cert := transportCertificate(t, server)
	ctx := t.Context()
	dconn, sconn := pipeConns()
	t.Cleanup(func() { _ = sconn.Close() })
	echoed := async(func() error {
		tc := tls.Server(sconn, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			NextProtos:       []string{alpn},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		f, err := readFrame(tc, proofOnly)
		if err != nil {
			return err
		}
		if _, err := tc.Write(encodeFrame(frameProof, f.payload)); err != nil {
			return err
		}
		// Read REFUSE and close, so that the dialler does not wait for closeLimit.
		if _, err := io.Copy(io.Discard, tc); err != nil {
			return err
		}
		_ = tc.Close()
		return nil
	})
	s, err := dialSession(ctx, dconn, client, server.DeviceID())
	checkCode(t, err, CodeWrongGroupKey)
	if s != nil {
		t.Error("a session with a reflected proof")
	}
	if err := within(t, echoed, networkLimit); err != nil {
		t.Errorf("the raw listener failed: %v", err)
	}
}

// TestReflectedProofAtListener pins criterion 3 of KR-030 for the listener: a dialler that sends back the
// PROOF of the listener instead of its own is refused with WRONG_GROUP_KEY, because the labels of the two
// roles differ (P-57). The listener sends nothing after its REFUSE.
func TestReflectedProofAtListener(t *testing.T) {
	local := freshIdentity(t)
	raw := freshIdentity(t)
	ctx := t.Context()
	lconn, rconn := pipeConns()
	t.Cleanup(func() { _ = rconn.Close() })
	done := startSide(ctx, lconn, local, false, raw.DeviceID())
	tc, err := rawConn(ctx, rconn, transportCertificate(t, raw), false)
	if err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, frameHeaderLength+proofLength)
	if _, err := io.ReadFull(tc, echo); err != nil {
		t.Fatalf("the raw dialler read: %v", err)
	}
	if _, err := tc.Write(echo); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(tc)
	_ = tc.Close()
	res := within(t, done, networkLimit)
	if res.s != nil {
		_ = res.s.Close()
		t.Error("a session with a reflected proof")
	}
	checkCode(t, res.err, CodeWrongGroupKey)
	if err != nil {
		t.Errorf("the raw dialler read: %v", err)
	}
	if want := refuseBytes(t, CodeWrongGroupKey); !bytes.Equal(got, want) {
		t.Errorf("the raw dialler read % x after its PROOF, want % x", got, want)
	}
}

// TestFirstMessageIsProof pins P-27 and P-62 with a raw peer, in both roles: the first message after the
// handshake must be a PROOF of the right length and key number. Any other first message is refused. A
// refused message of the other side gets its REFUSE after the own PROOF, which the local side sends first. A
// REFUSE as the first message is not answered.
func TestFirstMessageIsProof(t *testing.T) {
	tests := []struct {
		name     string
		raw      []byte
		want     Code
		answered bool // the local side answers with REFUSE
	}{
		{name: "DATA first", raw: encodeFrame(frameData, []byte("early")), want: CodeMessageOutOfOrder, answered: true},
		{name: "REMOVAL_NOTICE first", raw: encodeFrame(frameRemovalNotice, []byte("gone")), want: CodeMessageOutOfOrder, answered: true},
		{name: "CLOCK_REQUEST first", raw: encodeFrame(frameClockRequest, make([]byte, 8)), want: CodeMessageOutOfOrder, answered: true},
		{name: "PROOF with key number 0", raw: encodeFrame(frameProof, make([]byte, proofLength)), want: CodeMalformedMessage, answered: true},
		{name: "PROOF of 35 bytes", raw: encodeFrame(frameProof, make([]byte, proofLength-1)), want: CodeMalformedMessage, answered: true},
		{name: "REFUSE 4 first", raw: encodeRefuse(4), want: CodeWrongGroupKey},
	}
	for _, dialler := range []bool{true, false} {
		for _, tt := range tests {
			t.Run(roleName(dialler)+"/"+tt.name, func(t *testing.T) {
				ctx := t.Context()
				local := freshIdentity(t)
				raw := freshIdentity(t)
				lconn, rconn := pipeConns()
				t.Cleanup(func() { _ = rconn.Close() })
				done := startSide(ctx, lconn, local, dialler, raw.DeviceID())
				tc, err := rawConn(ctx, rconn, transportCertificate(t, raw), dialler)
				if err != nil {
					t.Fatal(err)
				}
				mine, err := rawProof(ctx, local, tc.ConnectionState(), dialler, raw.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tc.Write(tt.raw); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(tc)
				_ = tc.Close()
				res := within(t, done, networkLimit)
				if res.s != nil {
					_ = res.s.Close()
					t.Error("a session with a peer whose first message is not a valid PROOF")
				}
				checkCode(t, res.err, tt.want)
				if !tt.answered && !errors.Is(res.err, ErrRefused) {
					t.Errorf("the error %v does not wrap ErrRefused", res.err)
				}
				want := mine
				if tt.answered {
					want = slices.Concat(mine, refuseBytes(t, tt.want))
				}
				if err != nil {
					t.Errorf("the raw peer read: %v", err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("the raw peer read % x, want % x", got, want)
				}
			})
		}
	}
}

// silentResult is the outcome of silentPeer.
type silentResult struct {
	err  error
	took time.Duration // the time that the local side took, on the clock of the bubble
	own  []byte        // the PROOF that the local side sent, as the raw peer computed it
	read []byte        // what the raw peer read, when it reads
}

// silentPeer runs Dial, when dialler is true, or Accept of a new local identity with ctx, against a raw
// peer that completes the TLS handshake and then sends nothing. With half, the raw peer first sends the
// first half of its own PROOF. A raw peer that reads reads until the local side closes, and then closes.
// One that does not read waits until the local side has returned. It must run in a synctest bubble.
func silentPeer(t *testing.T, ctx context.Context, dialler, half, reads bool) silentResult {
	t.Helper()
	local := freshIdentity(t)
	raw := freshIdentity(t)
	cert := transportCertificate(t, raw)
	dconn, lconn := pipeConns()
	stop := make(chan struct{})
	type rawOutcome struct{ own, read []byte }
	outcome := make(chan rawOutcome, 1)
	go func() {
		tc, err := rawConn(ctx, dconn, cert, dialler)
		if err != nil {
			t.Error(err)
			outcome <- rawOutcome{}
			return
		}
		own, err := rawProof(ctx, local, tc.ConnectionState(), dialler, raw.DeviceID())
		if err != nil {
			t.Error(err)
		}
		if half {
			ours, err := rawProof(ctx, raw, tc.ConnectionState(), !dialler, local.DeviceID())
			if err != nil {
				t.Error(err)
			}
			_, _ = tc.Write(ours[:len(ours)/2])
		}
		if !reads {
			<-stop
			outcome <- rawOutcome{own: own}
			return
		}
		data, _ := io.ReadAll(tc)
		_ = tc.Close()
		outcome <- rawOutcome{own: own, read: data}
	}()
	start := time.Now()
	var s *Session
	var err error
	if dialler {
		s, err = dialSession(ctx, lconn, local, raw.DeviceID())
	} else {
		s, err = acceptSession(ctx, lconn, local, []DeviceID{raw.DeviceID()})
	}
	took := time.Since(start)
	if s != nil {
		_ = s.Close()
	}
	close(stop)
	got := <-outcome
	return silentResult{err: err, took: took, own: got.own, read: got.read}
}

// TestSilentPeer pins P-31 and criterion 4 of KR-030 in both roles: a peer that sends no valid PROOF gets
// REFUSE with TIMED_OUT (8) when proofLimit has passed. A peer that reads the REFUSE and closes lets the
// local side return at once. A peer that never closes is cut closeLimit later (P-41). A half PROOF is no PROOF.
func TestSilentPeer(t *testing.T) {
	tests := []struct {
		name  string
		half  bool
		reads bool
		want  time.Duration
	}{
		{name: "peer reads REFUSE and closes", reads: true, want: proofLimit},
		{name: "peer never closes", want: proofLimit + closeLimit},
		{name: "half a PROOF, then the peer reads and closes", half: true, reads: true, want: proofLimit},
	}
	for _, dialler := range []bool{true, false} {
		for _, tt := range tests {
			t.Run(roleName(dialler)+"/"+tt.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					got := silentPeer(t, t.Context(), dialler, tt.half, tt.reads)
					checkCode(t, got.err, CodeTimedOut)
					if !errors.Is(got.err, errNoProof) {
						t.Errorf("error %v does not wrap errNoProof", got.err)
					}
					if got.took != tt.want {
						t.Errorf("the local side returned after %v, want %v", got.took, tt.want)
					}
					// The local side sends its own PROOF first (P-27), and then REFUSE.
					if tt.reads {
						if want := slices.Concat(got.own, refuseBytes(t, CodeTimedOut)); !bytes.Equal(got.read, want) {
							t.Errorf("the peer read % x, want % x", got.read, want)
						}
					}
				})
			})
		}
	}
}

// TestCancelDuringProof pins criterion 7 for the proof stage, in both roles: cancelling the context while
// the local side waits for the PROOF ends the wait at once, with CANCELED.
func TestCancelDuringProof(t *testing.T) {
	for _, dialler := range []bool{true, false} {
		t.Run(roleName(dialler), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(time.Second, cancel)
				got := silentPeer(t, ctx, dialler, false, false)
				checkCanceled(t, got.err)
				if got.took != time.Second {
					t.Errorf("the local side returned after %v, want 1s", got.took)
				}
			})
		})
	}
}

// TestBlockedProofWrite pins P-31 for a write that does not return. A listener whose own PROOF is held by
// the connection receives a valid PROOF from a peer that never reads. Its call ends within the proof limit
// and the close limit, with TIMED_OUT. It runs in real time, because a blocked TLS write waits for the lock
// of the connection, which stops the clock of synctest. So its session has short limits;
// TestSessionMatchesSpec pins the real ones.
func TestBlockedProofWrite(t *testing.T) {
	const proofWait, closeWait = 200 * time.Millisecond, 100 * time.Millisecond
	local := freshIdentity(t)
	raw := freshIdentity(t)
	ctx := t.Context()
	lconn, rconn := pipeConns()
	t.Cleanup(func() { _ = rconn.Close() })
	bc := newBlockConn(lconn)
	cert := transportCertificate(t, raw)
	type rawSide struct {
		tc  *tls.Conn
		err error
	}
	rawDone := async(func() rawSide {
		tc, err := rawConn(ctx, rconn, cert, false)
		return rawSide{tc: tc, err: err}
	})
	tc, peer, err := negotiate(ctx, bc, local, false, map[DeviceID]bool{raw.DeviceID(): true})
	if err != nil {
		t.Fatal(err)
	}
	r := within(t, rawDone, networkLimit)
	if r.err != nil {
		t.Fatal(r.err)
	}
	// The handshake of both sides is complete, so the next write of the connection is the own PROOF.
	bc.armed.Store(true)
	start := time.Now()
	ours, err := rawProof(ctx, raw, r.tc.ConnectionState(), true, local.DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.tc.Write(ours); err != nil {
		t.Fatal(err)
	}
	key, err := local.sessionProofKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	exporter, err := exporterValue(tc.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	p := &groupProof{key: key, keyNumber: local.keyNumber, exporter: exporter, dialler: peer, listener: local.DeviceID()}
	s := &Session{tls: tc, raw: bc, ctx: ctx, stop: context.AfterFunc(ctx, func() { _ = bc.Close() }), peer: peer, proofWait: proofWait, closeWait: closeWait}
	err = s.prove(p)
	took := time.Since(start)
	checkCode(t, err, CodeTimedOut)
	// The upper bound is loose for a loaded machine, and still below the real limits.
	if took < proofWait+closeWait || took > proofWait+closeWait+5*time.Second {
		t.Errorf("the listener returned after %v, want about %v", took, proofWait+closeWait)
	}
	select {
	case <-bc.done:
	default:
		t.Error("the connection was not closed")
	}
}
