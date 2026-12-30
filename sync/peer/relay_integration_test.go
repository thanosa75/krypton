//go:build integration

package peer

// Inputs: nothing from the caller but the testing.T; the relay is a DERP server and
// a STUN server on 127.0.0.1, in this process. Outputs: a testRelay, whose region is
// used in NodeConfig.Relays, which records every packet that a client sends to the
// relay, which can change, repeat or drop packets, and which counts the bytes that
// it passes on. Calls: derpserver and derp (tailscale.com), net/http/httptest, and
// loopbackDialer for the raw clients.
//
// The server is wrapped at the HTTP handler of /derp. After the TLS of the test server
// is ended, the handler takes the connection through http.Hijacker, and the wrapper
// reads the DERP frames the client sends. It records the client key of each client
// info frame, and each send packet frame with its source and destination, before any
// fault is applied. Other frames pass unchanged. The server sees only what the
// wrapper gives it, so a fault reaches the server and the receiver.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/types/key"
)

// maxRelayFrame bounds the payload of a frame that the recording relay reads. A larger
// frame gives an error, and the connection ends.
const maxRelayFrame = 1 << 20

// relayPacket is one packet that a client sent to the relay, with its source and destination.
type relayPacket struct {
	src, dst [32]byte
	data     []byte
}

// relayPair is the source and destination of a packet, as a key of the byte counts.
type relayPair struct {
	src, dst [32]byte
}

// testRelay is a DERP server of the test process that records the packets and can
// change them. It is returned by startRecordingRelay.
type testRelay struct {
	region NetRelayRegion
	addr   string         // 127.0.0.1:port of the DERP server
	pool   *x509.CertPool // trusts the certificate of the server, for raw clients

	faultMu sync.Mutex // serialises the calls of the fault function

	mu       sync.Mutex // guards the fields below
	recorded []relayPacket
	keys     map[[32]byte]bool
	fault    func(relayPacket) [][]byte
	faulted  int
	passed   map[relayPair]int
}

// startTestRelay runs a recording relay and returns its region. The relay stops at
// the end of the test.
func startTestRelay(t *testing.T) NetRelayRegion {
	t.Helper()
	return startRecordingRelay(t).region
}

// startRecordingRelay runs a DERP server with a self-signed TLS certificate and a STUN
// server, both on 127.0.0.1, and returns the relay. Both are stopped by t.Cleanup.
// The certificate is pinned by its hash in the region's CertName.
func startRecordingRelay(t *testing.T) *testRelay {
	t.Helper()
	// The DERP server logs nothing: t.Logf must not be called after the test ends.
	derpSrv := derpserver.New(key.NewNode(), func(string, ...any) {})
	r := &testRelay{keys: map[[32]byte]bool{}, passed: map[relayPair]int{}}
	mux := http.NewServeMux()
	mux.Handle("/derp", recordingHandler(r, derpserver.Handler(derpSrv)))
	mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)

	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = derpSrv.Close() })

	sum := sha256.Sum256(ts.Certificate().Raw)
	certName := "sha256-raw:" + hex.EncodeToString(sum[:])
	derpPort := ts.Listener.Addr().(*net.TCPAddr).Port
	r.addr = ts.Listener.Addr().String()
	r.pool = x509.NewCertPool()
	r.pool.AddCert(ts.Certificate())

	stunAddr, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)

	r.region = NetRelayRegion{
		ID:   1,
		Code: "test",
		Relays: []NetRelay{{
			Host:     "127.0.0.1",
			IPv4:     netip.MustParseAddr("127.0.0.1"),
			DERPPort: derpPort,
			STUNPort: stunAddr.Port,
			CertName: certName,
		}},
	}
	return r
}

// packets returns a copy of the packets that the clients sent, as they were sent,
// before any fault was applied. They are in the order of arrival.
func (r *testRelay) packets() []relayPacket {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]relayPacket, len(r.recorded))
	for i, p := range r.recorded {
		out[i] = relayPacket{src: p.src, dst: p.dst, data: bytes.Clone(p.data)}
	}
	return out
}

// clients returns the public keys of the clients that connected, each key once. A
// client's key is also its address at the relay.
func (r *testRelay) clients() [][32]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][32]byte, 0, len(r.keys))
	for k := range r.keys {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// bytesBetween returns the number of packet bytes that the relay passed on to the
// server for the pair src and dst. A packet that a fault dropped counts for nothing.
func (r *testRelay) bytesBetween(src, dst [32]byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.passed[relayPair{src: src, dst: dst}]
}

// setFault sets the function that decides what the relay passes on for each packet.
// The payloads that it returns are passed on in order, in place of the packet: none
// drops the packet, two repeat it, and a changed copy changes it. A nil function
// passes packets on unchanged. The function is called one packet at a time.
func (r *testRelay) setFault(fault func(p relayPacket) [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fault = fault
}

// faults returns the number of packets whose output differed from one unchanged copy.
func (r *testRelay) faults() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.faulted
}

// apply records a packet as the client sent it, and returns the payloads that the
// server gets in its place.
func (r *testRelay) apply(p relayPacket) [][]byte {
	r.mu.Lock()
	r.recorded = append(r.recorded, relayPacket{src: p.src, dst: p.dst, data: bytes.Clone(p.data)})
	fault := r.fault
	r.mu.Unlock()

	outs := [][]byte{p.data}
	if fault != nil {
		r.faultMu.Lock()
		outs = fault(p)
		r.faultMu.Unlock()
	}
	if len(outs) != 1 || !bytes.Equal(outs[0], p.data) {
		r.mu.Lock()
		r.faulted++
		r.mu.Unlock()
	}
	return outs
}

// addClient records the public key of a client.
func (r *testRelay) addClient(key [32]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[key] = true
}

// countPassed adds n bytes to the bytes passed on for the pair src and dst.
func (r *testRelay) countPassed(src, dst [32]byte, n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.passed[relayPair{src: src, dst: dst}] += n
}

// recordingHandler gives the DERP handler a writer whose Hijack wraps the connection in a relayConn.
func recordingHandler(r *testRelay, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h.ServeHTTP(recordingWriter{ResponseWriter: w, relay: r}, req)
	})
}

// recordingWriter is the response writer of the DERP request. Only Hijack changes.
type recordingWriter struct {
	http.ResponseWriter
	relay *testRelay
}

// Hijack takes the connection of the request. The server reads the client frames
// from a relayConn that starts with the bytes that the request had already buffered.
func (w recordingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("test relay: response writer cannot be hijacked")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("test relay: hijack: %w", err)
	}
	rc := &relayConn{Conn: conn, src: brw.Reader, relay: w.relay}
	return rc, bufio.NewReadWriter(bufio.NewReader(rc), brw.Writer), nil
}

// relayConn is the server side of a DERP connection, as the test relay gives it to the
// server. Reads return the frames of the client after the fault function has been
// applied to each packet. Writes, deadlines and Close go straight to the connection.
// It is used by one goroutine at a time for reads, as the server reads from one goroutine.
type relayConn struct {
	net.Conn               // the connection; writes, deadlines and Close go to it
	src      *bufio.Reader // the connection, after the bytes that the request had buffered
	relay    *testRelay
	key      [32]byte // public key of the client, from its client info frame
	queue    []byte   // bytes ready for the server
}

// Read returns bytes of the frames that the client sent, after the relay has applied its fault.
// It returns the error of the connection when no frame is left.
func (c *relayConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.queue) == 0 {
		if err := c.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.queue)
	c.queue = c.queue[n:]
	return n, nil
}

// next reads one frame of the client and queues what the server gets for it.
func (c *relayConn) next() error {
	var hdr [derp.FrameHeaderLen]byte
	if _, err := io.ReadFull(c.src, hdr[:]); err != nil {
		return err
	}
	typ := derp.FrameType(hdr[0])
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n > maxRelayFrame {
		return fmt.Errorf("test relay: frame of %d bytes is above %d", n, maxRelayFrame)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(c.src, payload); err != nil {
		return err
	}
	switch {
	case typ == derp.FrameClientInfo && len(payload) >= 32:
		copy(c.key[:], payload[:32])
		c.relay.addClient(c.key)
	case typ == derp.FrameSendPacket && len(payload) >= 32:
		return c.sendPacket(payload)
	}
	queue, err := appendRelayFrame(c.queue, typ, payload)
	if err != nil {
		return err
	}
	c.queue = queue
	return nil
}

// sendPacket records a send packet frame, applies the fault function, and queues one
// frame for each payload that the fault returns, with the same destination.
func (c *relayConn) sendPacket(payload []byte) error {
	var p relayPacket
	p.src = c.key
	copy(p.dst[:], payload[:32])
	p.data = bytes.Clone(payload[32:])
	for _, data := range c.relay.apply(p) {
		c.relay.countPassed(p.src, p.dst, len(data))
		body := make([]byte, 0, 32+len(data))
		body = append(body, p.dst[:]...)
		body = append(body, data...)
		queue, err := appendRelayFrame(c.queue, derp.FrameSendPacket, body)
		if err != nil {
			return err
		}
		c.queue = queue
	}
	return nil
}

// appendRelayFrame appends a DERP frame with its type, its length and its payload to buf.
// The length is written by derp.WriteFrame, so a new length follows a replaced payload.
func appendRelayFrame(buf []byte, typ derp.FrameType, payload []byte) ([]byte, error) {
	var out bytes.Buffer
	bw := bufio.NewWriter(&out)
	if err := derp.WriteFrame(bw, typ, payload); err != nil {
		return nil, fmt.Errorf("test relay: write frame: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return nil, fmt.Errorf("test relay: write frame: %w", err)
	}
	return append(buf, out.Bytes()...), nil
}

// keyBytes returns the 32 bytes of a public key, which is its address at the relay.
func keyBytes(p key.NodePublic) [32]byte {
	var out [32]byte
	copy(out[:], p.AppendTo(nil))
	return out
}

// dialRaw connects a client with the key priv to the relay, in the order of derphttp:
// TLS, the HTTP upgrade to DERP, then the DERP handshake. It waits until the relay
// answers a ping, so the relay has registered the client before the caller sends
// anything. The connection closes at the end of the test.
func (r *testRelay) dialRaw(t *testing.T, ctx context.Context, priv key.NodePrivate) *derp.Client {
	t.Helper()
	raw, err := loopbackDialer(new(net.Dialer).DialContext)(ctx, "tcp", r.addr)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	conn := tls.Client(raw, &tls.Config{
		RootCAs:    r.pool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	})
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(integrationTimeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatalf("tls handshake with the relay: %v", err)
	}

	brw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+r.addr+"/derp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Upgrade", "DERP")
	req.Header.Set("Connection", "Upgrade")
	if err := req.Write(brw); err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	if err := brw.Flush(); err != nil {
		t.Fatalf("flush upgrade request: %v", err)
	}
	resp, err := http.ReadResponse(brw.Reader, req)
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: status %s; want 101", resp.Status)
	}

	// The logger does nothing: a goroutine of the client may outlive the test.
	client, err := derp.NewClient(priv, conn, brw, func(string, ...any) {})
	if err != nil {
		t.Fatalf("derp handshake: %v", err)
	}
	ping := derp.PingMessage{'p', 'i', 'n', 'g', 0, 0, 0, 1}
	if err := client.SendPing(ping); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	for {
		m, err := client.Recv()
		if err != nil {
			t.Fatalf("wait for the pong of the relay: %v", err)
		}
		if pong, ok := m.(derp.PongMessage); ok && pong == derp.PongMessage(ping) {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return client
}

// receivedPackets reads the packets that c receives, in a goroutine, and sends copies
// of them on the returned channel. Other messages are skipped. The channel closes when
// the connection ends, which happens at the end of the test.
func receivedPackets(c *derp.Client) <-chan derp.ReceivedPacket {
	out := make(chan derp.ReceivedPacket, 64)
	go func() {
		defer close(out)
		for {
			m, err := c.Recv()
			if err != nil {
				return
			}
			if p, ok := m.(derp.ReceivedPacket); ok {
				out <- derp.ReceivedPacket{Source: p.Source, Data: bytes.Clone(p.Data)}
			}
		}
	}()
	return out
}

// TestRecordingRelay checks the relay itself, with two raw clients and no node. A packet
// arrives unchanged, and it is recorded with its source and destination. A fault drops,
// repeats or changes a packet as set, and counts. Both client keys are listed.
func TestRecordingRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	r := startRecordingRelay(t)
	privA, privB := key.NewNode(), key.NewNode()
	a := r.dialRaw(t, ctx, privA)
	b := r.dialRaw(t, ctx, privB)
	pubA, pubB := privA.Public(), privB.Public()
	got := receivedPackets(b)
	next := func() derp.ReceivedPacket {
		select {
		case p, ok := <-got:
			if !ok {
				t.Fatal("the receiver stopped before the packet arrived")
			}
			return p
		case <-ctx.Done():
			t.Fatal("no packet arrived")
		}
		return derp.ReceivedPacket{}
	}
	send := func(data string) {
		if err := a.Send(pubB, []byte(data)); err != nil {
			t.Fatalf("send %q: %v", data, err)
		}
	}

	// Without a fault, a packet arrives unchanged.
	send("hello")
	if p := next(); p.Source != pubA || string(p.Data) != "hello" {
		t.Fatalf("got %q from %v; want hello from a", p.Data, p.Source)
	}

	// The fault drops "drop", repeats "twice" and changes "change". "drop" would come
	// first if it were passed on, so the next packet that arrives proves that it was dropped.
	r.setFault(func(p relayPacket) [][]byte {
		switch string(p.data) {
		case "drop":
			return nil
		case "twice":
			return [][]byte{p.data, p.data}
		case "change":
			return [][]byte{bytes.ToUpper(p.data)}
		}
		return [][]byte{p.data}
	})
	send("drop")
	send("twice")
	send("change")
	send("plain")
	for _, want := range []string{"twice", "twice", "CHANGE", "plain"} {
		if p := next(); string(p.Data) != want {
			t.Fatalf("got %q; want %q", p.Data, want)
		}
	}

	// The recorder holds each packet as the client sent it, in the order of arrival.
	var sent []string
	for _, p := range r.packets() {
		if p.src == keyBytes(pubA) && p.dst == keyBytes(pubB) {
			sent = append(sent, string(p.data))
		}
	}
	if want := []string{"hello", "drop", "twice", "change", "plain"}; !slices.Equal(sent, want) {
		t.Fatalf("recorded %q; want %q", sent, want)
	}
	if n := r.faults(); n != 3 {
		t.Fatalf("faults() = %d; want 3 (drop, repeat, change)", n)
	}
	if n := r.bytesBetween(keyBytes(pubA), keyBytes(pubB)); n != len("hello")+2*len("twice")+len("CHANGE")+len("plain") {
		t.Fatalf("bytesBetween = %d; want the bytes passed on", n)
	}
	if keys := r.clients(); !slices.Contains(keys, keyBytes(pubA)) || !slices.Contains(keys, keyBytes(pubB)) {
		t.Fatalf("clients() = %x; want both keys", keys)
	}
}
