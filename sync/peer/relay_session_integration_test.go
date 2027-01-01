//go:build integration

package peer

// Inputs: the testing.T of each test; a recording test relay (startRecordingRelay in
// relay_integration_test.go) that is the only relay of the nodes; identities that hold
// the session part of the test group (freshIdentity). No device list gives an address,
// so the nodes reach each other only through the relay. Outputs: test results only.
// Calls: connectIdentities, startIntegrationNode, nodeLocal, nodeDeviceOf (node_integration_test.go);
// Node.Dial, Node.Listen, Node.SetDevices, Node.Address and Conn.Device (node.go);
// Identity.NewNetworkKey (identity.go); Dial and Accept through connectConns, sendAll,
// receiveAll, sessionRandomBytes and identityWithKey (session_test.go); relay.dialRaw,
// setFault, faults, bytesBetween, packets, clients and receivedPackets (relay_integration_test.go).
// Nothing here writes to a log, and no test waits with a sleep.
//
// Criteria of KR-043 and the tests that check them:
//   1. 1 MiB arrives unchanged through the relay: TestRelaySessionMiB.
//   2. The relay sees no marker text: TestRelaySeesNoText.
//   3. Changed, repeated or dropped packets give an error, a retry or a delay: TestRelayFaults,
//      TestRelayChangesEverything.
//   4. A key that is neither listed nor invited gets no connection: TestRelayStranger.
//   5. The network key is the address at the relay, new after a key change: TestRelayAddresses.
//   6. A wrong device or group key is refused as on loopback TCP: TestRelayRefusals.
//   7. The test dialler refuses every address but loopback: TestLoopbackDialer, TestLoopbackRelays
//      and TestNodeRefusesOtherRelay (other files).
// TestRelayPacketLimit checks finding B-09 of doc/PEER_NETWORK_SPEC.md.

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/types/key"
)

const (
	// relayMiB is the size of the bulk transfer of criterion 1.
	relayMiB = 1 << 20
	// faultBytes is the size of the transfer of criterion 3.
	faultBytes = 256 << 10
	// wireGuardData is the first byte of a WireGuard transport data message. Such a
	// message carries the TCP bytes of a session through the relay.
	wireGuardData = 4
)

// relayMarker is the text that criterion 2 keeps away from the relay. It has more than 32 distinct bytes.
var relayMarker = []byte("krypton KR-043 marker: the relay must not see this text")

// acceptResult is the outcome of one Accept.
type acceptResult struct {
	conn net.Conn
	err  error
}

// recvResult is the outcome of one Receive.
type recvResult struct {
	data []byte
	err  error
}

// transferResult is the outcome of one transfer: the SHA-256 of the bytes received, or an error.
type transferResult struct {
	sum []byte
	err error
}

// relayListener listens on port of n. The listener closes at the end of the test.
func relayListener(t *testing.T, n *Node, port uint16) net.Listener {
	t.Helper()
	ln, err := n.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// acceptAll accepts the connections of ln one after the other and sends each on the
// returned channel. The channel closes when ln closes. A connection that the listener
// does not admit never reaches the channel.
func acceptAll(ln net.Listener) <-chan net.Conn {
	out := make(chan net.Conn, 8)
	go func() {
		defer close(out)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			out <- c
		}
	}()
	return out
}

// relayConns dials SessionPort of b from node a, through the relay, and returns the
// connection of the dialler and the connection that the listener ln of b accepts. Dial
// and Accept run at the same time, because the listener may return a connection only
// when data arrives. Each wait is bounded by networkLimit.
func relayConns(t *testing.T, a *Node, ln net.Listener, b *Node) (net.Conn, net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), networkLimit)
	defer cancel()
	accepting := async(func() acceptResult {
		c, err := ln.Accept()
		return acceptResult{conn: c, err: err}
	})
	dconn, err := a.Dial(ctx, b.id, SessionPort)
	if err != nil {
		t.Fatalf("dial through the relay: %v", err)
	}
	got := within(t, accepting, networkLimit)
	if got.err != nil {
		_ = dconn.Close()
		t.Fatalf("accept through the relay: %v", got.err)
	}
	return dconn, got.conn
}

// relaySession opens a session from a to b through the relay, over the listener ln of b.
// Both identities hold the session part of the test group, and the sessions close at the
// end of the test.
func relaySession(t *testing.T, ctx context.Context, a *Node, ln net.Listener, b *Node, ida, idb *Identity) (*Session, *Session) {
	t.Helper()
	dconn, lconn := relayConns(t, a, ln, b)
	c := connectConns(ctx, dconn, lconn, ida, idb, idb.DeviceID(), []DeviceID{ida.DeviceID()})
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("session through the relay: dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	t.Cleanup(func() { closeSessions(c) })
	return c.dialer, c.listener
}

// startRelayPair starts two nodes of two new identities that hold the session part, lists
// each other without addresses, and listens on SessionPort of the second node.
func startRelayPair(t *testing.T, relay *testRelay) (a, b *Node, ida, idb *Identity, ln net.Listener) {
	t.Helper()
	ida, idb = freshIdentity(t), freshIdentity(t)
	a, b = connectIdentities(t, []NetRelayRegion{relay.region}, false, &syncBuffer{}, ida, idb)
	ln = relayListener(t, b, SessionPort)
	return a, b, ida, idb, ln
}

// netKeyOf returns the network public key of id. It is the address of the node at the relay.
func netKeyOf(id *Identity) [32]byte {
	var k [32]byte
	copy(k[:], id.PublicKey(KeyNetwork))
	return k
}

// relayKey returns a 32-byte network key as the key type of the DERP client.
func relayKey(k [32]byte) key.NodePublic {
	return key.NodePublicFromRaw32(mem.B(k[:]))
}

// hasPacket reports whether the relay has recorded a packet from src to dst.
func hasPacket(r *testRelay, src, dst [32]byte) bool {
	for _, p := range r.packets() {
		if p.src == src && p.dst == dst {
			return true
		}
	}
	return false
}

// hasClient reports whether a client with the key has connected to the relay.
func hasClient(r *testRelay, k [32]byte) bool {
	return slices.Contains(r.clients(), k)
}

// transfer sends data from one session to the other, and returns the SHA-256 of the bytes
// that arrive. The send runs in its own goroutine; it ends when the session ends.
func transfer(from, to *Session, data []byte) transferResult {
	go func() { _ = sendAll(from, data) }()
	sum, err := receiveAll(to, len(data))
	return transferResult{sum: sum, err: err}
}

// checkTransfer fails the test unless the transfer had no error and the bytes that arrived
// have the SHA-256 of data.
func checkTransfer(t *testing.T, what string, got transferResult, data []byte) {
	t.Helper()
	if got.err != nil {
		t.Fatalf("%s: %v", what, got.err)
	}
	if !bytes.Equal(got.sum, sha256Of(data)) {
		t.Fatalf("%s: the bytes that arrived differ from the bytes sent", what)
	}
}

// everyNth returns a fault function for setFault. It applies mutate to every nth WireGuard
// data packet and passes every other packet on unchanged. The count is deterministic, so the
// test does not depend on chance. setFault calls the function one packet at a time.
func everyNth(n int, mutate func([]byte) [][]byte) func(relayPacket) [][]byte {
	count := 0
	return func(p relayPacket) [][]byte {
		if len(p.data) == 0 || p.data[0] != wireGuardData {
			return [][]byte{p.data}
		}
		count++
		if count%n != 0 {
			return [][]byte{p.data}
		}
		return mutate(p.data)
	}
}

// TestRelaySessionMiB checks criterion 1: a session through the relay carries 1 MiB in each
// direction, unchanged. Each direction must carry at least 1 MiB at the relay, so the bytes
// took the relay and not another path.
func TestRelaySessionMiB(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	a, b, ida, idb, ln := startRelayPair(t, relay)
	dialer, listener := relaySession(t, t.Context(), a, ln, b, ida, idb)
	forwardData := sessionRandomBytes(t, relayMiB)
	backData := sessionRandomBytes(t, relayMiB)

	forward := async(func() transferResult { return transfer(dialer, listener, forwardData) })
	backward := async(func() transferResult { return transfer(listener, dialer, backData) })
	checkTransfer(t, "dialler to listener", within(t, forward, integrationTimeout), forwardData)
	checkTransfer(t, "listener to dialler", within(t, backward, integrationTimeout), backData)

	ka, kb := netKeyOf(ida), netKeyOf(idb)
	if n := relay.bytesBetween(ka, kb); n < relayMiB {
		t.Fatalf("the relay passed %d bytes from the dialler; want at least %d", n, relayMiB)
	}
	if n := relay.bytesBetween(kb, ka); n < relayMiB {
		t.Fatalf("the relay passed %d bytes to the dialler; want at least %d", n, relayMiB)
	}
}

// TestRelaySeesNoText checks criterion 2. The marker is sent several times in both directions
// and arrives each time. The relay must carry the marker's session bytes itself: in each direction,
// the WireGuard data packets recorded during the marker loop must hold at least 3*len(relayMarker)
// bytes. No recorded packet holds the marker, and the packets of each direction, joined in order,
// do not hold it either. A control shows that the recorder does find the marker when a raw client
// sends it in the clear.
func TestRelaySeesNoText(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	a, b, ida, idb, ln := startRelayPair(t, relay)
	dialer, listener := relaySession(t, t.Context(), a, ln, b, ida, idb)
	directions := []struct{ from, to *Session }{{dialer, listener}, {listener, dialer}}
	before := len(relay.packets())
	for range 3 {
		for _, d := range directions {
			got := within(t, async(func() transferResult { return transfer(d.from, d.to, relayMarker) }), networkLimit)
			checkTransfer(t, "marker", got, relayMarker)
		}
	}

	ka, kb := netKeyOf(ida), netKeyOf(idb)
	packets := relay.packets()
	during := packets[before:]
	for _, p := range packets {
		if bytes.Contains(p.data, relayMarker) {
			t.Fatal("the relay recorded the marker text in one packet")
		}
	}
	for _, pair := range [][2][32]byte{{ka, kb}, {kb, ka}} {
		var sessionBytes int
		for _, p := range during {
			if p.src == pair[0] && p.dst == pair[1] && len(p.data) > 0 && p.data[0] == wireGuardData {
				sessionBytes += len(p.data)
			}
		}
		if sessionBytes < 3*len(relayMarker) {
			t.Fatalf("the relay carried %d session bytes in one direction during the marker loop; want at least %d",
				sessionBytes, 3*len(relayMarker))
		}
		var joined []byte
		for _, p := range packets {
			if p.src == pair[0] && p.dst == pair[1] {
				joined = append(joined, p.data...)
			}
		}
		if bytes.Contains(joined, relayMarker) {
			t.Fatal("the marker text appears in the packets of one direction")
		}
	}

	// Control: a raw client sends the marker in the clear, and the recorder finds it.
	ctx := t.Context()
	privA, privB := key.NewNode(), key.NewNode()
	ra := relay.dialRaw(t, ctx, privA)
	rb := relay.dialRaw(t, ctx, privB)
	if err := ra.Send(privB.Public(), relayMarker); err != nil {
		t.Fatalf("control: send: %v", err)
	}
	got := within(t, receivedPackets(rb), networkLimit)
	if !bytes.Equal(got.Data, relayMarker) {
		t.Fatal("control: the receiver did not get the marker")
	}
	found := false
	for _, p := range relay.packets() {
		if p.src == keyBytes(privA.Public()) && bytes.Contains(p.data, relayMarker) {
			found = true
		}
	}
	if !found {
		t.Fatal("control: the recorder did not find the marker sent in the clear")
	}
}

// TestRelayFaults checks criterion 3 for each kind of fault: the relay changes one bit of every
// 20th WireGuard data packet, repeats it, or drops it. The transfer must still arrive unchanged,
// and the relay must have made at least one fault.
func TestRelayFaults(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	a, b, ida, idb, ln := startRelayPair(t, relay)
	cases := []struct {
		name   string
		mutate func([]byte) [][]byte
	}{
		{"change", func(p []byte) [][]byte {
			c := bytes.Clone(p)
			c[len(c)-1] ^= 0x01 // the last byte is in the authentication tag
			return [][]byte{c}
		}},
		{"repeat", func(p []byte) [][]byte { return [][]byte{p, p} }},
		{"drop", func([]byte) [][]byte { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialer, listener := relaySession(t, t.Context(), a, ln, b, ida, idb)
			before := relay.faults()
			relay.setFault(everyNth(20, tc.mutate))
			t.Cleanup(func() { relay.setFault(nil) })
			data := sessionRandomBytes(t, faultBytes)
			got := within(t, async(func() transferResult { return transfer(dialer, listener, data) }), integrationTimeout)
			checkTransfer(t, "transfer through a faulty relay", got, data)
			if relay.faults() <= before {
				t.Fatal("the relay made no fault; the test would prove nothing")
			}
		})
	}
}

// TestRelayChangesEverything changes every WireGuard data packet in both directions. After
// several changes, no receiver has data, and cancelling the session ends both sides with an error.
func TestRelayChangesEverything(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	a, b, ida, idb, ln := startRelayPair(t, relay)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dialer, listener := relaySession(t, ctx, a, ln, b, ida, idb)

	relay.setFault(everyNth(1, func(p []byte) [][]byte {
		c := bytes.Clone(p)
		c[len(c)-1] ^= 0x01
		return [][]byte{c}
	}))
	t.Cleanup(func() { relay.setFault(nil) })

	data := sessionRandomBytes(t, 4<<10)
	_ = async(func() error { return sendAll(dialer, data) })
	dialRecv := async(func() recvResult {
		d, err := dialer.Receive()
		return recvResult{data: d, err: err}
	})
	listenRecv := async(func() recvResult {
		d, err := listener.Receive()
		return recvResult{data: d, err: err}
	})
	waitUntil(t, "the relay changed several packets", func() bool { return relay.faults() >= 5 })
	select {
	case r := <-listenRecv:
		t.Fatalf("the listener got %d bytes from a changed stream (error %v)", len(r.data), r.err)
	case r := <-dialRecv:
		t.Fatalf("the dialler got %d bytes from a changed stream (error %v)", len(r.data), r.err)
	default:
	}

	cancel()
	for _, r := range []<-chan recvResult{listenRecv, dialRecv} {
		got := within(t, r, networkLimit)
		if got.err == nil {
			t.Fatal("a receiver ended without an error after the cancel")
		}
		if got.data != nil {
			t.Fatal("a receiver got data from a changed stream")
		}
	}
}

// TestRelayStranger checks criterion 4. Node X lists B, but neither A nor B lists X. X dials B,
// and a raw client with a random key sends packets to B. The relay records both. X gets no
// connection, and B hands its listener no connection from X. A, which B lists, gets the only
// connection. Then B lists X with AccessJoining: X reaches the joining port and not the session port.
func TestRelayStranger(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	regions := []NetRelayRegion{relay.region}
	logs := &syncBuffer{}
	ida, idb, idx := freshIdentity(t), freshIdentity(t), freshIdentity(t)
	a, b := connectIdentities(t, regions, false, logs, ida, idb)
	x := startIntegrationNode(t, idx, regions, logs)
	la, lb, lx := nodeLocal(t, a), nodeLocal(t, b), nodeLocal(t, x)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()

	// X lists B. Neither A nor B lists X.
	if err := x.SetDevices(ctx, []NetDevice{nodeDeviceOf(idb, lb, false)}); err != nil {
		t.Fatal(err)
	}
	conns := acceptAll(relayListener(t, b, SessionPort))

	// X dials B with a short deadline. A raw client sends two packets that start like
	// WireGuard messages to B.
	xDial := async(func() error {
		dctx, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		c, err := x.Dial(dctx, idb.DeviceID(), SessionPort)
		if err != nil {
			return err
		}
		_ = c.Close()
		return nil
	})
	privRaw := key.NewNode()
	raw := relay.dialRaw(t, ctx, privRaw)
	bKey, xKey, rawKey := netKeyOf(idb), netKeyOf(idx), keyBytes(privRaw.Public())
	for _, p := range [][]byte{{1, 0, 0, 0, 0, 0, 0, 0}, {4, 0, 0, 0, 0, 0, 0, 0}} {
		if err := raw.Send(relayKey(bKey), p); err != nil {
			t.Fatalf("raw client: send: %v", err)
		}
	}
	waitUntil(t, "the relay recorded packets from X and from the raw client to B", func() bool {
		return hasPacket(relay, xKey, bKey) && hasPacket(relay, rawKey, bKey)
	})
	if err := within(t, xDial, integrationTimeout); err == nil {
		t.Fatal("X got a connection to B, which does not list X")
	}
	select {
	case <-conns:
		t.Fatal("B handed its listener a connection from a stranger")
	default:
	}

	// Control: A, which B lists, gets the only connection of the listener.
	aConn, err := a.Dial(ctx, b.id, SessionPort)
	if err != nil {
		t.Fatalf("control: dial from A: %v", err)
	}
	t.Cleanup(func() { _ = aConn.Close() })
	accepted := within(t, conns, integrationTimeout)
	if accepted == nil {
		t.Fatal("control: the listener of B closed")
	}
	t.Cleanup(func() { _ = accepted.Close() })
	if c, ok := accepted.(*Conn); !ok || c.Device() != ida.DeviceID() {
		t.Fatal("the first connection of B is not from A")
	}
	if err := exchangeHello(aConn, accepted); err != nil {
		t.Fatalf("control: %v", err)
	}
	select {
	case <-conns:
		t.Fatal("B handed its listener a second connection")
	default:
	}

	// B lists X with AccessJoining. X reaches the joining port, and not the session port.
	joining := nodeDeviceOf(idx, lx, false)
	joining.Access = AccessJoining
	if err := b.SetDevices(ctx, []NetDevice{nodeDeviceOf(ida, la, false), joining}); err != nil {
		t.Fatal(err)
	}
	joined := acceptAll(relayListener(t, b, JoinPort))
	xJoin, err := x.Dial(ctx, idb.DeviceID(), JoinPort)
	if err != nil {
		t.Fatalf("joining device: dial the joining port: %v", err)
	}
	t.Cleanup(func() { _ = xJoin.Close() })
	joinedConn := within(t, joined, integrationTimeout)
	if joinedConn == nil {
		t.Fatal("joining device: the joining port of B closed")
	}
	t.Cleanup(func() { _ = joinedConn.Close() })
	if c, ok := joinedConn.(*Conn); !ok || c.Device() != idx.DeviceID() {
		t.Fatal("the joining connection is not from X")
	}
	if err := exchangeHello(xJoin, joinedConn); err != nil {
		t.Fatalf("joining device: %v", err)
	}
	expectRefused(t, x, idb.DeviceID(), SessionPort, 5*time.Second)
	select {
	case <-conns:
		t.Fatal("B handed its session listener a connection from a joining device")
	default:
	}
}

// exchangeHello writes "hello" on from and checks that to reads it.
func exchangeHello(from, to net.Conn) error {
	deadline := time.Now().Add(networkLimit)
	_ = from.SetDeadline(deadline)
	_ = to.SetDeadline(deadline)
	if _, err := from.Write([]byte("hello")); err != nil {
		return err
	}
	buf := make([]byte, len("hello"))
	if _, err := io.ReadFull(to, buf); err != nil {
		return err
	}
	if string(buf) != "hello" {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// TestRelayAddresses checks criterion 5. The key that each node shows at the relay is its network
// key. It differs from the device identifier, and the two groups have different keys and
// addresses. After NewNetworkKey gives the device a new key number, the new node has a new key and
// address while the old node still runs.
func TestRelayAddresses(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	regions := []NetRelayRegion{relay.region}
	logs := &syncBuffer{}
	group1, group2 := freshIdentity(t), freshIdentity(t)
	n1 := startIntegrationNode(t, group1, regions, logs)
	n2 := startIntegrationNode(t, group2, regions, logs)
	k1, k2 := netKeyOf(group1), netKeyOf(group2)
	waitUntil(t, "the relay sees both nodes", func() bool { return hasClient(relay, k1) && hasClient(relay, k2) })

	if k1 == k2 {
		t.Fatal("the two groups share a network key")
	}
	if n1.Address() == n2.Address() {
		t.Fatalf("the two groups share the tunnel address %v", n1.Address())
	}
	for _, id := range []*Identity{group1, group2} {
		if netKeyOf(id) == [32]byte(id.DeviceID()) {
			t.Fatal("the network key of a device is its device identifier")
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	renewed, err := group1.NewNetworkKey(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	n3 := startIntegrationNode(t, renewed, regions, logs)
	k3 := netKeyOf(renewed)
	waitUntil(t, "the relay sees the new key", func() bool { return hasClient(relay, k3) })
	if k3 == k1 {
		t.Fatal("the new network key equals the old one")
	}
	if k3 == [32]byte(group1.DeviceID()) {
		t.Fatal("the new network key is the device identifier")
	}
	if n3.Address() == n1.Address() || n3.Address() == n2.Address() {
		t.Fatalf("the new key has the tunnel address %v of another node", n3.Address())
	}
	want := [][32]byte{k1, k2, k3}
	if n := len(relay.clients()); n != len(want) {
		t.Fatalf("the relay sees %d clients; want the three nodes", n)
	}
	for _, k := range want {
		if !hasClient(relay, k) {
			t.Fatal("the relay does not see the network key of a node")
		}
	}
}

// refusalCase is one row of TestRelayRefusals. A code of zero means that the listener's error
// is not checked, only that it exists.
type refusalCase struct {
	name       string
	dial       *Identity // the identity of the dialler's session
	listen     *Identity // the identity of the listener's session
	expected   DeviceID  // the identifier that the dialler expects
	accepted   []DeviceID
	dialCode   Code
	listenCode Code
}

// TestRelayRefusals checks criterion 6. The same table runs over loopback TCP and over the
// relay, and each row gives the same codes on both. No side gets a session in any row.
func TestRelayRefusals(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	a, b, ida, idb, ln := startRelayPair(t, relay)
	other := freshIdentity(t)
	otherPart := identityWithKey(t, 1, pattern(0x55, sessionPartLength))
	otherNumber := identityWithKey(t, 2, testSessionPart())
	cases := []refusalCase{
		{
			name: "wrong expected device", dial: ida, listen: idb,
			expected: DeviceID{0xee}, accepted: []DeviceID{ida.DeviceID()},
			dialCode: CodeWrongDeviceKey,
		},
		{
			name: "dialler not accepted", dial: ida, listen: idb,
			expected: idb.DeviceID(), accepted: []DeviceID{other.DeviceID()},
			dialCode: CodeHandshakeFailed, listenCode: CodeWrongDeviceKey,
		},
		{
			name: "other session part", dial: ida, listen: otherPart,
			expected: otherPart.DeviceID(), accepted: []DeviceID{ida.DeviceID()},
			dialCode: CodeWrongGroupKey, listenCode: CodeWrongGroupKey,
		},
		{
			name: "other key number", dial: ida, listen: otherNumber,
			expected: otherNumber.DeviceID(), accepted: []DeviceID{ida.DeviceID()},
			dialCode: CodeWrongGroupKey, listenCode: CodeWrongGroupKey,
		},
	}
	transports := []struct {
		name  string
		conns func(t *testing.T) (net.Conn, net.Conn)
	}{
		{name: "loopback TCP", conns: tcpConns},
		{name: "relay", conns: func(t *testing.T) (net.Conn, net.Conn) { return relayConns(t, a, ln, b) }},
	}
	for _, tr := range transports {
		for _, tc := range cases {
			t.Run(tr.name+"/"+tc.name, func(t *testing.T) {
				dconn, lconn := tr.conns(t)
				c := connectConns(t.Context(), dconn, lconn, tc.dial, tc.listen, tc.expected, tc.accepted)
				t.Cleanup(func() { closeSessions(c) })
				checkCode(t, c.dialErr, tc.dialCode)
				if tc.listenCode != "" {
					checkCode(t, c.acceptErr, tc.listenCode)
				} else if c.acceptErr == nil {
					t.Error("the listener got no error")
				}
				if c.dialer != nil || c.listener != nil {
					t.Error("a side got a session where the local tests give none")
				}
			})
		}
	}
}

// TestRelayPacketLimit checks finding B-09 of doc/PEER_NETWORK_SPEC.md at the library level. A
// packet of derp.MaxPacketSize (65,536 bytes) passes unchanged, and one byte more is refused by
// Send before anything is sent. This is the limit of the library's client and server. It is not
// a limit of the public relays, which the tests do not reach.
func TestRelayPacketLimit(t *testing.T) {
	parallelTest(t)
	relay := startRecordingRelay(t)
	ctx := t.Context()
	privA, privB := key.NewNode(), key.NewNode()
	a := relay.dialRaw(t, ctx, privA)
	b := relay.dialRaw(t, ctx, privB)
	got := receivedPackets(b)

	big := sessionRandomBytes(t, derp.MaxPacketSize)
	if err := a.Send(privB.Public(), big); err != nil {
		t.Fatalf("send of %d bytes: %v", len(big), err)
	}
	p := within(t, got, networkLimit)
	if p.Source != privA.Public() || !bytes.Equal(p.Data, big) {
		t.Fatalf("the packet of %d bytes did not arrive unchanged", len(big))
	}

	tooBig := make([]byte, derp.MaxPacketSize+1)
	if err := a.Send(privB.Public(), tooBig); err == nil {
		t.Fatalf("Send accepted a packet of %d bytes", len(tooBig))
	}
	// The refused packet was not sent: the next packet to arrive is the small one.
	if err := a.Send(privB.Public(), []byte("after")); err != nil {
		t.Fatalf("send after the refusal: %v", err)
	}
	if next := within(t, got, networkLimit); string(next.Data) != "after" {
		t.Fatalf("after the refusal the receiver got %d bytes; want the small packet", len(next.Data))
	}
}
