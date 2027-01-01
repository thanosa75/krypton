//go:build integration

package peer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// deviceIdentity returns the identity of a new device of a group, with its own store.
// Each identity makes its own network key pair (N-01).
func deviceIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := Create(t.Context(), newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// startLoopbackNode starts a node like StartNode, for the tests that run in this process.
// The relays of cfg.Relays, or the usable relays of cfg.Regions when it is given, must be
// literal loopback addresses (checkLoopbackRelays), which is checked before the node
// starts. Relays that Regions adds later are not checked. The engine dials through
// loopbackDialer, so a connection that goes through the dialler reaches only loopback.
// The start is bounded (startWithin).
func startLoopbackNode(ctx context.Context, cfg NodeConfig) (*Node, error) {
	relays := cfg.Relays
	if cfg.Regions != nil {
		relays = cfg.Regions.Relays()
	}
	if err := checkLoopbackRelays(relays); err != nil {
		return nil, err
	}
	return startWithin(ctx, func(ctx context.Context) (*Node, error) {
		return startNode(ctx, cfg, func(ec engineConfig) (engine, error) {
			ec.policy.mu.Lock()
			prev := ec.policy.dialer
			if prev == nil {
				prev = (&net.Dialer{}).DialContext
			}
			ec.policy.dialer = loopbackDialer(prev)
			ec.policy.mu.Unlock()
			return newTsnetEngine(ec)
		})
	})
}

// startWithin runs start, which starts a node with ctx, and returns its result. When the
// start does not return within integrationTimeout, it returns an error, so that a test
// fails in the time of its deadline and does not wait for the package timeout. ctx stays
// the caller's: a node that starts late still stops when ctx ends, as startNode does.
func startWithin(ctx context.Context, start func(context.Context) (*Node, error)) (*Node, error) {
	type result struct {
		n   *Node
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := start(ctx)
		done <- result{n, err}
	}()
	timer := time.NewTimer(integrationTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.n, r.err
	case <-timer.C:
		return nil, fmt.Errorf("node did not start within %v", integrationTimeout)
	}
}

// startNodeIn starts a node of the identity in the folder dir, with the relays and the
// log of the test. The node stops at the end of the test.
func startNodeIn(t *testing.T, dir string, id *Identity, relays []NetRelayRegion, logs *syncBuffer) *Node {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := startLoopbackNode(ctx, NodeConfig{
		Identity: id,
		Dir:      dir,
		Relays:   relays,
		Logger:   logger,
		Settings: DefaultSettings(),
	})
	if err != nil {
		t.Fatalf("start node: %v\n%s", err, relayDiagnostics(logs.String()))
	}
	t.Cleanup(func() { _ = n.Close() })
	logOnFailure(t, n, logs)
	return n
}

// logOnFailure logs the state of each relay region and the debug log of the node when the
// test has failed, so that a wait after the start shows what the relay gate did. Call it
// after the cleanup that closes the node is registered, because cleanups run in reverse order.
func logOnFailure(t *testing.T, n *Node, logs *syncBuffer) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			states, _ := n.RelayStates()
			t.Logf("relay states: %+v\n%s", states, relayDiagnostics(logs.String()))
		}
	})
}

// relayDiagnostics returns the lines of the relay gate and the end of the log. The gate
// lines are given apart, because the end of the log can leave out the early ones.
func relayDiagnostics(log string) string {
	var gate []string
	for line := range strings.Lines(log) {
		if strings.Contains(line, "relay gate") {
			gate = append(gate, line)
		}
	}
	return "relay gate lines:\n" + logTail(strings.Join(gate, ""), 8<<10) +
		"last log lines:\n" + logTail(log, 8<<10)
}

// logTail returns the last n bytes of s, starting at a line break, for a failure message.
func logTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// startIntegrationNode starts a node of the identity in a new folder.
func startIntegrationNode(t *testing.T, id *Identity, relays []NetRelayRegion, logs *syncBuffer) *Node {
	t.Helper()
	return startNodeIn(t, t.TempDir(), id, relays, logs)
}

// nodeLocal waits until the node reports its discovery key and its home region.
func nodeLocal(t *testing.T, n *Node) Local {
	t.Helper()
	deadline := time.NewTimer(integrationTimeout)
	defer deadline.Stop()
	for {
		l, changed := n.Local()
		if l.DiscoveryKey != ([32]byte{}) && l.Region != 0 {
			return l
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatalf("node did not report its discovery key and region; last report %+v", l)
		}
	}
}

// nodeDeviceOf returns the record of the device of id as the other nodes need it, as a
// member. Addresses are included only when withAddresses is set; without them the
// peers reach the device through the relay.
func nodeDeviceOf(id *Identity, l Local, withAddresses bool) NetDevice {
	var netKey [32]byte
	copy(netKey[:], id.PublicKey(KeyNetwork))
	d := NetDevice{
		ID:           id.DeviceID(),
		NetworkKey:   netKey,
		DiscoveryKey: l.DiscoveryKey,
		Region:       l.Region,
		Access:       AccessMember,
	}
	if withAddresses {
		d.Addresses = l.Addresses
	}
	return d
}

// connectPair starts two nodes of one group, gives each the other device, and returns
// the nodes with their identities. The lists hold the addresses only when withAddresses is set.
func connectPair(t *testing.T, relays []NetRelayRegion, withAddresses bool, logs *syncBuffer) (a, b *Node, ida, idb *Identity) {
	t.Helper()
	ida, idb = deviceIdentity(t), deviceIdentity(t)
	a, b = connectIdentities(t, relays, withAddresses, logs, ida, idb)
	return a, b, ida, idb
}

// connectIdentities starts a node for each of the two identities, gives each node the
// other device, and returns the nodes. The lists hold the addresses only when withAddresses is set.
func connectIdentities(t *testing.T, relays []NetRelayRegion, withAddresses bool, logs *syncBuffer, ida, idb *Identity) (a, b *Node) {
	t.Helper()
	a = startIntegrationNode(t, ida, relays, logs)
	b = startIntegrationNode(t, idb, relays, logs)
	la, lb := nodeLocal(t, a), nodeLocal(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := a.SetDevices(ctx, []NetDevice{nodeDeviceOf(idb, lb, withAddresses)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(ctx, []NetDevice{nodeDeviceOf(ida, la, withAddresses)}); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// serve listens on the port of n and gives each accepted connection to handle, in its
// own goroutine. The listener closes at the end of the test.
func serve(t *testing.T, n *Node, port uint16, handle func(net.Conn)) {
	t.Helper()
	ln, err := n.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
}

// answerPing reads "ping" and answers "pong". Any other first message gets no answer.
// After the answer it waits for the peer to close, and only then closes its own side.
// Closing first would end a recovery session at once, and the node would drop the
// device before the answer has left (see Conn.Close). The deadline bounds the wait.
func answerPing(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(integrationTimeout))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		return
	}
	_, _ = c.Write([]byte("pong"))
	_, _ = io.Copy(io.Discard, c)
}

// pingPong dials the port of the device to from from, sends "ping" and expects "pong".
func pingPong(t *testing.T, from *Node, to DeviceID, port uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	conn, err := from.Dial(ctx, to, port)
	if err != nil {
		t.Fatalf("dial port %d: %v", port, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(integrationTimeout))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("reply %q, want pong", reply)
	}
}

// expectRefused checks that a connection from from to the port of to carries no data.
// The dial may fail, or the connection may end at once with an error that is not a
// timeout. wait bounds the dial and the reads.
func expectRefused(t *testing.T, from *Node, to DeviceID, port uint16, wait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	conn, err := from.Dial(ctx, to, port)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(wait))
	_, _ = conn.Write([]byte("ping"))
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	switch {
	case err == nil:
		t.Fatalf("the device was served on port %d: got %q", port, reply)
	case errors.Is(err, os.ErrDeadlineExceeded):
		t.Fatalf("the connection to port %d hangs; it should end", port)
	}
}

// expectEnded checks that the connection ends before deadline: Read and Write fail
// with an error that is not a timeout.
func expectEnded(t *testing.T, c net.Conn, deadline time.Time) {
	t.Helper()
	_ = c.SetReadDeadline(deadline)
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v; want the connection to end before %v", err, deadline)
	}
	_ = c.SetWriteDeadline(deadline)
	for range 1000 {
		if _, err := c.Write([]byte("x")); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("write still works before %v", deadline)
			}
			return
		}
	}
	t.Fatal("writes still succeed after 1000 bytes; the connection did not end")
}

// expectReadEnds checks that a read of c ends before deadline, and not by the deadline.
func expectReadEnds(t *testing.T, c net.Conn, deadline time.Time) {
	t.Helper()
	_ = c.SetReadDeadline(deadline)
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v; want the connection to end before %v", err, deadline)
	}
}

// waitUntil polls cond until it holds. It fails the test when integrationTimeout passes first.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	timer := time.NewTimer(integrationTimeout)
	defer timer.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if cond() {
			return
		}
		select {
		case <-timer.C:
			t.Fatalf("%s did not happen within %v", what, integrationTimeout)
		case <-tick.C:
		}
	}
}

// testLimit is the longest that one integration test may take, its cleanups included.
// It is far above the slowest test and far below the 10 minutes that go test allows the
// whole package, so that a test that hangs is named.
const testLimit = 3 * time.Minute

// limitTest ends the test run with the stacks of all goroutines and the name of the test
// when the test does not end within testLimit. Many waits in these tests have no bound of
// their own, so the run ends and does not only fail the test.
func limitTest(t *testing.T) {
	t.Helper()
	name := t.Name()
	watchdog := time.AfterFunc(testLimit, func() {
		buf := make([]byte, 16<<20)
		_, _ = os.Stderr.Write(buf[:runtime.Stack(buf, true)])
		panic(name + " did not end within " + testLimit.String())
	})
	// The first cleanup runs last, so the limit covers the other cleanups.
	t.Cleanup(func() { watchdog.Stop() })
}

// parallelTest runs the test in parallel with the others and then limits its time, so
// that the wait for a free slot does not count. It is for a test with its own relays and
// nodes: one after another, the integration tests came near the time limit of go test.
func parallelTest(t *testing.T) {
	t.Helper()
	t.Parallel()
	limitTest(t)
}

// TestNodesConnect runs two nodes of one group through the test relay, with their
// addresses in the lists, and sends data both ways on the session port. A member
// reaches only the session port, so the join port refuses it.
func TestNodesConnect(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	a, b, _, _ := connectPair(t, relays, true, logs)
	serve(t, a, SessionPort, answerPing)
	serve(t, b, SessionPort, answerPing)
	serve(t, b, JoinPort, answerPing)
	pingPong(t, a, b.id, SessionPort)
	pingPong(t, b, a.id, SessionPort)
	expectRefused(t, a, b.id, JoinPort, 5*time.Second)
}

// TestNodesConnectThroughRelay runs the same check with the addresses left out of the
// lists, so that the devices can reach each other only through the relay.
func TestNodesConnectThroughRelay(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	a, b, _, _ := connectPair(t, relays, false, logs)
	serve(t, a, SessionPort, answerPing)
	serve(t, b, SessionPort, answerPing)
	pingPong(t, a, b.id, SessionPort)
	pingPong(t, b, a.id, SessionPort)
}

// TestTwoGroupsAreSeparate checks two groups on one device. The device holds one
// identity per group, with its own store, network key and folder. A device of group 2
// that holds the record of the node of group 1 cannot connect to it.
func TestTwoGroupsAreSeparate(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	group1 := deviceIdentity(t) // the device in group 1
	group2 := deviceIdentity(t) // the same device in group 2
	member := deviceIdentity(t) // another device of group 1
	outsider := deviceIdentity(t)
	shared := t.TempDir()
	n1 := startNodeIn(t, shared, group1, relays, logs)
	n2 := startNodeIn(t, shared, group2, relays, logs)
	nm := startIntegrationNode(t, member, relays, logs)
	nx := startIntegrationNode(t, outsider, relays, logs)
	l1, l2 := nodeLocal(t, n1), nodeLocal(t, n2)
	lm, lx := nodeLocal(t, nm), nodeLocal(t, nx)

	k1, k2 := group1.PublicKey(KeyNetwork), group2.PublicKey(KeyNetwork)
	if bytes.Equal(k1, k2) {
		t.Fatal("the two groups share a network key")
	}
	if n1.Address() == n2.Address() {
		t.Fatalf("the two groups share the tunnel address %v", n1.Address())
	}
	// Each group has its own folder, named by its own key (N-01).
	want := map[string]bool{
		nodeDirPrefix + hex.EncodeToString(k1[:nodeDirKeyBytes]): true,
		nodeDirPrefix + hex.EncodeToString(k2[:nodeDirKeyBytes]): true,
	}
	entries, err := os.ReadDir(shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Fatalf("the shared folder holds %d entries, want %d node folders", len(entries), len(want))
	}
	for _, e := range entries {
		if !e.IsDir() || !want[e.Name()] {
			t.Fatalf("unexpected entry %q in the shared folder", e.Name())
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := n1.SetDevices(ctx, []NetDevice{nodeDeviceOf(member, lm, true)}); err != nil {
		t.Fatal(err)
	}
	if err := nm.SetDevices(ctx, []NetDevice{nodeDeviceOf(group1, l1, true)}); err != nil {
		t.Fatal(err)
	}
	if err := n2.SetDevices(ctx, []NetDevice{nodeDeviceOf(outsider, lx, true)}); err != nil {
		t.Fatal(err)
	}
	// The outsider holds the record of its own group and the record of the node of group 1.
	if err := nx.SetDevices(ctx, []NetDevice{nodeDeviceOf(group2, l2, true), nodeDeviceOf(group1, l1, true)}); err != nil {
		t.Fatal(err)
	}
	serve(t, n1, SessionPort, answerPing)
	serve(t, n2, SessionPort, answerPing)

	// Positive controls: each group reaches its own nodes.
	pingPong(t, nm, n1.id, SessionPort)
	pingPong(t, nx, n2.id, SessionPort)
	// The attack: a device of group 2 holding the record of the node of group 1.
	expectRefused(t, nx, n1.id, SessionPort, 10*time.Second)
	// The node of group 2 does not list the node of group 1, so it cannot reach it.
	expectRefused(t, n2, n1.id, SessionPort, 5*time.Second)
}

// holdOrAnswer answers "ping". For "hold" it passes the connection to held and leaves it open.
func holdOrAnswer(c net.Conn, held chan<- net.Conn) {
	_ = c.SetDeadline(time.Now().Add(integrationTimeout))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		_ = c.Close()
		return
	}
	if string(buf) == "hold" {
		// Do not block the accept loop if held is full; close the surplus connection.
		select {
		case held <- c:
		default:
			_ = c.Close()
		}
		return
	}
	_, _ = c.Write([]byte("pong"))
	_ = c.Close()
}

// TestRemovedDevice removes a connected device from the list. Its open connection must
// end within RemovalClose for Read and Write, and new connections are refused in both
// directions. Given back as a recovery device, it gets exactly one connection (N-25).
func TestRemovedDevice(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	a, b, _, idb := connectPair(t, relays, true, logs)
	held := make(chan net.Conn, 1)
	serve(t, b, SessionPort, func(c net.Conn) { holdOrAnswer(c, held) })
	serve(t, a, SessionPort, answerPing)
	pingPong(t, a, b.id, SessionPort)
	pingPong(t, b, a.id, SessionPort)

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	open, err := a.Dial(ctx, b.id, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	if _, err := open.Write([]byte("hold")); err != nil {
		t.Fatal(err)
	}
	var heldB net.Conn
	select {
	case heldB = <-held:
	case <-ctx.Done():
		t.Fatal("b did not take the open connection")
	}
	defer func() { _ = heldB.Close() }()

	start := time.Now()
	if err := a.SetDevices(ctx, nil); err != nil {
		t.Fatalf("removal did not finish: %v", err)
	}
	deadline := start.Add(DefaultSettings().RemovalClose)
	// The removed side must refuse reads and writes. The other side only sees the end
	// by its read; its application closes the connection, and writes then fail.
	expectEnded(t, open, deadline)
	expectReadEnds(t, heldB, deadline)
	_ = heldB.Close()
	if _, err := heldB.Write([]byte("x")); err == nil {
		t.Fatal("the peer side accepts writes after its application closed the connection")
	}
	if served(a, b.id) {
		t.Fatal("removed device is still served")
	}
	expectRefused(t, a, b.id, SessionPort, 5*time.Second)
	expectRefused(t, b, a.id, SessionPort, 10*time.Second)

	// The removed device comes back as a recovery device: one connection in total.
	rec := nodeDeviceOf(idb, nodeLocal(t, b), true)
	rec.Access = AccessRecovery
	if err := a.SetDevices(ctx, []NetDevice{rec}); err != nil {
		t.Fatal(err)
	}
	pingPong(t, b, a.id, SessionPort)
	waitUntil(t, "the recovery device is removed after its session", func() bool { return !served(a, b.id) })
	expectRefused(t, b, a.id, SessionPort, 5*time.Second)
	expectRefused(t, a, b.id, SessionPort, 5*time.Second)
}

// TestDialWaitsForDevice starts a dial before the device is listed. The dial waits, and
// succeeds once both lists hold the device and the engine loads it. A device that is
// never listed gives the error of the context.
func TestDialWaitsForDevice(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	ida, idb := deviceIdentity(t), deviceIdentity(t)
	idc := deviceIdentity(t)
	a := startIntegrationNode(t, ida, relays, logs)
	b := startIntegrationNode(t, idb, relays, logs)
	serve(t, b, SessionPort, answerPing)
	la, lb := nodeLocal(t, a), nodeLocal(t, b)

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := a.Dial(ctx, idb.DeviceID(), SessionPort)
		if err == nil {
			_ = c.Close()
		}
		result <- err
	}()
	if err := b.SetDevices(ctx, []NetDevice{nodeDeviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDevices(ctx, []NetDevice{nodeDeviceOf(idb, lb, true)}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("dial that waited for the device: %v", err)
	}

	short, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	_, err := a.Dial(short, idc.DeviceID(), SessionPort)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial of an unlisted device: %v; want the error of the context", err)
	}
}

// openSockets returns the socket descriptors of this process, named by their inode.
// Outside Linux it returns nil, because /proc does not show them.
func openSockets(t *testing.T) map[string]bool {
	t.Helper()
	if runtime.GOOS != "linux" {
		return nil
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(target, "socket:") {
			out[target] = true
		}
	}
	return out
}

// tailnetGoroutines returns the stacks of the goroutines that have a frame of
// tailscale.com or of this package, except the goroutines of tests. The key is the
// number of the goroutine.
func tailnetGoroutines() map[string]string {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	out := map[string]string{}
	for _, g := range strings.Split(string(buf), "\n\n") {
		if !strings.Contains(g, "tailscale.com/") && !strings.Contains(g, "krypton/sync/peer.") {
			continue
		}
		if strings.Contains(g, "testing.tRunner") {
			continue
		}
		number, _, _ := strings.Cut(strings.TrimPrefix(g, "goroutine "), " ")
		out[number] = g
	}
	return out
}

// TestCancelStopsNode cancels the context of two connected nodes while a connection
// between them is open. Both must stop within NodeStop. By then no goroutine with a
// frame of tailscale.com or of this package and, on Linux, no socket is left that was
// not there before the start, so both counts are back at their values from before.
func TestCancelStopsNode(t *testing.T) {
	limitTest(t) // not parallel: it counts the goroutines and sockets of the process
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	goroutinesBefore := tailnetGoroutines()
	socketsBefore := openSockets(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ids := []*Identity{deviceIdentity(t), deviceIdentity(t)}
	nodes := make([]*Node, len(ids))
	for i, id := range ids {
		n, err := startLoopbackNode(ctx, NodeConfig{
			Identity: id,
			Dir:      t.TempDir(),
			Relays:   relays,
			Logger:   logger,
			Settings: DefaultSettings(),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		logOnFailure(t, n, logs)
		nodes[i] = n
	}
	a, b := nodes[0], nodes[1]
	la, lb := nodeLocal(t, a), nodeLocal(t, b)

	work, stopWork := context.WithTimeout(t.Context(), integrationTimeout)
	defer stopWork()
	if err := a.SetDevices(work, []NetDevice{nodeDeviceOf(ids[1], lb, true)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(work, []NetDevice{nodeDeviceOf(ids[0], la, true)}); err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 1)
	var listeners []net.Listener
	var accepting sync.WaitGroup
	for _, n := range nodes {
		ln, err := n.Listen(SessionPort)
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		accepting.Go(func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				holdOrAnswer(c, held)
			}
		})
	}
	pingPong(t, a, b.id, SessionPort)
	pingPong(t, b, a.id, SessionPort)
	open, err := a.Dial(work, b.id, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	if _, err := open.Write([]byte("hold")); err != nil {
		t.Fatal(err)
	}
	select {
	case heldB := <-held:
		defer func() { _ = heldB.Close() }()
	case <-work.Done():
		t.Fatal("b did not take the open connection")
	}

	// The connection is still open at both ends when the nodes are cancelled.
	cancel()
	deadline := time.NewTimer(DefaultSettings().NodeStop)
	defer deadline.Stop()
	for _, n := range nodes {
		select {
		case <-n.Done():
		case <-deadline.C:
			t.Fatal("node did not stop within NodeStop")
		}
	}
	// The accept loops belong to the test, so they end before the count.
	for _, ln := range listeners {
		_ = ln.Close()
	}
	accepting.Wait()

	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		var goroutines, sockets []string
		for number, stack := range tailnetGoroutines() {
			if _, ok := goroutinesBefore[number]; !ok {
				goroutines = append(goroutines, stack)
			}
		}
		for socket := range openSockets(t) {
			if !socketsBefore[socket] {
				sockets = append(sockets, socket)
			}
		}
		if len(goroutines) == 0 && len(sockets) == 0 {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("left after the stop: %d goroutines and sockets %v\n%s",
				len(goroutines), sockets, strings.Join(goroutines, "\n\n"))
		case <-tick.C:
		}
	}
}

// secretEncodings returns the forms of a secret that a leak could take: the raw bytes, hex in
// both cases, the four base64 encodings, and the privkey: form of Tailscale.
func secretEncodings(secret []byte) [][]byte {
	h := hex.EncodeToString(secret)
	texts := []string{
		h,
		strings.ToUpper(h),
		"privkey:" + h,
		base64.StdEncoding.EncodeToString(secret),
		base64.RawStdEncoding.EncodeToString(secret),
		base64.URLEncoding.EncodeToString(secret),
		base64.RawURLEncoding.EncodeToString(secret),
	}
	forms := [][]byte{bytes.Clone(secret)}
	for _, s := range texts {
		forms = append(forms, []byte(s))
	}
	return forms
}

// TestNoKeyInLogsOrFiles checks that the network secrets of both nodes appear neither in
// the logs of the nodes nor in any file of their folders, in any of the forms of secretEncodings.
func TestNoKeyInLogsOrFiles(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	ida, idb := deviceIdentity(t), deviceIdentity(t)
	aDir, bDir := t.TempDir(), t.TempDir()
	a := startNodeIn(t, aDir, ida, relays, logs)
	b := startNodeIn(t, bDir, idb, relays, logs)
	la, lb := nodeLocal(t, a), nodeLocal(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := a.SetDevices(ctx, []NetDevice{nodeDeviceOf(idb, lb, true)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(ctx, []NetDevice{nodeDeviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	serve(t, b, SessionPort, answerPing)
	pingPong(t, a, b.id, SessionPort)

	var forms [][]byte
	for _, id := range []*Identity{ida, idb} {
		secret, err := id.networkKey(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		forms = append(forms, secretEncodings(secret)...)
		clear(secret)
	}
	if logs.String() == "" {
		t.Fatal("the nodes logged nothing; the check would prove nothing")
	}
	for _, form := range forms {
		if bytes.Contains([]byte(logs.String()), form) {
			t.Fatal("a network secret appears in the logs")
		}
	}
	for _, dir := range []string{aDir, bDir} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, form := range forms {
				if len(form) > 0 && bytes.Contains(data, form) {
					t.Errorf("a network secret appears in file %s", filepath.Base(path))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestNodeRefusesTailscaleServers checks that a running node does not reach the servers
// of Tailscale: the control server and the log servers are refused with an error.
func TestNodeRefusesTailscaleServers(t *testing.T) {
	parallelTest(t)
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	n := startIntegrationNode(t, deviceIdentity(t), relays, logs)
	for _, addr := range []string{
		"controlplane.tailscale.com:443",
		"login.tailscale.com:443",
		"log.tailscale.com:443",
		"log.tailscale.io:443",
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, err := n.policy.dial(ctx, purposeDevice, "tcp", addr)
		cancel()
		wantNodeCode(t, err, CodeDestinationRefused)
	}
}

// TestNodeRefusesOtherRelay checks that a test node does not start with a relay at an
// address that is not loopback. The start fails before the engine is made, so the
// folder of the node is not created either.
func TestNodeRefusesOtherRelay(t *testing.T) {
	limitTest(t)
	other := NetRelayRegion{ID: 1, Code: "other", Relays: []NetRelay{{
		Host: "192.0.2.1",
		IPv4: netip.MustParseAddr("192.0.2.1"),
	}}}
	dir := t.TempDir()
	n, err := startLoopbackNode(t.Context(), NodeConfig{
		Identity: deviceIdentity(t),
		Dir:      dir,
		Relays:   []NetRelayRegion{other},
		Logger:   slog.New(slog.DiscardHandler),
		Settings: DefaultSettings(),
	})
	if n != nil {
		_ = n.Close()
		t.Fatal("the node started with a relay that is not loopback")
	}
	if !errors.Is(err, errNotLoopback) {
		t.Fatalf("error %v; want errNotLoopback", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the folder holds %d entries; no engine should start", len(entries))
	}
}
