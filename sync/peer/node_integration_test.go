//go:build integration

package peer

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// deviceIdentity returns the identity of a new device with its own store. Each device
// makes its own network key pair (N-01), so the devices of one group differ in their keys.
func deviceIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := Create(t.Context(), newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// startIntegrationNode starts a node of the identity, with the relays and the log of the test.
// The node stops at the end of the test. It returns the node and its folder.
func startIntegrationNode(t *testing.T, id *Identity, relays []RelayRegion, logs *syncBuffer) (*Node, string) {
	t.Helper()
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := StartNode(ctx, NodeConfig{
		Identity: id,
		Dir:      dir,
		Relays:   relays,
		Logger:   logger,
		Settings: DefaultSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n, dir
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

// deviceOf returns the record of the device of id as the other nodes need it.
// Addresses are included only when withAddresses is set; without them the peers
// reach the device through the relay.
func deviceOf(id *Identity, l Local, withAddresses bool) Device {
	var netKey [32]byte
	copy(netKey[:], id.PublicKey(KeyNetwork))
	d := Device{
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

// acceptAll listens on the session port of the node and closes every connection until the test ends.
func acceptAll(t *testing.T, n *Node) {
	t.Helper()
	ln, err := n.Listen(SessionPort)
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
			_ = c.Close()
		}
	}()
}

// exchangeNodes dials the session port of to from from and sends "ping" that must
// get "pong" back. The serving side is the listener of to.
func exchangeNodes(t *testing.T, from, to *Node) {
	t.Helper()
	ln, err := to.Listen(SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(integrationTimeout))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			served <- err
			return
		}
		if string(buf) != "ping" {
			served <- errors.New("serving side got the wrong text")
			return
		}
		_, err = c.Write([]byte("pong"))
		served <- err
	}()

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	conn, err := from.Dial(ctx, to.id, SessionPort)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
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
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serving side: %v", err)
		}
	case <-time.After(integrationTimeout):
		t.Fatal("serving side did not finish")
	}
}

// connectPair starts two nodes of one group and lists each other.
func connectPair(t *testing.T, relays []RelayRegion, withAddresses bool, logs *syncBuffer) (a, b *Node, aDir, bDir string) {
	t.Helper()
	ida := deviceIdentity(t)
	idb := deviceIdentity(t)
	a, aDir = startIntegrationNode(t, ida, relays, logs)
	b, bDir = startIntegrationNode(t, idb, relays, logs)
	la := nodeLocal(t, a)
	lb := nodeLocal(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := a.SetDevices(ctx, []Device{deviceOf(idb, lb, withAddresses)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(ctx, []Device{deviceOf(ida, la, withAddresses)}); err != nil {
		t.Fatal(err)
	}
	return a, b, aDir, bDir
}

// TestNodesConnect runs two nodes of one group through the test relay, with their
// addresses in the lists, and sends data both ways on the session port.
func TestNodesConnect(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	a, b, _, _ := connectPair(t, relays, true, logs)
	exchangeNodes(t, a, b)
	exchangeNodes(t, b, a)
}

// TestNodesConnectThroughRelay runs the same check with the addresses left out of the
// lists, so that the devices can reach each other only through the relay.
func TestNodesConnectThroughRelay(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	a, b, _, _ := connectPair(t, relays, false, logs)
	exchangeNodes(t, a, b)
	exchangeNodes(t, b, a)
}

// TestTwoGroupsAreSeparate checks that a node of one group does not reach a node of another group.
func TestTwoGroupsAreSeparate(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	ida := deviceIdentity(t)
	idb := deviceIdentity(t)
	other := deviceIdentity(t)

	a, _ := startIntegrationNode(t, ida, relays, logs)
	b, _ := startIntegrationNode(t, idb, relays, logs)
	x, _ := startIntegrationNode(t, other, relays, logs)
	la, lb, lx := nodeLocal(t, a), nodeLocal(t, b), nodeLocal(t, x)

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := a.SetDevices(ctx, []Device{deviceOf(idb, lb, true), deviceOf(other, lx, true)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(ctx, []Device{deviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	if err := x.SetDevices(ctx, []Device{deviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	exchangeNodes(t, a, b)

	short, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	if _, err := a.Dial(short, other.DeviceID(), SessionPort); err == nil {
		t.Fatal("node reached a device of another group")
	}
}

// TestRemovedDevice removes a connected device from the list. Its open connection
// must end within RemovalClose, the device must not be served after that, and it
// must not reach the node any more.
func TestRemovedDevice(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	a, b, _, _ := connectPair(t, relays, true, logs)
	exchangeNodes(t, a, b)
	acceptAll(t, b)

	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	open, err := a.Dial(ctx, b.id, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	if err := a.SetDevices(ctx, nil); err != nil {
		t.Fatalf("removal did not finish: %v", err)
	}
	_ = open.SetReadDeadline(time.Now().Add(integrationTimeout))
	if _, err := open.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection to the removed device is still open")
	}
	if served(a, b.id) {
		t.Fatal("removed device is still served")
	}

	// The removed device keeps its list; the node must still refuse it.
	short, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	if conn, err := b.Dial(short, a.id, SessionPort); err == nil {
		_ = conn.Close()
		t.Fatal("removed device reached the node")
	}
}

// TestDialWaitsForDevice starts a dial to a device that is not yet in the list. The dial
// must wait, and succeed once the list holds the device and the engine loads it.
func TestDialWaitsForDevice(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	ida := deviceIdentity(t)
	idb := deviceIdentity(t)
	a, _ := startIntegrationNode(t, ida, relays, logs)
	b, _ := startIntegrationNode(t, idb, relays, logs)
	acceptAll(t, b)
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
	if err := b.SetDevices(ctx, []Device{deviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDevices(ctx, []Device{deviceOf(idb, lb, true)}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("dial that waited for the device: %v", err)
	}
}

// TestCancelStopsNode cancels the context of a running node. The node must stop
// within NodeStop, and no goroutine of the peer package may remain.
func TestCancelStopsNode(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, err := StartNode(ctx, NodeConfig{
		Identity: deviceIdentity(t),
		Dir:      t.TempDir(),
		Relays:   relays,
		Logger:   slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Settings: DefaultSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.NewTimer(DefaultSettings().NodeStop)
	defer deadline.Stop()
	select {
	case <-n.Done():
	case <-deadline.C:
		t.Fatal("node did not stop within NodeStop")
	}
	waitNoPeerGoroutine(t)
}

// waitNoPeerGoroutine polls until no goroutine that runs code of this package is left,
// apart from the goroutines of tests. It stops at integrationTimeout.
func waitNoPeerGoroutine(t *testing.T) {
	t.Helper()
	deadline := time.NewTimer(integrationTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		left := peerGoroutines()
		if left == "" {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("goroutines of the peer package remain after the stop:\n%s", left)
		case <-tick.C:
		}
	}
}

// peerGoroutines returns the stacks of the goroutines that run code of this package,
// except the goroutines of tests and of this check. It returns "" when there are none.
func peerGoroutines() string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var out []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if !strings.Contains(g, "krypton/sync/peer.") {
			continue
		}
		if strings.Contains(g, "testing.tRunner") || strings.Contains(g, "peerGoroutines") {
			continue
		}
		out = append(out, g)
	}
	return strings.Join(out, "\n\n")
}

// TestNoKeyInLogsOrFiles checks that the network secret appears neither in the
// logs of the nodes nor in any file of their folders.
func TestNoKeyInLogsOrFiles(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	ida := deviceIdentity(t)
	idb := deviceIdentity(t)
	a, aDir := startIntegrationNode(t, ida, relays, logs)
	b, bDir := startIntegrationNode(t, idb, relays, logs)
	la, lb := nodeLocal(t, a), nodeLocal(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := a.SetDevices(ctx, []Device{deviceOf(idb, lb, true)}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetDevices(ctx, []Device{deviceOf(ida, la, true)}); err != nil {
		t.Fatal(err)
	}
	exchangeNodes(t, a, b)

	secret, err := ida.networkKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	forms := [][]byte{secret, []byte(hex.EncodeToString(secret)), []byte(strings.ToUpper(hex.EncodeToString(secret)))}
	for _, form := range forms {
		if strings.Contains(logs.String(), string(form)) {
			t.Fatal("the network secret appears in the logs")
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
				if len(form) > 0 && strings.Contains(string(data), string(form)) {
					t.Errorf("the network secret appears in file %s", filepath.Base(path))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestNodeRefusesTailscaleServers checks that a running node does not reach the servers of Tailscale.
func TestNodeRefusesTailscaleServers(t *testing.T) {
	logs := &syncBuffer{}
	relays := []RelayRegion{startTestRelay(t)}
	n, _ := startIntegrationNode(t, deviceIdentity(t), relays, logs)
	for _, addr := range []string{"controlplane.tailscale.com:443", "log.tailscale.io:443", "login.tailscale.com:443"} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, err := n.policy.dial(ctx, purposeDevice, "tcp", addr)
		cancel()
		wantCode(t, err, CodeDestinationRefused)
	}
}
