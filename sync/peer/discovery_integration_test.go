//go:build integration

package peer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// TestDiscoveryOnRealSockets runs two discoveries of one group on the sockets of this computer. Each finds the
// other in its view (within 60 seconds), and a session opens from the first to the second, which exchanges a
// message in each direction. A machine whose local network refuses the permission or blocks multicast ends the
// test with a skip, because the network is not under the control of the project.
func TestDiscoveryOnRealSockets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	part := testSessionPart()
	idA := identityWithKey(t, 1, part)
	idB := identityWithKey(t, 1, part)
	const portA, portB = 40111, 40112

	lnB := listenAt(t, portB)

	a := realDiscovery(t, ctx, idA, portA, idB)
	defer closeDiscovery(t, a)
	b := realDiscovery(t, ctx, idB, portB, idA)
	defer closeDiscovery(t, b)

	waitFound(t, ctx, a, idB.DeviceID())
	waitFound(t, ctx, b, idA.DeviceID())

	// B accepts the session that A opens to the address that B announced.
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := lnB.Accept()
		if err != nil {
			accepted <- acceptResult{err: err}
			return
		}
		sess, err := Accept(ctx, conn, idB, []DeviceID{idA.DeviceID()})
		accepted <- acceptResult{sess: sess, err: err}
	}()

	sess, err := a.Open(ctx, idB.DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	var res acceptResult
	select {
	case res = <-accepted:
	case <-ctx.Done():
		t.Fatalf("B did not accept: %v", ctx.Err())
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer func() { _ = res.sess.Close() }()

	if err := sess.Send([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got, err := res.sess.Receive(); err != nil || string(got) != "ping" {
		t.Fatalf("B received %q, %v; want ping", got, err)
	}
	if err := res.sess.Send([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if got, err := sess.Receive(); err != nil || string(got) != "pong" {
		t.Fatalf("A received %q, %v; want pong", got, err)
	}
}

// realDiscovery starts a discovery on the system's local network, with the member id and the announced port.
func realDiscovery(t *testing.T, ctx context.Context, own *Identity, port uint16, member *Identity) *Discovery {
	t.Helper()
	d, err := NewDiscovery(ctx, DiscoveryConfig{Identity: own, Port: port, Settings: DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetDevices([]DeviceID{member.DeviceID()}); err != nil {
		closeDiscovery(t, d)
		t.Fatal(err)
	}
	return d
}

// closeDiscovery stops a discovery and reports a failure of the stop.
func closeDiscovery(t *testing.T, d *Discovery) {
	t.Helper()
	if err := d.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// listenAt listens on the TCP port of all addresses of this computer, and closes the listener at the end of the test.
func listenAt(t *testing.T, port uint16) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Skipf("TCP port %d is not free on this computer: %v", port, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// waitFound waits until the view of d lists the device id. It skips the test when the local network is not usable.
func waitFound(t *testing.T, ctx context.Context, d *Discovery, id DeviceID) {
	t.Helper()
	for {
		v, changed := d.View()
		if listed(v, id) {
			return
		}
		switch v.State {
		case LocalNoPermission, LocalBlocked:
			t.Skipf("local network is not usable on this computer: %v", v.Err)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("device not found; state %v: %v", v.State, ctx.Err())
		}
	}
}
