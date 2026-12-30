//go:build integration

package peer

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestDiscoveryOnRealSockets runs two discoveries of one group on the sockets of this computer. Each finds the
// other in its view within 10 seconds, and a session opens from the first to the second, which exchanges a
// message in each direction. A machine whose local network refuses the permission or blocks multicast ends the
// test with a skip, because the network is not under the control of the project.
func TestDiscoveryOnRealSockets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	groupA, groupB := pairGroups(t, testSessionPart())
	idA, idB := groupA.Identity(), groupB.Identity()
	_, portA := listenAny(t)
	lnB, portB := listenAny(t)

	a := realDiscovery(t, ctx, groupA, portA, idB)
	defer closeDiscovery(t, a)
	b := realDiscovery(t, ctx, groupB, portB, idA)
	defer closeDiscovery(t, b)

	findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
	defer findCancel()
	waitFound(t, findCtx, a, idB.DeviceID())
	waitFound(t, findCtx, b, idA.DeviceID())

	// B accepts the session that A opens to the address that B announced.
	accepted := make(chan localAcceptResult, 1)
	go func() {
		conn, err := lnB.Accept()
		if err != nil {
			accepted <- localAcceptResult{err: err}
			return
		}
		sess, err := groupB.Accept(ctx, conn)
		accepted <- localAcceptResult{sess: sess, err: err}
	}()

	sess, err := a.Open(ctx, idB.DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	var res localAcceptResult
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

// realDiscovery starts a discovery on the system's local network for the device of own, with the member id and
// the announced port.
func realDiscovery(t *testing.T, ctx context.Context, own *Group, port uint16, member *Identity) *Discovery {
	t.Helper()
	d, err := NewDiscovery(ctx, DiscoveryConfig{Identity: own.Identity(), Group: own, Port: port, Settings: DefaultSettings()})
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

// listenAny listens on a free TCP port of all IPv4 addresses of this computer, returns the port, and closes the
// listener at the end of the test.
func listenAny(t *testing.T) (net.Listener, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v is not TCP", ln.Addr())
	}
	return ln, addr.AddrPort().Port()
}

// TestDiscoveryTwoMachinesIdentities checks that both machines of the manual check derive the same identifiers
// and the same group. The groups are those of pairGroups, made from fixed public byte patterns, so that both
// machines derive them without an exchange. They protect nothing.
func TestDiscoveryTwoMachinesIdentities(t *testing.T) {
	a, b := pairGroups(t, testSessionPart())
	againA, againB := pairGroups(t, testSessionPart())
	// The signatures differ from one run to the next; the group identifier, the digest of the create link, does not.
	if a.Identity().DeviceID() != againA.Identity().DeviceID() || b.Identity().DeviceID() != againB.Identity().DeviceID() ||
		a.ID() != againA.ID() {
		t.Fatal("a group of the manual check is not the same each time")
	}
	if a.Identity().DeviceID() == b.Identity().DeviceID() {
		t.Fatal("the two identities are the same")
	}
}

// TestDiscoveryTwoMachines is the manual check of KR-048 on two computers of one network. KRYPTON_LOCAL_CHECK
// selects the role: "a" waits for a session, "b" finds a and opens it, and "state" logs the state of discovery.
// With KRYPTON_LOCAL_ADDRESS (ip:port of a), b does not search and dials that address.
func TestDiscoveryTwoMachines(t *testing.T) {
	role := os.Getenv("KRYPTON_LOCAL_CHECK")
	if role != "a" && role != "b" && role != "state" {
		t.Skip("set KRYPTON_LOCAL_CHECK to a, b or state for the manual check")
	}
	a, b := pairGroups(t, testSessionPart())
	switch role {
	case "a":
		twoMachinesAccept(t, a, b.Identity())
	case "b":
		twoMachinesDial(t, b, a.Identity(), os.Getenv("KRYPTON_LOCAL_ADDRESS"))
	default:
		twoMachinesState(t, a, b.Identity())
	}
}

// twoMachinesAccept is role a: it announces, accepts only the other identity, echoes one message and ends
// after the session, or fails after 5 minutes.
func twoMachinesAccept(t *testing.T, own *Group, other *Identity) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	ln, port := listenAny(t)
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	d := realDiscovery(t, ctx, own, port, other)
	defer closeDiscovery(t, d)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			t.Logf("listening on %s:%d", n.IP, port)
		}
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("no session within 5 minutes: %v", err)
		}
		t.Log("connection received")
		sess, err := own.Accept(ctx, conn)
		if err != nil {
			t.Logf("session refused: %v", err)
			continue
		}
		defer func() { _ = sess.Close() }()
		t.Log("session open")
		msg, err := sess.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Send(msg); err != nil {
			t.Fatal(err)
		}
		t.Log("message echoed")
		// The other side closes after it has the echo. The end of the session is what Receive reports.
		if _, err := sess.Receive(); err != nil {
			t.Logf("session ended: %v", err)
		}
		return
	}
}

// twoMachinesDial is role b: it finds a within 10 s after its start, or takes the given address, opens a
// session and exchanges one message.
func twoMachinesDial(t *testing.T, own *Group, other *Identity, address string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	_, port := listenAny(t)
	start := time.Now()
	d := realDiscovery(t, ctx, own, port, other)
	defer closeDiscovery(t, d)

	var sess *Session
	var err error
	if address != "" {
		addr, perr := netip.ParseAddrPort(address)
		if perr != nil {
			t.Fatal(perr)
		}
		sess, err = d.OpenAddress(ctx, other.DeviceID(), addr)
	} else {
		findCtx, findCancel := context.WithDeadline(ctx, start.Add(10*time.Second))
		defer findCancel()
		for {
			v, changed := d.View()
			if listed(v, other.DeviceID()) {
				break
			}
			select {
			case <-changed:
			case <-findCtx.Done():
				t.Fatalf("a was not found within 10 s; state %v: %v", v.State, v.Err)
			}
		}
		t.Logf("found after %v", time.Since(start))
		sess, err = d.Open(ctx, other.DeviceID())
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Send([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got, err := sess.Receive(); err != nil || string(got) != "ping" {
		t.Fatalf("received %q, %v; want ping", got, err)
	}
	t.Log("session open")
}

// twoMachinesState is role state: it runs discovery for 10 s and logs the state and its cause.
func twoMachinesState(t *testing.T, own *Group, other *Identity) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, port := listenAny(t)
	d := realDiscovery(t, t.Context(), own, port, other)
	defer closeDiscovery(t, d)
	for {
		v, changed := d.View()
		select {
		case <-changed:
		case <-ctx.Done():
			t.Logf("state %v, cause: %v", v.State, v.Err)
			return
		}
	}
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
