//go:build integration

package peer

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestJoinOverNodes runs a join over two nodes, through the test relay (N-05, N-23). The two devices exchange
// their records over loopback TCP, and each node learns the other device from that exchange. The inviting node
// lists the new device with AccessJoining, so the new device reaches JoinPort and not SessionPort. The join
// completes, and the new device then holds the group of the inviter (JS-8, JS-12).
func TestJoinOverNodes(t *testing.T) {
	parallelTest(t)
	rig := newJoinRig(t)
	defer rig.cancel()
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	// The keys of the fixed test identities repeat, the network key too. Two nodes need two network keys (N-01),
	// so the new device gets random keys.
	store := newMemoryStore()
	id, err := Create(t.Context(), store, 0)
	check(t, err)
	rig.c.store, rig.c.newcomer = store, id
	admin := startIntegrationNode(t, rig.c.admin.Identity(), relays, logs)
	newcomer := startIntegrationNode(t, rig.c.newcomer, relays, logs)
	la, ln := nodeLocal(t, admin), nodeLocal(t, newcomer)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()

	// The members' port is open, so that the refusal below comes from the access of the new device.
	serve(t, admin, SessionPort, func(c net.Conn) {
		_, _ = c.Write([]byte("pong"))
		_ = c.Close()
	})
	listener, err := admin.Listen(JoinPort)
	check(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	exchange := loopbackListener(t)
	serveCtx, stopServing := context.WithCancel(ctx)
	defer stopServing()
	served := async(func() error {
		return ServeJoin(serveCtx, exchange, rig.inv, rig.c.admin.Identity(), la, func(d NetDevice) error {
			return admin.SetDevices(serveCtx, []NetDevice{d})
		})
	})
	inviter, err := RequestJoin(ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", exchange.Addr().String())
	}, rig.code, rig.c.newcomer, ln)
	if err != nil {
		t.Fatalf("the new device exchanges the records: %v", err)
	}
	stopServing()
	if err := within(t, served, integrationTimeout); err != nil {
		t.Fatalf("ServeJoin: %v", err)
	}
	check(t, newcomer.SetDevices(ctx, []NetDevice{inviter}))

	accepting := async(func() net.Conn {
		c, err := listener.Accept()
		if err != nil {
			return nil
		}
		return c
	})
	dialed, err := newcomer.Dial(ctx, inviter.ID, JoinPort)
	if err != nil {
		t.Fatalf("the new device dials the joining port: %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	adminConn := within(t, accepting, integrationTimeout)
	if adminConn == nil {
		t.Fatal("the joining port of the inviter accepted no connection")
	}
	t.Cleanup(func() { _ = adminConn.Close() })
	// Not approved yet: the new device reaches the joining service only.
	expectRefused(t, newcomer, inviter.ID, SessionPort, 5*time.Second)

	newDevice := async(func() joinOutcome {
		g, err := JoinGroup(ctx, dialed, rig.opts())
		return joinOutcome{g: g, err: err}
	})
	r, err := acceptJoin(ctx, adminConn, rig.c.admin, rig.inv, nil)
	if err != nil {
		t.Fatalf("the inviter accepts the join: %v", err)
	}
	approve := async(func() error { return r.Approve(ctx, okApproval()) })
	no := within(t, newDevice, integrationTimeout)
	if no.err != nil {
		t.Fatalf("the new device joins: %v", no.err)
	}
	if err := within(t, approve, integrationTimeout); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatalf("LoadGroup on the new device: %v", err)
	}
	if loaded.ID() != rig.c.admin.ID() {
		t.Fatal("the new device does not hold the group of the inviter")
	}
}
