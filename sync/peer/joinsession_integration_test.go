//go:build integration

package peer

import (
	"context"
	"net"
	"testing"
)

// TestJoinOverNodes runs a join over the joining port of two nodes, through the test relay (N-05, N-23). The
// inviting node lists the new device with AccessJoining, so the new device reaches JoinPort and not SessionPort.
// The join completes, and the new device then holds the group of the inviter (JS-8, JS-12).
func TestJoinOverNodes(t *testing.T) {
	rig := newJoinRig(t)
	defer rig.cancel()
	logs := &syncBuffer{}
	relays := []NetRelayRegion{startTestRelay(t)}
	admin := startIntegrationNode(t, rig.c.admin.Identity(), relays, logs)
	newcomer := startIntegrationNode(t, rig.c.newcomer, relays, logs)
	la, ln := nodeLocal(t, admin), nodeLocal(t, newcomer)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()

	// The inviter lists the new device as joining. The new device lists the inviter as a member, which it
	// needs only to dial it.
	joining := nodeDeviceOf(rig.c.newcomer, ln, false)
	joining.Access = AccessJoining
	if err := admin.SetDevices(ctx, []NetDevice{joining}); err != nil {
		t.Fatal(err)
	}
	if err := newcomer.SetDevices(ctx, []NetDevice{nodeDeviceOf(rig.c.admin.Identity(), la, false)}); err != nil {
		t.Fatal(err)
	}
	listener, err := admin.Listen(JoinPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepting := async(func() net.Conn {
		c, err := listener.Accept()
		if err != nil {
			return nil
		}
		return c
	})
	dialed, err := newcomer.Dial(ctx, rig.c.adminID, JoinPort)
	if err != nil {
		t.Fatalf("the new device dials the joining port: %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	adminConn := within(t, accepting, integrationTimeout)
	if adminConn == nil {
		t.Fatal("the joining port of the inviter accepted no connection")
	}
	t.Cleanup(func() { _ = adminConn.Close() })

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
	if no.g == nil || no.g.ID() != rig.c.admin.ID() {
		t.Fatal("the new device does not hold the group of the inviter")
	}
}
