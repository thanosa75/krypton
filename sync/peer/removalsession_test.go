package peer

// Inputs: the scenario group copies, the joiner device and the raw device of listexchange_test.go, the notice
// helpers of memberlist_test.go (noticeBody, sealNotice), and the test helpers of session_test.go (async, within,
// checkCode, networkLimit). Outputs: pass or fail of each test. Calls: Dial, Accept, RemoveDevice, Send, Receive,
// Close, removalOf, checkRemoval and the watchers of the group. Nothing here uses the network beyond memory pipes,
// no test sleeps, and every wait has a deadline (networkLimit). The obligations Y-1 to Y-7 of removalsession.go are
// named in the comment of each test.
//
// Criteria of KR-038 covered here: 2 (a removed device that meets an informed device learns of its removal from
// the notice and the REFUSE), 3 (an informed device ends an open session when the removal is committed), and 4 (a
// forged or stale notice is refused and does not end the group's state). The bare REFUSE of a removal without a
// notice is pinned by TestExchangeRemovedDevice in listexchange_test.go.

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"slices"
	"testing"
)

// laptopPair returns the administrator with the laptop added and removed-later, the laptop's own group as it
// holds it, the laptop device and the fixtures. Both groups list the laptop, so a session between them opens.
func laptopPair(t *testing.T) (*Group, *Group, listDevice, *listFixture) {
	t.Helper()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, laptop)
	return admin, laptopGroup, laptop, f
}

// openPair runs Dial of dialler with expected and Accept of listener over memory pipes, and returns both sessions.
// It fails the test when either side fails. Both sessions are closed when the test ends.
func openPair(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
	ctx := t.Context()
	dconn, lconn := pipeConns()
	accepting := async(func() listOutcome {
		s, err := listener.Accept(ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	ds, derr := dialler.Dial(ctx, dconn, expected)
	out := within(t, accepting, networkLimit)
	t.Cleanup(func() {
		if ds != nil {
			_ = ds.Close()
		}
		if out.s != nil {
			_ = out.s.Close()
		}
	})
	check(t, derr)
	check(t, out.err)
	return ds, out.s
}

// TestRemovedDeviceLearnsFromNotice checks Y-1, Y-3 and Y-7: a removal that is in the list when a session starts is
// found at its start. The administrator sends its PROOF, then the REMOVAL_NOTICE of the laptop, then REFUSE 10, and
// ends. The laptop takes the notice in stage 2, and its Dial fails with DEVICE_REMOVED and ErrRemoved in the chain.
// The administrator's Accept fails with DEVICE_REMOVED.
func TestRemovedDeviceLearnsFromNotice(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, f := laptopPair(t)
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))

	ds, derr, aerr := exchangeOver(t, laptopGroup, f.admin.entry.id, admin)
	if ds != nil {
		t.Fatal("the laptop has a session with the administrator that removed it")
	}
	checkCode(t, derr, CodeDeviceRemoved)
	if !errors.Is(derr, ErrRemoved) {
		t.Errorf("the laptop error %v does not carry ErrRemoved", derr)
	}
	checkCode(t, aerr, CodeDeviceRemoved)
	if errors.Is(aerr, ErrRemoved) {
		t.Errorf("the administrator error %v carries ErrRemoved, which only a device that received a notice has", aerr)
	}
}

// TestRemovalEndsOpenSession checks Y-1, Y-2 and Y-5: a session that is open when the removal is committed ends at
// once. The receives that are blocked end with the removal, the laptop takes the notice, and Send returns the
// removal error.
func TestRemovalEndsOpenSession(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, f := laptopPair(t)
	ds, as := openPair(t, laptopGroup, f.admin.entry.id, admin)

	adminRead := async(func() error {
		_, err := as.Receive()
		return err
	})
	laptopRead := async(func() error {
		_, err := ds.Receive()
		return err
	})
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))

	checkCode(t, within(t, adminRead, networkLimit), CodeDeviceRemoved)
	if err := within(t, laptopRead, networkLimit); !errors.Is(err, ErrRemoved) {
		t.Errorf("the laptop's Receive gave %v, want ErrRemoved", err)
	}
	checkCode(t, as.Send([]byte("late")), CodeDeviceRemoved)
}

// TestRemovalWatcherDropsClosedSession checks Y-6: a session that is closed leaves the watchers of its group, so the
// group does not keep it.
func TestRemovalWatcherDropsClosedSession(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, _, f := laptopPair(t)
	ds, as := openPair(t, laptopGroup, f.admin.entry.id, admin)
	admin.list.watchMu.Lock()
	open := len(admin.list.watchers)
	admin.list.watchMu.Unlock()
	if open != 1 {
		t.Fatalf("the group has %d watchers while a session is open, want 1", open)
	}
	check(t, as.Close())
	check(t, ds.Close())
	admin.list.watchMu.Lock()
	left := len(admin.list.watchers)
	admin.list.watchMu.Unlock()
	if left != 0 {
		t.Errorf("the group keeps %d watchers after both sessions closed, want 0", left)
	}
}

// TestRemovalForgedNoticeRefused checks Y-3 and Y-4: a REMOVAL_NOTICE whose signature is not the group key is
// refused with BAD_SIGNATURE. The other device receives REFUSE 7, which is MALFORMED_MESSAGE.
func TestRemovalForgedNoticeRefused(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	r := l.raw(t, l.view)
	forgedKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{0x5a}, seedLength))
	check(t, err)
	payload := slices.Concat(sealNotice(t, forgedKey, l.f.noticeBody(2, l.laptop.entry.id, 4)).raw, []byte{0})
	r.send(t, encodeFrame(frameRemovalNotice, payload))
	r.refused(t, CodeMalformedMessage)
	checkCode(t, r.outcome(t), BadSignature)
}

// TestRemovalStaleNoticeSendsNothing checks Y-4: a notice that names another link ends the session with STALE_LINK,
// and no REFUSE is sent, because the notice does not say what the link of this device is.
func TestRemovalStaleNoticeSendsNothing(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	r := l.raw(t, l.view)
	body := l.f.noticeBody(2, l.laptop.entry.id, 4)
	body.link = [identifierLength]byte{0x42}
	payload := slices.Concat(sealNotice(t, l.f.groupKey, body).raw, []byte{0})
	r.send(t, encodeFrame(frameRemovalNotice, payload))
	r.closedWithoutRefuse(t)
	checkCode(t, r.outcome(t), StaleLink)
}
