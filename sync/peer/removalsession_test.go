package peer

// Inputs: the scenario group copies and the joiner of listexchange_test.go (scenarioCopy, joiner, groupAs, addJoiner),
// the fleet of five simulated devices built here (the administering device, the laptop and the phone of its person, and
// the tablet and a second tablet of a second person), the raw device of listexchange_test.go (startRaw, rawDevice), the
// notice helpers of memberlist_test.go (noticeBody, sealNotice), and the helpers of session_test.go (async, within,
// checkCode, networkLimit). Outputs: pass or fail of each test. Calls: Dial, Accept, RemoveDevice, RemovePerson,
// RemovalUnconfirmed, Apply, Send, Receive, Close, Members, viewOfList, removalOf and the watchers of the group. Nothing here
// uses the network beyond memory pipes, no test sleeps, and every wait has a deadline (networkLimit).
//
// Criteria of KR-038 (the numbers of its "Accepted when" list), and the test that pins each:
//   2  an informed device sends the removed device PROOF, then REMOVAL_NOTICE, then REFUSE 10, in either dial direction:
//      TestRemovedDeviceLearnsFromNotice (the removed device dials), TestRemovalInformedDialsRemoved (the informed
//      device dials), TestRemovalWireOrder (the exact frames on a raw removed device), TestRemovalDuringClockStage (the
//      removal is committed during stage 3), TestRemovalNoticeAcceptedInListStage (stage 2), and TestRemovalEndsOpenSession
//      (sessions that are already open).
//   3  an uninformed device accepts the removed device, and refuses it after it has met an informed one:
//      TestUninformedDeviceAcceptsThenRefuses.
//   4  the removed device holds the newer list and its notice and meets a device that is not informed: that device
//      applies them, sends the notice and REFUSE 10, and refuses the session (TestRemovalCarriedByRemovedDevice).
//   5  the answer of RemovalUnconfirmed shrinks as the remaining devices connect
//      (TestRemovalUnconfirmedShrinksThroughSessions).
//   6  a notice signed by a member or by the removed device is refused, as a frame and in the list exchange, and a notice
//      under another link is refused as stale (TestRemovalForgedNoticeRefused, TestRemovalStaleNoticeSendsNothing).
//   The person with two devices of criteria 2 and 3: TestRemovePersonRefusesEachDevice.
// Criteria 1 and 7 are not pinned in this file.
//
// The obligations Y-1 to Y-8 of removalsession.go are named in the comment of each test that pins them. The
// open-session tests shorten proofWait and closeWait (shortWait) after the session has opened, so that a blocked read
// or write is freed by the removal sequence within a fraction of a second.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

// shortWait replaces proofWait and closeWait of the sessions of the open-session tests, after they have opened.
const shortWait = 100 * time.Millisecond

// receivedData is the result of a Receive that runs in a goroutine.
type receivedData struct {
	data []byte
	err  error
}

// laptopPair returns the administrator with the laptop added, the laptop's own group as it holds it before any removal,
// the laptop device and the fixtures. Both groups list the laptop, so a session between them opens.
func laptopPair(t *testing.T) (*Group, *Group, listDevice, *listFixture) {
	t.Helper()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, laptop)
	return admin, laptopGroup, laptop, f
}

// fleet is the group of the five-device tests. Its base is version 2 and lists all five devices: the administrator, the
// laptop and the phone of the administrator's person, and the tablet and a second tablet of a second person. The second
// person has two devices, so that a removal of the person can be tested.
type fleet struct {
	admin                        *Group
	f                            *listFixture
	laptop, phone, tablet, extra listDevice
}

// newFleet returns the fleet. Every device of the fleet is listed by the base that the administrator holds.
func newFleet(t *testing.T) *fleet {
	t.Helper()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := personalPhone(t, f)
	tablet := cachedDevice(t, "Tablet", f.person2, 0x51)
	extra := cachedDevice(t, "Tablet 2", f.person2, 0x07)
	b := f.baseOf(2, 1, f.admin.entry, laptop.entry, phone.entry, tablet.entry, extra.entry)
	access := []vaultAccess{{person: f.person1, role: RoleReader}, {person: f.person2, role: RoleEditor}}
	b.vaults = []sharedVault{{id: pattern(0x77, vaultLength), keyNumber: 1, access: access}}
	mustApply(t, g, asObject(f.sealBase(t, b)))
	return &fleet{admin: g, f: f, laptop: laptop, phone: phone, tablet: tablet, extra: extra}
}

// groupOf returns the group of the device with the seed, as it holds the list of the fleet now. Taken before a
// removal, it is the group of a device that has not met the removal.
func (fl *fleet) groupOf(t *testing.T, seed byte) *Group {
	t.Helper()
	return groupAs(t, fl.admin, memberIdentity(t, seed))
}

// openPair runs Dial of dialler with expected and Accept of listener over memory pipes, and returns both sessions.
// It fails the test when either side fails. Both sessions are closed when the test ends.
func openPair(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
	return openPairWith(t.Context(), t, dialler, expected, listener)
}

// openSyncPair is openPair over a synchronous connection (net.Pipe), in which a write waits until the other side reads.
// The pipes of pipeConns are buffered and never block a write, so a test that needs a blocked write uses this one.
func openSyncPair(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
	dconn, lconn := net.Pipe()
	return openOn(t.Context(), t, dconn, lconn, dialler, expected, listener)
}

// openPairWith is openPair with the context of the sessions given, so that a test can end them with a cancel.
func openPairWith(ctx context.Context, t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
	dconn, lconn := pipeConns()
	return openOn(ctx, t, dconn, lconn, dialler, expected, listener)
}

// openOn dials over dconn and accepts over lconn, and returns both sessions. It is the common part of the openers.
func openOn(ctx context.Context, t *testing.T, dconn, lconn net.Conn, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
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

// checkRemovedSide checks the error of the removed device: CODE_DEVICE_REMOVED, with ErrRemoved in the chain (P-37).
func checkRemovedSide(t *testing.T, err error) {
	t.Helper()
	checkCode(t, err, CodeDeviceRemoved)
	if !errors.Is(err, ErrRemoved) {
		t.Errorf("the removed device's error %v does not carry ErrRemoved", err)
	}
}

// checkRemovedBy checks the errors of a session that a removal ended. The removed side has the cause ErrRemoved, from
// the notice it received. The informed side has DEVICE_REMOVED without that cause. Either error may be the dialler's.
func checkRemovedBy(t *testing.T, ds *Session, derr, aerr error, removedDialler bool) {
	t.Helper()
	if ds != nil {
		t.Fatal("a session opened with a removed device")
	}
	removed, informed := derr, aerr
	if !removedDialler {
		removed, informed = aerr, derr
	}
	checkRemovedSide(t, removed)
	checkCode(t, informed, CodeDeviceRemoved)
	if errors.Is(informed, ErrRemoved) {
		t.Errorf("the informed device's error %v carries ErrRemoved, which only the removed device has", informed)
	}
}

// sendListObject sends one object of a list as a single LIST_PART, from a raw device.
func sendListObject(t *testing.T, r *rawDevice, kind ObjectKind, raw []byte) {
	t.Helper()
	total, err := u32Length(uint64(len(raw)))
	check(t, err)
	r.send(t, encodeFrame(frameListPart, listPartPayload(kind, total, 0, raw)))
}

// TestRemovedDeviceLearnsFromNotice checks criterion 2 and Y-1, Y-3 and Y-7: a removal that is in the list when a
// session starts is found at its start. The administrator sends its PROOF, then the REMOVAL_NOTICE of the laptop, then
// REFUSE 10, and ends. The laptop takes the notice, and its Dial fails with DEVICE_REMOVED and ErrRemoved in the chain.
// The administrator's Accept fails with DEVICE_REMOVED.
func TestRemovedDeviceLearnsFromNotice(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, f := laptopPair(t)
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))

	ds, derr, aerr := exchangeOver(t, laptopGroup, f.admin.entry.id, admin)
	checkRemovedBy(t, ds, derr, aerr, true)
}

// TestRemovalInformedDialsRemoved checks criterion 2 and Y-1 in the other dial direction, and the Dial rule of X-2: the
// administrator dials the removed laptop, which is accepted so that it is told. The administrator's Dial fails with
// DEVICE_REMOVED, and the laptop's Accept fails with ErrRemoved in the chain.
func TestRemovalInformedDialsRemoved(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, _ := laptopPair(t)
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))

	ds, derr, aerr := exchangeOver(t, admin, laptop.entry.id, laptopGroup)
	checkRemovedBy(t, ds, derr, aerr, false)
}

// TestRemovalWireOrder checks criterion 2 on the wire, and Y-1: a removed device that dials the administrator reads
// exactly PROOF, REMOVAL_NOTICE, REFUSE 10 and then the end of the connection. Nothing comes between the notice and the
// REFUSE, and nothing follows it. The PROOF is read by the helper that starts the raw device, which fails on any other
// first frame.
func TestRemovalWireOrder(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	check(t, l.admin.RemoveDevice(t.Context(), l.laptop.entry.id, 4))
	payload, removed := l.admin.removalOf(l.laptop.entry.id)
	if !removed {
		t.Fatal("the removal is not found after RemoveDevice")
	}

	r := l.raw(t, l.view)
	frames := r.until(t, frameRefuse)
	if len(frames) != 2 || frames[0].kind != frameRemovalNotice {
		t.Fatalf("frames after PROOF are %d, starting with %v; want REMOVAL_NOTICE then REFUSE", len(frames), frames[0].kind)
	}
	if !bytes.Equal(frames[0].payload, payload) {
		t.Error("the notice is not the removal payload of the administrator")
	}
	if got := refusalError(frames[1]).Code; got != CodeDeviceRemoved {
		t.Errorf("REFUSE %s, want %s", got, CodeDeviceRemoved)
	}
	if _, err := readFrame(r.tc, anyFrame); err == nil {
		t.Error("a frame or data follows the REFUSE")
	}
	checkCode(t, r.outcome(t), CodeDeviceRemoved)
}

// TestRemovalNoticeAcceptedInListStage checks criterion 2 in stage 2 and Y-3: an informed device sends the notice of the
// laptop during the list exchange, after its LIST_STATE. The laptop takes the notice there, and its Accept fails with
// ErrRemoved in the chain.
func TestRemovalNoticeAcceptedInListStage(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, _ := laptopPair(t)
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))
	payload, removed := admin.removalOf(laptop.entry.id)
	if !removed {
		t.Fatal("the removal is not found after RemoveDevice")
	}
	view, ok := admin.viewOfList()
	if !ok {
		t.Fatal("the administrator has no list")
	}

	dconn, lconn := pipeConns()
	r := startRaw(t, laptopGroup, admin.identity, view, dconn, lconn)
	r.send(t, encodeFrame(frameRemovalNotice, payload))
	checkRemovedSide(t, r.outcome(t))
}

// TestRemovalEndsOpenSession checks Y-1, Y-2, Y-3, Y-5 and Y-8 for sessions that are open when the removal is committed,
// with the informed side idle, blocked in Receive, blocked in Receive while the removed side sends DATA, and blocked in a
// Send that the removed side does not read. In the first three the removed side's Receive gets the notice, and the
// informed side ends with DEVICE_REMOVED, so no DATA is delivered after the removal. The last one ends within the waits.
func TestRemovalEndsOpenSession(t *testing.T) {
	t.Parallel()

	// The informed side is not called until after the removal. Its Send fails at once, as RemoveDevice has marked the
	// session (Y-5), and its later Receive gives the removal error with no data (Y-2, Y-8).
	t.Run("informed side idle", func(t *testing.T) {
		t.Parallel()
		admin, laptopGroup, laptop, f := laptopPair(t)
		ds, as := openPair(t, laptopGroup, f.admin.entry.id, admin)
		laptopRead := async(func() error {
			_, err := ds.Receive()
			return err
		})
		check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))
		checkCode(t, as.Send([]byte("late")), CodeDeviceRemoved)
		checkRemovedSide(t, within(t, laptopRead, networkLimit))
		data, err := as.Receive()
		if data != nil {
			t.Errorf("the administrator's Receive returned %q after the removal", data)
		}
		checkCode(t, err, CodeDeviceRemoved)
	})

	t.Run("blocked Receive", func(t *testing.T) {
		t.Parallel()
		admin, laptopGroup, laptop, f := laptopPair(t)
		ds, as := openPair(t, laptopGroup, f.admin.entry.id, admin)
		adminRead := async(func() receivedData {
			data, err := as.Receive()
			return receivedData{data: data, err: err}
		})
		laptopRead := async(func() error {
			_, err := ds.Receive()
			return err
		})
		check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))
		got := within(t, adminRead, networkLimit)
		if got.data != nil {
			t.Errorf("the administrator's Receive returned %q after the removal", got.data)
		}
		checkCode(t, got.err, CodeDeviceRemoved)
		checkRemovedSide(t, within(t, laptopRead, networkLimit))
		checkCode(t, as.Send([]byte("late")), CodeDeviceRemoved)
	})

	// The removed side keeps sending DATA after the removal. The blocked Receive reads the first frame that arrives after
	// the mark, and returns the removal error instead of it (Y-8). The rest is read by the drain of the removal (P-33).
	t.Run("blocked Receive while the removed side sends data", func(t *testing.T) {
		t.Parallel()
		admin, laptopGroup, laptop, f := laptopPair(t)
		ds, as := openPair(t, laptopGroup, f.admin.entry.id, admin)
		adminRead := async(func() receivedData {
			data, err := as.Receive()
			return receivedData{data: data, err: err}
		})
		laptopRead := async(func() error {
			_, err := ds.Receive()
			return err
		})
		check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))
		for range 3 {
			// The laptop may have taken the notice already and closed, and then its send fails. Either outcome is allowed.
			_ = ds.Send([]byte("late"))
		}
		got := within(t, adminRead, networkLimit)
		if got.data != nil {
			t.Errorf("the administrator's Receive returned %q after the removal", got.data)
		}
		checkCode(t, got.err, CodeDeviceRemoved)
		checkRemovedSide(t, within(t, laptopRead, networkLimit))
	})

	// The removed side does not read, so the Send of the informed side is blocked in its write. The removal sequence
	// closes the connection after proofWait, which frees the write, and the Send returns the removal error (Y-2, P-41).
	t.Run("blocked Send that the removed side does not read", func(t *testing.T) {
		t.Parallel()
		admin, laptopGroup, laptop, f := laptopPair(t)
		_, as := openSyncPair(t, laptopGroup, f.admin.entry.id, admin)
		as.proofWait, as.closeWait = shortWait, shortWait
		sending := async(func() error { return as.Send(make([]byte, MaxDataLength)) })
		check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))
		checkCode(t, within(t, sending, networkLimit), CodeDeviceRemoved)
		checkCode(t, as.Send([]byte("late")), CodeDeviceRemoved)
	})
}

// TestRemovalFreesOpenSessionOnClose checks Y-2: Close returns at once while the removal sequence of an open session is
// still waiting for the laptop, which does not read. Close does not wait for the sequence.
func TestRemovalFreesOpenSessionOnClose(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, laptop, f := laptopPair(t)
	_, as := openSyncPair(t, laptopGroup, f.admin.entry.id, admin)
	as.proofWait, as.closeWait = shortWait, shortWait
	check(t, admin.RemoveDevice(t.Context(), laptop.entry.id, 4))

	closing := async(func() error { return as.Close() })
	check(t, within(t, closing, networkLimit))
}

// TestRemovalDuringClockStage checks criterion 2 and Y-7 in stage 3: the removal is committed while the administrator
// waits for the clock messages of the laptop. The clock stage is not watched, so the removal is found by the check that
// follows the watch, when the stage is over. The administrator then sends the notice and REFUSE, before any DATA, and its
// Accept fails with DEVICE_REMOVED.
func TestRemovalDuringClockStage(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	r := l.raw(t, l.view)
	r.send(t, encodeFrame(frameListDone, nil))
	r.until(t, frameConfirm)
	r.send(t, encodeFrame(frameConfirm, l.confirmation(t, nil)))
	req, err := readClockRequest(r.tc)
	check(t, err)

	check(t, l.admin.RemoveDevice(t.Context(), l.laptop.entry.id, 4))
	check(t, writeClockResponse(r.tc, req.payload, time.Now().UnixMilli()))
	r.send(t, encodeFrame(frameClockRequest, []byte("rawecho!")))

	var kinds []frameType
	for {
		f := r.read(t)
		kinds = append(kinds, f.kind)
		if f.kind == frameRefuse {
			break
		}
	}
	n := len(kinds)
	if n < 2 || kinds[n-2] != frameRemovalNotice || kinds[n-1] != frameRefuse {
		t.Errorf("frames after the clock request are %v, want REMOVAL_NOTICE then REFUSE at the end", kinds)
	}
	checkCode(t, r.outcome(t), CodeDeviceRemoved)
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

// TestRemovalWatcherPrunesCancelledSession checks Y-6: a session whose context has ended is not kept by the group.
// The next session that registers with the watchers leaves only the live one.
func TestRemovalWatcherPrunesCancelledSession(t *testing.T) {
	t.Parallel()
	admin, laptopGroup, _, f := laptopPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	openPairWith(ctx, t, laptopGroup, f.admin.entry.id, admin)
	cancel()
	openPair(t, laptopGroup, f.admin.entry.id, admin)
	admin.list.watchMu.Lock()
	open := len(admin.list.watchers)
	admin.list.watchMu.Unlock()
	if open != 1 {
		t.Errorf("the group has %d watchers, want 1: the cancelled session must be dropped", open)
	}
}

// TestUninformedDeviceAcceptsThenRefuses checks criterion 3 and Y-1, Y-3, Y-7: the tablet has not met an informed
// device, so it accepts the removed laptop in both directions. Once it has met the administrator, it has the removal,
// and it refuses the laptop in both directions.
func TestUninformedDeviceAcceptsThenRefuses(t *testing.T) {
	t.Parallel()
	fl := newFleet(t)
	tabletG := fl.groupOf(t, 0x51)
	laptopG := fl.groupOf(t, 0x31)
	check(t, fl.admin.RemoveDevice(t.Context(), fl.laptop.entry.id, 4))

	openPair(t, laptopG, fl.tablet.entry.id, tabletG)
	openPair(t, tabletG, fl.laptop.entry.id, laptopG)

	openPair(t, fl.admin, fl.tablet.entry.id, tabletG)
	if listsDevice(tabletG.Members(), fl.laptop.entry.id) {
		t.Fatal("the tablet still lists the laptop after it met the administrator")
	}

	ds, derr, aerr := exchangeOver(t, laptopG, fl.tablet.entry.id, tabletG)
	checkRemovedBy(t, ds, derr, aerr, true)

	ds, derr, aerr = exchangeOver(t, tabletG, fl.laptop.entry.id, laptopG)
	checkRemovedBy(t, ds, derr, aerr, false)
}

// TestRemovalCarriedByRemovedDevice checks criterion 4 and Y-1: the laptop holds the newer base and its own removal
// notice, and meets an extra tablet that has not met an informed device. The extra applies both, sends the notice and
// REFUSE 10, and refuses the session. The laptop gets ErrRemoved, in either dial direction. With a raw laptop, the
// notice comes directly before REFUSE, so no list frame follows it, because the writer of stage 2 is stopped first (X-11).
func TestRemovalCarriedByRemovedDevice(t *testing.T) {
	t.Parallel()
	fl := newFleet(t)
	extraA := fl.groupOf(t, 0x07)
	extraB := fl.groupOf(t, 0x07)
	extraC := fl.groupOf(t, 0x07)
	check(t, fl.admin.RemoveDevice(t.Context(), fl.laptop.entry.id, 4))
	payload, removed := fl.admin.removalOf(fl.laptop.entry.id)
	if !removed || payload == nil {
		t.Fatal("the administrator has no removal notice for the laptop")
	}
	// informedLaptop returns the laptop with the newer base and the notice.
	informedLaptop := func(t *testing.T) *Group {
		t.Helper()
		g := fl.groupOf(t, 0x31)
		notice := SignedObject{Kind: ObjectRemovalNotice, Bytes: payload[:signedRemovalLength]}
		if refusals := mustApply(t, g, notice); len(refusals) != 0 {
			t.Fatalf("the laptop refused the notice: %v", refusals)
		}
		return g
	}
	applied := func(t *testing.T, g *Group) {
		t.Helper()
		if listsDevice(g.Members(), fl.laptop.entry.id) {
			t.Error("the extra tablet did not apply the newer list before it refused")
		}
		if held, _ := g.removalOf(fl.laptop.entry.id); !bytes.Equal(held, payload) {
			t.Error("the extra tablet does not hold the notice that the laptop brought")
		}
	}

	t.Run("laptop dials", func(t *testing.T) {
		laptopG := informedLaptop(t)
		ds, derr, aerr := exchangeOver(t, laptopG, fl.extra.entry.id, extraA)
		checkRemovedBy(t, ds, derr, aerr, true)
		applied(t, extraA)
	})

	t.Run("laptop accepts", func(t *testing.T) {
		laptopG := informedLaptop(t)
		ds, derr, aerr := exchangeOver(t, extraC, fl.laptop.entry.id, laptopG)
		checkRemovedBy(t, ds, derr, aerr, false)
		applied(t, extraC)
	})

	t.Run("raw laptop", func(t *testing.T) {
		view, ok := informedLaptop(t).viewOfList()
		if !ok {
			t.Fatal("the laptop has no list")
		}
		dconn, lconn := pipeConns()
		r := startRaw(t, extraB, memberIdentity(t, 0x31), view, dconn, lconn)
		sendListObject(t, r, ObjectBase, view.base)
		notices := 0
		for _, o := range view.held {
			if o.Kind == ObjectRemovalNotice {
				notices++
			}
			sendListObject(t, r, o.Kind, o.Bytes)
		}
		if notices != 1 {
			t.Fatalf("the laptop sends %d removal notices, want 1", notices)
		}
		r.send(t, encodeFrame(frameListDone, nil))

		frames := r.until(t, frameRefuse)
		n := len(frames)
		if n < 2 || frames[n-2].kind != frameRemovalNotice {
			t.Fatalf("the frames are %v, want REMOVAL_NOTICE then REFUSE at the end", frameKinds(frames))
		}
		if slices.Contains(frameKinds(frames[:n-2]), frameRemovalNotice) {
			t.Errorf("the frames are %v, want one REMOVAL_NOTICE", frameKinds(frames))
		}
		if !bytes.Equal(frames[n-2].payload, payload) {
			t.Error("the notice is not the removal payload of the administrator")
		}
		if got := refusalError(frames[n-1]).Code; got != CodeDeviceRemoved {
			t.Errorf("REFUSE %s, want %s", got, CodeDeviceRemoved)
		}
		if f, err := readFrame(r.tc, anyFrame); err == nil {
			t.Errorf("a frame of type %v follows the REFUSE", f.kind)
		}
		checkCode(t, r.outcome(t), CodeDeviceRemoved)
		applied(t, extraB)
	})
}

// TestRemovalUnconfirmedShrinksThroughSessions checks criterion 5: after a removal, the answer of RemovalUnconfirmed
// on the administrator loses exactly the device that has just had a session with it, until it is empty. It is tried
// with the administrator dialling and with the other devices dialling.
func TestRemovalUnconfirmedShrinksThroughSessions(t *testing.T) {
	t.Parallel()
	for _, adminDials := range []bool{true, false} {
		name := "the others dial"
		if adminDials {
			name = "the administrator dials"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fl := newFleet(t)
			others := []struct {
				id DeviceID
				g  *Group
			}{
				{fl.phone.entry.id, fl.groupOf(t, 0x81)},
				{fl.tablet.entry.id, fl.groupOf(t, 0x51)},
				{fl.extra.entry.id, fl.groupOf(t, 0x07)},
			}
			check(t, fl.admin.RemoveDevice(t.Context(), fl.laptop.entry.id, 4))
			waiting := []DeviceID{fl.phone.entry.id, fl.tablet.entry.id, fl.extra.entry.id}
			wantUnconfirmed(t, fl.admin, fl.laptop.entry.id, slices.Clone(waiting)...)

			for i, other := range others {
				if adminDials {
					openPair(t, fl.admin, other.id, other.g)
				} else {
					openPair(t, other.g, fl.admin.identity.DeviceID(), fl.admin)
				}
				wantUnconfirmed(t, fl.admin, fl.laptop.entry.id, slices.Clone(waiting[i+1:])...)
			}
		})
	}
}

// frameKinds returns the types of the frames, for a message of a failed check.
func frameKinds(frames []frame) []frameType {
	kinds := make([]frameType, 0, len(frames))
	for _, f := range frames {
		kinds = append(kinds, f.kind)
	}
	return kinds
}

// TestRemovePersonRefusesEachDevice checks criteria 2 and 3 for a person with two devices: the administrator removes the
// second person, that is the tablet and the second tablet. The laptop is informed first. Each device of the person is
// refused by the informed laptop and by the administrator, with its removal in the chain.
func TestRemovePersonRefusesEachDevice(t *testing.T) {
	t.Parallel()
	fl := newFleet(t)
	laptopG := fl.groupOf(t, 0x31)
	tabletG := fl.groupOf(t, 0x51)
	extraG := fl.groupOf(t, 0x07)
	check(t, fl.admin.RemovePerson(t.Context(), personID(fl.f.person2), map[DeviceID]uint64{
		fl.tablet.entry.id: 4, fl.extra.entry.id: 4,
	}))
	openPair(t, fl.admin, fl.laptop.entry.id, laptopG)

	for _, x := range []struct {
		d listDevice
		g *Group
	}{{fl.tablet, tabletG}, {fl.extra, extraG}} {
		ds, derr, aerr := exchangeOver(t, x.g, fl.laptop.entry.id, laptopG)
		checkRemovedBy(t, ds, derr, aerr, true)
		ds, derr, aerr = exchangeOver(t, x.g, fl.admin.identity.DeviceID(), fl.admin)
		checkRemovedBy(t, ds, derr, aerr, true)
	}
	for _, d := range []listDevice{fl.tablet, fl.extra} {
		if listsDevice(fl.admin.Members(), d.entry.id) {
			t.Errorf("the administrator still lists a device of the removed person")
		}
	}
}

// TestRemovalForgedNoticeRefused checks criterion 6 and Y-3, Y-4: a notice whose signature is not the group signing key
// is refused with BAD_SIGNATURE, whoever signed it: a random key, the administrator's transport key, or the transport key
// of the removed laptop. It is tried as a REMOVAL_NOTICE frame and as a notice in the list exchange, where the other
// device receives REFUSE 7 (MALFORMED_MESSAGE). Nothing is changed.
func TestRemovalForgedNoticeRefused(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	random, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{0x5a}, seedLength))
	check(t, err)
	cases := []struct {
		name string
		key  *mldsa.PrivateKey
	}{
		{"random key", random},
		{"transport key of the administrator", l.f.admin.transport},
		{"transport key of the removed laptop", l.laptop.transport},
	}
	for _, tc := range cases {
		t.Run("frame signed by the "+tc.name, func(t *testing.T) {
			r := l.raw(t, l.view)
			payload := slices.Concat(sealNotice(t, tc.key, l.f.noticeBody(2, l.laptop.entry.id, 4)).raw, []byte{0})
			r.send(t, encodeFrame(frameRemovalNotice, payload))
			r.refused(t, CodeMalformedMessage)
			checkCode(t, r.outcome(t), BadSignature)
		})
		t.Run("list notice signed by the "+tc.name, func(t *testing.T) {
			fresh := newLaptopSetup(t)
			r := fresh.raw(t, fresh.view)
			r.object(t, sealNotice(t, tc.key, fresh.f.noticeBody(2, fresh.laptop.entry.id, 4)))
			r.send(t, encodeFrame(frameListDone, nil))
			r.refused(t, CodeMalformedMessage)
			checkCode(t, r.outcome(t), BadSignature)
			if !listsDevice(fresh.admin.Members(), fresh.laptop.entry.id) {
				t.Error("the forged notice changed the list of the administrator")
			}
		})
	}
}

// TestRemovalNoticeNamingAnotherDeviceRefused checks Y-4: a notice that is signed by the group key but names the phone,
// not the device that sent it, is refused. It is not taken as the removal of the sender, so the sender gets no
// ErrRemoved.
func TestRemovalNoticeNamingAnotherDeviceRefused(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	r := l.raw(t, l.view)
	payload := slices.Concat(sealNotice(t, l.f.groupKey, l.f.noticeBody(2, l.f.phone.entry.id, 4)).raw, []byte{0})
	r.send(t, encodeFrame(frameRemovalNotice, payload))
	r.refused(t, CodeMalformedMessage)
	err := r.outcome(t)
	checkCode(t, err, CodeMalformedMessage)
	if errors.Is(err, ErrRemoved) {
		t.Errorf("the error %v carries ErrRemoved for a notice that names another device", err)
	}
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
