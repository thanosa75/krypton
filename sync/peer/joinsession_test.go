package peer

// The tests of joinsession.go. Each test names the obligation JS-n of the header of joinsession.go that it pins.
// The join runs over net.Pipe, which holds no network, under testing/synctest with a fake clock, so no test
// sleeps and nothing leaves this computer. A test that must send a message the honest code never sends drives
// the other side by hand (handShake and the helpers below) over the same kind of pipe.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// joinRig is one join of the scenario: the admin's group with its store, a new device, and an invitation
// with its code. ctx ends the whole test; cancel is called at the end of the test body.
type joinRig struct {
	t      *testing.T
	ctx    context.Context
	cancel context.CancelFunc
	c      *joinCase
	clock  *fakeClock
	inv    *Invitation
	code   JoinCode
}

// newJoinRig returns a join rig with a fresh invitation whose code the new device has typed.
func newJoinRig(t *testing.T) *joinRig {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	c := newJoinCase(t)
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, ctx, clock, DefaultSettings())
	return &joinRig{t: t, ctx: ctx, cancel: cancel, c: c, clock: clock, inv: inv, code: openCode(t, inv)}
}

// opts returns the options of the new device with the code of the rig.
func (rig *joinRig) opts() JoinOptions {
	return JoinOptions{Identity: rig.c.newcomer, Code: rig.code, Inviter: rig.c.adminID, DeviceName: "Laptop 2"}
}

// joinOutcome is the result of JoinGroup; requestOutcome is the result of AcceptJoin.
type joinOutcome struct {
	g   *Group
	err error
}

type requestOutcome struct {
	r   *JoinRequest
	err error
}

// joinSetup is one join run: the inviting group and invitation, the context of the inviting side, the options
// of the new device, and the hooks of both sides.
type joinSetup struct {
	group  *Group
	inv    *Invitation
	admin  context.Context
	opts   JoinOptions
	newH   joinHook
	adminH joinHook
}

// run starts the new device and the inviting side over a pipe. It returns their outcomes.
func (rig *joinRig) run(s joinSetup) (<-chan joinOutcome, <-chan requestOutcome) {
	nc, ic := net.Pipe()
	newcomer := async(func() joinOutcome {
		g, err := joinGroup(rig.ctx, nc, s.opts, rig.clock, s.newH)
		return joinOutcome{g: g, err: err}
	})
	admin := async(func() requestOutcome {
		r, err := acceptJoin(s.admin, ic, s.group, s.inv, s.adminH)
		return requestOutcome{r: r, err: err}
	})
	return newcomer, admin
}

// joinAndApprove runs the join to its end with the approval of the admin, and returns the new device's group.
func (rig *joinRig) joinAndApprove(t *testing.T, s joinSetup) (*Group, *JoinRequest) {
	t.Helper()
	nc, ac := rig.run(s)
	ro := within(t, ac, networkLimit)
	check(t, ro.err)
	approve := async(func() error { return ro.r.Approve(rig.ctx, okApproval()) })
	no := within(t, nc, networkLimit)
	check(t, no.err)
	if err := within(t, approve, networkLimit); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	return no.g, ro.r
}

// sentRecorder records the frames that a hook sees as sent, and their payloads.
type sentRecorder struct {
	mu     sync.Mutex
	kinds  []frameType
	bodies [][]byte
}

func (r *sentRecorder) hook(sent bool, kind frameType, payload []byte) error {
	if !sent {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, kind)
	r.bodies = append(r.bodies, bytes.Clone(payload))
	return nil
}

func (r *sentRecorder) seen() []frameType {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.kinds)
}

// errJoinCut is the cause of a cut at one message in TestJoinCutAtEachMessage.
var errJoinCut = &Error{Code: CodeConnectionFailed, Err: net.ErrClosed}

// joinCutAt returns a hook that cuts the connection at the n-th message sent (0 is the first). Received frames
// are not counted.
func joinCutAt(n int) (joinHook, *int) {
	count := new(int)
	return func(sent bool, _ frameType, _ []byte) error {
		if !sent {
			return nil
		}
		k := *count
		*count++
		if k == n {
			return errJoinCut
		}
		return nil
	}, count
}

// awaitRequest waits for the request and fails the test when it does not come.
func awaitRequest(t *testing.T, ch <-chan requestOutcome) *JoinRequest {
	t.Helper()
	ro := within(t, ch, networkLimit)
	check(t, ro.err)
	return ro.r
}

// requireOpen fails when the request has ended.
func requireOpen(t *testing.T, r *JoinRequest) {
	t.Helper()
	select {
	case <-r.Done():
		t.Fatalf("the request ended: %v", r.Err())
	default:
	}
}

// requireEnded waits until the request has ended, and returns its error.
func requireEnded(t *testing.T, r *JoinRequest) error {
	t.Helper()
	select {
	case <-r.Done():
	case <-time.After(networkLimit):
		t.Fatal("the request did not end")
	}
	return r.Err()
}

// ---- Hand-driven messages: the newcomer and the inviter as the tests need them ----

// handShake runs the TLS handshake of a join by hand, over conn, with the identity id. It returns the
// connection, the identifier of the other device, and the exporter of the connection.
func handShake(t *testing.T, conn net.Conn, id *Identity, dialler bool) (*tls.Conn, DeviceID, [joinIdentifierLen]byte) {
	t.Helper()
	tc, peer, err := negotiateWith(t.Context(), conn, id, dialler, joinProfile())
	check(t, err)
	raw, err := joinExporterValue(tc.ConnectionState())
	check(t, err)
	var exp [joinIdentifierLen]byte
	copy(exp[:], raw)
	return tc, peer, exp
}

// sendFrame writes one frame of a join by hand.
func sendFrame(t *testing.T, tc *tls.Conn, kind frameType, payload []byte) {
	t.Helper()
	_, err := tc.Write(encodeFrame(kind, payload))
	check(t, err)
}

// readFrameOf reads one frame by hand, and fails the test when it is not of the kind wanted.
func readFrameOf(t *testing.T, tc *tls.Conn, kind frameType) []byte {
	t.Helper()
	f, err := readFrame(tc, joinWire)
	check(t, err)
	if f.kind != kind {
		t.Fatalf("frame %d, want %d", f.kind, kind)
	}
	return f.payload
}

// openingBytes returns the encoded opening of id, with a new nonce and the name given.
func openingBytes(t *testing.T, id *Identity, name string) []byte {
	t.Helper()
	o, err := ownOpening(id, name)
	check(t, err)
	b, err := o.encode()
	check(t, err)
	return b
}

// listPart returns a LIST_PART or JOIN_PACKAGE payload: the kind, the total and the offset, then the data.
func listPart(kind ObjectKind, total, offset uint32, data []byte) []byte {
	p := make([]byte, listPartHeadLength, listPartHeadLength+len(data))
	p[0] = byte(kind)
	binary.BigEndian.PutUint32(p[1:5], total)
	binary.BigEndian.PutUint32(p[5:9], offset)
	return append(p, data...)
}

// scriptedInviter plays the inviting side of a join by hand, over conn, up to the point where the test takes
// over: it answers the proof and the commitment of the newcomer, and it sends its opening. The commitment covers
// commitOver, which is the opening itself when nil; a different one makes a commitment that does not match.
func scriptedInviter(t *testing.T, conn net.Conn, inviter *Identity, code JoinCode, opening []byte, commitOver []byte) (*tls.Conn, DeviceID, [joinIdentifierLen]byte) {
	t.Helper()
	tc, peer, exp := handShake(t, conn, inviter, false)
	binding := JoinBinding{Exporter: exp, Newcomer: [joinIdentifierLen]byte(peer), Inviter: [joinIdentifierLen]byte(inviter.DeviceID())}
	readFrameOf(t, tc, frameJoinProof)
	mac, err := code.InviterProof(binding)
	check(t, err)
	sendFrame(t, tc, frameJoinProof, mac)
	readFrameOf(t, tc, frameJoinCommit)
	if commitOver == nil {
		commitOver = opening
	}
	commit := joinCommitment(labelJoinCommitInviter, exp, commitOver)
	sendFrame(t, tc, frameJoinCommit, commit[:])
	readFrameOf(t, tc, frameJoinOpen)
	sendFrame(t, tc, frameJoinOpen, opening)
	return tc, peer, exp
}

// scriptedNewcomer plays the new device of a join by hand, over conn, up to the point where the test takes
// over: it sends its proof, answers the commitment of the inviter, and sends its opening. The commitment covers
// commitOver, which is the opening itself when nil.
func scriptedNewcomer(t *testing.T, conn net.Conn, newcomer *Identity, code JoinCode, opening []byte, commitOver []byte) (*tls.Conn, [joinIdentifierLen]byte) {
	t.Helper()
	tc, peer, exp := handShake(t, conn, newcomer, true)
	binding := JoinBinding{Exporter: exp, Newcomer: [joinIdentifierLen]byte(newcomer.DeviceID()), Inviter: [joinIdentifierLen]byte(peer)}
	mac, err := code.NewcomerProof(binding)
	check(t, err)
	sendFrame(t, tc, frameJoinProof, mac)
	readFrameOf(t, tc, frameJoinProof)
	if commitOver == nil {
		commitOver = opening
	}
	commit := joinCommitment(labelJoinCommitNewcomer, exp, commitOver)
	sendFrame(t, tc, frameJoinCommit, commit[:])
	readFrameOf(t, tc, frameJoinCommit)
	sendFrame(t, tc, frameJoinOpen, opening)
	readFrameOf(t, tc, frameJoinOpen)
	return tc, exp
}

// ---- Tests ----

// JS-1, JS-2, JS-6, JS-7, JS-8: a whole join, then a session with a third device over the joined group.
func TestJoinCompleteThenSessionWithThirdDevice(t *testing.T) {
	var g, thirdGroup, adminGroup *Group
	var joinedID DeviceID
	var adminID DeviceID
	// The joins run in the bubble, where the fake clock is used. The sessions run after it: Dial and Accept read
	// the system clock, which the bubble sets to 2000.
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		g, _ = rig.joinAndApprove(t, joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts()})
		if g == nil {
			t.Fatal("the join returned no group")
		}
		if g.ID() != rig.c.admin.ID() {
			t.Fatal("the joined device has another group")
		}
		// A third device joins through the administrator, and then it has a session with the device that
		// joined first, which holds the group too.
		third, _ := freshNewcomer(t, 0x33)
		inv2 := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		opts := JoinOptions{Identity: third, Code: openCode(t, inv2), Inviter: rig.c.adminID, DeviceName: "Tablet"}
		thirdGroup, _ = rig.joinAndApprove(t, joinSetup{group: rig.c.admin, inv: inv2, admin: rig.ctx, opts: opts})
		if thirdGroup == nil {
			t.Fatal("the third device got no group")
		}
		adminGroup, joinedID, adminID = rig.c.admin, rig.c.newcomer.DeviceID(), rig.c.adminID
	})
	// The joined device learns the list, with the third device, in a session with the administrator.
	dconn, lconn := net.Pipe()
	_, derr, aerr := exchangeConns(t, g, adminID, adminGroup, dconn, lconn)
	if derr != nil || aerr != nil {
		t.Fatalf("session of the joined device with the administrator: dialler %v, listener %v", derr, aerr)
	}
	dconn, lconn = net.Pipe()
	ds, derr, aerr := exchangeConns(t, thirdGroup, joinedID, g, dconn, lconn)
	if derr != nil || aerr != nil {
		t.Fatalf("session with the joined device: dialler %v, listener %v", derr, aerr)
	}
	if ds == nil {
		t.Fatal("no session")
	}
}

// JS-3: before the approval the inviting side sends only its proof, its commitment and its opening, and the
// opening has no name. The group's store is not changed either.
func TestJoinSendsNothingOfTheGroupBeforeApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		before := groupSnapshot(rig.c.adminStore)
		rec := &sentRecorder{}
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts(), adminH: rec.hook})
		r := awaitRequest(t, ac)
		requireOpen(t, r)
		for _, k := range rec.seen() {
			if k != frameJoinProof && k != frameJoinCommit && k != frameJoinOpen {
				t.Fatalf("the inviting side sent frame %d before the approval", k)
			}
		}
		open := rec.bodies[len(rec.bodies)-1]
		o, err := parseJoinOpening(open)
		check(t, err)
		if o.name != "" {
			t.Fatal("the opening of the inviting side has a device name")
		}
		requireUnchanged(t, rig.c.adminStore, before)
		// The request is ended with a rejection, so that both sides finish before the test does.
		check(t, r.Reject(rig.ctx))
		no := within(t, nc, networkLimit)
		checkCode(t, no.err, JoinRejected)
	})
}

// JS-9: a rejection of the inviting side ends the join on both sides and stores nothing.
func TestJoinRejected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts()})
		r := awaitRequest(t, ac)
		check(t, r.Reject(rig.ctx))
		no := within(t, nc, networkLimit)
		checkCode(t, no.err, JoinRejected)
		checkCode(t, requireEnded(t, r), JoinRejected)
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
	})
}

// JS-11: without a JOIN_OPEN, the request ends when its time has passed: JOIN_DECISION 4 reaches the new device.
func TestJoinNoAnswerEndsWithInvitation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts()})
		r := awaitRequest(t, ac)
		// The time passes with no answer: the clock runs past the lifetime and the proof time.
		// Both devices wait until the join is idle, so that the clock jump is not seen while a message is in flight.
		synctest.Wait()
		rig.clock.Advance(time.Hour)
		checkCode(t, requireEnded(t, r), TimedOut)
		no := within(t, nc, networkLimit)
		checkCode(t, no.err, InvitationEnded)
	})
}

// JS-10, JS-12: the app closes while the request waits. Both sides end with an error and store nothing.
func TestJoinAppCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		actx, acancel := context.WithCancel(rig.ctx)
		defer acancel()
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: actx, opts: rig.opts()})
		r := awaitRequest(t, ac)
		acancel()
		if err := requireEnded(t, r); err == nil {
			t.Fatal("the request ended without an error after the app closed")
		}
		if no := within(t, nc, networkLimit); no.err == nil {
			t.Fatal("the new device completed after the app closed")
		}
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
	})
}

// JS-4: a wrong code is refused by the proof, before anything is sent and before the code is used up.
func TestJoinWrongCodeRefusedBeforeApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		other := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		o := rig.opts()
		o.Code = openCode(t, other)
		rec := &sentRecorder{}
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: o, adminH: rec.hook})
		ro := within(t, ac, networkLimit)
		checkCode(t, ro.err, WrongCode)
		if len(rec.seen()) != 0 {
			t.Fatalf("the inviting side sent %d frames for a wrong code", len(rec.seen()))
		}
		if no := within(t, nc, networkLimit); no.err == nil {
			t.Fatal("the new device completed with a wrong code")
		}
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
		// The proof was refused, not the invitation: the code is still taken from it.
		if _, err := rig.inv.Code(); err != nil {
			t.Fatalf("the invitation ended with a wrong proof: %v", err)
		}
	})
}

// JS-8: the sealed keys are opened only with the code and the exporter of the connection. Neither of them alone
// and no other code opens them.
func TestJoinKeysSealedWithCodeSecret(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		var sealed []byte
		seen := func(sent bool, kind frameType, payload []byte) error {
			if !sent && kind == frameJoinPackage && len(payload) > listPartHeadLength && payload[0] == byte(kindSealedKeys) {
				sealed = bytes.Clone(payload[listPartHeadLength:])
			}
			return nil
		}
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts(), newH: seen})
		r := awaitRequest(t, ac)
		check(t, r.Approve(rig.ctx, okApproval()))
		check(t, within(t, nc, networkLimit).err)
		if sealed == nil {
			t.Fatal("no sealed keys were received")
		}
		var zero [joinIdentifierLen]byte
		if _, err := openJoinKeys(rig.code, zero, sealed); err == nil {
			t.Fatal("the keys opened with the code and no exporter")
		}
		other := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		if _, err := openJoinKeys(openCode(t, other), zero, sealed); err == nil {
			t.Fatal("the keys opened with another code")
		}
	})
}

// JS-7: an approval without the confirmed number is refused before anything is sent, and the request stays open.
func TestJoinApprovalNeedsConfirmedNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		before := groupSnapshot(rig.c.adminStore)
		rec := &sentRecorder{}
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts(), adminH: rec.hook})
		r := awaitRequest(t, ac)
		bad := okApproval()
		bad.NumberConfirmed = false
		if err := r.Approve(rig.ctx, bad); err == nil {
			t.Fatal("an approval without the confirmed number was accepted")
		}
		requireOpen(t, r)
		if slices.Contains(rec.seen(), frameJoinDecision) {
			t.Fatal("a decision was sent for an approval that was refused")
		}
		requireUnchanged(t, rig.c.adminStore, before)
		check(t, r.Approve(rig.ctx, okApproval()))
		check(t, within(t, nc, networkLimit).err)
	})
}

// JS-7: only an administrator approves. A device that is not one gets NOT_ADMIN, sends nothing, and the request
// stays open until it is rejected.
func TestJoinNotAdmin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		joined, _ := rig.joinAndApprove(t, joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts()})
		third, _ := freshNewcomer(t, 0x34)
		inv2 := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		o := JoinOptions{Identity: third, Code: openCode(t, inv2), Inviter: joined.Identity().DeviceID(), DeviceName: "Tablet"}
		rec := &sentRecorder{}
		nc, ac := rig.run(joinSetup{group: joined, inv: inv2, admin: rig.ctx, opts: o, adminH: rec.hook})
		r := awaitRequest(t, ac)
		checkCode(t, r.Approve(rig.ctx, okApproval()), NotAdmin)
		requireOpen(t, r)
		if slices.Contains(rec.seen(), frameJoinDecision) {
			t.Fatal("a decision was sent by a device that is not an administrator")
		}
		check(t, r.Reject(rig.ctx))
		checkCode(t, within(t, nc, networkLimit).err, JoinRejected)
	})
}

// acceptOn runs the inviting side of a join over conn, as the admin, and returns its outcome.
func (rig *joinRig) acceptOn(conn net.Conn, hook joinHook) <-chan requestOutcome {
	return async(func() requestOutcome {
		r, err := acceptJoin(rig.ctx, conn, rig.c.admin, rig.inv, hook)
		return requestOutcome{r: r, err: err}
	})
}

// joinOn runs the new device of a join over conn, with the options given, and returns its outcome.
func (rig *joinRig) joinOn(conn net.Conn, o JoinOptions, hook joinHook) <-chan joinOutcome {
	return async(func() joinOutcome {
		g, err := joinGroup(rig.ctx, conn, o, rig.clock, hook)
		return joinOutcome{g: g, err: err}
	})
}

// JS-5: a commitment that does not cover the opening is refused, on both sides of the join.
func TestJoinCommitmentMismatch(t *testing.T) {
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			ac := rig.acceptOn(ic, nil)
			opening := openingBytes(t, rig.c.newcomer, "Laptop 2")
			scriptedNewcomer(t, nc, rig.c.newcomer, rig.code, opening, openingBytes(t, rig.c.newcomer, "Laptop 2"))
			checkCode(t, within(t, ac, networkLimit).err, CommitmentMismatch)
		})
	})
	t.Run("new device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			nh := rig.joinOn(nc, rig.opts(), nil)
			adminOpening := openingBytes(t, rig.c.admin.Identity(), "")
			scriptedInviter(t, ic, rig.c.admin.Identity(), rig.code, adminOpening, openingBytes(t, rig.c.admin.Identity(), ""))
			checkCode(t, within(t, nh, networkLimit).err, CommitmentMismatch)
		})
	})
}

// JS-6: an opening whose transport key is not the key of the other device is refused, on both sides.
func TestJoinOpeningKeyMismatch(t *testing.T) {
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			ac := rig.acceptOn(ic, nil)
			// The opening carries the keys of another device, and its commitment matches it.
			scriptedNewcomer(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.admin.Identity(), "Laptop 2"), nil)
			checkCode(t, within(t, ac, networkLimit).err, IdentityMismatch)
		})
	})
	t.Run("new device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			nh := rig.joinOn(nc, rig.opts(), nil)
			scriptedInviter(t, ic, rig.c.admin.Identity(), rig.code, openingBytes(t, rig.c.newcomer, ""), nil)
			checkCode(t, within(t, nh, networkLimit).err, IdentityMismatch)
		})
	})
}

// JS-2: JOIN_READY before the approval is out of order, and the inviting side refuses it.
func TestJoinReadyBeforeApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		nc, ic := net.Pipe()
		ac := rig.acceptOn(ic, nil)
		tc, _ := scriptedNewcomer(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.newcomer, "Laptop 2"), nil)
		r := awaitRequest(t, ac)
		// The REFUSE is read while the request ends: net.Pipe has no buffer, so the inviting side's write waits
		// for this read.
		sendFrame(t, tc, frameJoinReady, nil)
		refused := async(func() frame {
			f, _ := readFrame(tc, func(frameType) bool { return true })
			return f
		})
		checkCode(t, requireEnded(t, r), CodeMessageOutOfOrder)
		if got := within(t, refused, networkLimit); got.kind != frameRefuse {
			t.Fatalf("the new device read frame type %d, want REFUSE", got.kind)
		}
	})
}

// JS-2: a message of a session, sent inside a join, is out of order. The inviting side refuses it, and a new
// device that gets one ends with the same code.
func TestJoinNormalFramesRefused(t *testing.T) {
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			ac := rig.acceptOn(ic, nil)
			tc, _ := scriptedNewcomer(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.newcomer, "Laptop 2"), nil)
			r := awaitRequest(t, ac)
			sendFrame(t, tc, frameListPart, listPart(ObjectLink, 1, 0, []byte{0}))
			checkCode(t, requireEnded(t, r), CodeMessageOutOfOrder)
		})
	})
	t.Run("new device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			nh := rig.joinOn(nc, rig.opts(), nil)
			tc, _, _ := handShake(t, ic, rig.c.admin.Identity(), false)
			readFrameOf(t, tc, frameJoinProof)
			sendFrame(t, tc, frameListPart, listPart(ObjectLink, 1, 0, []byte{0}))
			checkCode(t, within(t, nh, networkLimit).err, CodeMessageOutOfOrder)
		})
	})
}

// JS-9: a decision 2 or 3 from the new device ends the request with NUMBERS_DIFFER or JOIN_REJECTED. On the new
// device, a failed Confirm check sends that decision and ends the join with the same error.
func TestJoinNewcomerDecisionsTwoAndThree(t *testing.T) {
	cases := []struct {
		name     string
		decision byte
		want     Code
	}{
		{"decision 2 numbers differ", joinNumbersDiffer, NumbersDiffer},
		{"decision 3 rejected", joinRejected, JoinRejected},
	}
	for _, c := range cases {
		t.Run("inviting side, "+c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				nc, ic := net.Pipe()
				ac := rig.acceptOn(ic, nil)
				tc, _ := scriptedNewcomer(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.newcomer, "Laptop 2"), nil)
				r := awaitRequest(t, ac)
				sendFrame(t, tc, frameJoinDecision, []byte{c.decision})
				checkCode(t, requireEnded(t, r), c.want)
			})
		})
		t.Run("new device, "+c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				nc, ic := net.Pipe()
				ac := rig.acceptOn(ic, nil)
				o := rig.opts()
				o.Confirm = func() error {
					if c.decision == joinNumbersDiffer {
						return &Error{Code: NumbersDiffer, Err: errNumbersDiffer}
					}
					return &Error{Code: CodeInvalidArgument, Err: errNewcomerRejected}
				}
				nh := rig.joinOn(nc, o, nil)
				r := awaitRequest(t, ac)
				checkCode(t, within(t, nh, networkLimit).err, c.want)
				checkCode(t, requireEnded(t, r), c.want)
			})
		})
	}
}

// JS-1: the inviter's certificate must be the expected device. Another device gets WRONG_DEVICE_KEY, and nothing
// is sent.
func TestJoinWrongInviterCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		other, _ := freshNewcomer(t, 0x35)
		o := rig.opts()
		o.Inviter = other.DeviceID()
		nc, ic := net.Pipe()
		nh := rig.joinOn(nc, o, nil)
		// The inviting side listens: it must receive nothing, and it fails when the new device closes.
		ac := rig.acceptOn(ic, nil)
		checkCode(t, within(t, nh, networkLimit).err, CodeWrongDeviceKey)
		if ro := within(t, ac, networkLimit); ro.err == nil {
			t.Fatal("the inviting side completed a join with another device")
		}
	})
}

// JS-8: a JOIN_PACKAGE that carries a kind 8 object is malformed for a join.
func TestJoinPackageRefusesKindEight(t *testing.T) {
	testPackageFrame(t, listPart(kindKeyMessage, 10, 0, make([]byte, 10)))
}

// JS-8: a JOIN_PACKAGE part whose total is above the size of a join is malformed.
func TestJoinPackageTooLarge(t *testing.T) {
	testPackageFrame(t, listPart(kindSealedKeys, joinPackageMaxLength+1, 0, nil))
}

// testPackageFrame runs a join up to the package, and sends part as the first package frame. The new device
// must end with MALFORMED_MESSAGE.
func testPackageFrame(t *testing.T, part []byte) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		nc, ic := net.Pipe()
		nh := rig.joinOn(nc, rig.opts(), nil)
		tc, _, _ := scriptedInviter(t, ic, rig.c.admin.Identity(), rig.code, openingBytes(t, rig.c.admin.Identity(), ""), nil)
		sendFrame(t, tc, frameJoinDecision, []byte{joinApproved})
		readFrameOf(t, tc, frameJoinReady)
		sendFrame(t, tc, frameJoinPackage, part)
		checkCode(t, within(t, nh, networkLimit).err, CodeMalformedMessage)
	})
}

// JS-8: the sealed keys come once, and last. A second sealed-keys part is malformed.
func TestJoinPackageRefusesTwoSealedKeys(t *testing.T) {
	a := &listAssembler{join: true}
	sealed := []byte("sealed")
	total, err := u32Length(uint64(len(sealed)))
	check(t, err)
	check(t, a.part(listPart(kindSealedKeys, total, 0, sealed)))
	if !a.sealedSeen {
		t.Fatal("the first sealed keys were not kept")
	}
	checkCode(t, a.part(listPart(kindSealedKeys, total, 0, sealed)), CodeMalformedMessage)
}

// JS-12: the join is cut at each message. A cut before JOIN_DONE leaves both sides without the new group. A cut
// at JOIN_DONE leaves the new device with its group, and the inviting side has not confirmed it.
func TestJoinCutAtEachMessage(t *testing.T) {
	t.Run("new device", func(t *testing.T) {
		// The new device sends five messages: JOIN_PROOF, JOIN_COMMIT, JOIN_OPEN, JOIN_READY and JOIN_DONE.
		for n := range 5 {
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				hook, _ := joinCutAt(n)
				if completed := cutCase(t, hook, nil, n < 4, n < 4); completed {
					t.Fatal("the join completed with a cut")
				}
			})
		}
	})
	t.Run("inviting side", func(t *testing.T) {
		// The inviting side sends JOIN_PROOF, JOIN_COMMIT, JOIN_OPEN, JOIN_DECISION and then the package. The
		// loop ends with the first cut that lies after the last message, where the join completes.
		for m := 0; ; m++ {
			if m > 40 {
				t.Fatal("the join never completed")
			}
			hook, _ := joinCutAt(m)
			completed := false
			t.Run(fmt.Sprint(m), func(t *testing.T) {
				completed = cutCase(t, nil, hook, true, m < 4)
			})
			if completed {
				break
			}
		}
	})
}

// cutCase runs one join whose hook cuts it, and checks what the cut leaves. It reports whether the join
// completed. checkNewcomer and checkAdmin say whether the store of that side must be unchanged.
func cutCase(t *testing.T, newH, adminH joinHook, checkNewcomer, checkAdmin bool) (completed bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		nc, ac := rig.run(joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts(), newH: newH, adminH: adminH})
		adminErr := make(chan error, 1)
		ro := within(t, ac, networkLimit)
		if ro.err != nil {
			adminErr <- ro.err
		} else {
			go func() { adminErr <- ro.r.Approve(rig.ctx, okApproval()) }()
		}
		no := within(t, nc, networkLimit)
		ae := within(t, adminErr, networkLimit)
		if no.err == nil {
			completed = true
			check(t, ae)
			return
		}
		if ae == nil {
			t.Fatal("the inviting side did not end with the cut")
		}
		if checkNewcomer {
			requireUnchanged(t, rig.c.store, beforeNew)
		}
		if checkAdmin {
			requireUnchanged(t, rig.c.adminStore, beforeAdmin)
		}
	})
	return completed
}
