package peer

// The tests of joinsession.go. Each test names the obligation JS-n of the header of joinsession.go that it pins.
// Most joins run over net.Pipe, which holds no network, under testing/synctest with fake clocks, so no test
// sleeps and nothing leaves this computer. TestJoinCompleteThenSessionWithThirdDevice uses loopback TCP. A test
// that must send a message the honest code never sends drives the other side by hand (handShake and the helpers
// below) over the same kind of pipe.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// joinRig is one join of the scenario: the admin's group with its store, a new device, and an invitation
// with its code. clock is the clock of the invitation and so of the inviting side; newClock is the clock of the
// new device, so that a test can move one side on alone. ctx ends the whole test; invCancel ends the context
// of the invitation.
type joinRig struct {
	t         *testing.T
	ctx       context.Context
	cancel    context.CancelFunc
	invCancel context.CancelFunc
	c         *joinCase
	clock     *fakeClock
	newClock  *fakeClock
	inv       *Invitation
	code      JoinCode
}

// cachedNewcomer is freshNewcomer(t, 0x31) with the keys made once.
var cachedNewcomer = sync.OnceValues(func() (*Identity, error) {
	return create(context.Background(), newMemoryStore(), 0, memberSeeds(0x31))
})

// cachedJoinCase is newJoinCase with the group and the new device made once: each join gets its own copies of
// their stores. ML-DSA keys and signatures are slow under the race detector, and the push gate repeats the tests.
func cachedJoinCase(t *testing.T) *joinCase {
	t.Helper()
	adminStore, admin, _ := scenarioCopy(t)
	made, err := cachedNewcomer()
	check(t, err)
	st := copyStore(made.store.(*memoryStore))
	id := copyIdentity(made, st)
	return &joinCase{
		admin: admin, adminStore: adminStore, adminID: admin.Identity().DeviceID(),
		newcomer: id, store: st, opening: openingOf(id),
	}
}

// newJoinRig returns a join rig with a fresh invitation whose code the new device has typed.
func newJoinRig(t *testing.T) *joinRig {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ictx, icancel := context.WithCancel(ctx)
	c := cachedJoinCase(t)
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, ictx, clock, DefaultSettings())
	return &joinRig{
		t: t, ctx: ctx, cancel: cancel, invCancel: icancel, c: c,
		clock: clock, newClock: newFakeClock(invitationStart), inv: inv, code: openCode(t, inv),
	}
}

// opts returns the options of the new device with the code of the rig.
func (rig *joinRig) opts() JoinOptions {
	return JoinOptions{
		Identity: rig.c.newcomer, Code: rig.code, Inviter: rig.c.adminID, DeviceName: "Laptop 2",
		Number: func(context.Context, JoinNumber) error { return nil },
	}
}

// addMember makes a third device a member of the group, without a join session, and returns its group.
func (rig *joinRig) addMember(t *testing.T) *Group {
	t.Helper()
	id, _ := freshNewcomer(t, 0x33)
	pkg := rig.c.approve(t, openingOf(id), Approval{NumberConfirmed: true, PersonName: "Person three"})
	g, conf, err := storeJoined(t.Context(), id, rig.c.adminID, rig.c.adminOpening(), pkg)
	check(t, err)
	check(t, rig.c.admin.completeJoin(t.Context(), id.DeviceID(), conf))
	return g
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

// setup is the join of the rig with the admin and the new device.
func (rig *joinRig) setup() joinSetup {
	return joinSetup{group: rig.c.admin, inv: rig.inv, admin: rig.ctx, opts: rig.opts()}
}

// run starts the new device and the inviting side over a pipe. It returns their outcomes.
func (rig *joinRig) run(s joinSetup) (<-chan joinOutcome, <-chan requestOutcome) {
	nc, ic := net.Pipe()
	newcomer := async(func() joinOutcome {
		g, err := joinGroup(rig.ctx, nc, s.opts, rig.newClock, s.newH)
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
	r := awaitRequest(t, ac)
	approve := async(func() error { return r.Approve(rig.ctx, okApproval()) })
	no := within(t, nc, networkLimit)
	check(t, no.err)
	if err := within(t, approve, networkLimit); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	return no.g, r
}

// acceptOn runs the inviting side of a join over conn, as the admin, and returns its outcome.
func (rig *joinRig) acceptOn(conn net.Conn) <-chan requestOutcome {
	return async(func() requestOutcome {
		r, err := acceptJoin(rig.ctx, conn, rig.c.admin, rig.inv, nil)
		return requestOutcome{r: r, err: err}
	})
}

// joinOn runs the new device of a join over conn, with the options given, and returns its outcome.
func (rig *joinRig) joinOn(conn net.Conn, o JoinOptions, hook joinHook) <-chan joinOutcome {
	return async(func() joinOutcome {
		g, err := joinGroup(rig.ctx, conn, o, rig.newClock, hook)
		return joinOutcome{g: g, err: err}
	})
}

// frameRecorder records the frames that a hook sees in one direction, and their payloads.
type frameRecorder struct {
	sent   bool
	mu     sync.Mutex
	kinds  []frameType
	bodies [][]byte
}

func (r *frameRecorder) hook(sent bool, kind frameType, payload []byte) error {
	if sent != r.sent {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, kind)
	r.bodies = append(r.bodies, bytes.Clone(payload))
	return nil
}

func (r *frameRecorder) seen() []frameType {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.kinds)
}

// errJoinCut is the cause of a cut at one message in TestJoinCutAtEachMessage.
var errJoinCut = &Error{Code: CodeConnectionFailed, Err: net.ErrClosed}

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

// requireWrapped fails unless err is JOIN_NOT_COMPLETED whose cause has the code given.
func requireWrapped(t *testing.T, err error, cause Code) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != JoinNotCompleted {
		t.Fatalf("error %v, want %s", err, JoinNotCompleted)
	}
	if cause != "" {
		checkCode(t, e.Err, cause)
	}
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

// drain reads and drops what the other side still sends, so that its write over the pipe does not wait.
func drain(tc *tls.Conn) {
	go func() { _, _ = io.Copy(io.Discard, tc) }()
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
func scriptedInviter(t *testing.T, conn net.Conn, inviter *Identity, code JoinCode, opening, commitOver []byte) *tls.Conn {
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
	return tc
}

// newcomerUpToOpen plays the new device of a join by hand up to its JOIN_OPEN. The commitment covers
// commitOver, which is the opening itself when nil.
func newcomerUpToOpen(t *testing.T, conn net.Conn, newcomer *Identity, code JoinCode, opening, commitOver []byte) (*tls.Conn, [joinIdentifierLen]byte) {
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
	return tc, exp
}

// scriptedNewcomer is newcomerUpToOpen with a good commitment, and it reads the opening of the inviter.
func (rig *joinRig) scriptedNewcomer(t *testing.T) (*tls.Conn, [joinIdentifierLen]byte, *JoinRequest) {
	t.Helper()
	nc, ic := net.Pipe()
	ac := rig.acceptOn(ic)
	tc, exp := newcomerUpToOpen(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.newcomer, "Laptop 2"), nil)
	readFrameOf(t, tc, frameJoinOpen)
	return tc, exp, awaitRequest(t, ac)
}

// readPackage reads JOIN_PACKAGE frames by hand up to the sealed keys.
func readPackage(t *testing.T, tc *tls.Conn) *listAssembler {
	t.Helper()
	asm := &listAssembler{join: true}
	for !asm.sealedSeen {
		check(t, asm.part(readFrameOf(t, tc, frameJoinPackage)))
	}
	return asm
}

// ---- Tests ----

// JS-1, JS-2, JS-8, JS-12: records exchanged over loopback TCP, a join with one of two vaults, and then a normal
// session of the new device with a third device, with data in both directions.
func TestJoinCompleteThenSessionWithThirdDevice(t *testing.T) {
	t.Parallel()
	rig := newJoinRig(t)
	defer rig.cancel()
	third := rig.addMember(t)
	chosen, other := VaultID{1}, VaultID{2}
	rig.c.addSharedVault(t, chosen, 1)
	rig.c.addSharedVault(t, other, 1)

	exchange := loopbackListener(t)
	serveCtx, stopServing := context.WithCancel(rig.ctx)
	defer stopServing()
	served := async(func() error {
		return ServeJoin(serveCtx, exchange, rig.inv, rig.c.admin.Identity(), exchangeLocal(1), func(NetDevice) error { return nil })
	})
	inviter, err := RequestJoin(rig.ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", exchange.Addr().String())
	}, rig.code, rig.c.newcomer, exchangeLocal(2))
	check(t, err)
	stopServing()
	check(t, within(t, served, networkLimit))

	ln := loopbackListener(t)
	accepting := async(func() requestOutcome {
		conn, err := ln.Accept()
		if err != nil {
			return requestOutcome{err: err}
		}
		r, err := rig.c.admin.AcceptJoin(rig.ctx, conn, rig.inv)
		return requestOutcome{r: r, err: err}
	})
	conn, err := (&net.Dialer{}).DialContext(rig.ctx, "tcp", ln.Addr().String())
	check(t, err)
	o := rig.opts()
	o.Inviter = inviter.ID
	joining := rig.joinOn(conn, o, nil)
	r := awaitRequest(t, accepting)
	if r.Device() != rig.c.newcomer.DeviceID() || r.DeviceName() != "Laptop 2" {
		t.Fatal("the request does not name the new device")
	}
	check(t, r.Approve(rig.ctx, okApproval(VaultGrant{Vault: chosen, Role: RoleEditor})))
	no := within(t, joining, networkLimit)
	check(t, no.err)
	check(t, requireEnded(t, r))

	// The new device holds the group key, the member list and the key of the chosen vault only.
	group := Name{Key: KeyGroup, KeyNumber: 1}
	if !bytes.Equal(rig.c.store.raw(group), rig.c.adminStore.raw(group)) {
		t.Fatal("the new device does not hold the group key")
	}
	held := groupSnapshot(rig.c.store)
	if _, ok := held[Name{Key: KeyVault, Vault: chosen, KeyNumber: 1}]; !ok {
		t.Fatal("the new device lacks the key of the chosen vault")
	}
	if _, ok := held[Name{Key: KeyVault, Vault: other, KeyNumber: 1}]; ok {
		t.Fatal("the new device holds the key of a vault that it may not use")
	}
	if len(no.g.Members().Devices) != 3 || !listsDevice(no.g.Members(), rig.c.newcomer.DeviceID()) {
		t.Fatal("the new device does not hold the member list")
	}

	// The administrator has a session with the third device, which then knows the new device.
	_, derr, aerr := exchangeOver(t, third, rig.c.adminID, rig.c.admin)
	check(t, derr)
	check(t, aerr)
	// Buffered ends: over net.Pipe, Close waits 5 s for the other side to read the close_notify.
	dconn, lconn := pipeConns()
	listening := async(func() listOutcome {
		s, err := third.Accept(rig.ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	ds, err := no.g.Dial(rig.ctx, dconn, third.Identity().DeviceID())
	check(t, err)
	ls := within(t, listening, networkLimit)
	check(t, ls.err)
	defer func() {
		_ = ds.Close()
		_ = ls.s.Close()
	}()
	for _, way := range []struct{ from, to *Session }{{ds, ls.s}, {ls.s, ds}} {
		sending := async(func() error { return way.from.Send([]byte("data")) })
		got, err := way.to.Receive()
		check(t, err)
		if string(got) != "data" {
			t.Fatalf("received %q", got)
		}
		check(t, within(t, sending, networkLimit))
	}
}

// JS-3: before JOIN_DECISION 1 the inviting side sends only its proof, commitment and opening, and neither they
// nor its JOIN_ANSWER hold a key, an identifier or a name of the group.
func TestJoinSendsNothingOfTheGroupBeforeApproval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		vault := VaultID{1}
		rig.c.addSharedVault(t, vault, 1)
		before := groupSnapshot(rig.c.adminStore)
		rec := &frameRecorder{sent: true}
		s := rig.setup()
		s.adminH = rec.hook
		nc, ac := rig.run(s)
		r := awaitRequest(t, ac)
		synctest.Wait()

		if got, want := rec.seen(), []frameType{frameJoinProof, frameJoinCommit, frameJoinOpen}; !slices.Equal(got, want) {
			t.Fatalf("the inviting side sent the frames %d, want %d", got, want)
		}
		id := rig.c.admin.ID()
		secrets := map[string][]byte{
			"group key":        rig.c.adminStore.raw(Name{Key: KeyGroup, KeyNumber: 1}),
			"session part":     rig.c.adminStore.raw(Name{Key: KeySessionPart, KeyNumber: 1}),
			"vault key":        rig.c.adminStore.raw(Name{Key: KeyVault, Vault: vault, KeyNumber: 1}),
			"group identifier": id[:],
		}
		list := rig.c.admin.Members()
		secrets["group name"] = []byte(list.GroupName)
		for _, p := range list.People {
			secrets["person name "+p.Name] = []byte(p.Name)
		}
		for _, d := range list.Devices {
			secrets["device name "+d.Name] = []byte(d.Name)
		}
		plain := append(slices.Clone(rec.bodies), ownRecordBytes(t, rig.c.admin.Identity(), exchangeLocal(1)))
		for name, secret := range secrets {
			if len(secret) == 0 {
				t.Fatalf("the test has no value for the %s", name)
			}
			for i, body := range plain {
				if bytes.Contains(body, secret) {
					t.Errorf("message %d holds the %s", i, name)
				}
			}
		}
		o, err := parseJoinOpening(rec.bodies[2])
		check(t, err)
		if o.name != "" {
			t.Fatal("the opening of the inviting side has a device name")
		}
		requireUnchanged(t, rig.c.adminStore, before)
		check(t, r.Reject(rig.ctx))
		checkCode(t, within(t, nc, networkLimit).err, JoinRejected)
	})
}

// JS-7, JS-9: a rejection ends the join on both sides and stores nothing. A second answer is refused.
func TestJoinRejected(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		nc, ac := rig.run(rig.setup())
		r := awaitRequest(t, ac)
		check(t, r.Reject(rig.ctx))
		checkCode(t, within(t, nc, networkLimit).err, JoinRejected)
		checkCode(t, requireEnded(t, r), JoinRejected)
		checkCode(t, r.Approve(rig.ctx, okApproval()), CodeInvalidArgument)
		checkCode(t, r.Reject(rig.ctx), CodeInvalidArgument)
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
	})
}

// JS-11: without an answer the request ends at the deadline of the join, not before: JOIN_DECISION 4 reaches
// the new device.
func TestJoinNoAnswerEndsWithInvitation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		nc, ac := rig.run(rig.setup())
		r := awaitRequest(t, ac)
		synctest.Wait()
		rig.clock.Advance(DefaultSettings().CodeLifetime - time.Second)
		synctest.Wait()
		requireOpen(t, r)
		rig.clock.Advance(time.Second)
		checkCode(t, requireEnded(t, r), InvitationExpired)
		checkCode(t, within(t, nc, networkLimit).err, InvitationEnded)
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
	})
}

// JS-10, JS-11: the app closes, or the invitation's context ends, while the request waits.
func TestJoinAppCloses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"context of AcceptJoin", "context of the invitation"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				beforeNew := groupSnapshot(rig.c.store)
				beforeAdmin := groupSnapshot(rig.c.adminStore)
				actx, acancel := context.WithCancel(rig.ctx)
				defer acancel()
				s := rig.setup()
				s.admin = actx
				nc, ac := rig.run(s)
				r := awaitRequest(t, ac)
				if name == "context of AcceptJoin" {
					acancel()
				} else {
					rig.invCancel()
				}
				checkCode(t, requireEnded(t, r), InvitationCancelled)
				checkCode(t, within(t, nc, networkLimit).err, InvitationEnded)
				requireUnchanged(t, rig.c.store, beforeNew)
				requireUnchanged(t, rig.c.adminStore, beforeAdmin)
			})
		})
	}
}

// JS-10, JS-11, JS-12: a context that ends after the approval, while JOIN_READY is awaited, ends Approve and
// stores nothing. An error of Ready ends the join in the same way.
func TestJoinEndsAfterApprovalBeforeReady(t *testing.T) {
	t.Parallel()
	errReady := errors.New("no master password")
	cases := []struct {
		name string
		end  func(rig *joinRig, approveCancel context.CancelFunc)
		want Code
	}{
		{"context of Approve", func(_ *joinRig, cancel context.CancelFunc) { cancel() }, CodeCanceled},
		{"context of the invitation", func(rig *joinRig, _ context.CancelFunc) { rig.invCancel() }, InvitationCancelled},
		{"answer time", func(rig *joinRig, _ context.CancelFunc) { rig.clock.Advance(DefaultSettings().CodeLifetime) }, InvitationExpired},
		{"error of Ready", nil, CodeSessionClosed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				beforeNew := groupSnapshot(rig.c.store)
				beforeAdmin := groupSnapshot(rig.c.adminStore)
				entered, release := make(chan struct{}), make(chan struct{})
				s := rig.setup()
				s.opts.Ready = func(context.Context) error {
					close(entered)
					<-release
					return errReady
				}
				nc, ac := rig.run(s)
				r := awaitRequest(t, ac)
				actx, acancel := context.WithCancel(rig.ctx)
				defer acancel()
				approve := async(func() error { return r.Approve(actx, okApproval()) })
				<-entered
				synctest.Wait()
				if c.end != nil {
					c.end(rig, acancel)
					checkCode(t, within(t, approve, networkLimit), c.want)
					close(release)
				} else {
					close(release)
					checkCode(t, within(t, approve, networkLimit), c.want)
				}
				if no := within(t, nc, networkLimit); !errors.Is(no.err, errReady) {
					t.Errorf("error %v of the new device does not wrap the error of Ready", no.err)
				}
				requireUnchanged(t, rig.c.store, beforeNew)
				requireUnchanged(t, rig.c.adminStore, beforeAdmin)
			})
		})
	}
}

// JS-4, JS-12: a wrong code gives WRONG_CODE on both sides with nothing sent, and five of them end the invitation.
func TestJoinWrongCodeRefusedBeforeApproval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		other := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		s := rig.setup()
		s.opts.Code = openCode(t, other)
		rec := &frameRecorder{sent: true}
		s.adminH = rec.hook
		for i := range maxFailedProofs {
			if err := rig.inv.Err(); err != nil {
				t.Fatalf("the invitation ended after %d failures: %v", i, err)
			}
			nc, ac := rig.run(s)
			ro := within(t, ac, networkLimit)
			checkCode(t, ro.err, WrongCode)
			if ro.r != nil {
				t.Fatal("a wrong code gave a request")
			}
			checkCode(t, within(t, nc, networkLimit).err, WrongCode)
		}
		checkCode(t, rig.inv.Err(), TooManyAttempts)
		_, ac := rig.run(rig.setup())
		checkCode(t, within(t, ac, networkLimit).err, TooManyAttempts)
		if len(rec.seen()) != 0 {
			t.Fatalf("the inviting side sent the frames %d for a wrong code", rec.seen())
		}
		requireUnchanged(t, rig.c.store, beforeNew)
		requireUnchanged(t, rig.c.adminStore, beforeAdmin)
	})
}

// JS-8: the sealed keys open with the code and the exporter of this session, and with neither of them changed. No
// other frame carries a key.
func TestJoinKeysSealedWithCodeSecret(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		vault := VaultID{1}
		rig.c.addSharedVault(t, vault, 1)
		tc, exp, r := rig.scriptedNewcomer(t)
		approve := async(func() error { return r.Approve(rig.ctx, okApproval(VaultGrant{Vault: vault, Role: RoleEditor})) })
		readFrameOf(t, tc, frameJoinDecision)
		sendFrame(t, tc, frameJoinReady, nil)
		asm := readPackage(t, tc)

		keys, err := openJoinKeys(rig.code, exp, asm.sealed)
		check(t, err)
		if len(keys) == 0 {
			t.Fatal("no key messages")
		}
		other := newTestInvitation(t, rig.ctx, rig.clock, DefaultSettings())
		if _, err := openJoinKeys(openCode(t, other), exp, asm.sealed); err == nil {
			t.Error("the keys opened with another code")
		}
		wrong := exp
		wrong[0] ^= 1
		if _, err := openJoinKeys(rig.code, wrong, asm.sealed); err == nil {
			t.Error("the keys opened with another exporter")
		}
		groupKey := rig.c.adminStore.raw(Name{Key: KeyGroup, KeyNumber: 1})
		vaultKey := rig.c.adminStore.raw(Name{Key: KeyVault, Vault: vault, KeyNumber: 1})
		if bytes.Contains(groupKey, rig.code.secret[:]) {
			t.Error("the bytes of the code are in the group key")
		}
		for _, obj := range asm.objects {
			if obj.Kind == kindKeyMessage {
				t.Error("a key message outside the sealed keys")
			}
			for _, k := range keys {
				if bytes.Contains(obj.Bytes, k) {
					t.Error("a key message outside the sealed keys")
				}
			}
			if bytes.Contains(obj.Bytes, groupKey) || bytes.Contains(obj.Bytes, vaultKey) {
				t.Error("a key in an object of the package")
			}
		}
		if bytes.Contains(asm.sealed, groupKey) || bytes.Contains(asm.sealed, vaultKey) {
			t.Error("a key in the clear in the sealed keys")
		}
		// JOIN_DONE never comes: the inviter has stored the device and reports it as not completed.
		check(t, tc.NetConn().Close())
		requireWrapped(t, within(t, approve, networkLimit), "")
	})
}

// JS-7: an approval without the confirmed number is refused before anything is sent, and the request stays open.
func TestJoinApprovalNeedsConfirmedNumber(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		before := groupSnapshot(rig.c.adminStore)
		rec := &frameRecorder{sent: true}
		s := rig.setup()
		s.adminH = rec.hook
		nc, ac := rig.run(s)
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
		checkCode(t, r.Approve(rig.ctx, okApproval()), CodeInvalidArgument)
	})
}

// JS-7: a member accepts a join only for a further device of its own person. Its approval of a new person gets
// NOT_ADMIN, the request stays open, and no JOIN_DECISION is sent. Its own-device approval then completes the join.
// A removed member gets AdditionByRemovedDevice from AcceptJoin and writes no byte.
func TestJoinNotAdmin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		member := rig.addMember(t)
		memberStore := member.store.(*memoryStore)
		s := rig.setup()
		s.group = member
		s.opts.Inviter = member.Identity().DeviceID()
		sent := &frameRecorder{sent: true}
		s.adminH = sent.hook
		before := groupSnapshot(memberStore)
		joining, accepting := rig.run(s)
		r := awaitRequest(t, accepting)

		err := within(t, async(func() error { return r.Approve(rig.ctx, okApproval()) }), networkLimit)
		checkCode(t, err, NotAdmin)
		requireOpen(t, r)
		if slices.Contains(sent.seen(), frameJoinDecision) {
			t.Fatal("a JOIN_DECISION was sent for an approval that a member may not give")
		}
		requireUnchanged(t, memberStore, before)

		done := async(func() error { return r.Approve(rig.ctx, Approval{NumberConfirmed: true, OwnDevice: true}) })
		no := within(t, joining, networkLimit)
		check(t, no.err)
		check(t, within(t, done, networkLimit))
		if !listsDevice(no.g.Members(), rig.c.newcomer.DeviceID()) {
			t.Fatal("the new device does not list itself")
		}

		// A removed member: the admin removes it, and the member learns the removal from the base.
		removedRig := newJoinRig(t)
		defer removedRig.cancel()
		removed := removedRig.addMember(t)
		check(t, removedRig.c.admin.RemoveDevice(removedRig.ctx, removed.Identity().DeviceID(), 0))
		// The refusal of the old base as older is expected once the new one is in force.
		_, err = removed.Apply(removedRig.ctx, []SignedObject{{Kind: ObjectBase, Bytes: removedRig.c.admin.SignedBase()}})
		check(t, err)
		if !bytes.Equal(removed.SignedBase(), removedRig.c.admin.SignedBase()) {
			t.Fatal("the base that removes the member is not in force on the member")
		}
		nc, ic := net.Pipe()
		read := async(func() []byte {
			b, _ := io.ReadAll(nc)
			return b
		})
		r2, err := removed.AcceptJoin(removedRig.ctx, ic, removedRig.inv)
		checkCode(t, err, AdditionByRemovedDevice)
		if r2 != nil {
			t.Fatal("a request for a removed member")
		}
		if got := within(t, read, networkLimit); len(got) != 0 {
			t.Fatalf("%d bytes were written", len(got))
		}
		check(t, removedRig.inv.Err())
	})
}

// JS-2, JS-12: options that are not complete are refused before a byte is sent.
func TestJoinOptionsRefused(t *testing.T) {
	t.Parallel()
	rig := newJoinRig(t)
	defer rig.cancel()
	cases := map[string]func(*JoinOptions){
		"no identity":   func(o *JoinOptions) { o.Identity = nil },
		"used identity": func(o *JoinOptions) { o.Identity = rig.c.admin.Identity() },
		"no code":       func(o *JoinOptions) { o.Code = JoinCode{} },
		"no inviter":    func(o *JoinOptions) { o.Inviter = DeviceID{} },
		"name too long": func(o *JoinOptions) { o.DeviceName = string(make([]byte, 101)) },
		"no number":     func(o *JoinOptions) { o.Number = nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			o := rig.opts()
			change(&o)
			nc, ic := net.Pipe()
			read := async(func() []byte {
				b, _ := io.ReadAll(ic)
				return b
			})
			_, err := JoinGroup(rig.ctx, nc, o)
			checkCode(t, err, CodeInvalidArgument)
			if got := within(t, read, networkLimit); len(got) != 0 {
				t.Fatalf("%d bytes were written", len(got))
			}
		})
	}
}

// JS-5: a commitment that does not cover the opening is refused, on both sides of the join.
func TestJoinCommitmentMismatch(t *testing.T) {
	t.Parallel()
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			ac := rig.acceptOn(ic)
			tc, _ := newcomerUpToOpen(t, nc, rig.c.newcomer, rig.code,
				openingBytes(t, rig.c.newcomer, "Laptop 2"), openingBytes(t, rig.c.newcomer, "Laptop 2"))
			drain(tc)
			checkCode(t, within(t, ac, networkLimit).err, CommitmentMismatch)
		})
	})
	t.Run("new device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			nh := rig.joinOn(nc, rig.opts(), nil)
			admin := rig.c.admin.Identity()
			scriptedInviter(t, ic, admin, rig.code, openingBytes(t, admin, ""), openingBytes(t, admin, ""))
			checkCode(t, within(t, nh, networkLimit).err, CommitmentMismatch)
		})
	})
}

// JS-6: an opening whose transport key is not the key of the other device is refused, on both sides.
func TestJoinOpeningKeyMismatch(t *testing.T) {
	t.Parallel()
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			nc, ic := net.Pipe()
			ac := rig.acceptOn(ic)
			// The opening carries the keys of another device, and its commitment matches it.
			tc, _ := newcomerUpToOpen(t, nc, rig.c.newcomer, rig.code, openingBytes(t, rig.c.admin.Identity(), "Laptop 2"), nil)
			drain(tc)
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
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		tc, _, r := rig.scriptedNewcomer(t)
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

// JS-2: a message of a session, sent inside a join, is out of order on both sides.
func TestJoinNormalFramesRefused(t *testing.T) {
	t.Parallel()
	t.Run("inviting side", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			tc, _, r := rig.scriptedNewcomer(t)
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

// JS-9: a decision 2 or 3 from the new device ends the request with NUMBERS_DIFFER or JOIN_REJECTED, before and
// after the approval.
func TestJoinNewcomerDecisionsTwoAndThree(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		decision byte
		approved bool
		want     Code
	}{
		{"2 before the approval", joinNumbersDiffer, false, NumbersDiffer},
		{"3 before the approval", joinRejected, false, JoinRejected},
		{"2 after the approval", joinNumbersDiffer, true, NumbersDiffer},
		{"3 after the approval", joinRejected, true, JoinRejected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				before := groupSnapshot(rig.c.adminStore)
				tc, _, r := rig.scriptedNewcomer(t)
				approve := make(<-chan error)
				if c.approved {
					approve = async(func() error { return r.Approve(rig.ctx, okApproval()) })
					readFrameOf(t, tc, frameJoinDecision)
				}
				sendFrame(t, tc, frameJoinDecision, []byte{c.decision})
				checkCode(t, requireEnded(t, r), c.want)
				if c.approved {
					checkCode(t, within(t, approve, networkLimit), c.want)
				}
				requireUnchanged(t, rig.c.adminStore, before)
			})
		})
	}
}

// JS-2, JS-9: the new device takes JOIN_DECISION 3 or 4 at each step before the approval, and 2 after the
// openings.
func TestJoinInviterDecisions(t *testing.T) {
	t.Parallel()
	early := []struct {
		name     string
		decision byte
		want     Code
	}{
		{"3 instead of the proof", joinRejected, JoinRejected},
		{"4 instead of the proof", joinInvitationEnded, InvitationEnded},
	}
	for _, c := range early {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				nc, ic := net.Pipe()
				nh := rig.joinOn(nc, rig.opts(), nil)
				tc, _, _ := handShake(t, ic, rig.c.admin.Identity(), false)
				readFrameOf(t, tc, frameJoinProof)
				sendFrame(t, tc, frameJoinDecision, []byte{c.decision})
				drain(tc)
				checkCode(t, within(t, nh, networkLimit).err, c.want)
			})
		})
	}
	late := map[byte]Code{joinNumbersDiffer: NumbersDiffer, joinRejected: JoinRejected, joinInvitationEnded: InvitationEnded}
	for decision, want := range late {
		t.Run(fmt.Sprint("after the openings ", decision), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				nc, ic := net.Pipe()
				nh := rig.joinOn(nc, rig.opts(), nil)
				admin := rig.c.admin.Identity()
				tc := scriptedInviter(t, ic, admin, rig.code, openingBytes(t, admin, ""), nil)
				sendFrame(t, tc, frameJoinDecision, []byte{decision})
				drain(tc)
				checkCode(t, within(t, nh, networkLimit).err, want)
			})
		})
	}
}

// JS-14: a silent inviter is left after the limit of the step, and not before.
func TestJoinNewcomerTimeLimits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		limit time.Duration
		until func(t *testing.T, rig *joinRig, ic net.Conn)
	}{
		{"proof", proofLimit, func(t *testing.T, rig *joinRig, ic net.Conn) {
			tc, _, _ := handShake(t, ic, rig.c.admin.Identity(), false)
			readFrameOf(t, tc, frameJoinProof)
			drain(tc)
		}},
		{"decision", DefaultSettings().CodeLifetime + joinTimeAfterProof, func(t *testing.T, rig *joinRig, ic net.Conn) {
			admin := rig.c.admin.Identity()
			drain(scriptedInviter(t, ic, admin, rig.code, openingBytes(t, admin, ""), nil))
		}},
		{"package", listSilence, func(t *testing.T, rig *joinRig, ic net.Conn) {
			admin := rig.c.admin.Identity()
			tc := scriptedInviter(t, ic, admin, rig.code, openingBytes(t, admin, ""), nil)
			sendFrame(t, tc, frameJoinDecision, []byte{joinApproved})
			readFrameOf(t, tc, frameJoinReady)
			drain(tc)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				before := groupSnapshot(rig.c.store)
				nc, ic := net.Pipe()
				nh := rig.joinOn(nc, rig.opts(), nil)
				c.until(t, rig, ic)
				synctest.Wait()
				rig.newClock.Advance(c.limit - time.Second)
				synctest.Wait()
				select {
				case no := <-nh:
					t.Fatalf("the join ended before the limit: %v", no.err)
				default:
				}
				rig.newClock.Advance(time.Second)
				checkCode(t, within(t, nh, networkLimit).err, CodeTimedOut)
				requireUnchanged(t, rig.c.store, before)
			})
		})
	}
}

// JS-12, JS-14: a new device that does not send JOIN_DONE, or does not read, is left after the limit.
func TestJoinInviterTimeLimits(t *testing.T) {
	t.Parallel()
	t.Run("decision not read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.adminStore)
			_, _, r := rig.scriptedNewcomer(t)
			approve := async(func() error { return r.Approve(rig.ctx, okApproval()) })
			synctest.Wait()
			rig.clock.Advance(proofLimit)
			checkCode(t, within(t, approve, networkLimit), CodeTimedOut)
			requireUnchanged(t, rig.c.adminStore, before)
		})
	})
	for _, read := range []bool{false, true} {
		name := "package not read"
		if read {
			name = "no JOIN_DONE"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newJoinRig(t)
				defer rig.cancel()
				tc, _, r := rig.scriptedNewcomer(t)
				approve := async(func() error { return r.Approve(rig.ctx, okApproval()) })
				readFrameOf(t, tc, frameJoinDecision)
				sendFrame(t, tc, frameJoinReady, nil)
				if read {
					readPackage(t, tc)
				}
				synctest.Wait()
				rig.clock.Advance(listSilence)
				requireWrapped(t, within(t, approve, networkLimit), CodeTimedOut)
				requireWrapped(t, requireEnded(t, r), CodeTimedOut)
				if len(rig.c.admin.NotCompleted()) != 1 {
					t.Fatal("the device is not listed as not completed")
				}
			})
		})
	}
}

// JS-12: when JOIN_DONE cannot be sent, the new device still gets its group, and the inviter reports
// JOIN_NOT_COMPLETED and can remove the device.
func TestJoinDoneNotSent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		nc, ic := net.Pipe()
		nh := rig.joinOn(nc, rig.opts(), func(sent bool, kind frameType, _ []byte) error {
			if sent && kind == frameJoinDone {
				check(t, nc.Close())
			}
			return nil
		})
		r := awaitRequest(t, rig.acceptOn(ic))
		approve := async(func() error { return r.Approve(rig.ctx, okApproval()) })
		no := within(t, nh, networkLimit)
		check(t, no.err)
		if no.g == nil {
			t.Fatal("no group")
		}
		requireWrapped(t, within(t, approve, networkLimit), "")
		_, err := LoadGroup(rig.ctx, rig.c.store)
		check(t, err)
		pending := rig.c.admin.NotCompleted()
		if len(pending) != 1 || pending[0].ID != rig.c.newcomer.DeviceID() {
			t.Fatalf("not completed: %d devices", len(pending))
		}
		check(t, rig.c.admin.RemoveNotCompleted(rig.ctx, pending[0].ID))
	})
}

// JS-1: the inviter's certificate must be the expected device. Another device gets WRONG_DEVICE_KEY, and nothing
// is sent.
func TestJoinWrongInviterCertificate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		other, _ := freshNewcomer(t, 0x35)
		o := rig.opts()
		o.Inviter = other.DeviceID()
		nc, ic := net.Pipe()
		rec := &frameRecorder{sent: true}
		nh := rig.joinOn(nc, o, rec.hook)
		ac := rig.acceptOn(ic)
		checkCode(t, within(t, nh, networkLimit).err, CodeWrongDeviceKey)
		if ro := within(t, ac, networkLimit); ro.err == nil {
			t.Fatal("the inviting side completed a join with another device")
		}
		if len(rec.seen()) != 0 {
			t.Fatal("the new device sent a frame to another device")
		}
	})
}

// JS-8: a JOIN_PACKAGE that carries a kind 8 object is malformed for a join.
func TestJoinPackageRefusesKindEight(t *testing.T) {
	t.Parallel()
	testPackageFrame(t, listPart(kindKeyMessage, 10, 0, make([]byte, 10)))
}

// JS-8: a JOIN_PACKAGE part whose total is above the size of a join is malformed.
func TestJoinPackageTooLarge(t *testing.T) {
	t.Parallel()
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
		admin := rig.c.admin.Identity()
		tc := scriptedInviter(t, ic, admin, rig.code, openingBytes(t, admin, ""), nil)
		sendFrame(t, tc, frameJoinDecision, []byte{joinApproved})
		readFrameOf(t, tc, frameJoinReady)
		sendFrame(t, tc, frameJoinPackage, part)
		drain(tc)
		checkCode(t, within(t, nh, networkLimit).err, CodeMalformedMessage)
	})
}

// JS-8: the sealed keys come once, and last. A second sealed-keys part is malformed.
func TestJoinPackageRefusesTwoSealedKeys(t *testing.T) {
	t.Parallel()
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

// JS-13: no verb and no log value of the options or of a request shows the code, the identity or a name.
func TestJoinValuesShowNoSecret(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		nc, ac := rig.run(rig.setup())
		r := awaitRequest(t, ac)
		o := rig.opts()
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, o); got != joinOptionsHidden {
				t.Errorf("options with %s: %q", verb, got)
			}
			if got := fmt.Sprintf(verb, r); got != joinRequestHidden {
				t.Errorf("request with %s: %q", verb, got)
			}
		}
		if o.LogValue().String() != joinOptionsHidden || r.LogValue().String() != joinRequestHidden {
			t.Error("a log value shows more than the fixed text")
		}
		check(t, r.Reject(rig.ctx))
		checkCode(t, within(t, nc, networkLimit).err, JoinRejected)
	})
}

// joinCutter cuts the connection at the n-th frame (0 is the first) that one side sends, before it is written,
// or receives, after it is read.
type joinCutter struct {
	sent    bool
	n, seen int
	fired   bool
}

func (c *joinCutter) hook(sent bool, _ frameType, _ []byte) error {
	if sent != c.sent {
		return nil
	}
	k := c.seen
	c.seen++
	if k != c.n {
		return nil
	}
	c.fired = true
	return errJoinCut
}

// cutResult is what one cut join left behind.
type cutResult struct {
	rig    *joinRig
	joined *Group // the group of the new device, nil when it has none
	stored bool   // the admin stored the device before the cut ended the join
}

// JS-4, JS-12: the join is cut at each frame of both directions, once before it is written and once after it is
// read. The new device has no group or a group that loads; the admin's list is unchanged, or lists the device,
// which a session completes or RemoveNotCompleted removes. Before the newcomer's JOIN_OPEN has arrived, the code
// works again.
func TestJoinCutAtEachMessage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name            string
		atInviter, sent bool
	}{
		{"new device before a write", false, true},
		{"inviting side after a read", true, false},
		{"inviting side before a write", true, true},
		{"new device after a read", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel() // the four kinds of cut share nothing
			for n := 0; ; n++ {
				if n > 40 {
					t.Fatal("the join never ran without a cut")
				}
				cut := &joinCutter{sent: c.sent, n: n}
				t.Run(fmt.Sprint(n), func(t *testing.T) { cutCase(t, cut, c.atInviter) })
				if !cut.fired || t.Failed() {
					break
				}
			}
		})
	}
}

// cutCase runs one join with the cut at one side, and checks what the cut leaves.
func cutCase(t *testing.T, cut *joinCutter, atInviter bool) {
	t.Helper()
	var res cutResult
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		res.rig = rig
		beforeNew := groupSnapshot(rig.c.store)
		beforeAdmin := groupSnapshot(rig.c.adminStore)
		opened := false // the inviter has taken the newcomer's JOIN_OPEN
		s := rig.setup()
		s.adminH = func(sent bool, kind frameType, payload []byte) error {
			if atInviter {
				if err := cut.hook(sent, kind, payload); err != nil {
					return err
				}
			}
			opened = opened || (!sent && kind == frameJoinOpen)
			return nil
		}
		if !atInviter {
			s.newH = cut.hook
		}
		nc, ac := rig.run(s)
		ro := within(t, ac, networkLimit)
		ae := ro.err
		if ro.err == nil {
			ae = within(t, async(func() error { return ro.r.Approve(rig.ctx, okApproval()) }), networkLimit)
		}
		no := within(t, nc, networkLimit)
		if !cut.fired {
			check(t, no.err)
			check(t, ae)
			return
		}
		if ae == nil {
			t.Fatal("the inviting side did not end with the cut")
		}
		res.joined = no.g
		if no.err != nil {
			requireUnchanged(t, rig.c.store, beforeNew)
		} else {
			_, err := LoadGroup(rig.ctx, rig.c.store)
			check(t, err)
		}
		if !sameSnapshot(beforeAdmin, groupSnapshot(rig.c.adminStore)) {
			requireWrapped(t, ae, "")
			if !listsDevice(rig.c.admin.Members(), rig.c.newcomer.DeviceID()) {
				t.Fatal("the admin's store changed and the device is not listed")
			}
			res.stored = true
			return
		}
		if no.err == nil {
			t.Fatal("the new device has a group that the admin does not list")
		}
		if opened {
			if err := rig.inv.Err(); err == nil {
				t.Fatal("the code is not used up after JOIN_OPEN")
			}
			return
		}
		// The code works again.
		rig.joinAndApprove(t, rig.setup())
	})
	if t.Failed() || !res.stored {
		return
	}
	// The session reads the system clock, so it runs outside the bubble.
	admin, id := res.rig.c.admin, res.rig.c.newcomer.DeviceID()
	pending := func() bool {
		return slices.ContainsFunc(admin.NotCompleted(), func(d Device) bool { return d.ID == id })
	}
	if res.joined != nil {
		_, derr, aerr := exchangeOver(t, res.joined, res.rig.c.adminID, admin)
		check(t, derr)
		check(t, aerr)
	}
	if pending() {
		check(t, admin.RemoveNotCompleted(t.Context(), id))
		if listsDevice(admin.Members(), id) {
			t.Fatal("the removed device is still listed")
		}
	} else if res.joined == nil {
		t.Fatal("a device without a group counts as complete")
	}
}
