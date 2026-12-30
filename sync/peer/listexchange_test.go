package peer

// Inputs: the scenario group of group_test.go in a fresh memoryStore with the fixtures of
// memberlist_test.go (admin device 0x01, person 1), a second device of the admin's person (joiner,
// "Laptop 2", seed 0x31) with its own store, and raw parts of LIST_PART that the tests make. Outputs:
// pass or fail of each test. Calls: Group.Dial, Group.Accept, Group.Apply, Group.Members,
// verifyConfirmation, listAssembler, localFailure, silenceTimer, and rawConn and rawProof of
// session_test.go. The obligations X-1 to X-13 of listexchange.go are named in the comment of each test.
// No test sleeps in real time: the silence limit is tested on a simulated clock (testing/synctest), and
// waits end on a channel or a deadline.

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// listOutcome is the result of a call of Accept run in a goroutine.
type listOutcome struct {
	s   *Session
	err error
}

// memberSeeds returns the random bytes that create reads for a device whose keys come from seed:
// transport, record-signing, receiving1, receiving2 and network, as newListDevice derives them.
func memberSeeds(seed byte) io.Reader {
	return io.MultiReader(
		bytes.NewReader(pattern(seed, seedLength)),
		bytes.NewReader(pattern(seed+0x20, seedLength)),
		bytes.NewReader(pattern(seed+0x40, seedLength)),
		bytes.NewReader(pattern(seed+0x60, seedLength)),
		bytes.NewReader(pattern(0x99, seedLength)),
	)
}

// memberIdentity returns the identity of the device whose keys come from seed, in a new store,
// with the session part of the scenario group (group key 0x6b), so that its proofs match.
func memberIdentity(t *testing.T, seed byte) *Identity {
	t.Helper()
	ctx := t.Context()
	id, err := create(ctx, newMemoryStore(), 1, memberSeeds(seed))
	check(t, err)
	part, err := sessionPart(pattern(0x6b, secretLength))
	check(t, err)
	check(t, id.StoreSessionPart(ctx, 1, part))
	return id
}

// joiner returns the device "Laptop 2" of the fixtures: a second device of the admin's person (seed 0x31).
// An addition signed by the admin adds it to the group.
func joiner(t *testing.T, f *listFixture) listDevice {
	t.Helper()
	d, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	return d
}

// addJoiner applies the addition of the joiner, signed by the admin, and fails the test on any refusal.
func addJoiner(t *testing.T, g *Group, f *listFixture, laptop listDevice) {
	t.Helper()
	if refusals := mustApply(t, g, asObject(f.addition(t, f.admin, laptop.entry))); len(refusals) != 0 {
		t.Fatalf("the addition of the joiner is refused: %v", refusals)
	}
}

// joinerGroup returns the group as the joiner holds it before its addition: the create link and the base of g,
// with no addition. The identity of the joiner is returned too.
func joinerGroup(t *testing.T, g *Group) (*Group, *Identity) {
	t.Helper()
	id := memberIdentity(t, 0x31)
	so, err := parseObject(ObjectLink, g.SignedLink())
	check(t, err)
	state, err := firstList(g.ID(), so.body, g.SignedBase())
	check(t, err)
	store := newMemoryStore()
	joined := &Group{store: store, id: g.id, identity: id, link: so.link.createLink, signedLink: g.SignedLink(), list: &groupList{state: state}}
	return joined, id
}

// exchangeOver runs Dial of dialler with expected on one end and Accept of listener on the other, over
// memory pipes. The sessions are closed when the test ends.
func exchangeOver(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, error, error) {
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
	return ds, derr, out.err
}

// listed reports whether the member list lists the device.
func listed(l *MemberList, id DeviceID) bool {
	for _, d := range l.Devices {
		if d.ID == id {
			return true
		}
	}
	return false
}

// TestPairedDeviceAcceptedByOfflineDevice checks X-3 and X-9 with an addition that is not yet in the base:
// the admin holds the addition of the joiner as a change, so it lists the joiner. The joiner, which lacks the
// addition, dials the admin, is accepted, takes the addition in the exchange, and lists itself afterwards.
func TestPairedDeviceAcceptedByOfflineDevice(t *testing.T) {
	_, admin, f := scenarioWith(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	joined, _ := joinerGroup(t, admin)
	if listed(joined.Members(), laptop.entry.id) {
		t.Fatal("the joiner lists itself before the exchange")
	}

	_, derr, aerr := exchangeOver(t, joined, admin.identity.DeviceID(), admin)
	if derr != nil || aerr != nil {
		t.Fatalf("dial: %v; accept: %v", derr, aerr)
	}
	if !listed(joined.Members(), laptop.entry.id) {
		t.Fatal("the joiner does not list itself after the exchange")
	}
	if !listed(admin.Members(), laptop.entry.id) {
		t.Fatal("the admin does not list the joiner")
	}
}

// TestEqualListsExchange checks X-7 and X-9 when both lists are equal: the exchange ends with both
// sessions open and neither list changes.
func TestEqualListsExchange(t *testing.T) {
	_, admin, f := scenarioWith(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	joined, _ := joinerGroup(t, admin)
	addJoiner(t, joined, f, laptop)
	before := len(admin.Members().Devices)
	ds, derr, aerr := exchangeOver(t, joined, admin.identity.DeviceID(), admin)
	if derr != nil || aerr != nil {
		t.Fatalf("dial: %v; accept: %v", derr, aerr)
	}
	if ds == nil {
		t.Fatal("no session after the exchange")
	}
	if got := len(admin.Members().Devices); got != before || len(joined.Members().Devices) != before {
		t.Fatalf("the lists have %d and %d devices, want %d each", got, len(joined.Members().Devices), before)
	}
}

// TestDialAndAcceptCloseConnOnError checks X-1: a nil conn has nothing to close, and a nil or zero Group, or a
// nil context, closes the connection that was passed.
func TestDialAndAcceptCloseConnOnError(t *testing.T) {
	_, admin, f := scenarioWith(t)
	var zero Group
	var nilGroup *Group
	var nilCtx context.Context
	cases := []struct {
		name string
		call func(conn net.Conn) error
	}{
		{"nil group dial", func(c net.Conn) error { _, err := nilGroup.Dial(t.Context(), c, f.admin.entry.id); return err }},
		{"zero group dial", func(c net.Conn) error { _, err := zero.Dial(t.Context(), c, f.admin.entry.id); return err }},
		{"zero group accept", func(c net.Conn) error { _, err := zero.Accept(t.Context(), c); return err }},
		{"nil context dial", func(c net.Conn) error { _, err := admin.Dial(nilCtx, c, f.phone.entry.id); return err }},
		{"nil context accept", func(c net.Conn) error { _, err := admin.Accept(nilCtx, c); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dconn, _ := pipeConns()
			w := watch(dconn)
			err := tc.call(w)
			checkCode(t, err, CodeInvalidArgument)
			checkClosed(t, w)
		})
	}
	if _, err := admin.Accept(t.Context(), nil); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("nil conn: %v, want CodeInvalidArgument", err)
	}
	if _, err := admin.Dial(t.Context(), nil, f.phone.entry.id); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("nil conn dial: %v, want CodeInvalidArgument", err)
	}
}

// TestDialRefusesOwnAndUnlistedDevice checks X-2: Dial refuses, before the handshake and with CODE_INVALID_ARGUMENT,
// the device itself and a device that the list does not hold, and closes the connection.
func TestDialRefusesOwnAndUnlistedDevice(t *testing.T) {
	_, admin, _ := scenarioWith(t)
	unknown := memberIdentity(t, 0x91).DeviceID()
	for name, expected := range map[string]DeviceID{
		"own device": admin.identity.DeviceID(),
		"unlisted":   unknown,
	} {
		t.Run(name, func(t *testing.T) {
			dconn, _ := pipeConns()
			w := watch(dconn)
			_, err := admin.Dial(t.Context(), w, expected)
			checkCode(t, err, CodeInvalidArgument)
			checkClosed(t, w)
		})
	}
}

// TestDeviceUnknownToGroupRefused checks X-11 at the handshake: a device that the group does not hold cannot
// take part, and the listener ends with an error and closes.
func TestDeviceUnknownToGroupRefused(t *testing.T) {
	_, admin, _ := scenarioWith(t)
	stranger := memberIdentity(t, 0x91)
	ctx := t.Context()
	dconn, lconn := pipeConns()
	accepting := async(func() listOutcome {
		s, err := admin.Accept(ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	ds, derr := dialSession(ctx, dconn, stranger, admin.identity.DeviceID())
	out := within(t, accepting, networkLimit)
	if derr == nil && ds != nil {
		_ = ds.Close()
	}
	if out.err == nil {
		t.Fatal("the admin accepted a device that the group does not hold")
	}
	if out.s != nil {
		t.Fatal("the admin returned a session for a device that the group does not hold")
	}
}

// TestExchangeOutOfOrderFrame checks X-4: a DATA frame in place of LIST_STATE is CODE_MESSAGE_OUT_OF_ORDER.
// A raw device proves the group key and then sends DATA.
func TestExchangeOutOfOrderFrame(t *testing.T) {
	ctx := t.Context()
	_, admin, f := scenarioWith(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	raw := memberIdentity(t, 0x31)

	dconn, lconn := pipeConns()
	accepting := async(func() listOutcome {
		s, err := admin.Accept(ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	// The raw peer dials, so the local side of rawConn is the client (localDialler is false).
	tc, err := rawConn(ctx, dconn, transportCertificate(t, raw), false)
	check(t, err)
	proof, err := rawProof(ctx, raw, tc.ConnectionState(), true, admin.identity.DeviceID())
	check(t, err)
	_, err = tc.Write(append(proof, encodeFrame(frameData, []byte("early"))...))
	check(t, err)
	out := within(t, accepting, networkLimit)
	checkCode(t, out.err, CodeMessageOutOfOrder)
}

// listPartPayload returns the payload of a LIST_PART frame: kind, total, offset and data (frame.go).
func listPartPayload(kind ObjectKind, total, offset uint32, data []byte) []byte {
	p := make([]byte, listPartHeadLength+len(data))
	p[0] = byte(kind)
	binary.BigEndian.PutUint32(p[1:5], total)
	binary.BigEndian.PutUint32(p[5:9], offset)
	copy(p[listPartHeadLength:], data)
	return p
}

// TestListPartChecks checks X-5: each part is checked before memory is reserved for it. Every part before
// the last one is accepted; the last one is refused with CODE_MALFORMED_MESSAGE when bad is set.
func TestListPartChecks(t *testing.T) {
	f := fixtures(t)
	data := func(n int) []byte { return make([]byte, n) }
	cases := []struct {
		name  string
		setup func(a *listAssembler)
		parts [][]byte
		bad   bool
	}{
		{name: "new object at offset 0", parts: [][]byte{listPartPayload(ObjectBase, 100, 0, data(10))}},
		{name: "new object at offset 5", parts: [][]byte{listPartPayload(ObjectBase, 100, 5, data(10))}, bad: true},
		{name: "total zero", parts: [][]byte{listPartPayload(ObjectBase, 0, 0, nil)}, bad: true},
		{name: "base at its limit", parts: [][]byte{listPartPayload(ObjectBase, maxBaseSigned, 0, data(10))}},
		{name: "base over its limit", parts: [][]byte{listPartPayload(ObjectBase, maxBaseSigned+1, 0, nil)}, bad: true},
		{name: "confirmation over its limit", parts: [][]byte{listPartPayload(ObjectConfirmation, signedConfirmationLength+1, 0, nil)}, bad: true},
		{name: "unknown kind 0", parts: [][]byte{listPartPayload(0, 1, 0, data(1))}, bad: true},
		{name: "unknown kind 9", parts: [][]byte{listPartPayload(9, 1, 0, data(1))}, bad: true},
		{name: "continuation with another kind", bad: true, parts: [][]byte{
			listPartPayload(ObjectBase, 100, 0, data(10)),
			listPartPayload(ObjectConfirmation, 100, 10, data(10)),
		}},
		{name: "continuation with another total", bad: true, parts: [][]byte{
			listPartPayload(ObjectBase, 100, 0, data(10)),
			listPartPayload(ObjectBase, 101, 10, data(10)),
		}},
		{name: "continuation with a wrong offset", bad: true, parts: [][]byte{
			listPartPayload(ObjectBase, 100, 0, data(10)),
			listPartPayload(ObjectBase, 100, 5, data(10)),
		}},
		{name: "more bytes than the total", bad: true, parts: [][]byte{
			listPartPayload(ObjectConfirmation, 4, 0, data(5)),
		}},
		{name: "removal notice at its exact size is dropped", parts: [][]byte{
			listPartPayload(kindRemovalNotice, removalNoticeSigned, 0, data(removalNoticeSigned)),
		}},
		{name: "list beyond the announced limit", setup: func(a *listAssembler) { a.announced = maxListBytes - 1000 },
			parts: [][]byte{listPartPayload(ObjectBase, 1001, 0, nil)}, bad: true},
		{name: "list at the announced limit", setup: func(a *listAssembler) { a.announced = maxListBytes - 1 },
			parts: [][]byte{listPartPayload(kindRemovalNotice, 1, 0, data(1))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &listAssembler{group: f.group, linkDigest: f.linkDigest}
			if tc.setup != nil {
				tc.setup(a)
			}
			last := len(tc.parts) - 1
			for i, p := range tc.parts {
				err := a.part(p)
				if i < last || !tc.bad {
					if err != nil {
						t.Fatalf("part %d: %v", i, err)
					}
					continue
				}
				checkCode(t, err, CodeMalformedMessage)
			}
		})
	}
}

// linkObject feeds one link object to the assembler as a single LIST_PART and returns the error of its
// last part.
func linkObject(a *listAssembler, raw []byte) error {
	total, err := u32Length(uint64(len(raw)))
	if err != nil {
		return err
	}
	return a.part(listPartPayload(ObjectLink, total, 0, raw))
}

// TestListLinkChecks checks X-6 on the link: the link with the digest of the own link is ignored, a create
// link of another digest is CODE_WRONG_GROUP, and a link that names another group is CODE_WRONG_GROUP.
func TestListLinkChecks(t *testing.T) {
	_, admin, f := scenarioWith(t)
	raw := admin.SignedLink()

	a := &listAssembler{group: f.group, linkDigest: f.linkDigest}
	if err := linkObject(a, raw); err != nil {
		t.Fatalf("the own link: %v", err)
	}
	if a.linkDiffers || len(a.objects) != 0 {
		t.Fatal("the own link was stored or marked as differing")
	}

	// The create link of this group, seen by a list of another group: its digest is not the link of that list.
	other := &listAssembler{group: [identifierLength]byte{0x42}, linkDigest: [identifierLength]byte{0x42}}
	checkCode(t, linkObject(other, raw), WrongGroup)

	diff := &listAssembler{group: f.group, linkDigest: [identifierLength]byte{0x43}}
	checkCode(t, linkObject(diff, raw), WrongGroup)
}

// TestConfirmationVerified checks X-10: a CONFIRM is verified with the transport key of the device it names,
// and it must name this group and that device.
func TestConfirmationVerified(t *testing.T) {
	_, admin, f := scenarioWith(t)
	list := MemberList{Devices: []Device{{ID: f.phone.entry.id, TransportKey: f.phone.entry.transport}}}
	sign := func(c confirmationBody, signer listDevice) []byte {
		signed, err := signObject(signer.transport, labelSignConfirmation, encodeConfirmation(c))
		check(t, err)
		return signed
	}
	good := confirmationBody{group: f.group, device: f.phone.entry.id, link: f.linkDigest, baseVersion: 2, keyNumber: 1}
	wrongGroup := good
	wrongGroup.group = [identifierLength]byte{0x44}
	wrongDevice := good
	wrongDevice.device = f.admin.entry.id

	c, err := verifyConfirmation(admin, f.phone.entry.id, list, sign(good, f.phone))
	check(t, err)
	if c.device != f.phone.entry.id {
		t.Fatal("the confirmation names another device")
	}
	_, err = verifyConfirmation(admin, f.phone.entry.id, list, sign(wrongGroup, f.phone))
	checkCode(t, err, WrongGroup)
	_, err = verifyConfirmation(admin, f.phone.entry.id, list, sign(wrongDevice, f.phone))
	checkCode(t, err, CodeWrongDeviceKey)
	_, err = verifyConfirmation(admin, f.phone.entry.id, list, sign(good, f.admin))
	if err == nil {
		t.Fatal("a confirmation signed by another transport key is accepted")
	}
}

// TestLocalFailureClassification checks X-13: a failure of this device is local and sends nothing, and an
// error of the other device is answered with REFUSE 7.
func TestLocalFailureClassification(t *testing.T) {
	for _, code := range []Code{CodeStoreFailed, CodeKeyMissing, CodeKeyMismatch, CodeKeyGeneration, CodeLocked, CodeNodeFailed, CodeCanceled} {
		if !localFailure(&Error{Code: code, Err: io.EOF}) {
			t.Errorf("%s is not local", code)
		}
	}
	for _, code := range []Code{CodeMalformedMessage, WrongGroup, CodeListDiffers, BadSignature} {
		if localFailure(&Error{Code: code, Err: io.EOF}) {
			t.Errorf("%s is treated as local", code)
		}
	}
	if !localFailure(io.EOF) {
		t.Error("an error without a code is not local")
	}
}

// TestSilenceLimit checks X-12 on a simulated clock: the limit fires listSilence after the last arm, a disarm
// pauses it, and finish stops it for good. The clock of testing/synctest moves only when the test waits.
func TestSilenceLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fired atomic.Int32
		k := newSilenceTimer(listSilence, func() { fired.Add(1) })

		k.arm()
		time.Sleep(listSilence - time.Second)
		k.arm()
		time.Sleep(listSilence - time.Second)
		synctest.Wait()
		if fired.Load() != 0 {
			t.Fatal("the limit fired before listSilence after the last arm")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if fired.Load() != 1 {
			t.Fatalf("the limit fired %d times, want 1", fired.Load())
		}

		k.arm()
		k.disarm()
		time.Sleep(2 * listSilence)
		synctest.Wait()
		if fired.Load() != 1 {
			t.Fatal("a disarmed limit fired")
		}

		k.arm()
		k.finish()
		k.arm()
		time.Sleep(2 * listSilence)
		synctest.Wait()
		if fired.Load() != 1 {
			t.Fatal("a finished limit fired")
		}
	})
}
