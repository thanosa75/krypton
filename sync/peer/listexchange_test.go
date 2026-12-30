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
	"crypto/tls"
	"encoding/binary"
	"errors"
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

// personalPhone returns the phone of the fixtures (seed 0x81) as a device of the admin's person, so that the admin
// can add it. Its identifier is the one of the fixture phone, because it comes from the same transport key.
func personalPhone(t *testing.T, f *listFixture) listDevice {
	t.Helper()
	d, err := newListDevice("Phone", f.person1, 0x81)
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
	return groupAs(t, g, id), id
}

// groupAs returns the group of g as the device with identity id holds it before any addition: the create
// link and the base of g, in a new store.
func groupAs(t *testing.T, g *Group, id *Identity) *Group {
	t.Helper()
	so, err := parseObject(ObjectLink, g.SignedLink())
	check(t, err)
	state, err := firstList(g.ID(), so.body, g.SignedBase())
	check(t, err)
	return &Group{store: newMemoryStore(), id: g.id, identity: id, link: so.link.createLink, signedLink: g.SignedLink(), list: &groupList{state: state}}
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

// TestPairedDeviceAcceptedByOfflineDevice checks X-3 and X-9. The admin adds the laptop while the phone is offline.
// The phone meets the admin and learns the laptop. Then the laptop dials the phone, which accepts it, and the laptop
// takes from the phone the addition that it lacks, so it lists itself.
func TestPairedDeviceAcceptedByOfflineDevice(t *testing.T) {
	_, admin, f := scenarioWith(t)
	// The phone is offline: its copy of the group is made before the admin lists the phone or the laptop.
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	if listed(phone.Members(), laptop.entry.id) {
		t.Fatal("the offline phone lists the laptop before it meets the admin")
	}

	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("phone and admin: dial %v; accept %v", derr, aerr)
	}
	if !listed(phone.Members(), laptop.entry.id) {
		t.Fatal("the phone does not learn the laptop from the admin")
	}

	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, personalPhone(t, f))
	if _, derr, aerr := exchangeOver(t, laptopGroup, phone.identity.DeviceID(), phone); derr != nil || aerr != nil {
		t.Fatalf("laptop and phone: dial %v; accept %v", derr, aerr)
	}
	if !listed(laptopGroup.Members(), laptop.entry.id) {
		t.Fatal("the laptop does not list itself after the exchange with the phone")
	}
}

// TestDeviceLearnedThroughThirdDevice checks X-9 and X-11: the laptop holds the addition of a tablet that the admin
// has signed, and the admin is not met again. The phone, which lists the laptop, learns the tablet from the laptop.
func TestDeviceLearnedThroughThirdDevice(t *testing.T) {
	_, admin, f := scenarioWith(t)
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("phone and admin: dial %v; accept %v", derr, aerr)
	}

	tablet, err := newListDevice("Tablet", f.person1, 0x03)
	check(t, err)
	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, personalPhone(t, f))
	addJoiner(t, laptopGroup, f, tablet)
	if listed(phone.Members(), tablet.entry.id) {
		t.Fatal("the phone lists the tablet before it meets the laptop")
	}

	if _, derr, aerr := exchangeOver(t, laptopGroup, phone.identity.DeviceID(), phone); derr != nil || aerr != nil {
		t.Fatalf("laptop and phone: dial %v; accept %v", derr, aerr)
	}
	if !listed(phone.Members(), tablet.entry.id) {
		t.Fatal("the phone does not learn the tablet through the laptop")
	}
	if listed(admin.Members(), tablet.entry.id) {
		t.Fatal("the admin lists the tablet, although it was not met again")
	}
}

// TestUnknownDeviceRefusedBeforeData checks X-11 at the handshake: a device that the group does not list is refused
// by the listener with CODE_WRONG_DEVICE_KEY, the dialler gets CODE_HANDSHAKE_FAILED (P-17), and the listener
// writes nothing to its store.
func TestUnknownDeviceRefusedBeforeData(t *testing.T) {
	store, admin, _ := scenarioWith(t)
	stranger := groupAs(t, admin, memberIdentity(t, 0x91))
	puts, replaces := store.puts, store.replaces

	ds, derr, aerr := exchangeOver(t, stranger, admin.identity.DeviceID(), admin)
	if ds != nil {
		t.Fatal("the stranger has a session")
	}
	checkCode(t, derr, CodeHandshakeFailed)
	checkCode(t, aerr, CodeWrongDeviceKey)
	if store.puts != puts || store.replaces != replaces {
		t.Fatal("the listener wrote to its store for a device that it refused")
	}
}

// TestConfirmedVersionsAfterSessions checks M-14 through the exchange: after a session each device shows the base
// version of its confirmation on the other side, and a device that was never met shows 0.
func TestConfirmedVersionsAfterSessions(t *testing.T) {
	_, admin, f := scenarioWith(t)
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("phone and admin: dial %v; accept %v", derr, aerr)
	}

	seenByAdmin := deviceIn(t, admin.Members(), f.phone.entry.id).ConfirmedVersion
	seenByPhone := deviceIn(t, phone.Members(), admin.identity.DeviceID()).ConfirmedVersion
	if seenByAdmin == 0 || seenByPhone == 0 {
		t.Fatalf("confirmed versions after the session are %d and %d, want both set", seenByAdmin, seenByPhone)
	}
	if got := deviceIn(t, admin.Members(), laptop.entry.id).ConfirmedVersion; got != 0 {
		t.Fatalf("the laptop was never met, but the admin shows its confirmed version %d", got)
	}
	if got := deviceIn(t, phone.Members(), laptop.entry.id).ConfirmedVersion; got != 0 {
		t.Fatalf("the laptop was never met, but the phone shows its confirmed version %d", got)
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

// rawListPeer starts Accept of listener on one end. On the other end, the device of rawGroup proves the group key
// and sends its LIST_STATE. It returns the raw connection, which the test drives, and the outcome of Accept.
func rawListPeer(t *testing.T, listener, rawGroup *Group) (*tls.Conn, <-chan listOutcome) {
	t.Helper()
	ctx := t.Context()
	raw := rawGroup.identity
	view, ok := rawGroup.viewOfList()
	if !ok {
		t.Fatal("the raw device has no list")
	}
	dconn, lconn := pipeConns()
	accepting := async(func() listOutcome {
		s, err := listener.Accept(ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	// The raw peer dials, so the local side of rawConn is the client (localDialler is false).
	tc, err := rawConn(ctx, dconn, transportCertificate(t, raw), false)
	check(t, err)
	proof, err := rawProof(ctx, raw, tc.ConnectionState(), true, listener.identity.DeviceID())
	check(t, err)
	_, err = tc.Write(append(proof, encodeFrame(frameListState, encodeListState(view))...))
	check(t, err)
	return tc, accepting
}

// TestExchangeRecordsMessageOrder checks X-4, X-8 and X-9 with a raw device in place of the laptop: the listener sends
// LIST_STATE, the parts of the objects that the raw device lacks, LIST_DONE and CONFIRM, in this order. The listener's
// Accept does not return before the raw device's CONFIRM, so the CONFIRM is due only after the own LIST_DONE.
func TestExchangeRecordsMessageOrder(t *testing.T) {
	_, admin, f := scenarioWith(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	rawGroup, _ := joinerGroup(t, admin)
	tc, accepting := rawListPeer(t, admin, rawGroup)
	_, err := tc.Write(encodeFrame(frameListDone, nil))
	check(t, err)

	var frames []frame
	for {
		f, err := readFrame(tc, func(frameType) bool { return true })
		check(t, err)
		frames = append(frames, f)
		if f.kind == frameConfirm {
			break
		}
	}
	// The listener first sends its proof and the clock frames of the session; they come before LIST_STATE.
	for len(frames) > 0 && frames[0].kind != frameListState {
		if k := frames[0].kind; k != frameProof && k != frameClockRequest && k != frameClockResponse {
			t.Fatalf("frame %v before LIST_STATE", k)
		}
		frames = frames[1:]
	}
	if len(frames) == 0 || frames[0].kind != frameListState {
		t.Fatal("the listener sent no LIST_STATE")
	}
	parts, done := 0, 0
	for _, f := range frames[1 : len(frames)-1] {
		switch f.kind {
		case frameListPart:
			parts++
		case frameListDone:
			done++
		default:
			t.Fatalf("frame %v between LIST_STATE and CONFIRM", f.kind)
		}
	}
	if parts == 0 || done != 1 {
		t.Fatalf("the listener sent %d parts and %d LIST_DONE, want parts and one LIST_DONE", parts, done)
	}
	if frames[len(frames)-2].kind != frameListDone && frames[len(frames)-2].kind != frameListPart {
		t.Fatal("CONFIRM does not follow LIST_DONE")
	}
	select {
	case out := <-accepting:
		t.Fatalf("Accept returned before the CONFIRM of the raw device: %v", out.err)
	default:
	}

	// The raw device signs the CONFIRM of the listener with its own key and names itself (X-10).
	so, err := parseObject(ObjectConfirmation, frames[len(frames)-1].payload)
	check(t, err)
	body := *so.confirmation
	body.device = rawGroup.identity.DeviceID()
	signed, err := signObject(joiner(t, f).transport, labelSignConfirmation, encodeConfirmation(body))
	check(t, err)
	_, err = tc.Write(encodeFrame(frameConfirm, signed))
	check(t, err)
	out := within(t, accepting, networkLimit)
	if out.err != nil {
		t.Fatalf("accept after the CONFIRM of the raw device: %v", out.err)
	}
	_ = out.s.Close()
}

// TestDataBeforeConfirmOutOfOrder checks X-4: after LIST_DONE, a DATA frame in place of CONFIRM is
// CODE_MESSAGE_OUT_OF_ORDER, and nothing of the raw device is taken.
func TestDataBeforeConfirmOutOfOrder(t *testing.T) {
	_, admin, f := scenarioWith(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	rawGroup, _ := joinerGroup(t, admin)
	tc, accepting := rawListPeer(t, admin, rawGroup)
	_, err := tc.Write(encodeFrame(frameListDone, nil))
	check(t, err)
	_, err = tc.Write(encodeFrame(frameData, []byte("early")))
	check(t, err)
	out := within(t, accepting, networkLimit)
	checkCode(t, out.err, CodeMessageOutOfOrder)
	if out.s != nil {
		t.Fatal("the listener returned a session after an out-of-order frame")
	}
}

// TestLostConnectionKeepsOldOrNewList checks X-9 and X-13 at the store: when the merge of the phone fails, its store
// keeps the old list unchanged and the dialler gets the store error, not a REFUSE. When the store works again, the
// next session takes the objects, and the list is the new one.
func TestLostConnectionKeepsOldOrNewList(t *testing.T) {
	_, admin, f := scenarioWith(t)
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	store := phone.store.(*memoryStore)
	before := groupSnapshot(store)

	store.replErr = errors.New("the store cannot replace the list")
	_, derr, _ := exchangeOver(t, phone, admin.identity.DeviceID(), admin)
	checkCode(t, derr, CodeStoreFailed)
	if !sameSnapshot(before, groupSnapshot(store)) {
		t.Fatal("the store of the phone changed although its merge failed")
	}
	if listed(phone.Members(), laptop.entry.id) {
		t.Fatal("the phone lists the laptop although its merge failed")
	}

	store.replErr = nil
	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("second session: dial %v; accept %v", derr, aerr)
	}
	if !listed(phone.Members(), laptop.entry.id) {
		t.Fatal("the phone does not list the laptop after the second session")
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
