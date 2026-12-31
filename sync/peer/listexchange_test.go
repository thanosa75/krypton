package peer

// Inputs: the scenario group of group_test.go in a fresh memoryStore with the fixtures of
// memberlist_test.go (admin device 0x01, person 1), a second device of the admin's person (joiner,
// "Laptop 2", seed 0x31) with its own store, raw parts of LIST_PART that the tests make, raw devices that
// send frames one by one, and connections that are lost at a chosen write. Outputs: pass or fail of each
// test. Calls: Group.Dial, Group.Accept, Group.Apply, Group.Members, loadList, verifyConfirmation,
// listAssembler, deviceFailure, silenceTimer, and rawConn and rawProof of session_test.go. The obligations
// X-1 to X-13 of listexchange.go are named in the comment of each test.
// No test sleeps in real time: the silence limit is tested on a simulated clock (testing/synctest), and
// waits end on a channel or a deadline.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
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
	part, err := sessionPart(pattern(0x6b, secretLength))
	check(t, err)
	return memberIdentityWith(t, seed, part)
}

// memberIdentityWith is memberIdentity with another session part. The keys are made once for each seed;
// every caller gets its own copy of the store.
func memberIdentityWith(t *testing.T, seed byte, part []byte) *Identity {
	t.Helper()
	once, _ := memberCache.LoadOrStore(seed, sync.OnceValues(func() (*Identity, error) {
		return create(context.Background(), newMemoryStore(), 1, memberSeeds(seed))
	}))
	made, err := once.(func() (*Identity, error))()
	check(t, err)
	id := copyIdentity(made, copyStore(made.store.(*memoryStore)))
	check(t, id.StoreSessionPart(t.Context(), 1, part))
	return id
}

// The costly fixtures of these tests: ML-DSA keys and signatures are slow under the race detector, and the
// push gate repeats the tests. memberCache and deviceCache hold one entry for each seed.
var (
	memberCache, deviceCache sync.Map

	scenarioOnce = sync.OnceValues(func() (*Group, error) {
		return createGroup(context.Background(), newMemoryStore(), testOptions(), scenarioRandom(pattern(0x6b, secretLength)))
	})
)

// copyStore returns a store with its own copy of the items and the write counts of s.
func copyStore(s *memoryStore) *memoryStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := newMemoryStore()
	for name, value := range s.items {
		c.items[name] = bytes.Clone(value)
	}
	maps.Copy(c.avail, s.avail)
	c.puts, c.replaces, c.deletes = s.puts, s.replaces, s.deletes
	return c
}

// copyIdentity returns id on the store.
func copyIdentity(id *Identity, store *memoryStore) *Identity {
	return &Identity{store: store, id: id.id, keyNumber: id.keyNumber, public: maps.Clone(id.public)}
}

// scenarioCopy is scenarioWith with a group that is made once: each caller gets its own store, identity and
// list. The state of a list is never changed in place, so the copies start from the same one.
func scenarioCopy(t *testing.T) (*memoryStore, *Group, *listFixture) {
	t.Helper()
	g, err := scenarioOnce()
	check(t, err)
	f := fixtures(t)
	if g.ID() != GroupID(f.group) {
		t.Fatalf("the group identifier %s is not the one of the fixtures", g.ID())
	}
	c := copyGroup(g)
	return c.store.(*memoryStore), c, f
}

// copyGroup returns g with its own copies of the stores.
func copyGroup(g *Group) *Group {
	g.list.mu.Lock()
	state := g.list.state
	g.list.mu.Unlock()
	store := copyStore(g.store.(*memoryStore))
	identityStore := store
	if g.identity.store != g.store {
		identityStore = copyStore(g.identity.store.(*memoryStore))
	}
	return &Group{
		store: store, id: g.id, identity: copyIdentity(g.identity, identityStore), link: g.link,
		signedLink: g.SignedLink(), list: &groupList{state: state},
	}
}

// cachedDevice is newListDevice with the keys of each seed made once.
func cachedDevice(t *testing.T, name string, person []byte, seed byte) listDevice {
	t.Helper()
	once, _ := deviceCache.LoadOrStore(seed, sync.OnceValues(func() (listDevice, error) {
		return newListDevice("", nil, seed)
	}))
	d, err := once.(func() (listDevice, error))()
	check(t, err)
	d.entry.name, d.entry.person = name, person
	return d
}

// joiner returns the device "Laptop 2" of the fixtures: a second device of the admin's person (seed 0x31).
// An addition signed by the admin adds it to the group.
func joiner(t *testing.T, f *listFixture) listDevice {
	t.Helper()
	return cachedDevice(t, "Laptop 2", f.person1, 0x31)
}

// personalPhone returns the phone of the fixtures (seed 0x81) as a device of the admin's person, so that the admin
// can add it. Its identifier is the one of the fixture phone, because it comes from the same transport key.
func personalPhone(t *testing.T, f *listFixture) listDevice {
	t.Helper()
	return cachedDevice(t, "Phone", f.person1, 0x81)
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
// link and the base of g, stored in a new store and loaded with loadList, as LoadGroup does.
func groupAs(t *testing.T, g *Group, id *Identity) *Group {
	t.Helper()
	so, err := parseObject(ObjectLink, g.SignedLink())
	check(t, err)
	base, err := parseObject(ObjectBase, g.SignedBase())
	check(t, err)
	store := newMemoryStore()
	check(t, replaceItems(t.Context(), store, []Item{
		{Name: linkName, Availability: Public, value: g.SignedLink()},
		{Name: baseName, Availability: Public, value: g.SignedBase()},
	}))
	state, err := loadList(t.Context(), store, g.ID(), *so.link, base)
	check(t, err)
	return &Group{store: store, id: g.id, identity: id, link: so.link.createLink, signedLink: g.SignedLink(), list: &groupList{state: state}}
}

// exchangeOver runs Dial of dialler with expected on one end and Accept of listener on the other, over
// memory pipes. The sessions are closed when the test ends.
func exchangeOver(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, error, error) {
	t.Helper()
	dconn, lconn := pipeConns()
	return exchangeConns(t, dialler, expected, listener, dconn, lconn)
}

// exchangeConns is exchangeOver on the two ends that the caller gives.
func exchangeConns(t *testing.T, dialler *Group, expected DeviceID, listener *Group, dconn, lconn net.Conn) (*Session, error, error) {
	t.Helper()
	ctx := t.Context()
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

// listsDevice reports whether the member list lists the device.
func listsDevice(l *MemberList, id DeviceID) bool {
	for _, d := range l.Devices {
		if d.ID == id {
			return true
		}
	}
	return false
}

// TestJoinPackageKinds pins the kinds that a JOIN_PACKAGE carries (JS-8): the kinds 1 to 7, which are
// size-checked and the notices of 6 and 7 dropped, and one sealed key message of kind 9 of at most
// joinPackageMaxLength bytes. A normal LIST_PART refuses kind 9, and a join refuses kind 8 and a
// second sealed key message.
func TestJoinPackageKinds(t *testing.T) {
	t.Parallel()
	part := func(kind ObjectKind, total uint32, body []byte) []byte {
		p := make([]byte, listPartHeadLength+len(body))
		p[0] = byte(kind)
		binary.BigEndian.PutUint32(p[1:5], total)
		copy(p[listPartHeadLength:], body)
		return p
	}
	const sealedText = "sealed key messages"
	sealed := []byte(sealedText)
	const total = uint32(len(sealedText))

	checkCode(t, (&listAssembler{}).part(part(kindSealedKeys, total, sealed)), CodeMalformedMessage)

	checkCode(t, (&listAssembler{join: true}).part(part(kindKeyMessage, 1, []byte{0})), CodeMalformedMessage)
	checkCode(t, (&listAssembler{join: true}).part(part(ObjectKind(10), 1, []byte{0})), CodeMalformedMessage)

	// Kinds 6 and 7 are taken as the list takes them: a notice of the right size is accepted and dropped,
	// and a notice that is too large is refused.
	for _, kind := range []ObjectKind{ObjectRemovalNotice, kindLeaveNotice} {
		a := &listAssembler{join: true}
		if err := a.part(part(kind, 1, []byte{0})); err != nil {
			t.Fatalf("kind %d of a join is refused: %v", kind, err)
		}
		if len(a.objects) != 0 {
			t.Errorf("kind %d of a join is kept, want it dropped", kind)
		}
		tooLargeNotice := uint32(signedRemovalLength + 1)
		if kind == kindLeaveNotice {
			tooLargeNotice = uint32(leaveNoticeSigned + 1)
		}
		checkCode(t, (&listAssembler{join: true}).part(part(kind, tooLargeNotice, []byte{0})), CodeMalformedMessage)
	}

	tooLarge := uint32(joinPackageMaxLength + 1)
	checkCode(t, (&listAssembler{join: true}).part(part(kindSealedKeys, tooLarge, []byte{0})), CodeMalformedMessage)

	a := &listAssembler{join: true}
	if err := a.part(part(kindSealedKeys, total, sealed)); err != nil {
		t.Fatalf("the sealed key messages are refused: %v", err)
	}
	if !bytes.Equal(a.sealed, sealed) {
		t.Errorf("the sealed key messages are %q, want %q", a.sealed, sealed)
	}
	checkCode(t, a.part(part(kindSealedKeys, total, sealed)), CodeMalformedMessage)

	// The sizes of a join count against maxListBytes as those of a list (X-5). Notices are completed
	// without being parsed, so they fill the total up to the last byte, and one byte more is refused.
	total2 := &listAssembler{join: true}
	body := make([]byte, signedRemovalLength)
	count := maxListBytes / signedRemovalLength
	for range count {
		if err := total2.part(part(ObjectRemovalNotice, signedRemovalLength, body)); err != nil {
			t.Fatalf("a notice within the list limit is refused: %v", err)
		}
	}
	rest := maxListBytes - count*signedRemovalLength
	checkCode(t, total2.part(part(ObjectRemovalNotice, uint32(rest+1), nil)), CodeMalformedMessage)
}

// TestPairedDeviceAcceptedByOfflineDevice checks X-3 and X-9. The admin adds the laptop while the phone is offline.
// The phone meets the admin and learns the laptop. Then the laptop dials the phone, which accepts it, and the laptop
// takes from the phone the addition that it lacks, so it lists itself.
func TestPairedDeviceAcceptedByOfflineDevice(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	// The phone is offline: its copy of the group is made before the admin lists the phone or the laptop.
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	if listsDevice(phone.Members(), laptop.entry.id) {
		t.Fatal("the offline phone lists the laptop before it meets the admin")
	}

	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("phone and admin: dial %v; accept %v", derr, aerr)
	}
	if !listsDevice(phone.Members(), laptop.entry.id) {
		t.Fatal("the phone does not learn the laptop from the admin")
	}

	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, personalPhone(t, f))
	if _, derr, aerr := exchangeOver(t, laptopGroup, phone.identity.DeviceID(), phone); derr != nil || aerr != nil {
		t.Fatalf("laptop and phone: dial %v; accept %v", derr, aerr)
	}
	if !listsDevice(laptopGroup.Members(), laptop.entry.id) {
		t.Fatal("the laptop does not list itself after the exchange with the phone")
	}
}

// TestDeviceLearnedThroughThirdDevice checks X-9 and X-11: the laptop holds the addition of a tablet that the admin
// has signed, and the admin is not met again. The phone, which lists the laptop, learns the tablet from the laptop.
func TestDeviceLearnedThroughThirdDevice(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	phone := groupAs(t, admin, memberIdentity(t, 0x81))
	laptop := joiner(t, f)
	addJoiner(t, admin, f, personalPhone(t, f))
	addJoiner(t, admin, f, laptop)
	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("phone and admin: dial %v; accept %v", derr, aerr)
	}

	tablet := cachedDevice(t, "Tablet", f.person1, 0x03)
	laptopGroup, _ := joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, personalPhone(t, f))
	addJoiner(t, laptopGroup, f, tablet)
	if listsDevice(phone.Members(), tablet.entry.id) {
		t.Fatal("the phone lists the tablet before it meets the laptop")
	}

	if _, derr, aerr := exchangeOver(t, laptopGroup, phone.identity.DeviceID(), phone); derr != nil || aerr != nil {
		t.Fatalf("laptop and phone: dial %v; accept %v", derr, aerr)
	}
	if !listsDevice(phone.Members(), tablet.entry.id) {
		t.Fatal("the phone does not learn the tablet through the laptop")
	}
	if listsDevice(admin.Members(), tablet.entry.id) {
		t.Fatal("the admin lists the tablet, although it was not met again")
	}
}

// TestUnknownDeviceRefusedBeforeData checks X-11 at the handshake: a device that the group does not list is refused
// by the listener with CODE_WRONG_DEVICE_KEY, the dialler gets CODE_HANDSHAKE_FAILED (P-17), and the listener
// writes nothing to its store.
func TestUnknownDeviceRefusedBeforeData(t *testing.T) {
	t.Parallel()
	store, admin, _ := scenarioCopy(t)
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
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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

// TestEqualListsExchange checks X-9 when both lists are equal: the exchange ends with both
// sessions open and neither list changes.
func TestEqualListsExchange(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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
	t.Parallel()
	_, admin, _ := scenarioCopy(t)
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
	t.Parallel()
	ctx := t.Context()
	_, admin, f := scenarioCopy(t)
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
	t.Parallel()
	f := fixtures(t)
	data := func(n int) []byte { return make([]byte, n) }
	cases := []struct {
		name  string
		join  bool // the assembler of a JOIN_PACKAGE (joinKindLimit)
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
		{name: "removal notice over its size", bad: true, parts: [][]byte{
			listPartPayload(ObjectRemovalNotice, signedRemovalLength+1, 0, data(signedRemovalLength+1)),
		}},
		{name: "leave notice at its exact size is dropped", parts: [][]byte{
			listPartPayload(kindLeaveNotice, leaveNoticeSigned, 0, data(leaveNoticeSigned)),
		}},
		{name: "list beyond the announced limit", setup: func(a *listAssembler) { a.announced = maxListBytes - 1000 },
			parts: [][]byte{listPartPayload(ObjectBase, 1001, 0, nil)}, bad: true},
		{name: "list at the announced limit", setup: func(a *listAssembler) { a.announced = maxListBytes - 1 },
			parts: [][]byte{listPartPayload(kindLeaveNotice, 1, 0, data(1))}},
		{name: "join base at its limit", join: true, parts: [][]byte{listPartPayload(ObjectBase, maxBaseSigned, 0, data(10))}},
		{name: "join base over its limit", join: true, bad: true,
			parts: [][]byte{listPartPayload(ObjectBase, maxBaseSigned+1, 0, nil)}},
		{name: "join removal notice at its exact size is accepted", join: true,
			parts: [][]byte{listPartPayload(ObjectRemovalNotice, signedRemovalLength, 0, data(signedRemovalLength))}},
		{name: "join key message is unknown", join: true, bad: true,
			parts: [][]byte{listPartPayload(kindKeyMessage, keyMessageSigned, 0, data(keyMessageSigned))}},
		{name: "join list beyond the announced limit", join: true, bad: true,
			setup: func(a *listAssembler) { a.announced = maxListBytes - 1000 },
			parts: [][]byte{listPartPayload(ObjectBase, 1001, 0, nil)}},
		{name: "join list at the announced limit", join: true,
			setup: func(a *listAssembler) { a.announced = maxListBytes - 1 },
			parts: [][]byte{listPartPayload(ObjectRemovalNotice, 1, 0, data(1))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &listAssembler{group: f.group, linkDigest: f.linkDigest, join: tc.join}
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

// TestListAssemblerKeepsRemovalNotice checks that a REMOVAL_NOTICE of a list is kept with the objects to take, so that
// the removal check of the session finds it (criterion 2, Y-1). A notice that is dropped here would let a removed device
// that is sent in a list go unnoticed by the device that takes it.
func TestListAssemblerKeepsRemovalNotice(t *testing.T) {
	t.Parallel()
	f := fixtures(t)
	n := sealNotice(t, f.groupKey, f.noticeBody(2, f.phone.entry.id, 4))
	total, err := u32Length(uint64(len(n.raw)))
	check(t, err)
	a := &listAssembler{group: f.group, linkDigest: f.linkDigest}
	check(t, a.part(listPartPayload(ObjectRemovalNotice, total, 0, n.raw)))
	if len(a.objects) != 1 || a.objects[0].Kind != ObjectRemovalNotice || !bytes.Equal(a.objects[0].Bytes, n.raw) {
		t.Fatalf("objects = %+v, want the one removal notice", a.objects)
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

// TestListLinkChecks checks X-6 on the link: the link with the digest of the own link is ignored. The create
// link of this group, seen while the own link is a later one, is not stored and marks the lists as differing
// (CODE_LIST_DIFFERS later). A create link of another group is CODE_WRONG_GROUP, and so is a link that names
// another group.
func TestListLinkChecks(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	raw := admin.SignedLink()

	a := &listAssembler{group: f.group, linkDigest: f.linkDigest}
	if err := linkObject(a, raw); err != nil {
		t.Fatalf("the own link: %v", err)
	}
	if a.linkDiffers || len(a.objects) != 0 {
		t.Fatal("the own link was stored or marked as differing")
	}

	// The create link of this group, seen by a list of another group: a create link whose digest is not the
	// group of that list is another group's, so it is CODE_WRONG_GROUP.
	other := &listAssembler{group: [identifierLength]byte{0x42}, linkDigest: [identifierLength]byte{0x42}}
	checkCode(t, linkObject(other, raw), WrongGroup)

	// The create link of this group while the own link is a later one: no error, the lists differ, and
	// nothing is stored (X-6).
	diff := &listAssembler{group: f.group, linkDigest: [identifierLength]byte{0x43}}
	if err := linkObject(diff, raw); err != nil {
		t.Fatalf("the create link of this group: %v", err)
	}
	if !diff.linkDiffers || len(diff.objects) != 0 {
		t.Fatalf("the create link of this group: linkDiffers = %v, stored %d objects; want true and none", diff.linkDiffers, len(diff.objects))
	}
}

// TestConfirmationVerified checks X-10: a CONFIRM is verified with the transport key of the device it names,
// and it must name this group and that device.
func TestConfirmationVerified(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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
		if !deviceFailure(&Error{Code: code, Err: io.EOF}) {
			t.Errorf("%s is not local", code)
		}
	}
	for _, code := range []Code{CodeMalformedMessage, WrongGroup, CodeListDiffers, BadSignature} {
		if deviceFailure(&Error{Code: code, Err: io.EOF}) {
			t.Errorf("%s is treated as local", code)
		}
	}
	if !deviceFailure(io.EOF) {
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

// TestExchangeRecordsMessageOrder checks X-4, X-9 and X-14 with a raw device in place of the laptop: the listener
// sends PROOF, LIST_STATE, the parts of the objects that the raw device lacks, LIST_DONE and CONFIRM, in this order,
// then the frames of the clock stage, and then DATA. The listener's Accept does not return before the raw device's
// CONFIRM and its clock response.
func TestExchangeRecordsMessageOrder(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	rawGroup, rawIdentity := joinerGroup(t, admin)
	view, ok := rawGroup.viewOfList()
	if !ok {
		t.Fatal("the raw device has no list")
	}
	dconn, lconn := pipeConns()
	t.Cleanup(func() { _ = dconn.Close() })
	accepting := async(func() listOutcome {
		s, err := admin.Accept(t.Context(), lconn)
		return listOutcome{s: s, err: err}
	})
	tc, err := rawConn(t.Context(), dconn, transportCertificate(t, rawIdentity), false)
	check(t, err)
	proof, err := rawProof(t.Context(), rawIdentity, tc.ConnectionState(), true, admin.identity.DeviceID())
	check(t, err)
	_, err = tc.Write(append(proof, encodeFrame(frameListState, encodeListState(view))...))
	check(t, err)
	_, err = tc.Write(encodeFrame(frameListDone, nil))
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
	// The listener first sends its proof. No clock frame comes before its CONFIRM.
	if len(frames) < 2 || frames[0].kind != frameProof || frames[1].kind != frameListState {
		t.Fatal("the listener did not send PROOF and then LIST_STATE")
	}
	frames = frames[1:]
	if len(frames) < 4 || frames[len(frames)-2].kind != frameListDone {
		t.Fatalf("the listener sent %d frames from LIST_STATE, want parts, then LIST_DONE, then CONFIRM", len(frames))
	}
	for _, f := range frames[1 : len(frames)-2] {
		if f.kind != frameListPart {
			t.Fatalf("frame %v between LIST_STATE and LIST_DONE", f.kind)
		}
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
	select {
	case out := <-accepting:
		t.Fatalf("Accept returned before the clock stage: %v", out.err)
	default:
	}
	check(t, answerClock(tc))
	out := within(t, accepting, networkLimit)
	if out.err != nil {
		t.Fatalf("accept after the clock stage of the raw device: %v", out.err)
	}
	defer func() { _ = out.s.Close() }()
	check(t, out.s.Send([]byte("data")))
	check(t, exchangeData(tc))
	if _, err := out.s.Receive(); err != nil {
		t.Fatalf("receive: %v", err)
	}
}

// TestDataBeforeConfirmOutOfOrder checks X-4: after LIST_DONE, a DATA frame in place of CONFIRM is
// CODE_MESSAGE_OUT_OF_ORDER, and nothing of the raw device is taken.
func TestDataBeforeConfirmOutOfOrder(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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

// TestStoreFailureKeepsOldList checks X-9 and X-13 at the store: when the merge of the phone fails, its store
// keeps the old list unchanged and the dialler gets the store error. When the store works again, the next
// session takes the objects, and the list is the new one.
func TestStoreFailureKeepsOldList(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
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
	if listsDevice(phone.Members(), laptop.entry.id) {
		t.Fatal("the phone lists the laptop although its merge failed")
	}

	store.replErr = nil
	if _, derr, aerr := exchangeOver(t, phone, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("second session: dial %v; accept %v", derr, aerr)
	}
	if !listsDevice(phone.Members(), laptop.entry.id) {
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

// cutAt is a connection that is lost at its write number at, counted from 1: half of that write reaches
// the other side, and then the connection is closed. A TLS frame of this size is one write.
type cutAt struct {
	net.Conn
	at     int32
	writes atomic.Int32
	cut    atomic.Bool
}

func (c *cutAt) Write(p []byte) (int, error) {
	if c.writes.Add(1) != c.at {
		return c.Conn.Write(p)
	}
	c.cut.Store(true)
	n, _ := c.Conn.Write(p[:len(p)/2])
	_ = c.Close()
	return n, io.ErrClosedPipe
}

// storedList loads the member list from the store of g, and fails the test when it does not load. It returns
// the digests of the base and of the changes without the confirmations, and the digests of the confirmations.
func storedList(t *testing.T, g *Group) (list, confirmations string) {
	t.Helper()
	store := g.store.(*memoryStore)
	raw, err := readItemMax(t.Context(), store, baseName, maxBaseSigned)
	check(t, err)
	base, err := parseObject(ObjectBase, raw)
	check(t, err)
	so, err := parseObject(ObjectLink, g.SignedLink())
	check(t, err)
	state, err := loadList(t.Context(), store, g.ID(), *so.link, base)
	if err != nil {
		t.Fatalf("the stored list does not load: %v", err)
	}
	held, confirmed := []string{fmt.Sprintf("%x", base.digest)}, []string{}
	for _, o := range state.changes {
		line := fmt.Sprintf("%d:%x", o.kind, o.digest)
		if o.kind == ObjectConfirmation {
			confirmed = append(confirmed, line)
		} else {
			held = append(held, line)
		}
	}
	slices.Sort(held)
	slices.Sort(confirmed)
	return strings.Join(held, " "), strings.Join(confirmed, " ")
}

// differingPair returns the administrator and the laptop, each with additions that the other lacks: the
// administrator holds two further devices, and the laptop holds one that it signed itself. The pair is made
// once, and each caller gets copies of it.
func differingPair(t *testing.T) (admin, laptopGroup *Group) {
	t.Helper()
	pairMu.Lock()
	defer pairMu.Unlock()
	if pair[0] == nil {
		admin, laptopGroup = newDifferingPair(t)
		pair = [2]*Group{admin, laptopGroup}
	}
	return copyGroup(pair[0]), copyGroup(pair[1])
}

var (
	pairMu sync.Mutex
	pair   [2]*Group
)

func newDifferingPair(t *testing.T) (admin, laptopGroup *Group) {
	t.Helper()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	laptopGroup, _ = joinerGroup(t, admin)
	addJoiner(t, laptopGroup, f, laptop)
	for name, seed := range map[string]byte{"Tablet": 0x03, "Watch": 0x04} {
		d := cachedDevice(t, name, f.person1, seed)
		addJoiner(t, admin, f, d)
	}
	desk := cachedDevice(t, "Desk", f.person1, 0x05)
	mustApply(t, laptopGroup, asObject(f.addition(t, laptop, desk.entry)))
	return admin, laptopGroup
}

// TestLostConnectionKeepsOldOrNewList checks X-7 and X-9: the connection is lost at every write of each
// direction in turn. Afterwards each store holds the previous list or the complete new one, and it loads.
// A pair whose stores a cut left unwritten serves the next cut too, because it is still the starting pair.
func TestLostConnectionKeepsOldOrNewList(t *testing.T) {
	t.Parallel()
	admin, laptop := differingPair(t)
	oldAdmin, _ := storedList(t, admin)
	oldLaptop, _ := storedList(t, laptop)
	if _, derr, aerr := exchangeOver(t, laptop, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("dial %v; accept %v", derr, aerr)
	}
	newAdmin, confirmedByAdmin := storedList(t, admin)
	newLaptop, confirmedByLaptop := storedList(t, laptop)
	if newAdmin != newLaptop || oldAdmin == newAdmin || oldLaptop == newLaptop {
		t.Fatal("the pair does not start with two lists that end as one")
	}

	for _, fromDialler := range []bool{true, false} {
		t.Run(roleName(fromDialler), func(t *testing.T) {
			t.Parallel()
			cuts := 0
			writes := func(g *Group) int { return g.store.(*memoryStore).replaces }
			var admin, laptop *Group
			var unwritten int
			for at := int32(1); ; at++ {
				if admin == nil || writes(admin)+writes(laptop) != unwritten {
					admin, laptop = differingPair(t)
					unwritten = writes(admin) + writes(laptop)
				}
				dconn, lconn := pipeConns()
				cut := &cutAt{at: at}
				if fromDialler {
					cut.Conn, dconn = dconn, cut
				} else {
					cut.Conn, lconn = lconn, cut
				}
				_, derr, aerr := exchangeConns(t, laptop, admin.identity.DeviceID(), admin, dconn, lconn)
				if !cut.cut.Load() {
					break
				}
				cuts++
				if derr == nil && aerr == nil {
					t.Fatalf("write %d: both sides succeeded over a lost connection", at)
				}
				for _, side := range []struct {
					name                string
					g                   *Group
					before, after, seen string
				}{
					{"admin", admin, oldAdmin, newAdmin, confirmedByAdmin},
					{"laptop", laptop, oldLaptop, newLaptop, confirmedByLaptop},
				} {
					list, confirmed := storedList(t, side.g)
					if list != side.before && list != side.after {
						t.Fatalf("write %d: the %s holds a mixture: %s", at, side.name, list)
					}
					for _, c := range strings.Fields(confirmed) {
						if !strings.Contains(side.seen, c) {
							t.Fatalf("write %d: the %s holds an unknown confirmation", at, side.name)
						}
					}
				}
			}
			// The handshake, the proof and the frames of the list each take writes.
			if cuts < 6 {
				t.Fatalf("only %d writes were cut", cuts)
			}
		})
	}
}

// rawDevice is a device that the test drives frame by frame, connected to the Accept of a listener.
type rawDevice struct {
	tc        *tls.Conn
	accepting <-chan listOutcome
}

// startRaw connects id to the listener over the two ends, proves the group key and sends the LIST_STATE of
// view. It reads the proof of the listener, so the next frame that it reads is the LIST_STATE.
func startRaw(t *testing.T, listener *Group, id *Identity, view listView, dconn, lconn net.Conn) *rawDevice {
	t.Helper()
	ctx := t.Context()
	accept := func() (*Session, error) { return listener.Accept(ctx, lconn) }
	return startRawOn(t, accept, listener.identity.DeviceID(), id, view, dconn)
}

// startRawOn is startRaw with the call that the listener side makes.
func startRawOn(t *testing.T, accept func() (*Session, error), listener DeviceID, id *Identity, view listView, dconn net.Conn) *rawDevice {
	t.Helper()
	ctx := t.Context()
	r := &rawDevice{accepting: async(func() listOutcome {
		s, err := accept()
		return listOutcome{s: s, err: err}
	})}
	tc, err := rawConn(ctx, dconn, transportCertificate(t, id), false)
	check(t, err)
	r.tc = tc
	t.Cleanup(func() { _ = dconn.Close() })
	proof, err := rawProof(ctx, id, tc.ConnectionState(), true, listener)
	check(t, err)
	r.send(t, proof)
	if f := r.read(t); f.kind != frameProof {
		t.Fatalf("frame %v, want PROOF", f.kind)
	}
	r.send(t, encodeFrame(frameListState, encodeListState(view)))
	return r
}

func (r *rawDevice) send(t *testing.T, raw []byte) {
	t.Helper()
	_, err := r.tc.Write(raw)
	check(t, err)
}

func (r *rawDevice) read(t *testing.T) frame {
	t.Helper()
	f, err := readFrame(r.tc, anyFrame)
	check(t, err)
	return f
}

// anyFrame allows every type of frame, for the reading of a raw device.
func anyFrame(frameType) bool { return true }

// object sends one object as a single LIST_PART.
func (r *rawDevice) object(t *testing.T, o *signedObject) {
	t.Helper()
	total, err := u32Length(uint64(len(o.raw)))
	check(t, err)
	r.send(t, encodeFrame(frameListPart, listPartPayload(o.kind, total, 0, o.raw)))
}

// until reads frames up to and including the first one of the kind, and returns them.
func (r *rawDevice) until(t *testing.T, kind frameType) []frame {
	t.Helper()
	var frames []frame
	for {
		f := r.read(t)
		frames = append(frames, f)
		if f.kind == kind {
			return frames
		}
		if f.kind == frameRefuse {
			t.Fatalf("%v while waiting for frame %v", refusalError(f), kind)
		}
	}
}

// refused reads up to the REFUSE of the listener and checks its code. No CONFIRM comes before it.
func (r *rawDevice) refused(t *testing.T, code Code) {
	t.Helper()
	for {
		f := r.read(t)
		switch f.kind {
		case frameRefuse:
			if got := refusalError(f).Code; got != code {
				t.Fatalf("REFUSE %s, want %s", got, code)
			}
			_ = r.tc.Close()
			return
		case frameConfirm:
			t.Fatal("CONFIRM in place of REFUSE")
		}
	}
}

// closedWithoutRefuse reads to the end of the connection and fails on a REFUSE.
func (r *rawDevice) closedWithoutRefuse(t *testing.T) {
	t.Helper()
	for {
		f, err := readFrame(r.tc, anyFrame)
		if err != nil {
			_ = r.tc.Close()
			return
		}
		if f.kind == frameRefuse {
			t.Fatalf("the listener sent %v", refusalError(f))
		}
	}
}

// outcome returns the error of Accept and closes a session that it returned.
func (r *rawDevice) outcome(t *testing.T) error {
	t.Helper()
	out := within(t, r.accepting, networkLimit)
	if out.s != nil {
		_ = out.s.Close()
	}
	return out.err
}

// laptopSetup is the administrator that lists the laptop, and what the test needs to drive the laptop.
type laptopSetup struct {
	store    *memoryStore
	admin    *Group
	f        *listFixture
	laptop   listDevice
	identity *Identity
	view     listView
}

func newLaptopSetup(t *testing.T) *laptopSetup {
	t.Helper()
	store, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	group, id := joinerGroup(t, admin)
	addJoiner(t, group, f, laptop)
	view, ok := group.viewOfList()
	if !ok {
		t.Fatal("the laptop has no list")
	}
	return &laptopSetup{store: store, admin: admin, f: f, laptop: laptop, identity: id, view: view}
}

// raw connects the laptop to the administrator over memory pipes, with the LIST_STATE of view.
func (l *laptopSetup) raw(t *testing.T, view listView) *rawDevice {
	t.Helper()
	dconn, lconn := pipeConns()
	return startRaw(t, l.admin, l.identity, view, dconn, lconn)
}

// confirmation returns the confirmation of the laptop for the list of its view, after change.
func (l *laptopSetup) confirmation(t *testing.T, change func(c *confirmationBody)) []byte {
	t.Helper()
	c := confirmationBody{
		group: l.view.group, device: l.laptop.entry.id, link: l.view.list.linkDigest,
		baseVersion: l.view.list.baseVersion, baseDigest: l.view.list.baseDigest, keyNumber: l.view.list.keyNumber,
	}
	if change != nil {
		change(&c)
	}
	signed, err := signObject(l.laptop.transport, labelSignConfirmation, encodeConfirmation(c))
	check(t, err)
	return signed
}

// tablet returns a further device that the administrator can add.
func (l *laptopSetup) tablet(t *testing.T) listDevice {
	t.Helper()
	d := cachedDevice(t, "Tablet", l.f.person1, 0x03)
	return d
}

// TestExchangeRefusesUpdateOfOtherSigner checks that a change of a device's network key and relay region is
// not applied when another device signed it: the laptop sends an update of the tablet with its own signature.
func TestExchangeRefusesUpdateOfOtherSigner(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	tablet := l.tablet(t)
	addJoiner(t, l.admin, l.f, tablet)
	before := deviceIn(t, l.admin.Members(), tablet.entry.id)

	body, err := encodeUpdate(l.f.group, tablet.entry.id, 1, richNetworkKey(), 7, "contact")
	check(t, err)
	forged, err := seal(ObjectUpdate, l.laptop.transport, body)
	check(t, err)

	r := l.raw(t, l.view)
	r.object(t, forged)
	r.send(t, encodeFrame(frameListDone, nil))
	// The merge has run when the listener answers with a CONFIRM or a REFUSE.
	for f := r.read(t); f.kind != frameConfirm && f.kind != frameRefuse; f = r.read(t) {
		continue
	}
	_ = r.tc.Close()
	if err := r.outcome(t); err == nil {
		t.Fatal("Accept succeeded without the CONFIRM of the other device")
	}

	after := deviceIn(t, l.admin.Members(), tablet.entry.id)
	if !bytes.Equal(after.NetworkKey, before.NetworkKey) || !slices.Equal(after.RelayRegions, before.RelayRegions) {
		t.Fatal("an update that another device signed was applied")
	}
}

// TestExchangeAppliesUpdateOfTheDevice checks that an update that the device signed itself passes through a
// session and is applied.
func TestExchangeAppliesUpdateOfTheDevice(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	group, _ := joinerGroup(t, admin)
	addJoiner(t, group, f, laptop)
	mustApply(t, group, asObject(f.update(t, laptop, 1, richNetworkKey(), 7)))

	if _, derr, aerr := exchangeOver(t, group, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
		t.Fatalf("dial %v; accept %v", derr, aerr)
	}
	got := deviceIn(t, admin.Members(), laptop.entry.id)
	if !bytes.Equal(got.NetworkKey, richNetworkKey()) || !slices.Equal(got.RelayRegions, []uint16{7}) {
		t.Fatal("the update of the laptop is not applied")
	}
}

// TestExchangeStoresNothingBeforeListDone checks X-7: the store is unchanged while the LIST_DONE of the other
// device has not arrived, although a complete object has.
func TestExchangeStoresNothingBeforeListDone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLaptopSetup(t)
		tablet := l.tablet(t)
		before := groupSnapshot(l.store)
		r := l.raw(t, l.view)
		r.object(t, l.f.addition(t, l.f.admin, tablet.entry))
		synctest.Wait()
		if !sameSnapshot(before, groupSnapshot(l.store)) || listsDevice(l.admin.Members(), tablet.entry.id) {
			t.Fatal("an object was taken before LIST_DONE")
		}
		r.send(t, encodeFrame(frameListDone, nil))
		r.until(t, frameConfirm)
		if !listsDevice(l.admin.Members(), tablet.entry.id) {
			t.Fatal("the object is not taken after LIST_DONE")
		}
		_ = r.tc.Close()
		if err := r.outcome(t); err == nil {
			t.Fatal("Accept succeeded without the CONFIRM of the other device")
		}
	})
}

// TestExchangeHoldsBackListDone checks X-8 (G-50). The raw device sends no LIST_DONE at first. A listener
// sends its own only afterwards when the raw device is the administrator and the link digests are equal. It
// sends it at once when the links differ, when neither is the administrator, and when it is the
// administrator itself.
func TestExchangeHoldsBackListDone(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		peer string // the raw device: admin, phone or laptop (the listener is then the administrator)
		link bool   // the raw device names another link
		held bool
	}{
		{name: "peer is the administrator", peer: "admin", held: true},
		{name: "links differ", peer: "admin", link: true},
		{name: "neither is the administrator", peer: "phone"},
		{name: "listener is the administrator", peer: "laptop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, admin, f := scenarioCopy(t)
				laptop := joiner(t, f)
				addJoiner(t, admin, f, laptop)
				addJoiner(t, admin, f, personalPhone(t, f))
				listener, id := joinerGroup(t, admin)
				addJoiner(t, listener, f, laptop)
				addJoiner(t, listener, f, personalPhone(t, f))
				switch tc.peer {
				case "admin":
					id = admin.identity
				case "phone":
					id = memberIdentity(t, 0x81)
				case "laptop":
					listener = admin
				}
				view, ok := listener.viewOfList()
				if !ok {
					t.Fatal("no list")
				}
				if tc.link {
					view.list.linkDigest = [identifierLength]byte{0x45}
				}
				dconn, lconn := pipeConns()
				r := startRaw(t, listener, id, view, dconn, lconn)
				var done atomic.Bool
				reading := async(func() error {
					for {
						f, err := readFrame(r.tc, anyFrame)
						if err != nil {
							return err
						}
						if f.kind == frameListDone {
							done.Store(true)
						}
					}
				})
				synctest.Wait()
				if done.Load() == tc.held {
					t.Fatalf("LIST_DONE before that of the peer: %t, want %t", done.Load(), !tc.held)
				}
				r.send(t, encodeFrame(frameListDone, nil))
				synctest.Wait()
				if !done.Load() {
					t.Fatal("no LIST_DONE after that of the peer")
				}
				_ = dconn.Close()
				if err := within(t, reading, networkLimit); err == nil {
					t.Fatal("the reading ended without an error")
				}
				if err := r.outcome(t); err == nil {
					t.Fatal("Accept succeeded over a closed connection")
				}
			})
		})
	}
}

// TestEqualListsSendNoPart checks that a listener whose list digest is that of the other device sends
// LIST_DONE and CONFIRM without any LIST_PART.
func TestEqualListsSendNoPart(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	view, ok := l.admin.viewOfList()
	if !ok {
		t.Fatal("no list")
	}
	r := l.raw(t, view)
	r.send(t, encodeFrame(frameListDone, nil))
	for _, f := range r.until(t, frameConfirm) {
		if f.kind == frameListPart {
			t.Fatal("LIST_PART for equal lists")
		}
	}
	r.send(t, encodeFrame(frameConfirm, l.confirmation(t, nil)))
	check(t, answerClock(r.tc))
	if err := r.outcome(t); err != nil {
		t.Fatalf("accept: %v", err)
	}
}

// TestThirdExchangeWritesNothing checks X-9: the third session between the same devices writes nothing to
// either store.
func TestThirdExchangeWritesNothing(t *testing.T) {
	t.Parallel()
	admin, laptop := differingPair(t)
	stores := []*memoryStore{admin.store.(*memoryStore), laptop.store.(*memoryStore)}
	var writes [2]int
	for session := 1; session <= 3; session++ {
		for i, s := range stores {
			writes[i] = s.puts + s.replaces + s.deletes
		}
		if _, derr, aerr := exchangeOver(t, laptop, admin.identity.DeviceID(), admin); derr != nil || aerr != nil {
			t.Fatalf("session %d: dial %v; accept %v", session, derr, aerr)
		}
	}
	for i, s := range stores {
		if got := s.puts + s.replaces + s.deletes; got != writes[i] {
			t.Fatalf("the third session made %d writes to store %d", got-writes[i], i)
		}
	}
}

// recoveryLinkObject returns a signed recovery link of the group, which the exchange does not store.
func recoveryLinkObject(t *testing.T, f *listFixture) *signedObject {
	t.Helper()
	signing, receiving, err := recoveryPublicKeys(pattern(0x17, seedLength))
	check(t, err)
	body := []byte{objectFormat, linkKindRecovery}
	body = append(body, f.group[:]...)
	body = append(body, f.linkDigest[:]...)
	body = binary.BigEndian.AppendUint32(body, 2)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, f.admin.entry.id[:]...)
	body = append(body, f.groupKey.PublicKey().Bytes()...)
	body = append(body, signing...)
	body = append(body, receiving...)
	o, err := seal(ObjectLink, f.groupKey, body)
	check(t, err)
	return o
}

// TestExchangeListDiffers checks X-6 and X-10: a CONFIRM of another base, and a recovery link of another
// digest, end the session with CODE_LIST_DIFFERS. No REFUSE is sent, and the received objects stay stored.
func TestExchangeListDiffers(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"confirmation of another base", "recovery link"} {
		t.Run(name, func(t *testing.T) {
			l := newLaptopSetup(t)
			tablet := l.tablet(t)
			ownLink := l.admin.SignedLink()
			view := l.view
			var change func(c *confirmationBody)
			var link *signedObject
			if name == "recovery link" {
				view.list.linkDigest = [identifierLength]byte{0x46}
				link = recoveryLinkObject(t, l.f)
			} else {
				change = func(c *confirmationBody) { c.baseDigest = [identifierLength]byte{0x47} }
			}
			r := l.raw(t, view)
			if link != nil {
				r.object(t, link)
			}
			r.object(t, l.f.addition(t, l.f.admin, tablet.entry))
			r.send(t, encodeFrame(frameListDone, nil))
			r.until(t, frameConfirm)
			r.send(t, encodeFrame(frameConfirm, l.confirmation(t, change)))
			r.closedWithoutRefuse(t)
			checkCode(t, r.outcome(t), CodeListDiffers)
			if !listsDevice(l.admin.Members(), tablet.entry.id) {
				t.Fatal("the received addition is not kept")
			}
			if !bytes.Equal(l.admin.SignedLink(), ownLink) {
				t.Fatal("the link was changed")
			}
		})
	}
}

// TestExchangeKeysMissing checks X-9 with a base of a further group key (G-23): the base in force stays,
// its CONFIRM is sent, and the session ends with KEYS_MISSING.
func TestExchangeKeysMissing(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	base := l.admin.SignedBase()
	r := l.raw(t, l.view)
	r.object(t, l.f.sealBase(t, l.f.baseOf(2, 2, l.f.admin.entry, l.laptop.entry)))
	r.send(t, encodeFrame(frameListDone, nil))
	frames := r.until(t, frameConfirm)
	so, err := parseObject(ObjectConfirmation, frames[len(frames)-1].payload)
	check(t, err)
	if so.confirmation.baseVersion != 1 {
		t.Fatalf("confirmed base version %d, want 1", so.confirmation.baseVersion)
	}
	r.closedWithoutRefuse(t)
	checkCode(t, r.outcome(t), KeysMissing)
	if !bytes.Equal(l.admin.SignedBase(), base) {
		t.Fatal("the base in force changed")
	}
}

// TestExchangeRemovedDevice checks X-3 and X-11: a device that the merged list removes gets REFUSE 10 in
// place of CONFIRM, and the merged list stays stored. A removed device is still accepted at the handshake,
// so a second session tells it the same.
func TestExchangeRemovedDevice(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	body := l.f.baseOf(2, 1, l.f.admin.entry)
	body.removed = []removedDevice{{id: l.laptop.entry.id, person: l.laptop.entry.person, recordSigning: l.laptop.entry.recordSigning}}
	base := l.f.sealBase(t, body)

	for session := 1; session <= 2; session++ {
		r := l.raw(t, l.view)
		if session == 1 {
			r.object(t, base)
		}
		r.send(t, encodeFrame(frameListDone, nil))
		r.refused(t, CodeDeviceRemoved)
		checkCode(t, r.outcome(t), CodeDeviceRemoved)
	}
	if !bytes.Equal(l.admin.SignedBase(), base.raw) || listsDevice(l.admin.Members(), l.laptop.entry.id) {
		t.Fatal("the merged list is not stored")
	}
}

// TestLostDeviceAfterRecovery checks criterion 6 of KR-041. The laptop takes a recovery that removes the lost
// administrator. The lost administrator then dials and is refused with CODE_DEVICE_REMOVED, and a base of it
// under the old link changes nothing. A transfer of the recovery in a session comes with KR-039 and KR-042, so
// the test gives the laptop the recovery by merging it into the state in force, as the laptop would after a
// transfer.
func TestLostDeviceAfterRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	l := newLaptopSetup(t)
	laptop, _ := joinerGroup(t, l.admin)
	addJoiner(t, laptop, l.f, l.laptop)
	lost := l.f.admin.entry.id

	// Before the recovery the laptop lists the lost administrator, and the session opens.
	if _, derr, aerr := exchangeOver(t, l.admin, l.identity.DeviceID(), laptop); derr != nil || aerr != nil {
		t.Fatalf("before the recovery, dial %v; accept %v", derr, aerr)
	}
	if !listsDevice(laptop.Members(), lost) {
		t.Fatal("the laptop does not list the lost device before the recovery")
	}

	// The recovery is signed by the recovery key of the create link and names the phone as administrator. It keeps
	// the laptop and removes the lost administrator.
	anchor := l.f.anchorLink(t)
	rec := l.f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), l.f.phone.entry.id)
	recBase := l.f.baseUnder(t, rec, 2, []deviceEntry{l.laptop.entry, l.f.phone.entry}, []removedDevice{removedOf(l.f.admin)})
	laptop.list.mu.Lock()
	next, refusals, err := laptop.list.state.merge([]*signedObject{rec.object, recBase})
	if err == nil {
		laptop.list.state = next
	}
	laptop.list.mu.Unlock()
	check(t, err)
	// The held base and confirmations of the old link are refused as STALE_LINK (M-16); nothing else may be.
	for _, r := range refusals {
		if r.Code != StaleLink {
			t.Fatalf("the recovery refuses an object with %s, want %s", r.Code, StaleLink)
		}
	}
	if listsDevice(laptop.Members(), lost) {
		t.Fatal("the recovery does not remove the lost device")
	}

	// The lost administrator dials again and is refused. No session opens.
	ds, derr, _ := exchangeOver(t, l.admin, l.identity.DeviceID(), laptop)
	checkCode(t, derr, CodeDeviceRemoved)
	if ds != nil {
		t.Fatal("a session opened for the removed device")
	}

	// A later base of the lost device, under the old link, leaves the list and the stored base as they are.
	before := laptop.SignedBase()
	later := l.f.baseUnder(t, anchor, 3, []deviceEntry{l.f.admin.entry, l.laptop.entry}, nil)
	if _, err := laptop.Apply(ctx, []SignedObject{{Kind: ObjectBase, Bytes: later.raw}}); err != nil {
		t.Fatalf("Apply of the later base: %v", err)
	}
	if !bytes.Equal(laptop.SignedBase(), before) || listsDevice(laptop.Members(), lost) {
		t.Fatal("a later base of the lost device changed the list after the recovery")
	}
}

// TestExchangeUnlistedPeer checks X-11: a device that the merged list neither lists nor removes gets no
// REFUSE, and Accept returns CODE_WRONG_DEVICE_KEY.
func TestExchangeUnlistedPeer(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	mustApply(t, admin, asObject(f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))))
	view, ok := admin.viewOfList()
	if !ok {
		t.Fatal("no list")
	}
	view.list.digest = [identifierLength]byte{0x48}
	dconn, lconn := pipeConns()
	r := startRaw(t, admin, memberIdentity(t, 0x81), view, dconn, lconn)
	r.object(t, f.sealBase(t, f.baseOf(3, 1, f.admin.entry)))
	r.send(t, encodeFrame(frameListDone, nil))
	r.closedWithoutRefuse(t)
	checkCode(t, r.outcome(t), CodeWrongDeviceKey)
}

// TestExchangeListDoneInsideObject checks X-5 through a session: LIST_DONE after a part of an object is
// CODE_MALFORMED_MESSAGE, and the other device receives REFUSE 7.
func TestExchangeListDoneInsideObject(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	r := l.raw(t, l.view)
	r.send(t, encodeFrame(frameListPart, listPartPayload(ObjectBase, 100, 0, make([]byte, 10))))
	r.send(t, encodeFrame(frameListDone, nil))
	r.refused(t, CodeMalformedMessage)
	checkCode(t, r.outcome(t), CodeMalformedMessage)
}

// TestExchangeStoreFailureSendsNoRefuse checks X-13: when the store fails, the connection closes and the
// other device receives no REFUSE.
func TestExchangeStoreFailureSendsNoRefuse(t *testing.T) {
	t.Parallel()
	l := newLaptopSetup(t)
	l.store.replErr = errors.New("the store cannot replace the list")
	r := l.raw(t, l.view)
	r.object(t, l.f.addition(t, l.f.admin, l.tablet(t).entry))
	r.send(t, encodeFrame(frameListDone, nil))
	r.closedWithoutRefuse(t)
	checkCode(t, r.outcome(t), CodeStoreFailed)
}

// TestExchangeSilence checks X-12 through a session, on a simulated clock: each frame restarts the limit,
// and after listSilence without one the listener sends REFUSE 8 and returns CODE_TIMED_OUT.
func TestExchangeSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLaptopSetup(t)
		r := l.raw(t, l.view)
		time.Sleep(listSilence - time.Second)
		r.send(t, encodeFrame(frameListPart, listPartPayload(ObjectBase, 100, 0, make([]byte, 10))))
		time.Sleep(listSilence - time.Second)
		synctest.Wait()
		select {
		case out := <-r.accepting:
			t.Fatalf("Accept returned within the limit of the last frame: %v", out.err)
		default:
		}
		r.refused(t, CodeTimedOut)
		checkCode(t, r.outcome(t), CodeTimedOut)
	})
}

// TestExchangeSilenceWhenPeerStopsReading checks X-12 for the writer: over an unbuffered pipe, a device that
// sends its frames and then reads nothing holds a write of the listener. Accept still ends with
// CODE_TIMED_OUT: on the success path, on LIST_DIFFERS and on KEYS_MISSING. The limits are short real ones,
// because a simulated clock does not advance while a goroutine waits for the write lock of the TLS connection.
func TestExchangeSilenceWhenPeerStopsReading(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"equal confirmation", "other confirmation", "keys missing"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			l := newLaptopSetup(t)
			// What the raw device sends is made before the limit runs, so that signing does not count towards it.
			var newBase *signedObject
			var confirm []byte
			switch path {
			case "equal confirmation":
				confirm = l.confirmation(t, nil)
			case "other confirmation":
				confirm = l.confirmation(t, func(c *confirmationBody) { c.baseDigest = [identifierLength]byte{0x49} })
			case "keys missing":
				newBase = l.f.sealBase(t, l.f.baseOf(2, 2, l.f.admin.entry, l.laptop.entry))
			}
			dconn, lconn := net.Pipe()
			accept := func() (*Session, error) {
				allowed := map[DeviceID]bool{l.identity.DeviceID(): true}
				return open(t.Context(), lconn, l.admin.identity, false, allowed, nil, func(s *Session) error {
					s.listWait, s.closeWait = 500*time.Millisecond, 100*time.Millisecond
					return s.exchangeList(t.Context(), l.admin)
				})
			}
			r := startRawOn(t, accept, l.admin.identity.DeviceID(), l.identity, l.view, dconn)
			if f := r.read(t); f.kind != frameListState {
				t.Fatalf("frame %v, want LIST_STATE", f.kind)
			}
			// From here on the raw device reads nothing.
			if newBase != nil {
				r.object(t, newBase)
			}
			r.send(t, encodeFrame(frameListDone, nil))
			if confirm != nil {
				r.send(t, encodeFrame(frameConfirm, confirm))
			}
			out := within(t, r.accepting, networkLimit)
			checkCode(t, out.err, CodeTimedOut)
			if out.s != nil {
				t.Fatal("a session after the time limit")
			}
		})
	}
}

// TestExchangeOverUnbufferedPipe checks X-9: two large bases of several parts cross an unbuffered pipe
// without a deadlock, and DATA flows in both directions after Dial and Accept have returned.
func TestExchangeOverUnbufferedPipe(t *testing.T) {
	t.Parallel()
	_, admin, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, admin, f, laptop)
	group, _ := joinerGroup(t, admin)
	addJoiner(t, group, f, laptop)

	devices := []deviceEntry{f.admin.entry, laptop.entry}
	for i := range uint32(30) {
		devices = append(devices, fillerDevice(i, f.person1))
	}
	smaller := f.sealBase(t, f.baseOf(2, 1, devices...))
	larger := f.sealBase(t, f.baseOf(3, 1, append(devices, fillerDevice(30, f.person1))...))
	if len(smaller.raw) <= 2*listPartMaxLength {
		t.Fatalf("the base has %d bytes, want several parts", len(smaller.raw))
	}
	mustApply(t, admin, asObject(smaller))
	mustApply(t, group, asObject(larger))

	dconn, lconn := net.Pipe()
	// Both ends close first, because a close_notify waits for a reader on this pipe.
	defer func() {
		_ = dconn.Close()
		_ = lconn.Close()
	}()
	accepting := async(func() listOutcome {
		s, err := admin.Accept(t.Context(), lconn)
		return listOutcome{s: s, err: err}
	})
	dialling := async(func() listOutcome {
		s, err := group.Dial(t.Context(), dconn, admin.identity.DeviceID())
		return listOutcome{s: s, err: err}
	})
	d, a := within(t, dialling, networkLimit), within(t, accepting, networkLimit)
	if d.err != nil || a.err != nil {
		t.Fatalf("dial %v; accept %v", d.err, a.err)
	}
	if !bytes.Equal(admin.SignedBase(), larger.raw) {
		t.Fatal("the administrator did not take the larger base")
	}
	for _, way := range [][2]*Session{{d.s, a.s}, {a.s, d.s}} {
		received := async(func() error {
			got, err := way[1].Receive()
			if err == nil && string(got) != "data" {
				err = fmt.Errorf("received %q", got)
			}
			return err
		})
		check(t, way[0].Send([]byte("data")))
		check(t, within(t, received, networkLimit))
	}
}
