package peer

// The four-device scenario of KR-037. Four simulated devices take part: A, the admin's device; M, a member's device
// of another person than A's, which adds a further device of its own person; N, that further device; and T, a
// device of a third person. Their keys come from fixed seeds. Only M has a network key of its own, so it differs
// from that of N and the others. The tests run over net.Pipe, with no network and no sleep, and each names the
// criteria of the story that it checks.
//
// Inputs: the seeds of the four devices, the join of N with M as the inviter, and the frames that the hooks see.
// Outputs: failures of the test. Nothing is written to a log.
// Calls: newJoinRig, joinRig.run, awaitRequest, storeJoined, exchangeOver, sessionPair, Group.Apply,
// Group.RemoveDevice, Group.Dial and Group.Accept, Session.Send and Session.Receive, openJoinKeys, checkKeyMessage,
// openKeyMessage, verifySignature.
//
// Criteria of the story, each checked by the test named:
//   C1 The member invites and approves a further device, and signs it as belonging to its own person; the base does
//      not change (TestFourDevicesMemberAddsOwnDevice).
//   C2 With the admin's device switched off, the third device accepts the new device from the signed addition, and
//      both hold sessions with each other. The admin's store does not change until it exchanges with the member
//      (the same test).
//   C3 The new device gets the group key and only the keys of the vaults that the member's person can use (the same
//      test).
//   C4 A modified app that signs an addition for another person, a base that changes access, or an addition with
//      extra bytes is refused by the third device (TestFourDevicesModifiedAppIsRefused).
//   C5 After the admin removes the member, a device that knows the removal refuses the new device, which the
//      removed member admitted before it learned of its removal (TestFourDevicesRemovedMember).
//   C6 The new device has key pairs of its own, and no private key of the member is in the frames of the join or in
//      the store of the new device (TestFourDevicesNoPrivateKeySent).

import (
	"bytes"
	"io"
	"slices"
	"sync"
	"testing"
)

// frameLog keeps every frame that a hook sees, with its direction and its kind.
type frameLog struct {
	mu     sync.Mutex
	frames []loggedFrame
}

type loggedFrame struct {
	sent    bool
	kind    frameType
	payload []byte
}

func (l *frameLog) hook(sent bool, kind frameType, payload []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.frames = append(l.frames, loggedFrame{sent: sent, kind: kind, payload: bytes.Clone(payload)})
	return nil
}

// all returns a copy of the frames logged so far.
func (l *frameLog) all() []loggedFrame {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.frames)
}

// fourDevices is the fixture of the scenario: the admin's case of the rig, the member M with its own network key,
// and the third device T of another person. M and T list each other, and the admin lists both.
type fourDevices struct {
	rig     *joinRig
	member  *Group
	mID     *Identity
	mStore  *memoryStore
	third   *Group
	thirdID DeviceID
}

// seedsWithNetwork is memberSeeds with the network seed given.
func seedsWithNetwork(seed, network byte) io.Reader {
	return io.MultiReader(
		bytes.NewReader(pattern(seed, seedLength)),
		bytes.NewReader(pattern(seed+0x20, seedLength)),
		bytes.NewReader(pattern(seed+0x40, seedLength)),
		bytes.NewReader(pattern(seed+0x60, seedLength)),
		bytes.NewReader(pattern(network, seedLength)),
	)
}

// newFourDevices makes the fixture. The member M has the keys of seed 0x41 and the network seed 0x9a; the third
// device has the keys of seed 0x33. The shared vault joinVault belongs to the person of M, and ownVault to the
// admin's person only.
func newFourDevices(t *testing.T) *fourDevices {
	t.Helper()
	ctx := t.Context()
	rig := newJoinRig(t)
	t.Cleanup(rig.cancel)
	c := rig.c
	c.addSharedVault(t, joinVault, 1)
	c.addSharedVault(t, ownVault, 1)

	mst := newMemoryStore()
	mID, err := create(ctx, mst, 0, seedsWithNetwork(0x41, 0x9a))
	check(t, err)
	pkg := c.approve(t, openingOf(mID), okApproval(VaultGrant{Vault: joinVault, Role: RoleEditor}))
	m, conf, err := storeJoined(ctx, mID, c.adminID, c.adminOpening(), pkg)
	check(t, err)
	check(t, c.admin.completeJoin(ctx, mID.DeviceID(), conf))

	third := rig.addMember(t)
	f := &fourDevices{rig: rig, member: m, mID: mID, mStore: mst, third: third, thirdID: third.Identity().DeviceID()}
	learnFromAdmin(t, c, m, third)
	return f
}

// learnFromAdmin makes the member and the third device list each other: the member and the third device each
// exchange with the admin, which lists both, and the member then lists the third device.
func learnFromAdmin(t *testing.T, c *joinCase, member, third *Group) {
	t.Helper()
	if _, derr, aerr := exchangeOver(t, member, c.adminID, c.admin); derr != nil || aerr != nil {
		t.Fatalf("exchange of the member with the admin: %v, %v", derr, aerr)
	}
	if _, derr, aerr := exchangeOver(t, third, c.adminID, c.admin); derr != nil || aerr != nil {
		t.Fatalf("exchange of the third device with the admin: %v, %v", derr, aerr)
	}
	if _, derr, aerr := exchangeOver(t, member, c.adminID, c.admin); derr != nil || aerr != nil {
		t.Fatalf("second exchange of the member with the admin: %v, %v", derr, aerr)
	}
	if !listsDevice(member.Members(), third.Identity().DeviceID()) {
		t.Fatal("the member does not list the third device")
	}
}

// joinViaMember runs the join of the new device of the rig with the member m as the inviter, and returns the group
// of the new device and the request of m. The hook sees the frames of both sides.
func joinViaMember(t *testing.T, rig *joinRig, m *Group, hook joinHook) (*Group, *JoinRequest) {
	t.Helper()
	s := rig.setup()
	s.group = m
	s.opts.Inviter = m.Identity().DeviceID()
	s.opts.DeviceName = "Phone"
	s.newH = hook
	s.adminH = hook
	joining, accepting := rig.run(s)
	r := awaitRequest(t, accepting)
	approve := async(func() error { return r.Approve(rig.ctx, Approval{NumberConfirmed: true, OwnDevice: true}) })
	no := within(t, joining, networkLimit)
	check(t, no.err)
	check(t, within(t, approve, networkLimit))
	return no.g, r
}

// sessionPair dials the listener from the dialler, and returns the session of each side.
func sessionPair(t *testing.T, dialler *Group, expected DeviceID, listener *Group) (*Session, *Session) {
	t.Helper()
	ctx := t.Context()
	dconn, lconn := pipeConns()
	accepting := async(func() listOutcome {
		s, err := listener.Accept(ctx, lconn)
		return listOutcome{s: s, err: err}
	})
	ds, err := dialler.Dial(ctx, dconn, expected)
	check(t, err)
	out := within(t, accepting, networkLimit)
	check(t, out.err)
	t.Cleanup(func() {
		_ = ds.Close()
		_ = out.s.Close()
	})
	return ds, out.s
}

// pass sends msg from one session and receives it on the other, and fails the test when the bytes differ.
func pass(t *testing.T, from, to *Session, msg []byte) {
	t.Helper()
	got := async(func() []byte {
		b, err := to.Receive()
		if err != nil {
			t.Errorf("Receive: %v", err)
		}
		return b
	})
	check(t, within(t, async(func() error { return from.Send(msg) }), networkLimit))
	if b := within(t, got, networkLimit); !bytes.Equal(b, msg) {
		t.Fatalf("received %q, want %q", b, msg)
	}
}

// refusedWith fails the test unless the call gave the code, either as an error or as a refusal.
func refusedWith(t *testing.T, refusals []Refusal, err error, want Code) {
	t.Helper()
	if err != nil {
		checkCode(t, err, want)
		return
	}
	for _, r := range refusals {
		if r.Code == want {
			return
		}
	}
	t.Fatalf("refusals %v, want %s", refusals, want)
}

// mustRaw returns the value of the name in the store, and fails the test when the store has none.
func mustRaw(t *testing.T, st *memoryStore, name Name) []byte {
	t.Helper()
	v := st.raw(name)
	if v == nil {
		t.Fatalf("the store has no %v", name)
	}
	return v
}

// additionOf returns the stored addition of the device in the state in force of g, as a signed object.
func additionOf(t *testing.T, g *Group, id DeviceID) SignedObject {
	t.Helper()
	for _, c := range stateInForce(g).changes {
		if c.kind == ObjectAddition && c.addition != nil && c.addition.entry.id == id {
			return SignedObject{Kind: ObjectAddition, Bytes: bytes.Clone(c.raw)}
		}
	}
	t.Fatal("the group holds no addition of the device")
	return SignedObject{}
}

// personOf returns the person of the device id as the group lists it.
func personOf(t *testing.T, g *Group, id DeviceID) []byte {
	t.Helper()
	d, ok := findDevice(g.Members(), id)
	if !ok {
		t.Fatal("the device is not listed")
	}
	return bytes.Clone(d.Person[:])
}

// TestFourDevicesMemberAddsOwnDevice checks C1, C2 and C3.
func TestFourDevicesMemberAddsOwnDevice(t *testing.T) {
	f := newFourDevices(t)
	c := f.rig.c
	n := c.newcomer
	nst := c.store
	mID := f.mID.DeviceID()
	adminBefore := groupSnapshot(c.adminStore)
	baseBefore := f.member.SignedBase()

	ng, _ := joinViaMember(t, f.rig, f.member, nil)

	// C1: the base of the member is the same, and the new device lists itself with the person of the member.
	if !bytes.Equal(baseBefore, f.member.SignedBase()) {
		t.Error("the base in force of the member changed")
	}
	if !listsDevice(ng.Members(), n.DeviceID()) {
		t.Fatal("the new device does not list itself")
	}
	if !bytes.Equal(personOf(t, ng, n.DeviceID()), personOf(t, f.member, mID)) {
		t.Error("the new device is not of the person of the member")
	}
	if _, derr, aerr := exchangeOver(t, f.member, f.thirdID, f.third); derr != nil || aerr != nil {
		t.Fatalf("exchange of the member with the third device: %v, %v", derr, aerr)
	}
	// C2: the third device accepts the new device, of the same person, while the admin is off.
	if !listsDevice(f.third.Members(), n.DeviceID()) {
		t.Fatal("the third device does not list the new device")
	}
	if !bytes.Equal(personOf(t, f.third, n.DeviceID()), personOf(t, f.member, mID)) {
		t.Error("the third device lists the new device for another person than the member's")
	}
	// The new device dials the third device, and then the third device dials the new device.
	ds, rs := sessionPair(t, ng, f.thirdID, f.third)
	pass(t, ds, rs, []byte("from the new device"))
	pass(t, rs, ds, []byte("from the third device"))
	ds, rs = sessionPair(t, f.third, n.DeviceID(), ng)
	pass(t, ds, rs, []byte("dialled by the third device"))
	pass(t, rs, ds, []byte("answered by the new device"))

	// C3: the group key and only the vault keys of the member's person.
	if !bytes.Equal(mustRaw(t, nst, nameOf(KeyGroup, false, 1)), mustRaw(t, f.mStore, nameOf(KeyGroup, false, 1))) {
		t.Error("the new device does not hold the group key of the member")
	}
	if !bytes.Equal(mustRaw(t, nst, Name{Key: KeyVault, Vault: joinVault, KeyNumber: 1}),
		mustRaw(t, f.mStore, Name{Key: KeyVault, Vault: joinVault, KeyNumber: 1})) {
		t.Error("the new device does not hold the vault key of its person")
	}
	if nst.raw(Name{Key: KeyVault, Vault: ownVault, KeyNumber: 1}) != nil {
		t.Error("the new device holds the key of the vault of the admin's person")
	}
	if nst.raw(nameOf(KeyGroupSigning, false, 0)) != nil {
		t.Error("the new device holds the group signing seed")
	}

	// C2: the admin was off: its store does not change before the exchange with the member, and then lists the new device.
	if !sameSnapshot(adminBefore, groupSnapshot(c.adminStore)) {
		t.Error("the admin's store changed by the join of the member's device")
	}
	if _, derr, aerr := exchangeOver(t, f.member, c.adminID, c.admin); derr != nil || aerr != nil {
		t.Fatalf("exchange of the member with the admin: %v, %v", derr, aerr)
	}
	if !listsDevice(c.admin.Members(), n.DeviceID()) {
		t.Error("the admin does not list the new device after the exchange")
	}
}

// TestFourDevicesModifiedAppIsRefused checks C4: the third device refuses three objects that a modified app of the
// member would send, each signed with the member's own record-signing key. The third device keeps its base.
func TestFourDevicesModifiedAppIsRefused(t *testing.T) {
	ctx := t.Context()
	f := newFourDevices(t)
	third := f.third
	mID := f.mID
	n := f.rig.c.newcomer
	key, err := mID.signingKey(ctx, KeyRecordSigning)
	check(t, err)
	group := [identifierLength]byte(f.member.ID())
	thirdPerson := personOf(t, third, f.thirdID)
	memberPerson := personOf(t, third, mID.DeviceID())
	before := third.SignedBase()

	// (a) An addition of the new device with the person of the third device.
	body := additionBody{group: group, signer: mID.DeviceID(), entry: entryFromOpening(n.DeviceID(), phoneOpening(n), thirdPerson)}
	enc, err := body.encode()
	check(t, err)
	signed, err := signObject(key, labelSignAddition, enc)
	check(t, err)
	forged := []SignedObject{{Kind: ObjectAddition, Bytes: signed}}

	refusals, err := third.Apply(ctx, forged)
	refusedWith(t, refusals, err, OtherPerson)
	if listsDevice(third.Members(), n.DeviceID()) {
		t.Error("the third device lists the device of another person")
	}

	// The same through a session: the member's list holds a second such addition, for the person of the admin,
	// and keeps it aside. The third device receives it, refuses it and does not list the new device.
	body.entry = entryFromOpening(n.DeviceID(), phoneOpening(n), personOf(t, third, f.rig.c.adminID))
	sessionEnc, err := body.encode()
	check(t, err)
	sessionSigned, err := signObject(key, labelSignAddition, sessionEnc)
	check(t, err)
	refusals, err = f.member.Apply(ctx, []SignedObject{{Kind: ObjectAddition, Bytes: sessionSigned}})
	refusedWith(t, refusals, err, OtherPerson)
	if _, derr, aerr := exchangeOver(t, f.member, f.thirdID, third); derr != nil || aerr != nil {
		t.Fatalf("exchange of the member with the third device: %v, %v", derr, aerr)
	}
	received := false
	for o, code := range stateInForce(third).codes {
		received = received || code == OtherPerson && bytes.Equal(o.raw, sessionSigned)
	}
	if !received {
		t.Error("the third device did not receive and refuse the addition from the member")
	}
	if listsDevice(third.Members(), n.DeviceID()) {
		t.Error("the third device lists the device of another person after a session with the member")
	}

	// (b) A base that gives the member's person a vault, signed with the record-signing key of the member.
	old := *stateInForce(third).base.base
	nb := old
	nb.head.version++
	nb.vaults = slices.Clone(old.vaults)
	for i := range nb.vaults {
		if bytes.Equal(nb.vaults[i].id, ownVault[:]) {
			access := append(slices.Clone(nb.vaults[i].access), vaultAccess{person: memberPerson, role: RoleEditor})
			slices.SortFunc(access, func(a, b vaultAccess) int { return bytes.Compare(a.person, b.person) })
			nb.vaults[i].access = access
		}
	}
	baseBody, err := nb.encode()
	check(t, err)
	signedBase, err := signObject(key, labelSignBase, baseBody)
	check(t, err)
	refusals, err = third.Apply(ctx, []SignedObject{{Kind: ObjectBase, Bytes: signedBase}})
	refusedWith(t, refusals, err, BadSignature)
	if !bytes.Equal(before, third.SignedBase()) {
		t.Fatal("the third device replaced its base with a base the member signed")
	}

	// (c) An addition with one byte after the device entry, signed as the member would sign it.
	extra, err := signObject(key, labelSignAddition, append(slices.Clone(enc), 0))
	check(t, err)
	refusals, err = third.Apply(ctx, []SignedObject{{Kind: ObjectAddition, Bytes: extra}})
	refusedWith(t, refusals, err, MalformedObject)
}

// TestFourDevicesRemovedMember checks C5 in two orders of events.
func TestFourDevicesRemovedMember(t *testing.T) {
	t.Run("member admits before learning of removal", func(t *testing.T) {
		ctx := t.Context()
		f := newFourDevices(t)
		c := f.rig.c
		n := c.newcomer

		// The admin removes M, and the third device learns it. M has not learned of its removal.
		check(t, c.admin.RemoveDevice(ctx, f.mID.DeviceID(), 0))
		if _, derr, aerr := exchangeOver(t, f.third, c.adminID, c.admin); derr != nil || aerr != nil {
			t.Fatalf("exchange of the third device with the admin: %v, %v", derr, aerr)
		}
		if listsDevice(f.third.Members(), f.mID.DeviceID()) {
			t.Fatal("the third device still lists the removed member")
		}

		ng, _ := joinViaMember(t, f.rig, f.member, nil)
		if !listsDevice(ng.Members(), n.DeviceID()) {
			t.Fatal("the new device does not list itself")
		}

		refusals, err := f.third.Apply(ctx, []SignedObject{additionOf(t, f.member, n.DeviceID())})
		refusedWith(t, refusals, err, AdditionByRemovedDevice)
		if listsDevice(f.third.Members(), n.DeviceID()) {
			t.Error("the third device lists the device that a removed member added")
		}
		_, derr, aerr := exchangeOver(t, ng, f.thirdID, f.third)
		checkCode(t, derr, CodeHandshakeFailed)
		checkCode(t, aerr, CodeWrongDeviceKey)
		_, derr, aerr = exchangeOver(t, ng, c.adminID, c.admin)
		checkCode(t, derr, CodeHandshakeFailed)
		checkCode(t, aerr, CodeWrongDeviceKey)
	})

	t.Run("third device learns the new device before the removal", func(t *testing.T) {
		ctx := t.Context()
		f := newFourDevices(t)
		c := f.rig.c
		n := c.newcomer

		ng, _ := joinViaMember(t, f.rig, f.member, nil)
		if _, derr, aerr := exchangeOver(t, f.member, f.thirdID, f.third); derr != nil || aerr != nil {
			t.Fatalf("exchange of the member with the third device: %v, %v", derr, aerr)
		}
		if !listsDevice(f.third.Members(), n.DeviceID()) {
			t.Fatal("the third device does not list the new device before the removal")
		}

		check(t, c.admin.RemoveDevice(ctx, f.mID.DeviceID(), 0))
		if _, derr, aerr := exchangeOver(t, f.third, c.adminID, c.admin); derr != nil || aerr != nil {
			t.Fatalf("exchange of the third device with the admin: %v, %v", derr, aerr)
		}
		if listsDevice(f.third.Members(), f.mID.DeviceID()) {
			t.Fatal("the third device still lists the removed member")
		}
		if listsDevice(f.third.Members(), n.DeviceID()) {
			t.Error("the third device still lists the device that the removed member added")
		}
		_, derr, aerr := exchangeOver(t, ng, f.thirdID, f.third)
		checkCode(t, derr, CodeHandshakeFailed)
		checkCode(t, aerr, CodeWrongDeviceKey)
	})
}

// TestFourDevicesNoPrivateKeySent checks C6: the private values of the member do not appear in a frame of the join,
// the sealed keys open to the keys of the member's person, and the new device holds none of the private values.
func TestFourDevicesNoPrivateKeySent(t *testing.T) {
	ctx := t.Context()
	f := newFourDevices(t)
	c := f.rig.c
	n := c.newcomer
	nst := c.store
	mID := f.mID

	// The private values of the member, and the shared values that a frame must not carry in plaintext.
	var private, shared [][]byte
	for _, k := range []Key{KeyTransport, KeyRecordSigning, KeyReceiving1, KeyReceiving2, KeyNetwork} {
		private = append(private, mustRaw(t, f.mStore, nameOf(k, false, 0)))
	}
	shared = append(shared,
		mustRaw(t, f.mStore, nameOf(KeyGroup, false, 1)),
		mustRaw(t, f.mStore, Name{Key: KeyVault, Vault: joinVault, KeyNumber: 1}))

	log := &frameLog{}
	ng, r := joinViaMember(t, f.rig, f.member, log.hook)
	if !listsDevice(ng.Members(), n.DeviceID()) {
		t.Fatal("the new device does not list itself")
	}

	frames := log.all()
	if len(frames) == 0 {
		t.Fatal("the hooks saw no frame")
	}
	for _, fr := range frames {
		for _, s := range append(slices.Clone(private), shared...) {
			if bytes.Contains(fr.payload, s) {
				t.Fatalf("a frame of kind %v (sent %v) holds a private or shared key of the member in plaintext", fr.kind, fr.sent)
			}
		}
	}

	// The sealed keys of the join, as the member sent them, open with the code and the exporter of the join.
	asm := &listAssembler{join: true}
	for _, fr := range frames {
		if !fr.sent || fr.kind != frameJoinPackage || asm.sealedSeen {
			continue
		}
		check(t, asm.part(fr.payload))
	}
	if !asm.sealedSeen {
		t.Fatal("the member sent no sealed keys")
	}
	keys, err := openJoinKeys(f.rig.code, r.j.exporter, asm.sealed)
	check(t, err)
	if len(keys) != 3 {
		t.Fatalf("%d key messages, want 3: session part, group key and the vault key of the person", len(keys))
	}
	mPublic := mID.PublicKey(KeyRecordSigning)
	gid := [identifierLength]byte(f.member.ID())
	for _, signed := range keys {
		check(t, verifySignature(mPublic, labelSignKey, signed[:keyMessageBodyLength], signed[keyMessageBodyLength:]))
	}
	seedFor := map[keyKind]Key{keyKindSessionPart: KeyReceiving1, keyKindGroup: KeyReceiving2, keyKindVault: KeyReceiving2}
	want := map[keyKind][]byte{
		keyKindSessionPart: mustRaw(t, f.mStore, Name{Key: KeySessionPart, KeyNumber: 1}),
		keyKindGroup:       shared[0],
		keyKindVault:       shared[1],
	}
	seen := map[keyKind]bool{}
	for _, signed := range keys {
		m, err := checkKeyMessage(signed, gid, gid, keySigner{kind: signerKindRecord, device: mID.DeviceID(), public: mPublic}, n.DeviceID(), 1)
		check(t, err)
		if m.recipient != n.DeviceID() {
			t.Fatal("a key message is for another device")
		}
		seed, err := n.receivingSeed(ctx, seedFor[m.kind])
		check(t, err)
		got, err := openKeyMessage(seed, m)
		check(t, err)
		if m.kind == keyKindVault && !bytes.Equal(m.vault[:], joinVault[:]) {
			t.Error("a vault key of another vault was sent")
		}
		if !bytes.Equal(got, want[m.kind]) {
			t.Errorf("the key of kind %d differs from the key of the member", m.kind)
		}
		seen[m.kind] = true
	}
	if len(seen) != 3 {
		t.Errorf("the kinds of key sent are %v, want the session part, the group key and the vault key", seen)
	}

	// The new device holds none of the private values of the member, and its public keys differ from theirs.
	for _, v := range nst.items {
		for _, s := range private {
			if bytes.Equal(v, s) {
				t.Error("the new device's store holds a private value of the member")
			}
		}
	}
	for _, k := range []Key{KeyTransport, KeyRecordSigning, KeyReceiving1, KeyReceiving2, KeyNetwork} {
		if bytes.Equal(n.PublicKey(k), mID.PublicKey(k)) {
			t.Errorf("the new device has the public key %v of the member", k)
		}
	}
	if nst.raw(nameOf(KeyGroupSigning, false, 0)) != nil {
		t.Error("the new device holds the group signing seed")
	}
}
