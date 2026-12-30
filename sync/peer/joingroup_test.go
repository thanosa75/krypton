package peer

// The tests of joingroup.go and of the join checks of group.go. Each test names the obligation of the
// header of joingroup.go that it pins (J-1 to J-14). The fixtures are a real group of the scenario, made
// by createGroup, and a new device whose keys come from memberSeeds, so nothing here reaches the network.

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// joinVault is the shared vault that the join tests add to the base of the admin. Its key is pattern(0x5a).
var joinVault = VaultID{0x5a, 0x01}

// joinCase is the admin's group with its store, and a new device with its own store that asks to join.
type joinCase struct {
	admin      *Group
	adminStore *memoryStore
	adminID    DeviceID
	newcomer   *Identity
	store      *memoryStore
	opening    *joinOpening
}

// freshNewcomer returns an identity with the keys of memberSeeds(seed) and its own store. Its key number is 0,
// so that the keys of the group, which the join writes under the key number of the base, do not collide with it.
func freshNewcomer(t *testing.T, seed byte) (*Identity, *memoryStore) {
	t.Helper()
	st := newMemoryStore()
	id, err := create(t.Context(), st, 0, memberSeeds(seed))
	check(t, err)
	return id, st
}

// openingOf returns the join opening of an identity: its name and its public keys.
func openingOf(id *Identity) *joinOpening {
	return &joinOpening{
		name:          "Laptop 2",
		transport:     id.PublicKey(KeyTransport),
		recordSigning: id.PublicKey(KeyRecordSigning),
		receiving1:    id.PublicKey(KeyReceiving1),
		receiving2:    id.PublicKey(KeyReceiving2),
	}
}

// newJoinCase returns the scenario group of the admin and the new device of memberSeeds(0x31).
func newJoinCase(t *testing.T) *joinCase {
	t.Helper()
	adminStore := newMemoryStore()
	admin := newScenarioGroup(t, adminStore)
	id, st := freshNewcomer(t, 0x31)
	return &joinCase{
		admin:      admin,
		adminStore: adminStore,
		adminID:    admin.Identity().DeviceID(),
		newcomer:   id,
		store:      st,
		opening:    openingOf(id),
	}
}

// okApproval is an approval with a valid name, the number confirmed, and the vaults given.
func okApproval(vaults ...VaultGrant) Approval {
	return Approval{NumberConfirmed: true, PersonName: "Person two", Vaults: vaults}
}

// approve makes the approval of the device with the opening, and fails the test on any error.
func (c *joinCase) approve(t *testing.T, opening *joinOpening, a Approval) *joinPackage {
	t.Helper()
	pkg, err := c.admin.addNewPerson(t.Context(), opening, a)
	check(t, err)
	return pkg
}

// joinedGroup stores the package on the new device, and fails the test on any error.
func (c *joinCase) joinedGroup(t *testing.T, pkg *joinPackage) (*Group, []byte) {
	t.Helper()
	g, conf, err := storeJoined(t.Context(), c.newcomer, c.admin.ID(), c.adminID, pkg)
	check(t, err)
	return g, conf
}

// addSharedVault gives the admin's base a vault, in a new version of the base that the admin's person may
// edit, and stores the key of the vault. The key is pattern(0x5a).
func (c *joinCase) addSharedVault(t *testing.T, vault VaultID) {
	t.Helper()
	old := *stateInForce(c.admin).base.base
	nb := old
	nb.head.version++
	nb.vaults = append(slices.Clone(old.vaults), sharedVault{
		id:        bytes.Clone(vault[:]),
		keyNumber: old.head.keyNumber,
		access:    []vaultAccess{{person: bytes.Clone(old.people[0].id), role: RoleEditor}},
	})
	body, err := nb.encode()
	check(t, err)
	signed := signScenario(t, labelSignBase, body)
	// The old base is refused as older once the new one is in force, so the refusals are not checked here.
	_, err = c.admin.Apply(t.Context(), []SignedObject{{Kind: ObjectBase, Bytes: signed}})
	check(t, err)
	if !bytes.Equal(c.admin.SignedBase(), signed) {
		t.Fatal("the base with the vault is not the base in force")
	}
	name := Name{Key: KeyVault, Vault: vault, KeyNumber: old.head.keyNumber}
	c.adminStore.set(name, pattern(0x5a, secretLength))
	c.adminStore.avail[name] = OnlyOpen
}

// sealedFor returns a key message of the admin for the recipient, sealed to the receiving key of the given kind
// of the identity, and signed with the group signing key of the scenario, as the admin signs it.
func (c *joinCase) sealedFor(t *testing.T, id *Identity, kind keyKind, vault VaultID, key []byte, recipient DeviceID, receiving Key) []byte {
	t.Helper()
	gid := [identifierLength]byte(c.admin.ID())
	m := keyMessage{
		group:      gid,
		link:       gid,
		kind:       kind,
		vault:      vault,
		keyNumber:  1,
		recipient:  recipient,
		signerKind: signerKindGroup,
		signer:     c.adminID,
	}
	raw, err := sealKeyMessage(fixturePrivateKey(t, pattern(0x0b, seedLength)), m, id.PublicKey(receiving), key)
	check(t, err)
	return raw
}

// clonePackage returns a copy of the package that a test can change.
func clonePackage(p *joinPackage) *joinPackage {
	q := &joinPackage{}
	for _, o := range p.objects {
		q.objects = append(q.objects, SignedObject{Kind: o.Kind, Bytes: bytes.Clone(o.Bytes)})
	}
	for _, k := range p.keys {
		q.keys = append(q.keys, bytes.Clone(k))
	}
	return q
}

// requireUnchanged fails the test when the store holds other items than before.
func requireUnchanged(t *testing.T, st *memoryStore, before map[Name][]byte) {
	t.Helper()
	if !sameSnapshot(before, groupSnapshot(st)) {
		t.Error("the store changed")
	}
}

// J-1: only the admin of the link adds a person, completes a join or removes a device that has not
// completed. The check comes first, so a device that is not the admin gets NotAdmin before anything is read.
func TestJ1OnlyAdminChanges(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	member, conf := c.joinedGroup(t, pkg)
	before := groupSnapshot(c.store)
	puts, replaces := c.store.puts, c.store.replaces

	_, err := member.addNewPerson(ctx, c.opening, okApproval())
	checkCode(t, err, NotAdmin)
	// An invalid approval still gets NotAdmin, because the admin check comes before the approval.
	_, err = member.addNewPerson(ctx, c.opening, Approval{})
	checkCode(t, err, NotAdmin)
	checkCode(t, member.completeJoin(ctx, c.adminID, conf), NotAdmin)
	checkCode(t, member.RemoveNotCompleted(ctx, c.newcomer.DeviceID()), NotAdmin)
	if got := member.NotCompleted(); got != nil {
		t.Errorf("NotCompleted of a device that is not the admin = %v, want nil", got)
	}
	requireUnchanged(t, c.store, before)
	if c.store.puts != puts || c.store.replaces != replaces {
		t.Errorf("the refused calls wrote: puts %d to %d, replaces %d to %d", puts, c.store.puts, replaces, c.store.replaces)
	}
}

// J-2: a new person is added only when the approval says that the admin has confirmed the number.
func TestJ2NumberMustBeConfirmed(t *testing.T) {
	c := newJoinCase(t)
	before := groupSnapshot(c.adminStore)
	_, err := c.admin.addNewPerson(t.Context(), c.opening, Approval{PersonName: "Person two"})
	checkCode(t, err, CodeInvalidArgument)
	if !errors.Is(err, errNumberNotConfirmed) {
		t.Errorf("error %v, want %v", err, errNumberNotConfirmed)
	}
	requireUnchanged(t, c.adminStore, before)
}

// J-3: an approval names a person with a name of 1 to 200 bytes, gives each vault once and only as reader or
// editor, names a vault of the base, and names a device that is neither listed nor removed. A group at its
// limit of devices is refused with LimitExceeded.
func TestJ3ApprovalIsChecked(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	c.addSharedVault(t, joinVault)
	grant := VaultGrant{Vault: joinVault, Role: RoleReader}
	adminOpening := &joinOpening{
		name:          "Duplicate",
		transport:     c.admin.Identity().PublicKey(KeyTransport),
		recordSigning: c.opening.recordSigning,
		receiving1:    c.opening.receiving1,
		receiving2:    c.opening.receiving2,
	}
	tests := []struct {
		name     string
		opening  *joinOpening
		approval Approval
		want     error
	}{
		{name: "empty name", opening: c.opening, approval: Approval{NumberConfirmed: true}, want: errEmptyName},
		{name: "name longer than the limit", opening: c.opening, approval: Approval{NumberConfirmed: true, PersonName: strings.Repeat("n", maxPersonName+1)}},
		{name: "vault granted twice", opening: c.opening, approval: okApproval(grant, grant), want: errGrantDuplicate},
		{name: "role neither reader nor editor", opening: c.opening, approval: okApproval(VaultGrant{Vault: joinVault, Role: Role(0)})},
		{name: "vault not in the base", opening: c.opening, approval: okApproval(VaultGrant{Vault: VaultID{0x77}, Role: RoleReader}), want: errVaultNotInBase},
		{name: "device already listed", opening: adminOpening, approval: okApproval(), want: errDeviceListed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := groupSnapshot(c.adminStore)
			_, err := c.admin.addNewPerson(ctx, tc.opening, tc.approval)
			if err == nil {
				t.Fatal("the approval is accepted")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			requireUnchanged(t, c.adminStore, before)
		})
	}

	// A group at its limit of devices refuses a new device (LimitExceeded). The state is copied with a full list.
	full := *stateInForce(c.admin)
	full.list = &MemberList{Devices: make([]Device, maxDevices)}
	checkCode(t, checkApprovalLocked(&full, c.newcomer.DeviceID(), okApproval()), LimitExceeded)

	// A device that was removed cannot be added again.
	pkg := c.approve(t, c.opening, okApproval(grant))
	if len(pkg.keys) != 3 {
		t.Fatalf("the package has %d key messages, want 3", len(pkg.keys))
	}
	check(t, c.admin.RemoveNotCompleted(ctx, c.newcomer.DeviceID()))
	_, err := c.admin.addNewPerson(ctx, c.opening, okApproval())
	if !errors.Is(err, errJoinRemoved) {
		t.Errorf("a removed device was added again: %v", err)
	}
}

// J-4: the next base has the next version and the new person and device, keeps every other entry of the list
// in force, and is the base in force after the merge. The package carries that base.
func TestJ4NextBaseHoldsTheNewDevice(t *testing.T) {
	c := newJoinCase(t)
	before, err := parseObject(ObjectBase, c.admin.SignedBase())
	check(t, err)
	pkg := c.approve(t, c.opening, okApproval())

	after, err := parseObject(ObjectBase, c.admin.SignedBase())
	check(t, err)
	if after.base.head.version != before.base.head.version+1 {
		t.Errorf("version %d, want %d", after.base.head.version, before.base.head.version+1)
	}
	if !bytes.Equal(pkg.objects[1].Bytes, c.admin.SignedBase()) {
		t.Error("the package does not carry the base in force")
	}
	m := c.admin.Members()
	if len(m.Devices) != 2 || len(m.People) != 2 {
		t.Fatalf("the list has %d devices and %d people, want 2 and 2", len(m.Devices), len(m.People))
	}
	if d, ok := findDevice(m, c.adminID); !ok || d.Name != "Laptop" {
		t.Errorf("the device of the admin is %+v (listed %v), want Laptop", d, ok)
	}
	d, ok := findDevice(m, c.newcomer.DeviceID())
	if !ok || d.Name != "Laptop 2" {
		t.Fatalf("the new device is %+v (listed %v), want Laptop 2", d, ok)
	}
	for _, p := range m.People {
		if p.ID == d.Person && p.Name != "Person two" {
			t.Errorf("the person of the new device is named %q, want Person two", p.Name)
		}
	}
}

// J-5: each key message goes to the new device and is signed by the admin. The session part and the group key
// come first, then one key for each granted vault. A vault key is sent only for a vault the person may use.
func TestJ5KeyMessagesGoOnlyToTheNewDevice(t *testing.T) {
	c := newJoinCase(t)
	c.addSharedVault(t, joinVault)
	pkg := c.approve(t, c.opening, okApproval(VaultGrant{Vault: joinVault, Role: RoleEditor}))
	wantKinds := []keyKind{keyKindSessionPart, keyKindGroup, keyKindVault}
	if len(pkg.keys) != len(wantKinds) {
		t.Fatalf("the package has %d key messages, want %d", len(pkg.keys), len(wantKinds))
	}
	for i, raw := range pkg.keys {
		m, err := parseKeyMessage(raw[:keyMessageBodyLength])
		check(t, err)
		if m.kind != wantKinds[i] {
			t.Errorf("key message %d has kind %d, want %d", i, m.kind, wantKinds[i])
		}
		if m.recipient != c.newcomer.DeviceID() {
			t.Errorf("key message %d is for another device", i)
		}
	}

	// A vault that the approval does not name gets no key message.
	other := newJoinCase(t)
	other.addSharedVault(t, joinVault)
	pkg = other.approve(t, other.opening, okApproval())
	if len(pkg.keys) != 2 {
		t.Errorf("without a vault the package has %d key messages, want 2", len(pkg.keys))
	}
}

// J-6: the base, the changes and the key messages are written in one Replace. A failed write leaves the list in
// memory and the store as they were, and the admin can make the approval again once the store works.
func TestJ6FailedReplaceChangesNothing(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	before := groupSnapshot(c.adminStore)
	baseBefore := c.admin.SignedBase()

	c.adminStore.replErr = errors.New("disk full")
	_, err := c.admin.addNewPerson(ctx, c.opening, okApproval())
	checkCode(t, err, CodeStoreFailed)
	requireUnchanged(t, c.adminStore, before)
	if !bytes.Equal(baseBefore, c.admin.SignedBase()) {
		t.Error("the base in force changed after the failed write")
	}
	if n := len(c.admin.Members().Devices); n != 1 {
		t.Errorf("the list has %d devices after the failed write, want 1", n)
	}

	c.adminStore.replErr = nil
	c.approve(t, c.opening, okApproval())
	if n := len(c.admin.Members().Devices); n != 2 {
		t.Errorf("the list has %d devices after the retry, want 2", n)
	}
}

// J-7: the key messages that the admin keeps are those of the devices that have not completed the join. They
// are dropped when the device completes the join.
func TestJ7KeyMessagesKeptOnlyWhileNotCompleted(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	c.addSharedVault(t, joinVault)
	pkg := c.approve(t, c.opening, okApproval(VaultGrant{Vault: joinVault, Role: RoleEditor}))

	msgs, err := decodeKeyMessages(c.adminStore.raw(keyMessagesName))
	check(t, err)
	if len(msgs) != 3 {
		t.Fatalf("the admin keeps %d key messages, want 3", len(msgs))
	}
	for _, m := range msgs {
		if m.recipient != c.newcomer.DeviceID() {
			t.Error("the admin keeps a key message for another device")
		}
	}

	_, conf := c.joinedGroup(t, pkg)
	check(t, c.admin.completeJoin(ctx, c.newcomer.DeviceID(), conf))
	msgs, err = decodeKeyMessages(c.adminStore.raw(keyMessagesName))
	check(t, err)
	if len(msgs) != 0 {
		t.Errorf("the admin keeps %d key messages after the join is complete, want 0", len(msgs))
	}
}

// J-8: LoadGroup takes a device that holds no group signing seed when the device is listed in the base in force.
// This is what lets a joined device load its group.
func TestJ8JoinedDeviceLoadsWhenListed(t *testing.T) {
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	c.joinedGroup(t, pkg)
	if seed := c.store.raw(nameOf(KeyGroupSigning, false, 0)); seed != nil {
		t.Fatal("the joined device holds a group signing seed")
	}
	g, err := LoadGroup(t.Context(), c.store)
	check(t, err)
	if _, ok := findDevice(g.Members(), c.newcomer.DeviceID()); !ok {
		t.Error("the loaded group does not list the joined device")
	}
	if g.Identity().DeviceID() != c.newcomer.DeviceID() {
		t.Error("the loaded group has another identity")
	}
}

// J-9: LoadGroup takes an absent group signing seed only on a device that is not the admin. On the admin the
// absent seed is CodeKeyMissing.
func TestJ9AbsentSeedOnlyForNonAdmin(t *testing.T) {
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	c.joinedGroup(t, pkg)
	if _, err := LoadGroup(t.Context(), c.store); err != nil {
		t.Errorf("the joined device without a seed does not load: %v", err)
	}

	c.adminStore.remove(nameOf(KeyGroupSigning, false, 0))
	_, err := LoadGroup(t.Context(), c.adminStore)
	checkCode(t, err, CodeKeyMissing)
}

// J-10: storeJoined checks the package before anything is written. Each change below is refused, and the store of
// the new device keeps no new item.
func TestJ10StoreJoinedChecksThePackage(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())

	// The unchanged package is accepted, so each refusal below comes from its change.
	valid, st := freshNewcomer(t, 0x31)
	if _, _, err := storeJoined(ctx, valid, c.admin.ID(), c.adminID, clonePackage(pkg)); err != nil {
		t.Fatalf("the valid package is refused: %v", err)
	}
	if _, err := LoadGroup(ctx, st); err != nil {
		t.Fatalf("the stored group does not load: %v", err)
	}

	type badJoin struct {
		name    string
		seed    byte // the seed of the device that stores the package
		inviter bool // the package names a device that is not the admin
		change  func(t *testing.T, p *joinPackage, id *Identity)
		code    Code
	}
	foreignLink, _ := forgeLink(t, DeviceID{0x42})
	tests := []badJoin{
		{name: "link of another group", seed: 0x31, change: func(_ *testing.T, p *joinPackage, _ *Identity) {
			p.objects[0].Bytes = foreignLink
		}, code: WrongGroup},
		{name: "inviter is not the admin", seed: 0x31, inviter: true, code: NotAdmin},
		{name: "no base after the link", seed: 0x31, change: func(_ *testing.T, p *joinPackage, _ *Identity) {
			p.objects = p.objects[:1]
		}},
		{name: "base with a changed byte", seed: 0x31, change: func(_ *testing.T, p *joinPackage, _ *Identity) {
			b := p.objects[1].Bytes
			b[len(b)-1] ^= 1
		}},
		{name: "device not listed in the base", seed: 0x41, code: IdentityMismatch},
		{name: "session part that does not match the group key", seed: 0x31, change: func(t *testing.T, p *joinPackage, id *Identity) {
			p.keys[0] = c.sealedFor(t, id, keyKindSessionPart, VaultID{}, pattern(0x78, sessionPartLength), id.DeviceID(), KeyReceiving1)
		}, code: KeyCheckFailed},
		{name: "group key missing", seed: 0x31, change: func(_ *testing.T, p *joinPackage, _ *Identity) {
			p.keys = p.keys[:1]
		}},
		{name: "key message for another device", seed: 0x31, change: func(t *testing.T, p *joinPackage, id *Identity) {
			p.keys[0] = c.sealedFor(t, id, keyKindSessionPart, VaultID{}, pattern(0x78, sessionPartLength), DeviceID{0x12}, KeyReceiving1)
		}},
		{name: "vault key for a vault the person may not use", seed: 0x31, change: func(t *testing.T, p *joinPackage, id *Identity) {
			p.keys = append(p.keys, c.sealedFor(t, id, keyKindVault, VaultID{0x66}, pattern(0x67, secretLength), id.DeviceID(), KeyReceiving2))
		}, code: NoAccess},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, st := freshNewcomer(t, tc.seed)
			p := clonePackage(pkg)
			if tc.change != nil {
				tc.change(t, p, id)
			}
			inviter := c.adminID
			if tc.inviter {
				inviter = id.DeviceID()
			}
			before := groupSnapshot(st)
			puts := st.puts
			g, conf, err := storeJoined(ctx, id, c.admin.ID(), inviter, p)
			if err == nil {
				t.Fatalf("the package is accepted: group %v, confirmation %d bytes", g, len(conf))
			}
			if tc.code != "" {
				checkCode(t, err, tc.code)
			}
			requireUnchanged(t, st, before)
			if st.puts != puts {
				t.Errorf("a refused package made %d calls to Put", st.puts-puts)
			}
		})
	}
}

// J-10 for a granted vault: a package without the key of the vault that the person may use is refused.
func TestJ10GrantedVaultKeyIsRequired(t *testing.T) {
	c := newJoinCase(t)
	c.addSharedVault(t, joinVault)
	pkg := c.approve(t, c.opening, okApproval(VaultGrant{Vault: joinVault, Role: RoleEditor}))
	id, st := freshNewcomer(t, 0x31)
	p := clonePackage(pkg)
	p.keys = p.keys[:2]
	before := groupSnapshot(st)
	_, _, err := storeJoined(t.Context(), id, c.admin.ID(), c.adminID, p)
	checkCode(t, err, KeyCheckFailed)
	if !errors.Is(err, errNoVaultKey) {
		t.Errorf("error %v, want %v", err, errNoVaultKey)
	}
	requireUnchanged(t, st, before)
}

// J-11: storeJoined writes all new items in one Put. A failed Put leaves none of them, and a successful one
// calls Put once and never Replace.
func TestJ11OnePut(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	id, st := freshNewcomer(t, 0x31)

	st.putErr = errors.New("disk full")
	before := groupSnapshot(st)
	_, _, err := storeJoined(ctx, id, c.admin.ID(), c.adminID, clonePackage(pkg))
	checkCode(t, err, CodeStoreFailed)
	requireUnchanged(t, st, before)

	st.putErr = nil
	puts, replaces := st.puts, st.replaces
	_, _, err = storeJoined(ctx, id, c.admin.ID(), c.adminID, clonePackage(pkg))
	check(t, err)
	if st.puts != puts+1 {
		t.Errorf("storeJoined made %d calls to Put, want 1", st.puts-puts)
	}
	if st.replaces != replaces {
		t.Errorf("storeJoined made %d calls to Replace, want 0", st.replaces-replaces)
	}
}

// J-12: completeJoin takes a confirmation only from a device that is listed, and only one that is signed by
// that device's own transport key.
func TestJ12CompleteJoinNeedsListedDeviceAndOwnConfirmation(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	_, conf := c.joinedGroup(t, pkg)

	other, _ := freshNewcomer(t, 0x41)
	checkCode(t, c.admin.completeJoin(ctx, other.DeviceID(), []byte{1}), CodeInvalidArgument)
	if !errors.Is(c.admin.completeJoin(ctx, other.DeviceID(), []byte{1}), errNotListed) {
		t.Error("a device that is not listed was not refused as not listed")
	}
	if !errors.Is(c.admin.completeJoin(ctx, c.adminID, conf), errJoinOwnDevice) {
		t.Error("the admin's own device was not refused")
	}

	// A confirmation signed by the admin's key, not by the device, is refused.
	adminKey, err := c.admin.Identity().signingKey(ctx, KeyTransport)
	check(t, err)
	base, err := parseObject(ObjectBase, c.admin.SignedBase())
	check(t, err)
	forged, err := signObject(adminKey, labelSignConfirmation, encodeConfirmation(confirmationBody{
		group:       [identifierLength]byte(c.admin.ID()),
		device:      c.newcomer.DeviceID(),
		link:        [identifierLength]byte(c.admin.ID()),
		baseVersion: base.base.head.version,
		baseDigest:  base.digest,
		keyNumber:   base.base.head.keyNumber,
	}))
	check(t, err)
	if err := c.admin.completeJoin(ctx, c.newcomer.DeviceID(), forged); err == nil {
		t.Error("a confirmation signed by another key was accepted")
	}
	if got := c.admin.NotCompleted(); len(got) != 1 {
		t.Errorf("after the refused confirmations %d devices are not completed, want 1", len(got))
	}

	check(t, c.admin.completeJoin(ctx, c.newcomer.DeviceID(), conf))
	if got := c.admin.NotCompleted(); len(got) != 0 {
		t.Errorf("after the confirmation %d devices are not completed, want 0", len(got))
	}
}

// J-13: NotCompleted lists the devices, other than the admin, that have no confirmation of the base in force.
// A confirmation of an older base stays after a newer base (M-14).
func TestJ13NotCompletedListsWhoHasNotConfirmed(t *testing.T) {
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	if got := c.admin.NotCompleted(); len(got) != 1 || got[0].ID != c.newcomer.DeviceID() {
		t.Fatalf("NotCompleted = %v, want the new device", got)
	}
	member, conf := c.joinedGroup(t, pkg)
	if got := member.NotCompleted(); got != nil {
		t.Errorf("NotCompleted of a device that is not the admin = %v, want nil", got)
	}
	check(t, c.admin.completeJoin(t.Context(), c.newcomer.DeviceID(), conf))
	if got := c.admin.NotCompleted(); len(got) != 0 {
		t.Fatalf("NotCompleted after the confirmation = %v, want none", got)
	}

	third, _ := freshNewcomer(t, 0x41)
	c.approve(t, openingOf(third), okApproval())
	got := c.admin.NotCompleted()
	if len(got) != 1 || got[0].ID != third.DeviceID() {
		t.Fatalf("NotCompleted after a third device = %v, want only the third device", got)
	}
	d, ok := findDevice(c.admin.Members(), c.newcomer.DeviceID())
	if !ok || d.ConfirmedVersion == 0 {
		t.Errorf("the confirmation of the base 2 was lost after base 3: listed %v, confirmed version %d", ok, d.ConfirmedVersion)
	}
}

// J-14: RemoveNotCompleted removes only a device that NotCompleted lists. The removed device is then refused by
// the standing check, and its person and key messages go with it.
func TestJ14RemovesOnlyNotCompleted(t *testing.T) {
	ctx := t.Context()
	c := newJoinCase(t)
	pkg := c.approve(t, c.opening, okApproval())
	_, conf := c.joinedGroup(t, pkg)
	check(t, c.admin.completeJoin(ctx, c.newcomer.DeviceID(), conf))

	if err := c.admin.RemoveNotCompleted(ctx, c.newcomer.DeviceID()); !errors.Is(err, errNotPending) {
		t.Errorf("removing a completed device gave %v, want %v", err, errNotPending)
	}
	if err := c.admin.RemoveNotCompleted(ctx, c.adminID); !errors.Is(err, errJoinOwnDevice) {
		t.Errorf("removing the admin's own device gave %v, want %v", err, errJoinOwnDevice)
	}

	third, _ := freshNewcomer(t, 0x41)
	c.approve(t, openingOf(third), okApproval())
	check(t, c.admin.RemoveNotCompleted(ctx, third.DeviceID()))

	m := c.admin.Members()
	if _, ok := findDevice(m, third.DeviceID()); ok {
		t.Error("the removed device is still listed")
	}
	if len(m.People) != 2 {
		t.Errorf("the list has %d people, want 2: the removed person must go", len(m.People))
	}
	if got := c.admin.NotCompleted(); len(got) != 0 {
		t.Errorf("NotCompleted after the removal = %v, want none", got)
	}
	listed, removed := c.admin.standing(third.DeviceID())
	if listed || !removed {
		t.Errorf("standing of the removed device: listed %v, removed %v; want false and true", listed, removed)
	}
	if listed, removed := c.admin.standing(c.newcomer.DeviceID()); !listed || removed {
		t.Errorf("standing of the completed device: listed %v, removed %v; want true and false", listed, removed)
	}
	msgs, err := decodeKeyMessages(c.adminStore.raw(keyMessagesName))
	check(t, err)
	for _, msg := range msgs {
		if msg.recipient == third.DeviceID() {
			t.Error("the admin keeps a key message of the removed device")
		}
	}
}
