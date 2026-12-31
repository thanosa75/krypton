package peer

// The tests of owndevice.go and of the own-device approval in joingroup.go (KR-037). Each test names the obligation
// of owndevice.go that it pins (OD-1 to OD-7). The fixtures come from cachedJoinCase and cachedOwnNewcomer, so the
// keys are made once and nothing reaches the network.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
)

// ownVault is the second shared vault of the member tests. The person of the member has no access to it, and the
// admin's person has, so it tells apart a device that gets the keys of its person's vaults from one that gets all.
var ownVault = VaultID{0x5b, 0x01}

// cachedOwnNewcomer is the new device of the own-device tests, made once. Its keys come from the seeds of
// memberSeeds(0x41), except the network key: memberSeeds gives every device the network seed 0x99, so this device
// takes 0x98 and its public keys all differ from those of the member.
var cachedOwnNewcomer = sync.OnceValues(func() (*Identity, error) {
	seeds := io.MultiReader(
		bytes.NewReader(pattern(0x41, seedLength)),
		bytes.NewReader(pattern(0x61, seedLength)),
		bytes.NewReader(pattern(0x81, seedLength)),
		bytes.NewReader(pattern(0xa1, seedLength)),
		bytes.NewReader(pattern(0x98, seedLength)),
	)
	return create(context.Background(), newMemoryStore(), 0, seeds)
})

// ownNewcomer returns a copy of the cached own device and its own store.
func ownNewcomer(t *testing.T) (*Identity, *memoryStore) {
	t.Helper()
	made, err := cachedOwnNewcomer()
	check(t, err)
	st := copyStore(made.store.(*memoryStore))
	return copyIdentity(made, st), st
}

// phoneOpening is the join opening of an own device: its keys, with a name of its own.
func phoneOpening(id *Identity) *joinOpening {
	o := openingOf(id)
	o.name = "Phone"
	return o
}

// entryFromOpening returns the device entry of a device with the id and the person, and the keys of the opening.
func entryFromOpening(dev DeviceID, o *joinOpening, person []byte) deviceEntry {
	return deviceEntry{
		id:            dev,
		person:        bytes.Clone(person),
		name:          o.name,
		transport:     bytes.Clone(o.transport),
		recordSigning: bytes.Clone(o.recordSigning),
		receiving1:    bytes.Clone(o.receiving1),
		receiving2:    bytes.Clone(o.receiving2),
	}
}

// ownAddition returns the addition of the entry, signed with the record-signing key of the signer, as a member
// stores it.
func ownAddition(t *testing.T, signer *Identity, group [identifierLength]byte, entry deviceEntry) []byte {
	t.Helper()
	key, err := signer.signingKey(t.Context(), KeyRecordSigning)
	check(t, err)
	body := additionBody{group: group, signer: signer.DeviceID(), entry: entry}
	encoded, err := body.encode()
	check(t, err)
	signed, err := signObject(key, labelSignAddition, encoded)
	check(t, err)
	return signed
}

// memberCase returns the admin's case and the group of a member. The member is the new device of the join case,
// with the person of that device. The person may use joinVault, and the admin's person may use joinVault and
// ownVault. The member has completed the join.
func memberCase(t *testing.T) (*joinCase, *Group) {
	t.Helper()
	ctx := t.Context()
	c := cachedJoinCase(t)
	c.addSharedVault(t, joinVault, 1)
	c.addSharedVault(t, ownVault, 1)
	pkg := c.approve(t, c.opening, okApproval(VaultGrant{Vault: joinVault, Role: RoleEditor}))
	member, conf := c.joinedGroup(t, pkg)
	check(t, c.admin.completeJoin(ctx, c.newcomer.DeviceID(), conf))
	return c, member
}

// sameVaultAccess reports whether two bases give the same access to every vault, in the same order.
func sameVaultAccess(a, b *baseBody) bool {
	if len(a.vaults) != len(b.vaults) {
		return false
	}
	for i := range a.vaults {
		x, y := a.vaults[i].access, b.vaults[i].access
		if len(x) != len(y) {
			return false
		}
		for j := range x {
			if !bytes.Equal(x[j].person, y[j].person) || x[j].role != y[j].role {
				return false
			}
		}
	}
	return true
}

// OD-1, OD-2, OD-4: a member adds a further device of its own person. The base in force does not change, the list
// takes one Replace and no Put, and the addition is signed by the member. The new device accepts the package and
// holds the group key, the session part and the key of the vault its person may use, but not the other vault's key
// and not the group signing seed. The member then completes the join, and the key messages to the device go.
func TestOD1MemberAddsOwnDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, member := memberCase(t)
	n, nst := ownNewcomer(t)
	baseBefore := member.SignedBase()
	puts, replaces := c.store.puts, c.store.replaces

	pkg, err := member.admit(ctx, phoneOpening(n), Approval{NumberConfirmed: true, OwnDevice: true})
	check(t, err)
	if !bytes.Equal(baseBefore, member.SignedBase()) {
		t.Error("the base in force changed")
	}
	if c.store.puts != puts || c.store.replaces != replaces+1 {
		t.Errorf("the addition made %d calls to Put and %d to Replace, want 0 and 1", c.store.puts-puts, c.store.replaces-replaces)
	}

	m := member.Members()
	mine, ok := findDevice(m, c.newcomer.DeviceID())
	if !ok {
		t.Fatal("the member is not listed")
	}
	added, ok := findDevice(m, n.DeviceID())
	if !ok || !bytes.Equal(added.Person[:], mine.Person[:]) {
		t.Fatalf("the added device is %+v (listed %v), want the person of the member", added, ok)
	}

	found := false
	for _, o := range pkg.objects {
		if o.Kind != ObjectAddition {
			continue
		}
		parsed, err := parseObject(ObjectAddition, o.Bytes)
		check(t, err)
		found = found || (parsed.addition.signer == c.newcomer.DeviceID() && parsed.addition.entry.id == n.DeviceID())
	}
	if !found {
		t.Error("the package holds no addition of the device that the member signed")
	}

	g, conf, err := storeJoined(ctx, n, c.newcomer.DeviceID(), openingOf(c.newcomer), pkg)
	check(t, err)
	if !listsDevice(g.Members(), n.DeviceID()) {
		t.Error("the new device does not list itself")
	}
	for _, name := range []Name{nameOf(KeyGroup, false, 1), nameOf(KeySessionPart, false, 1)} {
		if want := c.store.raw(name); want == nil || !bytes.Equal(nst.raw(name), want) {
			t.Errorf("the new device does not hold the member's %v", name.Key)
		}
	}
	if got := nst.raw(Name{Key: KeyVault, Vault: joinVault, KeyNumber: 1}); !bytes.Equal(got, pattern(0x5a, secretLength)) {
		t.Error("the new device does not hold the key of the vault its person may use")
	}
	if nst.raw(Name{Key: KeyVault, Vault: ownVault, KeyNumber: 1}) != nil {
		t.Error("the new device holds the key of a vault its person may not use")
	}
	if nst.raw(nameOf(KeyGroupSigning, false, 0)) != nil {
		t.Error("the new device holds the group signing seed")
	}
	_, err = LoadGroup(ctx, nst)
	check(t, err)

	// OD-2: the member keeps the addition, signed by itself, and the new device has key pairs of its own.
	stored := slices.ContainsFunc(stateInForce(member).changes, func(o *signedObject) bool {
		return o.kind == ObjectAddition && o.addition.signer == c.newcomer.DeviceID() && o.addition.entry.id == n.DeviceID()
	})
	if !stored {
		t.Error("the member does not keep its addition of the device")
	}
	for _, k := range identityKeys {
		if bytes.Equal(n.PublicKey(k), c.newcomer.PublicKey(k)) {
			t.Errorf("the new device has the public %v of the member", k)
		}
	}

	// OD-4: the member completes the join, and the key messages to the new device are dropped.
	check(t, member.completeJoin(ctx, n.DeviceID(), conf))
	msgs, err := decodeKeyMessages(c.store.raw(keyMessagesName))
	check(t, err)
	for _, msg := range msgs {
		if msg.recipient == n.DeviceID() {
			t.Error("the member keeps a key message of the completed device")
		}
	}
}

// OD-3: a refused own-device approval writes nothing, and the list of the member keeps its devices. Each case
// below is refused for the reason in its name, with the code that that reason has.
func TestOD2MemberRefusals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, member := memberCase(t)
	n, _ := ownNewcomer(t)
	nOpening := phoneOpening(n)
	grant := VaultGrant{Vault: joinVault, Role: RoleReader}
	vaultName := Name{Key: KeyVault, Vault: joinVault, KeyNumber: 1}

	tests := []struct {
		name     string
		opening  *joinOpening
		approval Approval
		setup    func() (restore func()) // changes the store before the call, or nil
		code     Code                    // empty when the code is not checked
		want     error
		replaces int // Replace calls that the case makes: the store counts a failing one too
	}{
		{name: "number not confirmed", opening: nOpening, approval: Approval{OwnDevice: true}, code: CodeInvalidArgument, want: errNumberNotConfirmed},
		{name: "own device names a person", opening: nOpening, approval: Approval{NumberConfirmed: true, OwnDevice: true, PersonName: "Other"}, code: CodeInvalidArgument, want: errOwnDeviceGrants},
		{name: "own device grants a vault", opening: nOpening, approval: Approval{NumberConfirmed: true, OwnDevice: true, Vaults: []VaultGrant{grant}}, code: CodeInvalidArgument, want: errOwnDeviceGrants},
		{name: "new person by a member", opening: nOpening, approval: okApproval(), code: NotAdmin, want: errNotAdmin},
		{name: "device already listed", opening: openingOf(c.newcomer), approval: Approval{NumberConfirmed: true, OwnDevice: true}, want: errDeviceListed},
		{name: "store locked", opening: nOpening, approval: Approval{NumberConfirmed: true, OwnDevice: true}, code: CodeLocked,
			setup: func() func() {
				c.store.lock()
				return c.store.unlock
			}},
		{name: "vault key absent", opening: nOpening, approval: Approval{NumberConfirmed: true, OwnDevice: true}, code: CodeKeyMissing,
			setup: func() func() {
				saved := c.store.raw(vaultName)
				c.store.remove(vaultName)
				return func() { c.store.set(vaultName, saved) }
			}},
		{name: "write fails", opening: nOpening, approval: Approval{NumberConfirmed: true, OwnDevice: true}, code: CodeStoreFailed, replaces: 1,
			setup: func() func() {
				c.store.replErr = errors.New("disk full")
				return func() { c.store.replErr = nil }
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			restore := func() {}
			if tc.setup != nil {
				restore = tc.setup()
			}
			defer restore()
			puts, replaces := c.store.puts, c.store.replaces
			devices := len(member.Members().Devices)

			_, err := member.admit(ctx, tc.opening, tc.approval)
			if err == nil {
				t.Fatal("the approval is accepted")
			}
			if tc.code != "" {
				checkCode(t, err, tc.code)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error %v, want %v", err, tc.want)
			}
			if c.store.puts != puts || c.store.replaces-replaces != tc.replaces {
				t.Errorf("the refused approval made %d calls to Put and %d to Replace, want 0 and %d",
					c.store.puts-puts, c.store.replaces-replaces, tc.replaces)
			}
			if got := len(member.Members().Devices); got != devices {
				t.Errorf("the list has %d devices after the refusal, want %d", got, devices)
			}
		})
	}
}

// OD-1: a device that came by an addition, and a member that the admin removed, may not add a device. Both are
// refused before anything is read or written.
func TestOD3InviterMustBeListedAndNotRemoved(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, member := memberCase(t)
	n, _ := ownNewcomer(t)
	nOpening := phoneOpening(n)
	pkg, err := member.admit(ctx, nOpening, Approval{NumberConfirmed: true, OwnDevice: true})
	check(t, err)
	joined, _, err := storeJoined(ctx, n, c.newcomer.DeviceID(), openingOf(c.newcomer), pkg)
	check(t, err)

	// The device was added by a member, so the base in force does not list it.
	_, err = joined.admit(ctx, c.adminOpening(), Approval{NumberConfirmed: true, OwnDevice: true})
	checkCode(t, err, UnknownSigner)
	if !errors.Is(err, errInviterNotInBase) {
		t.Errorf("error %v, want %v", err, errInviterNotInBase)
	}

	// The admin removes the member, and the member takes in the base that removes it.
	check(t, c.admin.RemoveDevice(ctx, c.newcomer.DeviceID(), 0))
	mustApply(t, member, SignedObject{Kind: ObjectBase, Bytes: c.admin.SignedBase()})
	_, err = member.admit(ctx, nOpening, Approval{NumberConfirmed: true, OwnDevice: true})
	checkCode(t, err, AdditionByRemovedDevice)
	if !errors.Is(err, errJoinRemoved) {
		t.Errorf("error %v, want %v", err, errJoinRemoved)
	}
}

// OD-5: the admin's own-device approval makes a base with the next version, the same people and the same access.
// The new device has the person of the admin and holds the keys of every vault that person may use.
func TestOD4AdminOwnDeviceKeepsAccess(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := cachedJoinCase(t)
	c.addSharedVault(t, joinVault, 1)
	c.addSharedVault(t, ownVault, 1)
	before, err := parseObject(ObjectBase, c.admin.SignedBase())
	check(t, err)
	peopleBefore := len(c.admin.Members().People)

	n, nst := ownNewcomer(t)
	pkg, err := c.admin.admit(ctx, phoneOpening(n), Approval{NumberConfirmed: true, OwnDevice: true})
	check(t, err)

	after, err := parseObject(ObjectBase, c.admin.SignedBase())
	check(t, err)
	if after.base.head.version != before.base.head.version+1 {
		t.Errorf("base version %d, want %d", after.base.head.version, before.base.head.version+1)
	}
	if got := len(c.admin.Members().People); got != peopleBefore {
		t.Errorf("the list has %d people, want %d", got, peopleBefore)
	}
	if !sameVaultAccess(before.base, after.base) {
		t.Error("the access to the vaults changed")
	}

	adminDev, ok := findDevice(c.admin.Members(), c.adminID)
	if !ok {
		t.Fatal("the admin is not listed")
	}
	added, ok := findDevice(c.admin.Members(), n.DeviceID())
	if !ok || !bytes.Equal(added.Person[:], adminDev.Person[:]) {
		t.Fatalf("the new device is %+v (listed %v), want the person of the admin", added, ok)
	}

	_, _, err = storeJoined(ctx, n, c.adminID, c.adminOpening(), pkg)
	check(t, err)
	granted := 0
	for _, v := range after.base.vaults {
		if !personHasAccess(v, adminDev.Person[:]) {
			continue
		}
		granted++
		if nst.raw(Name{Key: KeyVault, Vault: VaultID(v.id), KeyNumber: v.keyNumber}) == nil {
			t.Errorf("the new device holds no key of vault %x that the admin's person may use", v.id)
		}
	}
	if granted != 2 {
		t.Errorf("the admin's person may use %d vaults, want 2", granted)
	}
}

// OD-4 and OD-6: the new device refuses a package from a member unless the package holds the member's addition and
// the keys that the member signs with signer kind 2. Each forged change below is refused, and the store of the new
// device keeps no new item. The last case is a package that the admin made for the device, named with the member as
// inviter, which gets NotAdmin.
func TestOD5StoreJoinedRefusesForgedPackages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, member := memberCase(t)
	n, _ := ownNewcomer(t)
	pkg, err := member.admit(ctx, phoneOpening(n), Approval{NumberConfirmed: true, OwnDevice: true})
	check(t, err)

	gid := [identifierLength]byte(c.admin.ID())
	memberID := c.newcomer.DeviceID()
	nID := n.DeviceID()
	groupKey := fixturePrivateKey(t, pattern(0x0b, seedLength))
	memberDev, ok := findDevice(member.Members(), memberID)
	if !ok {
		t.Fatal("the member is not listed")
	}
	otherPerson := bytes.Clone(memberDev.Person[:])
	otherPerson[0] ^= 0xff

	replaceAddition := func(t *testing.T, p *joinPackage, raw []byte) {
		t.Helper()
		for i := range p.objects {
			if p.objects[i].Kind == ObjectAddition {
				p.objects[i].Bytes = raw
				return
			}
		}
		t.Fatal("the package holds no addition")
	}

	tests := []struct {
		name   string
		change func(t *testing.T, p *joinPackage)
		code   Code
	}{
		{name: "addition of the device for another person", change: func(t *testing.T, p *joinPackage) {
			replaceAddition(t, p, ownAddition(t, c.newcomer, gid, entryFromOpening(nID, phoneOpening(n), otherPerson)))
		}, code: OtherPerson},
		{name: "session part signed as a group key", change: func(t *testing.T, p *joinPackage) {
			raw, err := sealKeyMessage(groupKey, keyMessage{
				group: gid, link: gid, kind: keyKindSessionPart, keyNumber: 1, recipient: nID,
				signerKind: signerKindGroup, signer: memberID,
			}, n.PublicKey(KeyReceiving1), pattern(0x78, sessionPartLength))
			check(t, err)
			p.keys[0] = raw
		}, code: UnknownSigner},
		{name: "session part signed by another device", change: func(t *testing.T, p *joinPackage) {
			recordKey, err := c.newcomer.signingKey(t.Context(), KeyRecordSigning)
			check(t, err)
			raw, err := sealKeyMessage(recordKey, keyMessage{
				group: gid, link: gid, kind: keyKindSessionPart, keyNumber: 1, recipient: nID,
				signerKind: signerKindRecord, signer: c.adminID,
			}, n.PublicKey(KeyReceiving1), pattern(0x78, sessionPartLength))
			check(t, err)
			p.keys[0] = raw
		}, code: UnknownSigner},
		{name: "vault key of a vault the person may not use", change: func(t *testing.T, p *joinPackage) {
			recordKey, err := c.newcomer.signingKey(t.Context(), KeyRecordSigning)
			check(t, err)
			raw, err := sealKeyMessage(recordKey, keyMessage{
				group: gid, link: gid, kind: keyKindVault, vault: ownVault, keyNumber: 1, recipient: nID,
				signerKind: signerKindRecord, signer: memberID,
			}, n.PublicKey(KeyReceiving2), pattern(0x67, secretLength))
			check(t, err)
			p.keys = append(p.keys, raw)
		}, code: NoAccess},
		{name: "vault key of the person missing", change: func(_ *testing.T, p *joinPackage) {
			p.keys = p.keys[:2]
		}, code: KeyCheckFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, st := ownNewcomer(t)
			p := clonePackage(pkg)
			tc.change(t, p)
			before := groupSnapshot(st)
			puts := st.puts
			_, _, err := storeJoined(ctx, id, memberID, openingOf(c.newcomer), p)
			if err == nil {
				t.Fatal("the forged package is accepted")
			}
			checkCode(t, err, tc.code)
			requireUnchanged(t, st, before)
			if st.puts != puts {
				t.Errorf("a refused package made %d calls to Put", st.puts-puts)
			}
		})
	}

	// The admin approves the device as a new person, and the package is given to the device as if the member had
	// made it. The device refuses it, because the base lists the device, and so the admin's approval is not a member's.
	id, st := ownNewcomer(t)
	adminPkg := c.approve(t, openingOf(id), okApproval())
	before := groupSnapshot(st)
	_, _, err = storeJoined(ctx, id, memberID, openingOf(c.newcomer), adminPkg)
	checkCode(t, err, NotAdmin)
	requireUnchanged(t, st, before)
}

// OD-7: a refused addition that the member keeps aside is not sent to the new device. The package holds only the
// additions that the list accepted, and the new device accepts it.
func TestOD6RefusedAdditionIsNotShipped(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, member := memberCase(t)
	n, _ := ownNewcomer(t)
	gid := [identifierLength]byte(c.admin.ID())
	memberDev, ok := findDevice(member.Members(), c.newcomer.DeviceID())
	if !ok {
		t.Fatal("the member is not listed")
	}
	otherPerson := bytes.Clone(memberDev.Person[:])
	otherPerson[0] ^= 0xff
	// A device id is the hash of its transport key, so the addition of the device names the device itself.
	foreign := ownAddition(t, c.newcomer, gid, entryFromOpening(n.DeviceID(), phoneOpening(n), otherPerson))

	refusals, err := member.Apply(ctx, []SignedObject{{Kind: ObjectAddition, Bytes: foreign}})
	check(t, err)
	if len(refusals) != 1 || refusals[0].Code != OtherPerson {
		t.Fatalf("the member's refusals are %+v, want one OTHER_PERSON", refusals)
	}
	if !slices.ContainsFunc(stateInForce(member).changes, func(o *signedObject) bool { return bytes.Equal(o.raw, foreign) }) {
		t.Fatal("the refused addition is not kept aside by the member")
	}

	pkg, err := member.admit(ctx, phoneOpening(n), Approval{NumberConfirmed: true, OwnDevice: true})
	check(t, err)
	for _, o := range pkg.objects {
		if bytes.Equal(o.Bytes, foreign) {
			t.Fatal("the package holds the refused addition")
		}
	}
	_, _, err = storeJoined(ctx, n, c.newcomer.DeviceID(), openingOf(c.newcomer), pkg)
	check(t, err)
}
