package peer

// Inputs: the scenario group copies and the joiner and phone devices of listexchange_test.go, the fixtures and
// notice helpers of memberlist_test.go, the vectors message-removal-notice, removal-notice and link-create of
// doc/vectors/groups.json, and signed objects that these tests make with fixed seeds. Outputs: pass or fail of
// each test. Calls: RemoveDevice, RemovePerson, RemovalUnconfirmed, removalOf, checkRemoval, Apply,
// applyAndConfirm, Members, LoadGroup and SignedBase. Nothing here uses the network, no test sleeps, and no
// test runs in parallel. The obligations R-1 to R-13 of removal.go are named in the comment of each test.
//
// Criteria of KR-038 covered here: 1 (one device and a person with several devices), 5 (the answer of
// RemovalUnconfirmed shrinks), 6 (forged bases and notices are refused) and 7 (the removal of oneself is refused
// with a text that names the handover and the recovery).

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// withPersonTwo returns the scenario group after a base of version 2 that lists the admin, a laptop of the
// admin's person, and a phone and a tablet of person two. A vault gives both persons access, in the order of
// the format (by person identifier). The devices of person two are returned, with the laptop.
func withPersonTwo(t *testing.T) (*memoryStore, *Group, *listFixture, listDevice, listDevice, listDevice) {
	t.Helper()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := cachedDevice(t, "Phone", f.person2, 0x81)
	tablet := cachedDevice(t, "Tablet", f.person2, 0x51)
	b := f.baseOf(2, 1, f.admin.entry, laptop.entry, phone.entry, tablet.entry)
	access := []vaultAccess{{person: f.person1, role: RoleReader}, {person: f.person2, role: RoleEditor}}
	b.vaults = []sharedVault{{id: pattern(0x77, vaultLength), keyNumber: 1, access: access}}
	mustApply(t, g, asObject(f.sealBase(t, b)))
	return store, g, f, laptop, phone, tablet
}

// wantRefused fails the test unless the call gave the code, either as its error or as a refusal.
func wantRefused(t *testing.T, refusals []Refusal, err error, want Code) {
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
	t.Fatalf("no refusal %s; refusals %v", want, refusals)
}

// noticePayload returns the payload of a REMOVAL_NOTICE frame made with the notice body, signed by the key,
// followed by the count byte and the link.
func noticePayload(t *testing.T, key *mldsa.PrivateKey, body removalBody, link []byte) []byte {
	t.Helper()
	return slices.Concat(sealNotice(t, key, body).raw, []byte{1}, link)
}

// groupPublic returns the public half of the group signing key of the scenario.
func groupPublic(f *listFixture) []byte {
	return f.groupKey.PublicKey().Bytes()
}

// parsedBaseOf returns the base in force of g, parsed.
func parsedBaseOf(t *testing.T, g *Group) *signedObject {
	t.Helper()
	o, err := parseObject(ObjectBase, g.SignedBase())
	check(t, err)
	return o
}

// wantUnconfirmed fails the test unless RemovalUnconfirmed of the device gives exactly the wanted devices, in
// ascending order (R-9).
func wantUnconfirmed(t *testing.T, g *Group, removed DeviceID, want ...DeviceID) {
	t.Helper()
	got, err := g.RemovalUnconfirmed(removed)
	check(t, err)
	slices.SortFunc(want, func(a, b DeviceID) int { return bytes.Compare(a[:], b[:]) })
	if !slices.IsSortedFunc(got, func(a, b DeviceID) int { return bytes.Compare(a[:], b[:]) }) {
		t.Errorf("RemovalUnconfirmed = %v is not in ascending order", got)
	}
	if !slices.Equal(got, want) {
		t.Errorf("RemovalUnconfirmed = %v, want %v", got, want)
	}
}

// removedLaptopPayload returns the removal payload of a laptop that the admin removed with the last record 4,
// and the scenario group that gave it.
func removedLaptopPayload(t *testing.T) (*Group, *listFixture, listDevice, []byte) {
	t.Helper()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	check(t, g.RemoveDevice(t.Context(), laptop.entry.id, 4))
	payload, removed := g.removalOf(laptop.entry.id)
	if !removed {
		t.Fatal("the laptop is not removed")
	}
	return g, f, laptop, payload
}

// TestRemoveDeviceWritesBaseAndNotice checks R-5, R-6 and R-7: the removal of a laptop makes base version 2
// without it, with the laptop in the removed list and its last record. The base and the notice carry the
// group signature, and one Replace writes both. The payload of the removed laptop holds the notice.
func TestRemoveDeviceWritesBaseAndNotice(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	replaces := store.replaces

	check(t, g.RemoveDevice(ctx, laptop.entry.id, 4))

	if got := store.replaces - replaces; got != 1 {
		t.Errorf("Replace was called %d times, want once", got)
	}
	members := g.Members()
	if listsDevice(members, laptop.entry.id) || len(members.Devices) != 1 {
		t.Errorf("the members still list the laptop: %d devices", len(members.Devices))
	}
	if members.Version != 2 {
		t.Errorf("version = %d, want 2", members.Version)
	}
	if !bytes.Equal(store.raw(baseName), g.SignedBase()) {
		t.Error("the stored base is not the base in force")
	}
	sb := parsedBaseOf(t, g)
	check(t, sb.verify(groupPublic(f)))
	if len(sb.base.removed) != 1 || sb.base.removed[0].id != laptop.entry.id || sb.base.removed[0].lastRecord != 4 {
		t.Errorf("removed list = %+v, want the laptop with last record 4", sb.base.removed)
	}
	payload, removed := g.removalOf(laptop.entry.id)
	if !removed || len(payload) != signedRemovalLength+1+linkSignedLength {
		t.Fatalf("removalOf = %d bytes, removed %t", len(payload), removed)
	}
	notice, err := parseObject(ObjectRemovalNotice, payload[:signedRemovalLength])
	check(t, err)
	check(t, notice.verify(groupPublic(f)))
	if notice.removal.device != laptop.entry.id || notice.removal.baseVersion != 2 || notice.removal.lastRecord != 4 {
		t.Errorf("notice = %+v, want the laptop, base version 2, last record 4", *notice.removal)
	}
}

// TestRemoveDeviceKeepsEarlierRemovals checks R-5: a second removal keeps the first removed device, with its
// last record, and the removed list stays in ascending order. The admin stays in the list, and so does the
// person of the removed devices, because a device removal keeps the person.
func TestRemoveDeviceKeepsEarlierRemovals(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := personalPhone(t, f)
	addJoiner(t, g, f, laptop)
	addJoiner(t, g, f, phone)

	check(t, g.RemoveDevice(ctx, laptop.entry.id, 2))
	check(t, g.RemoveDevice(ctx, phone.entry.id, 5))

	members := g.Members()
	if len(members.Devices) != 1 || members.Devices[0].ID != f.admin.entry.id {
		t.Errorf("devices = %d, want the admin alone", len(members.Devices))
	}
	if len(members.People) != 1 {
		t.Errorf("people = %d, want 1: a device removal keeps the person", len(members.People))
	}
	sb := parsedBaseOf(t, g)
	if len(sb.base.removed) != 2 {
		t.Fatalf("removed = %d entries, want 2", len(sb.base.removed))
	}
	want := map[DeviceID]uint64{laptop.entry.id: 2, phone.entry.id: 5}
	for i, r := range sb.base.removed {
		if want[r.id] != r.lastRecord {
			t.Errorf("removed entry %s has last record %d, want %d", r.id, r.lastRecord, want[r.id])
		}
		if i > 0 && bytes.Compare(sb.base.removed[i-1].id[:], r.id[:]) >= 0 {
			t.Error("the removed list is not in ascending order")
		}
	}
}

// TestRemoveDeviceTakesInAdditions checks R-5: an addition that is only in the changes, and not yet in the base,
// is in the base that the removal writes, and the removed device is not.
func TestRemoveDeviceTakesInAdditions(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := personalPhone(t, f)
	addJoiner(t, g, f, laptop)
	addJoiner(t, g, f, phone)
	if n := len(parsedBaseOf(t, g).base.devices); n != 1 {
		t.Fatalf("the base in force has %d devices before the removal, want 1: the additions are changes", n)
	}

	check(t, g.RemoveDevice(ctx, laptop.entry.id, 1))

	if members := g.Members(); !listsDevice(members, phone.entry.id) || listsDevice(members, laptop.entry.id) {
		t.Error("the list does not hold the phone or still holds the laptop")
	}
	sb := parsedBaseOf(t, g)
	if len(sb.base.devices) != 2 {
		t.Fatalf("the new base has %d devices, want the admin and the phone", len(sb.base.devices))
	}
	for _, d := range sb.base.devices {
		if DeviceID(d.id) == laptop.entry.id {
			t.Error("the new base still lists the laptop")
		}
	}
}

// TestRemoveDeviceRefusals checks R-1, R-2 and R-3: a device that is not the admin, the admin's own device,
// an unknown device and a device already removed are refused, and only the removal of the laptop writes.
func TestRemoveDeviceRefusals(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	member := groupAs(t, g, memberIdentity(t, 0x31))
	replaces := store.replaces

	err := member.RemoveDevice(ctx, f.admin.entry.id, 0)
	checkCode(t, err, NotAdmin)
	if !errors.Is(err, errNotAdmin) {
		t.Errorf("the NOT_ADMIN error does not wrap errNotAdmin: %v", err)
	}
	tests := []struct {
		name string
		call func() error
		want Code
	}{
		{name: "own device", call: func() error { return g.RemoveDevice(ctx, f.admin.entry.id, 0) }, want: CodeRemoveSelf},
		{name: "unknown device", call: func() error { return g.RemoveDevice(ctx, DeviceID{9}, 0) }, want: CodeInvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkCode(t, tt.call(), tt.want)
		})
	}
	if store.replaces != replaces {
		t.Errorf("a refused call wrote to the store")
	}

	check(t, g.RemoveDevice(ctx, laptop.entry.id, 1))
	checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeInvalidArgument)
	if got := store.replaces - replaces; got != 1 {
		t.Errorf("Replace was called %d times, want once for the removal of the laptop", got)
	}
}

// TestRemoveSelfNamesTheWaysOut checks R-2: the refusal for the admin's own device and for its own person names
// a handover and a recovery.
func TestRemoveSelfNamesTheWaysOut(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)

	err := g.RemoveDevice(ctx, f.admin.entry.id, 0)
	checkCode(t, err, CodeRemoveSelf)
	for _, word := range []string{"handover", "recovery"} {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("error %q does not name %q", err.Error(), word)
		}
	}
	err = g.RemovePerson(ctx, personID(f.person1), nil)
	checkCode(t, err, CodeRemoveSelf)
	for _, word := range []string{"handover", "recovery"} {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("person error %q does not name %q", err.Error(), word)
		}
	}
}

// TestRemovePersonRemovesDevicesAndAccess checks R-4, R-5 and R-6: removing person two takes its phone and tablet
// off the list, leaves the laptop and the admin, drops person two from the people and from the vault, and gives
// each removed device a notice with its own last record, signed by the group key.
func TestRemovePersonRemovesDevicesAndAccess(t *testing.T) {
	ctx := t.Context()
	_, g, f, _, phone, tablet := withPersonTwo(t)

	check(t, g.RemovePerson(ctx, personID(f.person2), map[DeviceID]uint64{phone.entry.id: 4, tablet.entry.id: 0}))

	members := g.Members()
	if members.Version != 3 {
		t.Errorf("version = %d, want 3", members.Version)
	}
	if len(members.People) != 1 || members.People[0].ID != personID(f.person1) {
		t.Errorf("people = %+v, want person one alone", members.People)
	}
	if len(members.Devices) != 2 || listsDevice(members, phone.entry.id) || listsDevice(members, tablet.entry.id) {
		t.Errorf("devices = %d, want the admin and the laptop", len(members.Devices))
	}
	if len(members.Vaults) != 1 {
		t.Fatalf("vaults = %d, want 1", len(members.Vaults))
	}
	wantAccess := []Access{{Person: personID(f.person1), Role: RoleReader}}
	if !reflect.DeepEqual(members.Vaults[0].Access, wantAccess) {
		t.Errorf("vault access = %+v, want %+v", members.Vaults[0].Access, wantAccess)
	}
	check(t, parsedBaseOf(t, g).verify(groupPublic(f)))

	for _, d := range []struct {
		dev  listDevice
		last uint64
	}{{phone, 4}, {tablet, 0}} {
		payload, removed := g.removalOf(d.dev.entry.id)
		if !removed || len(payload) != signedRemovalLength+1+linkSignedLength {
			t.Fatalf("device %s: payload %d bytes, removed %t", d.dev.entry.name, len(payload), removed)
		}
		o, err := parseObject(ObjectRemovalNotice, payload[:signedRemovalLength])
		check(t, err)
		check(t, o.verify(groupPublic(f)))
		if o.removal.device != d.dev.entry.id || o.removal.lastRecord != d.last || o.removal.baseVersion != 3 {
			t.Errorf("device %s: notice %+v, want base version 3 and last record %d", d.dev.entry.name, *o.removal, d.last)
		}
	}
}

// TestRemovePersonLastRecordsMustMatch checks R-3 and R-4: a device of the person that has no last record, a
// device that is not of the person, and a person that the list does not hold are refused, and nothing is written.
func TestRemovePersonLastRecordsMustMatch(t *testing.T) {
	ctx := t.Context()
	store, g, f, laptop, phone, tablet := withPersonTwo(t)
	replaces := store.replaces

	tests := []struct {
		name    string
		person  PersonID
		records map[DeviceID]uint64
	}{
		{name: "device missing", person: personID(f.person2), records: map[DeviceID]uint64{phone.entry.id: 4}},
		{name: "device not of the person", person: personID(f.person2), records: map[DeviceID]uint64{
			phone.entry.id: 4, tablet.entry.id: 0, laptop.entry.id: 0,
		}},
		{name: "unknown person", person: personID(pattern(0xee, personLength)), records: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkCode(t, g.RemovePerson(ctx, tt.person, tt.records), CodeInvalidArgument)
		})
	}
	if store.replaces != replaces {
		t.Error("a refused removal of a person wrote to the store")
	}
}

// TestRemovalCallsCheckTheGroup checks R-12: a nil Group, a zero Group, and a Group without identity or without
// list give INVALID_ARGUMENT in every call, and nothing panics.
func TestRemovalCallsCheckTheGroup(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	var nilGroup *Group
	noIdentity := &Group{store: store, id: g.id, list: g.list}
	noList := &Group{store: store, id: g.id, identity: g.identity}

	for _, tt := range []struct {
		name string
		g    *Group
	}{
		{name: "nil", g: nilGroup},
		{name: "zero", g: &Group{}},
		{name: "no identity", g: noIdentity},
		{name: "no list", g: noList},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkCode(t, tt.g.RemoveDevice(ctx, laptop.entry.id, 1), CodeInvalidArgument)
			checkCode(t, tt.g.RemovePerson(ctx, personID(f.person1), nil), CodeInvalidArgument)
			_, err := tt.g.RemovalUnconfirmed(laptop.entry.id)
			checkCode(t, err, CodeInvalidArgument)
			checkCode(t, tt.g.checkRemoval(nil), CodeInvalidArgument)
		})
	}
}

// TestRemovalLimitsAndBase checks R-13: without a base in force the removal gives KEY_MISMATCH, a base that holds
// 256 removed devices, and a base at the maximum version, give INVALID_ARGUMENT, and none of them writes.
func TestRemovalLimitsAndBase(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	replaces := store.replaces
	inForce := g.list.state
	withBase := func(b baseBody) {
		s := *inForce
		o := *inForce.base
		o.base = &b
		s.base = &o
		g.list.state = &s
	}

	full := *inForce.base.base
	full.removed = make([]removedDevice, maxRemoved)
	for i := range full.removed {
		binary.BigEndian.PutUint16(full.removed[i].id[:], uint16(i+1))
	}
	withBase(full)
	checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeInvalidArgument)

	top := *inForce.base.base
	top.head.version = math.MaxUint64
	withBase(top)
	checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeInvalidArgument)
	if store.replaces != replaces {
		t.Error("a refused limit wrote to the store")
	}

	g.list.state = inForce
	s := *inForce
	s.base = nil
	g.list.state = &s
	checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeKeyMismatch)
	checkCode(t, g.RemovePerson(ctx, personID(f.person2), nil), CodeKeyMismatch)
	_, err := g.RemovalUnconfirmed(laptop.entry.id)
	checkCode(t, err, CodeKeyMismatch)
}

// TestRemovalRefusedLeavesListAndStore checks R-7 and R-8: a locked group gives LOCKED, a group signing seed
// that does not give the link key gives KEY_MISMATCH, and a failed write gives STORE_FAILED. In each case the
// list in memory and the stored base do not change.
func TestRemovalRefusedLeavesListAndStore(t *testing.T) {
	ctx := t.Context()
	laptopIsListed := func(t *testing.T, g *Group, id DeviceID) {
		t.Helper()
		if !listsDevice(g.Members(), id) {
			t.Error("the list no longer holds the laptop")
		}
	}

	t.Run("locked", func(t *testing.T) {
		store, g, f := scenarioCopy(t)
		laptop := joiner(t, f)
		addJoiner(t, g, f, laptop)
		before := g.SignedBase()
		store.lock()
		checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeLocked)
		store.unlock()
		laptopIsListed(t, g, laptop.entry.id)
		if !bytes.Equal(g.SignedBase(), before) || !bytes.Equal(store.raw(baseName), before) {
			t.Error("a locked removal changed the base")
		}
	})

	t.Run("signing seed does not match", func(t *testing.T) {
		store, g, f := scenarioCopy(t)
		laptop := joiner(t, f)
		addJoiner(t, g, f, laptop)
		store.set(nameOf(KeyGroupSigning, false, 0), pattern(0x55, seedLength))
		checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeKeyMismatch)
		laptopIsListed(t, g, laptop.entry.id)
	})

	t.Run("store fails", func(t *testing.T) {
		store, g, f := scenarioCopy(t)
		laptop := joiner(t, f)
		addJoiner(t, g, f, laptop)
		before := g.SignedBase()
		store.replErr = errors.New("disk full")
		checkCode(t, g.RemoveDevice(ctx, laptop.entry.id, 1), CodeStoreFailed)
		laptopIsListed(t, g, laptop.entry.id)
		if !bytes.Equal(g.SignedBase(), before) {
			t.Error("the base in memory changed although the write failed")
		}
		if !bytes.Equal(store.raw(baseName), before) {
			t.Error("the stored base changed although the write failed")
		}
	})
}

// TestRemovalSurvivesLoadGroup checks R-7: LoadGroup reads the removal that was written, with the same members
// and the same payload of the removed device.
func TestRemovalSurvivesLoadGroup(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	check(t, g.RemoveDevice(ctx, laptop.entry.id, 4))

	loaded, err := LoadGroup(ctx, store)
	check(t, err)
	if !reflect.DeepEqual(loaded.Members(), g.Members()) {
		t.Error("the members after LoadGroup differ from the members in memory")
	}
	want, _ := g.removalOf(laptop.entry.id)
	got, removed := loaded.removalOf(laptop.entry.id)
	if !removed || !bytes.Equal(got, want) {
		t.Error("the removal payload after LoadGroup differs")
	}
}

// TestRemovalUnconfirmedShrinks checks R-9 and criterion 5: the answer lists the remaining devices that have not
// confirmed the removal, and it shrinks as each of them confirms. It is checked on the administering device and
// on the laptop, which applies the notice and then the admin's confirmation.
func TestRemovalUnconfirmedShrinks(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := personalPhone(t, f)
	tablet := cachedDevice(t, "Tablet", f.person1, 0x51)
	addJoiner(t, g, f, laptop)
	addJoiner(t, g, f, phone)
	addJoiner(t, g, f, tablet)
	check(t, g.RemoveDevice(ctx, phone.entry.id, 2))
	base := parsedBaseOf(t, g)
	payload, _ := g.removalOf(phone.entry.id)

	wantUnconfirmed(t, g, phone.entry.id, laptop.entry.id, tablet.entry.id)

	laptopGroup := groupAs(t, g, memberIdentity(t, 0x31))
	if laptopGroup.Identity().DeviceID() != laptop.entry.id {
		t.Fatal("the seed 0x31 does not give the laptop")
	}
	signed, _, refusals, err := laptopGroup.applyAndConfirm(ctx, []SignedObject{{Kind: ObjectRemovalNotice, Bytes: payload[:signedRemovalLength]}})
	check(t, err)
	if len(refusals) != 0 {
		t.Fatalf("the laptop refused the notice: %v", refusals)
	}
	wantUnconfirmed(t, laptopGroup, phone.entry.id, f.admin.entry.id, tablet.entry.id)

	if refusals := mustApply(t, g, SignedObject{Kind: ObjectConfirmation, Bytes: signed}); len(refusals) != 0 {
		t.Fatalf("the admin refused the confirmation of the laptop: %v", refusals)
	}
	wantUnconfirmed(t, g, phone.entry.id, tablet.entry.id)

	if refusals := mustApply(t, g, asObject(sealConfirmation(t, tablet, f.confirmationOf(tablet, base)))); len(refusals) != 0 {
		t.Fatalf("the admin refused the confirmation of the tablet: %v", refusals)
	}
	wantUnconfirmed(t, g, phone.entry.id)

	if refusals := mustApply(t, laptopGroup, asObject(sealConfirmation(t, f.admin, f.confirmationOf(f.admin, base)))); len(refusals) != 0 {
		t.Fatalf("the laptop refused the confirmation of the admin: %v", refusals)
	}
	wantUnconfirmed(t, laptopGroup, phone.entry.id, tablet.entry.id)

	if _, err := g.RemovalUnconfirmed(laptop.entry.id); err == nil {
		t.Error("a device that is not removed gave no error")
	}
}

// TestRemovalForgeriesAreRefused checks criterion 6 and R-7: a base or a removal notice signed by a member, and
// the same kinds signed by the removed device, do not pass the check of the group signature. Each gives
// BAD_SIGNATURE, and the list does not change.
func TestRemovalForgeriesAreRefused(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	phone := personalPhone(t, f)
	addJoiner(t, g, f, laptop)
	addJoiner(t, g, f, phone)
	check(t, g.RemoveDevice(ctx, laptop.entry.id, 1))
	before := g.Members()
	beforeBase := g.SignedBase()

	forgedBase := func(key *mldsa.PrivateKey) SignedObject {
		o, err := seal(ObjectBase, key, f.baseOf(3, 1, f.admin.entry, phone.entry).encodeOrFail(t))
		check(t, err)
		return asObject(o)
	}
	forgedNotice := func(key *mldsa.PrivateKey) SignedObject {
		return asObject(sealNotice(t, key, f.noticeBody(3, phone.entry.id, 0)))
	}
	cases := []struct {
		name   string
		object SignedObject
	}{
		{name: "base signed by the admin", object: forgedBase(f.admin.transport)},
		{name: "base signed by the removed laptop", object: forgedBase(laptop.transport)},
		{name: "notice signed by the admin", object: forgedNotice(f.admin.transport)},
		{name: "notice signed by the removed laptop", object: forgedNotice(laptop.transport)},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			refusals, err := g.Apply(ctx, []SignedObject{tt.object})
			wantRefused(t, refusals, err, BadSignature)
		})
	}

	if !reflect.DeepEqual(g.Members(), before) {
		t.Error("a forged object changed the list")
	}
	if !bytes.Equal(g.SignedBase(), beforeBase) || !bytes.Equal(memStoreOf(t, g).raw(baseName), beforeBase) {
		t.Error("a forged base changed the base in force or the stored base")
	}
}

// memStoreOf returns the memory store of a test group.
func memStoreOf(t *testing.T, g *Group) *memoryStore {
	t.Helper()
	s, ok := g.store.(*memoryStore)
	if !ok {
		t.Fatal("the group does not hold a memory store")
	}
	return s
}

// encodeOrFail returns the encoded body of the base, and fails the test on an error.
func (b baseBody) encodeOrFail(t testing.TB) []byte {
	t.Helper()
	body, err := b.encode()
	check(t, err)
	return body
}

// TestRemovalPayloadLayout checks R-10: the payload is the notice, the count byte 1 and the create link, with the
// lengths of section 3.5 (3422 and 8539 bytes). A device that is not removed gives removed false, and a payload is
// nil while no notice is held.
func TestRemovalPayloadLayout(t *testing.T) {
	g, f, laptop, payload := removedLaptopPayload(t)

	if signedRemovalLength != 3422 || linkSignedLength != 8539 {
		t.Fatalf("signed notice %d bytes and link %d bytes, want 3422 and 8539", signedRemovalLength, linkSignedLength)
	}
	if len(payload) != signedRemovalLength+1+linkSignedLength {
		t.Fatalf("payload = %d bytes", len(payload))
	}
	if payload[signedRemovalLength] != 1 {
		t.Errorf("count byte = %d, want 1", payload[signedRemovalLength])
	}
	if !bytes.Equal(payload[signedRemovalLength+1:], g.SignedLink()) {
		t.Error("the payload does not end with the signed create link")
	}
	if payload, removed := g.removalOf(f.admin.entry.id); payload != nil || removed {
		t.Error("the admin, which is not removed, has a payload")
	}
	if payload, removed := (*Group)(nil).removalOf(laptop.entry.id); payload != nil || removed {
		t.Error("a nil Group gives a payload")
	}

	s := *g.list.state
	s.changes = nil
	g.list.state = &s
	if payload, removed := g.removalOf(laptop.entry.id); payload != nil || !removed {
		t.Errorf("without a held notice: payload %d bytes, removed %t; want nil and true", len(payload), removed)
	}
}

// TestRemovalPayloadMatchesVector checks R-10 against the vector message-removal-notice of groups.json. The frame
// header is version 1, type 0x10 and a 4-byte length; its payload is the notice of the vector removal-notice, the
// count byte 1 and the link of the vector link-create. The keys of the vector are not those of the scenario group,
// so the test compares the parts and their lengths with removalOf, and checks the notice against the vector's group key.
func TestRemovalPayloadMatchesVector(t *testing.T) {
	_, _, _, ours := removedLaptopPayload(t)
	msg := vectorOf(t, groupsDocument, "message-removal-notice").output(t)
	if len(msg) < 6 || msg[0] != 1 || msg[1] != byte(frameRemovalNotice) {
		t.Fatalf("the vector is not a REMOVAL_NOTICE frame of version 1: % x", msg[:min(6, len(msg))])
	}
	payload := msg[6:]
	if int(binary.BigEndian.Uint32(msg[2:6])) != len(payload) {
		t.Fatalf("frame length %d, payload %d bytes", binary.BigEndian.Uint32(msg[2:6]), len(payload))
	}
	if len(payload) != len(ours) {
		t.Fatalf("vector payload %d bytes, removalOf %d bytes", len(payload), len(ours))
	}
	if payload[signedRemovalLength] != ours[signedRemovalLength] || payload[signedRemovalLength] != 1 {
		t.Errorf("count byte: vector %d, removalOf %d, want 1", payload[signedRemovalLength], ours[signedRemovalLength])
	}

	notice := payload[:signedRemovalLength]
	if want := vectorOf(t, groupsDocument, "removal-notice").output(t); !bytes.Equal(notice, want) {
		t.Error("the notice of the payload is not the removal-notice vector")
	}
	link := payload[signedRemovalLength+1:]
	if want := vectorOf(t, groupsDocument, "link-create").output(t); !bytes.Equal(link, want) {
		t.Error("the link of the payload is not the link-create vector")
	}
	o, err := parseObject(ObjectRemovalNotice, notice)
	check(t, err)
	l, err := parseObject(ObjectLink, link)
	check(t, err)
	check(t, o.verify(l.link.groupSigning))
}

// TestCheckRemovalBranches checks R-11 on the laptop, which is the removed device that receives the notice. The
// valid payload passes, and each malformed, foreign, stale, unsigned or misdirected payload gives its code.
func TestCheckRemovalBranches(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioCopy(t)
	laptop := joiner(t, f)
	addJoiner(t, g, f, laptop)
	check(t, g.RemoveDevice(ctx, laptop.entry.id, 4))
	payload, removed := g.removalOf(laptop.entry.id)
	if !removed {
		t.Fatal("the laptop is not removed")
	}
	receiver := groupAs(t, g, memberIdentity(t, 0x31))

	if err := receiver.checkRemoval(payload); err != nil {
		t.Fatalf("valid payload: %v", err)
	}
	mutate := func(f func(p []byte) []byte) []byte {
		return f(slices.Clone(payload))
	}
	body := f.noticeBody(2, laptop.entry.id, 4)
	otherGroup := body
	otherGroup.group = [identifierLength]byte(pattern(0xaa, identifierLength))
	otherLink := body
	otherLink.link = [identifierLength]byte(pattern(0xbb, identifierLength))
	otherDevice := f.noticeBody(2, f.admin.entry.id, 4)

	tests := []struct {
		name    string
		payload []byte
		want    Code
	}{
		{name: "empty", payload: nil, want: CodeMalformedMessage},
		{name: "no count byte", payload: payload[:signedRemovalLength], want: CodeMalformedMessage},
		{name: "count above the limit", payload: mutate(func(p []byte) []byte { p[signedRemovalLength] = 8; return p }), want: CodeMalformedMessage},
		{name: "count without its link", payload: mutate(func(p []byte) []byte { p[signedRemovalLength] = 2; return p }), want: CodeMalformedMessage},
		{name: "link cut", payload: payload[:len(payload)-1], want: CodeMalformedMessage},
		{name: "link format wrong", payload: mutate(func(p []byte) []byte { p[signedRemovalLength+1+1] = 0x7f; return p }), want: CodeMalformedMessage},
		{name: "notice format wrong", payload: mutate(func(p []byte) []byte { p[0] = 0x7f; return p }), want: CodeMalformedMessage},
		{name: "another group", payload: noticePayload(t, f.groupKey, otherGroup, g.SignedLink()), want: WrongGroup},
		{name: "another link", payload: noticePayload(t, f.groupKey, otherLink, g.SignedLink()), want: StaleLink},
		{name: "notice signed by a member", payload: noticePayload(t, f.admin.transport, body, g.SignedLink()), want: BadSignature},
		{name: "notice signed by the removed device", payload: noticePayload(t, laptop.transport, body, g.SignedLink()), want: BadSignature},
		{name: "link signature altered", payload: mutate(func(p []byte) []byte { p[len(p)-1] ^= 1; return p }), want: BadSignature},
		{name: "names another device", payload: noticePayload(t, f.groupKey, otherDevice, g.SignedLink()), want: CodeMalformedMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkCode(t, receiver.checkRemoval(tt.payload), tt.want)
		})
	}

	t.Run("no link", func(t *testing.T) {
		noLink := slices.Concat(payload[:signedRemovalLength], []byte{0})
		if err := receiver.checkRemoval(noLink); err != nil {
			t.Errorf("payload without links: %v", err)
		}
	})
	t.Run("attached link names another link", func(t *testing.T) {
		// R-11: only the notice's link digest is compared with the link in force. An attached link with
		// another body, signed by the group key, is parsed and verified, and it is accepted.
		held, err := parseObject(ObjectLink, g.SignedLink())
		check(t, err)
		other := slices.Clone(held.body)
		other[len(other)-1] ^= 1
		otherSigned, err := signObject(f.groupKey, labelSignLink, other)
		check(t, err)
		withOther := noticePayload(t, f.groupKey, body, otherSigned)
		if err := receiver.checkRemoval(withOther); err != nil {
			t.Errorf("attached link with another digest: %v", err)
		}
	})
	t.Run("no base in force", func(t *testing.T) {
		noBase := groupAs(t, g, memberIdentity(t, 0x31))
		s := *noBase.list.state
		s.base = nil
		noBase.list.state = &s
		checkCode(t, noBase.checkRemoval(payload), CodeKeyMismatch)
	})
	t.Run("checks change nothing", func(t *testing.T) {
		before := receiver.Members()
		_ = receiver.checkRemoval(payload)
		if !reflect.DeepEqual(receiver.Members(), before) {
			t.Error("checkRemoval changed the member list")
		}
	})
}
