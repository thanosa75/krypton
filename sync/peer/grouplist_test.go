package peer

// Inputs: the scenario group of group_test.go in a fresh memoryStore, the fixtures of
// memberlist_test.go, and the signed objects that these tests make with fixed seeds. Outputs:
// pass or fail of each test. Calls: Apply, Members, LoadGroup, SignedBase, decodeChanges and
// encodeChanges. Nothing here uses the network, no test sleeps, and no test runs in parallel.
// The obligations L-1 to L-12 of grouplist.go are named in the comment of each test.

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// asObject returns a signed object of the test as another device sends it.
func asObject(o *signedObject) SignedObject {
	return SignedObject{Kind: o.kind, Bytes: o.raw}
}

// scenarioWith returns the scenario group in a new store, with the fixtures of the tests.
// The identifier of the group must be the one of the fixtures, or the signed objects would not fit it.
func scenarioWith(t *testing.T) (*memoryStore, *Group, *listFixture) {
	t.Helper()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)
	f := fixtures(t)
	if g.ID() != GroupID(f.group) {
		t.Fatalf("the group identifier %s is not the one of the fixtures", g.ID())
	}
	return store, g, f
}

// mustApply applies the objects and fails the test on an error. It returns the refusals.
func mustApply(t *testing.T, g *Group, objects ...SignedObject) []Refusal {
	t.Helper()
	refusals, err := g.Apply(t.Context(), objects)
	if err != nil {
		t.Fatal(err)
	}
	return refusals
}

// TestApplyAddsDeviceAndLoads checks L-5: an addition of a further device, signed by the admin,
// is stored with the base in one Replace, shows in Members, and is read back by LoadGroup.
func TestApplyAddsDeviceAndLoads(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)

	if refusals := mustApply(t, g, asObject(f.addition(t, f.admin, laptop.entry))); len(refusals) != 0 {
		t.Fatalf("refusals %v for a valid addition", refusals)
	}
	members := g.Members()
	if len(members.Devices) != 2 {
		t.Fatalf("the list has %d devices, want 2", len(members.Devices))
	}
	dev := deviceIn(t, members, laptop.entry.id)
	if dev.Name != "Laptop 2" || !bytes.Equal(dev.TransportKey, laptop.entry.transport) {
		t.Fatalf("the added device is %+v", dev)
	}
	if store.replaces != 1 {
		t.Fatalf("%d Replace calls, want 1", store.replaces)
	}

	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Members(), members) {
		t.Fatal("LoadGroup gives another member list than Apply held")
	}
	if !bytes.Equal(loaded.SignedBase(), g.SignedBase()) {
		t.Fatal("LoadGroup gives another base than Apply held")
	}
}

// TestApplyUpdateAndRecordShowInMembers checks that the network data of a device, from its update and its
// record, is in the member list after Apply and after LoadGroup.
func TestApplyUpdateAndRecordShowInMembers(t *testing.T) {
	store, g, f := scenarioWith(t)
	key := richNetworkKey()
	addrs := richAddresses(t)
	mustApply(t, g,
		asObject(f.update(t, f.admin, 1, key, 2)),
		asObject(f.record(t, f.admin, 1, 1, key, []uint16{1}, addrs)),
	)
	dev := deviceIn(t, g.Members(), f.admin.entry.id)
	if !bytes.Equal(dev.NetworkKey, key) {
		t.Fatal("the network key of the admin is not the one of its update")
	}
	if !reflect.DeepEqual(dev.Addresses, addrs) {
		t.Fatalf("the addresses of the admin are %v, want %v", dev.Addresses, addrs)
	}

	loaded, err := LoadGroup(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Members(), g.Members()) {
		t.Fatal("LoadGroup gives another member list than Apply held")
	}
}

// TestApplyRepeatWritesNothing checks L-4: an object that the list already holds changes neither
// the base nor the changes, so Apply makes no Replace and gives no error.
func TestApplyRepeatWritesNothing(t *testing.T) {
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	add := asObject(f.addition(t, f.admin, laptop.entry))
	mustApply(t, g, add)
	members := g.Members()
	replaces := store.replaces

	if _, err := g.Apply(t.Context(), []SignedObject{add}); err != nil {
		t.Fatalf("repeated addition: %v", err)
	}
	if store.replaces != replaces {
		t.Fatalf("a repeated addition called Replace %d more times", store.replaces-replaces)
	}
	if !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("a repeated addition changed the member list")
	}
}

// TestApplyNewBaseIsStoredAndLoaded checks that a newer base with the same keys replaces the base in force,
// and that LoadGroup reads it back with the member list it gives.
func TestApplyNewBaseIsStoredAndLoaded(t *testing.T) {
	store, g, f := scenarioWith(t)
	base := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry)).raw
	mustApply(t, g, SignedObject{Kind: ObjectBase, Bytes: base})
	if !bytes.Equal(g.SignedBase(), base) {
		t.Fatal("SignedBase is not the newer base")
	}
	if got := len(g.Members().Devices); got != 2 {
		t.Fatalf("the list has %d devices, want 2", got)
	}

	loaded, err := LoadGroup(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.SignedBase(), base) {
		t.Fatal("LoadGroup does not read the newer base")
	}
	if !reflect.DeepEqual(loaded.Members(), g.Members()) {
		t.Fatal("LoadGroup gives another member list than Apply held")
	}
}

// TestOlderBaseIsRefusedWithoutWrite checks that an older base is refused with OLDER_VERSION and that the
// refusal writes nothing (L-4).
func TestOlderBaseIsRefusedWithoutWrite(t *testing.T) {
	store, g, f := scenarioWith(t)
	v1 := g.SignedBase()
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry)).raw
	mustApply(t, g, SignedObject{Kind: ObjectBase, Bytes: v2})
	replaces := store.replaces

	refusals := mustApply(t, g, SignedObject{Kind: ObjectBase, Bytes: v1})
	o, err := parseObject(ObjectBase, v1)
	check(t, err)
	want := []Refusal{{Code: OlderVersion, Kind: ObjectBase, Digest: o.digest}}
	if !reflect.DeepEqual(refusals, want) {
		t.Fatalf("refusals %v, want %v", refusals, want)
	}
	if store.replaces != replaces {
		t.Fatal("the refused older base was written")
	}
	if !bytes.Equal(g.SignedBase(), v2) {
		t.Fatal("the older base replaced the base in force")
	}
}

// TestDamagedListLeavesStoreUnchanged checks criterion 6 and L-1, L-2: a damaged, cut or oversized base or
// addition is refused in the same call as a valid update. A cut or oversized object is refused by the parser
// (L-1), a damaged one by merge (L-2, BadSignature). Either way the store, the list in memory and the number
// of Replace calls do not change.
func TestDamagedListLeavesStoreUnchanged(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	valid := asObject(f.update(t, f.admin, 1, richNetworkKey(), 1))
	addRaw := f.addition(t, f.admin, laptop.entry).raw
	baseRaw := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry)).raw
	last := func(b []byte) int { return len(b) - 1 }

	tests := []struct {
		name string
		bad  SignedObject
		want Code
	}{
		{"addition cut", SignedObject{Kind: ObjectAddition, Bytes: addRaw[:len(addRaw)-1]}, MalformedObject},
		{"addition too large", SignedObject{Kind: ObjectAddition, Bytes: make([]byte, maxAdditionSigned+1)}, LimitExceeded},
		{"addition damaged", SignedObject{Kind: ObjectAddition, Bytes: flipByte(addRaw, last(addRaw))}, BadSignature},
		{"base cut", SignedObject{Kind: ObjectBase, Bytes: baseRaw[:len(baseRaw)-1]}, MalformedObject},
		{"base too large", SignedObject{Kind: ObjectBase, Bytes: make([]byte, maxBaseSigned+1)}, LimitExceeded},
		{"base damaged", SignedObject{Kind: ObjectBase, Bytes: flipByte(baseRaw, last(baseRaw))}, BadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := groupSnapshot(store)
			members := g.Members()
			replaces := store.replaces
			_, err := g.Apply(ctx, []SignedObject{valid, tc.bad})
			if codeOf(err) != tc.want {
				t.Fatalf("error %v, want %s", err, tc.want)
			}
			if !sameSnapshot(before, groupSnapshot(store)) {
				t.Fatal("the store changed")
			}
			if !reflect.DeepEqual(g.Members(), members) {
				t.Fatal("the member list in memory changed")
			}
			if store.replaces != replaces {
				t.Fatal("Replace was called")
			}
		})
	}
}

// TestApplyKeysMissing checks L-3: a base with another group key number, or with another key check, is not
// opened here. It gives KEYS_MISSING and changes nothing.
func TestApplyKeysMissing(t *testing.T) {
	f := fixtures(t)
	otherCheck := f.baseOf(2, 1, f.admin.entry, f.phone.entry)
	otherCheck.head.keyCheck = flipByte(f.check, 0)
	tests := map[string]baseBody{
		"key number": f.baseOf(2, 2, f.admin.entry, f.phone.entry),
		"key check":  otherCheck,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			store, g, _ := scenarioWith(t)
			base := f.sealBase(t, body).raw
			before := groupSnapshot(store)
			baseBefore := g.SignedBase()
			_, err := g.Apply(t.Context(), []SignedObject{{Kind: ObjectBase, Bytes: base}})
			if codeOf(err) != KeysMissing {
				t.Fatalf("error %v, want %s", err, KeysMissing)
			}
			if !sameSnapshot(before, groupSnapshot(store)) {
				t.Fatal("the store changed")
			}
			if !bytes.Equal(g.SignedBase(), baseBefore) {
				t.Fatal("the base in force changed")
			}
		})
	}
}

// TestMembersIsACopy checks L-6: Members returns a deep copy of the list in force, so that a change to the copy
// does not reach the list, and it gives nil for a nil or zero Group.
func TestMembersIsACopy(t *testing.T) {
	var nilGroup *Group
	if nilGroup.Members() != nil || (&Group{}).Members() != nil {
		t.Fatal("Members of a nil or zero Group is not nil")
	}
	_, g, _ := scenarioWith(t)
	want := g.Members()
	got := g.Members()
	got.GroupName = "changed"
	got.GroupSigningKey[0] ^= 0xff
	got.RelayRegions[0] = 9
	got.Devices[0].Name = "changed"
	got.Devices[0].TransportKey[0] ^= 0xff
	got.Devices[0].Addresses = append(got.Devices[0].Addresses, netip.AddrPort{})
	if !reflect.DeepEqual(g.Members(), want) {
		t.Fatal("a change to the copy from Members reached the list in force")
	}
}

// TestApplyAndMembersConcurrent checks L-7: Apply and Members run in parallel on one Group with real objects.
// Every Members call sees the list with one or two devices, never a partial one, and the end state has both.
func TestApplyAndMembersConcurrent(t *testing.T) {
	ctx := t.Context()
	_, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	objects := []SignedObject{
		asObject(f.addition(t, f.admin, laptop.entry)),
		asObject(f.update(t, f.admin, 1, richNetworkKey(), 1)),
	}

	errs := make(chan error, 5)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 5 {
			if _, err := g.Apply(ctx, objects); err != nil {
				errs <- err
				return
			}
		}
	}()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if n := len(g.Members().Devices); n != 1 && n != 2 {
					errs <- fmt.Errorf("Members has %d devices", n)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := len(g.Members().Devices); n != 2 {
		t.Fatalf("after Apply the list has %d devices, want 2", n)
	}
}

// otherGroupChanges returns a stored changes item that holds an addition of another group, signed with the
// record-signing key of the admin. LoadGroup refuses it, because its group is not the one of the base.
func otherGroupChanges(t testing.TB) []byte {
	t.Helper()
	f := fixtures(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	other := [identifierLength]byte(pattern(0x5e, identifierLength))
	body, err := encodeAddition(other, f.admin.entry.id, laptop.entry)
	check(t, err)
	o, err := seal(ObjectAddition, f.admin.record, body)
	check(t, err)
	return encodedChanges(t, o)
}

// TestApplyStoreFailureKeepsList checks L-5: when the Replace fails, Apply gives CodeStoreFailed and the list
// in memory is the old one. The same call succeeds once the store works again.
func TestApplyStoreFailureKeepsList(t *testing.T) {
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	add := asObject(f.addition(t, f.admin, laptop.entry))
	members := g.Members()

	store.replErr = errors.New("disk full")
	if _, err := g.Apply(t.Context(), []SignedObject{add}); codeOf(err) != CodeStoreFailed {
		t.Fatalf("error %v, want %s", err, CodeStoreFailed)
	}
	if !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("the member list changed although the store failed")
	}

	store.replErr = nil
	mustApply(t, g, add)
	if got := len(g.Members().Devices); got != 2 {
		t.Fatalf("after the store works, the list has %d devices, want 2", got)
	}
}

// TestApplyWhileLocked checks S-9: the base and the changes are public, so Apply works while the store is
// locked, and LoadGroup reads them while it is locked too.
func TestApplyWhileLocked(t *testing.T) {
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)

	store.lock()
	defer store.unlock()
	mustApply(t, g, asObject(f.addition(t, f.admin, laptop.entry)))
	loaded, err := LoadGroup(t.Context(), store)
	if err != nil {
		t.Fatalf("LoadGroup while locked: %v", err)
	}
	if !reflect.DeepEqual(loaded.Members(), g.Members()) {
		t.Fatal("LoadGroup while locked gives another member list")
	}
}

// TestSameVersionBasesConvergeOnOneBase checks M-3 through Apply: two bases of the same version are
// held by two devices in opposite orders. Both give the base with the lower digest, and each refuses the
// other with SAME_VERSION_LOST, named by the digest of the loser.
func TestSameVersionBasesConvergeOnOneBase(t *testing.T) {
	f := fixtures(t)
	family := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry)).raw
	other := f.baseOf(2, 1, f.admin.entry, f.phone.entry)
	other.groupName = "Household"
	household := f.sealBase(t, other).raw

	fo, err := parseObject(ObjectBase, family)
	check(t, err)
	ho, err := parseObject(ObjectBase, household)
	check(t, err)
	winner, loser := fo, ho
	if byDigest(ho, fo) < 0 {
		winner, loser = ho, fo
	}

	run := func(order ...[]byte) (*Group, []Refusal) {
		_, g, _ := scenarioWith(t)
		var all []Refusal
		for _, raw := range order {
			all = append(all, mustApply(t, g, SignedObject{Kind: ObjectBase, Bytes: raw})...)
		}
		return g, all
	}
	gA, refusalsA := run(family, household)
	gB, refusalsB := run(household, family)

	// The version-1 base of the scenario is held too, so each order also refuses it with OLDER_VERSION.
	// Only the SAME_VERSION_LOST refusals are compared here.
	want := []Refusal{{Code: SameVersionLost, Kind: ObjectBase, Digest: loser.digest}}
	for name, pair := range map[string]struct {
		g        *Group
		refusals []Refusal
	}{"first order": {gA, refusalsA}, "second order": {gB, refusalsB}} {
		if !bytes.Equal(pair.g.SignedBase(), winner.raw) {
			t.Fatalf("%s: the base in force is not the one with the lower digest", name)
		}
		var same []Refusal
		for _, r := range pair.refusals {
			switch r.Code {
			case SameVersionLost:
				same = append(same, r)
			case OlderVersion:
			default:
				t.Fatalf("%s: unexpected refusal %v", name, r)
			}
		}
		if !reflect.DeepEqual(same, want) {
			t.Fatalf("%s: SAME_VERSION_LOST refusals %v, want %v", name, same, want)
		}
	}
}

// TestDamagedStoredChangesRefused checks criterion 6 for the stored changes: a damaged changes item makes
// LoadGroup refuse the group with CodeKeyMismatch, and an intact one loads.
func TestDamagedStoredChangesRefused(t *testing.T) {
	ctx := t.Context()
	intact, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	mustApply(t, g, asObject(f.addition(t, f.admin, laptop.entry)))
	changes := intact.raw(changesName)
	if _, err := LoadGroup(ctx, cloneStore(intact)); err != nil {
		t.Fatalf("intact changes: %v", err)
	}

	tests := []struct {
		name  string
		value []byte
		want  Code
	}{
		{"format unknown", append([]byte{changesFormat + 1}, changes[1:]...), CodeKeyMismatch},
		{"kind not stored", append([]byte{changesFormat, byte(ObjectBase)}, changes[2:]...), CodeKeyMismatch},
		{"last byte cut", changes[:len(changes)-1], CodeKeyMismatch},
		{"signature flipped", flipByte(changes, len(changes)-1), CodeKeyMismatch},
		{"empty", []byte{}, CodeKeyMismatch},
		{"addition of another group", otherGroupChanges(t), CodeKeyMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := cloneStore(intact)
			store.set(changesName, tc.value)
			loaded, err := LoadGroup(ctx, store)
			if loaded != nil || codeOf(err) != tc.want {
				t.Fatalf("group %v, error %v; want %s", loaded, err, tc.want)
			}
		})
	}
}

// TestStoredChangesLimit checks L-8: a changes item larger than maxStoredChanges is refused before it is
// read into memory.
func TestStoredChangesLimit(t *testing.T) {
	intact, _, _ := scenarioWith(t)
	store := cloneStore(intact)
	store.set(changesName, make([]byte, maxStoredChanges+1))
	if _, err := LoadGroup(t.Context(), store); err == nil {
		t.Fatal("LoadGroup accepted a changes item over the limit")
	}
}

// TestDecodeChangesRefusesCutHead checks L-8 for the decoder alone: a head that is cut, a length beyond the
// remaining bytes and a kind that is not stored give MALFORMED_OBJECT, and the empty item is malformed too.
func TestDecodeChangesRefusesCutHead(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":           {},
		"head cut":        {changesFormat, byte(ObjectAddition), 0, 0},
		"length too big":  {changesFormat, byte(ObjectAddition), 0, 0, 0, 9, 1},
		"kind not stored": {changesFormat, byte(ObjectLink), 0, 0, 0, 0},
	} {
		if _, err := decodeChanges(b); codeOf(err) != MalformedObject {
			t.Errorf("%s: error %v, want %s", name, err, MalformedObject)
		}
	}
	if _, err := decodeChanges([]byte{changesFormat + 1}); codeOf(err) != UnknownFormat {
		t.Errorf("unknown format: error %v, want %s", err, UnknownFormat)
	}
	if changes, err := decodeChanges([]byte{changesFormat}); err != nil || len(changes) != 0 {
		t.Errorf("no changes: %v, %v", changes, err)
	}
}

// FuzzDecodeChanges checks L-8: decodeChanges never panics, each error has a code, and any input it accepts
// is written back by encodeChanges as the same bytes.
func FuzzDecodeChanges(f *testing.F) {
	fx := fixtures(f)
	f.Add(encodedChanges(f))
	f.Add(encodedChanges(f, fx.addition(f, fx.admin, fx.phone.entry)))
	f.Add(encodedChanges(f, fx.update(f, fx.admin, 1, richNetworkKey(), 1)))
	f.Add(encodedChanges(f, sealNotice(f, fx.groupKey, fx.noticeBody(1, fx.phone.entry.id, 1))))
	f.Add([]byte{})
	f.Add([]byte{changesFormat, byte(ObjectUpdate), 0, 0, 0, 1, 0xff})

	f.Fuzz(func(t *testing.T, b []byte) {
		changes, err := decodeChanges(b)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) || e.Code == "" {
				t.Fatalf("error %v has no code", err)
			}
			return
		}
		if got := encodedChanges(t, changes...); !bytes.Equal(got, b) {
			t.Fatalf("accepted %x is written back as %x", b, got)
		}
	})
}

// encodedChanges returns encodeChanges of the objects, and fails the test when it gives an error.
func encodedChanges(t testing.TB, changes ...*signedObject) []byte {
	t.Helper()
	b, err := encodeChanges(changes)
	check(t, err)
	return b
}

// TestApplyAndConfirmWritesOnce checks L-9 and L-4: the first call takes the addition and makes this device's
// confirmation of the base in force in one Replace, and the repeat writes nothing and gives the same bytes.
// The confirmation shows in the member list, and LoadGroup reads the same confirmed version back.
func TestApplyAndConfirmWritesOnce(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	add := asObject(f.addition(t, f.admin, laptop.entry))
	own := g.identity.DeviceID()

	replaces := store.replaces
	signed, list, refusals, err := g.applyAndConfirm(ctx, []SignedObject{add})
	if err != nil || len(refusals) != 0 {
		t.Fatalf("applyAndConfirm: error %v, refusals %v", err, refusals)
	}
	if store.replaces != replaces+1 {
		t.Fatalf("%d Replace calls, want 1", store.replaces-replaces)
	}
	if got := deviceIn(t, &list, own).ConfirmedVersion; got != 1 {
		t.Fatalf("own device shows confirmed version %d, want 1", got)
	}
	deviceIn(t, &list, laptop.entry.id)

	replaces = store.replaces
	again, list2, _, err := g.applyAndConfirm(ctx, []SignedObject{add})
	if err != nil {
		t.Fatalf("repeated applyAndConfirm: %v", err)
	}
	if store.replaces != replaces {
		t.Fatalf("a repeated call called Replace %d more times", store.replaces-replaces)
	}
	if !bytes.Equal(signed, again) {
		t.Fatal("a repeated call gave other confirmation bytes")
	}
	if !reflect.DeepEqual(list, list2) {
		t.Fatal("a repeated call gave another member list")
	}

	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if got := deviceIn(t, loaded.Members(), own).ConfirmedVersion; got != 1 {
		t.Fatalf("after LoadGroup the own device shows confirmed version %d, want 1", got)
	}
}

// TestApplyAndConfirmStoreFailureKeepsList checks L-9 and L-5: when the Replace fails, applyAndConfirm returns
// CodeStoreFailed, and neither the store nor the list in memory changes.
func TestApplyAndConfirmStoreFailureKeepsList(t *testing.T) {
	ctx := t.Context()
	store, g, f := scenarioWith(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	before := groupSnapshot(store)
	members := g.Members()

	store.replErr = errors.New("disk full")
	_, _, _, err = g.applyAndConfirm(ctx, []SignedObject{asObject(f.addition(t, f.admin, laptop.entry))})
	if codeOf(err) != CodeStoreFailed {
		t.Fatalf("error %v, want %s", err, CodeStoreFailed)
	}
	if !sameSnapshot(before, groupSnapshot(store)) {
		t.Fatal("the store changed although the Replace failed")
	}
	if !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("the member list changed although the Replace failed")
	}
}

// TestApplyAndConfirmKeysMissingConfirmsOldBase checks L-3 and L-9: a base with another key number is not taken,
// and the returned error is KEYS_MISSING, but the confirmation names the base still in force.
func TestApplyAndConfirmKeysMissingConfirmsOldBase(t *testing.T) {
	f := fixtures(t)
	_, g, _ := scenarioWith(t)
	own := g.identity.DeviceID()
	base := f.sealBase(t, f.baseOf(2, 2, f.admin.entry, f.phone.entry)).raw
	baseBefore := g.SignedBase()

	_, list, _, err := g.applyAndConfirm(t.Context(), []SignedObject{{Kind: ObjectBase, Bytes: base}})
	if codeOf(err) != KeysMissing {
		t.Fatalf("error %v, want %s", err, KeysMissing)
	}
	if !bytes.Equal(g.SignedBase(), baseBefore) {
		t.Fatal("the base in force changed")
	}
	if got := deviceIn(t, &list, own).ConfirmedVersion; got != 1 {
		t.Fatalf("own device shows confirmed version %d, want the base in force (1)", got)
	}
}

// TestApplyAndConfirmNeedsIdentity checks that applyAndConfirm refuses a Group without an identity, and a
// Group that is nil, before it reads any object.
func TestApplyAndConfirmNeedsIdentity(t *testing.T) {
	_, g, _ := scenarioWith(t)
	noIdentity := &Group{store: g.store, id: g.id, list: g.list}
	if _, _, _, err := noIdentity.applyAndConfirm(t.Context(), nil); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("error %v, want %s", err, CodeInvalidArgument)
	}
	var nilGroup *Group
	if _, _, _, err := nilGroup.applyAndConfirm(t.Context(), nil); err == nil {
		t.Fatal("a nil Group gave no error")
	}
}

// TestApplyRefusesRecordOfOtherSigner checks M-14 and the signature rule of section 3.5: a device record that
// names the admin but is signed with the transport key of the phone is refused with BAD_SIGNATURE, and the
// list is unchanged.
func TestApplyRefusesRecordOfOtherSigner(t *testing.T) {
	store, g, f := scenarioWith(t)
	body, err := encodeRecord(f.admin.entry.id, 1, 1, richNetworkKey(), pattern(0x93, networkKeyLength), []uint16{1}, richAddresses(t))
	check(t, err)
	forged, err := seal(ObjectDeviceRecord, f.phone.transport, body)
	check(t, err)
	before := groupSnapshot(store)
	members := g.Members()

	if _, err := g.Apply(t.Context(), []SignedObject{asObject(forged)}); codeOf(err) != BadSignature {
		t.Fatalf("error %v, want %s", err, BadSignature)
	}
	if !sameSnapshot(before, groupSnapshot(store)) || !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("a refused record changed the store or the list")
	}
}

// TestApplyRefusesLinks checks L-11: Apply refuses a create link and a recovery link with CODE_INVALID_ARGUMENT,
// after the parse, and neither the store nor the list changes. No link reaches the list of a group yet, neither
// through Apply nor through the exchange.
func TestApplyRefusesLinks(t *testing.T) {
	store, g, f := scenarioWith(t)
	create, err := parseObject(ObjectLink, vectorOf(t, groupsDocument, "link-create").output(t))
	check(t, err)
	links := []struct {
		name string
		obj  *signedObject
	}{{"create link", create}, {"recovery link", recoveryLinkObject(t, f)}}
	before := groupSnapshot(store)
	members := g.Members()

	for _, l := range links {
		if _, err := g.Apply(t.Context(), []SignedObject{asObject(l.obj)}); codeOf(err) != CodeInvalidArgument {
			t.Fatalf("%s: error %v, want %s", l.name, err, CodeInvalidArgument)
		}
	}
	if !sameSnapshot(before, groupSnapshot(store)) || !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("a refused link changed the store or the list")
	}
}

// TestApplyRefusesUpdateOfOtherSigner checks the same rule for an update: an update that names the admin but
// is signed with the transport key of the phone is refused with BAD_SIGNATURE, and nothing is written.
func TestApplyRefusesUpdateOfOtherSigner(t *testing.T) {
	store, g, f := scenarioWith(t)
	body, err := encodeUpdate(f.group, f.admin.entry.id, 1, richNetworkKey(), 1, "contact")
	check(t, err)
	forged, err := seal(ObjectUpdate, f.phone.transport, body)
	check(t, err)
	before := groupSnapshot(store)
	members := g.Members()

	if _, err := g.Apply(t.Context(), []SignedObject{asObject(forged)}); codeOf(err) != BadSignature {
		t.Fatalf("error %v, want %s", err, BadSignature)
	}
	if !sameSnapshot(before, groupSnapshot(store)) || !reflect.DeepEqual(g.Members(), members) {
		t.Fatal("a refused update changed the store or the list")
	}
}

// stateInForce returns the state in force of g, read under the mutex of its list.
func stateInForce(g *Group) *listState {
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	return g.list.state
}

// TestStoredChangesLimitCoversRemovals checks L-8 and M-22: the largest stored changes item has room for
// maxRemoved+maxKeptAside removal notices of the largest size, beside the other kinds of change.
func TestStoredChangesLimitCoversRemovals(t *testing.T) {
	removals := (maxRemoved + maxKeptAside) * (changeHeadLength + signedRemovalLength)
	if maxStoredChanges < 1+removals {
		t.Fatalf("maxStoredChanges is %d, want at least %d for the removal notices", maxStoredChanges, 1+removals)
	}
}

// holdsChange reports whether the state keeps a change with the kind and bytes of o.
func holdsChange(s *listState, o *signedObject) bool {
	return slices.ContainsFunc(s.changes, func(c *signedObject) bool { return c.kind == o.kind && bytes.Equal(c.raw, o.raw) })
}

// TestRemovalNoticeIsStoredAndLoaded checks L-5 and L-8: a removal notice that a new base makes effective is
// written with the changes in one Replace, and LoadGroup reads it back with the same member list.
func TestRemovalNoticeIsStoredAndLoaded(t *testing.T) {
	store, g, f := scenarioWith(t)
	mustApply(t, g, asObject(f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))))
	notice := sealNotice(t, f.groupKey, f.noticeBody(3, f.phone.entry.id, 3))
	mustApply(t, g, asObject(f.removingPhone(t, 3)), asObject(notice))
	if !holdsChange(stateInForce(g), notice) {
		t.Fatal("the removal notice is not kept after Apply")
	}
	if got := len(g.Members().Devices); got != 1 {
		t.Fatalf("the list has %d devices, want 1", got)
	}

	loaded, err := LoadGroup(t.Context(), store)
	check(t, err)
	if !holdsChange(stateInForce(loaded), notice) {
		t.Fatal("LoadGroup does not read the removal notice")
	}
	if !reflect.DeepEqual(loaded.Members(), g.Members()) {
		t.Fatal("LoadGroup gives another member list than Apply held")
	}
}

// TestRemovalNoticeChangesListDigest checks L-10: a kept removal notice is part of the list digest (G-48).
func TestRemovalNoticeChangesListDigest(t *testing.T) {
	_, g, f := scenarioWith(t)
	before := stateInForce(g).digest()
	mustApply(t, g, asObject(sealNotice(t, f.groupKey, f.noticeBody(1, f.phone.entry.id, 1))))
	if stateInForce(g).digest() == before {
		t.Fatal("a removal notice did not change the list digest")
	}
}

// TestWatcherIsCalledOncePerChange checks L-12: a watcher is called once with the state that a write makes
// in force, and not again for a repeated object or for a write that fails.
func TestWatcherIsCalledOncePerChange(t *testing.T) {
	store, g, f := scenarioWith(t)
	var calls []*listState
	key := &Session{}
	g.list.watchMu.Lock()
	g.list.watchers = map[*Session]func(*listState){
		key: func(s *listState) { calls = append(calls, s) },
	}
	g.list.watchMu.Unlock()

	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	add := asObject(f.addition(t, f.admin, laptop.entry))
	mustApply(t, g, add)
	if len(calls) != 1 || calls[0] != stateInForce(g) {
		t.Fatalf("after a change the watcher was called %d times, want once with the state in force", len(calls))
	}

	mustApply(t, g, add)
	if len(calls) != 1 {
		t.Fatalf("after a repeated object the watcher was called %d times, want 1", len(calls))
	}

	tablet, err := newListDevice("Tablet", f.person1, 0x33)
	check(t, err)
	store.replErr = errors.New("disk full")
	if _, err := g.Apply(t.Context(), []SignedObject{asObject(f.addition(t, f.admin, tablet.entry))}); err == nil {
		t.Fatal("a failed write gave no error")
	}
	store.replErr = nil
	if len(calls) != 1 {
		t.Fatalf("after a failed write the watcher was called %d times, want 1", len(calls))
	}
}

// TestListStateDigest checks L-10: the list digest of the state in force covers the link, the base
// and the kept changes, but not a device record (the list of G-48 holds none), and it changes with a
// confirmation.
func TestListStateDigest(t *testing.T) {
	_, g, f := scenarioWith(t)
	first := stateInForce(g)
	if first.base == nil {
		t.Fatal("the scenario group has no base")
	}
	if head := first.base.base.head; head.version != 1 || head.keyNumber != 1 {
		t.Fatalf("base has version %d and key number %d, want 1 and 1", head.version, head.keyNumber)
	}
	firstDigest := first.digest()
	if firstDigest != listDigest([][identifierLength]byte{first.linkDigest, first.base.digest}) {
		t.Fatal("the digest of a list with only a link and a base is not listDigest of those two")
	}

	mustApply(t, g, asObject(f.record(t, f.admin, 1, 1, richNetworkKey(), []uint16{1}, richAddresses(t))))
	if stateInForce(g).digest() != firstDigest {
		t.Fatal("a device record changed the list digest")
	}

	_, _, _, err := g.applyAndConfirm(t.Context(), nil)
	check(t, err)
	if stateInForce(g).digest() == firstDigest {
		t.Fatal("a confirmation did not change the list digest")
	}
}
