package peer

// Inputs: the scenario random source of group_test.go, the fixtures of memberlist_test.go, and
// the signed objects that these tests make with fixed seeds. Outputs: pass or fail of each test.
// Calls: SetRelayRegions, Apply, Members, SignedBase, LoadGroup, listState.merge, and the fixture
// helpers. Nothing here uses the network, and no test sleeps; the concurrency test waits on its
// goroutines only.

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// regionGroup returns a new group of the scenario in store, with the given relay regions.
func regionGroup(t *testing.T, store Store, regions []uint16) *Group {
	t.Helper()
	options := testOptions()
	options.RelayRegions = regions
	g, err := createGroup(t.Context(), store, options, scenarioRandom(pattern(0x6b, secretLength)))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// sameExceptRegions reports whether two member lists are equal, apart from their versions and relay regions.
func sameExceptRegions(a, b *MemberList) bool {
	x, y := *a, *b
	x.Version, x.RelayRegions = 0, nil
	y.Version, y.RelayRegions = 0, nil
	return reflect.DeepEqual(x, y)
}

// adminSigned returns the admin device of the scenario group, with the keys of the seeds 0x01 and 0x21
// that the scenario's random source gives it.
func adminSigned(t *testing.T) (transport, record *mldsa.PrivateKey) {
	t.Helper()
	return fixturePrivateKey(t, pattern(0x01, seedLength)), fixturePrivateKey(t, pattern(0x21, seedLength))
}

// TestSetRelayRegions checks N-29 on a group: the order 10, 4, 25 becomes 4, 25, 10 in a base of version
// 2, every other field stays, the change is still there after LoadGroup, and another device that merges
// the new base gets the same order.
func TestSetRelayRegions(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	before := g.Members()

	if err := g.SetRelayRegions(ctx, []uint16{4, 25, 10}); err != nil {
		t.Fatal(err)
	}
	after := g.Members()
	if after.Version != before.Version+1 {
		t.Fatalf("version %d, want %d", after.Version, before.Version+1)
	}
	if !slices.Equal(after.RelayRegions, []uint16{4, 25, 10}) {
		t.Fatalf("regions %v, want 4 25 10 in their order", after.RelayRegions)
	}
	if !sameExceptRegions(before, after) {
		t.Fatal("a field other than the version and the regions changed")
	}

	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Members(), after) {
		t.Fatal("LoadGroup does not give the list that was changed")
	}

	link, err := g.link.encode()
	if err != nil {
		t.Fatal(err)
	}
	gl, err := parseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := parseObject(ObjectBase, g.SignedBase())
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := newListState([identifierLength]byte(g.ID()), [identifierLength]byte(g.ID()), *gl).merge([]*signedObject{signed})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(other.list.RelayRegions, []uint16{4, 25, 10}) {
		t.Fatalf("another device has regions %v, want 4 25 10", other.list.RelayRegions)
	}
}

// TestSetRelayRegionsSameRegionsWritesNothing checks that regions equal to the held ones give nil,
// keep the version, and write nothing to the store.
func TestSetRelayRegionsSameRegionsWritesNothing(t *testing.T) {
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	base := g.SignedBase()
	writes := store.replaces

	if err := g.SetRelayRegions(t.Context(), []uint16{10, 4, 25}); err != nil {
		t.Fatalf("same regions refused: %v", err)
	}
	if g.Members().Version != 1 || !bytes.Equal(g.SignedBase(), base) || store.replaces != writes {
		t.Fatal("same regions changed the base or wrote the store")
	}
}

// TestSetRelayRegionsRefusesInvalidInput checks that regions which CreateGroup would refuse change nothing.
func TestSetRelayRegionsRefusesInvalidInput(t *testing.T) {
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	base := g.SignedBase()
	writes := store.replaces
	seventeen := make([]uint16, maxRelayRegions+1)
	for i := range seventeen {
		seventeen[i] = uint16(i + 1)
	}
	tests := map[string][]uint16{
		"17 regions":      seventeen,
		"region zero":     {4, 0},
		"duplicate":       {4, 25, 4},
		"duplicate, next": {4, 4},
	}
	for name, regions := range tests {
		t.Run(name, func(t *testing.T) {
			err := g.SetRelayRegions(t.Context(), regions)
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("error %v, want %s", err, CodeInvalidArgument)
			}
			if !bytes.Equal(g.SignedBase(), base) || store.replaces != writes {
				t.Fatal("refused regions changed the base or wrote the store")
			}
		})
	}
}

// TestSetRelayRegionsWhileLocked checks that a locked store gives CodeLocked and changes nothing.
func TestSetRelayRegionsWhileLocked(t *testing.T) {
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	base := g.SignedBase()
	writes := store.replaces

	store.lock()
	err := g.SetRelayRegions(t.Context(), []uint16{4, 25, 10})
	if codeOf(err) != CodeLocked {
		t.Fatalf("error %v, want %s", err, CodeLocked)
	}
	if !bytes.Equal(g.SignedBase(), base) || store.replaces != writes || g.Members().Version != 1 {
		t.Fatal("a locked store changed the base or was written")
	}
}

// TestSetRelayRegionsStoreFailure checks that a failed write leaves the list in memory unchanged, and
// that the same change then succeeds once the store works again, with the next version only.
func TestSetRelayRegionsStoreFailure(t *testing.T) {
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	before := g.Members()
	base := g.SignedBase()

	store.replErr = errors.New("disk full")
	err := g.SetRelayRegions(t.Context(), []uint16{4, 25, 10})
	if codeOf(err) != CodeStoreFailed {
		t.Fatalf("error %v, want %s", err, CodeStoreFailed)
	}
	if !reflect.DeepEqual(g.Members(), before) || !bytes.Equal(g.SignedBase(), base) {
		t.Fatal("a failed write changed the list in memory")
	}

	store.replErr = nil
	if err := g.SetRelayRegions(t.Context(), []uint16{4, 25, 10}); err != nil {
		t.Fatal(err)
	}
	if v := g.Members().Version; v != before.Version+1 {
		t.Fatalf("version %d after the retry, want %d", v, before.Version+1)
	}
}

// TestSetRelayRegionsKeepsLaterChanges checks that an addition and a device update that came after the
// base in force stay in force after the regions are changed.
func TestSetRelayRegionsKeepsLaterChanges(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	members := g.Members()
	transport, record := adminSigned(t)
	gid := [identifierLength]byte(g.ID())

	laptop, err := newListDevice("Laptop 2", members.People[0].ID[:], 0x31)
	check(t, err)
	body, err := encodeAddition(gid, members.Admin, laptop.entry)
	check(t, err)
	added, err := seal(ObjectAddition, record, body)
	check(t, err)
	mustApply(t, g, asObject(added))

	body, err = encodeUpdate(gid, members.Admin, 1, pattern(0x91, networkKeyLength), 7, "contact")
	check(t, err)
	updated, err := seal(ObjectUpdate, transport, body)
	check(t, err)
	mustApply(t, g, asObject(updated))

	if err := g.SetRelayRegions(ctx, []uint16{4, 25, 10}); err != nil {
		t.Fatal(err)
	}
	got := g.Members()
	if !slices.Equal(got.RelayRegions, []uint16{4, 25, 10}) {
		t.Fatalf("regions %v, want 4 25 10", got.RelayRegions)
	}
	deviceIn(t, got, laptop.entry.id)
	if dev := deviceIn(t, got, members.Admin); !slices.Equal(dev.RelayRegions, []uint16{7}) {
		t.Fatalf("the update of the admin device is lost: its regions are %v", dev.RelayRegions)
	}
	if len(got.Devices) != 2 {
		t.Fatalf("the list has %d devices, want 2", len(got.Devices))
	}
}

// TestOnlyTheAdministeringDeviceChangesRegions checks criterion 6 on the member list of another device:
// the base of the phone, signed with the phone's record key or with a fresh key, or carrying the old
// signature on changed bytes, is refused with BadSignature and the regions stay. The admin's base is
// accepted, and an update of the phone changes only the regions of that device.
func TestOnlyTheAdministeringDeviceChangesRegions(t *testing.T) {
	f := fixtures(t)
	b := f.baseOf(1, 1, f.admin.entry, f.phone.entry)
	b.relayRegions = []uint16{10, 4, 25}
	held := f.sealBase(t, b)
	s := mergeAll(t, f.state(), []*signedObject{held})

	changed := b
	changed.head.version = 2
	changed.relayRegions = []uint16{4, 25, 10}
	body, err := changed.encode()
	check(t, err)

	// The admin's base is accepted, so that the refusals below are not caused by the bytes.
	valid := f.sealBase(t, changed)
	if got := mergeAll(t, s, []*signedObject{valid}); !slices.Equal(got.list.RelayRegions, []uint16{4, 25, 10}) {
		t.Fatalf("the admin's base gives regions %v, want 4 25 10", got.list.RelayRegions)
	}

	ownKey, err := seal(ObjectBase, f.phone.record, body)
	check(t, err)
	fresh, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pattern(0x55, seedLength))
	check(t, err)
	freshKey, err := seal(ObjectBase, fresh, body)
	check(t, err)
	oldSignature, err := parseObject(ObjectBase, slices.Concat(body, held.signature))
	check(t, err)

	forgeries := map[string]*signedObject{"own record key": ownKey, "fresh key": freshKey, "old signature": oldSignature}
	for name, forged := range forgeries {
		next, _, err := s.merge([]*signedObject{forged})
		if codeOf(err) != BadSignature {
			t.Fatalf("%s: error %v, want %s", name, err, BadSignature)
		}
		if next != nil {
			t.Fatalf("%s: a state was returned for a refused base", name)
		}
	}
	if got := s.list.RelayRegions; !slices.Equal(got, []uint16{10, 4, 25}) {
		t.Fatalf("the regions changed to %v after the refusals", got)
	}

	upd := f.update(t, f.phone, 1, pattern(0x91, networkKeyLength), 7)
	next := mergeAll(t, s, []*signedObject{upd})
	if !slices.Equal(next.list.RelayRegions, []uint16{10, 4, 25}) {
		t.Fatalf("an update of the phone changed the list regions to %v", next.list.RelayRegions)
	}
	if dev := deviceIn(t, next.list, f.phone.entry.id); !slices.Equal(dev.RelayRegions, []uint16{7}) {
		t.Fatalf("the phone's regions are %v, want 7 from its own update", dev.RelayRegions)
	}
}

// TestSetRelayRegionsAndApplyConcurrently runs SetRelayRegions and Apply at the same time under the
// race detector: every change is kept, so the final version counts every regions change and every
// addition is in the list.
func TestSetRelayRegionsAndApplyConcurrently(t *testing.T) {
	const rounds = 8
	store := newMemoryStore()
	g := regionGroup(t, store, []uint16{10, 4, 25})
	members := g.Members()
	_, record := adminSigned(t)
	gid := [identifierLength]byte(g.ID())

	var additions []SignedObject
	for i := range rounds {
		laptop, err := newListDevice("Laptop", members.People[0].ID[:], byte(0x40+i))
		check(t, err)
		body, err := encodeAddition(gid, members.Admin, laptop.entry)
		check(t, err)
		added, err := seal(ObjectAddition, record, body)
		check(t, err)
		additions = append(additions, asObject(added))
	}

	// The orders alternate, so every call changes the regions; the last one is orders[(rounds-1)%2].
	orders := [][]uint16{{4, 25, 10}, {10, 4, 25}}
	var wg sync.WaitGroup
	errs := make(chan error, 2*rounds)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range rounds {
			if err := g.SetRelayRegions(t.Context(), orders[i%2]); err != nil {
				errs <- err
			}
		}
	}()
	go func() {
		defer wg.Done()
		for _, a := range additions {
			if _, err := g.Apply(t.Context(), []SignedObject{a}); err != nil {
				errs <- err
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	got := g.Members()
	if got.Version != 1+rounds {
		t.Fatalf("version %d, want %d: a regions change was lost", got.Version, 1+rounds)
	}
	if want := orders[(rounds-1)%2]; !slices.Equal(got.RelayRegions, want) {
		t.Fatalf("regions %v, want those of the last change, %v", got.RelayRegions, want)
	}
	if len(got.Devices) != 1+rounds {
		t.Fatalf("the list has %d devices, want %d: an addition was lost", len(got.Devices), 1+rounds)
	}
}
