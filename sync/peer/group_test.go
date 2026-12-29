package peer

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// errPutFailed is the failure of the faulty store in the tests.
var errPutFailed = errors.New("write failed")

// faultyStore is a Store whose Put of CreateGroup fails. failAt selects the item
// at which the write fails: below the number of items the Put fails before it
// stores anything (S-2); at or past it the items are stored and the error is
// returned anyway, as a store that loses its reply would do.
type faultyStore struct {
	*memoryStore
	failAt int
}

// Put fails as described on faultyStore.
func (s faultyStore) Put(ctx context.Context, items []Item) error {
	if s.failAt < len(items) {
		return errPutFailed
	}
	if err := s.memoryStore.Put(ctx, items); err != nil {
		return err
	}
	return errPutFailed
}

// repeatReader gives the bytes of b again and again, so that every seed of a test has the marker in it.
type repeatReader struct {
	b []byte
	i int
}

// Read fills p from the repeated bytes. It never fails.
func (r *repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b[r.i%len(r.b)]
		r.i++
	}
	return len(p), nil
}

// scenarioSizes are the sizes of the random reads of createGroup, in their order (identity seeds, group key, group signing seed, recovery secret, person).
var scenarioSizes = []int{
	seedLength, seedLength, seedLength, seedLength, seedLength,
	secretLength, seedLength, secretLength, personLength,
}

// scenarioRandom returns the random bytes of the scenario of doc/vectors: the
// identity seeds 0x01, 0x21, 0x41, 0x61 and a network seed of 0x99 (which the
// vectors do not give), the group key, the group signing seed 0x0b, the recovery
// secret 0x07 and the person identifier 0xf1.
func scenarioRandom(groupKey []byte) io.Reader {
	return io.MultiReader(
		bytes.NewReader(pattern(0x01, seedLength)),
		bytes.NewReader(pattern(0x21, seedLength)),
		bytes.NewReader(pattern(0x41, seedLength)),
		bytes.NewReader(pattern(0x61, seedLength)),
		bytes.NewReader(pattern(0x99, seedLength)),
		bytes.NewReader(groupKey),
		bytes.NewReader(pattern(0x0b, seedLength)),
		bytes.NewReader(pattern(0x07, secretLength)),
		bytes.NewReader(pattern(0xf1, personLength)),
	)
}

// testOptions returns the options of the scenario: one group name, one person, one device and one region.
func testOptions() GroupOptions {
	return GroupOptions{
		GroupName:    "Family",
		PersonName:   "Person one",
		DeviceName:   "Laptop",
		RelayRegions: []uint16{1},
	}
}

// newScenarioGroup makes the group of the scenario, with the group key 0x6b, in store.
func newScenarioGroup(t *testing.T, store Store) *Group {
	t.Helper()
	g, err := createGroup(t.Context(), store, testOptions(), scenarioRandom(pattern(0x6b, secretLength)))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// openedBase returns the head of the first base of a group, checked with the group signing key.
func openedBase(t *testing.T, g *Group) baseHead {
	t.Helper()
	body, err := openObject(g.link.groupSigning, labelSignBase, g.base)
	if err != nil {
		t.Fatal(err)
	}
	head, err := parseBaseHead(body)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// groupSnapshot copies every stored item of a store, so that a test can show that nothing changed.
func groupSnapshot(s *memoryStore) map[Name][]byte {
	out := make(map[Name][]byte)
	for n := range s.availabilities() {
		out[n] = s.raw(n)
	}
	return out
}

// sameSnapshot reports whether two snapshots hold the same items with the same bytes.
func sameSnapshot(a, b map[Name][]byte) bool {
	return maps.EqualFunc(a, b, bytes.Equal)
}

// TestCreateGroupMatchesVectors checks the create link, the group identifier, the
// recovery public keys and the key check of the scenario against the committed
// vectors. The create link and the identifier must match byte for byte (G-04).
func TestCreateGroupMatchesVectors(t *testing.T) {
	store := newMemoryStore()
	g := newScenarioGroup(t, store)

	// ML-DSA signing is randomised, so the signature bytes differ from the vector.
	// The body must match byte for byte, and the vector's signature must open with the group signing key.
	if want := vectorBytes(t, "groups.json", "link-create", "body"); !bytes.Equal(g.SignedLink()[:linkBodyLength], want) {
		t.Fatal("create link body differs from the vector link-create")
	}
	if _, err := openObject(g.link.groupSigning, labelSignLink, vectorBytes(t, "groups.json", "link-create", "")); err != nil {
		t.Fatalf("the vector link-create does not open with the group signing key: %v", err)
	}
	var wantID GroupID
	copy(wantID[:], vectorBytes(t, "groups.json", "group-identifier", ""))
	if g.ID() != wantID {
		t.Fatalf("group identifier = %s, want %s", g.ID(), wantID)
	}
	if want := vectorBytes(t, "groups.json", "recovery-signing-public-key", ""); !bytes.Equal(g.link.recoverySigning, want) {
		t.Fatal("recovery signing public key differs from the vector")
	}
	if want := vectorBytes(t, "groups.json", "recovery-receiving-public-key", ""); !bytes.Equal(g.link.recoveryReceiving, want) {
		t.Fatal("recovery receiving public key differs from the vector")
	}
	if want := vectorBytes(t, "groups.json", "key-check", ""); !bytes.Equal(openedBase(t, g).keyCheck, want) {
		t.Fatal("key check of the first base differs from the vector key-check")
	}
}

// TestCreateGroup checks what CreateGroup stores: 16 items in one Put, with the
// availability of each (S-2, P-01, Q-03, Q-30), no secret that is public, and
// copies of the signed objects that the caller cannot use to change the group.
func TestCreateGroup(t *testing.T) {
	store := newMemoryStore()
	g := newScenarioGroup(t, store)
	if store.putCount() != 1 {
		t.Fatalf("Put was called %d times, want once", store.putCount())
	}

	want := map[Name]Availability{
		nameOf(KeyGroup, false, 1):        OnlyOpen,
		nameOf(KeySessionPart, false, 1):  WhileLocked,
		nameOf(KeyGroupSigning, false, 0): OnlyOpen,
		recoveryName:                      OnlyOpen,
		linkName:                          Public,
		baseName:                          Public,
	}
	for _, key := range identityKeys {
		want[nameOf(key, false, 1)] = secretAvailability(key)
		want[nameOf(key, true, 1)] = Public
	}
	if got := store.availabilities(); !maps.Equal(got, want) {
		t.Fatalf("stored items = %v, want %v", got, want)
	}

	if !bytes.Equal(store.raw(linkName), g.SignedLink()) || !bytes.Equal(store.raw(baseName), g.SignedBase()) {
		t.Fatal("stored create link or first base differs from the returned copies")
	}
	if g.Identity() == nil || g.Identity().DeviceID() != g.link.admin {
		t.Fatal("the creating device is not the admin of the link")
	}

	// The returned slices are copies: changing them changes nothing.
	link := g.SignedLink()
	clear(link)
	if !bytes.Equal(store.raw(linkName), g.SignedLink()) || allZero(g.SignedLink()) {
		t.Fatal("changing a returned create link changed the group")
	}
	base := g.SignedBase()
	clear(base)
	if !bytes.Equal(store.raw(baseName), g.SignedBase()) || allZero(g.SignedBase()) {
		t.Fatal("changing a returned first base changed the group")
	}

	id, err := hex.DecodeString(g.ID().String())
	if err != nil || len(id) != identifierLength || g.ID().String() != strings.ToLower(g.ID().String()) {
		t.Fatalf("identifier %q is not 64 lowercase hexadecimal digits", g.ID().String())
	}
	if got := fmt.Sprint(g.ID()); got != g.ID().String() {
		t.Fatalf("identifier formats as %q", got)
	}
}

// TestCreateGroupTwiceGivesKeyExists checks that a second CreateGroup on the same
// store gives CodeKeyExists and changes nothing (S-3).
func TestCreateGroupTwiceGivesKeyExists(t *testing.T) {
	store := newMemoryStore()
	newScenarioGroup(t, store)
	before := groupSnapshot(store)

	_, err := CreateGroup(t.Context(), store, testOptions())
	if codeOf(err) != CodeKeyExists {
		t.Fatalf("second CreateGroup error = %v, want %s", err, CodeKeyExists)
	}
	if !sameSnapshot(before, groupSnapshot(store)) {
		t.Fatal("a refused CreateGroup changed the store")
	}
}

// TestCreateGroupFailsAtEachWrite checks that a write failure at any item leaves
// the store empty and gives no group (S-2). Index 16 is the write that stores
// everything and then reports an error: the group is then complete in the store,
// and the caller gets an error and no group.
func TestCreateGroupFailsAtEachWrite(t *testing.T) {
	for k := 0; k <= 16; k++ {
		inner := newMemoryStore()
		store := faultyStore{memoryStore: inner, failAt: k}
		g, err := createGroup(t.Context(), store, testOptions(), scenarioRandom(pattern(0x6b, secretLength)))
		if g != nil {
			t.Fatalf("k=%d: a group came back after a failed write", k)
		}
		if codeOf(err) != CodeStoreFailed || !errors.Is(err, errPutFailed) {
			t.Fatalf("k=%d: error = %v, want %s", k, err, CodeStoreFailed)
		}
		if k < 16 && len(inner.availabilities()) != 0 {
			t.Fatalf("k=%d: %d items were stored before the failure", k, len(inner.availabilities()))
		}
		if k == 16 && len(inner.availabilities()) != 16 {
			t.Fatalf("k=16: %d items stored, want 16", len(inner.availabilities()))
		}
	}
}

// TestCreateGroupFailsAtEachRandomRead checks that a random source that fails at
// any of the nine reads gives CodeKeyGeneration, stores nothing and returns no group.
func TestCreateGroupFailsAtEachRandomRead(t *testing.T) {
	before := 0
	for i, size := range scenarioSizes {
		store := newMemoryStore()
		g, err := createGroup(t.Context(), store, testOptions(), &limitedReader{left: before})
		if g != nil || codeOf(err) != CodeKeyGeneration || !errors.Is(err, errRandom) {
			t.Fatalf("read %d: group %v, error %v; want %s and the random failure", i, g, err, CodeKeyGeneration)
		}
		if store.putCount() != 0 || len(store.availabilities()) != 0 {
			t.Fatalf("read %d: the store was written", i)
		}
		before += size
	}
}

// TestCreateGroupRefusesOptions checks that bad options give CodeInvalidArgument
// before any random byte is read, so a random source that fails at once cannot
// change the answer (P-44, G-01).
func TestCreateGroupRefusesOptions(t *testing.T) {
	long := strings.Repeat("a", 201)
	tests := map[string]GroupOptions{
		"group name too long":   {GroupName: long},
		"person name too long":  {PersonName: long},
		"device name too long":  {DeviceName: strings.Repeat("b", 101)},
		"group name not UTF-8":  {GroupName: "\xff"},
		"too many regions":      {RelayRegions: make([]uint16, 17)},
		"region given twice":    {RelayRegions: []uint16{4, 4}},
		"regions with a repeat": {RelayRegions: []uint16{9, 1, 9}},
	}
	for name, options := range tests {
		t.Run(name, func(t *testing.T) {
			store := newMemoryStore()
			g, err := createGroup(t.Context(), store, options, &limitedReader{left: 0})
			if g != nil || codeOf(err) != CodeInvalidArgument {
				t.Fatalf("group %v, error %v; want %s", g, err, CodeInvalidArgument)
			}
			if store.putCount() != 0 {
				t.Fatal("the store was written")
			}
		})
	}
}

// TestCreateGroupAcceptsLimits checks that the longest texts and sixteen distinct
// regions are accepted, and that the caller's region slice is not reordered.
func TestCreateGroupAcceptsLimits(t *testing.T) {
	regions := []uint16{3, 1, 2}
	options := GroupOptions{
		GroupName:    strings.Repeat("g", 200),
		PersonName:   strings.Repeat("p", 200),
		DeviceName:   strings.Repeat("d", 100),
		RelayRegions: regions,
	}
	if _, err := createGroup(t.Context(), newMemoryStore(), options, scenarioRandom(pattern(0x6b, secretLength))); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(regions, []uint16{3, 1, 2}) {
		t.Fatalf("the caller's regions were reordered: %v", regions)
	}

	sixteen := make([]uint16, 16)
	for i := range sixteen {
		sixteen[i] = uint16(i + 1)
	}
	options.RelayRegions = sixteen
	if _, err := createGroup(t.Context(), newMemoryStore(), options, scenarioRandom(pattern(0x6b, secretLength))); err != nil {
		t.Fatalf("sixteen regions refused: %v", err)
	}
}

// TestLockedGroup checks that a locked group loads, that the session part is
// usable while locked (S-6), and that the kit is refused while locked. It uses
// the group key of the vector group-session-part of peer.json.
func TestLockedGroup(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g, err := createGroup(ctx, store, testOptions(), scenarioRandom(pattern(0x70, secretLength)))
	if err != nil {
		t.Fatal(err)
	}
	wantPart := vectorBytes(t, "peer.json", "group-session-part", "")
	if !bytes.Equal(store.raw(nameOf(KeySessionPart, false, 1)), wantPart) {
		t.Fatal("stored session part differs from the vector group-session-part")
	}

	store.lock()
	locked, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatalf("LoadGroup while locked: %v", err)
	}
	if locked.ID() != g.ID() {
		t.Fatal("the locked group has another identifier")
	}
	if _, err := locked.KitText(ctx); codeOf(err) != CodeLocked {
		t.Fatalf("KitText while locked: error %v, want %s", err, CodeLocked)
	}
	if checked, err := locked.KitChecked(ctx); checked || err != nil {
		t.Fatalf("KitChecked while locked = %v, %v; want false, nil", checked, err)
	}
	if err := locked.CheckKit(ctx, []byte(kitTextExample)); codeOf(err) != CodeLocked {
		t.Fatalf("CheckKit while locked: error %v, want %s", err, CodeLocked)
	}
	if store.raw(recoveryName) == nil {
		t.Fatal("a refused CheckKit removed the recovery secret")
	}

	store.unlock()
	open, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatalf("LoadGroup when open: %v", err)
	}
	if open.Identity().DeviceID() != g.Identity().DeviceID() {
		t.Fatal("the loaded device differs from the created one")
	}
}

// TestTwoGroupsShareNoKey checks that two groups made with real randomness share
// no identifier, no public key and no secret (N-01, G-04).
func TestTwoGroupsShareNoKey(t *testing.T) {
	ctx := t.Context()
	a, b := newMemoryStore(), newMemoryStore()
	ga, err := CreateGroup(ctx, a, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	gb, err := CreateGroup(ctx, b, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if ga.ID() == gb.ID() {
		t.Fatal("two groups have the same identifier")
	}
	if ga.Identity().DeviceID() == gb.Identity().DeviceID() {
		t.Fatal("two groups have the same device identifier")
	}
	for name := range a.availabilities() {
		if name.Public {
			continue
		}
		if bytes.Equal(a.raw(name), b.raw(name)) {
			t.Fatalf("%s is the same secret in both groups", name.String())
		}
	}
	for name, av := range a.availabilities() {
		if av == Public {
			continue
		}
		for other, value := range b.availabilities() {
			if other.Key == name.Key && other.Public == name.Public {
				continue
			}
			if value != Public && bytes.Equal(a.raw(name), b.raw(other)) {
				t.Fatalf("%s of one group equals %s of the other", name.String(), other.String())
			}
		}
	}
}

// TestKitCheck checks the kit of the scenario: its text is the vector of kit_test
// (G-06, G-07), the check removes the recovery secret (S-8), a second check is no
// error, and the kit is refused afterwards with CodeKeyMissing. The typed text
// may be lowercase, without hyphens and with spaces and line ends.
func TestKitCheck(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)

	kit, err := g.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(kit.Bytes()) != kitTextExample {
		t.Fatalf("kit text = %q, want the vector text", kit.Bytes())
	}
	typed := bytes.Clone(kit.Bytes())
	kit.Erase()
	if kit.Bytes() != nil {
		t.Fatal("Erase kept the kit text")
	}

	if checked, err := g.KitChecked(ctx); checked || err != nil {
		t.Fatalf("KitChecked before the check = %v, %v", checked, err)
	}
	if err := g.CheckKit(ctx, typed); err != nil {
		t.Fatalf("CheckKit: %v", err)
	}
	clear(typed)
	if store.raw(recoveryName) != nil {
		t.Fatal("the recovery secret is still stored after the check")
	}
	if checked, err := g.KitChecked(ctx); !checked || err != nil {
		t.Fatalf("KitChecked after the check = %v, %v", checked, err)
	}
	if _, err := g.KitText(ctx); codeOf(err) != CodeKeyMissing {
		t.Fatalf("KitText after the check: error %v, want %s", err, CodeKeyMissing)
	}
	if err := g.CheckKit(ctx, []byte(kitTextExample)); err != nil {
		t.Fatalf("a second CheckKit gave %v, want no error", err)
	}

	// A second store with the same scenario holds the same group. Its kit is typed
	// in lowercase, without hyphens, with spaces and line ends.
	other := newMemoryStore()
	g2 := newScenarioGroup(t, other)
	plain := strings.ToLower(strings.ReplaceAll(kitTextExample, "-", ""))
	variant := " " + plain[:28] + " \r\n" + plain[28:] + "\n"
	if err := g2.CheckKit(ctx, []byte(variant)); err != nil {
		t.Fatalf("CheckKit with the variant text: %v", err)
	}
}

// TestWrongKit checks that a kit of another secret, of another group and of
// garbage gives CodeWrongKit, and that none of them removes the recovery secret.
func TestWrongKit(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)

	other := groupKit(fixtureKitPlain(fixtureKitRaw(1, pattern(0x08, secretLength))))
	requireWrongKit(t, g.CheckKit(ctx, []byte(other)))

	foreign, err := CreateGroup(ctx, newMemoryStore(), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	foreignKit, err := foreign.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	requireWrongKit(t, g.CheckKit(ctx, foreignKit.Bytes()))
	foreignKit.Erase()

	requireWrongKit(t, g.CheckKit(ctx, []byte("not a kit")))
	requireWrongKit(t, g.CheckKit(ctx, nil))

	if store.raw(recoveryName) == nil {
		t.Fatal("a wrong kit removed the recovery secret")
	}
	if checked, err := g.KitChecked(ctx); checked || err != nil {
		t.Fatalf("KitChecked after wrong kits = %v, %v", checked, err)
	}
}

// TestDamagedGroup checks that LoadGroup refuses each damaged part of a group
// with CodeKeyMismatch, or with CodeKeyMissing when the part is absent (criteria 6
// and 7 of the group loading), and that a checked kit is no damage.
func TestDamagedGroup(t *testing.T) {
	ctx := t.Context()
	foreign := newMemoryStore()
	if _, err := CreateGroup(ctx, foreign, testOptions()); err != nil {
		t.Fatal(err)
	}
	otherBase := foreign.raw(baseName)

	tests := []struct {
		name   string
		damage func(s *memoryStore)
		want   Code
	}{
		{"link changed", func(s *memoryStore) { s.set(linkName, flipByte(s.raw(linkName), 100)) }, CodeKeyMismatch},
		{"link removed", func(s *memoryStore) { s.remove(linkName) }, CodeKeyMissing},
		{"base changed", func(s *memoryStore) { s.set(baseName, flipByte(s.raw(baseName), 50)) }, CodeKeyMismatch},
		{"base removed", func(s *memoryStore) { s.remove(baseName) }, CodeKeyMissing},
		{"base of another group", func(s *memoryStore) { s.set(baseName, otherBase) }, CodeKeyMismatch},
		{"session part changed", func(s *memoryStore) {
			s.set(nameOf(KeySessionPart, false, 1), pattern(0xa0, sessionPartLength))
		}, CodeKeyMismatch},
		{"session part short", func(s *memoryStore) {
			s.set(nameOf(KeySessionPart, false, 1), pattern(0xa0, sessionPartLength-1))
		}, CodeKeyMismatch},
		{"group key changed", func(s *memoryStore) { s.set(nameOf(KeyGroup, false, 1), pattern(0xa0, secretLength)) }, CodeKeyMismatch},
		{"group key removed", func(s *memoryStore) { s.remove(nameOf(KeyGroup, false, 1)) }, CodeKeyMissing},
		{"group signing seed changed", func(s *memoryStore) {
			s.set(nameOf(KeyGroupSigning, false, 0), pattern(0xb0, seedLength))
		}, CodeKeyMismatch},
		{"group signing seed removed", func(s *memoryStore) { s.remove(nameOf(KeyGroupSigning, false, 0)) }, CodeKeyMissing},
		{"recovery secret changed", func(s *memoryStore) { s.set(recoveryName, pattern(0xc0, secretLength)) }, CodeKeyMismatch},
		{"transport seed changed", func(s *memoryStore) {
			s.set(nameOf(KeyTransport, false, 1), pattern(0xd0, seedLength))
		}, CodeKeyMismatch},
		{"transport public half changed", func(s *memoryStore) {
			s.set(nameOf(KeyTransport, true, 1), flipByte(s.raw(nameOf(KeyTransport, true, 1)), 3))
		}, CodeKeyMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore()
			newScenarioGroup(t, store)
			if _, err := LoadGroup(ctx, store); err != nil {
				t.Fatalf("intact group: %v", err)
			}
			tc.damage(store)
			g, err := LoadGroup(ctx, store)
			if g != nil || codeOf(err) != tc.want {
				t.Fatalf("group %v, error %v; want %s", g, err, tc.want)
			}
		})
	}

	t.Run("checked kit is no damage", func(t *testing.T) {
		store := newMemoryStore()
		g := newScenarioGroup(t, store)
		if err := g.CheckKit(ctx, []byte(kitTextExample)); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadGroup(ctx, store)
		if err != nil {
			t.Fatalf("LoadGroup after the kit was checked: %v", err)
		}
		if checked, err := loaded.KitChecked(ctx); !checked || err != nil {
			t.Fatalf("KitChecked = %v, %v", checked, err)
		}
	})
}

// TestNoPrintableSecret checks that the exported methods of Group cannot print a
// secret. The method set is pinned, so that a new method is noticed. Then a group
// made from a marker, whose every byte is known, is printed with every verb, and
// none of its secret bytes or the kit text may appear.
func TestNoPrintableSecret(t *testing.T) {
	ctx := t.Context()
	typ := reflect.TypeFor[*Group]()
	var got []string
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	want := []string{"CheckKit", "Format", "ID", "Identity", "KitChecked", "KitText", "SignedBase", "SignedLink"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("exported methods of *Group = %v, want %v", got, want)
	}

	marker := []byte(secretMarker)
	store := newMemoryStore()
	g, err := createGroup(ctx, store, testOptions(), &repeatReader{b: marker})
	if err != nil {
		t.Fatal(err)
	}
	kit, err := g.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer kit.Erase()

	printed := renderAll(g) + renderAll(*g) + renderAll(kit) + renderAll(*kit) + renderAll(g.Identity())
	secrets := []string{
		secretMarker,
		hex.EncodeToString(marker[:16]),
		hex.EncodeToString(marker),
		string(kit.Bytes()),
	}
	for _, s := range secrets {
		if strings.Contains(printed, s) {
			t.Fatalf("a printed value holds the secret text %.16s", s)
		}
	}
	if !strings.Contains(printed, "peer.Group("+g.ID().String()+")") {
		t.Fatalf("the group prints as %q", renderAll(g))
	}
}

// TestNilAndZeroGroup checks that a nil store, a nil Group and a zero Group
// give errors or empty values and never panic.
func TestNilAndZeroGroup(t *testing.T) {
	ctx := t.Context()
	if _, err := CreateGroup(ctx, nil, testOptions()); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("CreateGroup with nil store: %v", err)
	}
	if _, err := LoadGroup(ctx, nil); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("LoadGroup with nil store: %v", err)
	}

	var nilGroup *Group
	zero := &Group{}
	for name, g := range map[string]*Group{"nil": nilGroup, "zero": zero} {
		if g.ID() != (GroupID{}) || g.Identity() != nil || g.SignedLink() != nil || g.SignedBase() != nil {
			t.Fatalf("%s group gives values", name)
		}
		if _, err := g.KitText(ctx); codeOf(err) != CodeInvalidArgument {
			t.Fatalf("%s group KitText: %v", name, err)
		}
		if err := g.CheckKit(ctx, []byte(kitTextExample)); codeOf(err) != CodeInvalidArgument {
			t.Fatalf("%s group CheckKit: %v", name, err)
		}
		if checked, err := g.KitChecked(ctx); checked || codeOf(err) != CodeInvalidArgument {
			t.Fatalf("%s group KitChecked = %v, %v", name, checked, err)
		}
	}
	if got := fmt.Sprint(Group{}); got != "peer.Group("+(GroupID{}).String()+")" {
		t.Fatalf("zero Group prints as %q", got)
	}
}

// TestGroupConcurrentUse runs the methods of one group and CreateGroup on other
// stores in parallel, while the store is locked and unlocked. Each call gives no
// error or CodeLocked, and every group made has its own identifier.
func TestGroupConcurrentUse(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	check := func(err error) {
		if err != nil && codeOf(err) != CodeLocked {
			errs <- err
		}
	}
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				kit, err := g.KitText(ctx)
				check(err)
				kit.Erase()
				_, err = g.KitChecked(ctx)
				check(err)
				if err := g.CheckKit(ctx, []byte(kitTextExample[:10])); codeOf(err) != CodeWrongKit {
					check(err)
				}
				_ = g.SignedLink()
				_ = g.Identity().DeviceID()
			}
		}()
	}
	ids := make(chan GroupID, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			made, err := CreateGroup(ctx, newMemoryStore(), testOptions())
			if err != nil {
				errs <- err
				return
			}
			ids <- made.ID()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			store.lock()
			store.unlock()
		}
	}()
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		t.Errorf("unexpected error: %v", err)
	}
	seen := map[GroupID]bool{}
	for id := range ids {
		if seen[id] {
			t.Fatal("two groups have the same identifier")
		}
		seen[id] = true
	}
}
