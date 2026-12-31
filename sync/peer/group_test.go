package peer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// errPutFailed is the failure of the faulty store in the tests.
var errPutFailed = errors.New("write failed")

// errDeleteFailed is the failure of Delete in the tests.
var errDeleteFailed = errors.New("delete failed")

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

// failAfterDelete is a Store whose first Delete removes the item and then reports
// a failure, as a store that loses its reply after the removal would do.
type failAfterDelete struct {
	*memoryStore
	failed bool
}

// Delete removes the item. The first call then reports errDeleteFailed; later calls succeed.
func (s *failAfterDelete) Delete(ctx context.Context, name Name) error {
	if err := s.memoryStore.Delete(ctx, name); err != nil {
		return err
	}
	if s.failed {
		return nil
	}
	s.failed = true
	return errDeleteFailed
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

// visibleValue returns the n bytes of read i of distinctMarkers: a text that names the read, padded with 'x'.
func visibleValue(i, n int) []byte {
	b := []byte(fmt.Sprintf("SECRET-%02d-MARKER-", i))
	for len(b) < n {
		b = append(b, 'x')
	}
	return b[:n]
}

// distinctMarkers gives every random read of createGroup its own visible value, in the sizes of scenarioSizes,
// so that a leaked secret can be told apart from the others.
func distinctMarkers() io.Reader {
	parts := make([]io.Reader, len(scenarioSizes))
	for i, n := range scenarioSizes {
		parts[i] = bytes.NewReader(visibleValue(i, n))
	}
	return io.MultiReader(parts...)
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

// openedBase returns the body and the head of the first base of a group, opened with the group signing key of its link.
func openedBase(t *testing.T, g *Group) ([]byte, baseHead) {
	t.Helper()
	body, err := openObject(g.link.groupSigning, labelSignBase, g.SignedBase())
	if err != nil {
		t.Fatal(err)
	}
	head, err := parseBaseHead(body)
	if err != nil {
		t.Fatal(err)
	}
	return body, head
}

// firstBase describes the first base that a test expects. The public halves of the device are read from the
// store, so that the expected body does not depend on the code under test.
type firstBase struct {
	store   *memoryStore
	options GroupOptions
	regions []uint16 // in the order of the group, as the base stores them
	person  []byte
	check   []byte
	device  DeviceID
	group   GroupID
	link    GroupID
}

// body returns the base body that the values describe: version 1 and key number 1, one person and one device.
func (f firstBase) body() baseBody {
	pub := func(key Key) []byte { return f.store.raw(nameOf(key, true, 1)) }
	return baseBody{
		head:         baseHead{group: f.group, link: f.link, version: 1, keyNumber: 1, keyCheck: f.check},
		groupName:    f.options.GroupName,
		relayRegions: f.regions,
		people:       []personEntry{{id: f.person, name: f.options.PersonName}},
		devices: []deviceEntry{{
			id:            f.device,
			person:        f.person,
			name:          f.options.DeviceName,
			transport:     pub(KeyTransport),
			recordSigning: pub(KeyRecordSigning),
			receiving1:    pub(KeyReceiving1),
			receiving2:    pub(KeyReceiving2),
		}},
	}
}

// encoded returns the encoded body of the first base.
func (f firstBase) encoded(t *testing.T) []byte {
	t.Helper()
	b, err := f.body().encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// scenarioBase returns the first base of the scenario for a device and its group: the names of testOptions,
// the person pattern(0xf1) and the key check of the vector key-check (group key 0x6b).
func scenarioBase(t *testing.T, store *memoryStore, device DeviceID, group, link GroupID) firstBase {
	t.Helper()
	return firstBase{
		store:   store,
		options: testOptions(),
		regions: []uint16{1},
		person:  pattern(0xf1, personLength),
		check:   vectorBytes(t, "groups.json", "key-check", ""),
		device:  device,
		group:   group,
		link:    link,
	}
}

// signScenario signs a body with the group signing key of the scenario (seed 0x0b), as CreateGroup does.
func signScenario(t *testing.T, label string, body []byte) []byte {
	t.Helper()
	signed, err := signObject(fixturePrivateKey(t, pattern(0x0b, seedLength)), label, body)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// forgeLink returns the signed create link of the scenario group, with admin as its admin, and the identifier
// of the group that it makes. The link is signed with the group signing key of the scenario.
func forgeLink(t *testing.T, admin DeviceID) ([]byte, GroupID) {
	t.Helper()
	key := fixturePrivateKey(t, pattern(0x0b, seedLength))
	link := createLink{
		admin:             admin,
		groupSigning:      key.PublicKey().Bytes(),
		recoverySigning:   vectorBytes(t, "groups.json", "recovery-signing-public-key", ""),
		recoveryReceiving: vectorBytes(t, "groups.json", "recovery-receiving-public-key", ""),
	}
	body, err := link.encode()
	if err != nil {
		t.Fatal(err)
	}
	return signScenario(t, labelSignLink, body), GroupID(objectDigest(labelSignLink, body))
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

// cloneStore returns a new memoryStore with the items and availabilities of s, so that a test can damage a
// copy of a filled store. The copy has no record of calls.
func cloneStore(s *memoryStore) *memoryStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := newMemoryStore()
	for n, v := range s.items {
		c.items[n] = bytes.Clone(v)
	}
	maps.Copy(c.avail, s.avail)
	return c
}

// requireCleared fails the test if a secret that the store received or returned still holds a byte other than zero.
func requireCleared(t *testing.T, store *memoryStore, step string) {
	t.Helper()
	for i, b := range store.secrets() {
		if !allZero(b) {
			t.Fatalf("after %s: secret slice %d of the store is not overwritten", step, i)
		}
	}
}

// requireKitText fails the test unless the group gives the kit text of the vector.
func requireKitText(t *testing.T, g *Group) {
	t.Helper()
	kit, err := g.KitText(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer kit.Erase()
	if string(kit.Bytes()) != kitTextExample {
		t.Fatalf("kit text = %q, want the vector text", kit.Bytes())
	}
}

// TestCreateGroupMatchesVectors checks the create link, the group identifier, the
// recovery public keys, the key check and the head of the first base against the
// committed vectors (criteria 1 and 2). The create link and the identifier must
// match byte for byte (G-04).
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

	body, head := openedBase(t, g)
	if want := vectorBytes(t, "groups.json", "key-check", ""); !bytes.Equal(head.keyCheck, want) {
		t.Fatal("key check of the first base differs from the vector key-check")
	}
	want := vectorBytes(t, "groups.json", "base", "body")
	if len(want) < baseHeadLength || !bytes.Equal(body[:baseHeadLength], want[:baseHeadLength]) {
		t.Fatal("the head of the first base differs from the vector base")
	}

	// The group key of the scenario is the vector group key 0x6b. Its session part is the stored one.
	groupKey := pattern(0x6b, secretLength)
	if !bytes.Equal(store.raw(nameOf(KeyGroup, false, 1)), groupKey) {
		t.Fatal("stored group key is not the scenario group key")
	}
	session, err := sessionPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(session, store.raw(nameOf(KeySessionPart, false, 1))) {
		t.Fatal("the session part of the stored group key differs from the stored session part")
	}
}

// TestFirstBaseHoldsTheNames checks the first base byte for byte (criterion 1): the group and
// person names, the regions in the order of the group, the person identifier, the device entry with
// its four public halves, version 1 and key number 1. The regions are given as 5, 2, 9, and the base keeps that order (N-29).
// The stored public halves are those of the seeds of the scenario.
func TestFirstBaseHoldsTheNames(t *testing.T) {
	store := newMemoryStore()
	options := GroupOptions{
		GroupName:    "Family tree",
		PersonName:   "Person one",
		DeviceName:   "Laptop",
		RelayRegions: []uint16{5, 2, 9},
	}
	g, err := createGroup(t.Context(), store, options, scenarioRandom(pattern(0x6b, secretLength)))
	if err != nil {
		t.Fatal(err)
	}
	seeds := map[Key][]byte{
		KeyTransport:     pattern(0x01, seedLength),
		KeyRecordSigning: pattern(0x21, seedLength),
		KeyReceiving1:    pattern(0x41, seedLength),
		KeyReceiving2:    pattern(0x61, seedLength),
	}
	for key, seed := range seeds {
		want, err := publicHalf(key, seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(store.raw(nameOf(key, true, 1)), want) {
			t.Fatalf("the stored public half of %s is not the one of its seed", key)
		}
	}

	want := firstBase{
		store:   store,
		options: options,
		regions: []uint16{5, 2, 9},
		person:  pattern(0xf1, personLength),
		check:   vectorBytes(t, "groups.json", "key-check", ""),
		device:  g.Identity().DeviceID(),
		group:   g.ID(),
		link:    g.ID(),
	}.encoded(t)
	body, _ := openedBase(t, g)
	if !bytes.Equal(body, want) {
		t.Fatal("the first base differs from the expected body")
	}
}

// TestCreateGroupFirstBaseIsSigned checks that the first base opens with the group signing key of the link,
// that the group's identifier is that of the link, and that the base is the one kept in the copy (criterion 1).
func TestCreateGroupFirstBaseIsSigned(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)
	if _, err := openObject(g.link.groupSigning, labelSignBase, g.SignedBase()); err != nil {
		t.Fatalf("the first base does not open with the group signing key: %v", err)
	}
	if !bytes.Equal(store.raw(baseName), g.SignedBase()) {
		t.Fatal("the stored first base differs from the copy")
	}
	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID() != g.ID() {
		t.Fatal("LoadGroup gives another identifier")
	}
}

// TestCreateGroup checks a group made with the random source of the system (criterion 1): the signed
// objects open with the group signing key of the store, the link names this device as admin and holds
// the public halves of the stored seeds and the recovery secret, every secret has 32 bytes, and CreateGroup
// stores 16 items in one Put with the availability of each (S-2, P-01, Q-03, Q-30). Changing a returned copy
// changes nothing.
func TestCreateGroup(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g, err := CreateGroup(ctx, store, testOptions())
	if err != nil {
		t.Fatal(err)
	}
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

	// The public halves that the link holds are those of the stored seeds.
	groupSigning, err := publicHalf(KeyGroupSigning, store.raw(nameOf(KeyGroupSigning, false, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.link.groupSigning, groupSigning) {
		t.Fatal("the link does not hold the public key of the stored group signing seed")
	}
	recoverySigning, recoveryReceiving, err := recoveryPublicKeys(store.raw(recoveryName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.link.recoverySigning, recoverySigning) || !bytes.Equal(g.link.recoveryReceiving, recoveryReceiving) {
		t.Fatal("the link does not hold the public recovery keys of the stored recovery secret")
	}

	body, head := openedBase(t, g)
	if head.group != g.ID() || head.link != g.ID() || head.version != 1 || head.keyNumber != 1 {
		t.Fatalf("first base head = %+v, want the group, its link, version 1 and key number 1", head)
	}
	session, err := sessionPart(store.raw(nameOf(KeyGroup, false, 1)))
	if err != nil {
		t.Fatal(err)
	}
	check, err := keyCheck(session)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(head.keyCheck, check) {
		t.Fatal("the key check of the first base is not that of the stored group key")
	}
	for _, key := range []Key{KeyTransport, KeyRecordSigning, KeyReceiving1, KeyReceiving2} {
		if !bytes.Contains(body, store.raw(nameOf(key, true, 1))) {
			t.Fatalf("the first base does not hold the public half of %s", key)
		}
	}
	for _, name := range []string{testOptions().GroupName, testOptions().PersonName, testOptions().DeviceName} {
		if !bytes.Contains(body, []byte(name)) {
			t.Fatalf("the first base does not hold the name %q", name)
		}
	}

	for name, n := range map[Name]int{
		nameOf(KeyGroup, false, 1):        secretLength,
		nameOf(KeyGroupSigning, false, 0): seedLength,
		recoveryName:                      secretLength,
	} {
		if len(store.raw(name)) != n {
			t.Fatalf("%s has %d bytes, want %d", name, len(store.raw(name)), n)
		}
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

	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID() != g.ID() {
		t.Fatal("LoadGroup gives another identifier")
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

// TestCreateGroupFailsAtEachWrite checks criterion 6 for a failed write. A failure at any of the 16 items
// leaves the store empty, so that a restart with LoadGroup finds no group, and a new CreateGroup works (S-2).
// The write that stores all items and then fails leaves the complete group, which LoadGroup finds with the
// identifier of the vector group-identifier.
func TestCreateGroupFailsAtEachWrite(t *testing.T) {
	ctx := t.Context()
	var wantID GroupID
	copy(wantID[:], vectorBytes(t, "groups.json", "group-identifier", ""))
	for k := 0; k <= 16; k++ {
		inner := newMemoryStore()
		store := faultyStore{memoryStore: inner, failAt: k}
		g, err := createGroup(ctx, store, testOptions(), scenarioRandom(pattern(0x6b, secretLength)))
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

		// The restart: what LoadGroup finds in the store.
		loaded, err := LoadGroup(ctx, inner)
		if k < 16 {
			if codeOf(err) != CodeKeyMissing || loaded != nil {
				t.Fatalf("k=%d: LoadGroup gives %v, %v; want no group and %s", k, loaded, err, CodeKeyMissing)
			}
			if k == 0 {
				if _, err := createGroup(ctx, inner, testOptions(), scenarioRandom(pattern(0x6b, secretLength))); err != nil {
					t.Fatalf("k=%d: a new CreateGroup after the failure: %v", k, err)
				}
			}
			continue
		}
		if err != nil {
			t.Fatalf("k=16: LoadGroup after the complete write: %v", err)
		}
		if loaded.ID() != wantID {
			t.Fatalf("k=16: LoadGroup gives identifier %s, want %s", loaded.ID(), wantID)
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
// change the answer (P-44, G-01). The limits count bytes of UTF-8, not characters.
func TestCreateGroupRefusesOptions(t *testing.T) {
	long := strings.Repeat("a", 201)
	tests := map[string]GroupOptions{
		"group name too long":          {GroupName: long},
		"group name too long in bytes": {GroupName: strings.Repeat("é", 101)},
		"person name too long":         {PersonName: long},
		"device name too long":         {DeviceName: strings.Repeat("b", 101)},
		"group name not UTF-8":         {GroupName: "\xff"},
		"person name not UTF-8":        {PersonName: "\xfe"},
		"device name not UTF-8":        {DeviceName: "\xfd"},
		"too many regions":             {RelayRegions: make([]uint16, 17)},
		"region given twice":           {RelayRegions: []uint16{4, 4}},
		"regions with a repeat":        {RelayRegions: []uint16{9, 1, 9}},
		"region zero":                  {RelayRegions: []uint16{4, 0}},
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

	options.GroupName = strings.Repeat("é", 100)
	if _, err := createGroup(t.Context(), newMemoryStore(), options, scenarioRandom(pattern(0x6b, secretLength))); err != nil {
		t.Fatalf("a group name of 200 bytes of two-byte characters refused: %v", err)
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

// TestLockedGroup checks criterion 2 for a locked group. The session part and the entry part of the group key
// match their vectors (peer.json, group key 0x70). The session part is the only shared secret that is readable
// while locked (S-6), no stored item holds the entry part, the kit is refused while locked, and LoadGroup
// works while locked and while open.
func TestLockedGroup(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	groupKey := pattern(0x70, secretLength)
	g, err := createGroup(ctx, store, testOptions(), scenarioRandom(groupKey))
	if err != nil {
		t.Fatal(err)
	}
	session, err := sessionPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := entryPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(session, vectorBytes(t, "peer.json", "group-session-part", "")) {
		t.Fatal("session part of the group key differs from the vector group-session-part")
	}
	if !bytes.Equal(entry, vectorBytes(t, "peer.json", "group-entry-part", "")) {
		t.Fatal("entry part of the group key differs from the vector group-entry-part")
	}
	if !bytes.Equal(store.raw(nameOf(KeySessionPart, false, 1)), session) {
		t.Fatal("stored session part differs from the vector group-session-part")
	}
	if len(store.availabilities()) != 16 {
		t.Fatalf("%d items are stored, want 16", len(store.availabilities()))
	}
	for name := range store.availabilities() {
		if bytes.Equal(store.raw(name), entry) {
			t.Fatalf("%s holds the entry part, which must be derived and never stored", name)
		}
	}

	store.lock()
	part, err := store.Get(ctx, nameOf(KeySessionPart, false, 1))
	if err != nil || !bytes.Equal(part, session) {
		t.Fatalf("the session part is not readable while locked: %v", err)
	}
	for _, name := range []Name{nameOf(KeyGroup, false, 1), nameOf(KeyGroupSigning, false, 0), recoveryName} {
		if _, err := store.Get(ctx, name); !errors.Is(err, ErrLocked) {
			t.Fatalf("while locked, %s gives %v, want ErrLocked", name, err)
		}
	}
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

// TestTwoGroupsShareNoKey checks criterion 3 with two groups made with the random source. They share no
// identifier, no device identifier, no stored value (secret or public), no public key of an identity or
// of a link, and no kit text (N-01, G-04).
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

	namesB := b.availabilities()
	for na := range a.availabilities() {
		value := a.raw(na)
		for nb := range namesB {
			if bytes.Equal(value, b.raw(nb)) {
				t.Fatalf("%s of one group equals %s of the other", na, nb)
			}
		}
	}
	for _, key := range identityKeys {
		if bytes.Equal(ga.Identity().PublicKey(key), gb.Identity().PublicKey(key)) {
			t.Fatalf("the public key %s is the same in both groups", key)
		}
	}
	if bytes.Equal(ga.link.groupSigning, gb.link.groupSigning) ||
		bytes.Equal(ga.link.recoverySigning, gb.link.recoverySigning) ||
		bytes.Equal(ga.link.recoveryReceiving, gb.link.recoveryReceiving) {
		t.Fatal("the links of two groups hold the same public key")
	}

	kitA, err := ga.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kitB, err := gb.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kitA.Bytes(), kitB.Bytes()) {
		t.Fatal("the kit texts of two groups are the same")
	}
	kitA.Erase()
	kitB.Erase()
}

// TestKitCheck checks criterion 4 for the kit of the scenario. Its text is the vector of kit_test (G-06, G-07).
// A check removes the recovery secret from the store (S-8), a second check is no error, and afterwards the kit
// is refused with CodeKeyMissing. The public recovery keys stay in the link. The secret slices of the store are
// overwritten after every step, and the typed text of the caller is not changed. A lowercase text without
// hyphens, with spaces and line ends, is accepted too.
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
	requireCleared(t, store, "KitText")

	if checked, err := g.KitChecked(ctx); checked || err != nil {
		t.Fatalf("KitChecked before the check = %v, %v", checked, err)
	}
	requireCleared(t, store, "KitChecked")
	if _, err := LoadGroup(ctx, store); err != nil {
		t.Fatalf("LoadGroup before the check: %v", err)
	}
	requireCleared(t, store, "LoadGroup before the check")

	// The store is copied before the check, and the copy takes the lowercase variant.
	copied := cloneStore(store)
	copiedGroup, err := LoadGroup(ctx, copied)
	if err != nil {
		t.Fatal(err)
	}
	plain := strings.ToLower(strings.ReplaceAll(kitTextExample, "-", ""))
	variant := []byte(" " + plain[:28] + " \r\n" + plain[28:] + "\n")
	if err := copiedGroup.CheckKit(ctx, variant); err != nil {
		t.Fatalf("CheckKit with the variant text: %v", err)
	}
	if copied.raw(recoveryName) != nil || store.raw(recoveryName) == nil {
		t.Fatal("the check of the copy changed the original store, or did not remove the secret of the copy")
	}

	original := bytes.Clone(typed)
	if err := g.CheckKit(ctx, typed); err != nil {
		t.Fatalf("CheckKit: %v", err)
	}
	if !bytes.Equal(typed, original) {
		t.Fatal("CheckKit changed the typed text")
	}
	clear(typed)
	requireCleared(t, store, "CheckKit")
	if store.raw(recoveryName) != nil {
		t.Fatal("the recovery secret is still stored after the check")
	}
	if checked, err := g.KitChecked(ctx); !checked || err != nil {
		t.Fatalf("KitChecked after the check = %v, %v", checked, err)
	}
	requireCleared(t, store, "KitChecked after the check")
	if _, err := g.KitText(ctx); codeOf(err) != CodeKeyMissing {
		t.Fatalf("KitText after the check: error %v, want %s", err, CodeKeyMissing)
	}

	signing, receiving, err := recoveryPublicKeys(pattern(0x07, secretLength))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.link.recoverySigning, signing) || !bytes.Equal(g.link.recoveryReceiving, receiving) {
		t.Fatal("the link lost the public recovery keys after the check")
	}
	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatalf("LoadGroup after the check: %v", err)
	}
	if loaded.ID() != g.ID() {
		t.Fatal("LoadGroup after the check gives another identifier")
	}
	requireCleared(t, store, "LoadGroup after the check")

	if err := g.CheckKit(ctx, []byte(kitTextExample)); err != nil {
		t.Fatalf("a second CheckKit gave %v, want no error", err)
	}
	requireCleared(t, store, "second CheckKit")
}

// requireKitKept fails the test unless the refused kit left the group intact: the group
// still holds the recovery secret and gives the vector kit text.
func requireKitKept(t *testing.T, store *memoryStore, g *Group) {
	t.Helper()
	if store.raw(recoveryName) == nil {
		t.Fatal("a wrong kit removed the recovery secret")
	}
	if checked, err := g.KitChecked(t.Context()); checked || err != nil {
		t.Fatalf("KitChecked after a wrong kit = %v, %v", checked, err)
	}
	requireKitText(t, g)
}

// TestWrongKit checks criterion 5. A kit with one character changed at any place, an empty kit, a truncated or
// too long kit, and the kit of another group or of another secret give CodeWrongKit. None of them calls Delete,
// so the recovery secret stays, and the kit text is the same before and after LoadGroup. A locked group refuses
// the right kit, and a Delete that fails before or after the removal leaves a group that can be checked later.
func TestWrongKit(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	g := newScenarioGroup(t, store)

	plain := kitPlainExample
	for i := range plain {
		changed := []byte(plain)
		if changed[i] == 'A' {
			changed[i] = 'B'
		} else {
			changed[i] = 'A'
		}
		requireWrongKit(t, g.CheckKit(ctx, changed))
	}
	requireWrongKit(t, g.CheckKit(ctx, nil))
	requireWrongKit(t, g.CheckKit(ctx, []byte{}))
	requireWrongKit(t, g.CheckKit(ctx, []byte(plain[:40])))
	requireWrongKit(t, g.CheckKit(ctx, []byte(plain[:55])))
	requireWrongKit(t, g.CheckKit(ctx, []byte(plain+"A")))
	requireWrongKit(t, g.CheckKit(ctx, []byte("not a kit")))
	requireWrongKit(t, g.CheckKit(ctx, []byte(groupKit(fixtureKitPlain(fixtureKitRaw(1, pattern(0x08, secretLength)))))))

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

	if store.deletes != 0 {
		t.Fatalf("Delete was called %d times by refused kits, want none", store.deletes)
	}
	requireKitKept(t, store, g)

	loaded, err := LoadGroup(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	requireKitKept(t, store, loaded)

	// A locked group refuses the right kit and keeps the secret.
	store.lock()
	if err := loaded.CheckKit(ctx, []byte(kitTextExample)); codeOf(err) != CodeLocked {
		t.Fatalf("right kit while locked: error %v, want %s", err, CodeLocked)
	}
	if store.raw(recoveryName) == nil {
		t.Fatal("the right kit, refused while locked, removed the secret")
	}
	if checked, err := loaded.KitChecked(ctx); checked || err != nil {
		t.Fatalf("KitChecked while locked = %v, %v; want false, nil", checked, err)
	}
	store.unlock()

	// A Delete that fails before the removal: the secret stays, and the check can be repeated.
	store.delErr = errDeleteFailed
	err = loaded.CheckKit(ctx, []byte(kitTextExample))
	if codeOf(err) != CodeStoreFailed || !errors.Is(err, errDeleteFailed) {
		t.Fatalf("CheckKit with a failing Delete: error %v, want %s", err, CodeStoreFailed)
	}
	if store.raw(recoveryName) == nil {
		t.Fatal("a failing Delete removed the secret")
	}
	store.delErr = nil
	if _, err := LoadGroup(ctx, store); err != nil {
		t.Fatalf("LoadGroup after the failing Delete: %v", err)
	}
	if err := loaded.CheckKit(ctx, []byte(kitTextExample)); err != nil {
		t.Fatalf("CheckKit repeated after the failing Delete: %v", err)
	}
	if store.raw(recoveryName) != nil {
		t.Fatal("the repeated check did not remove the secret")
	}

	// A Delete that removes the secret and then fails: the group is consistent, and a repeated check is no error.
	inner := newMemoryStore()
	wrapped := &failAfterDelete{memoryStore: inner}
	g2 := newScenarioGroup(t, wrapped)
	err = g2.CheckKit(ctx, []byte(kitTextExample))
	if codeOf(err) != CodeStoreFailed || !errors.Is(err, errDeleteFailed) {
		t.Fatalf("CheckKit with a Delete that fails after the removal: error %v, want %s", err, CodeStoreFailed)
	}
	if inner.raw(recoveryName) != nil {
		t.Fatal("the removal did not happen before the failure")
	}
	reopened, err := LoadGroup(ctx, inner)
	if err != nil {
		t.Fatalf("LoadGroup after the failure: %v", err)
	}
	if checked, err := reopened.KitChecked(ctx); !checked || err != nil {
		t.Fatalf("KitChecked after the failure = %v, %v; want true, nil", checked, err)
	}
	if err := reopened.CheckKit(ctx, []byte(kitTextExample)); err != nil {
		t.Fatalf("CheckKit repeated after the failure: %v", err)
	}
}

// TestDamagedGroup checks criterion 6 after a restart. A group whose parts are damaged, missing, or replaced by
// the parts of another group is refused by LoadGroup with CodeKeyMismatch or CodeKeyMissing. A checked kit is
// no damage (S-6, S-8).
func TestDamagedGroup(t *testing.T) {
	ctx := t.Context()
	intact := newMemoryStore()
	// The intact group holds a stored changes item, an addition of a further device, so that the damage
	// cases below reach the changes item too.
	f := fixtures(t)
	laptop, err := newListDevice("Laptop 2", f.person1, 0x31)
	check(t, err)
	mustApply(t, newScenarioGroup(t, intact), asObject(f.addition(t, f.admin, laptop.entry)))
	if _, err := LoadGroup(ctx, intact); err != nil {
		t.Fatalf("intact group: %v", err)
	}
	foreign := newMemoryStore()
	if _, err := CreateGroup(ctx, foreign, testOptions()); err != nil {
		t.Fatal(err)
	}
	sessionName := nameOf(KeySessionPart, false, 1)
	otherChanges := otherGroupChanges(t)

	tests := []struct {
		name   string
		damage func(s, f *memoryStore)
		want   Code
		cause  error
	}{
		{"link replaced by the link of another group", func(s, f *memoryStore) { s.set(linkName, f.raw(linkName)) }, CodeKeyMismatch, nil},
		{"link changed", func(s, f *memoryStore) { s.set(linkName, flipByte(s.raw(linkName), 100)) }, CodeKeyMismatch, nil},
		{"link removed", func(s, f *memoryStore) { s.remove(linkName) }, CodeKeyMissing, nil},
		{"base changed", func(s, f *memoryStore) { s.set(baseName, flipByte(s.raw(baseName), 50)) }, CodeKeyMismatch, nil},
		{"base removed", func(s, f *memoryStore) { s.remove(baseName) }, CodeKeyMissing, nil},
		{"base of another group", func(s, f *memoryStore) { s.set(baseName, f.raw(baseName)) }, CodeKeyMismatch, nil},
		{"session part of another group", func(s, f *memoryStore) { s.set(sessionName, f.raw(sessionName)) }, CodeKeyMismatch, errKeyCheck},
		{"session part short", func(s, f *memoryStore) { s.set(sessionName, pattern(0xa0, sessionPartLength-1)) }, CodeKeyMismatch, nil},
		{"session part removed", func(s, f *memoryStore) { s.remove(sessionName) }, CodeKeyMissing, nil},
		{"group key of another group", func(s, f *memoryStore) {
			s.set(nameOf(KeyGroup, false, 1), f.raw(nameOf(KeyGroup, false, 1)))
		}, CodeKeyMismatch, errSessionPart},
		{"group key removed", func(s, f *memoryStore) { s.remove(nameOf(KeyGroup, false, 1)) }, CodeKeyMissing, nil},
		{"group signing seed of another group", func(s, f *memoryStore) {
			s.set(nameOf(KeyGroupSigning, false, 0), f.raw(nameOf(KeyGroupSigning, false, 0)))
		}, CodeKeyMismatch, errGroupSigningKey},
		{"group signing seed removed", func(s, f *memoryStore) { s.remove(nameOf(KeyGroupSigning, false, 0)) }, CodeKeyMissing, nil},
		{"recovery secret of another group", func(s, f *memoryStore) { s.set(recoveryName, f.raw(recoveryName)) }, CodeKeyMismatch, errRecoveryKeys},
		{"transport seed of another group", func(s, f *memoryStore) {
			s.set(nameOf(KeyTransport, false, 1), f.raw(nameOf(KeyTransport, false, 1)))
		}, CodeKeyMismatch, nil},
		{"transport public half changed", func(s, f *memoryStore) {
			s.set(nameOf(KeyTransport, true, 1), flipByte(s.raw(nameOf(KeyTransport, true, 1)), 3))
		}, CodeKeyMismatch, nil},
		{"network public half of another group", func(s, f *memoryStore) {
			s.set(nameOf(KeyNetwork, true, 1), f.raw(nameOf(KeyNetwork, true, 1)))
		}, CodeKeyMismatch, nil},
		{"record signing public half removed", func(s, f *memoryStore) { s.remove(nameOf(KeyRecordSigning, true, 1)) }, CodeKeyMissing, nil},
		{"receiving 2 seed removed", func(s, f *memoryStore) { s.remove(nameOf(KeyReceiving2, false, 1)) }, CodeKeyMissing, nil},
		{"changes flipped", func(s, f *memoryStore) {
			c := s.raw(changesName)
			s.set(changesName, flipByte(c, len(c)-1))
		}, CodeKeyMismatch, nil},
		{"changes cut", func(s, f *memoryStore) {
			c := s.raw(changesName)
			s.set(changesName, c[:len(c)-1])
		}, CodeKeyMismatch, nil},
		{"changes of another group", func(s, f *memoryStore) { s.set(changesName, otherChanges) }, CodeKeyMismatch, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := cloneStore(intact)
			tc.damage(store, foreign)
			g, err := LoadGroup(ctx, store)
			if g != nil || codeOf(err) != tc.want {
				t.Fatalf("group %v, error %v; want %s", g, err, tc.want)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("error %v does not have the cause %v", err, tc.cause)
			}
		})
	}

	t.Run("checked kit is no damage", func(t *testing.T) {
		store := cloneStore(intact)
		g, err := LoadGroup(ctx, store)
		if err != nil {
			t.Fatal(err)
		}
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

// TestLoadRefusesForgedGroups checks the two refusals of LoadGroup that need a validly signed object: a base that
// names another group or another link, and a create link whose admin is another device. The objects are signed
// with the group signing key of the scenario, so only the names are wrong.
func TestLoadRefusesForgedGroups(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	intact := newMemoryStore()
	g := newScenarioGroup(t, intact)
	device := g.Identity().DeviceID()

	// The forged link of the device is the link of CreateGroup, byte for byte in its body.
	link, id := forgeLink(t, device)
	if !bytes.Equal(link[:linkBodyLength], g.SignedLink()[:linkBodyLength]) || id != g.ID() {
		t.Fatal("the test's link does not match the link of CreateGroup")
	}

	var other GroupID
	for i := range other {
		other[i] = 0x55
	}
	// The phone of the fixture is listed with valid keys, as the admin of the link, and the device of the store
	// (whose keys differ from the fixture's) is not listed at all.
	fx := fixtures(t)
	listed := fx.phone.entry
	adminLink, adminID := forgeLink(t, listed.id)
	unlisted := scenarioBase(t, intact, listed.id, adminID, adminID).body()
	unlisted.people = []personEntry{{id: listed.person, name: "Admin"}}
	unlisted.devices = []deviceEntry{listed}
	unlistedBody, err := unlisted.encode()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		link  []byte
		base  []byte
		cause error
	}{
		{
			name:  "base names another group",
			link:  link,
			base:  signScenario(t, labelSignBase, scenarioBase(t, intact, device, other, id).encoded(t)),
			cause: errBaseOtherGroup,
		},
		{
			name:  "base names another link",
			link:  link,
			base:  signScenario(t, labelSignBase, scenarioBase(t, intact, device, id, other).encoded(t)),
			cause: errBaseOtherGroup,
		},
		{
			name:  "device is not listed in the base",
			link:  adminLink,
			base:  signScenario(t, labelSignBase, unlistedBody),
			cause: errNotListed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := cloneStore(intact)
			store.set(linkName, tc.link)
			store.set(baseName, tc.base)
			g, err := LoadGroup(ctx, store)
			if g != nil || codeOf(err) != CodeKeyMismatch || !errors.Is(err, tc.cause) {
				t.Fatalf("group %v, error %v; want %s with the cause %v", g, err, CodeKeyMismatch, tc.cause)
			}
		})
	}
}

// TestNoPrintableSecret checks criterion 7: no call hands the group key or a private signing key to the caller
// in a printable form. The exported methods of *Group are pinned, so that a new one is noticed. Then a group is
// made with a visible value for each secret, and every value that a caller can print, log, marshal or get as an
// error is searched for each form of each secret. The recovery secret may appear only as the kit text, which is
// base32 and so has none of the forms searched.
func TestNoPrintableSecret(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	typ := reflect.TypeFor[*Group]()
	var got []string
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	// Accept and Dial are the exchange of the member list (listexchange.go, KR-032).
	// AcceptJoin (joinsession.go), NotCompleted and RemoveNotCompleted (joingroup.go) are the admin's
	// side of the join (KR-035).
	// SetRelayRegions changes the relay regions of the group (groupregions.go, N-29).
	// RemovalUnconfirmed, RemoveDevice and RemovePerson are the removal (removal.go, KR-038); they return
	// device ids and errors, never a key.
	want := []string{"Accept", "AcceptJoin", "Apply", "CheckKit", "Dial", "Format", "ID", "Identity", "KitChecked", "KitText", "Members", "NotCompleted", "RemovalUnconfirmed", "RemoveDevice", "RemoveNotCompleted", "RemovePerson", "SetRelayRegions", "SignedBase", "SignedLink"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("exported methods of *Group = %v, want %v", got, want)
	}

	options := testOptions()
	store := newMemoryStore()
	g, err := createGroup(ctx, store, options, distinctMarkers())
	if err != nil {
		t.Fatal(err)
	}
	kit, err := g.KitText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer kit.Erase()

	// The secrets of the search are the values that createGroup took from its random source.
	groupKey := visibleValue(5, secretLength)
	entry, err := entryPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[string][]byte{
		"group key":          groupKey,
		"entry part":         entry,
		"group signing seed": visibleValue(6, seedLength),
		"recovery secret":    visibleValue(7, secretLength),
	}
	for i, name := range []string{"transport", "record signing", "receiving 1", "receiving 2", "network"} {
		secrets[name+" seed"] = visibleValue(i, seedLength)
	}
	if !bytes.Equal(store.raw(nameOf(KeyGroup, false, 1)), groupKey) {
		t.Fatal("the stored group key is not the one of the search")
	}
	for name, value := range secrets {
		if name == "entry part" {
			continue
		}
		if !slices.ContainsFunc(store.secrets(), func(b []byte) bool { return bytes.Equal(b, value) }) && !storeHolds(store, value) {
			t.Fatalf("the store does not hold the %s of the search", name)
		}
	}

	// Every value that a caller may print, log, marshal or receive as an error.
	var printed []string
	printed = append(printed,
		renderAll(g), renderAll(*g), renderAll(g.Identity()), renderAll(*g.Identity()),
		renderAll(kit), renderAll(*kit), renderAll(options), renderAll(g.Members()),
	)
	printed = append(printed, store.formatted...)
	for _, v := range []any{g, *g, g.Identity(), *g.Identity(), kit, *kit, options, g.Members()} {
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		printed = append(printed, string(j))
	}
	for _, b := range [][]byte{g.SignedLink(), g.SignedBase()} {
		printed = append(printed, string(b), hex.EncodeToString(b))
	}
	printed = append(printed, string(kit.Bytes()))

	failing := newMemoryStore()
	failing.putErr = errors.New("disk refused")
	_, putErr := createGroup(ctx, failing, options, distinctMarkers())

	reading := cloneStore(store)
	reading.getAllErr = errors.New("read refused")
	_, readErr := LoadGroup(ctx, reading)

	mismatched := cloneStore(store)
	mismatched.set(nameOf(KeyTransport, false, 1), visibleValue(9, seedLength))
	_, mismatchErr := LoadGroup(ctx, mismatched)

	store.lock()
	lockedErr := g.CheckKit(ctx, []byte(kitTextExample))
	store.unlock()
	wrongErr := g.CheckKit(ctx, []byte("not a kit"))
	for _, err := range []error{putErr, readErr, mismatchErr, lockedErr, wrongErr} {
		if err == nil {
			t.Fatal("a failure case gave no error")
		}
		printed = append(printed, renderAll(err), fmt.Sprint(err), fmt.Sprintf("%+v", err))
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	logger.Info("group", "group", g, "kit", kit, "options", options, "put", putErr, "read", readErr, "mismatch", mismatchErr)
	printed = append(printed, logs.String())

	haystack := strings.Join(printed, "\n")

	// The search must find each form of a planted sample, or a clean result would prove nothing:
	// each form's sample is a real rendering of the value, so the search must find the value's text in it.
	for _, f := range secretForms(groupKey) {
		if !strings.Contains(f.sample, f.text) {
			t.Fatalf("the %s search does not find the group key in its planted rendering %q", f.name, f.sample)
		}
	}

	for name, value := range secrets {
		for _, f := range secretForms(value) {
			if strings.Contains(haystack, f.text) {
				t.Errorf("the %s appears in the output as %s", name, f.name)
			}
		}
	}
	if !strings.Contains(haystack, "peer.Group("+g.ID().String()+")") {
		t.Fatalf("the group prints as %q", renderAll(g))
	}
}

// storeHolds reports whether a value is one of the stored items of the store.
func storeHolds(s *memoryStore, value []byte) bool {
	for n := range s.availabilities() {
		if bytes.Equal(s.raw(n), value) {
			return true
		}
	}
	return false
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
		if g.ID() != (GroupID{}) || g.Identity() != nil || g.SignedLink() != nil || g.SignedBase() != nil || g.Members() != nil {
			t.Fatalf("%s group gives values", name)
		}
		if _, err := g.Apply(ctx, nil); codeOf(err) != CodeInvalidArgument {
			t.Fatalf("%s group Apply: %v", name, err)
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
				_ = g.Members()
				_ = g.SignedBase()
				_, err = g.Apply(ctx, nil)
				check(err)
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
