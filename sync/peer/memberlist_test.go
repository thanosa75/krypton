package peer

// Inputs: the invalid cases of doc/vectors/groups.json (read once), the vectors that they
// name, and the signed objects that these tests make with the fixed seeds below. Outputs:
// pass or fail of each test. Calls: merge, clone, parseObject, parseLink, the encoders of
// object.go, tunnelAddress and recoveryPublicKeys. Nothing here uses the network or a real
// account, no test sleeps, and no test runs in parallel. The obligations M-1 to M-13 of
// memberlist.go are named in the comment of each test.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// listDevice is a device of the fixtures with the private keys that sign for it.
type listDevice struct {
	entry     deviceEntry
	transport *mldsa.PrivateKey
	record    *mldsa.PrivateKey
}

// newListDevice returns a device whose keys come from the seeds that start at seed. The
// record-signing key and the receiving keys start 0x20, 0x40 and 0x60 above it, as in fixtureDevice.
func newListDevice(name string, person []byte, seed byte) (listDevice, error) {
	transport, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pattern(seed, seedLength))
	if err != nil {
		return listDevice{}, err
	}
	record, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pattern(seed+0x20, seedLength))
	if err != nil {
		return listDevice{}, err
	}
	receiving1, err := publicHalf(KeyReceiving1, pattern(seed+0x40, seedLength))
	if err != nil {
		return listDevice{}, err
	}
	receiving2, err := publicHalf(KeyReceiving2, pattern(seed+0x60, seedLength))
	if err != nil {
		return listDevice{}, err
	}
	tr := transport.PublicKey().Bytes()
	return listDevice{
		entry: deviceEntry{
			id:            DeviceID(sha256.Sum256(tr)),
			person:        person,
			name:          name,
			transport:     tr,
			recordSigning: record.PublicKey().Bytes(),
			receiving1:    receiving1,
			receiving2:    receiving2,
		},
		transport: transport,
		record:    record,
	}, nil
}

// keyNumberOf converts a key number computed in uint64 to the uint32 of the wire format, and
// refuses a value that does not fit.
func keyNumberOf(n uint64) (uint32, error) {
	if n > math.MaxUint32 {
		return 0, invalid("key number %d does not fit in 32 bits", n)
	}
	return uint32(n), nil
}

// fillerDevice returns a device entry whose keys are only bytes of the right lengths. It is for
// tests that never check a signature of the device, so that 64 devices cost no key generation.
// The identifier is the digest of the transport key, as the parser requires.
func fillerDevice(i uint32, person []byte) deviceEntry {
	keys := make([][]byte, 4)
	for k := range keys {
		n := signingPublicKeyLength
		if k >= 2 {
			n = receivingPublicKeyLength
		}
		keys[k] = make([]byte, n)
		binary.BigEndian.PutUint32(keys[k], i)
		keys[k][4] = byte(k)
	}
	return deviceEntry{
		id:            DeviceID(sha256.Sum256(keys[0])),
		person:        person,
		name:          fmt.Sprintf("Device %d", i),
		transport:     keys[0],
		recordSigning: keys[1],
		receiving1:    keys[2],
		receiving2:    keys[3],
	}
}

// listFixture is the group of the tests: its create link, the group signing key, an admin and a
// phone, and two people. It is built once by listFixtureOnce.
type listFixture struct {
	group      [identifierLength]byte
	linkDigest [identifierLength]byte
	link       groupLink
	groupKey   *mldsa.PrivateKey
	check      []byte
	admin      listDevice
	phone      listDevice
	person1    []byte
	person2    []byte
}

// listFixtureOnce builds the fixture of the tests on first use.
var listFixtureOnce = sync.OnceValues(buildListFixture)

// buildListFixture makes the create link of the group and its devices. The group identifier is
// the digest of the create link, as the base of the vector scenario has it.
func buildListFixture() (*listFixture, error) {
	f := &listFixture{person1: pattern(0xf1, personLength), person2: pattern(0xf3, personLength)}
	var err error
	if f.admin, err = newListDevice("Admin laptop", f.person1, 0x01); err != nil {
		return nil, err
	}
	if f.phone, err = newListDevice("Phone", f.person2, 0x81); err != nil {
		return nil, err
	}
	if f.groupKey, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), pattern(0x0b, seedLength)); err != nil {
		return nil, err
	}
	signing, receiving, err := recoveryPublicKeys(pattern(0x07, seedLength))
	if err != nil {
		return nil, err
	}
	body, err := createLink{
		admin:             f.admin.entry.id,
		groupSigning:      f.groupKey.PublicKey().Bytes(),
		recoverySigning:   signing,
		recoveryReceiving: receiving,
	}.encode()
	if err != nil {
		return nil, err
	}
	f.group = objectDigest(kindLabel(ObjectLink), body)
	f.linkDigest = f.group
	link, err := parseLink(body)
	if err != nil {
		return nil, err
	}
	f.link = *link
	part, err := sessionPart(pattern(0x6b, secretLength))
	if err != nil {
		return nil, err
	}
	if f.check, err = keyCheck(part); err != nil {
		return nil, err
	}
	return f, nil
}

// check fails the test when err is not nil.
func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fixtures returns the fixture of the group.
func fixtures(t testing.TB) *listFixture {
	t.Helper()
	f, err := listFixtureOnce()
	check(t, err)
	return f
}

// seal signs the body with the key and parses the signed object of the kind.
func seal(kind ObjectKind, key *mldsa.PrivateKey, body []byte) (*signedObject, error) {
	raw, err := signObject(key, kindLabel(kind), body)
	if err != nil {
		return nil, err
	}
	return parseObject(kind, raw)
}

// encodeAddition returns the body of an addition of the entry, signed for by the signer.
func encodeAddition(group [identifierLength]byte, signer DeviceID, entry deviceEntry) ([]byte, error) {
	body := []byte{objectFormat}
	body = append(body, group[:]...)
	body = append(body, signer[:]...)
	return appendDevice(body, entry)
}

// encodeUpdate returns the body of a device update.
func encodeUpdate(group [identifierLength]byte, device DeviceID, counter uint64, networkKey []byte, region uint16, contact string) ([]byte, error) {
	if err := checkLength("network key", networkKey, networkKeyLength); err != nil {
		return nil, err
	}
	body := []byte{objectFormat}
	body = append(body, group[:]...)
	body = append(body, device[:]...)
	body = binary.BigEndian.AppendUint64(body, counter)
	body = append(body, networkKey...)
	body = binary.BigEndian.AppendUint16(body, region)
	return appendText(body, "contact", contact, maxContact)
}

// encodeRecord returns the body of a device record. The tunnel address follows from the network
// key and the device, and the regions are padded with zeros to the three slots.
func encodeRecord(device DeviceID, keyNumber uint32, sequence uint64, networkKey, discoveryKey []byte, regions []uint16, addresses []netip.AddrPort) ([]byte, error) {
	if err := checkLength("network key", networkKey, networkKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("discovery key", discoveryKey, networkKeyLength); err != nil {
		return nil, err
	}
	if len(regions) > recordRegions || len(addresses) > maxRecordAddresses {
		return nil, invalid("record has %d regions and %d addresses", len(regions), len(addresses))
	}
	tunnel, err := tunnelAddress(networkKey, device)
	if err != nil {
		return nil, err
	}
	body := []byte{recordVersion}
	body = append(body, device[:]...)
	body = binary.BigEndian.AppendUint32(body, keyNumber)
	body = binary.BigEndian.AppendUint64(body, sequence)
	body = append(body, networkKey...)
	body = append(body, discoveryKey...)
	t16 := tunnel.As16()
	body = append(body, t16[:]...)
	var slots [recordRegions]uint16
	copy(slots[:], regions)
	for _, r := range slots {
		body = binary.BigEndian.AppendUint16(body, r)
	}
	count := len(addresses)
	if count > math.MaxUint8 {
		return nil, invalid("record has %d addresses", count)
	}
	body = append(body, byte(count))
	for _, ap := range addresses {
		a16 := ap.Addr().As16()
		body = append(body, a16[:]...)
		body = binary.BigEndian.AppendUint16(body, ap.Port())
	}
	return body, nil
}

// state returns the state of a group that holds no base yet.
func (f *listFixture) state() *listState {
	return newListState(f.group, f.linkDigest, f.link)
}

// baseOf returns the body of a base of the group with the devices, sorted by identifier.
func (f *listFixture) baseOf(version uint64, keyNumber uint32, devices ...deviceEntry) baseBody {
	ds := slices.Clone(devices)
	slices.SortFunc(ds, func(a, b deviceEntry) int { return bytes.Compare(a.id[:], b.id[:]) })
	return baseBody{
		head:         baseHead{group: f.group, link: f.linkDigest, version: version, keyNumber: keyNumber, keyCheck: f.check},
		groupName:    "Family",
		relayRegions: []uint16{1},
		people:       []personEntry{{id: f.person1, name: "Person one"}, {id: f.person2, name: "Person two"}},
		devices:      ds,
	}
}

// sealBase signs the base with the group signing key.
func (f *listFixture) sealBase(t testing.TB, b baseBody) *signedObject {
	t.Helper()
	body, err := b.encode()
	check(t, err)
	o, err := seal(ObjectBase, f.groupKey, body)
	check(t, err)
	return o
}

// addition returns an addition of the entry, signed with the record-signing key of the signer.
func (f *listFixture) addition(t testing.TB, signer listDevice, entry deviceEntry) *signedObject {
	t.Helper()
	body, err := encodeAddition(f.group, signer.entry.id, entry)
	check(t, err)
	o, err := seal(ObjectAddition, signer.record, body)
	check(t, err)
	return o
}

// update returns the update of a device, signed with its transport key.
func (f *listFixture) update(t testing.TB, dev listDevice, counter uint64, networkKey []byte, region uint16) *signedObject {
	t.Helper()
	body, err := encodeUpdate(f.group, dev.entry.id, counter, networkKey, region, "contact")
	check(t, err)
	o, err := seal(ObjectUpdate, dev.transport, body)
	check(t, err)
	return o
}

// record returns the device record of a device, signed with its transport key.
func (f *listFixture) record(t testing.TB, dev listDevice, keyNumber uint32, sequence uint64, networkKey []byte, regions []uint16, addresses []netip.AddrPort) *signedObject {
	t.Helper()
	body, err := encodeRecord(dev.entry.id, keyNumber, sequence, networkKey, pattern(0x93, networkKeyLength), regions, addresses)
	check(t, err)
	o, err := seal(ObjectDeviceRecord, dev.transport, body)
	check(t, err)
	return o
}

// recoveryLink returns the digest and the decoded body of a recovery link of the group with the
// recovery number and the last key number. Its recovery keys come from the seed pattern(0x17).
// The link is not signed, because merge takes a link as the state gives it.
func (f *listFixture) recoveryLink(t testing.TB, number, last uint32) ([identifierLength]byte, groupLink) {
	t.Helper()
	signing, receiving, err := recoveryPublicKeys(pattern(0x17, seedLength))
	check(t, err)
	body := []byte{objectFormat, linkKindRecovery}
	body = append(body, f.group[:]...)
	body = append(body, f.linkDigest[:]...)
	body = binary.BigEndian.AppendUint32(body, 2)
	body = binary.BigEndian.AppendUint32(body, number)
	body = binary.BigEndian.AppendUint32(body, last)
	body = append(body, f.admin.entry.id[:]...)
	body = append(body, f.groupKey.PublicKey().Bytes()...)
	body = append(body, signing...)
	body = append(body, receiving...)
	link, err := parseLink(body)
	check(t, err)
	return objectDigest(kindLabel(ObjectLink), body), *link
}

// mergeAll merges the objects into the state in one call and returns the new state.
func mergeAll(t testing.TB, s *listState, objs []*signedObject) *listState {
	t.Helper()
	next, _, err := s.merge(objs)
	check(t, err)
	return next
}

// addrPort returns the address with the port.
func addrPort(t testing.TB, text string, port uint16) netip.AddrPort {
	t.Helper()
	a, err := netip.ParseAddr(text)
	check(t, err)
	return netip.AddrPortFrom(a, port)
}

// richNetworkKey is the network key of the phone in the rich scenario.
func richNetworkKey() []byte { return pattern(0x92, networkKeyLength) }

// richAddresses are the two addresses of the phone in the rich scenario.
func richAddresses(t testing.TB) []netip.AddrPort {
	t.Helper()
	return []netip.AddrPort{addrPort(t, "2001:db8::1", 443), addrPort(t, "2001:db8::2", 8443)}
}

// richState returns the state of the group with a vault that has both roles, two relay
// regions, an update of the phone and a record of the phone with its addresses.
func richState(t testing.TB, f *listFixture) *listState {
	t.Helper()
	b := f.baseOf(1, 1, f.admin.entry, f.phone.entry)
	b.relayRegions = []uint16{1, 4}
	b.relayListAddress = "https://relay.example.test/list"
	b.vaults = []sharedVault{{
		id:         pattern(0xa1, vaultLength),
		keyNumber:  2,
		keyPending: true,
		access:     []vaultAccess{{person: f.person1, role: RoleEditor}, {person: f.person2, role: RoleReader}},
	}}
	base := f.sealBase(t, b)
	upd := f.update(t, f.phone, 1, pattern(0x91, networkKeyLength), 4)
	rec := f.record(t, f.phone, 1, 1, richNetworkKey(), []uint16{1, 4}, richAddresses(t))
	return mergeAll(t, f.state(), []*signedObject{base, upd, rec})
}

// deviceIn returns the device of the list with the identifier.
func deviceIn(t testing.TB, l *MemberList, id DeviceID) Device {
	t.Helper()
	for _, d := range l.Devices {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("device %s is not in the list", id)
	return Device{}
}

// TestMemberListHoldsAllFields checks every field of section 7 of the list that a base, an
// update and a record give (M-13, N-17): a vault with both roles, the tunnel address and the
// addresses of a device with a record, the update-only device without addresses, and a
// recovery link with recovery number 2.
func TestMemberListHoldsAllFields(t *testing.T) {
	f := fixtures(t)
	s := richState(t, f)
	l := s.list
	if l == nil {
		t.Fatal("the list is nil although a base is held")
	}
	if l.Group != GroupID(f.group) || l.Version != 1 || l.KeyNumber != 1 || l.RecoveryNumber != 0 {
		t.Errorf("group, version, key number or recovery number = %v %d %d %d", l.Group, l.Version, l.KeyNumber, l.RecoveryNumber)
	}
	if l.GroupName != "Family" || l.Admin != f.admin.entry.id {
		t.Errorf("group name %q or admin %s is wrong", l.GroupName, l.Admin)
	}
	if !bytes.Equal(l.GroupSigningKey, f.groupKey.PublicKey().Bytes()) ||
		!bytes.Equal(l.RecoverySigningKey, f.link.recoverySigning) ||
		!bytes.Equal(l.RecoveryReceivingKey, f.link.recoveryReceiving) {
		t.Error("a key of the group differs from the link")
	}
	if !slices.Equal(l.RelayRegions, []uint16{1, 4}) || l.RelayListAddress != "https://relay.example.test/list" {
		t.Errorf("relay regions %v or relay list address %q are wrong", l.RelayRegions, l.RelayListAddress)
	}
	wantPeople := []Person{{ID: personID(f.person1), Name: "Person one"}, {ID: personID(f.person2), Name: "Person two"}}
	if !reflect.DeepEqual(l.People, wantPeople) {
		t.Errorf("people = %+v, want %+v", l.People, wantPeople)
	}

	if len(l.Devices) != 2 {
		t.Fatalf("%d devices, want 2", len(l.Devices))
	}
	admin := deviceIn(t, l, f.admin.entry.id)
	if admin.Person != personID(f.person1) || admin.Name != "Admin laptop" ||
		!bytes.Equal(admin.TransportKey, f.admin.entry.transport) ||
		!bytes.Equal(admin.RecordSigningKey, f.admin.entry.recordSigning) ||
		!bytes.Equal(admin.ReceivingKey1, f.admin.entry.receiving1) ||
		!bytes.Equal(admin.ReceivingKey2, f.admin.entry.receiving2) {
		t.Errorf("admin device fields are wrong: %+v", admin)
	}
	if admin.NetworkKey != nil || admin.TunnelAddress.IsValid() || admin.RelayRegions != nil || admin.Addresses != nil {
		t.Errorf("admin has no record or update, but has network data: %+v", admin)
	}

	phone := deviceIn(t, l, f.phone.entry.id)
	if phone.Person != personID(f.person2) || phone.Name != "Phone" ||
		!bytes.Equal(phone.TransportKey, f.phone.entry.transport) ||
		!bytes.Equal(phone.RecordSigningKey, f.phone.entry.recordSigning) {
		t.Errorf("phone device fields are wrong: %+v", phone)
	}
	if !bytes.Equal(phone.NetworkKey, richNetworkKey()) {
		t.Error("network key of the phone is not the one of its record, so the record does not win over the update")
	}
	if !slices.Equal(phone.RelayRegions, []uint16{1, 4}) {
		t.Errorf("relay regions of the phone = %v, want those of its record [1 4]", phone.RelayRegions)
	}
	if !slices.Equal(phone.Addresses, richAddresses(t)) {
		t.Errorf("addresses of the phone = %v", phone.Addresses)
	}
	wantTunnel, err := tunnelAddress(richNetworkKey(), f.phone.entry.id)
	check(t, err)
	if phone.TunnelAddress != wantTunnel {
		t.Errorf("tunnel address = %s, want %s", phone.TunnelAddress, wantTunnel)
	}

	if len(l.Vaults) != 1 {
		t.Fatalf("%d vaults, want 1", len(l.Vaults))
	}
	v := l.Vaults[0]
	wantAccess := []Access{{Person: personID(f.person1), Role: RoleEditor}, {Person: personID(f.person2), Role: RoleReader}}
	if v.ID != VaultID(pattern(0xa1, vaultLength)) || v.KeyNumber != 2 || !v.KeyPending || !reflect.DeepEqual(v.Access, wantAccess) {
		t.Errorf("vault = %+v, want key number 2, pending, both roles", v)
	}

	// An update without a record gives the network key and the region, and no addresses.
	b := f.baseOf(1, 1, f.admin.entry, f.phone.entry)
	key2 := pattern(0x95, networkKeyLength)
	only := mergeAll(t, f.state(), []*signedObject{f.sealBase(t, b), f.update(t, f.phone, 1, key2, 4)})
	phoneOnly := deviceIn(t, only.list, f.phone.entry.id)
	wantOnly, err := tunnelAddress(key2, f.phone.entry.id)
	check(t, err)
	if !bytes.Equal(phoneOnly.NetworkKey, key2) || !slices.Equal(phoneOnly.RelayRegions, []uint16{4}) ||
		phoneOnly.Addresses != nil || phoneOnly.TunnelAddress != wantOnly {
		t.Errorf("update-only device = %+v", phoneOnly)
	}

	// A recovery link of recovery number 2: the base must hold the key number of the link's lowest allowed.
	recDigest, rl := f.recoveryLink(t, 2, 1)
	state := newListState(f.group, recDigest, rl)
	lowest, err := keyNumberOf(state.lowestKeyNumber())
	check(t, err)
	b2 := f.baseOf(2, lowest, f.admin.entry)
	b2.head.link = recDigest
	after := mergeAll(t, state, []*signedObject{f.sealBase(t, b2)})
	if after.list == nil || after.list.RecoveryNumber != 2 || after.list.Version != 2 ||
		after.list.KeyNumber != b2.head.keyNumber || !bytes.Equal(after.list.RecoverySigningKey, rl.recoverySigning) {
		t.Errorf("list under the recovery link = %+v", after.list)
	}
}

// listCase is an invalid case of groups.json; its inputs name objects of the member list or vectors.
type listCase struct {
	Name   string      `json:"name"`
	Rule   string      `json:"rule"`
	Inputs []listInput `json:"inputs"`
}

// listInput is one input of a case: hex, or the name of a vector of the same file.
type listInput struct {
	Name   string `json:"name"`
	Hex    string `json:"hex"`
	Vector string `json:"vector"`
}

// data returns the bytes of the input. An input with a vector name gives the output of that vector.
func (in listInput) data(t testing.TB) []byte {
	t.Helper()
	if in.Vector != "" {
		return vectorOf(t, groupsDocument, in.Vector).output(t)
	}
	return decodeHex(t, in.Hex)
}

// listCasesOnce reads the invalid cases of groups.json once. The inputs keep their vector names,
// which the vectorDocument of decode_test.go does not keep.
var listCasesOnce = sync.OnceValues(func() (map[string]listCase, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "vectors", "groups.json")) // #nosec G304 -- fixed path of a committed test vector file
	if err != nil {
		return nil, err
	}
	var doc struct {
		Invalid []listCase `json:"invalid"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("groups.json: %w", err)
	}
	out := make(map[string]listCase, len(doc.Invalid))
	for _, c := range doc.Invalid {
		out[c.Name] = c
	}
	return out, nil
})

// invalidListNames are the cases of groups.json that the member list must refuse with their rule.
var invalidListNames = []string{
	"base-of-another-group",
	"base-signed-with-another-key",
	"base-key-number-over-limit",
	"base-vault-key-number-over-limit",
	"base-without-the-admin",
	"base-lists-a-removed-device",
	"base-with-a-lower-version",
	"base-with-the-same-version-and-higher-digest",
	"addition-of-a-removed-device",
	"addition-by-an-unknown-signer",
	"addition-by-a-removed-device",
	"addition-by-a-removed-device-with-a-lower-digest",
	"addition-for-another-person",
	"two-additions-for-one-device",
	"update-with-an-old-counter",
	"base-under-the-old-key-after-handover",
	"base-after-recovery-with-a-low-key-number",
}

// listKindOf returns the kind of the object that an input names.
func listKindOf(t testing.TB, name string) ObjectKind {
	t.Helper()
	switch name {
	case "link_create", "link_handover", "link_recovery":
		return ObjectLink
	case "base", "held_base", "next_base":
		return ObjectBase
	case "addition", "first_addition", "second_addition":
		return ObjectAddition
	case "held_update", "next_update":
		return ObjectUpdate
	}
	t.Fatalf("input %s is not an object of the member list", name)
	return 0
}

// checkInvalidCase runs a case: the link inputs give the chain, the inputs that are not
// next_* are merged first, and the next_* inputs in a second call. The case passes when the
// rule is the code of an error or of a refusal of either call (M-1 to M-8).
func checkInvalidCase(t *testing.T, c listCase) {
	t.Helper()
	var (
		group    [identifierLength]byte
		haveLink bool
		last     *signedObject
		held     []*signedObject
		next     []*signedObject
	)
	for _, in := range c.Inputs {
		o, err := parseObject(listKindOf(t, in.Name), in.data(t))
		check(t, err)
		switch {
		case o.kind == ObjectLink:
			if in.Name == "link_create" {
				group, haveLink = o.digest, true
			}
			last = o
		case strings.HasPrefix(in.Name, "next_"):
			next = append(next, o)
		default:
			held = append(held, o)
		}
	}
	if !haveLink {
		t.Fatal("the case has no link_create")
	}
	s := newListState(group, last.digest, *last.link)
	got := map[Code]bool{}
	for _, objs := range [][]*signedObject{held, next} {
		if len(objs) == 0 {
			continue
		}
		n, refusals, err := s.merge(objs)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("merge: %v", err)
			}
			got[e.Code] = true
			break
		}
		for _, r := range refusals {
			got[r.Code] = true
		}
		s = n
	}
	if !got[Code(c.Rule)] {
		t.Errorf("rule %s: the member list gave %v", c.Rule, got)
	}
}

// TestInvalidListVectors runs the 17 invalid cases of the member list of groups.json. A missing
// case fails the test (M-1 to M-8).
func TestInvalidListVectors(t *testing.T) {
	cases, err := listCasesOnce()
	check(t, err)
	for _, name := range invalidListNames {
		c, ok := cases[name]
		if !ok {
			t.Errorf("invalid case %s is missing from groups.json", name)
			continue
		}
		t.Run(name, func(t *testing.T) { checkInvalidCase(t, c) })
	}
}

// TestFurtherDeviceOfTheSamePerson: an admin adds a device of its own person, and it is listed (M-4, M-5).
func TestFurtherDeviceOfTheSamePerson(t *testing.T) {
	f := fixtures(t)
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	tablet, err := newListDevice("Tablet", f.person1, 0x31)
	check(t, err)
	add := f.addition(t, f.admin, tablet.entry)
	s1 := mergeAll(t, f.state(), []*signedObject{base})
	s2, refusals, err := s1.merge([]*signedObject{add})
	check(t, err)
	if len(refusals) != 0 {
		t.Errorf("refusals = %v, want none", refusals)
	}
	if len(s2.list.Devices) != 3 {
		t.Fatalf("%d devices, want 3", len(s2.list.Devices))
	}
	if d := deviceIn(t, s2.list, tablet.entry.id); d.Person != personID(f.person1) || d.Name != "Tablet" {
		t.Errorf("added device = %+v", d)
	}
}

// TestFurtherDeviceForAnotherPerson: an admin adds a device of another person, which is OTHER_PERSON
// and does not change the list (M-4).
func TestFurtherDeviceForAnotherPerson(t *testing.T) {
	f := fixtures(t)
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	tablet, err := newListDevice("Tablet", f.person2, 0x31)
	check(t, err)
	add := f.addition(t, f.admin, tablet.entry)
	s1 := mergeAll(t, f.state(), []*signedObject{base})
	s2, refusals, err := s1.merge([]*signedObject{add})
	check(t, err)
	want := []Refusal{{Code: OtherPerson, Kind: ObjectAddition, Digest: add.digest}}
	if !slices.Equal(refusals, want) {
		t.Errorf("refusals = %v, want %v", refusals, want)
	}
	if len(s2.list.Devices) != 2 {
		t.Errorf("%d devices, want 2", len(s2.list.Devices))
	}
}

// TestBaseSignedByMemberKey: a base signed with a device key and not with the group signing key is
// BAD_SIGNATURE, and as a new object it is an error that leaves nothing applied (M-1, M-8).
func TestBaseSignedByMemberKey(t *testing.T) {
	f := fixtures(t)
	body, err := f.baseOf(1, 1, f.admin.entry, f.phone.entry).encode()
	check(t, err)
	bad, err := seal(ObjectBase, f.admin.transport, body)
	check(t, err)
	next, _, err := f.state().merge([]*signedObject{bad})
	wantRefusal(t, err, BadSignature)
	if next != nil {
		t.Error("a refused merge returned a state")
	}
}

// TestAnyOrderGivesOneList: the same objects give the same list in any order, in any split into
// calls, and one at a time (M-10). The orders come from a fixed seed, so that a failure repeats.
func TestAnyOrderGivesOneList(t *testing.T) {
	f := fixtures(t)
	objs := orderObjects(t, f)
	ref := mergeAll(t, f.state(), objs)
	if ref.list == nil {
		t.Fatal("the reference list is nil")
	}

	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- fixed seed, a test needs repeatable orders
	for i := 0; i < 1000; i++ {
		order := slices.Clone(objs)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] }) // #nosec G404 -- fixed seed, a test needs repeatable orders
		parts := rng.IntN(4) + 1
		cuts := []int{0}
		for k := 1; k < parts; k++ {
			cuts = append(cuts, rng.IntN(len(order)+1))
		}
		cuts = append(cuts, len(order))
		slices.Sort(cuts)
		s := f.state()
		for k := 0; k+1 < len(cuts); k++ {
			s = mergeAll(t, s, order[cuts[k]:cuts[k+1]])
		}
		if !reflect.DeepEqual(s.list, ref.list) {
			t.Fatalf("order %d in %d parts gives another list", i, parts)
		}
	}

	for i := 0; i < 20; i++ {
		order := slices.Clone(objs)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] }) // #nosec G404 -- fixed seed, a test needs repeatable orders
		s := f.state()
		for _, o := range order {
			s = mergeAll(t, s, []*signedObject{o})
		}
		if !reflect.DeepEqual(s.list, ref.list) {
			t.Fatalf("one-at-a-time order %d gives another list", i)
		}
	}
}

// orderObjects returns the objects of the order test: bases of versions 1 and 2, two bases of
// version 3 of which one removes the phone, additions by both devices, updates of the phone with
// the same counter, and records under two key numbers.
func orderObjects(t testing.TB, f *listFixture) []*signedObject {
	t.Helper()
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))
	a := f.baseOf(3, 1, f.admin.entry, f.phone.entry)
	a.groupName = "Family A"
	b := f.baseOf(3, 1, f.admin.entry)
	b.groupName = "Family B"
	b.removed = []removedDevice{{id: f.phone.entry.id, person: f.person2, recordSigning: f.phone.entry.recordSigning, lastRecord: 3}}
	v3a := f.sealBase(t, a)
	v3b := f.sealBase(t, b)

	tablet, err := newListDevice("Tablet", f.person1, 0x31)
	check(t, err)
	other, err := newListDevice("Phone tablet", f.person2, 0x33)
	check(t, err)
	addTablet := f.addition(t, f.admin, tablet.entry)
	addOther := f.addition(t, f.phone, other.entry)

	addrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}
	addrs2 := []netip.AddrPort{addrPort(t, "2001:db8::9", 8443)}
	return []*signedObject{
		v1, v2, v3a, v3b,
		addTablet, addOther,
		f.update(t, f.admin, 1, pattern(0x94, networkKeyLength), 1),
		f.update(t, f.phone, 1, pattern(0x95, networkKeyLength), 1),
		f.update(t, f.phone, 2, pattern(0x96, networkKeyLength), 4),
		f.update(t, f.phone, 2, pattern(0x97, networkKeyLength), 4),
		f.record(t, f.admin, 1, 1, pattern(0x98, networkKeyLength), []uint16{1}, addrs),
		f.record(t, f.admin, 1, 2, pattern(0x98, networkKeyLength), []uint16{1}, addrs2),
		f.record(t, f.phone, 1, 1, pattern(0x99, networkKeyLength), []uint16{4}, addrs),
		f.record(t, f.phone, 2, 1, pattern(0x9a, networkKeyLength), []uint16{4}, addrs),
	}
}

// TestRepeatedAndOlderChanges: a repeated object changes nothing, and an older base or an older
// update is refused and leaves the list as it was (M-3, M-6, M-10).
func TestRepeatedAndOlderChanges(t *testing.T) {
	f := fixtures(t)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))
	u1 := f.update(t, f.phone, 1, pattern(0x95, networkKeyLength), 1)
	u2 := f.update(t, f.phone, 2, pattern(0x96, networkKeyLength), 4)
	s1 := mergeAll(t, f.state(), []*signedObject{v2, u2})

	again, refusals, err := s1.merge([]*signedObject{v2, u2})
	check(t, err)
	if len(refusals) != 0 || !reflect.DeepEqual(again.list, s1.list) {
		t.Errorf("a repeated object gave refusals %v or another list", refusals)
	}

	older, refusals, err := s1.merge([]*signedObject{v1})
	check(t, err)
	if want := []Refusal{{Code: OlderVersion, Kind: ObjectBase, Digest: v1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("older base refusals = %v, want %v", refusals, want)
	}
	if !reflect.DeepEqual(older.list, s1.list) {
		t.Error("an older base changed the list")
	}

	older, refusals, err = s1.merge([]*signedObject{u1})
	check(t, err)
	if want := []Refusal{{Code: OldCounter, Kind: ObjectUpdate, Digest: u1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("older update refusals = %v, want %v", refusals, want)
	}
	if !reflect.DeepEqual(older.list, s1.list) {
		t.Error("an older update changed the list")
	}
}

// TestSameVersionIsReported: two bases of one version give one SAME_VERSION_LOST, for the
// higher digest, in both orders and when they come one at a time (M-3).
func TestSameVersionIsReported(t *testing.T) {
	f := fixtures(t)
	ba := f.baseOf(3, 1, f.admin.entry, f.phone.entry)
	ba.groupName = "Family A"
	bb := f.baseOf(3, 1, f.admin.entry, f.phone.entry)
	bb.groupName = "Family B"
	a := f.sealBase(t, ba)
	b := f.sealBase(t, bb)
	winner, loser := a, b
	if bytes.Compare(a.digest[:], b.digest[:]) > 0 {
		winner, loser = b, a
	}
	want := []Refusal{{Code: SameVersionLost, Kind: ObjectBase, Digest: loser.digest}}

	for _, order := range [][]*signedObject{{a, b}, {b, a}} {
		next, refusals, err := f.state().merge(order)
		check(t, err)
		if !slices.Equal(refusals, want) {
			t.Errorf("refusals = %v, want %v", refusals, want)
		}
		if next.base.digest != winner.digest {
			t.Error("the lower digest did not win")
		}
	}
	for _, pair := range [][2]*signedObject{{a, b}, {b, a}} {
		first, _, err := f.state().merge([]*signedObject{pair[0]})
		check(t, err)
		next, refusals, err := first.merge([]*signedObject{pair[1]})
		check(t, err)
		if !slices.Equal(refusals, want) {
			t.Errorf("one at a time: refusals = %v, want %v", refusals, want)
		}
		if next.base.digest != winner.digest {
			t.Error("one at a time: the lower digest did not win")
		}
	}
}

// TestErrorLeavesStateUnchanged: a refused call changes nothing in the state, and a call that
// succeeds leaves the state it was made from as it was (M-8, M-11).
func TestErrorLeavesStateUnchanged(t *testing.T) {
	f := fixtures(t)
	s1 := mergeAll(t, f.state(), []*signedObject{
		f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry)),
		f.update(t, f.phone, 1, pattern(0x95, networkKeyLength), 1),
	})
	before := s1.list.clone()
	changes := len(s1.changes)

	body, err := f.baseOf(2, 1, f.admin.entry, f.phone.entry).encode()
	check(t, err)
	bad, err := seal(ObjectBase, f.admin.transport, body)
	check(t, err)
	valid := f.update(t, f.phone, 2, pattern(0x96, networkKeyLength), 4)
	next, _, err := s1.merge([]*signedObject{valid, bad})
	wantRefusal(t, err, BadSignature)
	if next != nil {
		t.Error("a refused merge returned a state")
	}
	if !reflect.DeepEqual(s1.list, before) || len(s1.changes) != changes {
		t.Error("a refused merge changed the state")
	}

	if _, _, err := s1.merge([]*signedObject{valid}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s1.list, before) || len(s1.changes) != changes {
		t.Error("a merge that succeeded changed the state it was made from")
	}
}

// TestSixtyFourDevicesRefuseAnother: a list of 64 devices takes no 65th, which is LIMIT_EXCEEDED (M-5).
func TestSixtyFourDevicesRefuseAnother(t *testing.T) {
	f := fixtures(t)
	devices := []deviceEntry{f.admin.entry}
	for i := uint32(1); i < maxDevices; i++ {
		devices = append(devices, fillerDevice(i, f.person1))
	}
	base := f.sealBase(t, f.baseOf(1, 1, devices...))
	add := f.addition(t, f.admin, fillerDevice(maxDevices, f.person1))
	next, refusals, err := f.state().merge([]*signedObject{base, add})
	check(t, err)
	want := []Refusal{{Code: LimitExceeded, Kind: ObjectAddition, Digest: add.digest}}
	if !slices.Equal(refusals, want) {
		t.Errorf("refusals = %v, want %v", refusals, want)
	}
	if len(next.list.Devices) != maxDevices {
		t.Errorf("%d devices, want %d", len(next.list.Devices), maxDevices)
	}
}

// TestKeptAsideIsCapped: 257 additions from a signer that is in no base keep the 256 lowest
// digests and refuse the highest. Once the signer is in a base, the kept ones are BAD_SIGNATURE (M-9).
func TestKeptAsideIsCapped(t *testing.T) {
	f := fixtures(t)
	signer := fillerDevice(1000, f.person1)
	var adds []*signedObject
	for i := 0; i < maxKeptAside+1; i++ {
		entry := fillerDevice(2000, f.person1)
		entry.name = fmt.Sprintf("u%03d", i)
		body, err := encodeAddition(f.group, signer.id, entry)
		check(t, err)
		o, err := parseObject(ObjectAddition, append(body, pattern(0x55, signatureLength)...))
		check(t, err)
		adds = append(adds, o)
	}

	next, refusals, err := f.state().merge(adds)
	check(t, err)
	sorted := slices.Clone(adds)
	slices.SortFunc(sorted, byDigest)
	if len(next.changes) != maxKeptAside {
		t.Fatalf("%d objects kept aside, want %d", len(next.changes), maxKeptAside)
	}
	for i, o := range next.changes {
		if o.digest != sorted[i].digest {
			t.Fatalf("kept object %d is not among the lowest digests", i)
		}
	}
	highest := sorted[len(sorted)-1]
	if !slices.Contains(refusals, Refusal{Code: UnknownSigner, Kind: ObjectAddition, Digest: highest.digest}) {
		t.Error("the highest digest is not refused as UNKNOWN_SIGNER")
	}

	withSigner := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry, signer))
	_, refusals, err = next.merge([]*signedObject{withSigner})
	check(t, err)
	bad := 0
	for _, r := range refusals {
		if r.Code == BadSignature {
			bad++
		}
	}
	if bad != maxKeptAside {
		t.Errorf("%d kept objects refused as BAD_SIGNATURE once the signer is in a base, want %d", bad, maxKeptAside)
	}
}

// TestCloneIsIndependent: a clone of the list shares no slice with it (M-11, M-13).
func TestCloneIsIndependent(t *testing.T) {
	f := fixtures(t)
	l := richState(t, f).list
	if (*MemberList)(nil).clone() != nil {
		t.Error("the clone of a nil list is not nil")
	}
	snapshot := l.clone()
	c := l.clone()
	c.GroupSigningKey[0] ^= 0xff
	c.RelayRegions[0] = 9
	c.People[0].Name = "changed"
	c.Devices[0].TransportKey[0] ^= 0xff
	phone := -1
	for i, d := range c.Devices {
		if d.ID == f.phone.entry.id {
			phone = i
		}
	}
	if phone < 0 {
		t.Fatal("the phone is not in the clone")
	}
	c.Devices[phone].NetworkKey[0] ^= 0xff
	c.Devices[phone].RelayRegions[0] = 9
	c.Devices[phone].Addresses[0] = netip.AddrPort{}
	c.Vaults[0].Access[0].Role = RoleReader
	if !reflect.DeepEqual(l, snapshot) {
		t.Error("changing the clone changed the list")
	}
	if reflect.DeepEqual(c, l) {
		t.Error("the clone did not change")
	}
}
