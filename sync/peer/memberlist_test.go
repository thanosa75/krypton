package peer

// Inputs: the invalid cases of doc/vectors/groups.json (read once), the vectors that they
// name, and the signed objects that these tests make with the fixed seeds below. Outputs:
// pass or fail of each test. Calls: merge, clone, parseObject, parseLink, the encoders of
// object.go, tunnelAddress and recoveryPublicKeys. Nothing here uses the network or a real
// account, no test sleeps, and no test runs in parallel. The obligations M-1 to M-21 of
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

// invalidListForms are the cases of groups.json that the member list must refuse with their
// rule, and whether the rule closes (section 14): true gives an error, false a Refusal.
// "closes" rules are returned as an error and nothing is applied; "ignored" and "reported" rules
// are a Refusal. The effect of a removed device in a base closes; the same rule for an addition is ignored.
var invalidListForms = []struct {
	name   string
	closes bool
}{
	{"base-of-another-group", true},
	{"base-signed-with-another-key", true},
	{"base-key-number-over-limit", true},
	{"base-vault-key-number-over-limit", true},
	{"base-without-the-admin", true},
	{"base-lists-a-removed-device", true},
	{"base-after-recovery-with-a-low-key-number", true},
	{"base-with-a-lower-version", false},
	{"base-with-the-same-version-and-higher-digest", false},
	{"base-under-the-old-key-after-handover", false},
	{"addition-of-a-removed-device", false},
	{"addition-by-an-unknown-signer", false},
	{"addition-by-a-removed-device", false},
	{"addition-by-a-removed-device-with-a-lower-digest", false},
	{"addition-for-another-person", false},
	{"two-additions-for-one-device", false},
	{"update-with-an-old-counter", false},
	{"removal-signed-by-a-member", true},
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
	case "payload":
		return ObjectRemovalNotice
	case "held_update", "next_update":
		return ObjectUpdate
	}
	t.Fatalf("input %s is not an object of the member list", name)
	return 0
}

// checkInvalidCase runs a case: the link inputs give the chain, the inputs that are not
// next_* are merged first, and the next_* inputs in a second call. A closing rule must be
// the code of the error of a call, and an ignored or reported rule must be the code of a
// Refusal and no error (M-1 to M-8, section 14).
func checkInvalidCase(t *testing.T, c listCase, closes bool) {
	t.Helper()
	var (
		group    [identifierLength]byte
		haveLink bool
		last     *signedObject
		held     []*signedObject
		next     []*signedObject
	)
	for _, in := range c.Inputs {
		if in.Name == "own_device" {
			continue // a device of the case, not an object of the member list
		}
		data := in.data(t)
		if in.Name == "payload" {
			// A payload of a removal notice is the signed notice, then the count of links and the links (G-19).
			// The merge takes the signed notice; the links belong to the session.
			if len(data) < signedRemovalLength {
				t.Fatalf("payload has %d bytes, want at least %d", len(data), signedRemovalLength)
			}
			data = data[:signedRemovalLength]
		}
		o, err := parseObject(listKindOf(t, in.Name), data)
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
	var closed Code
	refused := map[Code]bool{}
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
			closed = e.Code
			break
		}
		for _, r := range refusals {
			refused[r.Code] = true
		}
		s = n
	}
	rule := Code(c.Rule)
	switch {
	case closes && closed != rule:
		t.Errorf("rule %s closes: the member list gave the error %q and refusals %v", c.Rule, closed, refused)
	case !closes && closed != "":
		t.Errorf("rule %s is ignored: the member list gave the error %q", c.Rule, closed)
	case !closes && !refused[rule]:
		t.Errorf("rule %s is ignored: the member list gave the refusals %v", c.Rule, refused)
	}
}

// TestInvalidListVectors runs the 18 invalid cases of the member list of groups.json. Each case
// gives the code of its rule as an error when the rule closes, and as a Refusal otherwise, as
// section 14 sets (M-1 to M-8). A missing case fails the test.
func TestInvalidListVectors(t *testing.T) {
	cases, err := listCasesOnce()
	check(t, err)
	for _, form := range invalidListForms {
		c, ok := cases[form.name]
		if !ok {
			t.Errorf("invalid case %s is missing from groups.json", form.name)
			continue
		}
		t.Run(form.name, func(t *testing.T) { checkInvalidCase(t, c, form.closes) })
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
	// The version 3 base that wins by digest decides whether the watch is listed (objs[2] is version 3, A).
	hasWatch := slices.ContainsFunc(ref.list.Devices, func(d Device) bool { return d.Name == "Watch" })
	if hasWatch != (ref.base.digest == objs[2].digest) {
		t.Errorf("the watch is listed = %v under the base with digest %x", hasWatch, ref.base.digest)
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
// version 3 of which one removes the phone and the other adds a watch that only it lists, and
// these additions: an effective one, a second one for the same device with other content, one by
// an unknown signer, one by the removed phone, one for another person, and one by the watch.
// It also has updates of the phone with the same counter, records under two key numbers, and a removal
// notice of the phone under version 3, which only b removes.
func orderObjects(t testing.TB, f *listFixture) []*signedObject {
	t.Helper()
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))
	watch, err := newListDevice("Watch", f.person1, 0x37)
	check(t, err)
	a := f.baseOf(3, 1, f.admin.entry, f.phone.entry, watch.entry)
	a.groupName = "Family A"
	b := f.baseOf(3, 1, f.admin.entry)
	b.groupName = "Family B"
	b.removed = []removedDevice{{id: f.phone.entry.id, person: f.person2, recordSigning: f.phone.entry.recordSigning, lastRecord: 3}}
	v3a := f.sealBase(t, a)
	v3b := f.sealBase(t, b)

	tablet, err := newListDevice("Tablet", f.person1, 0x31)
	check(t, err)
	tabletAlt := tablet.entry
	tabletAlt.name = "Tablet alternative"
	other, err := newListDevice("Phone tablet", f.person2, 0x33)
	check(t, err)
	stranger, err := newListDevice("Stranger", f.person1, 0x51)
	check(t, err)
	guest, err := newListDevice("Guest", f.person1, 0x53)
	check(t, err)
	helper, err := newListDevice("Watch helper", f.person1, 0x39)
	check(t, err)
	foreign, err := newListDevice("Foreign", f.person2, 0x35)
	check(t, err)

	addrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}
	addrs2 := []netip.AddrPort{addrPort(t, "2001:db8::9", 8443)}
	return []*signedObject{
		v1, v2, v3a, v3b,
		f.addition(t, f.admin, tablet.entry),
		f.addition(t, f.admin, tabletAlt),
		f.addition(t, f.phone, other.entry),
		f.addition(t, stranger, guest.entry),
		f.addition(t, f.admin, foreign.entry),
		f.addition(t, watch, helper.entry),
		f.update(t, f.admin, 1, pattern(0x94, networkKeyLength), 1),
		f.update(t, f.phone, 1, pattern(0x95, networkKeyLength), 1),
		f.update(t, f.phone, 2, pattern(0x96, networkKeyLength), 4),
		f.update(t, f.phone, 2, pattern(0x97, networkKeyLength), 4),
		f.record(t, f.admin, 1, 1, pattern(0x98, networkKeyLength), []uint16{1}, addrs),
		f.record(t, f.admin, 1, 2, pattern(0x98, networkKeyLength), []uint16{1}, addrs2),
		f.record(t, f.phone, 1, 1, pattern(0x99, networkKeyLength), []uint16{4}, addrs),
		f.record(t, f.phone, 2, 1, pattern(0x9a, networkKeyLength), []uint16{4}, addrs),
		sealNotice(t, f.groupKey, f.noticeBody(3, f.phone.entry.id, 3)),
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

	again, refusals, err := s1.merge([]*signedObject{v1, v2, u1, u2})
	check(t, err)
	if want := []Refusal{{Code: OlderVersion, Kind: ObjectBase, Digest: v1.digest}, {Code: OldCounter, Kind: ObjectUpdate, Digest: u1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("everything again gave refusals %v, want %v", refusals, want)
	}
	if !reflect.DeepEqual(again.list, s1.list) || !sameChanges(again, s1) {
		t.Error("the same objects again changed the list or the kept changes")
	}

	older, refusals, err := s1.merge([]*signedObject{v1})
	check(t, err)
	if want := []Refusal{{Code: OlderVersion, Kind: ObjectBase, Digest: v1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("older base refusals = %v, want %v", refusals, want)
	}
	if !reflect.DeepEqual(older.list, s1.list) || !sameChanges(older, s1) {
		t.Error("an older base changed the list or the kept changes")
	}

	older, refusals, err = s1.merge([]*signedObject{u1})
	check(t, err)
	if want := []Refusal{{Code: OldCounter, Kind: ObjectUpdate, Digest: u1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("older update refusals = %v, want %v", refusals, want)
	}
	if !reflect.DeepEqual(older.list, s1.list) || !sameChanges(older, s1) {
		t.Error("an older update changed the list or the kept changes")
	}
}

// sameChanges reports whether two states keep the same objects, byte for byte, in the same order.
func sameChanges(a, b *listState) bool {
	if len(a.changes) != len(b.changes) {
		return false
	}
	for i := range a.changes {
		if !bytes.Equal(a.changes[i].raw, b.changes[i].raw) {
			return false
		}
	}
	return true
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
// digests and refuse the highest, in one call and in split calls, in any order (M-9, M-10).
// Once the signer is in a base, the kept ones are BAD_SIGNATURE (M-8).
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
	sorted := slices.Clone(adds)
	slices.SortFunc(sorted, byDigest)
	highest := sorted[len(sorted)-1]

	rng := rand.New(rand.NewPCG(5, 6)) // #nosec G404 -- fixed seed, a test needs repeatable orders
	for i := 0; i < 5; i++ {
		order := slices.Clone(adds)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] }) // #nosec G404 -- fixed seed, a test needs repeatable orders
		cut := rng.IntN(len(order))
		s, first, err := f.state().merge(order[:cut])
		check(t, err)
		next, second, err := s.merge(order[cut:])
		check(t, err)
		if len(next.changes) != maxKeptAside {
			t.Fatalf("order %d: %d objects kept aside, want %d", i, len(next.changes), maxKeptAside)
		}
		for k, o := range next.changes {
			if o.digest != sorted[k].digest {
				t.Fatalf("order %d: kept object %d is not among the lowest digests", i, k)
			}
		}
		refusals := append(first, second...)
		if !slices.Contains(refusals, Refusal{Code: UnknownSigner, Kind: ObjectAddition, Digest: highest.digest}) {
			t.Errorf("order %d: the highest digest is not refused as UNKNOWN_SIGNER", i)
		}
	}

	next := mergeAll(t, f.state(), adds)
	withSigner := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry, signer))
	_, refusals, err := next.merge([]*signedObject{withSigner})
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

// noticeBody returns the body of a removal notice of the device under the link of the fixture, for
// the base of the version and the last record number of the device (section 3.5).
func (f *listFixture) noticeBody(baseVersion uint64, dev DeviceID, lastRecord uint64) removalBody {
	return removalBody{group: f.group, link: f.linkDigest, baseVersion: baseVersion, device: dev, lastRecord: lastRecord}
}

// sealNotice signs the removal notice with the key and parses the signed object.
func sealNotice(t testing.TB, key *mldsa.PrivateKey, n removalBody) *signedObject {
	t.Helper()
	o, err := seal(ObjectRemovalNotice, key, encodeRemoval(n))
	check(t, err)
	return o
}

// removingPhone returns the base of the version that lists the admin alone and removes the phone.
func (f *listFixture) removingPhone(t testing.TB, version uint64) *signedObject {
	t.Helper()
	b := f.baseOf(version, 1, f.admin.entry)
	b.removed = []removedDevice{{id: f.phone.entry.id, person: f.person2, recordSigning: f.phone.entry.recordSigning, lastRecord: 3}}
	return f.sealBase(t, b)
}

// refusalsOfKind returns the refusals of one kind of object.
func refusalsOfKind(refusals []Refusal, kind ObjectKind) []Refusal {
	var out []Refusal
	for _, r := range refusals {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// TestRemovalNoticeOfAnotherLinkIsStale: a notice that names another link is STALE_LINK and is not kept (M-22).
func TestRemovalNoticeOfAnotherLinkIsStale(t *testing.T) {
	f := fixtures(t)
	s1 := mergeAll(t, f.state(), []*signedObject{f.removingPhone(t, 2)})
	n := f.noticeBody(2, f.phone.entry.id, 3)
	n.link[0] ^= 0xff
	notice := sealNotice(t, f.groupKey, n)
	next, refusals, err := s1.merge([]*signedObject{notice})
	check(t, err)
	want := []Refusal{{Code: StaleLink, Kind: ObjectRemovalNotice, Digest: notice.digest}}
	if !slices.Equal(refusals, want) {
		t.Errorf("refusals = %v, want %v", refusals, want)
	}
	if slices.Contains(next.changes, notice) {
		t.Error("a notice of another link is kept")
	}
}

// TestRemovalNoticeOfAnotherGroupIsWrongGroup: a notice of another group refuses the whole call with WRONG_GROUP (M-22).
func TestRemovalNoticeOfAnotherGroupIsWrongGroup(t *testing.T) {
	f := fixtures(t)
	n := f.noticeBody(2, f.phone.entry.id, 3)
	n.group[0] ^= 0xff
	_, _, err := f.state().merge([]*signedObject{sealNotice(t, f.groupKey, n)})
	wantRefusal(t, err, WrongGroup)
}

// TestRemovalNoticeNeedsTheGroupKey: a notice signed with a device key is BAD_SIGNATURE, an error that leaves
// nothing applied, whether the signer is a member or the removed device itself (M-22, M-8).
func TestRemovalNoticeNeedsTheGroupKey(t *testing.T) {
	f := fixtures(t)
	s1 := mergeAll(t, f.state(), []*signedObject{f.removingPhone(t, 2)})
	signers := []struct {
		name string
		key  *mldsa.PrivateKey
	}{
		{"admin record key", f.admin.record},
		{"admin transport key", f.admin.transport},
		{"removed phone transport key", f.phone.transport},
	}
	for _, s := range signers {
		t.Run(s.name, func(t *testing.T) {
			bad := sealNotice(t, s.key, f.noticeBody(2, f.phone.entry.id, 3))
			next, _, err := s1.merge([]*signedObject{bad})
			wantRefusal(t, err, BadSignature)
			if next != nil {
				t.Error("a refused merge returned a state")
			}
		})
	}
}

// TestRemovalNoticeWaitsForItsRemoval: a notice of a device that the base in force still lists is kept
// aside without a code. Once a base removes the device, the notice is in force and the device is gone (M-22).
func TestRemovalNoticeWaitsForItsRemoval(t *testing.T) {
	f := fixtures(t)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	notice := sealNotice(t, f.groupKey, f.noticeBody(2, f.phone.entry.id, 3))
	s1, refusals, err := f.state().merge([]*signedObject{v1, notice})
	check(t, err)
	if got := refusalsOfKind(refusals, ObjectRemovalNotice); len(got) != 0 {
		t.Errorf("refusals of the notice = %v, want none", got)
	}
	if !slices.Contains(s1.changes, notice) {
		t.Fatal("the notice of a device that is still listed is not kept")
	}
	s2, refusals, err := s1.merge([]*signedObject{f.removingPhone(t, 2)})
	check(t, err)
	if got := refusalsOfKind(refusals, ObjectRemovalNotice); len(got) != 0 {
		t.Errorf("refusals of the notice = %v, want none", got)
	}
	if !slices.Contains(s2.changes, notice) {
		t.Error("the notice is not kept once its device is removed")
	}
	if len(s2.list.Devices) != 1 {
		t.Errorf("%d devices, want 1", len(s2.list.Devices))
	}
}

// TestRemovalNoticeOfTheHighestBaseWins: two notices of one device, under the bases of versions 2 and 3, keep
// the one of version 3, and the other is OLDER_VERSION (M-22).
func TestRemovalNoticeOfTheHighestBaseWins(t *testing.T) {
	f := fixtures(t)
	old := sealNotice(t, f.groupKey, f.noticeBody(2, f.phone.entry.id, 3))
	high := sealNotice(t, f.groupKey, f.noticeBody(3, f.phone.entry.id, 3))
	next, refusals, err := f.state().merge([]*signedObject{f.removingPhone(t, 2), f.removingPhone(t, 3), old, high})
	check(t, err)
	want := []Refusal{{Code: OlderVersion, Kind: ObjectRemovalNotice, Digest: old.digest}}
	if got := refusalsOfKind(refusals, ObjectRemovalNotice); !slices.Equal(got, want) {
		t.Errorf("refusals of the notices = %v, want %v", got, want)
	}
	if !slices.Contains(next.changes, high) || slices.Contains(next.changes, old) {
		t.Error("the notice of the highest base version is not the one kept")
	}
}

// TestRemovalNoticeOfTheLowerDigestWins: two notices of one device under one base version keep the lower
// digest in both orders, and the other is SAME_VERSION_LOST (M-22).
func TestRemovalNoticeOfTheLowerDigestWins(t *testing.T) {
	f := fixtures(t)
	a := sealNotice(t, f.groupKey, f.noticeBody(2, f.phone.entry.id, 3))
	b := sealNotice(t, f.groupKey, f.noticeBody(2, f.phone.entry.id, 4))
	winner, loser := a, b
	if bytes.Compare(a.digest[:], b.digest[:]) > 0 {
		winner, loser = b, a
	}
	want := []Refusal{{Code: SameVersionLost, Kind: ObjectRemovalNotice, Digest: loser.digest}}
	base := f.removingPhone(t, 2)
	for _, order := range [][]*signedObject{{base, a, b}, {base, b, a}} {
		next, refusals, err := f.state().merge(order)
		check(t, err)
		if got := refusalsOfKind(refusals, ObjectRemovalNotice); !slices.Equal(got, want) {
			t.Errorf("refusals of the notices = %v, want %v", got, want)
		}
		if !slices.Contains(next.changes, winner) || slices.Contains(next.changes, loser) {
			t.Error("the notice with the lower digest is not the one kept")
		}
	}
}

// TestRemovalNoticesStayWithinTheCap: 257 notices of devices that no base removes keep the 256 lowest digests,
// in any split of the calls, and refuse none (M-9, M-10).
func TestRemovalNoticesStayWithinTheCap(t *testing.T) {
	f := fixtures(t)
	var notices []*signedObject
	for i := 0; i < maxKeptAside+1; i++ {
		id := fillerDevice(uint32(5000+i), f.person1).id
		notices = append(notices, sealNotice(t, f.groupKey, f.noticeBody(1, id, 1)))
	}
	sorted := slices.Clone(notices)
	slices.SortFunc(sorted, byDigest)
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))

	rng := rand.New(rand.NewPCG(7, 8)) // #nosec G404 -- fixed seed, a test needs repeatable orders
	for i := 0; i < 5; i++ {
		order := append([]*signedObject{base}, notices...)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] }) // #nosec G404 -- fixed seed, a test needs repeatable orders
		cut := rng.IntN(len(order))
		s, first, err := f.state().merge(order[:cut])
		check(t, err)
		next, second, err := s.merge(order[cut:])
		check(t, err)
		if got := refusalsOfKind(append(first, second...), ObjectRemovalNotice); len(got) != 0 {
			t.Fatalf("order %d: notices refused %v, want none", i, got)
		}
		if len(next.changes) != maxKeptAside {
			t.Fatalf("order %d: %d changes kept, want %d", i, len(next.changes), maxKeptAside)
		}
		for k, o := range next.changes {
			if o.digest != sorted[k].digest {
				t.Fatalf("order %d: kept change %d is not among the lowest digests", i, k)
			}
		}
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

// mergeOneByOne merges the objects, one call each, and returns the last state and every refusal.
func mergeOneByOne(t testing.TB, s *listState, objs []*signedObject) (*listState, []Refusal) {
	t.Helper()
	var all []Refusal
	for _, o := range objs {
		next, refusals, err := s.merge([]*signedObject{o})
		check(t, err)
		all = append(all, refusals...)
		s = next
	}
	return s, all
}

// resigned returns the object with the body of o, signed with key. Its digest is the same as that of o.
func resigned(t testing.TB, o *signedObject, key *mldsa.PrivateKey) *signedObject {
	t.Helper()
	raw, err := signObject(key, kindLabel(o.kind), o.body)
	check(t, err)
	c, err := parseObject(o.kind, raw)
	check(t, err)
	return c
}

// TestForgedCopyDoesNotHideGenuineCopy: a copy with a bad signature and a genuine copy with the
// same body (same digest) arrive first while the signer is unknown, so both are kept aside. Once
// the base brings the signer, the genuine copy takes effect in both orders, the list is the one of
// the genuine copy alone, and a call that holds the base and both copies is no error (M-8, M-10).
// It runs for an addition, a device update and a device record.
func TestForgedCopyDoesNotHideGenuineCopy(t *testing.T) {
	f := fixtures(t)
	tablet, err := newListDevice("Tablet", f.person1, 0x31)
	check(t, err)
	key := pattern(0x91, networkKeyLength)
	addrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))

	addition := f.addition(t, f.admin, tablet.entry)
	update := f.update(t, f.phone, 1, key, 4)
	record := f.record(t, f.phone, 1, 1, key, []uint16{4}, addrs)
	cases := []struct {
		name            string
		genuine, forged *signedObject
	}{
		{"addition", addition, resigned(t, addition, f.phone.record)},
		{"update", update, resigned(t, update, f.admin.transport)},
		{"record", record, resigned(t, record, f.admin.transport)},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if bytes.Equal(c.forged.signature, c.genuine.signature) || c.forged.digest != c.genuine.digest {
				t.Fatal("the forged copy must differ in its signature only")
			}
			ref := mergeAll(t, f.state(), []*signedObject{base, c.genuine}).list
			if ref == nil {
				t.Fatal("the reference list is nil")
			}
			for _, order := range [][]*signedObject{{c.forged, c.genuine}, {c.genuine, c.forged}} {
				// The copies come first, while the signer is unknown, each in its own call.
				s, _ := mergeOneByOne(t, f.state(), order)
				s = mergeAll(t, s, []*signedObject{base})
				if !reflect.DeepEqual(s.list, ref) {
					t.Error("separate calls: the list differs from the one of the genuine copy")
				}
				// The base and both copies in one call.
				one := mergeAll(t, f.state(), append([]*signedObject{base}, order...))
				if !reflect.DeepEqual(one.list, ref) {
					t.Error("one call: the list differs from the one of the genuine copy")
				}
			}
		})
	}
}

// TestRecordsOfTheHighestSequenceWin: of two records of one device and key number, the higher
// sequence gives the addresses, and the lower one is refused as OLD_COUNTER, in one call and
// one at a time, in both orders (M-7, N-15).
func TestRecordsOfTheHighestSequenceWin(t *testing.T) {
	f := fixtures(t)
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	oldAddrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}
	newAddrs := []netip.AddrPort{addrPort(t, "2001:db8::2", 8443)}
	first := f.record(t, f.phone, 1, 1, pattern(0x9b, networkKeyLength), []uint16{4}, oldAddrs)
	second := f.record(t, f.phone, 1, 2, pattern(0x9c, networkKeyLength), []uint16{1}, newAddrs)
	want := Refusal{Code: OldCounter, Kind: ObjectDeviceRecord, Digest: first.digest}

	for _, order := range [][]*signedObject{{base, first, second}, {base, second, first}} {
		whole, refusals, err := f.state().merge(order)
		check(t, err)
		if !slices.Contains(refusals, want) {
			t.Errorf("one call: refusals %v do not hold the old record", refusals)
		}
		if d := deviceIn(t, whole.list, f.phone.entry.id); !slices.Equal(d.Addresses, newAddrs) {
			t.Errorf("one call: the phone has addresses %v, want those of sequence 2", d.Addresses)
		}

		one, refusals := mergeOneByOne(t, f.state(), order)
		if !slices.Contains(refusals, want) {
			t.Errorf("one at a time: refusals %v do not hold the old record", refusals)
		}
		if d := deviceIn(t, one.list, f.phone.entry.id); !slices.Equal(d.Addresses, newAddrs) {
			t.Errorf("one at a time: the phone has addresses %v, want those of sequence 2", d.Addresses)
		}
	}
}

// TestRecordsWithTheSameSequenceLowerDigestWins: two records of one device, key number and
// sequence with other content: the lower digest counts, in both orders, and the other is
// refused as OLD_COUNTER (M-7, N-15).
func TestRecordsWithTheSameSequenceLowerDigestWins(t *testing.T) {
	f := fixtures(t)
	base := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	addrsA := []netip.AddrPort{addrPort(t, "2001:db8::a", 443)}
	addrsB := []netip.AddrPort{addrPort(t, "2001:db8::b", 443)}
	a := f.record(t, f.phone, 1, 1, pattern(0x9d, networkKeyLength), []uint16{4}, addrsA)
	b := f.record(t, f.phone, 1, 1, pattern(0x9e, networkKeyLength), []uint16{1}, addrsB)
	loser, winnerAddrs := b, addrsA // a has the lower digest unless b has
	if bytes.Compare(b.digest[:], a.digest[:]) < 0 {
		loser, winnerAddrs = a, addrsB
	}
	want := Refusal{Code: OldCounter, Kind: ObjectDeviceRecord, Digest: loser.digest}

	for _, order := range [][]*signedObject{{base, a, b}, {base, b, a}} {
		whole, refusals, err := f.state().merge(order)
		check(t, err)
		if !slices.Contains(refusals, want) {
			t.Errorf("one call: refusals %v do not hold the record with the higher digest", refusals)
		}
		if d := deviceIn(t, whole.list, f.phone.entry.id); !slices.Equal(d.Addresses, winnerAddrs) {
			t.Errorf("one call: addresses %v, want those of the lower digest", d.Addresses)
		}

		one, refusals := mergeOneByOne(t, f.state(), order)
		if !slices.Contains(refusals, want) {
			t.Errorf("one at a time: refusals %v do not hold the record with the higher digest", refusals)
		}
		if d := deviceIn(t, one.list, f.phone.entry.id); !slices.Equal(d.Addresses, winnerAddrs) {
			t.Errorf("one at a time: addresses %v, want those of the lower digest", d.Addresses)
		}
	}
}

// TestRecordOfAnotherKeyNumberWaitsForItsBase: a record with a key number other than the base's is
// WRONG_KEY_NUMBER, is not shown, and is applied when a base with that key number is in force (M-7, N-17).
func TestRecordOfAnotherKeyNumberWaitsForItsBase(t *testing.T) {
	f := fixtures(t)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	addrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}
	rec := f.record(t, f.phone, 2, 1, pattern(0x9f, networkKeyLength), []uint16{4}, addrs)

	s1, refusals, err := f.state().merge([]*signedObject{v1, rec})
	check(t, err)
	if want := []Refusal{{Code: WrongKeyNumber, Kind: ObjectDeviceRecord, Digest: rec.digest}}; !slices.Equal(refusals, want) {
		t.Fatalf("refusals = %v, want %v", refusals, want)
	}
	if d := deviceIn(t, s1.list, f.phone.entry.id); d.Addresses != nil || d.NetworkKey != nil {
		t.Errorf("the record of key number 2 is shown under key number 1: %+v", d)
	}
	if !slices.Contains(s1.changes, rec) {
		t.Error("the record of key number 2 is not kept for a later base")
	}

	v2 := f.sealBase(t, f.baseOf(2, 2, f.admin.entry, f.phone.entry))
	s2, refusals, err := s1.merge([]*signedObject{v2})
	check(t, err)
	if want := []Refusal{{Code: OlderVersion, Kind: ObjectBase, Digest: v1.digest}}; !slices.Equal(refusals, want) {
		t.Errorf("refusals = %v, want %v", refusals, want)
	}
	d := deviceIn(t, s2.list, f.phone.entry.id)
	if !slices.Equal(d.Addresses, addrs) || !bytes.Equal(d.NetworkKey, pattern(0x9f, networkKeyLength)) {
		t.Errorf("under key number 2 the phone has addresses %v, want those of the record", d.Addresses)
	}
}

// confirmationOf returns the body of the confirmation of the device for the base b under the
// link of the group.
func (f *listFixture) confirmationOf(dev listDevice, b *signedObject) confirmationBody {
	return confirmationBody{
		group:       f.group,
		device:      dev.entry.id,
		link:        f.linkDigest,
		baseVersion: b.base.head.version,
		baseDigest:  b.digest,
		keyNumber:   b.base.head.keyNumber,
	}
}

// sealConfirmation signs the body with the transport key of the signer and parses the object.
func sealConfirmation(t testing.TB, signer listDevice, c confirmationBody) *signedObject {
	t.Helper()
	o, err := seal(ObjectConfirmation, signer.transport, encodeConfirmation(c))
	check(t, err)
	return o
}

// confirmedVersionOf returns the confirmed version of the device of the list of the state.
func confirmedVersionOf(t testing.TB, s *listState, id DeviceID) uint64 {
	t.Helper()
	if s.list == nil {
		t.Fatal("the state holds no list")
	}
	return deviceIn(t, s.list, id).ConfirmedVersion
}

// TestMembersShowConfirmedVersion checks the confirmed version of each device (M-14): a device
// with the newest confirmation shows that base version, and a device that never confirmed shows 0.
// The same objects give the same versions in any order, and a confirmation that names a base
// version does not change the base in force (G-16).
func TestMembersShowConfirmedVersion(t *testing.T) {
	f := fixtures(t)
	third, err := newListDevice("Third laptop", f.person1, 0x41)
	check(t, err)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry, third.entry))
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry, third.entry))
	phoneV1 := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, v1))
	adminV2 := sealConfirmation(t, f.admin, f.confirmationOf(f.admin, v2))
	objs := []*signedObject{v1, v2, phoneV1, adminV2}

	s := mergeAll(t, f.state(), objs)
	want := map[DeviceID]uint64{f.admin.entry.id: 2, f.phone.entry.id: 1, third.entry.id: 0}
	for id, version := range want {
		if got := confirmedVersionOf(t, s, id); got != version {
			t.Errorf("device %s shows confirmed version %d, want %d", id, got, version)
		}
	}
	if s.base.base.head.version != 2 {
		t.Errorf("base in force has version %d, want 2", s.base.base.head.version)
	}

	reversed, _ := mergeOneByOne(t, f.state(), []*signedObject{adminV2, phoneV1, v2, v1})
	if !sameChanges(s, reversed) {
		t.Error("one call at a time keeps other objects than one call")
	}
	for id, version := range want {
		if got := confirmedVersionOf(t, reversed, id); got != version {
			t.Errorf("one at a time: device %s shows %d, want %d", id, got, version)
		}
	}

	// A confirmation that names a version above the base in force does not choose the base.
	high := f.confirmationOf(f.phone, v1)
	high.baseVersion = 9
	high.baseDigest = digestPattern(0x77)
	s9 := mergeAll(t, s, []*signedObject{sealConfirmation(t, f.phone, high)})
	if s9.base.base.head.version != 2 {
		t.Errorf("a confirmation changed the base to version %d, want 2", s9.base.base.head.version)
	}
}

// TestNewerConfirmationWins checks that a device's confirmation of the higher base version
// wins, and that the older one is refused with OLDER_VERSION, in both orders (M-14).
func TestNewerConfirmationWins(t *testing.T) {
	f := fixtures(t)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	v2 := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))
	older := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, v1))
	newer := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, v2))

	s, refusals, err := f.state().merge([]*signedObject{v1, v2, older, newer})
	check(t, err)
	if got := confirmedVersionOf(t, s, f.phone.entry.id); got != 2 {
		t.Errorf("phone shows confirmed version %d, want 2", got)
	}
	if !hasRefusal(refusals, ObjectConfirmation, OlderVersion, older.digest) {
		t.Errorf("the older confirmation is not refused with %s: %v", OlderVersion, refusals)
	}

	s, refusals = mergeOneByOne(t, f.state(), []*signedObject{newer, older, v2, v1})
	if got := confirmedVersionOf(t, s, f.phone.entry.id); got != 2 {
		t.Errorf("one at a time: phone shows confirmed version %d, want 2", got)
	}
	if !hasRefusal(refusals, ObjectConfirmation, OlderVersion, older.digest) {
		t.Errorf("one at a time: the older confirmation is not refused with %s", OlderVersion)
	}
}

// TestConfirmationsOfOneVersionLowerDigestWins checks that two confirmations of one version,
// for two bases of that version, keep the lower digest and refuse the other with SAME_VERSION_LOST (M-14).
func TestConfirmationsOfOneVersionLowerDigestWins(t *testing.T) {
	f := fixtures(t)
	a := f.sealBase(t, f.baseOf(2, 1, f.admin.entry, f.phone.entry))
	other := f.baseOf(2, 1, f.admin.entry, f.phone.entry)
	other.groupName = "Family B"
	b := f.sealBase(t, other)
	ca := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, a))
	cb := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, b))
	lower, higher := ca, cb
	if bytes.Compare(cb.digest[:], ca.digest[:]) < 0 {
		lower, higher = cb, ca
	}

	s, refusals, err := f.state().merge([]*signedObject{a, b, ca, cb})
	check(t, err)
	if got := confirmedVersionOf(t, s, f.phone.entry.id); got != 2 {
		t.Errorf("phone shows confirmed version %d, want 2", got)
	}
	if !hasRefusal(refusals, ObjectConfirmation, SameVersionLost, higher.digest) {
		t.Errorf("the confirmation of the higher digest is not refused with %s", SameVersionLost)
	}
	if hasRefusal(refusals, ObjectConfirmation, SameVersionLost, lower.digest) {
		t.Error("the confirmation of the lower digest is refused")
	}
}

// digestPattern returns an identifier-length value that counts up from start.
func digestPattern(start byte) [identifierLength]byte {
	var d [identifierLength]byte
	copy(d[:], pattern(start, identifierLength))
	return d
}

// hasRefusal reports whether the refusals hold the code for an object of the kind and the digest.
func hasRefusal(refusals []Refusal, kind ObjectKind, code Code, digest [identifierLength]byte) bool {
	for _, r := range refusals {
		if r.Kind == kind && r.Code == code && r.Digest == digest {
			return true
		}
	}
	return false
}

// TestConfirmationRefusals checks the refusals of a confirmation (M-14): another link is
// STALE_LINK, a removed device is REMOVED_DEVICE, another group is an error, and a confirmation
// signed by another device is BAD_SIGNATURE and changes nothing.
func TestConfirmationRefusals(t *testing.T) {
	f := fixtures(t)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))

	t.Run("another link is stale", func(t *testing.T) {
		c := f.confirmationOf(f.phone, v1)
		c.link = digestPattern(0x55)
		stale := sealConfirmation(t, f.phone, c)
		s, refusals, err := f.state().merge([]*signedObject{v1, stale})
		check(t, err)
		if !hasRefusal(refusals, ObjectConfirmation, StaleLink, stale.digest) {
			t.Errorf("the confirmation of another link is not refused with %s: %v", StaleLink, refusals)
		}
		if got := confirmedVersionOf(t, s, f.phone.entry.id); got != 0 {
			t.Errorf("phone shows confirmed version %d, want 0", got)
		}
	})

	t.Run("removed device is refused", func(t *testing.T) {
		b := f.baseOf(1, 1, f.admin.entry)
		b.removed = []removedDevice{{id: f.phone.entry.id, person: f.person2, recordSigning: f.phone.entry.recordSigning}}
		base := f.sealBase(t, b)
		removed := sealConfirmation(t, f.phone, f.confirmationOf(f.phone, base))
		_, refusals, err := f.state().merge([]*signedObject{base, removed})
		check(t, err)
		if !hasRefusal(refusals, ObjectConfirmation, DeviceRemoved, removed.digest) {
			t.Errorf("the confirmation of a removed device is not refused with %s: %v", DeviceRemoved, refusals)
		}
	})

	t.Run("another group is an error", func(t *testing.T) {
		c := f.confirmationOf(f.phone, v1)
		c.group = digestPattern(0x56)
		_, _, err := f.state().merge([]*signedObject{v1, sealConfirmation(t, f.phone, c)})
		if codeOf(err) != WrongGroup {
			t.Errorf("error = %v, want %s", err, WrongGroup)
		}
	})

	t.Run("signed by another device is refused", func(t *testing.T) {
		forged := sealConfirmation(t, f.admin, f.confirmationOf(f.phone, v1))
		s := f.state()
		next, _, err := s.merge([]*signedObject{v1, forged})
		if codeOf(err) != BadSignature {
			t.Errorf("error = %v, want %s", err, BadSignature)
		}
		if next != nil {
			t.Error("a refused call returned a state")
		}
		if s.base != nil || len(s.changes) != 0 {
			t.Error("the state of the receiver changed")
		}
	})
}

// TestConfirmationOfUnknownDeviceCountsWhenAdded checks that a confirmation of a device that is not
// yet in the list is kept aside as UNKNOWN_SIGNER, and counts once an addition brings the device in (M-14).
func TestConfirmationOfUnknownDeviceCountsWhenAdded(t *testing.T) {
	f := fixtures(t)
	third, err := newListDevice("Third laptop", f.person1, 0x41)
	check(t, err)
	v1 := f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))
	early := sealConfirmation(t, third, f.confirmationOf(third, v1))
	add := f.addition(t, f.admin, third.entry)

	s, refusals, err := f.state().merge([]*signedObject{v1, early})
	check(t, err)
	if !hasRefusal(refusals, ObjectConfirmation, UnknownSigner, early.digest) {
		t.Errorf("the confirmation of an unknown device is not refused with %s", UnknownSigner)
	}
	s = mergeAll(t, s, []*signedObject{add})
	if got := confirmedVersionOf(t, s, third.entry.id); got != 1 {
		t.Errorf("added device shows confirmed version %d, want 1", got)
	}
}

// groupKeyOf returns the group signing key that the seed gives.
func groupKeyOf(t testing.TB, seed byte) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pattern(seed, seedLength))
	check(t, err)
	return key
}

// fixtureListDevice returns a device of the fixtures, and fails the test when its keys do not derive.
func fixtureListDevice(t testing.TB, name string, person []byte, seed byte) listDevice {
	t.Helper()
	d, err := newListDevice(name, person, seed)
	check(t, err)
	return d
}

// keyKit holds the keys that one link gives the group: the group signing key, the recovery signing key
// that signs the next recovery, and the public recovery keys that the link names.
type keyKit struct {
	group     *mldsa.PrivateKey
	recovery  *mldsa.PrivateKey
	signing   []byte
	receiving []byte
}

// newKeyKit returns the keys of a link: the group signing key from groupSeed, and the recovery keys of the
// recovery secret pattern(secretSeed, secretLength), derived as recoveryPublicKeys derives them.
func newKeyKit(t testing.TB, groupSeed, secretSeed byte) keyKit {
	t.Helper()
	secret := pattern(secretSeed, secretLength)
	signingSeed, err := deriveSecret(secret, labelRecoverySigningSeed, nil)
	check(t, err)
	recovery, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), signingSeed)
	check(t, err)
	signing, receiving, err := recoveryPublicKeys(secret)
	check(t, err)
	return keyKit{group: groupKeyOf(t, groupSeed), recovery: recovery, signing: signing, receiving: receiving}
}

// keyedLink is a link of a test chain: its digest and parsed link, its signed object (nil for the create
// link of the fixture), and the keys that it gives the group.
type keyedLink struct {
	digest [identifierLength]byte
	link   groupLink
	object *signedObject
	keys   keyKit
}

// anchorLink returns the create link of the fixture as a keyedLink. Its keys are the ones of buildListFixture:
// the group key of seed 0x0b and the recovery secret of seed 0x07.
func (f *listFixture) anchorLink(t testing.TB) keyedLink {
	t.Helper()
	return keyedLink{digest: f.linkDigest, link: f.link, keys: newKeyKit(t, 0x0b, 0x07)}
}

// unknownLink returns a digest that no link of the tests has. An object that names it waits for a link that never comes.
func unknownLink(class, i uint8) [identifierLength]byte {
	var d [identifierLength]byte
	d[0], d[1] = class, i
	return d
}

// linkSpec are the fields of a link of the group. The body of the link is the one that parseLink reads.
type linkSpec struct {
	kind                                             uint8
	prev                                             [identifierLength]byte
	serial, number, lastKey                          uint32
	admin                                            DeviceID
	groupSigning, recoverySigning, recoveryReceiving []byte
}

// linkBody returns the body of the link.
func (f *listFixture) linkBody(l linkSpec) []byte {
	body := []byte{objectFormat, l.kind}
	body = append(body, f.group[:]...)
	body = append(body, l.prev[:]...)
	body = binary.BigEndian.AppendUint32(body, l.serial)
	body = binary.BigEndian.AppendUint32(body, l.number)
	body = binary.BigEndian.AppendUint32(body, l.lastKey)
	body = append(body, l.admin[:]...)
	body = append(body, l.groupSigning...)
	body = append(body, l.recoverySigning...)
	return append(body, l.recoveryReceiving...)
}

// sealLink returns the link of the fields, signed with the signer.
func (f *listFixture) sealLink(t testing.TB, signer *mldsa.PrivateKey, l linkSpec) *signedObject {
	t.Helper()
	o, err := seal(ObjectLink, signer, f.linkBody(l))
	check(t, err)
	return o
}

// keyUnder returns the key number of a base under the link: the lowest that the link allows (G-21).
func (f *listFixture) keyUnder(t testing.TB, l keyedLink) uint32 {
	t.Helper()
	n, err := keyNumberOf(newListState(f.group, l.digest, l.link).lowestKeyNumber())
	check(t, err)
	return n
}

// recoveryFields returns the fields of a recovery after last. It gives the group the keys next and names the admin.
// Its number is one more than that of last, and its last key number is the key number under last.
func (f *listFixture) recoveryFields(t testing.TB, last keyedLink, next keyKit, admin DeviceID) linkSpec {
	t.Helper()
	return linkSpec{
		kind: linkKindRecovery, prev: last.digest, serial: last.link.serial + 1, number: last.link.recoveryNumber + 1,
		lastKey: f.keyUnder(t, last), admin: admin,
		groupSigning: next.group.PublicKey().Bytes(), recoverySigning: next.signing, recoveryReceiving: next.receiving,
	}
}

// recoveryBy returns a recovery after last, signed with the signer. The signer is the recovery key of last,
// unless the test signs with another recovery key on purpose.
func (f *listFixture) recoveryBy(t testing.TB, signer *mldsa.PrivateKey, last keyedLink, next keyKit, admin DeviceID) keyedLink {
	t.Helper()
	o := f.sealLink(t, signer, f.recoveryFields(t, last, next, admin))
	return keyedLink{digest: o.digest, link: *o.link, object: o, keys: next}
}

// handoverFields returns the fields of a handover after last. It keeps the recovery keys of last, gives the
// group the group signing key groupKey, and names the admin. Its number is the number of last.
func (f *listFixture) handoverFields(t testing.TB, last keyedLink, groupKey *mldsa.PrivateKey, admin DeviceID) linkSpec {
	t.Helper()
	return linkSpec{
		kind: linkKindHandover, prev: last.digest, serial: last.link.serial + 1, number: last.link.recoveryNumber,
		lastKey: f.keyUnder(t, last), admin: admin,
		groupSigning: groupKey.PublicKey().Bytes(), recoverySigning: last.keys.signing, recoveryReceiving: last.keys.receiving,
	}
}

// handoverBy returns a handover after last, signed with the group signing key of last.
func (f *listFixture) handoverBy(t testing.TB, last keyedLink, groupKey *mldsa.PrivateKey, admin DeviceID) keyedLink {
	t.Helper()
	o := f.sealLink(t, last.keys.group, f.handoverFields(t, last, groupKey, admin))
	keys := last.keys
	keys.group = groupKey
	return keyedLink{digest: o.digest, link: *o.link, object: o, keys: keys}
}

// removedOf returns the entry of a removed device, as a base names it.
func removedOf(d listDevice) removedDevice {
	return removedDevice{id: d.entry.id, person: d.entry.person, recordSigning: d.entry.recordSigning, lastRecord: 3}
}

// baseUnder returns a base of the version under the link l, signed with the group signing key of l. Its key number is
// the lowest one that l allows, and it lists the devices and names the removed ones.
func (f *listFixture) baseUnder(t testing.TB, l keyedLink, version uint64, devices []deviceEntry, removed []removedDevice) *signedObject {
	t.Helper()
	b := f.baseOf(version, f.keyUnder(t, l), devices...)
	b.head.link = l.digest
	b.removed = removed
	body, err := b.encode()
	check(t, err)
	o, err := seal(ObjectBase, l.keys.group, body)
	check(t, err)
	return o
}

// unsignedBase returns a base with a zero signature, for the checks that come before the signature.
func unsignedBase(t testing.TB, b baseBody) *signedObject {
	t.Helper()
	body, err := b.encode()
	check(t, err)
	o, err := parseObject(ObjectBase, slices.Concat(body, make([]byte, signatureLength)))
	check(t, err)
	return o
}

// otherGroupCreate returns the create link of another group, with a zero signature.
func otherGroupCreate(t *testing.T, f *listFixture) *signedObject {
	t.Helper()
	kit := newKeyKit(t, 0x5b, 0x57)
	body, err := createLink{
		admin:             f.admin.entry.id,
		groupSigning:      kit.group.PublicKey().Bytes(),
		recoverySigning:   kit.signing,
		recoveryReceiving: kit.receiving,
	}.encode()
	check(t, err)
	return unsignedObject(t, body)
}

// TestCreateLinkOfAnotherGroupRefused checks M-12: a create link of another group is WrongGroup, and the
// merge that holds it gives no state and no refusals.
func TestCreateLinkOfAnotherGroupRefused(t *testing.T) {
	f := fixtures(t)
	next, refusals, err := f.state().merge([]*signedObject{otherGroupCreate(t, f)})
	wantRefusal(t, err, WrongGroup)
	if next != nil || refusals != nil {
		t.Error("a refused merge returned a state or refusals")
	}
}

// TestOwnCreateLinkIsSkipped checks M-12: the create link of the group, given again, is skipped without a code,
// and the state keeps its base and its link.
func TestOwnCreateLinkIsSkipped(t *testing.T) {
	f := fixtures(t)
	own, err := parseObject(ObjectLink, vectorOf(t, groupsDocument, "link-create").output(t))
	check(t, err)
	s := mergeAll(t, f.state(), []*signedObject{f.sealBase(t, f.baseOf(1, 1, f.admin.entry, f.phone.entry))})
	next, refusals, err := s.merge([]*signedObject{own})
	check(t, err)
	if len(refusals) != 0 || next.linkDigest != s.linkDigest || next.base.digest != s.base.digest || !reflect.DeepEqual(next.list, s.list) {
		t.Errorf("the own create link changed the state or gave refusals %v", refusals)
	}
}

// TestRecoveryReplacesTheList checks criterion 1 (M-15, M-16, M-21): a recovery link with its base replaces the list in
// force, whatever the version of the old base; a link alone leaves the old list; a base that comes before its link
// gives the same list (M-21); and a second recovery in a row works.
func TestRecoveryReplacesTheList(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	old := f.baseUnder(t, anchor, 9, []deviceEntry{f.admin.entry, f.phone.entry}, nil)
	first := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id)
	firstBase := f.baseUnder(t, first, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})

	s := mergeAll(t, f.state(), []*signedObject{old})
	if s.base.digest != old.digest {
		t.Fatal("the old base is not in force before the recovery")
	}
	alone := mergeAll(t, s, []*signedObject{first.object})
	if alone.base.digest != old.digest || !reflect.DeepEqual(alone.list, s.list) {
		t.Fatal("a recovery link alone changed the list in force")
	}
	reference := mergeAll(t, f.state(), []*signedObject{first.object, firstBase})
	replaced := mergeAll(t, s, []*signedObject{first.object, firstBase})
	if replaced.base.digest != firstBase.digest || !reflect.DeepEqual(replaced.list, reference.list) {
		t.Fatal("the recovery with its base does not replace the old list")
	}
	before := mergeAll(t, s, []*signedObject{firstBase})
	if before.base.digest != old.digest {
		t.Fatal("a base under a link that is not known replaced the list")
	}
	late := mergeAll(t, before, []*signedObject{first.object})
	if late.base.digest != firstBase.digest || !reflect.DeepEqual(late.list, reference.list) {
		t.Fatal("a base that came before its link gives another list")
	}

	second := f.recoveryBy(t, first.keys.recovery, first, newKeyKit(t, 0x4b, 0x47), f.admin.entry.id)
	secondBase := f.baseUnder(t, second, 2, []deviceEntry{f.admin.entry}, []removedDevice{removedOf(f.phone)})
	twice := mergeAll(t, replaced, []*signedObject{second.object, secondBase})
	if twice.base.digest != secondBase.digest {
		t.Fatal("a second recovery in a row does not replace the first")
	}
}

// TestRaisedRecoveryNumberByGroupKeyRefused checks criterion 3 (M-19): a recovery whose number is one more than the
// last one but that is signed with the group signing key is BadSignature, and a handover whose number is raised is
// BrokenChain. In both cases the state is unchanged.
func TestRaisedRecoveryNumberByGroupKeyRefused(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	old := f.baseUnder(t, anchor, 9, []deviceEntry{f.admin.entry, f.phone.entry}, nil)
	s := mergeAll(t, f.state(), []*signedObject{old})
	list := s.list

	forged := f.sealLink(t, anchor.keys.group, f.recoveryFields(t, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id))
	if _, _, err := s.merge([]*signedObject{forged}); err == nil {
		t.Fatal("a recovery signed with the group signing key was not refused")
	} else {
		wantRefusal(t, err, BadSignature)
	}

	raised := f.handoverFields(t, anchor, groupKeyOf(t, 0x41), f.phone.entry.id)
	raised.number++
	raisedLink := f.sealLink(t, anchor.keys.group, raised)
	if _, _, err := s.merge([]*signedObject{raisedLink}); err == nil {
		t.Fatal("a handover with a raised number was not refused")
	} else {
		wantRefusal(t, err, BrokenChain)
	}
	if s.base.digest != old.digest || !reflect.DeepEqual(s.list, list) {
		t.Fatal("a refused object changed the state")
	}
}

// TestTwoRecoveriesWithTheSameNumber checks criterion 4 (M-17, G-10): two recoveries of one number on the same link,
// each with its base, give one list in both orders and at every split. The one with the lower digest wins, and the
// other is refused LostFork.
func TestTwoRecoveriesWithTheSameNumber(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	a := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id)
	b := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x3b, 0x37), f.phone.entry.id)
	aBase := f.baseUnder(t, a, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})
	bBase := f.baseUnder(t, b, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})
	loser, winnerBase := b, aBase
	if bytes.Compare(b.digest[:], a.digest[:]) < 0 {
		loser, winnerBase = a, bBase
	}

	orders := [][]*signedObject{{a.object, aBase, b.object, bBase}, {b.object, bBase, a.object, aBase}}
	for _, objs := range orders {
		for k := 0; k <= len(objs); k++ {
			first, refusals, err := f.state().merge(objs[:k])
			check(t, err)
			second, more, err := first.merge(objs[k:])
			check(t, err)
			if second.base.digest != winnerBase.digest {
				t.Fatalf("split at %d gives base %x, want the winner %x", k, second.base.digest, winnerBase.digest)
			}
			all := append(refusals, more...)
			if !hasRefusal(all, ObjectLink, LostFork, loser.digest) {
				t.Errorf("split at %d does not refuse the losing recovery with %s", k, LostFork)
			}
		}
	}
}

// TestReplacedRecoveryKeyRefused checks criterion 5 (M-18, G-11): after a recovery, a recovery that names it and is
// signed with the recovery key of the anchor is refused ReplacedRecoveryKey, and the list does not change. R-03: the
// holder of the old recovery kit can start a competing chain with this key. G-10 decides which chain wins, and this
// test covers only the signature rule.
func TestReplacedRecoveryKeyRefused(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	first := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id)
	firstBase := f.baseUnder(t, first, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})
	s := mergeAll(t, f.state(), []*signedObject{first.object, firstBase})

	replaced := f.recoveryBy(t, anchor.keys.recovery, first, newKeyKit(t, 0x4b, 0x47), f.admin.entry.id)
	next, refusals, err := s.merge([]*signedObject{replaced.object})
	check(t, err)
	if !hasRefusal(refusals, ObjectLink, ReplacedRecoveryKey, replaced.digest) {
		t.Errorf("the recovery with the replaced key gave refusals %v, want %s", refusals, ReplacedRecoveryKey)
	}
	if next.base.digest != firstBase.digest || !reflect.DeepEqual(next.list, s.list) {
		t.Error("the recovery with the replaced key changed the list")
	}
	for _, l := range next.links {
		if l.digest == replaced.digest {
			t.Error("the recovery with the replaced key is held")
		}
	}
}

// TestRecoveryIgnoresTheLostDevice checks criterion 2 (M-15, M-16, M-20): the objects of the lost device and of the old
// key, in about 200 orders with random splits and one-at-a-time calls, give the list of the recovery alone. The device
// that the old base admitted is not listed, and every refusal of an old object is one of five codes. The one exception
// is a record of the lost device that names the new key number: it is signed with a transport key, not with the
// replaced group key, and G-32 refuses it WRONG_KEY_NUMBER while an old base is in force.
func TestRecoveryIgnoresTheLostDevice(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	late := fixtureListDevice(t, "Late", f.person1, 0x37)
	added := fixtureListDevice(t, "Added", f.person1, 0x39)
	lateAdded := fixtureListDevice(t, "Late addition", f.person1, 0x3b)
	addrs := []netip.AddrPort{addrPort(t, "2001:db8::1", 443)}

	first := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id)
	firstBase := f.baseUnder(t, first, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})
	handover := f.handoverBy(t, anchor, groupKeyOf(t, 0x41), f.phone.entry.id)
	old9 := f.baseUnder(t, anchor, 9, []deviceEntry{f.admin.entry, f.phone.entry}, nil)
	old10 := f.baseUnder(t, anchor, 10, []deviceEntry{f.admin.entry, f.phone.entry, late.entry}, nil)
	oldHandover := f.baseUnder(t, handover, 12, []deviceEntry{f.phone.entry, f.admin.entry}, nil)
	keyNumber := f.keyUnder(t, first)
	adminRecord := f.record(t, f.admin, keyNumber, 3, pattern(0x9e, networkKeyLength), []uint16{1}, addrs)
	lateRecord := f.record(t, late, keyNumber, 1, pattern(0x9f, networkKeyLength), []uint16{4}, addrs)

	objs := []*signedObject{
		first.object, firstBase,
		old9, old10, oldHandover, handover.object,
		f.addition(t, f.admin, added.entry),
		f.addition(t, late, lateAdded.entry),
		f.update(t, f.admin, 2, pattern(0x9c, networkKeyLength), 1),
		f.update(t, late, 1, pattern(0x9d, networkKeyLength), 1),
		adminRecord, lateRecord,
		sealConfirmation(t, f.admin, f.confirmationOf(f.admin, old10)),
		sealConfirmation(t, late, f.confirmationOf(late, oldHandover)),
	}
	for i := range uint8(3) {
		fake := keyedLink{digest: unknownLink(0xc0, i), link: anchor.link, keys: anchor.keys}
		objs = append(objs, f.baseUnder(t, fake, 13, []deviceEntry{f.phone.entry}, nil))
	}

	ref := mergeAll(t, f.state(), []*signedObject{first.object, firstBase})
	// OLDER_VERSION is the refusal of old9 while the anchor is in force and old10 is in the call (M-3).
	allowed := []Code{StaleLink, LostFork, UnknownSigner, AdditionByRemovedDevice, OlderVersion}
	numberRefused := map[[identifierLength]byte]bool{adminRecord.digest: true, lateRecord.digest: true}
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- fixed seed, a test needs repeatable orders
	for i := range 200 {
		order := slices.Clone(objs)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] }) // #nosec G404 -- fixed seed, a test needs repeatable orders
		cuts := []int{0}
		if i%2 == 0 {
			for k := 1; k <= len(order); k++ {
				cuts = append(cuts, k)
			}
		} else {
			for range rng.IntN(len(order)) {
				cuts = append(cuts, rng.IntN(len(order)+1)) // #nosec G404 -- fixed seed, a test needs repeatable orders
			}
			cuts = append(cuts, len(order))
			slices.Sort(cuts)
		}

		s := f.state()
		var refusals []Refusal
		for k := 0; k+1 < len(cuts); k++ {
			next, more, err := s.merge(order[cuts[k]:cuts[k+1]])
			check(t, err)
			s = next
			refusals = append(refusals, more...)
		}
		if !reflect.DeepEqual(s.list, ref.list) {
			t.Fatalf("order %d gives a list other than the recovery alone", i)
		}
		if slices.ContainsFunc(s.list.Devices, func(d Device) bool { return d.Name == "Late" || d.Name == "Added" }) {
			t.Fatalf("order %d lists a device of the lost device or of the old key", i)
		}
		for _, r := range refusals {
			if r.Code == WrongKeyNumber && numberRefused[r.Digest] {
				continue
			}
			if !slices.Contains(allowed, r.Code) {
				t.Fatalf("order %d refuses an object with %s, which is not one of %v", i, r.Code, allowed)
			}
		}
	}
}

// TestRecoveryWinsOverFullHandovers checks M-16 with M-20: when more handovers signed by the old key than the state
// holds come first, the recovery and its base still give the list of the recovery alone, both in one call and one
// object at a time.
func TestRecoveryWinsOverFullHandovers(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	first := f.recoveryBy(t, anchor.keys.recovery, anchor, newKeyKit(t, 0x2b, 0x27), f.phone.entry.id)
	firstBase := f.baseUnder(t, first, 1, []deviceEntry{f.phone.entry}, []removedDevice{removedOf(f.admin)})
	ref := mergeAll(t, f.state(), []*signedObject{first.object, firstBase})

	var handovers []*signedObject
	for i := range maxHeldChains + 4 {
		handovers = append(handovers, f.handoverBy(t, anchor, groupKeyOf(t, byte(0x50+i)), f.phone.entry.id).object)
	}
	all := append(slices.Clone(handovers), first.object, firstBase)
	if got := mergeAll(t, f.state(), all); !reflect.DeepEqual(got.list, ref.list) {
		t.Fatal("the recovery does not win over the handovers in one call")
	}

	s := f.state()
	for _, h := range handovers {
		s = mergeAll(t, s, []*signedObject{h})
	}
	if len(s.links) > maxHeldChains {
		t.Fatalf("the state holds %d links, more than %d", len(s.links), maxHeldChains)
	}
	s = mergeAll(t, s, []*signedObject{first.object, firstBase})
	if !reflect.DeepEqual(s.list, ref.list) {
		t.Fatal("the recovery does not win over the handovers one object at a time")
	}
}

// TestBoundsHoldTheState checks M-20: more waiting links, bases and confirmations than their limits do not grow the
// state, and each class keeps the lowest digests.
func TestBoundsHoldTheState(t *testing.T) {
	f := fixtures(t)
	anchor := f.anchorLink(t)
	fields := f.handoverFields(t, anchor, groupKeyOf(t, 0x41), f.phone.entry.id)
	var links [][identifierLength]byte
	var objs []*signedObject
	for i := range uint8(maxWaitingLinks + 6) {
		l := fields
		l.prev = unknownLink(0xd0, i)
		o := unsignedObject(t, f.linkBody(l))
		links = append(links, o.digest)
		objs = append(objs, o)
	}
	for i := range uint8(maxWaitingBases + 2) {
		b := f.baseOf(2, 1, f.admin.entry, f.phone.entry)
		b.head.link = unknownLink(0xe0, i)
		objs = append(objs, unsignedBase(t, b))
	}
	known := f.baseUnder(t, anchor, 1, []deviceEntry{f.admin.entry, f.phone.entry}, nil)
	for i := range uint8(maxWaitingConfirmations + 6) {
		c := f.confirmationOf(f.admin, known)
		c.link = unknownLink(0xf0, i)
		objs = append(objs, sealConfirmation(t, f.admin, c))
	}

	s := mergeAll(t, f.state(), objs)
	counts := map[ObjectKind]int{}
	var waitingLinks [][identifierLength]byte
	for _, o := range s.waiting {
		counts[o.kind]++
		if o.kind == ObjectLink {
			waitingLinks = append(waitingLinks, o.digest)
		}
	}
	for kind, want := range map[ObjectKind]int{ObjectLink: maxWaitingLinks, ObjectBase: maxWaitingBases, ObjectConfirmation: maxWaitingConfirmations} {
		if counts[kind] != want {
			t.Errorf("waiting objects of kind %v: %d, want %d", kind, counts[kind], want)
		}
	}
	byValue := func(a, b [identifierLength]byte) int { return bytes.Compare(a[:], b[:]) }
	slices.SortFunc(links, byValue)
	slices.SortFunc(waitingLinks, byValue)
	if !slices.Equal(waitingLinks, links[:maxWaitingLinks]) {
		t.Error("the waiting links are not the lowest digests of the links")
	}
}
