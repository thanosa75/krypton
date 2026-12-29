package peer

// Inputs: the vectors of doc/vectors/groups.json and network.json, the specification
// PEER_GROUPS_SPEC.md, and byte strings made by the tests. Outputs: pass or fail of
// each test; no state is kept between tests except the vector files, read once.
// Calls: parseObject, parseBase, parseAddition, parseUpdate, parseLink, parseRecord,
// tunnelAddress, the encoders of object.go and the fixtures of object_test.go. Nothing
// here uses the network or a real account; a test never sleeps.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// vectorDocument is the layout of a file of doc/vectors that these tests read.
type vectorDocument struct {
	Vectors []vectorEntry  `json:"vectors"`
	Invalid []invalidEntry `json:"invalid"`
}

// vectorEntry is one vector: its named inputs and its output, as hex.
type vectorEntry struct {
	Name   string        `json:"name"`
	Inputs []vectorInput `json:"inputs"`
	Output string        `json:"output"`
}

// invalidEntry is one case that a decoder must refuse, with the rule that refuses it.
type invalidEntry struct {
	Name   string        `json:"name"`
	Rule   string        `json:"rule"`
	Inputs []vectorInput `json:"inputs"`
}

// vectorInput is one named input of a vector. Inputs that refer to another vector have no hex.
type vectorInput struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

// readDocument reads a file of doc/vectors. The file is committed and is not copied into the tests.
func readDocument(name string) (vectorDocument, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "vectors", name)) // #nosec G304 -- fixed path of a committed test vector file
	if err != nil {
		return vectorDocument{}, err
	}
	var doc vectorDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return vectorDocument{}, fmt.Errorf("%s: %w", name, err)
	}
	return doc, nil
}

// The two vector files are read once for all tests.
var (
	groupsDocument  = sync.OnceValues(func() (vectorDocument, error) { return readDocument("groups.json") })
	networkDocument = sync.OnceValues(func() (vectorDocument, error) { return readDocument("network.json") })
)

// decodeHex returns the bytes of a hex text of a vector.
func decodeHex(t testing.TB, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vectorOf returns the vector of a file with the name.
func vectorOf(t testing.TB, load func() (vectorDocument, error), name string) vectorEntry {
	t.Helper()
	doc, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.Vectors {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("vector %s not found", name)
	return vectorEntry{}
}

// input returns the named input of a vector.
func (v vectorEntry) input(t testing.TB, name string) []byte {
	t.Helper()
	for _, in := range v.Inputs {
		if in.Name == name {
			return decodeHex(t, in.Hex)
		}
	}
	t.Fatalf("vector %s has no input %s", v.Name, name)
	return nil
}

// output returns the output of a vector.
func (v vectorEntry) output(t testing.TB) []byte {
	t.Helper()
	return decodeHex(t, v.Output)
}

// publicOf returns the public key of an ML-DSA-65 seed.
func publicOf(t *testing.T, seed []byte) []byte {
	t.Helper()
	return fixturePrivateKey(t, seed).PublicKey().Bytes()
}

// wantRefusal checks that err is an *Error with the code.
func wantRefusal(t testing.TB, err error, want Code) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != want {
		t.Errorf("error = %v, want code %s", err, want)
	}
}

// replaceAt returns b with the n bytes at off replaced by with. It does not change b.
func replaceAt(b []byte, off, n int, with []byte) []byte {
	return slices.Concat(b[:off], with, b[off+n:])
}

// relayAddressAt returns the offset of the length of the relay list address of a base body.
func relayAddressAt(b []byte) int {
	nameLen := int(binary.BigEndian.Uint16(b[baseHeadLength:]))
	regions := int(binary.BigEndian.Uint16(b[baseHeadLength+2+nameLen:]))
	return baseHeadLength + 2 + nameLen + 2 + 2*regions
}

// fixtureSharedBase returns the first base of fixtureBase with a shared vault, a removed
// device and two vault cut-offs, so that every list of a base is in use.
func fixtureSharedBase(t *testing.T) baseBody {
	t.Helper()
	b := fixtureBase(t)
	person1 := pattern(0xf1, personLength)
	person2 := pattern(0xf3, personLength)
	b.relayRegions = []uint16{1, 4}
	b.relayListAddress = "https://relay.example.test/list"
	b.vaults = []sharedVault{{
		id:         pattern(0xa1, vaultLength),
		keyNumber:  2,
		keyPending: true,
		access:     []vaultAccess{{person: person1, role: RoleEditor}, {person: person2, role: RoleReader}},
	}}
	b.removed = []removedDevice{{
		id:            DeviceID(pattern(0xb1, identifierLength)),
		person:        person2,
		recordSigning: pattern(0x31, signingPublicKeyLength),
		lastRecord:    12,
	}}
	b.cutoffs = []vaultCutoff{
		{vault: pattern(0xa1, vaultLength), device: DeviceID(pattern(0xb1, identifierLength)), lastRecord: 5, resume: 9},
		{vault: pattern(0xa1, vaultLength), device: DeviceID(pattern(0xb1, identifierLength)), lastRecord: 7, resume: 0},
	}
	return b
}

// TestBaseVectorsRoundTrip parses the signed bases of the vectors, checks their signature
// with the seed of the group signing key, and encodes the parsed base back to the same body.
func TestBaseVectorsRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		removed int
	}{
		{"base", 0},
		{"base-removal", 1},
		{"base-vault-access", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := vectorOf(t, groupsDocument, tt.name)
			o, err := parseObject(ObjectBase, v.output(t))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(o.body, v.input(t, "body")) {
				t.Fatal("body of the parsed base differs from the vector")
			}
			if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
				t.Fatalf("signature of the base: %v", err)
			}
			if got := len(o.base.removed); got != tt.removed {
				t.Errorf("base has %d removed devices, want %d", got, tt.removed)
			}
			again, err := o.base.encode()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again, o.body) {
				t.Error("encode of the parsed base differs from its body")
			}
		})
	}
}

// TestBaseWithEveryListRoundTrips encodes a base that uses the vaults, the removed devices
// and the cut-offs, and checks that parsing and encoding it again gives the same bytes.
func TestBaseWithEveryListRoundTrips(t *testing.T) {
	body, err := fixtureSharedBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseBase(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.vaults) != 1 || len(parsed.removed) != 1 || len(parsed.cutoffs) != 2 {
		t.Fatalf("parsed %d vaults, %d removed, %d cut-offs", len(parsed.vaults), len(parsed.removed), len(parsed.cutoffs))
	}
	if parsed.relayListAddress != "https://relay.example.test/list" {
		t.Errorf("relay list address = %q", parsed.relayListAddress)
	}
	if parsed.vaults[0].access[0].role != RoleEditor || parsed.vaults[0].access[1].role != RoleReader {
		t.Error("vault access roles differ")
	}
	again, err := parsed.encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, body) {
		t.Error("encode of the parsed base differs from its body")
	}
}

// TestBaseEveryListRefusals changes the lists of a base that uses all of them, and checks the refusal of each.
func TestBaseEveryListRefusals(t *testing.T) {
	body, err := fixtureSharedBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	last := len(body)
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		want   Code
	}{
		{"cut-off resumes at its last record", func(b []byte) []byte {
			copy(b[last-8:], b[last-16:last-8])
			return b
		}, MalformedObject},
		{"cut-offs are not ascending", func(b []byte) []byte {
			return slices.Concat(b[:last-128], b[last-64:], b[last-128:last-64])
		}, MalformedObject},
		{"cut-off count is over its limit", func(b []byte) []byte {
			// The cut-off count sits before the two cut-offs (128 bytes).
			binary.BigEndian.PutUint16(b[last-(2+128):], maxCutoffs+1)
			return b
		}, LimitExceeded},
		{"removed count is over its limit", func(b []byte) []byte {
			// The tail is: removed count, one removed device (2008 bytes), cut-off count, two cut-offs (128 bytes).
			binary.BigEndian.PutUint16(b[last-(2+2008+2+128):], maxRemoved+1)
			return b
		}, LimitExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseBase(tt.mutate(slices.Clone(body)))
			wantRefusal(t, err, tt.want)
		})
	}
}

// TestBaseDevicesAndPeopleRefusals checks the references of a base: a device names a person of
// the base, a vault access names a person of the base, and a device identifier is the digest
// of its transport key. Encode does not check these, so the parser is the only check.
func TestBaseDevicesAndPeopleRefusals(t *testing.T) {
	t.Run("device person is not in the people", func(t *testing.T) {
		b := fixtureSharedBase(t)
		b.devices[0].person = pattern(0xf9, personLength)
		body, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseBase(body)
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("vault access person is not in the people", func(t *testing.T) {
		b := fixtureSharedBase(t)
		b.vaults[0].access = []vaultAccess{{person: pattern(0xf9, personLength), role: RoleReader}}
		body, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseBase(body)
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("device identifier is not the digest of the transport key", func(t *testing.T) {
		b := fixtureSharedBase(t)
		b.devices[0].transport[0] ^= 1
		body, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseBase(body)
		wantRefusal(t, err, MalformedObject)
	})
}

// TestBaseRegionsMustAscend encodes two relay regions in order and then swaps them in the body.
func TestBaseRegionsMustAscend(t *testing.T) {
	body, err := fixtureSharedBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	first := baseHeadLength + 2 + len("Family") + 2
	swapped := slices.Clone(body)
	copy(swapped[first:first+2], body[first+2:first+4])
	copy(swapped[first+2:first+4], body[first:first+2])
	_, err = parseBase(swapped)
	wantRefusal(t, err, MalformedObject)
}

// TestBaseRefusals changes a base byte by byte, at the offsets of its fixed fields, its relay list
// address and its vault section. The base is that of fixtureSharedBase, whose sizes are known:
// the vault section is 59 bytes (count, then one vault with two access entries), and the removed
// devices and cut-offs after it take 2140 bytes (2 + 2008 + 2 + 128).
func TestBaseRefusals(t *testing.T) {
	body, err := fixtureSharedBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	n := len(body)
	relay := relayAddressAt(body)
	oldRelay := 2 + int(binary.BigEndian.Uint16(body[relay:]))
	vc := n - (2 + 2008 + 2 + 128) - 59 // vault count
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		want   Code
	}{
		{"format is not known", func(b []byte) []byte { b[0] = 2; return b }, UnknownFormat},
		{"version is zero", func(b []byte) []byte { clear(b[65:73]); return b }, MalformedObject},
		{"key number is zero", func(b []byte) []byte { clear(b[73:77]); return b }, MalformedObject},
		{"trailing byte", func(b []byte) []byte { return append(b, 0) }, MalformedObject},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }, MalformedObject},
		{"relay list address does not start with https", func(b []byte) []byte {
			return replaceAt(b, relay, oldRelay, slices.Concat([]byte{0, 8}, []byte("http://x")))
		}, MalformedObject},
		{"relay list address is not valid UTF-8", func(b []byte) []byte {
			return replaceAt(b, relay, oldRelay, []byte{0, 1, 0xff})
		}, MalformedObject},
		{"relay list address is over its limit", func(b []byte) []byte {
			text := "https://" + strings.Repeat("a", maxRelayListAddress-7)
			// The text is one byte over the limit, so its length is maxRelayListAddress+1.
			return replaceAt(b, relay, oldRelay, slices.Concat(binary.BigEndian.AppendUint16(nil, maxRelayListAddress+1), []byte(text)))
		}, LimitExceeded},
		{"vault count is over its limit", func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[vc:], maxSharedVaults+1)
			return b
		}, LimitExceeded},
		{"vault key number is zero", func(b []byte) []byte { clear(b[vc+18 : vc+22]); return b }, MalformedObject},
		{"vault pending mark is two", func(b []byte) []byte { b[vc+22] = 2; return b }, MalformedObject},
		{"vault access count is over its limit", func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[vc+23:], maxAccess+1)
			return b
		}, LimitExceeded},
		{"vault access person is not a person of the base", func(b []byte) []byte { b[vc+42] ^= 0xff; return b }, MalformedObject},
		{"vault access role is three", func(b []byte) []byte { b[vc+58] = 3; return b }, MalformedObject},
		{"removed count is over its limit", func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[n-2140:], maxRemoved+1)
			return b
		}, LimitExceeded},
		{"cut-off count is over its limit", func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[n-130:], maxCutoffs+1)
			return b
		}, LimitExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseBase(tt.mutate(slices.Clone(body)))
			wantRefusal(t, err, tt.want)
		})
	}
}

// TestAdditionVector checks the addition of the vector: its signature with the seed of the
// signer, and the device it adds.
func TestAdditionVector(t *testing.T) {
	v := vectorOf(t, groupsDocument, "addition")
	o, err := parseObject(ObjectAddition, v.output(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
		t.Fatalf("signature of the addition: %v", err)
	}
	if o.addition.entry.name != "Tablet" {
		t.Errorf("device name = %q, want Tablet", o.addition.entry.name)
	}
	if !bytes.Equal(o.addition.entry.person, pattern(0xf3, personLength)) {
		t.Error("the added device has another person than the vector")
	}
}

// TestDeviceUpdateVector checks the device update of the vector: its signature, its counter and its region.
func TestDeviceUpdateVector(t *testing.T) {
	v := vectorOf(t, groupsDocument, "device-update")
	o, err := parseObject(ObjectUpdate, v.output(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
		t.Fatalf("signature of the update: %v", err)
	}
	if o.update.counter != 1 || o.update.region != 1 {
		t.Errorf("counter %d and region %d, want 1 and 1", o.update.counter, o.update.region)
	}
	if !bytes.HasSuffix(o.body, []byte("admin contact")) {
		t.Error("the contact of the vector is not at the end of the body")
	}
}

// TestLinkVectors checks the kind, the serial, the recovery number and the last key number of each link.
func TestLinkVectors(t *testing.T) {
	tests := []struct {
		name                          string
		kind                          uint8
		serial, recovery, lastKeyNumb uint32
	}{
		{"link-create", linkKindCreate, 1, 0, 0},
		{"link-handover", linkKindHandover, 2, 0, 1},
		{"link-recovery", linkKindRecovery, 2, 1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := vectorOf(t, groupsDocument, tt.name)
			o, err := parseObject(ObjectLink, v.output(t))
			if err != nil {
				t.Fatal(err)
			}
			l := o.link
			if l.kind != tt.kind || l.serial != tt.serial || l.recoveryNumber != tt.recovery || l.lastKeyNumber != tt.lastKeyNumb {
				t.Errorf("kind %d serial %d recovery %d last key %d, want %d %d %d %d",
					l.kind, l.serial, l.recoveryNumber, l.lastKeyNumber, tt.kind, tt.serial, tt.recovery, tt.lastKeyNumb)
			}
			if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
				t.Fatalf("signature of the link: %v", err)
			}
		})
	}
}

// TestLinkRefusals changes the link bodies of the vectors, and checks the refusal of each change.
func TestLinkRefusals(t *testing.T) {
	create := vectorOf(t, groupsDocument, "link-create").output(t)[:linkBodyLength]
	recovery := vectorOf(t, groupsDocument, "link-recovery").output(t)[:linkBodyLength]
	tests := []struct {
		name   string
		body   []byte
		mutate func([]byte) []byte
		want   Code
	}{
		{"format is not known", create, func(b []byte) []byte { b[0] = 2; return b }, UnknownFormat},
		{"kind is four", create, func(b []byte) []byte { b[1] = 4; return b }, MalformedObject},
		{"create link with serial two", create, func(b []byte) []byte { b[69] = 2; return b }, MalformedObject},
		{"recovery number is over the limit", recovery, func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[70:74], maxRecoveries+1)
			return b
		}, LimitExceeded},
		{"link is short", recovery, func(b []byte) []byte { return b[:len(b)-1] }, MalformedObject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseLink(tt.mutate(slices.Clone(tt.body)))
			wantRefusal(t, err, tt.want)
		})
	}
}

// TestUpdateAndAdditionRefusals changes the vector bodies of an addition and an update.
func TestUpdateAndAdditionRefusals(t *testing.T) {
	addition := vectorOf(t, groupsDocument, "addition").output(t)
	addition = addition[:len(addition)-signatureLength]
	update := vectorOf(t, groupsDocument, "device-update").output(t)
	update = update[:len(update)-signatureLength]
	t.Run("addition", func(t *testing.T) {
		tests := []struct {
			name   string
			mutate func([]byte) []byte
			want   Code
		}{
			{"format is not known", func(b []byte) []byte { b[0] = 9; return b }, UnknownFormat},
			{"device identifier is not the digest of the transport key", func(b []byte) []byte { b[65] ^= 1; return b }, MalformedObject},
			{"device name is over its limit", func(b []byte) []byte { binary.BigEndian.PutUint16(b[113:], maxDeviceName+1); return b }, LimitExceeded},
			{"trailing byte", func(b []byte) []byte { return append(b, 0) }, MalformedObject},
		}
		for _, tt := range tests {
			_, err := parseAddition(tt.mutate(slices.Clone(addition)))
			t.Run(tt.name, func(t *testing.T) { wantRefusal(t, err, tt.want) })
		}
	})
	t.Run("update", func(t *testing.T) {
		tests := []struct {
			name   string
			mutate func([]byte) []byte
			want   Code
		}{
			{"contact is over its limit", func(b []byte) []byte { binary.BigEndian.PutUint16(b[107:], maxContact+1); return b }, LimitExceeded},
			{"counter is zero", func(b []byte) []byte { clear(b[65:73]); return b }, MalformedObject},
			{"trailing byte", func(b []byte) []byte { return append(b, 0) }, MalformedObject},
		}
		for _, tt := range tests {
			_, err := parseUpdate(tt.mutate(slices.Clone(update)))
			t.Run(tt.name, func(t *testing.T) { wantRefusal(t, err, tt.want) })
		}
	})
}

// TestTunnelAddressVector checks the tunnel address against the vector.
func TestTunnelAddressVector(t *testing.T) {
	v := vectorOf(t, networkDocument, "tunnel-address")
	var device DeviceID
	copy(device[:], v.input(t, "device_id"))
	addr, err := tunnelAddress(v.input(t, "network_key"), device)
	if err != nil {
		t.Fatal(err)
	}
	got := addr.As16()
	if !bytes.Equal(got[:], v.output(t)) {
		t.Errorf("tunnel address = %x, want %x", got, v.output(t))
	}
	if _, err := tunnelAddress([]byte{1, 2, 3}, device); err == nil {
		t.Error("tunnelAddress accepted a network key of 3 bytes")
	}
}

// TestDeviceRecordVectors checks the member record of the vector, its signature, and the join record, which is refused.
func TestDeviceRecordVectors(t *testing.T) {
	t.Run("member record", func(t *testing.T) {
		v := vectorOf(t, networkDocument, "device-record-member")
		rec, err := parseRecord(v.output(t))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rec.device[:], v.input(t, "device_id")) {
			t.Error("device identifier differs from the vector")
		}
		if rec.keyNumber != 5 || rec.sequence != 2 {
			t.Errorf("key number %d and sequence %d, want 5 and 2", rec.keyNumber, rec.sequence)
		}
		if !slices.Equal(rec.regions, []uint16{10, 4, 21}) {
			t.Errorf("regions = %v, want [10 4 21]", rec.regions)
		}
		want := []netip.AddrPort{
			netip.MustParseAddrPort("192.0.2.10:41641"),
			netip.MustParseAddrPort("[2001:db8::10]:41641"),
		}
		if !slices.Equal(rec.addresses, want) {
			t.Errorf("addresses = %v, want %v", rec.addresses, want)
		}
	})
	t.Run("record signature", func(t *testing.T) {
		v := vectorOf(t, networkDocument, "device-record-signature")
		signed := slices.Concat(v.input(t, "record"), v.output(t))
		o, err := parseObject(ObjectDeviceRecord, signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
			t.Fatalf("signature of the record: %v", err)
		}
	})
	t.Run("join record is refused", func(t *testing.T) {
		v := vectorOf(t, networkDocument, "device-record-join")
		_, err := parseRecord(v.output(t))
		wantRefusal(t, err, MalformedObject)
	})
}

// TestRecordRefusals changes the member record of the vector, and checks the refusal of each change.
func TestRecordRefusals(t *testing.T) {
	member := vectorOf(t, networkDocument, "device-record-member").output(t)
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		want   Code
	}{
		{"record is short", func(b []byte) []byte { return b[:100] }, MalformedObject},
		{"version is not known", func(b []byte) []byte { b[0] = 2; return b }, UnknownFormat},
		{"address count is over its limit", func(b []byte) []byte { b[131] = maxRecordAddresses + 1; return b }, LimitExceeded},
		{"address count does not match the length", func(b []byte) []byte { b[131] = 1; return b }, MalformedObject},
		{"key number is zero", func(b []byte) []byte { clear(b[33:37]); return b }, MalformedObject},
		{"sequence number is zero", func(b []byte) []byte { clear(b[37:45]); return b }, MalformedObject},
		{"tunnel address does not follow from the key", func(b []byte) []byte { b[109] ^= 1; return b }, MalformedObject},
		{"region follows an unused slot", func(b []byte) []byte { clear(b[127:129]); return b }, MalformedObject},
		{"region is repeated", func(b []byte) []byte { b[127], b[128] = 0, 10; return b }, MalformedObject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseRecord(tt.mutate(slices.Clone(member)))
			wantRefusal(t, err, tt.want)
		})
	}
}

// TestInvalidVectors checks that the decoders refuse the invalid cases of the vectors with the rule the vectors name.
func TestInvalidVectors(t *testing.T) {
	cases := []struct {
		name  string
		kind  ObjectKind
		input string
		want  Code
	}{
		{"link-unknown-format", ObjectLink, "link", UnknownFormat},
		{"link-create-with-key-number", ObjectLink, "link", MalformedObject},
		{"base-with-trailing-byte", ObjectBase, "base", MalformedObject},
		{"addition-over-limit", ObjectAddition, "addition", LimitExceeded},
	}
	doc, err := groupsDocument()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var entry *invalidEntry
			for i := range doc.Invalid {
				if doc.Invalid[i].Name == c.name {
					entry = &doc.Invalid[i]
				}
			}
			if entry == nil {
				t.Fatalf("invalid case %s not found", c.name)
			}
			if entry.Rule != string(c.want) {
				t.Fatalf("vector names rule %s, the test expects %s", entry.Rule, c.want)
			}
			var raw []byte
			for _, in := range entry.Inputs {
				if in.Name == c.input {
					raw = decodeHex(t, in.Hex)
				}
			}
			_, err := parseObject(c.kind, raw)
			wantRefusal(t, err, c.want)
		})
	}
}

// TestParseObjectSizes checks the size limits of each kind, and that a link has exactly its size.
func TestParseObjectSizes(t *testing.T) {
	tests := []struct {
		name string
		kind ObjectKind
		size int
		want Code
	}{
		{"unknown kind", ObjectKind(5), 100, CodeInvalidArgument},
		{"link one byte short", ObjectLink, linkBodyLength + signatureLength - 1, MalformedObject},
		{"link one byte over", ObjectLink, linkBodyLength + signatureLength + 1, LimitExceeded},
		{"empty base", ObjectBase, 0, MalformedObject},
		{"base only the signature", ObjectBase, signatureLength, MalformedObject},
		{"addition one byte over", ObjectAddition, maxAdditionSigned + 1, LimitExceeded},
		{"update one byte over", ObjectUpdate, maxUpdateSigned + 1, LimitExceeded},
		{"record one byte over", ObjectDeviceRecord, maxRecordSigned + 1, LimitExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseObject(tt.kind, make([]byte, tt.size))
			wantRefusal(t, err, tt.want)
		})
	}
}

// TestVerifyChecksTheSignerOnce checks that a wrong key and a key that does not parse are refused,
// that a second check with the same key gives the same answer, and that the right key passes.
func TestVerifyChecksTheSignerOnce(t *testing.T) {
	v := vectorOf(t, groupsDocument, "addition")
	o, err := parseObject(ObjectAddition, v.output(t))
	if err != nil {
		t.Fatal(err)
	}
	wrong := publicOf(t, pattern(0x55, seedLength))
	for i := range 2 {
		wantRefusal(t, o.verify(wrong), BadSignature)
		if i == 0 && len(o.checked) != 1 {
			t.Errorf("%d keys remembered after one check, want 1", len(o.checked))
		}
	}
	wantRefusal(t, o.verify([]byte{1, 2, 3}), BadSignature)
	if err := o.verify(publicOf(t, v.input(t, "seed"))); err != nil {
		t.Errorf("right key: %v", err)
	}
}

// TestOversizedObjectReservesNoMemory checks that an object over the limit of its kind is
// refused before memory is reserved for it. The smallest of five measurements is kept, so that
// a garbage collection during one of them does not fail the test.
func TestOversizedObjectReservesNoMemory(t *testing.T) {
	raw := make([]byte, maxBaseSigned+1)
	least := uint64(math.MaxUint64)
	for range 5 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := parseObject(ObjectBase, raw)
		runtime.ReadMemStats(&after)
		wantRefusal(t, err, LimitExceeded)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	if least >= 64<<10 {
		t.Errorf("refusing an oversized base allocated %d bytes", least)
	}
}

// TestTruncatedObjectsAreRefused cuts the signed objects of the vectors at many points. Every cut
// is refused as MALFORMED_OBJECT, and none panics.
func TestTruncatedObjectsAreRefused(t *testing.T) {
	tests := []struct {
		name   string
		kind   ObjectKind
		vector string
		step   int
	}{
		{"addition", ObjectAddition, "addition", 97},
		{"update", ObjectUpdate, "device-update", 97},
		{"base", ObjectBase, "base", 997},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signed := vectorOf(t, groupsDocument, tt.vector).output(t)
			for n := 0; n < len(signed); n += tt.step {
				_, err := parseObject(tt.kind, signed[:n])
				wantRefusal(t, err, MalformedObject)
			}
		})
	}
}

// TestObjectLimitsMatchSpec checks the limits of the code against section 21 and the signed
// sizes of table G-03 of PEER_GROUPS_SPEC.md.
func TestObjectLimitsMatchSpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "PEER_GROUPS_SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(data)
	limits := []struct {
		phrase string
		value  int
	}{
		{"64 devices", maxDevices},
		{"64 people", maxPeople},
		{"63 recoveries", maxRecoveries},
		{"256 removed devices", maxRemoved},
		{"512 cut-offs", maxCutoffs},
		{"100 bytes for a device name", maxDeviceName},
		{"200 bytes for a group name", maxGroupName},
		{"200 bytes for a relay list address", maxRelayListAddress},
		{"1,024 bytes for contact", maxContact},
	}
	for _, l := range limits {
		if !strings.Contains(spec, l.phrase) || !strings.Contains(l.phrase, thousands(int64(l.value))) {
			t.Errorf("spec does not state %q for the value %d", l.phrase, l.value)
		}
	}
	signed := []struct {
		label string
		value int
	}{
		{"`sign-base`", maxBaseSigned},
		{"`sign-addition`", maxAdditionSigned},
		{"`sign-update`", maxUpdateSigned},
	}
	for _, s := range signed {
		found := false
		for line := range strings.SplitSeq(spec, "\n") {
			if strings.Contains(line, s.label) && strings.Contains(line, thousands(int64(s.value))) {
				found = true
			}
		}
		if !found {
			t.Errorf("table G-03 does not give %s at most %s", s.label, thousands(int64(s.value)))
		}
	}
}

// FuzzParseObject feeds any bytes of any kind to parseObject. It must not panic; a refusal must
// carry a code; an accepted object must split into a body and a signature that join back to the input.
func FuzzParseObject(f *testing.F) {
	seeds := []struct {
		kind   ObjectKind
		doc    func() (vectorDocument, error)
		vector string
	}{
		{ObjectLink, groupsDocument, "link-create"},
		{ObjectBase, groupsDocument, "base-vault-access"},
		{ObjectAddition, groupsDocument, "addition"},
		{ObjectUpdate, groupsDocument, "device-update"},
		{ObjectDeviceRecord, networkDocument, "device-record-signature"},
	}
	for _, s := range seeds {
		doc, err := s.doc()
		if err != nil {
			f.Fatal(err)
		}
		for _, v := range doc.Vectors {
			if v.Name != s.vector {
				continue
			}
			raw, err := hex.DecodeString(v.Output)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(s.kind), raw)
		}
	}
	f.Fuzz(func(t *testing.T, kind uint8, raw []byte) {
		o, err := parseObject(ObjectKind(kind), raw)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("refusal without a code: %v", err)
			}
			return
		}
		if !bytes.Equal(slices.Concat(o.body, o.signature), raw) {
			t.Fatal("body and signature do not join back to the input")
		}
		if o.digest != objectDigest(kindLabel(o.kind), o.body) {
			t.Fatal("digest is not that of the labelled body")
		}
	})
}
