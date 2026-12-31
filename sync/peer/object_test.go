package peer

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// fixturePrivateKey returns the ML-DSA-65 key of a seed.
func fixturePrivateKey(t *testing.T, seed []byte) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// fixtureCreateLink returns the create link of the vector scenario: the admin with the transport seed
// pattern(0x01), the group signing seed pattern(0x0b) and the recovery secret pattern(0x07).
func fixtureCreateLink(t *testing.T) createLink {
	t.Helper()
	admin, err := publicHalf(KeyTransport, pattern(0x01, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	signing, receiving, err := recoveryPublicKeys(pattern(0x07, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	return createLink{
		admin:             DeviceID(sha256.Sum256(admin)),
		groupSigning:      fixturePrivateKey(t, pattern(0x0b, seedLength)).PublicKey().Bytes(),
		recoverySigning:   signing,
		recoveryReceiving: receiving,
	}
}

// fixtureDevice returns the device entry of the seeds that start at the given values, as the vector generator makes them.
func fixtureDevice(t *testing.T, name string, person []byte, transport, record, receiving1, receiving2 byte) deviceEntry {
	t.Helper()
	tr, err := publicHalf(KeyTransport, pattern(transport, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := publicHalf(KeyRecordSigning, pattern(record, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	r1, err := publicHalf(KeyReceiving1, pattern(receiving1, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := publicHalf(KeyReceiving2, pattern(receiving2, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	return deviceEntry{
		id:            DeviceID(sha256.Sum256(tr)),
		person:        person,
		name:          name,
		transport:     tr,
		recordSigning: rec,
		receiving1:    r1,
		receiving2:    r2,
	}
}

// fixtureBase returns the first base of the vector scenario, as newScenario in doc/vectors builds it.
func fixtureBase(t *testing.T) baseBody {
	t.Helper()
	linkBody, err := fixtureCreateLink(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	digest := objectDigest(labelSignLink, linkBody)
	part, err := sessionPart(pattern(0x6b, secretLength))
	if err != nil {
		t.Fatal(err)
	}
	check, err := keyCheck(part)
	if err != nil {
		t.Fatal(err)
	}
	person1 := pattern(0xf1, personLength)
	person2 := pattern(0xf3, personLength)
	devices := []deviceEntry{
		fixtureDevice(t, "Admin laptop", person1, 0x01, 0x21, 0x41, 0x61),
		fixtureDevice(t, "Phone", person2, 0x81, 0xa1, 0xc1, 0xe1),
	}
	slices.SortFunc(devices, func(a, b deviceEntry) int { return bytes.Compare(a.id[:], b.id[:]) })
	return baseBody{
		head:         baseHead{group: digest, link: digest, version: 1, keyNumber: 1, keyCheck: check},
		groupName:    "Family",
		relayRegions: []uint16{1},
		people:       []personEntry{{id: person1, name: "Person one"}, {id: person2, name: "Person two"}},
		devices:      devices,
	}
}

// cloneBase copies the slices of a base, so that a test can change one copy.
func cloneBase(b baseBody) baseBody {
	c := b
	c.head.keyCheck = slices.Clone(b.head.keyCheck)
	c.relayRegions = slices.Clone(b.relayRegions)
	c.people = slices.Clone(b.people)
	c.devices = slices.Clone(b.devices)
	return c
}

// TestCreateLinkMatchesVector pins the body of the create link and the group identifier (criterion 1).
func TestCreateLinkMatchesVector(t *testing.T) {
	body, err := fixtureCreateLink(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "link-create", "body"); !bytes.Equal(body, want) {
		t.Fatal("the body of the create link differs from the vector")
	}
	digest := objectDigest(labelSignLink, body)
	if want := vectorBytes(t, "groups.json", "group-identifier", ""); !bytes.Equal(digest[:], want) {
		t.Errorf("group identifier = %x, want %x", digest, want)
	}
}

// TestOpenCreateLinkVector checks the signature of the vector under the group signing key it names.
func TestOpenCreateLinkVector(t *testing.T) {
	pub := fixturePrivateKey(t, pattern(0x0b, seedLength)).PublicKey().Bytes()
	signed := vectorBytes(t, "groups.json", "link-create", "")
	body, err := openObject(pub, labelSignLink, signed)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "link-create", "body"); !bytes.Equal(body, want) {
		t.Error("the body of the signed link differs from the vector")
	}
}

// TestOpenObjectRefusesChanges pins that a change of the body, the signature, the label or the key is refused.
func TestOpenObjectRefusesChanges(t *testing.T) {
	pub := fixturePrivateKey(t, pattern(0x0b, seedLength)).PublicKey().Bytes()
	other := fixturePrivateKey(t, pattern(0x2b, seedLength)).PublicKey().Bytes()
	signed := vectorBytes(t, "groups.json", "link-create", "")
	tests := []struct {
		name   string
		public []byte
		label  string
		signed []byte
	}{
		{name: "changed body", public: pub, label: labelSignLink, signed: flipByte(signed, 100)},
		{name: "changed signature", public: pub, label: labelSignLink, signed: flipByte(signed, len(signed)-1)},
		{name: "other label", public: pub, label: labelSignBase, signed: signed},
		{name: "other key", public: other, label: labelSignLink, signed: signed},
		{name: "signature only", public: pub, label: labelSignLink, signed: signed[len(signed)-signatureLength:]},
		{name: "no signature", public: pub, label: labelSignLink, signed: signed[:linkBodyLength]},
		{name: "empty", public: pub, label: labelSignLink, signed: nil},
		{name: "longer than the limit", public: pub, label: labelSignBase, signed: make([]byte, maxBaseSigned+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := openObject(tt.public, tt.label, tt.signed); err == nil {
				t.Error("openObject accepted the object")
			}
		})
	}
}

// flipByte returns a copy of b with the byte at i changed.
func flipByte(b []byte, i int) []byte {
	c := slices.Clone(b)
	c[i] ^= 0x01
	return c
}

// TestSignObjectRoundTrip checks that signObject makes an object that openObject accepts, and that a nil key is refused.
func TestSignObjectRoundTrip(t *testing.T) {
	key := fixturePrivateKey(t, pattern(0x0b, seedLength))
	body, err := fixtureCreateLink(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signObject(key, labelSignLink, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != linkBodyLength+signatureLength {
		t.Fatalf("signed link has %d bytes, want %d", len(signed), linkBodyLength+signatureLength)
	}
	got, err := openObject(key.PublicKey().Bytes(), labelSignLink, signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Error("the opened body differs from the signed one")
	}
	if _, err := signObject(nil, labelSignLink, body); codeOf(err) != CodeInvalidArgument {
		t.Errorf("nil key: error = %v, want %s", err, CodeInvalidArgument)
	}
}

// TestParseCreateLinkRoundTrip checks that parse reads what encode writes, and that the result holds copies.
func TestParseCreateLinkRoundTrip(t *testing.T) {
	link := fixtureCreateLink(t)
	body, err := link.encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseCreateLink(body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.admin != link.admin || !bytes.Equal(parsed.groupSigning, link.groupSigning) ||
		!bytes.Equal(parsed.recoverySigning, link.recoverySigning) || !bytes.Equal(parsed.recoveryReceiving, link.recoveryReceiving) {
		t.Fatal("the parsed link differs from the encoded one")
	}
	again, err := parsed.encode()
	if err != nil || !bytes.Equal(again, body) {
		t.Errorf("encode of the parsed link = %v; want the same body", err)
	}
	body[linkAdminOffset] ^= 0xff
	body[linkGroupSigningOffset] ^= 0xff
	if parsed.admin != link.admin || !bytes.Equal(parsed.groupSigning, link.groupSigning) {
		t.Error("the parsed link shares memory with the body")
	}
}

// TestParseCreateLinkRefusesWrongFields pins every fixed field and the length of a create link.
func TestParseCreateLinkRefusesWrongFields(t *testing.T) {
	body, err := fixtureCreateLink(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{name: "format", mutate: func(b []byte) []byte { b[0] = 2; return b }},
		{name: "kind", mutate: func(b []byte) []byte { b[1] = 2; return b }},
		{name: "group identifier", mutate: func(b []byte) []byte { b[linkGroupOffset+3] = 1; return b }},
		{name: "previous digest", mutate: func(b []byte) []byte { b[linkPrevOffset+31] = 1; return b }},
		{name: "serial 2", mutate: func(b []byte) []byte { b[linkSerialOffset+3] = 2; return b }},
		{name: "serial 0", mutate: func(b []byte) []byte { b[linkSerialOffset+3] = 0; return b }},
		{name: "recovery number", mutate: func(b []byte) []byte { b[linkRecoveryNumberOffset+3] = 1; return b }},
		{name: "last key number", mutate: func(b []byte) []byte { b[linkLastKeyOffset+3] = 1; return b }},
		{name: "one byte short", mutate: func(b []byte) []byte { return b[:linkBodyLength-1] }},
		{name: "one byte long", mutate: func(b []byte) []byte { return append(b, 0) }},
		{name: "empty", mutate: func(b []byte) []byte { return nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseCreateLink(tt.mutate(slices.Clone(body))); err == nil {
				t.Error("parseCreateLink accepted the body")
			}
		})
	}
}

// TestCreateLinkEncodeRefusesWrongKeys refuses a key of the wrong length, and names the field and the length only.
func TestCreateLinkEncodeRefusesWrongKeys(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*createLink)
		want   string
	}{
		{name: "group signing short", mutate: func(l *createLink) { l.groupSigning = l.groupSigning[:1951] }, want: "group signing public key has 1951 bytes, want 1952"},
		{name: "recovery signing long", mutate: func(l *createLink) { l.recoverySigning = append(l.recoverySigning, 0) }, want: "recovery signing public key has 1953 bytes, want 1952"},
		{name: "recovery receiving short", mutate: func(l *createLink) { l.recoveryReceiving = l.recoveryReceiving[:1215] }, want: "recovery receiving public key has 1215 bytes, want 1216"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := fixtureCreateLink(t)
			tt.mutate(&link)
			_, err := link.encode()
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("error = %v, want %s", err, CodeInvalidArgument)
			}
			if !strings.HasSuffix(err.Error(), tt.want) {
				t.Errorf("Error() = %q, want the text %q", err.Error(), tt.want)
			}
		})
	}
}

// TestBaseMatchesVector rebuilds the base of groups.json without its shared vault and compares the parts that
// it has in common. The vector has a shared vault of 57 bytes with two counts; our base has three zero counts.
func TestBaseMatchesVector(t *testing.T) {
	const vectorTail = 63 // vault count 2 + vault 57 + removed count 2 + cut-off count 2
	const ourTail = 6     // three counts of 2 bytes, all zero
	b := fixtureBase(t)
	body, err := b.encode()
	if err != nil {
		t.Fatal(err)
	}
	want := vectorBytes(t, "groups.json", "base", "body")
	if !bytes.Equal(body[:len(body)-ourTail], want[:len(want)-vectorTail]) {
		t.Fatal("the base without its shared vault differs from the vector")
	}
	if !allZero(body[len(body)-ourTail:]) {
		t.Error("the three counts at the end are not zero")
	}

	head, err := parseBaseHead(body)
	if err != nil {
		t.Fatal(err)
	}
	if head.group != b.head.group || head.link != b.head.link || head.version != 1 || head.keyNumber != 1 || !bytes.Equal(head.keyCheck, b.head.keyCheck) {
		t.Error("parseBaseHead does not return the head that encode wrote")
	}
}

// TestBaseSignedByVectorKey opens the signed base of the vector under the group signing key of its seed (criterion 1).
func TestBaseSignedByVectorKey(t *testing.T) {
	seed := vectorBytes(t, "groups.json", "base", "seed")
	pub := fixturePrivateKey(t, seed).PublicKey().Bytes()
	signed := vectorBytes(t, "groups.json", "base", "")
	body, err := openObject(pub, labelSignBase, signed)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "base", "body"); !bytes.Equal(body, want) {
		t.Error("the signed base differs from the vector")
	}
}

// TestBaseSignatureRoundTrip signs our base and opens it, and refuses a change of one byte.
func TestBaseSignatureRoundTrip(t *testing.T) {
	key := fixturePrivateKey(t, pattern(0x0b, seedLength))
	body, err := fixtureBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signObject(key, labelSignBase, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openObject(key.PublicKey().Bytes(), labelSignBase, signed); err != nil {
		t.Fatal(err)
	}
	if _, err := openObject(key.PublicKey().Bytes(), labelSignBase, flipByte(signed, 60)); err == nil {
		t.Error("a changed base was accepted")
	}
}

// TestBaseRegionsEncodeInOrder checks that the relay regions of a base keep the order of the group
// when it is encoded and decoded (N-29): 2, 1 stays 2, 1, and 3, 1, 2 stays 3, 1, 2.
func TestBaseRegionsEncodeInOrder(t *testing.T) {
	for _, regions := range [][]uint16{{2, 1}, {3, 1, 2}} {
		b := fixtureSharedBase(t)
		b.relayRegions = slices.Clone(regions)
		body, err := b.encode()
		if err != nil {
			t.Fatalf("encode %v: %v", regions, err)
		}
		got, err := parseBase(body)
		if err != nil {
			t.Fatalf("decode %v: %v", regions, err)
		}
		if !slices.Equal(got.relayRegions, regions) {
			t.Fatalf("decoded regions %v, want %v", got.relayRegions, regions)
		}
	}
}

// TestBaseLimits pins each limit and each order rule of the base. Every case changes one field of the vector base.
func TestBaseLimits(t *testing.T) {
	base := fixtureBase(t)
	var v byte
	people := make([]personEntry, 0, maxPeople+1)
	for range byte(maxPeople + 1) {
		people = append(people, personEntry{id: pattern(v, personLength), name: "p"})
		v++
	}
	var devices []deviceEntry
	for d := range byte(maxDevices + 1) {
		entry := base.devices[0]
		entry.id = DeviceID{}
		entry.id[0] = d
		devices = append(devices, entry)
	}
	tests := []struct {
		name   string
		mutate func(*baseBody)
		ok     bool
	}{
		{name: "vector base", mutate: func(*baseBody) {}, ok: true},
		{name: "version 0", mutate: func(b *baseBody) { b.head.version = 0 }},
		{name: "key number 0", mutate: func(b *baseBody) { b.head.keyNumber = 0 }},
		{name: "key check 31 bytes", mutate: func(b *baseBody) { b.head.keyCheck = b.head.keyCheck[:31] }},
		{name: "no device", mutate: func(b *baseBody) { b.devices = nil }},
		{name: "group name 200 bytes", mutate: func(b *baseBody) { b.groupName = strings.Repeat("a", maxGroupName) }, ok: true},
		{name: "group name 201 bytes", mutate: func(b *baseBody) { b.groupName = strings.Repeat("a", maxGroupName+1) }},
		{name: "group name not UTF-8", mutate: func(b *baseBody) { b.groupName = "\xff" }},
		{name: "16 relay regions", mutate: func(b *baseBody) {
			b.relayRegions = nil
			for i := range maxRelayRegions {
				b.relayRegions = append(b.relayRegions, uint16(i+1))
			}
		}, ok: true},
		{name: "17 relay regions", mutate: func(b *baseBody) {
			b.relayRegions = nil
			for i := range maxRelayRegions + 1 {
				b.relayRegions = append(b.relayRegions, uint16(i+1))
			}
		}},
		{name: "regions duplicate", mutate: func(b *baseBody) { b.relayRegions = []uint16{1, 1} }},
		{name: "regions repeat, not next to each other", mutate: func(b *baseBody) { b.relayRegions = []uint16{1, 2, 1} }},
		{name: "65 people", mutate: func(b *baseBody) { b.people = people }},
		{name: "person id 15 bytes", mutate: func(b *baseBody) { b.people[0].id = b.people[0].id[:15] }},
		{name: "person name 201 bytes", mutate: func(b *baseBody) { b.people[0].name = strings.Repeat("a", maxPersonName+1) }},
		{name: "people descending", mutate: func(b *baseBody) { b.people[0], b.people[1] = b.people[1], b.people[0] }},
		{name: "people duplicate", mutate: func(b *baseBody) { b.people[1].id = slices.Clone(b.people[0].id) }},
		{name: "65 devices", mutate: func(b *baseBody) { b.devices = devices }},
		{name: "device name 100 bytes", mutate: func(b *baseBody) { b.devices[0].name = strings.Repeat("a", maxDeviceName) }, ok: true},
		{name: "device name 101 bytes", mutate: func(b *baseBody) { b.devices[0].name = strings.Repeat("a", maxDeviceName+1) }},
		{name: "device person 15 bytes", mutate: func(b *baseBody) { b.devices[0].person = b.devices[0].person[:15] }},
		{name: "transport key short", mutate: func(b *baseBody) { b.devices[0].transport = b.devices[0].transport[:1951] }},
		{name: "record-signing key long", mutate: func(b *baseBody) { b.devices[0].recordSigning = append(slices.Clone(b.devices[0].recordSigning), 0) }},
		{name: "receiving key 1 short", mutate: func(b *baseBody) { b.devices[0].receiving1 = b.devices[0].receiving1[:1215] }},
		{name: "receiving key 2 long", mutate: func(b *baseBody) { b.devices[0].receiving2 = append(slices.Clone(b.devices[0].receiving2), 0) }},
		{name: "devices descending", mutate: func(b *baseBody) { b.devices[0], b.devices[1] = b.devices[1], b.devices[0] }},
		{name: "devices duplicate", mutate: func(b *baseBody) { b.devices[1].id = b.devices[0].id }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := cloneBase(base)
			tt.mutate(&b)
			_, err := b.encode()
			if tt.ok {
				if err != nil {
					t.Fatalf("encode = %v, want no error", err)
				}
				return
			}
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("encode = %v, want %s", err, CodeInvalidArgument)
			}
		})
	}
}

// TestParseBaseHead pins the length, the format, and the minimum version and key number of the fixed part of a base.
func TestParseBaseHead(t *testing.T) {
	body, err := fixtureBase(t).encode()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		ok     bool
	}{
		{name: "vector base", mutate: func(b []byte) []byte { return b }, ok: true},
		{name: "108 bytes", mutate: func(b []byte) []byte { return b[:baseHeadLength-1] }},
		{name: "format 2", mutate: func(b []byte) []byte { b[0] = 2; return b }},
		{name: "version 0", mutate: func(b []byte) []byte { b[65+7] = 0; return b }},
		{name: "key number 0", mutate: func(b []byte) []byte { b[73+3] = 0; return b }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseBaseHead(tt.mutate(slices.Clone(body)))
			if (err == nil) != tt.ok {
				t.Errorf("parseBaseHead error = %v, want ok %t", err, tt.ok)
			}
		})
	}
	if _, err := parseBaseHead(binary.BigEndian.AppendUint64(nil, 0)); err == nil {
		t.Error("a short body was accepted")
	}
}

// TestBaseWithVectorVaultMatchesVector adds the shared vault of the vector base to fixtureBase, and checks that
// the result is the body of the vector byte for byte. The vault is vault 0x71..0x80 at key number 1, not pending,
// with editors for the people 0xf1..0x00 and 0xf3..0x02.
func TestBaseWithVectorVaultMatchesVector(t *testing.T) {
	b := fixtureBase(t)
	b.vaults = []sharedVault{{
		id:        pattern(0x71, vaultLength),
		keyNumber: 1,
		access: []vaultAccess{
			{person: pattern(0xf1, personLength), role: RoleEditor},
			{person: pattern(0xf3, personLength), role: RoleEditor},
		},
	}}
	body, err := b.encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "base", "body"); !bytes.Equal(body, want) {
		t.Error("the base with the vector's shared vault differs from the vector")
	}
}

// TestBaseEncodeRefusesNewFields changes one field of a base that uses every list, and checks that encode refuses
// each violated rule of section 3.3 with CodeInvalidArgument. The ok cases are the limits that are allowed.
func TestBaseEncodeRefusesNewFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*baseBody)
		ok     bool
	}{
		{name: "vector base without relay list address", mutate: func(b *baseBody) { b.relayListAddress = "" }, ok: true},
		{name: "relay list address of 200 bytes", mutate: func(b *baseBody) {
			b.relayListAddress = "https://" + strings.Repeat("a", maxRelayListAddress-8)
		}, ok: true},
		{name: "relay list address of 201 bytes", mutate: func(b *baseBody) {
			b.relayListAddress = "https://" + strings.Repeat("a", maxRelayListAddress-7)
		}},
		{name: "relay list address without https", mutate: func(b *baseBody) { b.relayListAddress = "http://relay.example.test" }},
		{name: "vault identifier of 15 bytes", mutate: func(b *baseBody) { b.vaults[0].id = b.vaults[0].id[:15] }},
		{name: "vault key number 0", mutate: func(b *baseBody) { b.vaults[0].keyNumber = 0 }},
		{name: "vault access person of 15 bytes", mutate: func(b *baseBody) { b.vaults[0].access[0].person = b.vaults[0].access[0].person[:15] }},
		{name: "vault access role 0", mutate: func(b *baseBody) { b.vaults[0].access[0].role = 0 }},
		{name: "vault access role 3", mutate: func(b *baseBody) { b.vaults[0].access[0].role = 3 }},
		{name: "vault access not ascending", mutate: func(b *baseBody) {
			a := b.vaults[0].access
			a[0], a[1] = a[1], a[0]
		}},
		{name: "65 vault access entries", mutate: func(b *baseBody) {
			var access []vaultAccess
			for i := range byte(maxAccess + 1) {
				access = append(access, vaultAccess{person: pattern(i, personLength), role: RoleReader})
			}
			b.vaults[0].access = access
		}},
		{name: "shared vaults not ascending", mutate: func(b *baseBody) {
			second := sharedVault{id: pattern(0xb1, vaultLength), keyNumber: 1}
			b.vaults = []sharedVault{second, b.vaults[0]}
		}},
		{name: "65 shared vaults", mutate: func(b *baseBody) {
			var vaults []sharedVault
			for i := range byte(maxSharedVaults + 1) {
				vaults = append(vaults, sharedVault{id: pattern(i, vaultLength), keyNumber: 1})
			}
			b.vaults = vaults
		}},
		{name: "removed devices not ascending", mutate: func(b *baseBody) {
			second := removedDevice{id: DeviceID(pattern(0xc1, identifierLength)), person: pattern(0xf3, personLength), recordSigning: pattern(0x31, signingPublicKeyLength), lastRecord: 3}
			b.removed = []removedDevice{second, b.removed[0]}
		}},
		{name: "257 removed devices", mutate: func(b *baseBody) {
			var removed []removedDevice
			for i := range uint16(maxRemoved + 1) {
				id := DeviceID{}
				binary.BigEndian.PutUint16(id[:], i)
				removed = append(removed, removedDevice{id: id, person: pattern(0xf3, personLength), recordSigning: pattern(0x31, signingPublicKeyLength)})
			}
			b.removed = removed
		}},
		{name: "removed device person of 15 bytes", mutate: func(b *baseBody) { b.removed[0].person = b.removed[0].person[:15] }},
		{name: "removed device record-signing key short", mutate: func(b *baseBody) {
			b.removed[0].recordSigning = b.removed[0].recordSigning[:signingPublicKeyLength-1]
		}},
		{name: "cut-offs not ascending", mutate: func(b *baseBody) {
			b.cutoffs[0], b.cutoffs[1] = b.cutoffs[1], b.cutoffs[0]
		}},
		{name: "cut-off vault of 15 bytes", mutate: func(b *baseBody) { b.cutoffs[0].vault = b.cutoffs[0].vault[:15] }},
		{name: "cut-off resumes at its last record", mutate: func(b *baseBody) { b.cutoffs[0].resume = b.cutoffs[0].lastRecord }},
		{name: "513 cut-offs", mutate: func(b *baseBody) {
			var cutoffs []vaultCutoff
			for i := range uint16(maxCutoffs + 1) {
				vault := make([]byte, vaultLength)
				binary.BigEndian.PutUint16(vault, i)
				cutoffs = append(cutoffs, vaultCutoff{vault: vault, lastRecord: 1, resume: 2})
			}
			b.cutoffs = cutoffs
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := fixtureSharedBase(t)
			tt.mutate(&b)
			_, err := b.encode()
			if tt.ok {
				if err != nil {
					t.Fatalf("encode = %v, want no error", err)
				}
				return
			}
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("encode = %v, want %s", err, CodeInvalidArgument)
			}
		})
	}
}

// TestListDigestVector checks the list digest of G-48 against its vector: the seven digests, in the order of
// the vector, give its output, and the order of the arguments does not change the digest (listDigest sorts them).
func TestListDigestVector(t *testing.T) {
	v := vectorOf(t, groupsDocument, "list-digest")
	var digests [][identifierLength]byte
	for _, in := range v.Inputs {
		b := decodeHex(t, in.Hex)
		if in.Hex == "" {
			// digest_link refers to the vector of the group identifier, which is the digest of the link.
			b = vectorOf(t, groupsDocument, "group-identifier").output(t)
		}
		if len(b) != identifierLength {
			t.Fatalf("input %s has %d bytes, want %d", in.Name, len(b), identifierLength)
		}
		digests = append(digests, [identifierLength]byte(b))
	}
	if len(digests) != 7 {
		t.Fatalf("the vector has %d inputs, want 7", len(digests))
	}
	want := v.output(t)
	if got := listDigest(digests); !bytes.Equal(got[:], want) {
		t.Fatalf("listDigest = %x, want %x", got, want)
	}

	reversed := slices.Clone(digests)
	slices.Reverse(reversed)
	before := slices.Clone(reversed)
	if got := listDigest(reversed); !bytes.Equal(got[:], want) {
		t.Fatalf("listDigest of the reversed order = %x, want %x", got, want)
	}
	if !slices.Equal(reversed, before) {
		t.Fatal("listDigest changed the order of its argument")
	}
}

// TestCountsRefuseValuesThatDoNotFit checks the checked conversions of the encoders (gosec G115): each count
// inside its width is written unchanged, and a count outside it is refused.
func TestCountsRefuseValuesThatDoNotFit(t *testing.T) {
	t.Parallel()
	if b, err := byteCount("n", 255); err != nil || b != 255 {
		t.Fatalf("byteCount(255) = %d, %v", b, err)
	}
	if _, err := byteCount("n", 256); err == nil {
		t.Fatal("byteCount accepted 256")
	}
	if _, err := byteCount("n", -1); err == nil {
		t.Fatal("byteCount accepted -1")
	}
	if u, err := uint16Count("n", 65535); err != nil || u != 65535 {
		t.Fatalf("uint16Count(65535) = %d, %v", u, err)
	}
	if _, err := uint16Count("n", 65536); err == nil {
		t.Fatal("uint16Count accepted 65536")
	}
	if u, err := uint32Count("n", 1<<20); err != nil || u != 1<<20 {
		t.Fatalf("uint32Count(1<<20) = %d, %v", u, err)
	}
	if _, err := uint32Count("n", -1); err == nil {
		t.Fatal("uint32Count accepted -1")
	}
}
