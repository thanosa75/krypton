package peer

// Tests of keymessage.go against the key-message vectors of doc/vectors/groups.json, and of the
// refusals of K-1 to K-5 (the rules are in the header comment of keymessage.go).
//
// Inputs: the vectors key-message-session-part, key-message-group-key and key-message-vault-key, the
// key-check vector, and the seeds of the member device and of the group signing key of the vector scenario.
// Outputs: test results only.
// Calls: keymessage.go (sealKeyMessage, checkKeyMessage, openKeyMessage, parseKeyMessage, deliveryLabel),
// object.go (fixturePrivateKey, publicOf from the test helpers), and the helpers of decode_test.go.

import (
	"bytes"
	"crypto/hpke"
	"slices"
	"testing"
)

// Offsets of the fields of a key message body (section 3.5, P-50).
const (
	keyMessageKindOffset      = 65
	keyMessageVaultOffset     = 66
	keyMessageKeyNumberOffset = 82
	keyMessageRecipientOffset = 86
	keyMessageSignerKindOff   = 118
	keyMessageSignerOffset    = 119
	keyMessageSealedOffset    = 151
)

var (
	// keyMessageGroupSeed is the seed of the group signing key of the admin device that signs the vectors.
	keyMessageGroupSeed = pattern(0x0b, seedLength)
	// keyMessageMemberReceiving1 and keyMessageMemberReceiving2 are the receiving seeds of the member device.
	keyMessageMemberReceiving1 = pattern(0xc1, seedLength)
	keyMessageMemberReceiving2 = pattern(0xe1, seedLength)
	// keyMessageGroupKeyValue and keyMessageVaultKeyValue are the keys that the vectors deliver.
	keyMessageGroupKeyValue = pattern(0x6b, symmetricKeyLength)
	keyMessageVaultKeyValue = pattern(0xab, symmetricKeyLength)
)

// keyMessageVectorSigned returns the signed key message of a vector and its body (the first 1,319 bytes).
func keyMessageVectorSigned(t *testing.T, name string) (signed, body []byte) {
	t.Helper()
	v := vectorOf(t, groupsDocument, name)
	signed = v.output(t)
	body = v.input(t, "body")
	if len(signed) != keyMessageSigned {
		t.Fatalf("vector %s has %d bytes, want %d", name, len(signed), keyMessageSigned)
	}
	if !bytes.Equal(signed[:keyMessageBodyLength], body) {
		t.Fatalf("vector %s does not start with its body", name)
	}
	return signed, body
}

// keyMessageRecipient returns the recipient device of a body.
func keyMessageRecipient(body []byte) DeviceID {
	return DeviceID(body[keyMessageRecipientOffset : keyMessageRecipientOffset+identifierLength])
}

// keyMessageAdmin returns the signer device of a body.
func keyMessageAdmin(body []byte) DeviceID {
	return DeviceID(body[keyMessageSignerOffset : keyMessageSignerOffset+identifierLength])
}

// TestKeyMessageVectors checks each key-message vector: the body parses and encodes to itself (K-1, K-4),
// the signed message passes checkKeyMessage with the group signing key of the admin (K-3), and the sealed
// key opens with the receiving seed of the recipient to the key of the vector (K-2, K-5).
func TestKeyMessageVectors(t *testing.T) {
	t.Parallel()
	signer := publicOf(t, keyMessageGroupSeed)
	keyCheckPart := vectorBytes(t, "groups.json", "key-check", "session_part")
	cases := []struct {
		vector    string
		kind      keyKind
		receiving []byte
		key       []byte
	}{
		{"key-message-session-part", keyKindSessionPart, keyMessageMemberReceiving1, keyCheckPart},
		{"key-message-group-key", keyKindGroup, keyMessageMemberReceiving2, keyMessageGroupKeyValue},
		{"key-message-vault-key", keyKindVault, keyMessageMemberReceiving2, keyMessageVaultKeyValue},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			signed, body := keyMessageVectorSigned(t, c.vector)
			parsed, err := parseKeyMessage(body)
			if err != nil {
				t.Fatalf("parse body: %v", err)
			}
			again, err := parsed.encode()
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(again, body) {
				t.Fatal("the parsed message does not encode to the body of the vector")
			}
			m, err := checkKeyMessage(signed, parsed.group, parsed.link, keySigner{kind: signerKindGroup, device: keyMessageAdmin(body), public: signer}, keyMessageRecipient(body), 1)
			if err != nil {
				t.Fatalf("check: %v", err)
			}
			if m.kind != c.kind || m.keyNumber != 1 || m.signerKind != signerKindGroup {
				t.Fatalf("checked message has kind %d, key number %d, signer kind %d", m.kind, m.keyNumber, m.signerKind)
			}
			key, err := openKeyMessage(c.receiving, m)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(key, c.key) {
				t.Fatalf("opened key is %x, want %x", key, c.key)
			}
		})
	}
}

// TestKeyMessageCheckRefusals changes one thing of a valid key message at a time and checks the refusal in
// the order of K-3: size, parsing, group, link, signer, signature, recipient and key number.
func TestKeyMessageCheckRefusals(t *testing.T) {
	t.Parallel()
	signer := publicOf(t, keyMessageGroupSeed)
	signed, body := keyMessageVectorSigned(t, "key-message-session-part")
	self := keyMessageRecipient(body)
	admin := keyMessageAdmin(body)
	group := [identifierLength]byte(body[1:33])
	link := [identifierLength]byte(body[33:65])
	other := slices.Clone(self[:])
	other[0] ^= 0xff

	flip := func(at int) []byte {
		out := slices.Clone(signed)
		out[at] ^= 0x01
		return out
	}
	cases := []struct {
		name   string
		signed []byte
		group  [identifierLength]byte
		link   [identifierLength]byte
		admin  DeviceID
		own    DeviceID
		number uint32
		want   Code
	}{
		{"valid", signed, group, link, admin, self, 1, ""},
		{"one byte short", signed[:len(signed)-1], group, link, admin, self, 1, MalformedObject},
		{"one byte long", append(slices.Clone(signed), 0), group, link, admin, self, 1, MalformedObject},
		{"format byte changed", flip(0), group, link, admin, self, 1, UnknownFormat},
		{"another group", signed, [identifierLength]byte{1}, link, admin, self, 1, WrongGroup},
		{"group byte changed", flip(1), group, link, admin, self, 1, WrongGroup},
		{"another link", signed, group, [identifierLength]byte{1}, admin, self, 1, StaleLink},
		{"signer kind 2", setByte(signed, keyMessageSignerKindOff, byte(signerKindRecord)), group, link, admin, self, 1, UnknownSigner},
		{"another signer", signed, group, link, DeviceID(other), self, 1, UnknownSigner},
		{"signature changed", flip(len(signed) - 1), group, link, admin, self, 1, BadSignature},
		{"sealed key changed", flip(keyMessageSealedOffset + 10), group, link, admin, self, 1, BadSignature},
		{"another recipient", signed, group, link, admin, DeviceID(other), 1, WrongRecipient},
		{"key number 2", signed, group, link, admin, self, 2, WrongKeyNumber},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := checkKeyMessage(c.signed, c.group, c.link, keySigner{kind: signerKindGroup, device: c.admin, public: signer}, c.own, c.number)
			if c.want == "" {
				if err != nil {
					t.Fatalf("valid message refused: %v", err)
				}
				return
			}
			wantRefusal(t, err, c.want)
		})
	}
}

// setByte returns a copy of b with the byte at offset at set to v.
func setByte(b []byte, at int, v byte) []byte {
	out := slices.Clone(b)
	out[at] = v
	return out
}

// TestKeyMessageVaultKeyNumber checks that a vault key message is not refused for its key number, because the
// caller checks the vault key number of its own base (K-3).
func TestKeyMessageVaultKeyNumber(t *testing.T) {
	t.Parallel()
	signer := publicOf(t, keyMessageGroupSeed)
	signed, body := keyMessageVectorSigned(t, "key-message-vault-key")
	group := [identifierLength]byte(body[1:33])
	link := [identifierLength]byte(body[33:65])
	if _, err := checkKeyMessage(signed, group, link, keySigner{kind: signerKindGroup, device: keyMessageAdmin(body), public: signer}, keyMessageRecipient(body), 9); err != nil {
		t.Fatalf("vault key message refused for its key number: %v", err)
	}
}

// TestKeyMessageOpenRefusals checks that a key does not open with another receiving seed or a nil message (K-5).
func TestKeyMessageOpenRefusals(t *testing.T) {
	t.Parallel()
	signer := publicOf(t, keyMessageGroupSeed)
	signed, body := keyMessageVectorSigned(t, "key-message-session-part")
	m, err := checkKeyMessage(signed, [identifierLength]byte(body[1:33]), [identifierLength]byte(body[33:65]), keySigner{kind: signerKindGroup, device: keyMessageAdmin(body), public: signer}, keyMessageRecipient(body), 1)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	wantRefusal(t, errOf(openKeyMessage(keyMessageMemberReceiving2, m)), KeyNotOpened)
	wantRefusal(t, errOf(openKeyMessage(keyMessageMemberReceiving1[:31], m)), CodeInvalidArgument)
	if _, err := openKeyMessage(keyMessageMemberReceiving1, nil); err == nil {
		t.Fatal("a nil message is opened")
	}
}

// errOf returns the error of a call that returns a value and an error.
func errOf(_ []byte, err error) error {
	return err
}

// TestKeyMessageRoundTrip seals a key with sealKeyMessage, checks it with checkKeyMessage and opens it with
// openKeyMessage (K-1, K-2, K-3, K-5). The signature is randomised, so the signed bytes are checked by their
// length, the signature and the opened key.
func TestKeyMessageRoundTrip(t *testing.T) {
	t.Parallel()
	signerKey := fixturePrivateKey(t, keyMessageGroupSeed)
	recvPriv, err := hpke.MLKEM768X25519().NewPrivateKey(keyMessageMemberReceiving2)
	if err != nil {
		t.Fatalf("receiving key: %v", err)
	}
	recvPub := recvPriv.PublicKey().Bytes()
	recipient := DeviceID(pattern(0x90, identifierLength))
	admin := DeviceID(pattern(0x50, identifierLength))
	head := keyMessage{
		group:      [identifierLength]byte(pattern(0x10, identifierLength)),
		link:       [identifierLength]byte(pattern(0x30, identifierLength)),
		kind:       keyKindGroup,
		keyNumber:  3,
		recipient:  recipient,
		signerKind: signerKindGroup,
		signer:     admin,
	}
	key := pattern(0x77, symmetricKeyLength)

	signed, err := sealKeyMessage(signerKey, head, recvPub, key)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if len(signed) != keyMessageSigned {
		t.Fatalf("signed key message has %d bytes, want %d", len(signed), keyMessageSigned)
	}
	m, err := checkKeyMessage(signed, head.group, head.link, keySigner{kind: signerKindGroup, device: admin, public: publicOf(t, keyMessageGroupSeed)}, recipient, 3)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if m.kind != keyKindGroup || m.keyNumber != 3 {
		t.Fatalf("checked message %+v does not match the sealed one", m)
	}
	opened, err := openKeyMessage(keyMessageMemberReceiving2, m)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, key) {
		t.Fatal("opened key differs from the sealed key")
	}
}

// TestKeyMessageRecordSigner checks a key message signed with the record-signing key of a device (signer kind 2,
// G-31) against the signer that the joining device expects: the record key is accepted, the group key is not
// expected for it, and a message of kind 2 with another key's signature is refused (K-3).
func TestKeyMessageRecordSigner(t *testing.T) {
	t.Parallel()
	recordSeed := pattern(0x44, seedLength)
	recordKey := fixturePrivateKey(t, recordSeed)
	recordPublic := publicOf(t, recordSeed)
	groupKey := fixturePrivateKey(t, keyMessageGroupSeed)
	groupPublic := publicOf(t, keyMessageGroupSeed)
	member := DeviceID(pattern(0x60, identifierLength))
	recipient := DeviceID(pattern(0x90, identifierLength))
	group := [identifierLength]byte(pattern(0x10, identifierLength))
	link := [identifierLength]byte(pattern(0x30, identifierLength))
	recvPriv, err := hpke.MLKEM768X25519().NewPrivateKey(keyMessageMemberReceiving1)
	if err != nil {
		t.Fatalf("receiving key: %v", err)
	}
	recvPub := recvPriv.PublicKey().Bytes()
	head := keyMessage{
		group:      group,
		link:       link,
		kind:       keyKindSessionPart,
		keyNumber:  1,
		recipient:  recipient,
		signerKind: signerKindRecord,
		signer:     member,
	}
	key := pattern(0x77, symmetricKeyLength)
	signed, err := sealKeyMessage(recordKey, head, recvPub, key)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	recordSigner := keySigner{kind: signerKindRecord, device: member, public: recordPublic}
	if _, err := checkKeyMessage(signed, group, link, recordSigner, recipient, 1); err != nil {
		t.Fatalf("record-signed message refused: %v", err)
	}
	_, err = checkKeyMessage(signed, group, link, keySigner{kind: signerKindGroup, device: member, public: groupPublic}, recipient, 1)
	wantRefusal(t, err, UnknownSigner)

	groupSigned, err := sealKeyMessage(groupKey, keyMessage{
		group: group, link: link, kind: keyKindSessionPart, keyNumber: 1, recipient: recipient,
		signerKind: signerKindGroup, signer: member,
	}, recvPub, key)
	if err != nil {
		t.Fatalf("seal with group key: %v", err)
	}
	_, err = checkKeyMessage(groupSigned, group, link, recordSigner, recipient, 1)
	wantRefusal(t, err, UnknownSigner)

	forged, err := sealKeyMessage(groupKey, head, recvPub, key)
	if err != nil {
		t.Fatalf("seal forged: %v", err)
	}
	_, err = checkKeyMessage(forged, group, link, recordSigner, recipient, 1)
	wantRefusal(t, err, BadSignature)
}

// TestKeyMessageFieldRules checks the field rules K-4 through encode, one field at a time.
func TestKeyMessageFieldRules(t *testing.T) {
	t.Parallel()
	base := keyMessage{
		kind:       keyKindVault,
		vault:      [vaultLength]byte(pattern(0x01, vaultLength)),
		keyNumber:  1,
		signerKind: signerKindRecord,
		sealed:     make([]byte, sealedKeyLength),
	}
	if _, err := base.encode(); err != nil {
		t.Fatalf("valid message refused: %v", err)
	}
	cases := []struct {
		name   string
		change func(m *keyMessage)
	}{
		{"kind 0", func(m *keyMessage) { m.kind = 0 }},
		{"kind 4", func(m *keyMessage) { m.kind = 4 }},
		{"signer kind 0", func(m *keyMessage) { m.signerKind = 0 }},
		{"signer kind 3", func(m *keyMessage) { m.signerKind = 3 }},
		{"key number 0", func(m *keyMessage) { m.keyNumber = 0 }},
		{"vault in a session part", func(m *keyMessage) { m.kind = keyKindSessionPart }},
		{"vault in a group key", func(m *keyMessage) { m.kind = keyKindGroup }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := base
			m.sealed = slices.Clone(base.sealed)
			c.change(&m)
			_, err := m.encode()
			wantRefusal(t, err, MalformedObject)
		})
	}
	t.Run("sealed key short", func(t *testing.T) {
		m := base
		m.sealed = base.sealed[:sealedKeyLength-1]
		if _, err := m.encode(); err == nil {
			t.Fatal("a short sealed key is accepted")
		}
	})
	t.Run("zero vault for a session part", func(t *testing.T) {
		m := base
		m.kind = keyKindSessionPart
		m.vault = [vaultLength]byte{}
		if _, err := m.encode(); err != nil {
			t.Fatalf("zero vault refused: %v", err)
		}
	})
}

// TestKeyMessageBodyRefusals checks parseKeyMessage against changed bodies (K-4).
func TestKeyMessageBodyRefusals(t *testing.T) {
	t.Parallel()
	_, body := keyMessageVectorSigned(t, "key-message-group-key")
	withByte := func(at int, v byte) []byte {
		out := slices.Clone(body)
		out[at] = v
		return out
	}
	cases := []struct {
		name string
		body []byte
		want Code
	}{
		{"short", body[:len(body)-1], MalformedObject},
		{"long", append(slices.Clone(body), 0), MalformedObject},
		{"format 2", withByte(0, 2), UnknownFormat},
		{"kind 4", withByte(keyMessageKindOffset, 4), MalformedObject},
		{"key number 0", withByte(keyMessageKeyNumberOffset+3, 0), MalformedObject},
		{"signer kind 9", withByte(keyMessageSignerKindOff, 9), MalformedObject},
		{"vault of a group key", withByte(keyMessageVaultOffset, 1), MalformedObject},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseKeyMessage(c.body)
			wantRefusal(t, err, c.want)
		})
	}
}

// TestDeliveryLabels checks the HPKE label of each kind (P-50), and refuses an undefined kind.
func TestDeliveryLabels(t *testing.T) {
	t.Parallel()
	want := map[keyKind]string{
		keyKindSessionPart: "deliver-session-part",
		keyKindGroup:       "deliver-group-key",
		keyKindVault:       "deliver-vault-key",
	}
	for kind, label := range want {
		got, err := deliveryLabel(kind)
		if err != nil || got != label {
			t.Fatalf("kind %d gives %q, %v; want %q", kind, got, err, label)
		}
	}
	if _, err := deliveryLabel(0); err == nil {
		t.Fatal("kind 0 has a label")
	}
}

// TestSealKeyMessageRefusals checks the inputs that sealKeyMessage refuses before it seals anything (K-1, K-2).
func TestSealKeyMessageRefusals(t *testing.T) {
	t.Parallel()
	signerKey := fixturePrivateKey(t, keyMessageGroupSeed)
	recvPriv, err := hpke.MLKEM768X25519().NewPrivateKey(keyMessageMemberReceiving1)
	if err != nil {
		t.Fatalf("receiving key: %v", err)
	}
	recvPub := recvPriv.PublicKey().Bytes()
	head := keyMessage{kind: keyKindSessionPart, keyNumber: 1, signerKind: signerKindGroup}
	key := pattern(0x77, symmetricKeyLength)

	cases := []struct {
		name string
		head keyMessage
		key  []byte
		recv []byte
	}{
		{"key of 31 bytes", head, key[:31], recvPub},
		{"receiving key of 5 bytes", head, key, recvPub[:5]},
		{"undefined kind", keyMessage{kind: 9, keyNumber: 1, signerKind: signerKindGroup}, key, recvPub},
		{"key number 0", keyMessage{kind: keyKindSessionPart, signerKind: signerKindGroup}, key, recvPub},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := sealKeyMessage(signerKey, c.head, c.recv, c.key); err == nil {
				t.Fatal("sealed without error")
			}
		})
	}
	t.Run("no signing key", func(t *testing.T) {
		if _, err := sealKeyMessage(nil, head, recvPub, key); err == nil {
			t.Fatal("signed without a key")
		}
	})
}
