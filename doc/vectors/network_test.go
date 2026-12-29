package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// networkVecNames lists the vector names of network.json, in order.
func networkVecNames() []string {
	return []string{
		vecJoinCode, vecJoinCodeText, vecJoinRelayPrivateKey, vecJoinRelayAddress,
		vecJoinRequestKey, vecJoinAnswerKey, vecJoinLocalTag, vecNetworkPublicKey,
		vecTunnelAddress, vecDeviceRecordJoin, vecMessageJoinRequest, vecMessageJoinAnswer,
		vecDeviceRecordMember, vecDeviceRecordSignature, vecContactRelayPrivateKey,
		vecContactRelayAddress, vecContactSealKey, vecMessageIntroduction, vecMessageIntroAnswer,
		vecMessageRemoval, vecLocalDeviceTag, vecRegionRank, vecRelayOrder, vecReplacementOrder,
		vecRelayWait,
	}
}

// networkVectors computes the network vectors.
func networkVectors(t *testing.T) []computed {
	t.Helper()
	vs, err := buildNetwork()
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

// vectorOf returns the vector of the given name.
func vectorOf(t *testing.T, vs []computed, name string) computed {
	t.Helper()
	for _, c := range vs {
		if c.def.name == name {
			return c
		}
	}
	t.Fatalf("no vector %s", name)
	return computed{}
}

// binary16 returns a 2-byte value.
func binary16(v uint16) []byte {
	return binary.BigEndian.AppendUint16(nil, v)
}

// deviceIDs returns the identifiers of the test devices A and B.
func deviceIDs(t *testing.T) ([]byte, []byte) {
	t.Helper()
	var ids [][]byte
	for _, seed := range [][]byte{pattern(0x10, seedLength), pattern(0x40, seedLength)} {
		pub, err := transportPublicKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		id, err := deviceIdentifier(pub)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids[0], ids[1]
}

// testSession returns the session part of the test group key.
func testSession(t *testing.T) []byte {
	t.Helper()
	s, err := sessionPart(pattern(0x70, symmetricKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// contactAddress returns the contact address of a device under a session part.
func contactAddress(session, id []byte) ([]byte, error) {
	priv, err := contactRelayKey(session, id)
	if err != nil {
		return nil, err
	}
	return x25519Public(priv)
}

// openExchange opens an exchange message and returns its kind and payload.
func openExchange(key, msg []byte) (byte, []byte, error) {
	if len(msg) < exchangeOverhead || msg[0] != exchangeVersion {
		return 0, nil, errors.New("the header is wrong")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, nil, err
	}
	nonce := msg[2 : 2+exchangeNonceLen]
	payload, err := gcm.Open(nil, nonce, msg[2+exchangeNonceLen:], msg[:2])
	return msg[1], payload, err
}

// TestNetworkVectorOrder checks the names and order of the vectors of network.json.
func TestNetworkVectorOrder(t *testing.T) {
	vs := networkVectors(t)
	want := networkVecNames()
	if len(vs) != len(want) {
		t.Fatalf("got %d vectors, want %d", len(vs), len(want))
	}
	for i, c := range vs {
		if c.def.name != want[i] {
			t.Errorf("vector %d is %s, want %s", i+1, c.def.name, want[i])
		}
	}
}

// TestNetworkSizes checks the sizes of the outputs and of the fixed formats.
func TestNetworkSizes(t *testing.T) {
	if recordFixedLength != 132 || maxRecordLength != 420 || signatureLength != 3309 {
		t.Fatalf("record %d, max record %d, signature %d", recordFixedLength, maxRecordLength, signatureLength)
	}
	vs := networkVectors(t)
	const record = 168 // 132 bytes, and two addresses of 18 bytes
	want := map[string]int{
		vecJoinCode:               21,
		vecJoinCodeText:           joinCodeTextLength,
		vecJoinRelayPrivateKey:    32,
		vecJoinRelayAddress:       32,
		vecJoinRequestKey:         32,
		vecJoinAnswerKey:          32,
		vecJoinLocalTag:           16,
		vecNetworkPublicKey:       32,
		vecTunnelAddress:          16,
		vecDeviceRecordJoin:       record,
		vecMessageJoinRequest:     exchangeOverhead + record,
		vecMessageJoinAnswer:      exchangeOverhead + record,
		vecDeviceRecordMember:     record,
		vecDeviceRecordSignature:  signatureLength,
		vecContactRelayPrivateKey: 32,
		vecContactRelayAddress:    32,
		vecContactSealKey:         32,
		vecMessageIntroAnswer:     exchangeOverhead + 2 + record + signatureLength,
		vecLocalDeviceTag:         16,
		vecRegionRank:             32,
		vecRelayOrder:             22,
		vecReplacementOrder:       16,
		vecRelayWait:              4,
	}
	for _, c := range vs {
		if n, ok := want[c.def.name]; ok && len(c.output) != n {
			t.Errorf("%s has %d bytes, want %d", c.def.name, len(c.output), n)
		}
	}
	intro := vectorOf(t, vs, vecMessageIntroduction)
	if n := exchangeOverhead + 2 + record + signatureLength + len(intro.inputs[4]); len(intro.output) != n {
		t.Errorf("message-introduction has %d bytes, want %d", len(intro.output), n)
	}
	removal := vectorOf(t, vs, vecMessageRemoval)
	if n := exchangeOverhead + len(removal.inputs[2]); len(removal.output) != n {
		t.Errorf("message-removal has %d bytes, want %d", len(removal.output), n)
	}
	for _, c := range vectorOf(t, vs, vecJoinCodeText).output {
		if !strings.ContainsRune(joinAlphabet, rune(c)) {
			t.Errorf("join code text has the character %q, which is not in the alphabet", c)
		}
	}
}

// TestNetworkDeterministic checks that two runs give the same bytes.
func TestNetworkDeterministic(t *testing.T) {
	a, err := generateNetwork()
	if err != nil {
		t.Fatal(err)
	}
	b, err := generateNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two runs of generateNetwork differ")
	}
}

// TestNetworkHexIsLowerCase checks that every hex field of network.json is lower case.
func TestNetworkHexIsLowerCase(t *testing.T) {
	data, err := generateNetwork()
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.Vectors {
		for _, in := range v.Inputs {
			if raw, err := hex.DecodeString(in.Hex); err != nil || hex.EncodeToString(raw) != in.Hex {
				t.Errorf("%s input %s is not lower case hex", v.Name, in.Name)
			}
		}
		if raw, err := hex.DecodeString(v.Output); err != nil || hex.EncodeToString(raw) != v.Output {
			t.Errorf("%s output is not lower case hex", v.Name)
		}
	}
}

// TestNetworkFlippedByteChangesOutput uses the same check as peer.json.
func TestNetworkFlippedByteChangesOutput(t *testing.T) {
	checkFlippedBytes(t, networkVectors(t))
}

// TestJoinCodeLength checks that the text has 28 characters for the edge values.
func TestJoinCodeLength(t *testing.T) {
	cases := []struct {
		name   string
		region uint16
		secret []byte
	}{
		{"region 0 and zero secret", 0, make([]byte, joinSecretLength)},
		{"region 65535 and 0xff secret", 65535, bytes.Repeat([]byte{0xff}, joinSecretLength)},
	}
	for _, c := range cases {
		raw, err := joinCodeBytes(binary16(c.region), c.secret)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		text, err := formatJoinCode(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(text) != joinCodeTextLength {
			t.Errorf("%s: text has %d characters, want %d", c.name, len(text), joinCodeTextLength)
		}
	}
}

// TestJoinCodeRoundTrip checks that a text parses back to its region and secret,
// also with spaces, hyphens, tabs and line breaks.
func TestJoinCodeRoundTrip(t *testing.T) {
	vs := networkVectors(t)
	text := string(vectorOf(t, vs, vecJoinCodeText).output)
	wantSecret := pattern(0x20, joinSecretLength)

	region, secret, err := parseJoinCode(text)
	if err != nil {
		t.Fatal(err)
	}
	if region != 10 || !bytes.Equal(secret, wantSecret) {
		t.Errorf("parsed region %d and secret %x, want 10 and %x", region, secret, wantSecret)
	}

	separated := text[:4] + " - " + text[4:8] + "\t" + text[8:12] + "-\n" + text[12:20] + "\r\n " + text[20:]
	region, secret, err = parseJoinCode(separated)
	if err != nil {
		t.Fatalf("text with separators: %v", err)
	}
	if region != 10 || !bytes.Equal(secret, wantSecret) {
		t.Errorf("with separators: region %d and secret %x, want 10 and %x", region, secret, wantSecret)
	}

	for _, c := range []struct {
		region uint16
		secret []byte
	}{
		{0, make([]byte, joinSecretLength)},
		{65535, bytes.Repeat([]byte{0xff}, joinSecretLength)},
	} {
		raw, err := joinCodeBytes(binary16(c.region), c.secret)
		if err != nil {
			t.Fatal(err)
		}
		text, err := formatJoinCode(raw)
		if err != nil {
			t.Fatal(err)
		}
		r, s, err := parseJoinCode(text)
		if err != nil {
			t.Fatal(err)
		}
		if r != c.region || !bytes.Equal(s, c.secret) {
			t.Errorf("round trip of region %d: got region %d and secret %x", c.region, r, s)
		}
	}
}

// TestJoinCodeRefusesDamage changes one character, or swaps two neighbouring
// characters, of the vector's text and checks that the text is refused in at
// least 99.9% of the cases.
func TestJoinCodeRefusesDamage(t *testing.T) {
	text := string(vectorOf(t, networkVectors(t), vecJoinCodeText).output)
	total, refused := 0, 0
	for i := range text {
		for j := range len(joinAlphabet) {
			if joinAlphabet[j] == text[i] {
				continue
			}
			b := []byte(text)
			b[i] = joinAlphabet[j]
			total++
			if _, _, err := parseJoinCode(string(b)); err != nil {
				refused++
			}
		}
	}
	for i := 0; i+1 < len(text); i++ {
		if text[i] == text[i+1] {
			continue
		}
		b := []byte(text)
		b[i], b[i+1] = b[i+1], b[i]
		total++
		if _, _, err := parseJoinCode(string(b)); err != nil {
			refused++
		}
	}
	if total == 0 || float64(refused) < 0.999*float64(total) {
		t.Errorf("%d of %d damaged texts are refused, want at least 99.9%%", refused, total)
	}
}

// TestJoinCodeErrors checks the own error of each defect, and that no error text
// holds the code or the secret.
func TestJoinCodeErrors(t *testing.T) {
	vs := networkVectors(t)
	raw := vectorOf(t, vs, vecJoinCode).output
	text := string(vectorOf(t, vs, vecJoinCodeText).output)
	secretHex := hex.EncodeToString(pattern(0x20, joinSecretLength))

	unknown := bytes.Clone(raw)
	unknown[0] = 2
	copy(unknown[19:], joinCodeChecksum(unknown[:19]))
	unknownText, err := base58Text(unknown)
	if err != nil {
		t.Fatal(err)
	}
	badChecksum := bytes.Clone(raw)
	badChecksum[20] ^= 1
	badChecksumText, err := base58Text(badChecksum)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		text string
		want error
	}{
		{"unknown version", unknownText, errCodeVersion},
		{"wrong checksum", badChecksumText, errCodeChecksum},
		{"one character too short", text[:27], errCodeMalformed},
		{"one character too long", text + "a", errCodeMalformed},
		{"zero, which is not in the alphabet", text[:5] + "0" + text[6:], errCodeMalformed},
		{"empty", "", errCodeMalformed},
	}
	for _, c := range cases {
		_, _, err := parseJoinCode(c.text)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), text) || strings.Contains(err.Error(), c.text) && c.text != "" ||
			strings.Contains(err.Error(), secretHex)) {
			t.Errorf("%s: the error text holds the code or the secret: %q", c.name, err.Error())
		}
	}
}

// TestExchangeMessages opens each message with AES-256-GCM and checks the payload,
// and checks that a wrong key, another kind byte or a changed byte is refused.
func TestExchangeMessages(t *testing.T) {
	vs := networkVectors(t)
	record := vectorOf(t, vs, vecDeviceRecordMember).output
	signature := vectorOf(t, vs, vecDeviceRecordSignature).output
	addition := vectorOf(t, vs, vecMessageIntroduction).inputs[4]
	removal := vectorOf(t, vs, vecMessageRemoval).inputs[2]
	length, err := uint16Length("device record", len(record))
	if err != nil {
		t.Fatal(err)
	}
	recordLength := binary16(length)

	cases := []struct {
		vec     string
		keyVec  string
		kind    exchangeKind
		payload []byte
	}{
		{vecMessageJoinRequest, vecJoinRequestKey, kindJoinRequest, vectorOf(t, vs, vecDeviceRecordJoin).output},
		{vecMessageJoinAnswer, vecJoinAnswerKey, kindJoinAnswer, vectorOf(t, vs, vecDeviceRecordJoin).output},
		{vecMessageIntroduction, vecContactSealKey, kindIntroduction,
			join(recordLength, record, signature, addition)},
		{vecMessageIntroAnswer, vecContactSealKey, kindIntroductionAnswer,
			join(recordLength, record, signature)},
		{vecMessageRemoval, vecContactSealKey, kindRemoval, removal},
	}
	for _, c := range cases {
		msg := vectorOf(t, vs, c.vec).output
		key := vectorOf(t, vs, c.keyVec).output
		kind, got, err := openExchange(key, msg)
		if err != nil {
			t.Errorf("%s: open: %v", c.vec, err)
			continue
		}
		if kind != byte(c.kind) {
			t.Errorf("%s: kind %x, want %x", c.vec, kind, byte(c.kind))
		}
		if !bytes.Equal(got, c.payload) {
			t.Errorf("%s: the payload differs from the expected one", c.vec)
		}

		wrongKey := bytes.Clone(key)
		wrongKey[0] ^= 1
		if _, _, err := openExchange(wrongKey, msg); err == nil {
			t.Errorf("%s: a wrong key opens the message", c.vec)
		}
		otherKind := bytes.Clone(msg)
		otherKind[1] = byte(kindRemoval)
		if byte(c.kind) == byte(kindRemoval) {
			otherKind[1] = byte(kindJoinRequest)
		}
		if _, _, err := openExchange(key, otherKind); err == nil {
			t.Errorf("%s: another kind byte opens the message", c.vec)
		}
		changed := bytes.Clone(msg)
		changed[len(changed)-1] ^= 1
		if _, _, err := openExchange(key, changed); err == nil {
			t.Errorf("%s: a changed byte opens the message", c.vec)
		}
	}
}

// TestExchangeLimit checks the limit of 65,536 bytes for a whole exchange message.
func TestExchangeLimit(t *testing.T) {
	key := pattern(0x01, symmetricKeyLen)
	nonce := pattern(0x02, exchangeNonceLen)
	limit := maxExchangeMessage - exchangeOverhead

	m, err := exchangeMessage(kindRemoval, key, nonce, make([]byte, limit))
	if err != nil {
		t.Fatalf("a message of 65,536 bytes: %v", err)
	}
	if len(m) != maxExchangeMessage {
		t.Errorf("the message has %d bytes, want %d", len(m), maxExchangeMessage)
	}
	if _, err := exchangeMessage(kindRemoval, key, nonce, make([]byte, limit+1)); err == nil {
		t.Error("a message above 65,536 bytes is accepted")
	}
}

// TestRecordSignature checks that the signature verifies with the public key of
// device A and fails for a changed record.
func TestRecordSignature(t *testing.T) {
	vs := networkVectors(t)
	record := vectorOf(t, vs, vecDeviceRecordMember).output
	signature := vectorOf(t, vs, vecDeviceRecordSignature).output
	key, err := transportKey(pattern(0x10, seedLength))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	if err := mldsa.Verify(pub, info(labelDeviceRecord, record), signature, &mldsa.Options{}); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
	changed := bytes.Clone(record)
	changed[40] ^= 1
	if err := mldsa.Verify(pub, info(labelDeviceRecord, changed), signature, &mldsa.Options{}); err == nil {
		t.Error("the signature verifies a changed record")
	}
}

// TestAddressesDiffer checks that the network key and the contact address differ
// from the device identifier, and differ for each group and each key number.
func TestAddressesDiffer(t *testing.T) {
	idA, idB := deviceIDs(t)
	session := testSession(t)
	otherGroup, err := sessionPart(pattern(0x71, symmetricKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := sessionPart(pattern(0x72, symmetricKeyLen))
	if err != nil {
		t.Fatal(err)
	}
	netPub, err := x25519Public(pattern(0x80, x25519KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	netOther, err := x25519Public(pattern(0x90, x25519KeyLen))
	if err != nil {
		t.Fatal(err)
	}

	cA, err := contactAddress(session, idA)
	if err != nil {
		t.Fatal(err)
	}
	cB, err := contactAddress(session, idB)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cA, idA) {
		t.Error("the contact address equals the device identifier")
	}
	if bytes.Equal(netPub, idA) {
		t.Error("the network key equals the device identifier")
	}
	if bytes.Equal(cA, cB) {
		t.Error("two devices have the same contact address")
	}

	tA, err := tunnelAddress(netPub, idA)
	if err != nil {
		t.Fatal(err)
	}
	tB, err := tunnelAddress(netPub, idB)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cA[:tunnelAddressLength], tA) || bytes.Equal(cB[:tunnelAddressLength], tB) {
		t.Error("a contact address starts with the tunnel address")
	}

	cOther, err := contactAddress(otherGroup, idA)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cA, cOther) {
		t.Error("the contact address is the same in two groups")
	}
	cRotated, err := contactAddress(rotated, idA)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cA, cRotated) {
		t.Error("the contact address does not change with the group key")
	}

	tOther, err := tunnelAddress(netOther, idA)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(tA, tOther) {
		t.Error("a new network key gives the same tunnel address")
	}
}

// TestNetworkLabels checks that the labels of network.go are unique and that none
// is a label of peer.go.
func TestNetworkLabels(t *testing.T) {
	peerLabels := []string{labelGroupSessionPart, labelGroupEntryPart, labelProofKey, labelEntryKey,
		labelDeliverSession, labelDeliverGroupKey, labelDeliverVaultKey, labelProofDialler,
		labelProofListener, labelExporter}
	if len(networkLabels) != 11 {
		t.Errorf("%d labels, want 11", len(networkLabels))
	}
	seen := make(map[string]bool)
	for _, l := range networkLabels {
		if seen[l] {
			t.Errorf("label %s is used twice", l)
		}
		seen[l] = true
		if slices.Contains(peerLabels, l) {
			t.Errorf("label %s is a label of peer.go", l)
		}
	}
}

// TestRelayOrderExample checks the first three regions of lists A and B, and the
// vectors of the order.
func TestRelayOrderExample(t *testing.T) {
	session := testSession(t)
	group := []uint16{10, 4, 25}
	listA := []uint16{1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25}
	listB := []uint16{1, 2, 4, 5, 7, 12, 15, 18, 21, 25}

	a, err := relayOrder(session, group, listA)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a[:3], []uint16{10, 4, 25}) {
		t.Errorf("first three of A are %v, want 10, 4, 25", a[:3])
	}
	b, err := relayOrder(session, group, listB)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b[:2], []uint16{4, 25}) {
		t.Errorf("first two of B are %v, want 4, 25", b[:2])
	}
	first := -1
	for _, r := range a[:3] {
		if slices.Contains(b[:3], r) {
			first = int(r)
			break
		}
	}
	if first != 4 {
		t.Errorf("the first shared region of the first three is %d, want 4", first)
	}

	vs := networkVectors(t)
	want, err := regionsOf("relay-order", vectorOf(t, vs, vecRelayOrder).output)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a, want) {
		t.Errorf("relayOrder of list A is %v, the vector is %v", a, want)
	}
	replacement, err := relayOrder(session, nil, []uint16{1, 2, 5, 7, 12, 15, 18, 25})
	if err != nil {
		t.Fatal(err)
	}
	wantReplacement, err := regionsOf("replacement-order", vectorOf(t, vs, vecReplacementOrder).output)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(replacement, wantReplacement) {
		t.Errorf("the replacement order is %v, the vector is %v", replacement, wantReplacement)
	}
}

// TestRelayOrderIgnoresListOrder checks that the order does not depend on the order of list.
func TestRelayOrderIgnoresListOrder(t *testing.T) {
	session := testSession(t)
	list := []uint16{1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25}
	reversed := slices.Clone(list)
	slices.Reverse(reversed)
	a, err := relayOrder(session, []uint16{10, 4, 21}, list)
	if err != nil {
		t.Fatal(err)
	}
	b, err := relayOrder(session, []uint16{10, 4, 21}, reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a, b) {
		t.Errorf("the order changes with the order of list: %v and %v", a, b)
	}
}

// TestRelayOrderSharesRegion checks that a list with region 10 and no 4 or 21
// shares a region among its first three with a list that holds none of the three.
func TestRelayOrderSharesRegion(t *testing.T) {
	session := testSession(t)
	group := []uint16{10, 4, 21}
	withTen := []uint16{10, 1, 2, 5, 7, 12, 15, 18, 25}
	without := []uint16{1, 2, 5, 7, 12, 15, 18, 25}
	a, err := relayOrder(session, group, withTen)
	if err != nil {
		t.Fatal(err)
	}
	b, err := relayOrder(session, group, without)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(a[:relaySlots], func(r uint16) bool { return slices.Contains(b[:relaySlots], r) }) {
		t.Errorf("the first three of %v and %v share no region", a[:relaySlots], b[:relaySlots])
	}
}

// TestRelayOrderRefusesInputs checks the refused inputs of relayOrder.
func TestRelayOrderRefusesInputs(t *testing.T) {
	session := testSession(t)
	cases := []struct {
		name  string
		group []uint16
		list  []uint16
	}{
		{"region 0 in the list", nil, []uint16{1, 0}},
		{"region 0 in the group", []uint16{0}, []uint16{1}},
		{"duplicate in the list", nil, []uint16{1, 1}},
		{"duplicate in the group", []uint16{10, 10}, []uint16{10}},
		{"four regions in the group", []uint16{10, 4, 21, 1}, []uint16{10, 4, 21, 1}},
	}
	for _, c := range cases {
		if _, err := relayOrder(session, c.group, c.list); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
	if _, err := relayOrder(session, []uint16{10, 4, 21}, []uint16{1, 2}); err != nil {
		t.Errorf("a group region that is not in the list is refused: %v", err)
	}
}

// TestRelayWaitBases checks the base of the wait after 1 to 11 refusals.
func TestRelayWaitBases(t *testing.T) {
	want := []uint32{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i, s := range want {
		got, err := relayWait(uint32(i+1), 0)
		if err != nil {
			t.Fatal(err)
		}
		if got != s*1000 {
			t.Errorf("after %d refusals the wait is %d ms, want %d", i+1, got, s*1000)
		}
	}
	vs := networkVectors(t)
	if got := vectorOf(t, vs, vecRelayWait).output; !bytes.Equal(got, binary.BigEndian.AppendUint32(nil, 281600)) {
		t.Errorf("relay-wait is %x, want the 281,600 ms of 9 refusals with the middle random value", got)
	}
}

// TestRelayWaitVariation checks that the variation only lengthens the wait, and
// stays below 120% of the base.
func TestRelayWaitVariation(t *testing.T) {
	for refusals := uint32(1); refusals <= 20; refusals++ {
		base, err := relayWait(refusals, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []uint16{0, 1, 0x8000, math.MaxUint16} {
			got, err := relayWait(refusals, r)
			if err != nil {
				t.Fatal(err)
			}
			if got < base {
				t.Errorf("after %d refusals with random %d the wait %d is below the base %d", refusals, r, got, base)
			}
			if uint64(got)*10 >= uint64(base)*12 {
				t.Errorf("after %d refusals with random %d the wait %d is 120%% or more of the base %d", refusals, r, got, base)
			}
		}
	}
}

// TestRelayWaitHour checks that with random 0, a refused attempt at time 0 and
// refusals after each wait, an hour has at most 20 attempts.
func TestRelayWaitHour(t *testing.T) {
	const hourMs = 3600 * 1000
	var now uint64
	refusals := uint32(0)
	attempts := 0
	for now < hourMs {
		attempts++
		refusals++
		wait, err := relayWait(refusals, 0)
		if err != nil {
			t.Fatal(err)
		}
		now += uint64(wait)
	}
	if attempts > 20 {
		t.Errorf("an hour has %d attempts, want at most 20", attempts)
	}
}

// TestRelayWaitLargeCount checks that a large count does not overflow.
func TestRelayWaitLargeCount(t *testing.T) {
	for _, n := range []uint32{17, math.MaxUint32 - 1, math.MaxUint32} {
		got, err := relayWait(n, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got != 300000 {
			t.Errorf("after %d refusals the wait is %d, want 300000", n, got)
		}
		top, err := relayWait(n, math.MaxUint16)
		if err != nil {
			t.Fatal(err)
		}
		if top < 300000 || top >= 360000 {
			t.Errorf("after %d refusals with the largest random value the wait is %d", n, top)
		}
	}
}

// TestRegionRankRefusesZero checks that region 0 has no rank.
func TestRegionRankRefusesZero(t *testing.T) {
	if _, err := regionRank(testSession(t), 0); err == nil {
		t.Error("region 0 has a rank")
	}
}

// TestNetworkRefusedInputs checks that every function refuses its invalid inputs.
func TestNetworkRefusedInputs(t *testing.T) {
	idA, idB := deviceIDs(t)
	session := testSession(t)
	netPub, err := x25519Public(pattern(0x80, x25519KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	disc := pattern(0x58, x25519KeyLen)
	short := pattern(0x10, 31)
	regions := regionBytes([]uint16{10, 4, 21})
	addresses, err := addressList()
	if err != nil {
		t.Fatal(err)
	}
	keyNumber := binary.BigEndian.AppendUint32(nil, 5)
	seq1 := binary.BigEndian.AppendUint64(nil, 1)
	seq0 := make([]byte, sequenceLength)
	key := pattern(0x01, symmetricKeyLen)
	nonce := pattern(0x02, exchangeNonceLen)
	record, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regions, addresses)
	if err != nil {
		t.Fatal(err)
	}
	seventeen := make([]byte, 17*addressLength)
	secret := pattern(0x20, joinSecretLength)
	salt := pattern(0x30, joinSaltLength)

	cases := []struct {
		name string
		run  func() error
	}{
		{"join code with a short region", func() error { _, err := joinCodeBytes(short[:1], secret); return err }},
		{"join code with a short secret", func() error { _, err := joinCodeBytes(binary16(1), short[:15]); return err }},
		{"join relay key of a short secret", func() error { _, err := joinRelayKey(short[:15]); return err }},
		{"join answer key of a short secret", func() error { _, err := joinDerive(short[:15], labelJoinAnswerKey); return err }},
		{"join local tag with a short salt", func() error { _, err := joinLocalTag(secret, short[:15]); return err }},
		{"join local tag with a short secret", func() error { _, err := joinLocalTag(short[:15], salt); return err }},
		{"X25519 public key of a short private key", func() error { _, err := x25519Public(short); return err }},
		{"tunnel address of a short network key", func() error { _, err := tunnelAddress(short, idA); return err }},
		{"tunnel address of a short device identifier", func() error { _, err := tunnelAddress(netPub, short); return err }},
		{"record with sequence 0", func() error {
			_, err := deviceRecord(idA, keyNumber, seq0, netPub, disc, regions, addresses)
			return err
		}},
		{"record with 17 addresses", func() error {
			_, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regions, seventeen)
			return err
		}},
		{"record with a partial address", func() error {
			_, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regions, addresses[:35])
			return err
		}},
		{"record with a short device identifier", func() error {
			_, err := deviceRecord(short, keyNumber, seq1, netPub, disc, regions, addresses)
			return err
		}},
		{"record with a gap in the regions", func() error {
			_, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regionBytes([]uint16{10, 0, 21}), addresses)
			return err
		}},
		{"record with a duplicate region", func() error {
			_, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regionBytes([]uint16{10, 4, 10}), addresses)
			return err
		}},
		{"record with a short region list", func() error {
			_, err := deviceRecord(idA, keyNumber, seq1, netPub, disc, regions[:5], addresses)
			return err
		}},
		{"signature of a short record", func() error { _, err := signRecord(pattern(0x10, seedLength), record[:100]); return err }},
		{"signature with a short seed", func() error { _, err := signRecord(short, record); return err }},
		{"signed payload with a short signature", func() error {
			_, err := signedRecordPayload(record, short, nil)
			return err
		}},
		{"exchange with a short key", func() error { _, err := exchangeMessage(kindRemoval, short, nonce, record); return err }},
		{"exchange with a short nonce", func() error { _, err := exchangeMessage(kindRemoval, key, short[:11], record); return err }},
		{"exchange with an empty payload", func() error { _, err := exchangeMessage(kindRemoval, key, nonce, nil); return err }},
		{"exchange with an unknown kind", func() error { _, err := exchangeMessage(0x09, key, nonce, record); return err }},
		{"contact relay key of a short session part", func() error { _, err := contactRelayKey(short, idA); return err }},
		{"contact relay key of a short device identifier", func() error { _, err := contactRelayKey(session, short); return err }},
		{"contact seal key of a short recipient", func() error { _, err := contactSealKey(session, short); return err }},
		{"local device tag with a short salt", func() error { _, err := localDeviceTag(session, short[:15], idB); return err }},
		{"relay order of a short session part", func() error {
			_, err := relayOrder(short, []uint16{10}, []uint16{10, 4})
			return err
		}},
		{"relay wait after 0 refusals", func() error { _, err := relayWait(0, 0); return err }},
		{"join code text of a version 2 code", func() error {
			raw := bytes.Clone(vectorOf(t, networkVectors(t), vecJoinCode).output)
			raw[0] = 2
			_, err := formatJoinCode(raw)
			return err
		}},
	}
	for _, c := range cases {
		if err := c.run(); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}
