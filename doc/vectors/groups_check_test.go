package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
)

// mustFrame builds a frame with peer.go and fails the test on error.
func mustFrame(t *testing.T, ft frameType, payload []byte) []byte {
	t.Helper()
	f, err := frame(ft, payload)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// expectRefusal fails the test unless err refuses with the given rule.
func expectRefusal(t *testing.T, err error, want refusal) {
	t.Helper()
	got, ok := refusalOf(err)
	if !ok {
		t.Fatalf("got %v, want refusal %s", err, want)
	}
	if got != want {
		t.Fatalf("got refusal %s, want %s", got, want)
	}
}

// TestDecoderReadsFields checks that the decoder reads every field type in order.
func TestDecoderReadsFields(t *testing.T) {
	in := []byte{7, 0, 9, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 11, 0, 2, 'h', 'i', 0, 1, 'x'}
	d := newDecoder(in)
	if v, err := d.u8(); err != nil || v != 7 {
		t.Fatalf("u8 = %d, %v", v, err)
	}
	if v, err := d.u16(); err != nil || v != 9 {
		t.Fatalf("u16 = %d, %v", v, err)
	}
	if v, err := d.u32(); err != nil || v != 5 {
		t.Fatalf("u32 = %d, %v", v, err)
	}
	if v, err := d.u64(); err != nil || v != 11 {
		t.Fatalf("u64 = %d, %v", v, err)
	}
	if s, err := d.text(2); err != nil || s != "hi" {
		t.Fatalf("text = %q, %v", s, err)
	}
	if n, err := d.count(1); err != nil || n != 1 {
		t.Fatalf("count = %d, %v", n, err)
	}
	if _, err := d.take(1); err != nil {
		t.Fatal(err)
	}
	if err := d.end(); err != nil {
		t.Fatalf("end after all bytes: %v", err)
	}
}

// TestDecoderRefusesShortInput checks that every read past the end refuses
// with MALFORMED_OBJECT and never panics.
func TestDecoderRefusesShortInput(t *testing.T) {
	d := newDecoder([]byte{1})
	if _, err := d.u16(); err == nil {
		t.Fatal("u16 on one byte succeeded")
	} else {
		expectRefusal(t, err, refusalMalformedObject)
	}
	if _, err := newDecoder(nil).u32(); err == nil {
		t.Fatal("u32 on no bytes succeeded")
	}
	if _, err := newDecoder(nil).u64(); err == nil {
		t.Fatal("u64 on no bytes succeeded")
	}
	if _, err := newDecoder(nil).u8(); err == nil {
		t.Fatal("u8 on no bytes succeeded")
	}
	if _, err := newDecoder([]byte{0, 5, 'a'}).text(10); err == nil {
		t.Fatal("text with a length past the end succeeded")
	}
	if _, err := newDecoder([]byte{0}).count(10); err == nil {
		t.Fatal("count with no elements succeeded")
	}
	if _, err := newDecoder([]byte{1, 2}).take(-1); err == nil {
		t.Fatal("take of a negative length succeeded")
	}
}

// TestDecoderLimits checks that a text or count over its limit is LIMIT_EXCEEDED
// and that bytes left after the last field are MALFORMED_OBJECT.
func TestDecoderLimits(t *testing.T) {
	_, err := newDecoder([]byte{0, 3, 'a', 'b', 'c'}).text(2)
	expectRefusal(t, err, refusalLimitExceeded)
	_, err = newDecoder([]byte{0, 2}).count(1)
	expectRefusal(t, err, refusalLimitExceeded)
	err = newDecoder([]byte{1}).end()
	expectRefusal(t, err, refusalMalformedObject)
	_, err = newDecoder([]byte{0, 1, 0xc3}).text(5)
	expectRefusal(t, err, refusalMalformedObject)
}

// TestSplitSignedSeparatesSignature checks that the signature is the last
// signatureLength bytes and that a shorter input is refused.
func TestSplitSignedSeparatesSignature(t *testing.T) {
	signed := append([]byte{1, 2, 3}, make([]byte, signatureLength)...)
	body, sig, err := splitSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, []byte{1, 2, 3}) || len(sig) != signatureLength {
		t.Fatalf("body %d bytes, signature %d bytes", len(body), len(sig))
	}
	_, _, err = splitSigned(make([]byte, signatureLength))
	expectRefusal(t, err, refusalMalformedObject)
}

// TestRefusalOfUnwraps checks that refusalOf finds a refusal under other errors
// and reports false for an error that is not a refusal.
func TestRefusalOfUnwraps(t *testing.T) {
	err := fmt.Errorf("object: %w", refuse(refusalBadSignature, "signature"))
	expectRefusal(t, err, refusalBadSignature)
	if _, ok := refusalOf(errors.New("plain")); ok {
		t.Error("a plain error was reported as a refusal")
	}
	if got := refuse(refusalWrongGroup, "group").Error(); got != "WRONG_GROUP: group" {
		t.Errorf("Error() = %q", got)
	}
}

// TestFrameOrderFollowsP24 checks that the first failing check of P-24 is the one reported.
func TestFrameOrderFollowsP24(t *testing.T) {
	allowed := map[frameType]bool{frameListDone: true}
	none := map[frameType]bool{}
	tooLong := append(mustFrame(t, frameListDone, nil), 0)
	tooLong[5] = 1
	tests := []struct {
		name    string
		in      []byte
		allowed map[frameType]bool
		want    refusal
	}{
		{"type before length", []byte{protocolVersion, 0x7f, 0, 0, 0, 1, 0}, allowed, refusalMalformedMessage},
		{"length before order", tooLong, none, refusalMessageTooLong},
		{"order before exact length", []byte{protocolVersion, byte(frameJoinProof), 0, 0, 0, 0}, none, refusalMessageOutOfOrder},
		{"header length mismatch", []byte{protocolVersion, byte(frameListDone), 0, 0, 0, 5}, allowed, refusalMalformedMessage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := checkGroupFrame(tc.in, tc.allowed)
			expectRefusal(t, err, tc.want)
		})
	}
	// The version comes before every other check.
	_, _, err := checkGroupFrame([]byte{9, 0x7f, 0, 0, 0, 1, 0}, none)
	if !errors.Is(err, errUnknownVersion) {
		t.Errorf("got %v, want UNKNOWN_VERSION", err)
	}
}

// TestFrameAcceptsEveryTypeAtItsLimits builds a frame of the smallest and the
// largest allowed payload of each type, and checks that both are accepted.
func TestFrameAcceptsEveryTypeAtItsLimits(t *testing.T) {
	for ft, rule := range frameRules {
		small, large := rule.exact, rule.exact
		if rule.exact < 0 {
			small, large = rule.min, rule.max
		}
		for _, n := range []int{small, large} {
			f := mustFrame(t, ft, make([]byte, n))
			got, payload, err := checkGroupFrame(f, map[frameType]bool{ft: true})
			if err != nil {
				t.Fatalf("%s with %d bytes: %v", groupFrameNames[ft], n, err)
			}
			if got != ft || len(payload) != n {
				t.Fatalf("%s: got type %#x and %d bytes", groupFrameNames[ft], byte(got), len(payload))
			}
		}
	}
}

// TestFrameRefusesOutsideItsLimits checks that one byte above the limit is
// MESSAGE_TOO_LONG and one byte below the minimum or exact length is MALFORMED_MESSAGE.
func TestFrameRefusesOutsideItsLimits(t *testing.T) {
	for ft, rule := range frameRules {
		allowed := map[frameType]bool{ft: true}
		over := rule.max + 1
		if rule.exact >= 0 {
			over = rule.exact + 1
		}
		_, _, err := checkGroupFrame(mustFrame(t, ft, make([]byte, over)), allowed)
		expectRefusal(t, err, refusalMessageTooLong)

		under := rule.exact - 1
		if rule.exact < 0 {
			under = rule.min - 1
		}
		if under < 0 {
			continue
		}
		_, _, err = checkGroupFrame(mustFrame(t, ft, make([]byte, under)), allowed)
		expectRefusal(t, err, refusalMalformedMessage)
	}
}

// TestFrameTableCoversEveryName checks that every frame name of the document has a length rule.
func TestFrameTableCoversEveryName(t *testing.T) {
	for ft := range groupFrameNames {
		if _, ok := frameRules[ft]; !ok {
			t.Errorf("frame %s has no length rule", groupFrameNames[ft])
		}
	}
	if len(frameRules) != len(groupFrameNames) {
		t.Errorf("%d length rules for %d frames", len(frameRules), len(groupFrameNames))
	}
}

// testWorld is a group that writes links, bases and key messages as the
// administrator does, so that a test can follow a device that was offline.
type testWorld struct {
	t            *testing.T
	s            *scenario
	devices      map[string]testDevice // by name: A, B, C, D, E
	links        [][]byte
	chain        chain
	base         base
	groupSeed    []byte
	recoverySeed []byte
	groupKeys    map[uint32][]byte
	vaultKeys    map[uint32][]byte
	messages     [][]byte
	secrets      byte
	removals     int
}

func (w *testWorld) must(b []byte, err error) []byte {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *testWorld) sign(seed []byte, label string, encode func() ([]byte, error)) []byte {
	w.t.Helper()
	return w.must(signObject(seed, label, w.must(encode())))
}

func (w *testWorld) appendLink(seed []byte, l link) {
	w.t.Helper()
	raw := w.sign(seed, labelSignLink, l.encode)
	next, err := checkLink(w.chain, raw)
	if err != nil {
		w.t.Fatal(err)
	}
	w.links = append(w.links, raw)
	w.chain = append(w.chain, next)
}

func (w *testWorld) signedBase() []byte {
	w.t.Helper()
	return w.sign(w.groupSeed, labelSignBase, w.base.encode)
}

func (w *testWorld) checkedBase(raw []byte) *signedBase {
	w.t.Helper()
	b, err := checkBase(w.chain, raw)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func newTestWorld(t *testing.T) *testWorld {
	t.Helper()
	s := mustScenario(t)
	w := &testWorld{
		t: t, s: s, devices: map[string]testDevice{"A": s.admin, "B": s.member, "C": s.further},
		groupSeed: s.groupSeed0, recoverySeed: s.recoverySeed0,
		groupKeys: map[uint32][]byte{1: s.groupKey1}, vaultKeys: map[uint32][]byte{1: s.vaultKey1},
	}
	for name, person := range map[string][]byte{"D": s.person2, "E": s.person1} {
		b := name[0]
		d, err := newTestDevice("Device "+name, person, pattern(b, seedLength), pattern(b+8, seedLength),
			pattern(b+16, seedLength), pattern(b+24, seedLength))
		if err != nil {
			t.Fatal(err)
		}
		w.devices[name] = d
	}
	w.appendLink(s.groupSeed0, s.create)
	w.base = s.base
	var entries []deviceEntry
	for _, d := range w.devices {
		entries = append(entries, d.entry())
	}
	w.base.Devices = sortedBy(entries, func(d deviceEntry) []byte { return d.Device })
	return w
}

// message seals a key for the recipient and signs it under the last link.
func (w *testWorld) message(kind uint8, number uint32, to testDevice) []byte {
	w.t.Helper()
	label, seed, plain := labelDeliverVaultKey, to.receiving2Seed, w.vaultKeys[number]
	vault := w.s.sharedVault
	switch kind {
	case keyKindSessionPart:
		label, seed, plain = labelDeliverSession, to.receiving1Seed, w.must(sessionPart(w.groupKeys[number]))
		vault = zeros(vaultLength)
	case keyKindGroupKey:
		label, plain = labelDeliverGroupKey, w.groupKeys[number]
		vault = zeros(vaultLength)
	}
	sealed := w.must(deliverKey(label, seed, w.s.mlkemRandom, w.s.x25519Ephemeral, to.id,
		binary.BigEndian.AppendUint32(nil, number), plain))
	m := keyMessage{
		Group: w.chain[0].digest, LinkDigest: w.chain.last().digest, Kind: kind, Vault: vault, KeyNumber: number,
		Recipient: to.id, SignerKind: signerKindGroup, SignerDevice: w.chain.last().AdminID, Sealed: sealed,
	}
	return w.sign(w.groupSeed, labelSignKey, m.encode)
}

// newKeys raises the key numbers and writes the new and the older keys for C (G-35).
func (w *testWorld) newKeys(number uint32) {
	w.t.Helper()
	to := w.devices["C"]
	vaultNumber := w.base.Vaults[0].KeyNumber + 1
	for n := range w.groupKeys {
		w.messages = append(w.messages, w.message(keyKindGroupKey, n, to))
	}
	for n := range w.vaultKeys {
		w.messages = append(w.messages, w.message(keyKindVaultKey, n, to))
	}
	// Each new key starts one byte higher than the one before.
	groupStart, vaultStart := byte(0x80), byte(0xa0)
	for range w.groupKeys {
		groupStart++
	}
	for range w.vaultKeys {
		vaultStart++
	}
	w.groupKeys[number] = pattern(groupStart, symmetricKeyLen)
	w.vaultKeys[vaultNumber] = pattern(vaultStart, symmetricKeyLen)
	w.base.KeyNumber = number
	w.base.KeyCheck = w.must(keyCheck(w.must(sessionPart(w.groupKeys[number]))))
	w.base.Vaults = slices.Clone(w.base.Vaults)
	w.base.Vaults[0].KeyNumber = vaultNumber
	w.messages = append(w.messages, w.message(keyKindSessionPart, number, to),
		w.message(keyKindGroupKey, number, to), w.message(keyKindVaultKey, vaultNumber, to))
}

func (w *testWorld) keyChange() {
	w.t.Helper()
	w.base.Version++
	w.newKeys(w.base.KeyNumber + 1)
}

// remove removes B, and at the second removal E.
func (w *testWorld) remove() {
	w.t.Helper()
	d := w.devices[[]string{"B", "E"}[w.removals]]
	w.removals++
	w.base.Devices = slices.DeleteFunc(slices.Clone(w.base.Devices), func(e deviceEntry) bool { return bytes.Equal(e.Device, d.id) })
	w.base.Removed = sortedBy(append(slices.Clone(w.base.Removed),
		removedDevice{Device: d.id, Person: d.person, RecordKey: d.record, LastRecord: 7}),
		func(r removedDevice) []byte { return r.Device })
	w.keyChange()
}

// nextLink prepares a link with a new group signing key.
func (w *testWorld) nextLink(kind uint8, admin []byte) link {
	w.t.Helper()
	w.secrets++
	w.groupSeed = pattern(0x30+w.secrets, seedLength)
	l := w.chain.last().link
	l.Kind, l.GroupID, l.PrevDigest, l.Serial = kind, w.chain[0].digest, w.chain.last().digest, l.Serial+1
	l.LastKeyNumber, l.AdminID = w.base.KeyNumber, admin
	l.GroupSigningPublic = w.must(transportPublicKey(w.groupSeed))
	return l
}

// handover moves the role and writes the keys of obligation 7 (G-34).
func (w *testWorld) handover() {
	w.t.Helper()
	admin := w.devices["D"].id
	if bytes.Equal(w.chain.last().AdminID, admin) {
		admin = w.devices["A"].id
	}
	signerSeed := w.groupSeed
	w.appendLink(signerSeed, w.nextLink(linkKindHandover, admin))
	w.base.LinkDigest = w.chain.last().digest
	w.base.Version++
	to, n := w.devices["C"], w.base.KeyNumber
	w.messages = append(w.messages, w.message(keyKindSessionPart, n, to), w.message(keyKindGroupKey, n, to))
}

// recover writes a recovery link with a new kit, and new keys.
func (w *testWorld) recover() {
	w.t.Helper()
	l := w.nextLink(linkKindRecovery, w.chain.last().AdminID)
	l.RecoveryNumber++
	secret := pattern(0x50+w.secrets, recoverySecretLength)
	signing := w.must(recoverySigningSeed(secret))
	l.RecoverySigningPublic = w.must(transportPublicKey(signing))
	l.RecoveryReceivingPublic = w.must(hpkePublicKey(w.must(recoveryReceivingSeed(secret))))
	w.appendLink(w.recoverySeed, l)
	w.recoverySeed = signing
	w.base.LinkDigest = w.chain.last().digest
	w.base.Version++
	number, err := recoveryKeyNumber(w.base.KeyNumber, w.chain.last().digest)
	if err != nil {
		w.t.Fatal(err)
	}
	w.newKeys(number)
}

func (w *testWorld) confirmation(name string, b *signedBase) *confirmation {
	w.t.Helper()
	d := w.devices[name]
	c := confirmation{
		Group: w.chain[0].digest, Device: d.id, LinkDigest: w.chain.last().digest,
		BaseVersion: b.Version, BaseDigest: b.digest, KeyNumber: b.KeyNumber,
	}
	got, err := checkConfirmation(w.chain, b.Devices, w.sign(d.transportSeed, labelSignConfirmation, c.encode))
	if err != nil {
		w.t.Fatal(err)
	}
	return got
}

// checkOfflineDevice gives C everything that the holders keep, and checks that C
// gets the chain, the base, the current keys and only read-only older keys.
func (w *testWorld) checkOfflineDevice(heldCheck, newBase []byte) []*signedKeyMessage {
	t := w.t
	t.Helper()
	state := newGroupState()
	state.receiveChain(w.links...)
	state.receiveBase(newBase)
	got, b := state.inForce()
	if b == nil || len(got) != len(w.chain) || !bytes.Equal(got.last().digest, w.chain.last().digest) {
		t.Fatal("C does not reach the chain and base in force")
	}
	me := w.devices["C"]
	var current []*signedKeyMessage
	vaultSeen := false
	for _, raw := range w.messages {
		m, readOnly, err := checkKeyMessage(got, b, b.Devices, me.id, raw)
		if rule, refused := refusalOf(err); refused {
			k, err := decodeKeyMessage(raw[:len(raw)-signatureLength])
			if err != nil {
				t.Fatal(err)
			}
			oldPart := rule == refusalWrongKeyNumber && k.Kind == keyKindSessionPart && k.KeyNumber < b.KeyNumber
			if rule != refusalStaleLink && !oldPart {
				t.Fatalf("kind %d number %d refused with %s", k.Kind, k.KeyNumber, rule)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		seed := me.receiving2Seed
		if m.Kind == keyKindSessionPart {
			seed = me.receiving1Seed
		}
		key, err := openKeyMessage(seed, m)
		if err != nil {
			t.Fatal(err)
		}
		number := b.KeyNumber
		if m.Kind == keyKindVaultKey {
			number = b.Vaults[0].KeyNumber
		}
		if readOnly != (m.KeyNumber < number) {
			t.Fatalf("kind %d number %d: read-only is %v", m.Kind, m.KeyNumber, readOnly)
		}
		if readOnly {
			continue
		}
		switch m.Kind {
		case keyKindSessionPart:
			err = checkSessionPart(key, b.KeyCheck)
		case keyKindGroupKey:
			err = checkGroupKey(key, w.must(sessionPart(w.groupKeys[b.KeyNumber])))
		default:
			vaultSeen = true
		}
		if err != nil {
			t.Fatal(err)
		}
		current = append(current, m)
	}
	if err := keysComplete(b, heldCheck, current); err != nil {
		t.Fatal(err)
	}
	if b.Vaults[0].KeyNumber > 1 && !vaultSeen {
		t.Fatal("C has no current vault key")
	}
	var confirmations []*confirmation
	for name, d := range w.devices {
		if name != "C" && findDevice(b.Devices, d.id) != nil {
			confirmations = append(confirmations, w.confirmation(name, b))
		}
	}
	if allConfirmed(b.Devices, confirmations, got.last().digest, b.KeyNumber) {
		t.Fatal("all confirmed before C did")
	}
	confirmations = append(confirmations, w.confirmation("C", b))
	if !allConfirmed(b.Devices, confirmations, got.last().digest, b.KeyNumber) {
		t.Fatal("not all confirmed after C did")
	}
	return current
}

// TestOfflineTwoChanges follows C, offline during each ordered pair of key
// change, removal, handover and recovery (G-39).
func TestOfflineTwoChanges(t *testing.T) {
	changes := []struct {
		name string
		do   func(*testWorld)
	}{
		{"key change", (*testWorld).keyChange},
		{"removal", (*testWorld).remove},
		{"handover", (*testWorld).handover},
		{"recovery", (*testWorld).recover},
	}
	for _, first := range changes {
		for _, second := range changes {
			t.Run(first.name+" then "+second.name, func(t *testing.T) {
				w := newTestWorld(t)
				heldCheck := w.base.KeyCheck
				first.do(w)
				second.do(w)
				// A personal vault key of another device of C's person stays valid.
				own, to := w.devices["D"], w.devices["C"]
				personal := keyMessage{
					Group: w.chain[0].digest, LinkDigest: w.chain[0].digest, Kind: keyKindVaultKey, Vault: w.s.personalVault,
					KeyNumber: 1, Recipient: to.id, SignerKind: signerKindDevice, SignerDevice: own.id,
					Sealed: zeros(sealedKeyLength),
				}
				b := w.checkedBase(w.signedBase())
				_, readOnly, err := checkKeyMessage(w.chain, b, b.Devices, to.id, w.sign(own.recordSeed, labelSignKey, personal.encode))
				if err != nil || readOnly {
					t.Fatalf("personal vault key: read-only %v, %v", readOnly, err)
				}
				w.checkOfflineDevice(heldCheck, w.signedBase())
			})
		}
	}
}

// TestOfflineRemovalThenHandover checks which key messages survive the new link.
func TestOfflineRemovalThenHandover(t *testing.T) {
	w := newTestWorld(t)
	heldCheck := w.base.KeyCheck
	w.remove()
	oldBase := w.checkedBase(w.signedBase())
	old := slices.Clone(w.messages)
	before := w.confirmation("C", oldBase)
	w.handover()
	raw := w.signedBase()
	b := w.checkedBase(raw)
	var survivors []*signedKeyMessage
	for _, m := range old {
		got, readOnly, err := checkKeyMessage(w.chain, b, b.Devices, w.devices["C"].id, m)
		if rule, refused := refusalOf(err); refused {
			// The session part of the first key number is no longer current.
			if rule != refusalStaleLink && rule != refusalWrongKeyNumber {
				t.Fatalf("refused with %s", rule)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if readOnly {
			continue
		}
		if got.Kind != keyKindVaultKey {
			t.Fatal("a current group key or session part survived the new link")
		}
		survivors = append(survivors, got)
	}
	if len(survivors) != 1 {
		t.Fatalf("%d current vault key messages survive, want 1", len(survivors))
	}
	expectRefusal(t, keysComplete(b, heldCheck, survivors), refusalKeysMissing)

	for _, m := range w.checkOfflineDevice(heldCheck, raw) {
		if mayDropKeyMessage(w.chain, m, b, nil) || mayDropKeyMessage(w.chain, m, b, before) {
			t.Fatal("a message may be dropped before C confirmed its base")
		}
		if !mayDropKeyMessage(w.chain, m, b, w.confirmation("C", b)) {
			t.Fatal("a message may not be dropped after C confirmed its base")
		}
	}
}

// TestKeyMessageChoice checks the order of G-33 and the drop rule of G-37.
func TestKeyMessageChoice(t *testing.T) {
	w := newTestWorld(t)
	w.handover()
	msg := func(kind uint8, at int, d byte) *signedKeyMessage {
		return &signedKeyMessage{keyMessage: keyMessage{SignerKind: kind, LinkDigest: w.chain[at].digest}, digest: []byte{d}}
	}
	for _, tc := range [][2]*signedKeyMessage{
		{msg(signerKindGroup, 0, 9), msg(signerKindDevice, 1, 1)},
		{msg(signerKindGroup, 1, 9), msg(signerKindGroup, 0, 1)},
		{msg(signerKindGroup, 1, 1), msg(signerKindGroup, 1, 9)},
	} {
		if !betterKeyMessage(w.chain, tc[0], tc[1]) || betterKeyMessage(w.chain, tc[1], tc[0]) {
			t.Error("wrong preference")
		}
	}
	// A lower version under a later link is later, and a losing link never counts.
	m := msg(signerKindGroup, 0, 1)
	cameWith := &signedBase{base: base{LinkDigest: w.chain[0].digest, Version: 5}}
	drop := func(m *signedKeyMessage, digest []byte, version uint64) bool {
		return mayDropKeyMessage(w.chain, m, cameWith, &confirmation{LinkDigest: digest, BaseVersion: version})
	}
	if drop(m, w.chain[0].digest, 4) || !drop(m, w.chain[0].digest, 5) || !drop(m, w.chain[1].digest, 1) ||
		drop(m, pattern(1, identifierLength), 9) || drop(msg(signerKindDevice, 0, 1), w.chain[1].digest, 9) {
		t.Error("wrong drop decision")
	}
}

// TestValidObjectsAccepted checks that the checker accepts the valid objects,
// and a kit replacement that keeps the group signing key (G-04).
func TestValidObjectsAccepted(t *testing.T) {
	w := newTestWorld(t)
	s := w.s
	create := w.links[0]
	replaced := s.recovery
	replaced.GroupSigningPublic = s.create.GroupSigningPublic
	for _, second := range [][]byte{
		w.sign(s.groupSeed0, labelSignLink, s.handover.encode),
		w.sign(s.recoverySeed0, labelSignLink, s.recovery.encode),
		w.sign(s.recoverySeed0, labelSignLink, replaced.encode),
	} {
		if _, err := checkChain([][]byte{create, second}); err != nil {
			t.Fatal(err)
		}
	}
	c := w.chain
	for _, b := range []base{s.base, s.baseRemoval, s.baseVaultAccess} {
		w.checkedBase(w.sign(s.groupSeed0, labelSignBase, b.encode))
	}
	b := w.checkedBase(w.sign(s.groupSeed0, labelSignBase, s.base.encode))
	a, err := parseAddition(w.sign(s.member.recordSeed, labelSignAddition, s.addition.encode))
	if err != nil {
		t.Fatal(err)
	}
	devices, results := evaluate(b, []*signedAddition{a})
	if len(devices) != 3 || len(results) != 0 {
		t.Fatalf("%d devices, results %v", len(devices), results)
	}
	update := w.sign(s.admin.transportSeed, labelSignUpdate, s.update.encode)
	held, err := checkUpdate(devices, nil, update)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkUpdate(devices, held, update); err != nil {
		t.Fatalf("the held update again: %v", err)
	}
	conf := w.sign(s.member.transportSeed, labelSignConfirmation, s.confirmation.encode)
	if _, err := checkConfirmation(c, devices, conf); err != nil {
		t.Fatal(err)
	}
	for _, m := range []keyMessage{s.keyPart, s.keyGroup, s.keyVault} {
		got, readOnly, err := checkKeyMessage(c, b, devices, s.member.id, w.sign(s.groupSeed0, labelSignKey, m.encode))
		if err != nil || readOnly {
			t.Fatal(readOnly, err)
		}
		seed := s.member.receiving2Seed
		if got.Kind == keyKindSessionPart {
			seed = s.member.receiving1Seed
		}
		if _, err := openKeyMessage(seed, got); err != nil {
			t.Fatal(err)
		}
	}
	payload := w.must(removalNoticePayload(w.sign(s.groupSeed0, labelSignRemoval, s.removal.encode), nil))
	if err := checkRemovalNotice(c, s.member.id, payload); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, checkRemovalNotice(c, s.further.id, payload), refusalWrongRecipient)
	accept := w.sign(s.member.transportSeed, labelSignHandoverAccept, s.accept.encode)
	if _, err := checkHandoverAccept(c, devices, accept); err != nil {
		t.Fatal(err)
	}
	if err := checkHandoverOffer(c, s.admin.id); err != nil {
		t.Fatal(err)
	}
}

// TestChangedByteIsRefused changes one byte at a time of signed objects, in the
// body and in the signature, and expects a refusal each time.
func TestChangedByteIsRefused(t *testing.T) {
	w := newTestWorld(t)
	s := w.s
	link := w.sign(s.groupSeed0, labelSignLink, s.handover.encode)
	conf := w.sign(s.member.transportSeed, labelSignConfirmation, s.confirmation.encode)
	message := w.sign(s.groupSeed0, labelSignKey, s.keyPart.encode)
	newBase := w.signedBase()
	b := w.checkedBase(newBase)
	objects := map[string]struct {
		raw   []byte
		check func([]byte) error
	}{
		"link": {link, func(raw []byte) error { _, err := checkLink(w.chain, raw); return err }},
		"base": {newBase, func(raw []byte) error { _, err := checkBase(w.chain, raw); return err }},
		"confirmation": {conf, func(raw []byte) error {
			_, err := checkConfirmation(w.chain, b.Devices, raw)
			return err
		}},
		"key message": {message, func(raw []byte) error {
			_, _, err := checkKeyMessage(w.chain, b, b.Devices, s.member.id, raw)
			return err
		}},
	}
	for name, o := range objects {
		if err := o.check(o.raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body := len(o.raw) - signatureLength
		for _, pos := range append(flipPositions(body), body, len(o.raw)-1) {
			changed := bytes.Clone(o.raw)
			changed[pos] ^= flipMask
			rule, refused := refusalOf(o.check(changed))
			if !refused || (pos >= body && rule != refusalBadSignature) {
				t.Errorf("%s, byte %d: refused %v with %q", name, pos, refused, rule)
			}
		}
	}
}

// permutations returns every order of the numbers below n.
func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{{}}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for at := range n {
			out = append(out, slices.Insert(slices.Clone(p), at, n-1))
		}
	}
	return out
}

// TestAdditionsAnyOrder checks that evaluation does not depend on arrival (G-13).
func TestAdditionsAnyOrder(t *testing.T) {
	w := newTestWorld(t)
	s := w.s
	w.base = s.base
	b := w.checkedBase(w.signedBase())
	add := func(signer testDevice, entry deviceEntry) *signedAddition {
		a := addition{Group: w.chain[0].digest, Signer: signer.id, Entry: entry}
		out, err := parseAddition(w.sign(signer.recordSeed, labelSignAddition, a.encode))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	renamed := s.further.entry()
	renamed.Name = "Other name"
	all := []*signedAddition{
		add(s.member, s.further.entry()), add(s.member, renamed), add(s.member, w.devices["E"].entry()),
		add(s.outsider, w.devices["D"].entry()), add(s.member, s.admin.entry()), add(s.member, w.devices["D"].entry()),
	}
	devices, results := evaluate(b, all)
	if len(devices) != 4 || len(results) != 3 {
		t.Fatalf("%d devices, results %v", len(devices), results)
	}
	for _, p := range permutations(len(all)) {
		shuffled := make([]*signedAddition, len(all))
		for i, k := range p {
			shuffled[i] = all[k]
		}
		d, r := evaluate(b, shuffled)
		if !reflect.DeepEqual(d, devices) || !maps.Equal(r, results) {
			t.Fatalf("order %v gives another result", p)
		}
	}
}

// TestRemovedDeviceCannotAdd checks that 20 additions of a removed device have
// no effect (G-14).
func TestRemovedDeviceCannotAdd(t *testing.T) {
	w := newTestWorld(t)
	w.remove()
	b := w.checkedBase(w.signedBase())
	removed := w.devices["B"]
	var all []*signedAddition
	for i := range 20 {
		entry := w.s.outsider.entry()
		entry.Person, entry.Name = w.s.person2, fmt.Sprintf("New %d", i)
		if i == 0 {
			// A changed entry for a device that the base holds.
			entry = w.devices["C"].entry()
			entry.Receiving1 = removed.receiving1
		}
		a := addition{Group: w.chain[0].digest, Signer: removed.id, Entry: entry}
		parsed, err := parseAddition(w.sign(removed.recordSeed, labelSignAddition, a.encode))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, parsed)
	}
	devices, results := evaluate(b, all)
	if !reflect.DeepEqual(devices, b.Devices) || len(results) != 19 {
		t.Fatalf("%d devices, %d refusals", len(devices), len(results))
	}
	for _, rule := range results {
		if rule != refusalAdditionByRemoved {
			t.Fatalf("got %s", rule)
		}
	}
}

// TestAdditionLimit checks that a device above the 64th is ignored.
func TestAdditionLimit(t *testing.T) {
	w := newTestWorld(t)
	b := w.checkedBase(w.signedBase())
	for len(b.Devices) < maxDevices {
		b.Devices = append(b.Devices, deviceEntry{Device: binary.BigEndian.AppendUint64(nil, uint64(len(b.Devices)))})
	}
	signer := w.devices["B"]
	a := addition{Group: w.chain[0].digest, Signer: signer.id, Entry: w.s.outsider.entry()}
	a.Entry.Person = signer.person
	parsed, err := parseAddition(w.sign(signer.recordSeed, labelSignAddition, a.encode))
	if err != nil {
		t.Fatal(err)
	}
	devices, results := evaluate(b, []*signedAddition{parsed})
	if len(devices) != maxDevices || len(results) != 1 {
		t.Fatalf("%d devices, results %v", len(devices), results)
	}
}

// competingWorlds returns groups that start from one create link and differ later.
func competingWorlds(t *testing.T) []*testWorld {
	t.Helper()
	fork := func(secrets byte, steps ...func(*testWorld)) *testWorld {
		w := newTestWorld(t)
		w.secrets = secrets
		for _, step := range steps {
			step(w)
		}
		return w
	}
	h, r := (*testWorld).handover, (*testWorld).recover
	return []*testWorld{
		fork(0), fork(0, h), fork(10, h), fork(0, h, h), fork(20, r), fork(30, r), fork(20, r, h), fork(40, r, r),
	}
}

// TestChainChoice checks that order rule 1 is a total order.
func TestChainChoice(t *testing.T) {
	worlds := competingWorlds(t)
	same := func(a, b chain) bool { return isPrefix(a, b) && isPrefix(b, a) }
	better := func(a, b chain) chain {
		winner, _ := chooseChain(a, b)
		if other, _ := chooseChain(b, a); !same(winner, other) {
			t.Fatal("the choice depends on the argument order")
		}
		return winner
	}
	for _, x := range worlds {
		for _, y := range worlds {
			for _, z := range worlds {
				if !same(better(better(x.chain, y.chain), z.chain), better(x.chain, better(y.chain, z.chain))) {
					t.Fatal("the choice depends on the grouping")
				}
			}
		}
	}
	if _, reported := chooseChain(worlds[0].chain, worlds[1].chain); reported {
		t.Error("an older state of the chain was reported as rejected")
	}
}

// TestCompetingRecoveriesConverge checks G-09 and G-10 with every arrival order.
func TestCompetingRecoveriesConverge(t *testing.T) {
	worlds := competingWorlds(t)
	for _, set := range [][]*testWorld{{worlds[4], worlds[5], worlds[1]}, {worlds[4], worlds[5], worlds[7]}} {
		var objects []func(*groupState)
		for _, w := range set[:2] {
			links, raw := w.links, w.signedBase()
			objects = append(objects,
				func(s *groupState) { s.receiveChain(links...) },
				func(s *groupState) { s.receiveBase(raw) })
		}
		links, raw := set[2].links, set[2].signedBase()
		objects = append(objects, func(s *groupState) { s.receiveChain(links...); s.receiveBase(raw) })
		var want []byte
		for _, p := range permutations(len(objects)) {
			state := newGroupState()
			for _, i := range p {
				objects[i](state)
			}
			c, b := state.inForce()
			if b == nil {
				t.Fatal("no base in force")
			}
			if want == nil {
				want = c.last().digest
			}
			if !bytes.Equal(want, c.last().digest) {
				t.Fatalf("order %v ends on another chain", p)
			}
		}
	}
}

// TestChainWithoutBase checks that a link is not applied without its base.
func TestChainWithoutBase(t *testing.T) {
	w := newTestWorld(t)
	state := newGroupState()
	state.receiveChain(w.links...)
	state.receiveBase(w.signedBase())
	w.handover()
	state.receiveChain(w.links...)
	state.receiveAddition([]byte("kept"))
	state.receiveConfirmation([]byte("kept"))
	if c, _ := state.inForce(); len(c) != 1 {
		t.Fatalf("a chain of %d links is in force without its base", len(c))
	}
}

// TestBaseChoice checks order rule 3 in both arrival orders.
func TestBaseChoice(t *testing.T) {
	low := &signedBase{base: base{Version: 2}, digest: []byte{1}}
	high := &signedBase{base: base{Version: 2}, digest: []byte{2}}
	newer := &signedBase{base: base{Version: 3}, digest: []byte{3}}
	got, err := chooseBase(low, high)
	expectRefusal(t, err, refusalSameVersionLost)
	if got != low {
		t.Error("the higher digest won")
	}
	if got, err := chooseBase(high, low); err != nil || got != low {
		t.Error("the lower digest lost", err)
	}
	if got, err := chooseBase(low, newer); err != nil || got != newer {
		t.Error("the higher version lost", err)
	}
	_, err = chooseBase(newer, low)
	expectRefusal(t, err, refusalOlderVersion)
}

// TestRecordCutoff checks G-18 with a resume number and two cut-offs.
func TestRecordCutoff(t *testing.T) {
	vault, device := []byte("vault"), []byte("device")
	b := &signedBase{base: base{Cutoffs: []vaultCutoff{
		{Vault: vault, Device: device, LastRecord: 5, Resume: 9},
		{Vault: vault, Device: device, LastRecord: 12},
	}}}
	for number, allowed := range map[uint64]bool{5: true, 6: false, 8: false, 9: true, 12: true, 13: false} {
		if err := recordAllowed(b, vault, device, number); (err == nil) != allowed {
			t.Errorf("record %d: %v", number, err)
		}
	}
	if err := recordAllowed(b, []byte("another"), device, 100); err != nil {
		t.Error(err)
	}
}

// TestRemovalNotice checks notices with links that the removed device lacks (G-19).
func TestRemovalNotice(t *testing.T) {
	w := newTestWorld(t)
	held := slices.Clone(w.chain)
	w.handover()
	w.handover()
	removed := w.devices["B"]
	notice := removalNotice{
		Group: w.chain[0].digest, LinkDigest: w.chain.last().digest, BaseVersion: 9, Device: removed.id, LastRecord: 1,
	}
	signed := w.sign(w.groupSeed, labelSignRemoval, notice.encode)
	check := func(held chain, links [][]byte) error {
		return checkRemovalNotice(held, removed.id, w.must(removalNoticePayload(signed, links)))
	}
	if err := check(held, w.links[1:]); err != nil {
		t.Fatal(err)
	}
	if err := check(w.chain, w.links[1:2]); err != nil {
		t.Fatalf("older links that the device holds: %v", err)
	}
	expectRefusal(t, check(held, w.links[2:]), refusalBrokenChain)
	// A device on a winning recovery refuses the notice of the losing chain.
	other := newTestWorld(t)
	other.recover()
	expectRefusal(t, check(other.chain, w.links[1:]), refusalLostFork)
}

// TestHandoverHoldBack checks who may offer and who holds back (G-41, G-50).
func TestHandoverHoldBack(t *testing.T) {
	w := newTestWorld(t)
	admin, target := w.devices["A"].id, w.devices["B"].id
	state := zeros(listStateLength)
	copy(state[8:], w.chain.last().digest)
	differs := zeros(listStateLength)
	if !mayOffer(state, state, w.chain, admin, true) || mayOffer(state, differs, w.chain, admin, true) ||
		mayOffer(state, state, w.chain, admin, false) || mayOffer(state, state, w.chain, target, true) {
		t.Error("wrong offer decision")
	}
	if !mustHoldBack(state, state, w.chain, target, admin, false, false) {
		t.Error("the target does not hold back")
	}
	if mustHoldBack(state, state, w.chain, admin, target, false, false) ||
		mustHoldBack(state, differs, w.chain, target, admin, false, false) ||
		mustHoldBack(nil, nil, w.chain, target, admin, false, false) ||
		mustHoldBack(state, state, w.chain, target, admin, true, false) ||
		mustHoldBack(state, state, w.chain, target, admin, false, true) {
		t.Error("a device holds back without cause")
	}
}

// TestRecoverySession checks the cases (a) to (c) of G-46.
func TestRecoverySession(t *testing.T) {
	w := newTestWorld(t)
	old := slices.Clone(w.chain)
	w.recover()
	admin, stranger := w.chain.last().AdminID, w.devices["B"].id
	tests := []struct {
		held, dialler   chain
		id              []byte
		listed, removed bool
		want            recoveryAction
	}{
		{old, w.chain, stranger, true, false, recoveryReceiveList},
		{old, w.chain, stranger, false, true, recoveryReceiveList},
		{old, w.chain, admin, false, false, recoveryReceiveList},
		{old, w.chain, stranger, false, false, recoveryClose},
		{w.chain, old, stranger, false, true, recoverySendNotice},
		{w.chain, old, stranger, true, false, recoverySendList},
		{w.chain, w.chain, stranger, true, false, recoverySendList},
		{w.chain, old, stranger, false, false, recoverySendLinks},
		{w.chain, w.chain, stranger, false, false, recoveryClose},
	}
	for i, tc := range tests {
		if got := recoveryAnswer(tc.held, tc.dialler, tc.id, tc.listed, tc.removed); got != tc.want {
			t.Errorf("case %d: got %d, want %d", i, got, tc.want)
		}
	}
}

// TestInvitationLimits checks the bounds of G-55.
func TestInvitationLimits(t *testing.T) {
	if err := checkInvitation(1000, 1000+599_999, 4, 0, 0); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, checkInvitation(1000, 1000+600_000, 0, 0, 0), refusalInvitationExpired)
	expectRefusal(t, checkInvitation(1000, 1001, 5, 0, 0), refusalTooManyAttempts)
}

// TestAssembler checks the order of parts and the limits of section 11.
func TestAssembler(t *testing.T) {
	part := func(kind uint8, total, offset uint32, chunk string) []byte {
		out := binary.BigEndian.AppendUint32([]byte{kind}, total)
		return append(binary.BigEndian.AppendUint32(out, offset), chunk...)
	}
	var a assembler
	if got, err := a.add(part(kindBase, 4, 0, "ab")); err != nil || got != nil {
		t.Fatal(got, err)
	}
	for _, bad := range [][]byte{
		part(kindBase, 4, 3, "c"), part(kindLink, 4, 2, "c"), part(kindBase, 4, 2, "cde"), nil, part(99, 1, 0, "a"),
	} {
		_, err := a.add(bad)
		expectRefusal(t, err, refusalMalformedMessage)
	}
	if got, err := a.add(part(kindBase, 4, 2, "cd")); err != nil || string(got) != "abcd" {
		t.Fatal(got, err)
	}
	_, err := a.add(part(kindBase, maxBaseSigned+1, 0, "a"))
	expectRefusal(t, err, refusalLimitExceeded)
	a.reserved = maxSessionBytes
	_, err = a.add(part(kindBase, 4, 0, "a"))
	expectRefusal(t, err, refusalLimitExceeded)
}

// TestCheckerRefusesTruncatedBodies cuts each body short and checks that every
// decoder refuses it without a panic.
func TestCheckerRefusesTruncatedBodies(t *testing.T) {
	w := newTestWorld(t)
	w.remove()
	s := w.s
	w.base.Cutoffs = s.baseVaultAccess.Cutoffs
	check := func(encode func() ([]byte, error), decode func([]byte) error) {
		body := w.must(encode())
		if err := decode(body); err != nil {
			t.Fatal(err)
		}
		for n := 0; n < len(body); n += max(1, len(body)/97) {
			if err := decode(body[:n]); err == nil {
				t.Fatalf("a body cut to %d of %d bytes was accepted", n, len(body))
			}
		}
		if err := decode(append(body, 0)); err == nil {
			t.Fatal("a trailing byte was accepted")
		}
	}
	check(s.create.encode, func(b []byte) error { _, err := decodeLink(b); return err })
	check(w.base.encode, func(b []byte) error { _, err := decodeBase(b); return err })
	check(s.addition.encode, func(b []byte) error { _, err := decodeAddition(b); return err })
	check(s.update.encode, func(b []byte) error { _, err := decodeUpdate(b); return err })
	check(s.confirmation.encode, func(b []byte) error { _, err := decodeConfirmation(b); return err })
	check(s.keyPart.encode, func(b []byte) error { _, err := decodeKeyMessage(b); return err })
	check(s.removal.encode, func(b []byte) error { _, err := decodeRemovalNotice(b); return err })
	check(s.leave.encode, func(b []byte) error { _, err := decodeLeaveNotice(b); return err })
	check(s.accept.encode, func(b []byte) error { _, err := decodeHandoverAccept(b); return err })
}
