package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// checkedUint32 returns v as uint32 and fails the test when v does not fit.
func checkedUint32(t *testing.T, v uint64) uint32 {
	t.Helper()
	if v > math.MaxUint32 {
		t.Fatalf("%d does not fit uint32", v)
		return 0
	}
	return uint32(v)
}

// checkedUint16 returns v as uint16 and fails the test when v does not fit.
func checkedUint16(t *testing.T, v int) uint16 {
	t.Helper()
	if v < 0 || v > math.MaxUint16 {
		t.Fatalf("%d does not fit uint16", v)
		return 0
	}
	return uint16(v)
}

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
		{"header length over the limit", []byte{protocolVersion, byte(frameListDone), 0, 0, 0, 5}, allowed, refusalMessageTooLong},
		{"header length mismatch", []byte{protocolVersion, byte(frameJoinDecision), 0, 0, 0, 1},
			map[frameType]bool{frameJoinDecision: true}, refusalMalformedMessage},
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
	// kits holds the signing seed of the recovery kit of each recovery link, by serial.
	kits      map[uint32][]byte
	groupKeys map[uint32][]byte
	vaultKeys map[uint32][]byte
	messages  [][]byte
	secrets   byte
	removals  int
}

func (w *testWorld) must(b []byte, err error) []byte {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

// made remembers signatures, sealed keys and public keys that a testWorld made.
// All of them depend on their inputs alone, so the memo changes no result. It
// keeps repeated runs under the race detector short.
var made sync.Map

// once returns a copy of the bytes that build returned for the same inputs.
func (w *testWorld) once(build func() ([]byte, error), inputs ...[]byte) []byte {
	w.t.Helper()
	h := sha256.New()
	for _, in := range inputs {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(in))))
		h.Write(in)
	}
	key := string(h.Sum(nil))
	if out, ok := made.Load(key); ok {
		if b, ok := out.([]byte); ok {
			return bytes.Clone(b)
		}
	}
	out := w.must(build())
	made.Store(key, bytes.Clone(out))
	return out
}

func (w *testWorld) sign(seed []byte, label string, encode func() ([]byte, error)) []byte {
	w.t.Helper()
	body := w.must(encode())
	return w.once(func() ([]byte, error) { return signObject(seed, label, body) }, []byte("sign"), seed, []byte(label), body)
}

func (w *testWorld) signingPublic(seed []byte) []byte {
	w.t.Helper()
	return w.once(func() ([]byte, error) { return transportPublicKey(seed) }, []byte("signing key"), seed)
}

// extraDevices returns the devices D and E, which the scenario does not have.
var extraDevices = sync.OnceValues(func() (map[string]testDevice, error) {
	s, err := scenarioOnce()
	if err != nil {
		return nil, err
	}
	devices := map[string]testDevice{}
	for name, person := range map[string][]byte{"D": s.person2, "E": s.person1} {
		b := name[0]
		d, err := newTestDevice("Device "+name, person, pattern(b, seedLength), pattern(b+8, seedLength),
			pattern(b+16, seedLength), pattern(b+24, seedLength))
		if err != nil {
			return nil, err
		}
		devices[name] = d
	}
	return devices, nil
})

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
		groupSeed: s.groupSeed0, recoverySeed: s.recoverySeed0, kits: map[uint32][]byte{1: s.recoverySeed0},
		groupKeys: map[uint32][]byte{1: s.groupKey1}, vaultKeys: map[uint32][]byte{1: s.vaultKey1},
	}
	extra, err := extraDevices()
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(w.devices, extra)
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
	numberBytes := binary.BigEndian.AppendUint32(nil, number)
	sealed := w.once(func() ([]byte, error) {
		return deliverKey(label, seed, w.s.mlkemRandom, w.s.x25519Ephemeral, to.id, numberBytes, plain)
	}, []byte("seal"), []byte(label), seed, to.id, numberBytes, plain)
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
	name := []string{"B", "E"}[w.removals]
	w.removals++
	w.strike(name)
	w.keyChange()
}

// strike moves a device to the removed list, without new keys.
func (w *testWorld) strike(name string) {
	w.t.Helper()
	d := w.devices[name]
	w.base.Devices = slices.DeleteFunc(slices.Clone(w.base.Devices), func(e deviceEntry) bool { return bytes.Equal(e.Device, d.id) })
	w.base.Removed = sortedBy(append(slices.Clone(w.base.Removed),
		removedDevice{Device: d.id, Person: d.person, RecordKey: d.record, LastRecord: 7}),
		func(r removedDevice) []byte { return r.Device })
}

// nextLink prepares a link with a new group signing key.
func (w *testWorld) nextLink(kind uint8, admin []byte) link {
	w.t.Helper()
	w.secrets++
	w.groupSeed = pattern(0x30+w.secrets, seedLength)
	l := w.chain.last().link
	l.Kind, l.GroupID, l.PrevDigest, l.Serial = kind, w.chain[0].digest, w.chain.last().digest, l.Serial+1
	l.LastKeyNumber, l.AdminID = w.base.KeyNumber, admin
	l.GroupSigningPublic = w.signingPublic(w.groupSeed)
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

// recover is a recovery by the device that already is the administrator.
func (w *testWorld) recover() {
	w.t.Helper()
	w.recoverBy(w.chain.last().AdminID)
}

// recoverBy writes a recovery link with a new kit, and new keys. The device
// becomes the administrator.
func (w *testWorld) recoverBy(admin []byte) {
	w.t.Helper()
	l := w.nextLink(linkKindRecovery, admin)
	l.RecoveryNumber++
	secret := pattern(0x50+w.secrets, recoverySecretLength)
	signing := w.must(recoverySigningSeed(secret))
	receiving := w.must(recoveryReceivingSeed(secret))
	l.RecoverySigningPublic = w.signingPublic(signing)
	l.RecoveryReceivingPublic = w.once(func() ([]byte, error) { return hpkePublicKey(receiving) }, []byte("receiving key"), receiving)
	w.appendLink(w.recoverySeed, l)
	w.kits[w.chain.last().Serial] = signing
	w.recoverySeed = signing
	w.base.LinkDigest = w.chain.last().digest
	if w.base.Version == ^uint64(0) {
		w.base.Version = 0
	}
	w.base.Version++
	number, err := recoveryKeyNumber(w.base.KeyNumber, w.chain.last().digest)
	if err != nil {
		w.t.Fatal(err)
	}
	w.newKeys(number)
}

func (w *testWorld) signedConfirmation(name string, b *signedBase) []byte {
	w.t.Helper()
	d := w.devices[name]
	c := confirmation{
		Group: w.chain[0].digest, Device: d.id, LinkDigest: w.chain.last().digest,
		BaseVersion: b.Version, BaseDigest: b.digest, KeyNumber: b.KeyNumber,
	}
	return w.sign(d.transportSeed, labelSignConfirmation, c.encode)
}

func (w *testWorld) confirmation(name string, b *signedBase) *confirmation {
	w.t.Helper()
	got, err := checkConfirmation(w.chain, b.Devices, w.signedConfirmation(name, b))
	if err != nil {
		w.t.Fatal(err)
	}
	return got
}

// checkOfflineDevice gives C everything that the holders keep, and checks that C
// gets the chain, the base, the current keys, and as read-only keys every older
// group key and vault key that was made while C was offline.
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
	older := map[uint8]map[uint32][]byte{keyKindGroupKey: {}, keyKindVaultKey: {}}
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
			if older[m.Kind] == nil {
				t.Fatalf("a key of kind %d is read-only", m.Kind)
			}
			older[m.Kind][m.KeyNumber] = key
			continue
		}
		switch m.Kind {
		case keyKindSessionPart:
			err = checkSessionPart(key, b.KeyCheck)
		case keyKindGroupKey:
			err = checkGroupKey(key, w.must(sessionPart(w.groupKeys[b.KeyNumber])))
		default:
			vaultSeen = true
			if !bytes.Equal(key, w.vaultKeys[m.KeyNumber]) {
				t.Fatalf("vault key %d is another key", m.KeyNumber)
			}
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
	// C held the keys of number 1 before it went offline.
	for _, want := range []struct {
		kind    uint8
		current uint32
		keys    map[uint32][]byte
	}{
		{keyKindGroupKey, b.KeyNumber, w.groupKeys},
		{keyKindVaultKey, b.Vaults[0].KeyNumber, w.vaultKeys},
	} {
		for number, key := range want.keys {
			if number > 1 && number < want.current && !bytes.Equal(older[want.kind][number], key) {
				t.Fatalf("C lacks the older key %d of kind %d", number, want.kind)
			}
		}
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
		name    string
		do      func(*testWorld)
		newKeys int
	}{
		{"key change", (*testWorld).keyChange, 1},
		{"removal", (*testWorld).remove, 1},
		{"handover", (*testWorld).handover, 0},
		{"recovery", (*testWorld).recover, 1},
	}
	for _, first := range changes {
		for _, second := range changes {
			t.Run(first.name+" then "+second.name, func(t *testing.T) {
				w := newTestWorld(t)
				heldCheck := w.base.KeyCheck
				first.do(w)
				second.do(w)
				if n := 1 + first.newKeys + second.newKeys; len(w.groupKeys) != n || len(w.vaultKeys) != n {
					t.Fatalf("%d group keys and %d vault keys, want %d", len(w.groupKeys), len(w.vaultKeys), n)
				}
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
	held, err := checkUpdate(b.Group, devices, nil, update)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkUpdate(b.Group, devices, held, update); err != nil {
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

// TestUpdateOfAnotherGroup checks that a listed device cannot bring in an update
// that it signed for another group.
func TestUpdateOfAnotherGroup(t *testing.T) {
	w := newTestWorld(t)
	b := w.checkedBase(w.signedBase())
	update := w.s.update
	update.Group = pattern(0x99, identifierLength)
	_, err := checkUpdate(b.Group, b.Devices, nil, w.sign(w.s.admin.transportSeed, labelSignUpdate, update.encode))
	expectRefusal(t, err, refusalWrongGroup)
}

// TestAdditionsAnyOrder checks that evaluation does not depend on arrival, also
// for an addition by a removed device (G-13, G-14).
func TestAdditionsAnyOrder(t *testing.T) {
	w := newTestWorld(t)
	s := w.s
	// This base holds A and C, and B is removed.
	w.base = s.baseRemoval
	b := w.checkedBase(w.signedBase())
	add := func(signer testDevice, entry deviceEntry) *signedAddition {
		a := addition{Group: w.chain[0].digest, Signer: signer.id, Entry: entry}
		out, err := parseAddition(w.sign(signer.recordSeed, labelSignAddition, a.encode))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	renamed := w.devices["D"].entry()
	renamed.Name = "Other name"
	// Only the removal of its signer B makes the addition of this device void.
	void := s.outsider.entry()
	void.Person = s.member.person
	all := []*signedAddition{
		add(s.further, w.devices["D"].entry()), add(s.further, renamed), add(s.further, w.devices["E"].entry()),
		add(s.outsider, w.devices["D"].entry()), add(s.further, s.admin.entry()), add(s.member, void),
	}
	// Of the two entries for D, the one with the higher digest is the conflict.
	conflict := all[0]
	if bytes.Compare(all[1].digest, all[0].digest) > 0 {
		conflict = all[1]
	}
	want := map[string]refusal{
		hex.EncodeToString(conflict.digest): refusalAdditionConflict,
		hex.EncodeToString(all[2].digest):   refusalOtherPerson,
		hex.EncodeToString(all[3].digest):   refusalUnknownSigner,
		hex.EncodeToString(all[5].digest):   refusalAdditionByRemoved,
	}
	devices, results := evaluate(b, all)
	if len(devices) != 3 || findDevice(devices, w.devices["D"].id) == nil || !maps.Equal(results, want) {
		t.Fatalf("%d devices, results %v, want %v", len(devices), results, want)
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
// no effect, also when the removed device was the administrator (G-14).
func TestRemovedDeviceCannotAdd(t *testing.T) {
	for _, tc := range []struct {
		name, removed string
		change        func(*testWorld)
	}{
		{"removal by the administrator", "B", (*testWorld).remove},
		{"recovery after the loss of the administrator", "A", func(w *testWorld) {
			w.strike("A")
			w.recoverBy(w.devices["D"].id)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newTestWorld(t)
			all := additionsBy(w, w.devices[tc.removed])
			// Before the removal the same additions have an effect.
			before := w.checkedBase(w.signedBase())
			if devices, _ := evaluate(before, all); len(devices) != len(before.Devices)+1 {
				t.Fatalf("%d devices before the removal, want %d", len(devices), len(before.Devices)+1)
			}
			tc.change(w)
			b := w.checkedBase(w.signedBase())
			devices, results := evaluate(b, all)
			if !reflect.DeepEqual(devices, b.Devices) || len(results) != 19 {
				t.Fatalf("%d devices, %d refusals", len(devices), len(results))
			}
			for _, rule := range results {
				if rule != refusalAdditionByRemoved {
					t.Fatalf("got %s", rule)
				}
			}
		})
	}
}

// additionsBy returns 20 additions that the device signed for its own person.
// The first is a changed entry for a device that the base already holds.
func additionsBy(w *testWorld, signer testDevice) []*signedAddition {
	w.t.Helper()
	var all []*signedAddition
	for i := range 20 {
		entry := w.s.outsider.entry()
		entry.Person, entry.Name = signer.person, fmt.Sprintf("New %d", i)
		if i == 0 {
			entry = w.devices["C"].entry()
			entry.Receiving1 = signer.receiving1
		}
		a := addition{Group: w.chain[0].digest, Signer: signer.id, Entry: entry}
		parsed, err := parseAddition(w.sign(signer.recordSeed, labelSignAddition, a.encode))
		if err != nil {
			w.t.Fatal(err)
		}
		all = append(all, parsed)
	}
	return all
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

// fork returns a group that starts from the common create link and takes the
// steps with its own secrets, so that two forks with other secrets compete.
func fork(t *testing.T, secrets byte, steps ...func(*testWorld)) *testWorld {
	t.Helper()
	w := newTestWorld(t)
	w.secrets = secrets
	for _, step := range steps {
		step(w)
	}
	return w
}

// forkWhere is fork with the first secrets for which the digest of the last link suits.
func forkWhere(t *testing.T, first byte, suits func(digest []byte) bool, steps ...func(*testWorld)) *testWorld {
	t.Helper()
	for i := range byte(60) {
		if w := fork(t, first+i, steps...); suits(w.chain.last().digest) {
			return w
		}
	}
	t.Fatal("no fork with a suitable digest")
	return nil
}

func below(limit []byte) func([]byte) bool {
	return func(d []byte) bool { return bytes.Compare(d, limit) < 0 }
}

func above(limit []byte) func([]byte) bool {
	return func(d []byte) bool { return bytes.Compare(d, limit) > 0 }
}

// inBand accepts a digest whose first byte is from low to high, so that other
// forks with a lower and with a higher digest are found after a few attempts.
func inBand(low, high byte) func([]byte) bool {
	return func(d []byte) bool { return d[0] >= low && d[0] <= high }
}

// TestChainChoice checks which chain wins under order rule 1, in both argument orders.
func TestChainChoice(t *testing.T) {
	h, r := (*testWorld).handover, (*testWorld).recover
	created := fork(t, 0)
	handover, recovery := forkWhere(t, 0, inBand(0x40, 0x7f), h), forkWhere(t, 0, inBand(0x40, 0x7f), r)
	// The same first link again, and one more. A step uses one secret.
	twoHandovers, recoveryHandover := fork(t, handover.secrets-1, h, h), fork(t, recovery.secrets-1, r, h)
	first, recovered := handover.chain.last().digest, recovery.chain.last().digest
	lowerHandover, lowerRecovery := forkWhere(t, 60, below(first), h), forkWhere(t, 60, below(recovered), r)
	for _, tc := range []struct {
		name          string
		winner, loser *testWorld
		reported      bool
	}{
		{"longer chain over its prefix", twoHandovers, handover, false},
		{"recovery over the chain it continues", recovery, created, false},
		{"lower digest of two handovers", lowerHandover, handover, true},
		{"higher digest of two handovers", handover, forkWhere(t, 60, above(first), h), true},
		{"lower first handover over a longer chain", lowerHandover, twoHandovers, true},
		{"recovery over two handovers", recovery, twoHandovers, true},
		{"lower digest of two recoveries", lowerRecovery, recovery, true},
		{"higher digest of two recoveries", recovery, forkWhere(t, 60, above(recovered), r), true},
		{"lower recovery over a longer chain", lowerRecovery, recoveryHandover, true},
		{"second recovery with a higher digest", forkWhere(t, 60, above(recovered), r, r), recovery, true},
		{"second recovery with a lower digest", forkWhere(t, 60, below(recovered), r, r), recovery, true},
	} {
		for _, pair := range [][2]chain{{tc.winner.chain, tc.loser.chain}, {tc.loser.chain, tc.winner.chain}} {
			got, reported := chooseChain(pair[0], pair[1])
			if !sameChain(got, tc.winner.chain) {
				t.Errorf("%s: the other chain won", tc.name)
			}
			if reported != tc.reported {
				t.Errorf("%s: reported is %v", tc.name, reported)
			}
		}
	}
}

// TestChainChoiceIsTotalOrder checks that order rule 1 depends neither on the
// argument order nor on the grouping.
func TestChainChoiceIsTotalOrder(t *testing.T) {
	h, r := (*testWorld).handover, (*testWorld).recover
	worlds := []*testWorld{
		fork(t, 0), fork(t, 0, h), fork(t, 10, h), fork(t, 0, h, h),
		fork(t, 20, r), fork(t, 30, r), fork(t, 20, r, h), fork(t, 40, r, r),
	}
	better := func(a, b chain) chain {
		winner, _ := chooseChain(a, b)
		if other, _ := chooseChain(b, a); !sameChain(winner, other) {
			t.Fatal("the choice depends on the argument order")
		}
		return winner
	}
	for _, x := range worlds {
		for _, y := range worlds {
			for _, z := range worlds {
				if !sameChain(better(better(x.chain, y.chain), z.chain), better(x.chain, better(y.chain, z.chain))) {
					t.Fatal("the choice depends on the grouping")
				}
			}
		}
	}
}

// arrivalOrder returns the numbers below n in an order that depends only on the seed.
func arrivalOrder(seed, n int) []int {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	return sortedBy(order, func(i int) []byte {
		sum := sha256.Sum256(fmt.Appendf(nil, "%d/%d", seed, i))
		return sum[:]
	})
}

// TestCompetingRecoveriesConverge checks G-09 and G-10. A recovers and removes B,
// and B recovers with the same kit. Devices that get the objects in different
// orders must all end on the chain that order rule 1 names, even after every
// device of the losing chain confirmed it.
func TestCompetingRecoveriesConverge(t *testing.T) {
	byA := forkWhere(t, 0, inBand(0x40, 0x7f), func(w *testWorld) { w.strike("B") }, (*testWorld).recover)
	byB := func(w *testWorld) { w.recoverBy(w.devices["B"].id) }
	lower := forkWhere(t, 60, below(byA.chain.last().digest), byB)
	higher := forkWhere(t, 60, inBand(0x80, 0xbf), byB)
	// Its digest is the highest, so that only the recovery number lets it win.
	second := forkWhere(t, 120, above(higher.chain.last().digest), (*testWorld).recover, (*testWorld).recover)

	for _, tc := range []struct {
		name   string
		others []*testWorld
		winner *testWorld
	}{
		{"the other recovery has the lower digest", []*testWorld{lower}, lower},
		{"the other recovery has the higher digest", []*testWorld{higher}, byA},
		{"a second recovery has the higher number", []*testWorld{higher, second}, second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawA := byA.signedBase()
			baseA := byA.checkedBase(rawA)
			var events []func(*groupState)
			receive := func(w *testWorld, raw []byte) {
				events = append(events,
					func(s *groupState) { s.receiveChain(w.links...) },
					func(s *groupState) { s.receiveBase(raw) })
			}
			receive(byA, rawA)
			for _, name := range []string{"A", "C", "D", "E"} {
				raw := byA.signedConfirmation(name, baseA)
				events = append(events, func(s *groupState) { s.receiveConfirmation(raw) })
			}
			confirmed := len(events)
			for _, w := range tc.others {
				receive(w, w.signedBase())
			}
			want := tc.winner.checkedBase(tc.winner.signedBase())
			check := func(state *groupState, order []int) {
				t.Helper()
				c, b := state.inForce()
				if b == nil || !sameChain(c, tc.winner.chain) || !bytes.Equal(b.digest, want.digest) {
					t.Fatalf("order %v ends on another chain or base", order)
				}
			}

			// All devices of the chain of A confirm it before another recovery arrives.
			state := newGroupState()
			for i, event := range events {
				if i == confirmed {
					if c, b := state.inForce(); b == nil || !sameChain(c, byA.chain) {
						t.Fatal("the chain of A is not in force before the others arrive")
					}
				}
				event(state)
			}
			check(state, nil)

			// From here on the cases only read what they share.
			t.Parallel()
			for seed := range 200 {
				order := arrivalOrder(seed, len(events))
				state := newGroupState()
				for _, i := range order {
					events[i](state)
				}
				check(state, order)
			}
		})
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

// TestAllConfirmed checks that the wait of a key change ends only when each device
// has confirmed the link in force and the new key number.
func TestAllConfirmed(t *testing.T) {
	link, other := []byte("link"), []byte("other link")
	first, second := []byte("first"), []byte("second")
	devices := []deviceEntry{{Device: first}, {Device: second}}
	conf := func(device, link []byte, number uint32) *confirmation {
		return &confirmation{Device: device, LinkDigest: link, KeyNumber: number}
	}
	for _, tc := range []struct {
		name          string
		confirmations []*confirmation
		want          bool
	}{
		{"none", nil, false},
		{"one device is missing", []*confirmation{conf(first, link, 2)}, false},
		{"one device twice", []*confirmation{conf(first, link, 2), conf(first, link, 2)}, false},
		{"the previous key number", []*confirmation{conf(first, link, 2), conf(second, link, 1)}, false},
		{"another link", []*confirmation{conf(first, link, 2), conf(second, other, 2)}, false},
		{"every device", []*confirmation{conf(first, link, 2), conf(second, link, 2)}, true},
		{"an old one beside the current one", []*confirmation{conf(first, link, 2), conf(second, link, 1), conf(second, link, 2)}, true},
	} {
		if got := allConfirmed(devices, tc.confirmations, link, 2); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestRecordCutoff checks G-18 for a removed device, for cut-offs of one vault
// with a resume number, and for a person who lost access to one vault.
func TestRecordCutoff(t *testing.T) {
	s := mustScenario(t)
	vault, another, device := []byte("vault"), []byte("another"), []byte("device")
	removed := &signedBase{base: base{Removed: []removedDevice{{Device: device, LastRecord: 7}}}}
	twoCutoffs := &signedBase{base: base{Cutoffs: []vaultCutoff{
		{Vault: vault, Device: device, LastRecord: 5, Resume: 9},
		{Vault: vault, Device: device, LastRecord: 12},
	}}}
	access := &signedBase{base: s.baseVaultAccess}
	for _, tc := range []struct {
		name            string
		base            *signedBase
		vault, device   []byte
		accept, refused []uint64
	}{
		{"removed device", removed, vault, device, []uint64{1, 7}, []uint64{8, 100}},
		{"removed device, another vault", removed, another, device, []uint64{7}, []uint64{8}},
		{"another device than the removed one", removed, vault, []byte("other"), []uint64{100}, nil},
		{"two cut-offs", twoCutoffs, vault, device, []uint64{5, 9, 12}, []uint64{6, 8, 13}},
		{"vault without a cut-off", twoCutoffs, another, device, []uint64{100}, nil},
		{"lost access, first device", access, s.sharedVault, s.member.id, []uint64{7}, []uint64{8}},
		{"lost access, second device", access, s.sharedVault, s.further.id, []uint64{3}, []uint64{4}},
		{"lost access, own vault", access, s.personalVault, s.member.id, []uint64{8}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, number := range tc.accept {
				if err := recordAllowed(tc.base, tc.vault, tc.device, number); err != nil {
					t.Errorf("record %d: %v", number, err)
				}
			}
			for _, number := range tc.refused {
				expectRefusal(t, recordAllowed(tc.base, tc.vault, tc.device, number), refusalRecordAfterCutoff)
			}
		})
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
	// A chain of 7 links or fewer fits into the payload with its create link.
	for _, c := range []chain{held, w.chain} {
		if err := check(c, w.links); err != nil {
			t.Errorf("all links, for a device that holds %d: %v", len(c), err)
		}
	}
	unsigned := bytes.Clone(w.links[0])
	unsigned[len(unsigned)-1] ^= flipMask
	expectRefusal(t, check(held, [][]byte{unsigned, w.links[1], w.links[2]}), refusalBadSignature)
	foreign := w.s.create
	foreign.AdminID = removed.id
	expectRefusal(t, check(held, [][]byte{w.sign(w.s.groupSeed0, labelSignLink, foreign.encode)}), refusalBrokenChain)
	// A device on a winning recovery refuses the notice of the losing chain.
	other := newTestWorld(t)
	other.recover()
	expectRefusal(t, check(other.chain, w.links[1:]), refusalLostFork)
	expectRefusal(t, check(other.chain, w.links), refusalLostFork)
}

// TestRemovalNoticeVector checks that the device named in the published vector
// message-removal-notice accepts its payload (G-19).
func TestRemovalNoticeVector(t *testing.T) {
	w := newTestWorld(t)
	message := outputsByName(mustGroups(t))[gvecMessageRemovalNotice]
	if err := checkRemovalNotice(w.chain, w.s.member.id, message[headerLength:]); err != nil {
		t.Fatal(err)
	}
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
	w.checkHoldBackPairs()
}

// checkHoldBackPairs evaluates both sides of one session over all combinations
// of the chain in force and the base version on each side, the devices (either
// side or neither is the administrator) and the events on each side. The two
// sides must never wait for each other (G-50).
func (w *testWorld) checkHoldBackPairs() {
	w.t.Helper()
	type side struct {
		chain             chain
		state             []byte
		gotDone, answered bool
	}
	before := slices.Clone(w.chain)
	w.handover()
	var sides []side
	for _, c := range []chain{before, w.chain} {
		for _, version := range []uint64{1, 2} {
			state := zeros(listStateLength)
			copy(state[8:], c.last().digest)
			binary.BigEndian.PutUint64(state[8+identifierLength:], version)
			for events := range 4 {
				sides = append(sides, side{c, state, events&1 != 0, events&2 != 0})
			}
		}
	}
	// A is the administrator of the first chain, D of the second, B of neither.
	held := 0
	for _, pair := range [][2]string{{"A", "B"}, {"A", "D"}, {"B", "D"}} {
		x, y := w.devices[pair[0]].id, w.devices[pair[1]].id
		for _, sx := range sides {
			for _, sy := range sides {
				holdX := mustHoldBack(sx.state, sy.state, sx.chain, x, y, sx.gotDone, sx.answered)
				holdY := mustHoldBack(sy.state, sx.state, sy.chain, y, x, sy.gotDone, sy.answered)
				if holdX && holdY {
					w.t.Fatalf("%v hold back at the same time", pair)
				}
				if !holdX && !holdY {
					continue
				}
				held++
				if len(sx.chain) != len(sy.chain) {
					w.t.Fatalf("one of %v holds back although the link digests differ", pair)
				}
			}
		}
	}
	if held == 0 {
		w.t.Error("no combination holds back")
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
		{w.chain, w.chain, stranger, false, true, recoverySendNotice},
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

// takeOver writes a recovery by admin that names the link at position at of the
// chain, as a take-over does (R-02(a)). The kit of that link signs it. The links after
// it stay in the list of links, but are no longer in the chain.
func (w *testWorld) takeOver(at int, admin []byte) {
	w.t.Helper()
	w.chain = slices.Clone(w.chain[:at+1])
	w.recoverySeed = w.kits[w.chain.last().Serial]
	w.recoverBy(admin)
}

// stateWith returns a state that holds the links of w and the given bases.
func stateWith(w *testWorld, bases ...[]byte) *groupState {
	state := newGroupState()
	state.receiveChain(w.links...)
	for _, b := range bases {
		state.receiveBase(b)
	}
	return state
}

// TestTakeOver checks R-02(a) and R-02(c) on chains of 63 and 64 links. A recovery
// that names the create link wins over the chain it skips, and later handovers and
// take-overs follow. The first base under the new link has version 1, because the
// replaced base had the highest version.
func TestTakeOver(t *testing.T) {
	for _, handovers := range []int{62, 63} {
		t.Run(fmt.Sprintf("%d links", handovers+1), func(t *testing.T) {
			w := newTestWorld(t)
			for range handovers {
				w.handover()
			}
			w.base.Version = ^uint64(0)
			old := slices.Clone(w.chain)
			oldBase := w.signedBase()
			oldKeyMessage := func() []byte {
				cur := w.chain
				w.chain = old
				defer func() { w.chain = cur }()
				return w.message(keyKindGroupKey, w.base.KeyNumber, w.devices["C"])
			}()

			w.takeOver(0, w.devices["B"].id)
			newBase := w.signedBase()
			state := stateWith(w, oldBase, newBase)
			c, b := state.inForce()
			if len(c) != 2 || !bytes.Equal(c.last().digest, w.chain.last().digest) {
				t.Fatalf("the take-over does not win: chain of %d links", len(c))
			}
			if b == nil || b.Version != 1 || !bytes.Equal(b.digest, w.checkedBase(newBase).digest) {
				t.Fatal("the first base under the new link is not in force")
			}

			// The key message names a handover link that the take-over skipped.
			_, _, err := checkKeyMessage(c, b, b.Devices, w.devices["C"].id, oldKeyMessage)
			expectRefusal(t, err, refusalStaleLink)

			// A handover, then a take-over that names the first recovery link.
			w.handover()
			w.takeOver(1, w.devices["C"].id)
			state = stateWith(w, oldBase, newBase, w.signedBase())
			if c, _ := state.inForce(); len(c) != 3 || !bytes.Equal(c.last().digest, w.chain.last().digest) {
				t.Fatalf("a later take-over does not win: chain of %d links", len(c))
			}
		})
	}
}

// TestTakeOverAfterRecovery checks a take-over that names a recovery link, with
// handovers after it. The take-over wins over the chain with the handovers.
func TestTakeOverAfterRecovery(t *testing.T) {
	w := newTestWorld(t)
	w.recover()
	w.handover()
	w.handover()
	old := slices.Clone(w.chain)
	oldBase := w.signedBase()
	w.takeOver(1, w.devices["B"].id)
	newBase := w.signedBase()
	c, b := stateWith(w, oldBase, newBase).inForce()
	if len(c) != 3 || !bytes.Equal(c.last().digest, w.chain.last().digest) || b == nil || !bytes.Equal(b.digest, w.checkedBase(newBase).digest) {
		t.Fatalf("the take-over over the recovery does not win: chain of %d links", len(c))
	}
	if len(old) != 4 || !bytes.Equal(c[1].digest, old[1].digest) {
		t.Fatal("the take-over does not name the recovery link")
	}
}

// TestCreateLinkKeyNumberIsZero checks R-31: a create link with a last key number
// above zero is malformed.
func TestCreateLinkKeyNumberIsZero(t *testing.T) {
	s := mustScenario(t)
	l := s.create
	l.LastKeyNumber = 1
	raw, err := signLink(s.groupSeed0, l)
	if err != nil {
		t.Fatal(err)
	}
	_, err = checkLink(nil, raw)
	expectRefusal(t, err, refusalMalformedObject)
}

// signLink encodes and signs a link under the group signing seed.
func signLink(seed []byte, l link) ([]byte, error) {
	body, err := l.encode()
	if err != nil {
		return nil, err
	}
	return signObject(seed, labelSignLink, body)
}

// TestRecoveryCountLimit checks G-04: a chain holds at most 63 recoveries. A real
// chain cannot reach a 64th recovery within 64 links, so the test raises the
// recovery number of a held link. The link limit then is not what refuses it.
func TestRecoveryCountLimit(t *testing.T) {
	w := newTestWorld(t)
	w.recover()
	w.chain = slices.Clone(w.chain)
	w.chain[len(w.chain)-1].RecoveryNumber = maxRecoveries - 1
	w.recover()
	if got := w.chain.last().RecoveryNumber; got != maxRecoveries {
		t.Fatalf("recovery number %d, want %d", got, maxRecoveries)
	}
	l := w.nextLink(linkKindRecovery, w.chain.last().AdminID)
	l.RecoveryNumber++
	secret := pattern(0x50+w.secrets, recoverySecretLength)
	signing := w.must(recoverySigningSeed(secret))
	receiving := w.must(recoveryReceivingSeed(secret))
	l.RecoverySigningPublic = w.signingPublic(signing)
	l.RecoveryReceivingPublic = w.must(hpkePublicKey(receiving))
	raw := w.sign(w.recoverySeed, labelSignLink, l.encode)
	if len(w.chain) >= maxLinks {
		t.Fatalf("chain of %d links", len(w.chain))
	}
	_, err := checkLink(w.chain, raw)
	expectRefusal(t, err, refusalLimitExceeded)
}

// TestRecoveryRemovedLimits checks the rules that shorten the removed devices of R-23.
func TestRecoveryRemovedLimits(t *testing.T) {
	device := func(i int, person byte) removedDevice {
		return removedDevice{Device: pattern(byte(i&0xff), identifierLength), Person: pattern(person, personLength)}
	}
	ids := func(list []removedDevice) []byte {
		var out []byte
		for _, r := range list {
			out = append(out, r.Device[0])
		}
		return out
	}
	none := func([]byte) bool { return false }

	// 256 invented entries and one lost device: the lost device is kept.
	lost := device(0xf0, 0x20)
	var old []removedDevice
	for i := range 255 {
		old = append(old, device(i, 0x10))
	}
	old = append(old, lost)
	knowsLost := func(id []byte) bool { return bytes.Equal(id, lost.Device) }
	got := recoveryRemoved(old, nil, nil, knowsLost)
	if len(got) != recoveryRemovedKept || !slices.ContainsFunc(got, func(r removedDevice) bool { return bytes.Equal(r.Device, lost.Device) }) {
		t.Fatalf("%d entries kept, lost device kept: %v", len(got), len(got) == recoveryRemovedKept)
	}
	// The invented entries that go are the lowest identifiers.
	if got[0].Device[0] != 64 {
		t.Fatalf("the first kept invented entry is %d, want 64", got[0].Device[0])
	}

	// 256 known entries whose persons have no device: the lowest are dropped.
	var known []removedDevice
	for i := range 256 {
		known = append(known, device(i, 0x10))
	}
	got = recoveryRemoved(known, nil, nil, func([]byte) bool { return true })
	if len(got) != recoveryRemovedKept || got[0].Device[0] != 64 {
		t.Fatalf("%d known entries kept, the first is %d", len(got), got[0].Device[0])
	}

	// A device that the new list holds is always dropped, and fresh entries stay.
	fresh := []removedDevice{device(0xa0, 0x30)}
	listed := []deviceEntry{{Device: pattern(0x05, identifierLength), Person: pattern(0x10, personLength)}}
	withListed := append([]removedDevice{{Device: listed[0].Device, Person: listed[0].Person}}, device(0x06, 0x10))
	got = recoveryRemoved(withListed, fresh, listed, none)
	if !bytes.Equal(ids(got), []byte{0x06, 0xa0}) {
		t.Fatalf("kept %x, want the device of the list dropped", ids(got))
	}

	// Below the limit the list is only merged and sorted.
	got = recoveryRemoved([]removedDevice{device(0x09, 0x10), device(0x02, 0x10)}, []removedDevice{device(0x05, 0x30)}, nil, none)
	if !bytes.Equal(ids(got), []byte{0x02, 0x05, 0x09}) {
		t.Fatalf("kept %x below the limit", ids(got))
	}
}

// numberedID returns a device identifier that holds i in its first two bytes, so that
// more than 256 identifiers stay distinct.
func numberedID(i int) []byte {
	id := make([]byte, identifierLength)
	binary.BigEndian.PutUint16(id, uint16(i&0xffff))
	return id
}

// TestRecoveryCutoffsLimits checks the rules that shorten the cut-offs of R-23.
func TestRecoveryCutoffsLimits(t *testing.T) {
	vault := pattern(0x40, vaultLength)
	cutoffs := make([]vaultCutoff, 0, 512)
	for i := range 512 {
		cutoffs = append(cutoffs, vaultCutoff{Vault: vault, Device: numberedID(i)})
	}
	// None of the devices is listed or removed, so all are group 1 and the lowest keys go.
	got := recoveryCutoffs(cutoffs, nil, nil, []sharedVault{{Vault: vault}})
	if len(got) != recoveryCutoffsKept || !bytes.Equal(got[0].Device, numberedID(64)) {
		t.Fatalf("%d cut-offs kept", len(got))
	}
	short := cutoffs[:10]
	if got := recoveryCutoffs(short, nil, nil, nil); len(got) != 10 {
		t.Fatalf("%d cut-offs below the limit, want 10", len(got))
	}
}

// TestRecoveryRemovedBaseChecks checks that a list cut by R-23 encodes and passes
// the checks of a base.
func TestRecoveryRemovedBaseChecks(t *testing.T) {
	w := newTestWorld(t)
	w.strike("B")
	var old []removedDevice
	for i := range 256 {
		old = append(old, removedDevice{Device: pattern(byte(i), identifierLength), Person: w.devices["B"].person, RecordKey: w.devices["B"].record})
	}
	w.base.Removed = recoveryRemoved(old, nil, w.base.Devices, func([]byte) bool { return false })
	cutoffs := make([]vaultCutoff, 0, 512)
	for i := range 512 {
		cutoffs = append(cutoffs, vaultCutoff{Vault: w.s.sharedVault, Device: numberedID(i)})
	}
	w.base.Cutoffs = recoveryCutoffs(cutoffs, w.base.Devices, w.base.Removed, w.base.Vaults)
	raw := w.signedBase()
	if _, err := checkBase(w.chain, raw); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryAttachment checks the lengths of the attachment (N-25) and the checks
// of checkRecoveryAttachment.
func TestRecoveryAttachment(t *testing.T) {
	const transportLen = 1952
	attachment := func(n int) []byte {
		return append(append([]byte{byte(n & 0xff)}, zeros(n*linkSignedLength)...), zeros(transportLen)...)
	}
	for n, want := range map[int]int{1: 10_492, 7: 61_726} {
		if got := len(attachment(n)); got != want {
			t.Fatalf("%d links: length %d, want %d", n, got, want)
		}
		if _, err := decodeRecoveryAttachment(attachment(n)); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range [][]byte{nil, attachment(0), attachment(8), append(attachment(1), 0), attachment(2)[:10_492]} {
		_, err := decodeRecoveryAttachment(bad)
		expectRefusal(t, err, refusalMalformedMessage)
	}
	// The lengths lie above every signed addition, so they tell the two apart.
	for _, n := range []int{1, 7} {
		if l := 1 + n*linkSignedLength + transportLen; l <= maxAdditionSigned {
			t.Fatalf("attachment of %d links is as long as an addition", n)
		}
	}

	w := newTestWorld(t)
	w.strike("B")
	held := slices.Clone(w.chain)
	heldMembers := slices.Clone(w.base.Devices)
	heldRemoved := slices.Clone(w.base.Removed)

	// B wins with a recovery that names the create link.
	bw := newTestWorld(t)
	bw.strike("B")
	bw.recoverBy(bw.devices["B"].id)
	winning := bw.links[1:]
	b := bw.devices["B"]
	att := recoveryAttachment{links: winning, transport: b.transport}
	verify := func([]byte) error { return nil }
	if _, err := checkRecoveryAttachment(held, heldMembers, heldRemoved, att, b.id, verify); err != nil {
		t.Fatalf("the winning chain of a removed device is refused: %v", err)
	}

	// The record signature does not fit.
	badRecord := func([]byte) error { return refuse(refusalBadSignature, "record") }
	_, err := checkRecoveryAttachment(held, heldMembers, heldRemoved, att, b.id, badRecord)
	expectRefusal(t, err, refusalBadSignature)

	// A wrong key: the identifier is not the hash of the transport key.
	wrongKey := recoveryAttachment{links: winning, transport: w.devices["A"].transport}
	_, err = checkRecoveryAttachment(held, heldMembers, heldRemoved, wrongKey, b.id, verify)
	expectRefusal(t, err, refusalBadSignature)

	// The held chain again, sent by B: it is the same chain, so it is not a win.
	heldRecovery, err := checkChain(bw.links)
	if err != nil {
		t.Fatal(err)
	}
	_, err = checkRecoveryAttachment(heldRecovery, heldMembers, heldRemoved, att, b.id, verify)
	expectRefusal(t, err, refusalBrokenChain)

	// A losing chain: a handover from the create link, against the held recovery.
	aw := newTestWorld(t)
	aw.handover()
	losing := recoveryAttachment{links: aw.links[1:], transport: w.devices["A"].transport}
	_, err = checkRecoveryAttachment(heldRecovery, heldMembers, heldRemoved, losing, w.devices["A"].id, verify)
	expectRefusal(t, err, refusalBrokenChain)

	// A stranger: E sends a chain whose admin is B, and E is neither listed nor removed.
	stranger := recoveryAttachment{links: winning, transport: w.devices["E"].transport}
	var listed []deviceEntry
	for _, d := range heldMembers {
		if !bytes.Equal(d.Device, w.devices["E"].id) {
			listed = append(listed, d)
		}
	}
	_, err = checkRecoveryAttachment(held, listed, heldRemoved, stranger, w.devices["E"].id, verify)
	expectRefusal(t, err, refusalUnknownSigner)
}

// signedBy encodes a body with encode and signs it with seed under label.
func signedBy(t *testing.T, seed []byte, label string, encode func() ([]byte, error)) []byte {
	t.Helper()
	body, err := encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := signObject(seed, label, body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestKeyNumberCeilingValues checks the ceiling 2^31 + r × 2^25 (G-04, R-24) at the
// recovery numbers of the rule.
func TestKeyNumberCeilingValues(t *testing.T) {
	if got := keyNumberCeiling(0); got != 1<<31 {
		t.Errorf("ceiling(0) is %d, want %d", got, uint64(1)<<31)
	}
	if got := keyNumberCeiling(63); got != 4261412864 {
		t.Errorf("ceiling(63) is %d, want 4261412864", got)
	}
	if got := keyNumberCeiling(63); got >= 1<<32 || uint64(uint32(got)) != got {
		t.Errorf("ceiling(63) is %d and does not fit uint32", got)
	}
	if keyNumberCeiling(62)+1<<24+1 > keyNumberCeiling(63) {
		t.Error("ceiling(62) + 2^24 + 1 is above ceiling(63)")
	}
}

// TestKeyNumberCeilingAtLimit checks that a key number at the ceiling is accepted, and
// one above it is LIMIT_EXCEEDED, for the group key number and the vault key number of
// a base, and for the create, handover and recovery links (G-04, R-24).
func TestKeyNumberCeilingAtLimit(t *testing.T) {
	s := mustScenario(t)
	createRaw := signedBy(t, s.groupSeed0, labelSignLink, s.create.encode)
	prev, err := checkChain([][]byte{createRaw})
	if err != nil {
		t.Fatal(err)
	}
	limit := checkedUint32(t, keyNumberCeiling(0))

	withKey := func(l link, n uint32) link {
		l.LastKeyNumber = n
		return l
	}
	// A create link has no last key number: its field must be zero (section 3.1), so
	// the ceiling cannot be reached through it and only handover and recovery links are
	// tested here.
	links := []struct {
		name string
		prev chain
		raw  func(n uint32) []byte
	}{
		{"handover", prev, func(n uint32) []byte {
			return signedBy(t, s.groupSeed0, labelSignLink, withKey(s.handover, n).encode)
		}},
		{"recovery", prev, func(n uint32) []byte {
			return signedBy(t, s.recoverySeed0, labelSignLink, withKey(s.recovery, n).encode)
		}},
	}
	for _, c := range links {
		if _, err := checkLink(c.prev, c.raw(limit)); err != nil {
			t.Errorf("%s link with key number at the ceiling: %v", c.name, err)
		}
		_, err := checkLink(c.prev, c.raw(limit+1))
		expectRefusal(t, err, refusalLimitExceeded)
	}

	baseErr := func(c chain, seed []byte, b base) error {
		_, err := checkBase(c, signedBy(t, seed, labelSignBase, b.encode))
		return err
	}
	group := s.base
	group.KeyNumber = limit
	if err := baseErr(prev, s.groupSeed0, group); err != nil {
		t.Errorf("base with group key number at the ceiling: %v", err)
	}
	group.KeyNumber = limit + 1
	expectRefusal(t, baseErr(prev, s.groupSeed0, group), refusalLimitExceeded)

	vault := s.base
	vault.Vaults = slices.Clone(s.base.Vaults)
	vault.Vaults[0].KeyNumber = limit
	if err := baseErr(prev, s.groupSeed0, vault); err != nil {
		t.Errorf("base with vault key number at the ceiling: %v", err)
	}
	vault.Vaults[0].KeyNumber = limit + 1
	expectRefusal(t, baseErr(prev, s.groupSeed0, vault), refusalLimitExceeded)

	// Under the recovery link with recovery number 1 the ceiling is 2^31 + 2^25.
	afterRecovery, err := checkChain([][]byte{createRaw, signedBy(t, s.recoverySeed0, labelSignLink, s.recovery.encode)})
	if err != nil {
		t.Fatal(err)
	}
	high := checkedUint32(t, keyNumberCeiling(1))
	under := s.base
	under.LinkDigest, under.Version, under.KeyNumber = s.recoveryDigest, 2, high
	if err := baseErr(afterRecovery, s.groupSeed2, under); err != nil {
		t.Errorf("base under a recovery with key number at its ceiling: %v", err)
	}
	under.KeyNumber = high + 1
	expectRefusal(t, baseErr(afterRecovery, s.groupSeed2, under), refusalLimitExceeded)
}

// TestWritingPersonalKeyOrderFree checks that every order of the keys of one personal
// vault gives the same key for writing, that it has the lowest SHA-256, and that an
// empty list or a key of the wrong length is refused (R-05).
func TestWritingPersonalKeyOrderFree(t *testing.T) {
	keys := [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)}
	want, err := writingPersonalKey(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range permutations(len(keys)) {
		shuffled := make([][]byte, len(keys))
		for i, j := range p {
			shuffled[i] = keys[j]
		}
		got, err := writingPersonalKey(shuffled)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("order %v gives a different key for writing", p)
		}
	}
	chosen := sha256.Sum256(want)
	for _, k := range keys {
		if h := sha256.Sum256(k); bytes.Compare(h[:], chosen[:]) < 0 {
			t.Error("the key for writing does not have the lowest SHA-256")
		}
	}
	if _, err := writingPersonalKey(nil); err == nil {
		t.Error("an empty list of keys was accepted")
	}
	if _, err := writingPersonalKey([][]byte{make([]byte, 31)}); err == nil {
		t.Error("a key of 31 bytes was accepted")
	}
}

// TestRelayListAddressRules checks the relay list address of a base (R-06): empty, an
// https address, a wrong scheme, and a length of 200 and 201 bytes.
func TestRelayListAddressRules(t *testing.T) {
	s := mustScenario(t)
	decode := func(addr string) error {
		b := s.base
		b.RelayListAddress = addr
		body, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		_, err = decodeBase(body)
		return err
	}
	if err := decode(""); err != nil {
		t.Errorf("empty address: %v", err)
	}
	if err := decode("https://relays.example.org/derpmap.json"); err != nil {
		t.Errorf("https address: %v", err)
	}
	expectRefusal(t, decode("http://relays.example.org/derpmap.json"), refusalMalformedObject)
	at := "https://" + string(bytes.Repeat([]byte{'r'}, maxRelayListAddr-len("https://")))
	if len(at) != maxRelayListAddr {
		t.Fatalf("test address has %d bytes, want %d", len(at), maxRelayListAddr)
	}
	if err := decode(at); err != nil {
		t.Errorf("address of %d bytes: %v", maxRelayListAddr, err)
	}

	// The encoder refuses 201 bytes, so the body is spliced: the field is written by hand
	// after the group name and the relay regions.
	body, err := s.base.encode()
	if err != nil {
		t.Fatal(err)
	}
	pos := 1 + 3*identifierLength + 8 + 4 + 2 + len(s.base.GroupName) + 2 + 2*len(s.base.RelayRegions)
	over := at + "r"
	spliced := slices.Concat(body[:pos], binary.BigEndian.AppendUint16(nil, checkedUint16(t, len(over))), []byte(over), body[pos+2:])
	if _, err := decodeBase(spliced); err == nil {
		t.Fatal("an address of 201 bytes was accepted")
	} else {
		expectRefusal(t, err, refusalLimitExceeded)
	}
}

// TestBaseRelayRegionsKeepTheirOrder checks that a base keeps its relay regions in
// the order of the list (G-01): any order is accepted, a repeated region is refused.
func TestBaseRelayRegionsKeepTheirOrder(t *testing.T) {
	w := newTestWorld(t)
	w.base.RelayRegions = []uint16{10, 4, 25}
	w.checkedBase(w.sign(w.groupSeed, labelSignBase, w.base.encode))

	w.base.RelayRegions = []uint16{10, 4, 10}
	_, err := checkBase(w.chain, w.sign(w.groupSeed, labelSignBase, w.base.encode))
	expectRefusal(t, err, refusalMalformedObject)
}
