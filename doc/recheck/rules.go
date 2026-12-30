package main

// rules.go parses the objects of PEER_GROUPS_SPEC.md and judges the invalid
// examples of groups.json with the rules of the text. Inputs: the inputs of one
// example. Outputs: the refusal name of section 14, or none when the objects are
// accepted. The kind of input selects the check; the expected refusal of an
// example is never read here. It calls crypto.go.

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"
)

// refusal is a name of the table in section 14. It is returned as an error.
type refusal string

// Error returns the refusal name.
func (r refusal) Error() string { return string(r) }

const (
	unknownFormat     = refusal("UNKNOWN_FORMAT")
	malformedObject   = refusal("MALFORMED_OBJECT")
	limitExceeded     = refusal("LIMIT_EXCEEDED")
	wrongGroup        = refusal("WRONG_GROUP")
	badSignature      = refusal("BAD_SIGNATURE")
	brokenChain       = refusal("BROKEN_CHAIN")
	recoveryChanged   = refusal("RECOVERY_KEY_CHANGED")
	recoveryReused    = refusal("RECOVERY_KEY_REUSED")
	replacedRecovery  = refusal("REPLACED_RECOVERY_KEY")
	lostFork          = refusal("LOST_FORK")
	staleLink         = refusal("STALE_LINK")
	olderVersion      = refusal("OLDER_VERSION")
	sameVersionLost   = refusal("SAME_VERSION_LOST")
	keyNumberTooLow   = refusal("KEY_NUMBER_TOO_LOW")
	adminMissing      = refusal("ADMIN_MISSING")
	removedDevice     = refusal("REMOVED_DEVICE")
	unknownSigner     = refusal("UNKNOWN_SIGNER")
	additionByRemoved = refusal("ADDITION_BY_REMOVED_DEVICE")
	otherPerson       = refusal("OTHER_PERSON")
	additionConflict  = refusal("ADDITION_CONFLICT")
	oldCounter        = refusal("OLD_COUNTER")
	wrongRecipient    = refusal("WRONG_RECIPIENT")
	noAccess          = refusal("NO_ACCESS")
	wrongKeyNumber    = refusal("WRONG_KEY_NUMBER")
	keyNotOpened      = refusal("KEY_NOT_OPENED")
	keyCheckFailed    = refusal("KEY_CHECK_FAILED")
	keysMissing       = refusal("KEYS_MISSING")
	listDiffers       = refusal("LIST_DIFFERS")
	recordAfterCutoff = refusal("RECORD_AFTER_CUTOFF")
	notAdmin          = refusal("NOT_ADMIN")
	wrongCode         = refusal("WRONG_CODE")
	commitMismatch    = refusal("COMMITMENT_MISMATCH")
	identityMismatch  = refusal("IDENTITY_MISMATCH")
	numbersDiffer     = refusal("NUMBERS_DIFFER")
	invitationUsed    = refusal("INVITATION_USED")
	invitationExpired = refusal("INVITATION_EXPIRED")
	tooManyAttempts   = refusal("TOO_MANY_ATTEMPTS")
	invitationCancel  = refusal("INVITATION_CANCELLED")
	messageTooLong    = refusal("MESSAGE_TOO_LONG")
	messageOutOfOrder = refusal("MESSAGE_OUT_OF_ORDER")
	malformedMessage  = refusal("MALFORMED_MESSAGE")
)

// Sizes and limits of sections 2, 3, 6, 11 and 12.
const (
	signatureSize    = 3309
	publicKeySize    = 1952
	receivingKeySize = 1216
	sealedKeySize    = 1168
	linkBodySize     = 5230
	removalSize      = 3422
	confirmationSize = 3450
	keyMessageSize   = 4628
	acceptSize       = 5358
	maxBaseSize      = 2_097_152
	maxAdditionSize  = 9_860
	maxUpdateSize    = 4_442
	maxSealedKeys    = 1_048_576
	maxDeviceName    = 100
	maxName          = 200
	maxContact       = 1_024
	maxChain         = 64
	maxNoticeLinks   = 7
	maxDevices       = 64
)

// Invitation limits of G-55.
const (
	invitationLifeMS = 600_000
	maxFailedProofs  = 5
)

// Link kinds of section 3.1.
const (
	kindCreate   = 1
	kindHandover = 2
	kindRecovery = 3
)

// reader reads fields of a body. The first failure stays in err.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail(e error) {
	if r.err == nil {
		r.err = e
	}
}

// take returns the next n bytes. After a failure it returns n zero bytes.
func (r *reader) take(n int) []byte {
	if r.err == nil && n <= len(r.b) {
		out := r.b[:n]
		r.b = r.b[n:]
		return out
	}
	r.fail(malformedObject)
	return make([]byte, n)
}

func (r *reader) u8() byte    { return r.take(1)[0] }
func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *reader) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }

// format reads the format byte, which is 1 (G-01).
func (r *reader) format() {
	if f := r.u8(); r.err == nil && f != 1 {
		r.fail(unknownFormat)
	}
}

// text reads a length of 2 bytes and that many bytes of UTF-8.
func (r *reader) text(limit int) []byte {
	n := int(r.u16())
	if r.err == nil && n > limit {
		r.fail(limitExceeded)
	}
	if r.err != nil {
		return nil
	}
	t := r.take(n)
	if !utf8.Valid(t) {
		r.fail(malformedObject)
	}
	return t
}

// list reads a count and calls item for each element. item returns the key of
// the element; keys must rise (G-01).
func (r *reader) list(limit int, item func() []byte) {
	n := int(r.u16())
	if r.err == nil && n > limit {
		r.fail(limitExceeded)
	}
	var last []byte
	for i := 0; i < n && r.err == nil; i++ {
		key := item()
		if i > 0 && bytes.Compare(last, key) >= 0 {
			r.fail(malformedObject)
		}
		last = key
	}
}

// end fails on trailing bytes and returns the first failure.
func (r *reader) end() error {
	if len(r.b) != 0 {
		r.fail(malformedObject)
	}
	return r.err
}

// appendText appends a text: its length in 2 bytes and its bytes. The caller checks the limit.
func appendText(out, t []byte) []byte {
	n := len(t) & 0xffff
	return append(binary.BigEndian.AppendUint16(out, uint16(n)), t...)
}

// appendCount appends the count of a list.
func appendCount(out []byte, n int) []byte {
	n &= 0xffff
	return binary.BigEndian.AppendUint16(out, uint16(n))
}

// link is the body of section 3.1 with the digest of G-02.
type link struct {
	kind                                        byte
	group, previous                             []byte
	serial, recovery, lastKey                   uint32
	admin, signingKey, recoveryKey, recoveryBox []byte
	digest                                      []byte
}

func parseLink(body []byte) (link, error) {
	r := &reader{b: body}
	r.format()
	l := link{kind: r.u8(), group: r.take(32), previous: r.take(32), serial: r.u32(), recovery: r.u32(), lastKey: r.u32(),
		admin: r.take(32), signingKey: r.take(publicKeySize), recoveryKey: r.take(publicKeySize),
		recoveryBox: r.take(receivingKeySize), digest: hashInfo("sign-link", body)}
	if r.err == nil && (l.kind < kindCreate || l.kind > kindRecovery) {
		r.fail(malformedObject)
	}
	return l, r.end()
}

func (l link) encode() []byte {
	out := slices.Concat([]byte{1, l.kind}, l.group, l.previous)
	out = binary.BigEndian.AppendUint32(out, l.serial)
	out = binary.BigEndian.AppendUint32(out, l.recovery)
	out = binary.BigEndian.AppendUint32(out, l.lastKey)
	return slices.Concat(out, l.admin, l.signingKey, l.recoveryKey, l.recoveryBox)
}

// device is a device entry of section 3.2.
type device struct {
	id, person, name, transport, record, receiving1, receiving2 []byte
}

// deviceEntry reads one entry; its identifier is the SHA-256 of the transport key.
func (r *reader) deviceEntry() device {
	d := device{id: r.take(32), person: r.take(16), name: r.text(maxDeviceName), transport: r.take(publicKeySize),
		record: r.take(publicKeySize), receiving1: r.take(receivingKeySize), receiving2: r.take(receivingKeySize)}
	if sum := sha256.Sum256(d.transport); r.err == nil && !bytes.Equal(sum[:], d.id) {
		r.fail(malformedObject)
	}
	return d
}

func (d device) encode() []byte {
	out := appendText(slices.Concat(d.id, d.person), d.name)
	return slices.Concat(out, d.transport, d.record, d.receiving1, d.receiving2)
}

type person struct{ id, name []byte }

type access struct {
	person []byte
	role   byte
}

type vault struct {
	id      []byte
	number  uint32
	pending byte
	access  []access
}

type removed struct {
	id, person, record []byte
	last               uint64
}

type cutoff struct {
	vault, device []byte
	last, resume  uint64
}

// base is the body of section 3.3 with its digest.
type base struct {
	spec              int
	group, linkDigest []byte
	version           uint64
	keyNumber         uint32
	keyCheck, name    []byte
	regions           []uint16
	relayList         []byte
	people            []person
	devices           []device
	vaults            []vault
	removed           []removed
	cutoffs           []cutoff
	digest            []byte
}

// parseBase reads a base of specification version 1, 2 or 3. Version 2 has the relay list address.
func parseBase(body []byte, spec int) (base, error) {
	r := &reader{b: body}
	r.format()
	b := base{spec: spec, group: r.take(32), linkDigest: r.take(32), version: r.u64(), keyNumber: r.u32(),
		keyCheck: r.take(32), name: r.text(maxName), digest: hashInfo("sign-base", body)}
	if r.err == nil && (b.version == 0 || b.keyNumber == 0) {
		r.fail(malformedObject)
	}
	r.list(16, func() []byte {
		v := r.take(2)
		b.regions = append(b.regions, binary.BigEndian.Uint16(v))
		return v
	})
	if spec >= 2 {
		b.relayList = r.text(maxName)
		if r.err == nil && len(b.relayList) > 0 && !bytes.HasPrefix(b.relayList, []byte("https://")) {
			r.fail(malformedObject)
		}
	}
	r.list(64, func() []byte {
		p := person{id: r.take(16), name: r.text(maxName)}
		b.people = append(b.people, p)
		return p.id
	})
	r.list(maxDevices, func() []byte {
		d := r.deviceEntry()
		b.devices = append(b.devices, d)
		return d.id
	})
	r.list(64, func() []byte { return r.vault(&b) })
	r.list(256, func() []byte {
		e := removed{id: r.take(32), person: r.take(16), record: r.take(publicKeySize), last: r.u64()}
		b.removed = append(b.removed, e)
		return e.id
	})
	r.list(512, func() []byte {
		key := r.b
		c := cutoff{vault: r.take(16), device: r.take(32), last: r.u64(), resume: r.u64()}
		if r.err == nil && c.resume != 0 && c.resume <= c.last {
			r.fail(malformedObject)
		}
		b.cutoffs = append(b.cutoffs, c)
		return key[:min(len(key), 56)]
	})
	if r.err == nil && len(b.devices) == 0 {
		r.fail(malformedObject)
	}
	if err := r.end(); err != nil {
		return b, err
	}
	return b, b.checkPeople()
}

// vault reads one shared vault with its access list and returns its identifier.
func (r *reader) vault(b *base) []byte {
	v := vault{id: r.take(16), number: r.u32(), pending: r.u8()}
	if r.err == nil && (v.number == 0 || v.pending > 1) {
		r.fail(malformedObject)
	}
	r.list(64, func() []byte {
		a := access{person: r.take(16), role: r.u8()}
		if r.err == nil && a.role != 1 && a.role != 2 {
			r.fail(malformedObject)
		}
		v.access = append(v.access, a)
		return a.person
	})
	b.vaults = append(b.vaults, v)
	return v.id
}

// checkPeople requires every person of a device and of an access entry to be listed.
func (b base) checkPeople() error {
	known := func(id []byte) bool {
		return slices.ContainsFunc(b.people, func(p person) bool { return bytes.Equal(p.id, id) })
	}
	for _, d := range b.devices {
		if !known(d.person) {
			return malformedObject
		}
	}
	for _, v := range b.vaults {
		for _, a := range v.access {
			if !known(a.person) {
				return malformedObject
			}
		}
	}
	return nil
}

func (b base) encode() []byte {
	out := slices.Concat([]byte{1}, b.group, b.linkDigest)
	out = binary.BigEndian.AppendUint64(out, b.version)
	out = binary.BigEndian.AppendUint32(out, b.keyNumber)
	out = appendText(append(out, b.keyCheck...), b.name)
	out = appendCount(out, len(b.regions))
	for _, region := range b.regions {
		out = binary.BigEndian.AppendUint16(out, region)
	}
	if b.spec >= 2 {
		out = appendText(out, b.relayList)
	}
	out = appendCount(out, len(b.people))
	for _, p := range b.people {
		out = appendText(append(out, p.id...), p.name)
	}
	out = appendCount(out, len(b.devices))
	for _, d := range b.devices {
		out = append(out, d.encode()...)
	}
	out = appendCount(out, len(b.vaults))
	for _, v := range b.vaults {
		out = append(binary.BigEndian.AppendUint32(append(out, v.id...), v.number), v.pending)
		out = appendCount(out, len(v.access))
		for _, a := range v.access {
			out = append(append(out, a.person...), a.role)
		}
	}
	out = appendCount(out, len(b.removed))
	for _, e := range b.removed {
		out = binary.BigEndian.AppendUint64(slices.Concat(out, e.id, e.person, e.record), e.last)
	}
	out = appendCount(out, len(b.cutoffs))
	for _, c := range b.cutoffs {
		out = binary.BigEndian.AppendUint64(slices.Concat(out, c.vault, c.device), c.last)
		out = binary.BigEndian.AppendUint64(out, c.resume)
	}
	return out
}

func (b base) device(id []byte) (device, bool) {
	i := slices.IndexFunc(b.devices, func(d device) bool { return bytes.Equal(d.id, id) })
	if i < 0 {
		return device{}, false
	}
	return b.devices[i], true
}

func (b base) isRemoved(id []byte) bool {
	return slices.ContainsFunc(b.removed, func(e removed) bool { return bytes.Equal(e.id, id) })
}

type addition struct {
	group, signer []byte
	entry         device
}

func parseAddition(body []byte) (addition, error) {
	r := &reader{b: body}
	r.format()
	a := addition{group: r.take(32), signer: r.take(32), entry: r.deviceEntry()}
	return a, r.end()
}

type update struct {
	group, device []byte
	counter       uint64
	networkKey    []byte
	region        uint16
	contact       []byte
}

func parseUpdate(body []byte) (update, error) {
	r := &reader{b: body}
	r.format()
	u := update{group: r.take(32), device: r.take(32), counter: r.u64(), networkKey: r.take(32), region: r.u16()}
	n := int(r.u16())
	if r.err == nil && n > maxContact {
		r.fail(limitExceeded)
	}
	if r.err == nil {
		u.contact = r.take(n)
	}
	if r.err == nil && u.counter == 0 {
		r.fail(malformedObject)
	}
	return u, r.end()
}

type confirmation struct {
	group, device, linkDigest []byte
	version                   uint64
	baseDigest                []byte
	keyNumber                 uint32
}

func parseConfirmation(body []byte) (confirmation, error) {
	r := &reader{b: body}
	r.format()
	c := confirmation{group: r.take(32), device: r.take(32), linkDigest: r.take(32), version: r.u64(),
		baseDigest: r.take(32), keyNumber: r.u32()}
	return c, r.end()
}

// Key message kinds of section 3.5.
const (
	keySessionPart = 1
	keyGroup       = 2
	keyVault       = 3
)

type keyMessage struct {
	group, linkDigest []byte
	kind              byte
	vault             []byte
	number            uint32
	recipient         []byte
	signerKind        byte
	signer, sealed    []byte
}

func parseKeyMessage(body []byte) (keyMessage, error) {
	r := &reader{b: body}
	r.format()
	m := keyMessage{group: r.take(32), linkDigest: r.take(32), kind: r.u8(), vault: r.take(16), number: r.u32(),
		recipient: r.take(32), signerKind: r.u8(), signer: r.take(32), sealed: r.take(sealedKeySize)}
	zeroVault := bytes.Equal(m.vault, make([]byte, 16))
	if r.err == nil && (m.kind < keySessionPart || m.kind > keyVault || m.signerKind < 1 || m.signerKind > 2 ||
		m.number == 0 || (m.kind != keyVault && !zeroVault)) {
		r.fail(malformedObject)
	}
	return m, r.end()
}

type notice struct {
	group, linkDigest []byte
	version           uint64
	device            []byte
	last              uint64
}

func parseRemoval(body []byte) (notice, error) {
	r := &reader{b: body}
	r.format()
	n := notice{group: r.take(32), linkDigest: r.take(32), version: r.u64(), device: r.take(32), last: r.u64()}
	return n, r.end()
}

// The reencode functions parse a body and encode its fields again.

func reencodeLink(body []byte, _ int) ([]byte, error) {
	l, err := parseLink(body)
	return l.encode(), err
}

func reencodeBase(body []byte, spec int) ([]byte, error) {
	b, err := parseBase(body, spec)
	if err != nil {
		return nil, err
	}
	return b.encode(), nil
}

func reencodeAddition(body []byte, _ int) ([]byte, error) {
	a, err := parseAddition(body)
	return slices.Concat([]byte{1}, a.group, a.signer, a.entry.encode()), err
}

func reencodeUpdate(body []byte, _ int) ([]byte, error) {
	u, err := parseUpdate(body)
	out := binary.BigEndian.AppendUint64(slices.Concat([]byte{1}, u.group, u.device), u.counter)
	out = binary.BigEndian.AppendUint16(append(out, u.networkKey...), u.region)
	return appendText(out, u.contact), err
}

func reencodeConfirmation(body []byte, _ int) ([]byte, error) {
	c, err := parseConfirmation(body)
	out := binary.BigEndian.AppendUint64(slices.Concat([]byte{1}, c.group, c.device, c.linkDigest), c.version)
	return binary.BigEndian.AppendUint32(append(out, c.baseDigest...), c.keyNumber), err
}

func reencodeKeyMessage(body []byte, _ int) ([]byte, error) {
	m, err := parseKeyMessage(body)
	out := append(slices.Concat([]byte{1}, m.group, m.linkDigest), m.kind)
	out = binary.BigEndian.AppendUint32(append(out, m.vault...), m.number)
	out = append(append(out, m.recipient...), m.signerKind)
	return slices.Concat(out, m.signer, m.sealed), err
}

func reencodeRemoval(body []byte, _ int) ([]byte, error) {
	n, err := parseRemoval(body)
	out := binary.BigEndian.AppendUint64(slices.Concat([]byte{1}, n.group, n.linkDigest), n.version)
	return binary.BigEndian.AppendUint64(append(out, n.device...), n.last), err
}

func reencodeLeave(body []byte, _ int) ([]byte, error) {
	r := &reader{b: body}
	r.format()
	group, dev, last := r.take(32), r.take(32), r.u64()
	return binary.BigEndian.AppendUint64(slices.Concat([]byte{1}, group, dev), last), r.end()
}

func reencodeAccept(body []byte, _ int) ([]byte, error) {
	r := &reader{b: body}
	r.format()
	group, current, target, key := r.take(32), r.take(32), r.take(32), r.take(publicKeySize)
	return slices.Concat([]byte{1}, group, current, target, key), r.end()
}

// verify checks an ML-DSA-65 signature with an empty context over the message of G-02.
func verify(publicKey []byte, label string, body, sig []byte) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
	if err != nil {
		return badSignature
	}
	if err := mldsa.Verify(pk, infoBytes(label, body), sig, nil); err != nil {
		return badSignature
	}
	return nil
}

// split separates the body of a signed object of a fixed size from its signature.
func split(signed []byte, size int) (body, sig []byte, err error) {
	if len(signed) > size {
		return nil, nil, limitExceeded
	}
	if len(signed) != size {
		return nil, nil, malformedObject
	}
	return signed[:size-signatureSize], signed[size-signatureSize:], nil
}

// splitVariable separates an object of a variable size with a size limit.
func splitVariable(signed []byte, limit int) (body, sig []byte, err error) {
	if len(signed) > limit {
		return nil, nil, limitExceeded
	}
	if len(signed) < signatureSize {
		return nil, nil, malformedObject
	}
	cut := len(signed) - signatureSize
	return signed[:cut], signed[cut:], nil
}

// ceiling is the highest key number of recovery number r (section 3.1, version 2).
func ceiling(r uint32) uint64 { return 1<<31 + uint64(r)<<25 }

// recoveryKeyNumber is G-21: the last key number plus 1 plus the first 3 bytes of the digest.
func recoveryKeyNumber(last uint32, digest []byte) uint32 {
	return last + 1 + (uint32(digest[0])<<16 | uint32(digest[1])<<8 | uint32(digest[2]))
}

// addLink checks a signed link against the links of a chain and returns the
// chain that ends in it: the links up to its previous link, then the link (G-04).
func addLink(chain []link, signed []byte, spec int) ([]link, error) {
	body, sig, err := split(signed, linkBodySize+signatureSize)
	if err != nil {
		return nil, err
	}
	l, err := parseLink(body)
	if err != nil {
		return nil, err
	}
	if l.kind == kindCreate {
		return addCreate(chain, l, body, sig)
	}
	if len(chain) == 0 {
		return nil, brokenChain
	}
	if !bytes.Equal(l.group, chain[0].digest) {
		return nil, wrongGroup
	}
	i := slices.IndexFunc(chain, func(p link) bool { return bytes.Equal(p.digest, l.previous) })
	if i < 0 {
		return nil, brokenChain
	}
	prev := chain[i]
	want := prev.recovery
	if l.kind == kindRecovery {
		want++
	}
	if l.serial != prev.serial+1 || l.recovery != want {
		return nil, brokenChain
	}
	if l.serial > maxChain {
		return nil, limitExceeded
	}
	if err := checkLinkSignature(chain[:i+1], l, body, sig); err != nil {
		return nil, err
	}
	if err := checkLinkRules(prev, l, spec); err != nil {
		return nil, err
	}
	return append(slices.Clone(chain[:i+1]), l), nil
}

// The last key number of a create link is 0 (section 3.1). Any other value is an unused
// field that is not zero (G-01), so the link is malformed. The ceiling of G-21 cannot
// be reached here.
func addCreate(chain []link, l link, body, sig []byte) ([]link, error) {
	zero := make([]byte, 32)
	if !bytes.Equal(l.group, zero) || !bytes.Equal(l.previous, zero) || l.lastKey != 0 {
		return nil, malformedObject
	}
	if len(chain) != 0 || l.serial != 1 || l.recovery != 0 {
		return nil, brokenChain
	}
	if err := verify(l.signingKey, "sign-link", body, sig); err != nil {
		return nil, err
	}
	return []link{l}, nil
}

// checkLinkSignature checks the key of G-03 and tells a replaced kit apart (G-11).
// upToPrevious ends with the previous link.
func checkLinkSignature(upToPrevious []link, l link, body, sig []byte) error {
	prev := upToPrevious[len(upToPrevious)-1]
	if l.kind == kindHandover {
		return verify(prev.signingKey, "sign-link", body, sig)
	}
	if verify(prev.recoveryKey, "sign-link", body, sig) == nil {
		return nil
	}
	for _, earlier := range upToPrevious[:len(upToPrevious)-1] {
		if verify(earlier.recoveryKey, "sign-link", body, sig) == nil {
			return replacedRecovery
		}
	}
	return badSignature
}

// checkLinkRules applies the ceiling and then the rules on kept or changed keys.
func checkLinkRules(prev, l link, spec int) error {
	sameSigning := bytes.Equal(prev.signingKey, l.signingKey)
	sameAdmin := bytes.Equal(prev.admin, l.admin)
	sameRecovery := bytes.Equal(prev.recoveryKey, l.recoveryKey)
	sameBox := bytes.Equal(prev.recoveryBox, l.recoveryBox)
	signedUnder := l.recovery
	if l.kind == kindRecovery {
		signedUnder--
	}
	if spec >= 2 && uint64(l.lastKey) > ceiling(signedUnder) {
		return limitExceeded
	}
	switch {
	case l.kind == kindHandover && (!sameRecovery || !sameBox):
		return recoveryChanged
	case l.kind == kindHandover && (sameSigning || sameAdmin):
		return brokenChain
	case l.kind == kindRecovery && (sameRecovery || sameBox):
		return recoveryReused
	case l.kind == kindRecovery && sameSigning && !sameAdmin:
		return brokenChain
	}
	return nil
}

// lastRecovery returns the index of the last recovery link, or 0 (the create link).
func lastRecovery(chain []link) int {
	for i := len(chain) - 1; i > 0; i-- {
		if chain[i].kind == kindRecovery {
			return i
		}
	}
	return 0
}

// wins reports whether chain a wins over the different chain b (G-10).
func wins(a, b []link) bool {
	la, lb := a[len(a)-1], b[len(b)-1]
	if la.recovery != lb.recovery {
		return la.recovery > lb.recovery
	}
	if c := bytes.Compare(a[lastRecovery(a)].digest, b[lastRecovery(b)].digest); c != 0 {
		return c < 0
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := bytes.Compare(a[i].digest, b[i].digest); c != 0 {
			return c < 0
		}
	}
	return len(a) > len(b)
}

// checkBase checks a signed base against a chain, in the order of section 14.
func checkBase(chain []link, signed []byte, spec int) (base, error) {
	body, sig, err := splitVariable(signed, maxBaseSize)
	if err != nil {
		return base{}, err
	}
	b, err := parseBase(body, spec)
	if err != nil {
		return b, err
	}
	last := chain[len(chain)-1]
	if !bytes.Equal(b.group, chain[0].digest) {
		return b, wrongGroup
	}
	if !bytes.Equal(b.linkDigest, last.digest) {
		return b, staleLink
	}
	if err := verify(last.signingKey, "sign-base", body, sig); err != nil {
		return b, err
	}
	if _, ok := b.device(last.admin); !ok {
		return b, adminMissing
	}
	for _, d := range b.devices {
		if b.isRemoved(d.id) {
			return b, removedDevice
		}
	}
	if spec >= 2 && overCeiling(b, ceiling(last.recovery)) {
		return b, limitExceeded
	}
	lowest := max(last.lastKey, 1)
	if last.kind == kindRecovery {
		lowest = recoveryKeyNumber(last.lastKey, last.digest)
	}
	if b.keyNumber < lowest {
		return b, keyNumberTooLow
	}
	return b, nil
}

func overCeiling(b base, limit uint64) bool {
	return uint64(b.keyNumber) > limit ||
		slices.ContainsFunc(b.vaults, func(v vault) bool { return uint64(v.number) > limit })
}

// evaluateAdditions evaluates a set of additions against a base (G-13) and
// returns the first refusal of the set.
func evaluateAdditions(chain []link, b base, set [][]byte) error {
	type candidate struct {
		a            addition
		body, digest []byte
	}
	var rest []candidate
	var first error
	refuse := func(e error) {
		if first == nil {
			first = e
		}
	}
	for _, signed := range set {
		body, sig, err := splitVariable(signed, maxAdditionSize)
		if err != nil {
			return err
		}
		a, err := parseAddition(body)
		if err != nil {
			return err
		}
		if !bytes.Equal(a.group, chain[0].digest) {
			return wrongGroup
		}
		if _, ok := b.device(a.entry.id); ok {
			continue
		}
		signer, known := b.device(a.signer)
		switch {
		case b.isRemoved(a.entry.id):
			refuse(removedDevice)
		case b.isRemoved(a.signer):
			refuse(additionByRemoved)
		case !known:
			refuse(unknownSigner)
		case verify(signer.record, "sign-addition", body, sig) != nil:
			refuse(badSignature)
		case !bytes.Equal(a.entry.person, signer.person):
			refuse(otherPerson)
		default:
			rest = append(rest, candidate{a, body, hashInfo("sign-addition", body)})
		}
	}
	slices.SortFunc(rest, func(x, y candidate) int { return bytes.Compare(x.digest, y.digest) })
	taken := map[string][]byte{}
	for _, c := range rest {
		id := string(c.a.entry.id)
		switch old, ok := taken[id]; {
		case ok && !bytes.Equal(old, c.body):
			refuse(additionConflict)
		case !ok && len(b.devices)+len(taken) >= maxDevices:
			refuse(limitExceeded)
		default:
			taken[id] = c.body
		}
	}
	return first
}

// checkKeyMessage checks a key message for the recipient (G-28 to G-32). With
// a receiving seed it also opens the sealed key and tests the key check.
func checkKeyMessage(chain []link, b base, recipient, signed, receivingSeed []byte) error {
	body, sig, err := split(signed, keyMessageSize)
	if err != nil {
		return err
	}
	m, err := parseKeyMessage(body)
	if err != nil {
		return err
	}
	if !bytes.Equal(m.group, chain[0].digest) {
		return wrongGroup
	}
	at := slices.IndexFunc(chain, func(l link) bool { return bytes.Equal(l.digest, m.linkDigest) })
	if at < 0 {
		return staleLink
	}
	signer, known := b.device(m.signer)
	signingKey := chain[at].signingKey
	if m.signerKind == 1 && !bytes.Equal(m.signer, chain[at].admin) {
		return unknownSigner
	}
	if m.signerKind == 2 {
		if !known || b.isRemoved(m.signer) {
			return unknownSigner
		}
		signingKey = signer.record
	}
	if err := verify(signingKey, "sign-key", body, sig); err != nil {
		return err
	}
	if !bytes.Equal(m.recipient, recipient) {
		return wrongRecipient
	}
	if err := checkAccessAndNumber(chain, b, m, at, signer); err != nil {
		return err
	}
	if receivingSeed == nil {
		return nil
	}
	return openKey(b, m, receivingSeed)
}

// checkAccessAndNumber applies G-31, G-32 and G-29.
func checkAccessAndNumber(chain []link, b base, m keyMessage, at int, signer device) error {
	to, listed := b.device(m.recipient)
	if !listed || (m.signerKind == 2 && !bytes.Equal(signer.person, to.person)) {
		return noAccess
	}
	current, pending := b.keyNumber, false
	if m.kind == keyVault {
		i := slices.IndexFunc(b.vaults, func(v vault) bool { return bytes.Equal(v.id, m.vault) })
		if i < 0 {
			if m.signerKind != 2 {
				return noAccess
			}
			return nil // a personal vault
		}
		v := b.vaults[i]
		if !slices.ContainsFunc(v.access, func(a access) bool { return bytes.Equal(a.person, to.person) }) {
			return noAccess
		}
		current, pending = v.number, v.pending == 1
	}
	if m.number > current || (m.kind == keySessionPart && m.number != current) {
		return wrongKeyNumber
	}
	if m.signerKind != 1 || m.number < current || pending {
		return nil
	}
	oldest := len(chain) - 1
	if m.kind == keyVault {
		oldest = lastRecovery(chain)
	}
	if at < oldest {
		return staleLink
	}
	return nil
}

// openKey opens the sealed key with crypto/hpke (P-50 to P-54) and tests a session part.
func openKey(b base, m keyMessage, seed []byte) error {
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return fmt.Errorf("receiving seed: %w", err)
	}
	labels := map[byte]string{keySessionPart: "deliver-session-part", keyGroup: "deliver-group-key", keyVault: "deliver-vault-key"}
	info := infoBytes(labels[m.kind], binary.BigEndian.AppendUint32(slices.Clone(m.recipient), m.number))
	const encSize = 1120
	rec, err := hpke.NewRecipient(m.sealed[:encSize], sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return keyNotOpened
	}
	key, err := rec.Open(nil, m.sealed[encSize:])
	if err != nil {
		return keyNotOpened
	}
	if m.kind == keySessionPart {
		return checkSessionPart(key, b.keyCheck)
	}
	return nil
}

func checkSessionPart(part, keyCheck []byte) error {
	got, err := derive(part, "key-check", nil)
	if err != nil {
		return err
	}
	if !hmac.Equal(got, keyCheck) {
		return keyCheckFailed
	}
	return nil
}

// checkConfirmation checks a signed confirmation under the last link.
func checkConfirmation(chain []link, b base, signed []byte) (confirmation, error) {
	body, sig, err := split(signed, confirmationSize)
	if err != nil {
		return confirmation{}, err
	}
	c, err := parseConfirmation(body)
	if err != nil {
		return c, err
	}
	if !bytes.Equal(c.group, chain[0].digest) {
		return c, wrongGroup
	}
	if !bytes.Equal(c.linkDigest, chain[len(chain)-1].digest) {
		return c, staleLink
	}
	d, ok := b.device(c.device)
	if !ok {
		return c, unknownSigner
	}
	return c, verify(d.transport, "sign-confirmation", body, sig)
}

// checkUpdate checks a signed device update of a listed device.
func checkUpdate(chain []link, b base, signed []byte) (update, []byte, error) {
	body, sig, err := splitVariable(signed, maxUpdateSize)
	if err != nil {
		return update{}, nil, err
	}
	u, err := parseUpdate(body)
	if err != nil {
		return u, nil, err
	}
	if !bytes.Equal(u.group, chain[0].digest) {
		return u, nil, wrongGroup
	}
	d, ok := b.device(u.device)
	if !ok {
		return u, nil, unknownSigner
	}
	return u, hashInfo("sign-update", body), verify(d.transport, "sign-update", body, sig)
}

// checkRecord applies the cut-offs and removed entries to one record number (G-18).
func checkRecord(b base, vaultID, deviceID []byte, number uint64) error {
	for _, e := range b.removed {
		if bytes.Equal(e.id, deviceID) && number > e.last {
			return recordAfterCutoff
		}
	}
	for _, c := range b.cutoffs {
		if bytes.Equal(c.vault, vaultID) && bytes.Equal(c.device, deviceID) && number > c.last &&
			(c.resume == 0 || number < c.resume) {
			return recordAfterCutoff
		}
	}
	return nil
}

// checkRemovalPayload is what a removed device does with a REMOVAL_NOTICE (G-19).
func checkRemovalPayload(held []link, own, payload []byte, spec int) error {
	if len(payload) < removalSize+1 {
		return malformedObject
	}
	count := int(payload[removalSize])
	const size = linkBodySize + signatureSize
	if count > maxNoticeLinks {
		return limitExceeded
	}
	if len(payload) != removalSize+1+count*size {
		return malformedObject
	}
	chain := held
	for i := range count {
		at := removalSize + 1 + i*size
		next, err := addLink(chain, payload[at:at+size], spec)
		if err != nil {
			return err
		}
		chain = next
	}
	if !slices.EqualFunc(chain, held, sameLink) && !wins(chain, held) {
		return lostFork
	}
	body, sig := payload[:removalSize-signatureSize], payload[removalSize-signatureSize:removalSize]
	n, err := parseRemoval(body)
	if err != nil {
		return err
	}
	last := chain[len(chain)-1]
	switch {
	case !bytes.Equal(n.group, chain[0].digest):
		return wrongGroup
	case !bytes.Equal(n.linkDigest, last.digest):
		return staleLink
	}
	if err := verify(last.signingKey, "sign-removal", body, sig); err != nil {
		return err
	}
	if !bytes.Equal(n.device, own) {
		return wrongRecipient
	}
	return nil
}

func sameLink(a, b link) bool { return bytes.Equal(a.digest, b.digest) }

// frameLimits gives the lowest and highest payload length of each frame type
// (Table 2 of PEER_SPEC.md, G-48 and section 12).
var frameLimits = map[byte][2]uint64{
	0x01: {36, 36}, 0x02: {8, 8}, 0x03: {16, 16}, 0x04: {2, 2}, 0x05: {1, 65536},
	0x10: {1, 65536}, 0x11: {112, 112}, 0x12: {10, 65009}, 0x13: {0, 0}, 0x14: {confirmationSize, confirmationSize},
	0x15: {64, 64}, 0x16: {acceptSize, acceptSize},
	0x20: {32, 32}, 0x21: {32, 32}, 0x22: {6370, 6470}, 0x23: {1, 1}, 0x24: {0, 0}, 0x25: {10, 65009},
	0x26: {confirmationSize, confirmationSize},
}

// checkFrame applies the check order of P-24 up to the length of the payload.
func checkFrame(allowed, data []byte) error {
	const header = 6
	if len(data) < header {
		return malformedMessage
	}
	if data[0] != 1 {
		return refusal("UNKNOWN_VERSION")
	}
	limits, known := frameLimits[data[1]]
	if !known {
		return malformedMessage
	}
	length := uint64(binary.BigEndian.Uint32(data[2:header]))
	switch {
	case length > limits[1]:
		return messageTooLong
	case !bytes.Contains(allowed, data[1:2]):
		return messageOutOfOrder
	case length < limits[0] || length+header != uint64(len(data)):
		return malformedMessage
	}
	return nil
}

// checkInvitation judges one use of an invitation (G-55).
func checkInvitation(created, now uint64, failures, used, cancelled byte) error {
	switch {
	case used != 0:
		return invitationUsed
	case cancelled != 0:
		return invitationCancel
	case failures >= maxFailedProofs:
		return tooManyAttempts
	case now >= created && now-created >= invitationLifeMS:
		return invitationExpired
	}
	return nil
}

// exampleChain builds the chain from the inputs link_create, link_handover and link_recovery.
func exampleChain(in inputs, spec int) ([]link, error) {
	var chain []link
	for _, name := range []string{"link_create", "link_handover", "link_recovery"} {
		signed, ok := in[name]
		if !ok {
			continue
		}
		next, err := addLink(chain, signed, spec)
		if err != nil {
			return nil, fmt.Errorf("input %s is not a valid link: %w", name, err)
		}
		chain = next
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("no create link")
	}
	return chain, nil
}

// judge returns the refusal of one invalid example, nil when it is accepted, or
// another error when the example cannot be judged.
func judge(in inputs, spec int) error {
	has := func(name string) bool { _, ok := in[name]; return ok }
	switch {
	case has("frame"):
		return checkFrame(in["allowed_types"], in["frame"])
	case has("mac"), has("certificate_key"), has("own_number"), has("created_ms"), has("session_part"):
		return judgeAlone(in)
	case has("link") && !has("link_create"):
		// A link that is judged alone: it does not parse.
		_, err := addLink(nil, in["link"], spec)
		return err
	}
	chain, err := exampleChain(in, spec)
	if err != nil {
		return err
	}
	switch {
	case has("payload"):
		return checkRemovalPayload(chain, in["own_device"], in["payload"], spec)
	case has("sender"):
		if !bytes.Equal(in["sender"], chain[len(chain)-1].admin) {
			return notAdmin
		}
		return nil
	case has("other_link"):
		other, err := addLink(chain[:1], in["other_link"], spec)
		if err != nil {
			return err
		}
		if !wins(other, chain) {
			return lostFork
		}
		return nil
	case has("link"):
		_, err := addLink(chain, in["link"], spec)
		return err
	}
	return judgeUnderBase(chain, in, spec)
}

// judgeAlone judges the examples that need no chain: join, invitation and key check.
func judgeAlone(in inputs) error {
	switch {
	case in["mac"] != nil:
		want := joinMAC(in["proof_key"], "join-proof-newcomer", in["exporter"], in["newcomer_id"], in["inviter_id"])
		if !hmac.Equal(in["mac"], want) {
			return wrongCode
		}
	case in["certificate_key"] != nil:
		opening := in["opening"]
		if !hmac.Equal(in["commitment"], hashInfo("join-commit-newcomer", in["exporter"], opening)) {
			return commitMismatch
		}
		r := &reader{b: opening}
		r.take(32)
		r.text(maxDeviceName)
		if key := r.take(publicKeySize); r.err != nil || !bytes.Equal(key, in["certificate_key"]) {
			return identityMismatch
		}
	case in["own_number"] != nil:
		if !bytes.Equal(in["own_number"], in["other_number"]) {
			return numbersDiffer
		}
	case in["session_part"] != nil:
		return checkSessionPart(in["session_part"], in["key_check"])
	default:
		r := &reader{b: slices.Concat(in["created_ms"], in["now_ms"], in["failures"], in["used"], in["cancelled"])}
		created, now := r.u64(), r.u64()
		failures, used, cancelled := r.u8(), r.u8(), r.u8()
		if err := r.end(); err != nil {
			return fmt.Errorf("invitation inputs: %w", err)
		}
		return checkInvitation(created, now, failures, used, cancelled)
	}
	return nil
}

// judgeUnderBase judges the examples that are a base or need one.
func judgeUnderBase(chain []link, in inputs, spec int) error {
	name := "base"
	if in["held_base"] != nil {
		name = "held_base"
	}
	b, err := checkBase(chain, in[name], spec)
	if err != nil {
		return err
	}
	switch {
	case in["key_message"] != nil:
		return checkKeyMessage(chain, b, in["recipient"], in["key_message"], in["receiving_seed"])
	case in["held_base"] != nil:
		return judgeNextBase(chain, b, in["next_base"], spec)
	case in["held_key_check"] != nil:
		if !bytes.Equal(b.keyCheck, in["held_key_check"]) {
			return keysMissing
		}
	case in["addition"] != nil:
		return evaluateAdditions(chain, b, [][]byte{in["addition"]})
	case in["first_addition"] != nil:
		return evaluateAdditions(chain, b, [][]byte{in["first_addition"], in["second_addition"]})
	case in["held_update"] != nil:
		return judgeUpdates(chain, b, in["held_update"], in["next_update"])
	case in["own_confirmation"] != nil:
		return judgeConfirmations(chain, b, in["own_confirmation"], in["other_confirmation"])
	case in["vault"] != nil:
		if len(in["number"]) != 8 {
			return fmt.Errorf("record number of %d bytes", len(in["number"]))
		}
		return checkRecord(b, in["vault"], in["device"], binary.BigEndian.Uint64(in["number"]))
	}
	return nil
}

// judgeNextBase applies G-12 to a second base under the same link.
func judgeNextBase(chain []link, held base, signed []byte, spec int) error {
	next, err := checkBase(chain, signed, spec)
	switch {
	case err != nil:
		return err
	case next.version < held.version:
		return olderVersion
	case next.version == held.version && bytes.Compare(next.digest, held.digest) > 0:
		return sameVersionLost
	}
	return nil
}

// judgeUpdates applies G-15: the highest counter wins, then the lower digest.
func judgeUpdates(chain []link, b base, heldSigned, nextSigned []byte) error {
	held, heldDigest, err := checkUpdate(chain, b, heldSigned)
	if err != nil {
		return err
	}
	next, nextDigest, err := checkUpdate(chain, b, nextSigned)
	if err != nil {
		return err
	}
	if next.counter < held.counter || (next.counter == held.counter && bytes.Compare(nextDigest, heldDigest) > 0) {
		return oldCounter
	}
	return nil
}

// judgeConfirmations applies G-49: both name the same link, base and key number.
func judgeConfirmations(chain []link, b base, own, other []byte) error {
	x, err := checkConfirmation(chain, b, own)
	if err != nil {
		return err
	}
	y, err := checkConfirmation(chain, b, other)
	if err != nil {
		return err
	}
	if !bytes.Equal(x.linkDigest, y.linkDigest) || !bytes.Equal(x.baseDigest, y.baseDigest) || x.keyNumber != y.keyNumber {
		return listDiffers
	}
	return nil
}

// checkInvalid judges every invalid example of a file and writes one line each.
// It returns the number of differences.
func checkInvalid(w io.Writer, file string, vf *vectorFile) (int, error) {
	diffs := 0
	seen := map[string]bool{}
	for _, example := range vf.Invalid {
		if seen[example.Name] {
			emit(w, "%s %s DUPLICATE example\n", file, example.Name)
			diffs++
			continue
		}
		seen[example.Name] = true
		in, err := resolveInputs(example.Inputs, vf.values)
		if err != nil {
			emit(w, "%s %s ERROR %v\n", file, example.Name, err)
			diffs++
			continue
		}
		var got refusal
		err = judge(in, vf.Version)
		switch {
		case err == nil:
			got = "ACCEPTED"
		case !errors.As(err, &got):
			emit(w, "%s %s ERROR %v\n", file, example.Name, err)
			diffs++
			continue
		}
		if string(got) != example.Rule {
			emit(w, "%s %s DIFFERENT expected %s calculated %s\n", file, example.Name, example.Rule, got)
			diffs++
			continue
		}
		emit(w, "%s %s %s\n", file, example.Name, got)
	}
	return diffs, nil
}
