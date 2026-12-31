// groups_check.go is a reference checker of PEER_GROUPS_SPEC.md: the refusal
// names, the bounded decoders, the rules of the chain, base, additions, key
// messages, removal, handover, recovery session and joining, and the frame check
// of PEER_SPEC P-24. It does not read files or write output. The only state it
// keeps between calls is a memo of signature checks that succeeded, and what a
// caller puts into a groupState.
//
// Which chain, base and additions are in force is a function of the set of valid
// objects received. No function that chooses between them takes a confirmation,
// a clock or an arrival order as input.
//
// Inputs: the bytes of objects and frames. Outputs: a decoded value, or a
// refusalError whose rule is one of the 41 names of the table. Calls: the
// encoders and derivations of groups.go.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// refusal is the name of a refusal rule. The value is the name used in the
// table of PEER_GROUPS_SPEC.md section 14, and in the invalid examples.
type refusal string

// The 41 refusal names, in the order of the table.
const (
	refusalUnknownFormat       refusal = "UNKNOWN_FORMAT"
	refusalMalformedObject     refusal = "MALFORMED_OBJECT"
	refusalLimitExceeded       refusal = "LIMIT_EXCEEDED"
	refusalWrongGroup          refusal = "WRONG_GROUP"
	refusalBadSignature        refusal = "BAD_SIGNATURE"
	refusalBrokenChain         refusal = "BROKEN_CHAIN"
	refusalRecoveryKeyChanged  refusal = "RECOVERY_KEY_CHANGED"
	refusalRecoveryKeyReused   refusal = "RECOVERY_KEY_REUSED"
	refusalReplacedRecoveryKey refusal = "REPLACED_RECOVERY_KEY"
	refusalLostFork            refusal = "LOST_FORK"
	refusalStaleLink           refusal = "STALE_LINK"
	refusalOlderVersion        refusal = "OLDER_VERSION"
	refusalSameVersionLost     refusal = "SAME_VERSION_LOST"
	refusalKeyNumberTooLow     refusal = "KEY_NUMBER_TOO_LOW"
	refusalAdminMissing        refusal = "ADMIN_MISSING"
	refusalRemovedDevice       refusal = "REMOVED_DEVICE"
	refusalUnknownSigner       refusal = "UNKNOWN_SIGNER"
	refusalAdditionByRemoved   refusal = "ADDITION_BY_REMOVED_DEVICE"
	refusalOtherPerson         refusal = "OTHER_PERSON"
	refusalAdditionConflict    refusal = "ADDITION_CONFLICT"
	refusalOldCounter          refusal = "OLD_COUNTER"
	refusalWrongRecipient      refusal = "WRONG_RECIPIENT"
	refusalNoAccess            refusal = "NO_ACCESS"
	refusalWrongKeyNumber      refusal = "WRONG_KEY_NUMBER"
	refusalKeyNotOpened        refusal = "KEY_NOT_OPENED"
	refusalKeyCheckFailed      refusal = "KEY_CHECK_FAILED"
	refusalKeysMissing         refusal = "KEYS_MISSING"
	refusalListDiffers         refusal = "LIST_DIFFERS"
	refusalRecordAfterCutoff   refusal = "RECORD_AFTER_CUTOFF"
	refusalNotAdmin            refusal = "NOT_ADMIN"
	refusalWrongCode           refusal = "WRONG_CODE"
	refusalCommitmentMismatch  refusal = "COMMITMENT_MISMATCH"
	refusalIdentityMismatch    refusal = "IDENTITY_MISMATCH"
	refusalNumbersDiffer       refusal = "NUMBERS_DIFFER"
	refusalInvitationUsed      refusal = "INVITATION_USED"
	refusalInvitationExpired   refusal = "INVITATION_EXPIRED"
	refusalTooManyAttempts     refusal = "TOO_MANY_ATTEMPTS"
	refusalInvitationCancelled refusal = "INVITATION_CANCELLED"
	refusalMessageTooLong      refusal = "MESSAGE_TOO_LONG"
	refusalMessageOutOfOrder   refusal = "MESSAGE_OUT_OF_ORDER"
	refusalMalformedMessage    refusal = "MALFORMED_MESSAGE"
)

// refusals lists every refusal name in the order of the table of section 14.
var refusals = []refusal{
	refusalUnknownFormat, refusalMalformedObject, refusalLimitExceeded,
	refusalWrongGroup, refusalBadSignature, refusalBrokenChain,
	refusalRecoveryKeyChanged, refusalRecoveryKeyReused, refusalReplacedRecoveryKey,
	refusalLostFork, refusalStaleLink, refusalOlderVersion, refusalSameVersionLost,
	refusalKeyNumberTooLow, refusalAdminMissing, refusalRemovedDevice,
	refusalUnknownSigner, refusalAdditionByRemoved, refusalOtherPerson,
	refusalAdditionConflict, refusalOldCounter, refusalWrongRecipient, refusalNoAccess,
	refusalWrongKeyNumber, refusalKeyNotOpened, refusalKeyCheckFailed, refusalKeysMissing,
	refusalListDiffers, refusalRecordAfterCutoff, refusalNotAdmin, refusalWrongCode,
	refusalCommitmentMismatch, refusalIdentityMismatch, refusalNumbersDiffer,
	refusalInvitationUsed, refusalInvitationExpired, refusalTooManyAttempts,
	refusalInvitationCancelled, refusalMessageTooLong, refusalMessageOutOfOrder,
	refusalMalformedMessage,
}

// errUnknownVersion reports a frame of another protocol version. Its code is
// UNKNOWN_VERSION of PEER_SPEC.md, which is not a name of the table.
var errUnknownVersion = errors.New("UNKNOWN_VERSION: frame version is not known")

// refusalError reports a refused object or frame. The detail names the field
// that failed. It never holds key bytes, secrets or the join number.
type refusalError struct {
	rule   refusal
	detail string
}

func (e *refusalError) Error() string {
	return fmt.Sprintf("%s: %s", e.rule, e.detail)
}

// refuse returns a refusalError for the rule with a fixed detail text.
func refuse(rule refusal, detail string) error {
	return &refusalError{rule: rule, detail: detail}
}

// refusalOf returns the rule of a refusal in err, if there is one.
func refusalOf(err error) (refusal, bool) {
	var re *refusalError
	if errors.As(err, &re) {
		return re.rule, true
	}
	return "", false
}

// decoder reads a byte slice from the front. Every read checks the bounds, so a
// short or long input gives a refusal and never a panic.
type decoder struct {
	b   []byte
	off int
}

func newDecoder(b []byte) *decoder {
	return &decoder{b: b}
}

// take returns the next n bytes. It refuses with MALFORMED_OBJECT when fewer remain.
func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.b)-d.off {
		return nil, refuse(refusalMalformedObject, "field is shorter than its length")
	}
	out := d.b[d.off : d.off+n]
	d.off += n
	return out, nil
}

func (d *decoder) u8() (uint8, error) {
	b, err := d.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (d *decoder) u16() (uint16, error) {
	b, err := d.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (d *decoder) u32() (uint32, error) {
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (d *decoder) u64() (uint64, error) {
	b, err := d.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// text reads a 2-byte length and UTF-8 text of at most max bytes. A longer
// text is LIMIT_EXCEEDED, and invalid UTF-8 is MALFORMED_OBJECT.
func (d *decoder) text(max int) (string, error) {
	n, err := d.u16()
	if err != nil {
		return "", err
	}
	if int(n) > max {
		return "", refuse(refusalLimitExceeded, "text is over its limit")
	}
	b, err := d.take(int(n))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", refuse(refusalMalformedObject, "text is not UTF-8")
	}
	return string(b), nil
}

// count reads a 2-byte element count of at most max. A larger count is LIMIT_EXCEEDED.
func (d *decoder) count(max int) (int, error) {
	n, err := d.u16()
	if err != nil {
		return 0, err
	}
	if int(n) > max {
		return 0, refuse(refusalLimitExceeded, "count is over its limit")
	}
	return int(n), nil
}

// end refuses with MALFORMED_OBJECT when bytes remain after the last field.
func (d *decoder) end() error {
	if d.off != len(d.b) {
		return refuse(refusalMalformedObject, "trailing bytes")
	}
	return nil
}

// splitSigned separates an object into its body and its signature. The input must
// be longer than the signature. Every signed object ends with the signature.
func splitSigned(signed []byte) (body, signature []byte, err error) {
	if len(signed) <= signatureLength {
		return nil, nil, refuse(refusalMalformedObject, "signed object is shorter than its signature")
	}
	cut := len(signed) - signatureLength
	return signed[:cut], signed[cut:], nil
}

// fields reads the fields of a body and keeps the first error, so that a decoder
// reads all fields and checks the error once.
type fields struct {
	d   *decoder
	err error
}

func (f *fields) bytes(n int) []byte {
	if f.err != nil {
		return nil
	}
	b, err := f.d.take(n)
	f.err = err
	return b
}

func (f *fields) u8() uint8 {
	if f.err != nil {
		return 0
	}
	v, err := f.d.u8()
	f.err = err
	return v
}

func (f *fields) u16() uint16 {
	if f.err != nil {
		return 0
	}
	v, err := f.d.u16()
	f.err = err
	return v
}

func (f *fields) u32() uint32 {
	if f.err != nil {
		return 0
	}
	v, err := f.d.u32()
	f.err = err
	return v
}

func (f *fields) u64() uint64 {
	if f.err != nil {
		return 0
	}
	v, err := f.d.u64()
	f.err = err
	return v
}

func (f *fields) text(max int) string {
	if f.err != nil {
		return ""
	}
	v, err := f.d.text(max)
	f.err = err
	return v
}

func (f *fields) count(max int) int {
	if f.err != nil {
		return 0
	}
	n, err := f.d.count(max)
	f.err = err
	return n
}

// require records a refusal when the condition does not hold.
func (f *fields) require(ok bool, rule refusal, detail string) {
	if f.err == nil && !ok {
		f.err = refuse(rule, detail)
	}
}

func (f *fields) format() {
	v := f.u8()
	f.require(v == objectFormat, refusalUnknownFormat, "format is not known")
}

func (f *fields) finish() error {
	if f.err != nil {
		return f.err
	}
	return f.d.end()
}

// ascending refuses a key that is not above the key before it, so that a list is
// sorted and has no duplicates.
func (f *fields) ascending(prev *[]byte, key []byte) {
	f.require(*prev == nil || bytes.Compare(*prev, key) < 0, refusalMalformedObject, "list is not sorted or has a duplicate")
	*prev = key
}

func allZero(b []byte) bool {
	return bytes.Equal(b, make([]byte, len(b)))
}

// openFixed splits a signed object of a fixed size.
func openFixed(raw []byte, size int) (body, sig []byte, err error) {
	if len(raw) != size {
		return nil, nil, refuse(refusalMalformedObject, "object has the wrong length")
	}
	return splitSigned(raw)
}

// openBounded splits a signed object of a variable size of at most max bytes.
func openBounded(raw []byte, max int) (body, sig []byte, err error) {
	if len(raw) > max {
		return nil, nil, refuse(refusalLimitExceeded, "object is over the limit of its kind")
	}
	return splitSigned(raw)
}

// verified remembers the signature checks that succeeded. The check is a pure
// function, so the memo changes no result.
var verified sync.Map

// verifyObject checks the signature of a body under a label.
func verifyObject(pub []byte, label string, body, sig []byte) error {
	message := signedMessage(label, body)
	key := sha256.Sum256(join(pub, message, sig))
	if _, ok := verified.Load(key); ok {
		return nil
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return refuse(refusalBadSignature, "signing key is not valid")
	}
	if err := mldsa.Verify(pk, message, sig, nil); err != nil {
		return refuse(refusalBadSignature, "signature does not verify")
	}
	verified.Store(key, true)
	return nil
}

func decodeLink(body []byte) (link, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	l := link{
		Kind:                    f.u8(),
		GroupID:                 f.bytes(identifierLength),
		PrevDigest:              f.bytes(identifierLength),
		Serial:                  f.u32(),
		RecoveryNumber:          f.u32(),
		LastKeyNumber:           f.u32(),
		AdminID:                 f.bytes(identifierLength),
		GroupSigningPublic:      f.bytes(mldsaPublicKeyLen),
		RecoverySigningPublic:   f.bytes(mldsaPublicKeyLen),
		RecoveryReceivingPublic: f.bytes(hpkePublicKeyLen),
	}
	f.require(l.Kind >= linkKindCreate && l.Kind <= linkKindRecovery, refusalMalformedObject, "unknown link kind")
	if f.err == nil && l.Kind == linkKindCreate {
		f.require(allZero(l.GroupID) && allZero(l.PrevDigest) && l.RecoveryNumber == 0 && l.LastKeyNumber == 0,
			refusalMalformedObject, "unused field of a create link is not zero")
	}
	return l, f.finish()
}

func (f *fields) deviceEntry() deviceEntry {
	e := deviceEntry{
		Device:     f.bytes(identifierLength),
		Person:     f.bytes(personLength),
		Name:       f.text(maxDeviceName),
		Transport:  f.bytes(mldsaPublicKeyLen),
		Record:     f.bytes(mldsaPublicKeyLen),
		Receiving1: f.bytes(hpkePublicKeyLen),
		Receiving2: f.bytes(hpkePublicKeyLen),
	}
	if f.err == nil {
		id := sha256.Sum256(e.Transport)
		f.require(bytes.Equal(id[:], e.Device), refusalMalformedObject, "identifier does not match the transport key")
	}
	return e
}

func decodeBase(body []byte) (base, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	b := base{
		Group:      f.bytes(identifierLength),
		LinkDigest: f.bytes(identifierLength),
		Version:    f.u64(),
		KeyNumber:  f.u32(),
		KeyCheck:   f.bytes(identifierLength),
		GroupName:  f.text(maxGroupName),
	}
	f.require(b.Version >= 1 && b.KeyNumber >= 1, refusalMalformedObject, "version and key number start from 1")

	for range f.count(maxRelayRegions) {
		r := f.u16()
		f.require(!slices.Contains(b.RelayRegions, r), refusalMalformedObject, "relay regions contain a duplicate")
		b.RelayRegions = append(b.RelayRegions, r)
	}
	var prev []byte
	b.RelayListAddress = f.text(maxRelayListAddr)
	f.require(b.RelayListAddress == "" || strings.HasPrefix(b.RelayListAddress, "https://"), refusalMalformedObject, "relay list address does not start with https://")

	people := map[string]bool{}
	prev = nil
	for range f.count(maxPeople) {
		p := person{ID: f.bytes(personLength), Name: f.text(maxPersonName)}
		f.ascending(&prev, p.ID)
		people[string(p.ID)] = true
		b.People = append(b.People, p)
	}

	prev = nil
	devices := f.count(maxDevices)
	f.require(devices >= 1, refusalMalformedObject, "a base has at least one device")
	for range devices {
		e := f.deviceEntry()
		f.ascending(&prev, e.Device)
		f.require(people[string(e.Person)], refusalMalformedObject, "unknown person")
		b.Devices = append(b.Devices, e)
	}

	prev = nil
	for range f.count(maxSharedVaults) {
		v := sharedVault{Vault: f.bytes(vaultLength), KeyNumber: f.u32(), KeyPending: f.u8()}
		f.ascending(&prev, v.Vault)
		f.require(v.KeyNumber >= 1 && v.KeyPending <= 1, refusalMalformedObject, "vault key number or pending mark")
		var prevPerson []byte
		for range f.count(maxAccess) {
			a := vaultAccess{Person: f.bytes(personLength), Role: f.u8()}
			f.ascending(&prevPerson, a.Person)
			f.require(a.Role == roleReader || a.Role == roleEditor, refusalMalformedObject, "unknown role")
			f.require(people[string(a.Person)], refusalMalformedObject, "unknown person")
			v.Access = append(v.Access, a)
		}
		b.Vaults = append(b.Vaults, v)
	}

	prev = nil
	for range f.count(maxRemoved) {
		r := removedDevice{
			Device:     f.bytes(identifierLength),
			Person:     f.bytes(personLength),
			RecordKey:  f.bytes(mldsaPublicKeyLen),
			LastRecord: f.u64(),
		}
		f.ascending(&prev, r.Device)
		b.Removed = append(b.Removed, r)
	}

	prev = nil
	for range f.count(maxCutoffs) {
		c := vaultCutoff{
			Vault:      f.bytes(vaultLength),
			Device:     f.bytes(identifierLength),
			LastRecord: f.u64(),
			Resume:     f.u64(),
		}
		if f.err == nil {
			f.ascending(&prev, join(c.Vault, c.Device, binary.BigEndian.AppendUint64(nil, c.LastRecord)))
		}
		f.require(c.Resume == 0 || c.Resume > c.LastRecord, refusalMalformedObject, "resume number is not above the last number")
		b.Cutoffs = append(b.Cutoffs, c)
	}
	return b, f.finish()
}

func decodeAddition(body []byte) (addition, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	a := addition{Group: f.bytes(identifierLength), Signer: f.bytes(identifierLength)}
	a.Entry = f.deviceEntry()
	return a, f.finish()
}

func decodeUpdate(body []byte) (deviceUpdate, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	u := deviceUpdate{
		Group:      f.bytes(identifierLength),
		Device:     f.bytes(identifierLength),
		Counter:    f.u64(),
		NetworkKey: f.bytes(identifierLength),
		Region:     f.u16(),
	}
	n := int(f.u16())
	f.require(n <= maxContact, refusalLimitExceeded, "contact is over its limit")
	u.Contact = f.bytes(n)
	f.require(u.Counter >= 1, refusalMalformedObject, "counter starts from 1")
	return u, f.finish()
}

func decodeConfirmation(body []byte) (confirmation, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	c := confirmation{
		Group:       f.bytes(identifierLength),
		Device:      f.bytes(identifierLength),
		LinkDigest:  f.bytes(identifierLength),
		BaseVersion: f.u64(),
		BaseDigest:  f.bytes(identifierLength),
		KeyNumber:   f.u32(),
	}
	f.require(c.BaseVersion >= 1 && c.KeyNumber >= 1, refusalMalformedObject, "version and key number start from 1")
	return c, f.finish()
}

func decodeKeyMessage(body []byte) (keyMessage, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	k := keyMessage{
		Group:        f.bytes(identifierLength),
		LinkDigest:   f.bytes(identifierLength),
		Kind:         f.u8(),
		Vault:        f.bytes(vaultLength),
		KeyNumber:    f.u32(),
		Recipient:    f.bytes(identifierLength),
		SignerKind:   f.u8(),
		SignerDevice: f.bytes(identifierLength),
		Sealed:       f.bytes(sealedKeyLength),
	}
	f.require(k.Kind >= keyKindSessionPart && k.Kind <= keyKindVaultKey, refusalMalformedObject, "unknown key kind")
	f.require(k.SignerKind == signerKindGroup || k.SignerKind == signerKindDevice, refusalMalformedObject, "unknown signer kind")
	f.require(k.KeyNumber >= 1, refusalMalformedObject, "key number starts from 1")
	if f.err == nil && k.Kind != keyKindVaultKey {
		f.require(allZero(k.Vault), refusalMalformedObject, "unused vault field is not zero")
	}
	return k, f.finish()
}

func decodeRemovalNotice(body []byte) (removalNotice, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	r := removalNotice{
		Group:       f.bytes(identifierLength),
		LinkDigest:  f.bytes(identifierLength),
		BaseVersion: f.u64(),
		Device:      f.bytes(identifierLength),
		LastRecord:  f.u64(),
	}
	return r, f.finish()
}

func decodeLeaveNotice(body []byte) (leaveNotice, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	l := leaveNotice{Group: f.bytes(identifierLength), Device: f.bytes(identifierLength), LastRecord: f.u64()}
	return l, f.finish()
}

func decodeHandoverAccept(body []byte) (handoverAccept, error) {
	f := fields{d: newDecoder(body)}
	f.format()
	h := handoverAccept{
		Group:                 f.bytes(identifierLength),
		CurrentLinkDigest:     f.bytes(identifierLength),
		Target:                f.bytes(identifierLength),
		NewGroupSigningPublic: f.bytes(mldsaPublicKeyLen),
	}
	return h, f.finish()
}

func decodeOpening(raw []byte) (opening, error) {
	f := fields{d: newDecoder(raw)}
	o := opening{
		Nonce:      f.bytes(joinNonceLength),
		Name:       f.text(maxDeviceName),
		Transport:  f.bytes(mldsaPublicKeyLen),
		Record:     f.bytes(mldsaPublicKeyLen),
		Receiving1: f.bytes(hpkePublicKeyLen),
		Receiving2: f.bytes(hpkePublicKeyLen),
	}
	return o, f.finish()
}

// chainLink is a checked link with its digest.
type chainLink struct {
	link
	digest []byte
}

// chain is a list of checked links, the create link first.
type chain []chainLink

func (c chain) last() chainLink { return c[len(c)-1] }

// index returns the position of the link with the digest, or -1.
func (c chain) index(d []byte) int {
	return slices.IndexFunc(c, func(l chainLink) bool { return bytes.Equal(l.digest, d) })
}

// lastRecovery returns the position of the last recovery link, or 0.
func (c chain) lastRecovery() int {
	for i := len(c) - 1; i > 0; i-- {
		if c[i].Kind == linkKindRecovery {
			return i
		}
	}
	return 0
}

// checkLink checks that raw is a link that follows prev. An empty prev asks for a
// create link.
func checkLink(prev chain, raw []byte) (chainLink, error) {
	var none chainLink
	body, sig, err := openFixed(raw, linkSignedLength)
	if err != nil {
		return none, err
	}
	l, err := decodeLink(body)
	if err != nil {
		return none, err
	}
	out := chainLink{link: l, digest: digest(labelSignLink, body)}
	if len(prev) == 0 {
		if l.Kind != linkKindCreate || l.Serial != 1 {
			return none, refuse(refusalBrokenChain, "a chain starts with a create link of serial 1")
		}
		if err := verifyObject(l.GroupSigningPublic, labelSignLink, body, sig); err != nil {
			return none, err
		}
		return out, nil
	}
	if len(prev) >= maxLinks {
		return none, refuse(refusalLimitExceeded, "a chain has at most 64 links")
	}
	if l.Kind == linkKindCreate {
		return none, refuse(refusalBrokenChain, "a create link does not follow a link")
	}
	if !bytes.Equal(l.GroupID, prev[0].digest) {
		return none, refuse(refusalWrongGroup, "link of another group")
	}
	last := prev.last()
	recovery := uint64(last.RecoveryNumber)
	if l.Kind == linkKindRecovery {
		recovery++
	}
	if recovery > maxRecoveries {
		return none, refuse(refusalLimitExceeded, "a chain holds at most 63 recoveries")
	}
	if !bytes.Equal(l.PrevDigest, last.digest) || uint64(l.Serial) != uint64(last.Serial)+1 || uint64(l.RecoveryNumber) != recovery {
		return none, refuse(refusalBrokenChain, "link does not follow its previous link")
	}
	if l.Kind == linkKindHandover {
		if err := verifyObject(last.GroupSigningPublic, labelSignLink, body, sig); err != nil {
			return none, err
		}
		if uint64(l.LastKeyNumber) > keyNumberCeiling(l.RecoveryNumber) {
			return none, refuse(refusalLimitExceeded, "key number is over the ceiling of the recovery number")
		}
		if !bytes.Equal(l.RecoverySigningPublic, last.RecoverySigningPublic) ||
			!bytes.Equal(l.RecoveryReceivingPublic, last.RecoveryReceivingPublic) {
			return none, refuse(refusalRecoveryKeyChanged, "a handover keeps the recovery keys")
		}
		if bytes.Equal(l.GroupSigningPublic, last.GroupSigningPublic) || bytes.Equal(l.AdminID, last.AdminID) {
			return none, refuse(refusalBrokenChain, "a handover changes the signing key and the admin device")
		}
		return out, nil
	}
	if err := verifyObject(last.RecoverySigningPublic, labelSignLink, body, sig); err != nil {
		for _, earlier := range prev {
			if verifyObject(earlier.RecoverySigningPublic, labelSignLink, body, sig) == nil {
				return none, refuse(refusalReplacedRecoveryKey, "signed with a replaced recovery key")
			}
		}
		return none, err
	}
	if uint64(l.LastKeyNumber) > keyNumberCeiling(l.RecoveryNumber-1) {
		return none, refuse(refusalLimitExceeded, "key number is over the ceiling of the previous recovery number")
	}
	if bytes.Equal(l.RecoverySigningPublic, last.RecoverySigningPublic) ||
		bytes.Equal(l.RecoveryReceivingPublic, last.RecoveryReceivingPublic) {
		return none, refuse(refusalRecoveryKeyReused, "a recovery changes both recovery keys")
	}
	if !bytes.Equal(l.AdminID, last.AdminID) && bytes.Equal(l.GroupSigningPublic, last.GroupSigningPublic) {
		return none, refuse(refusalBrokenChain, "another admin device keeps the group signing key")
	}
	return out, nil
}

// checkChain checks a whole chain, link by link.
func checkChain(raws [][]byte) (chain, error) {
	var c chain
	for _, raw := range raws {
		l, err := checkLink(c, raw)
		if err != nil {
			return nil, err
		}
		c = append(c, l)
	}
	if len(c) == 0 {
		return nil, refuse(refusalBrokenChain, "no link")
	}
	return c, nil
}

// sameChain reports whether two chains hold the same links in the same order.
func sameChain(a, b chain) bool { return isPrefix(a, b) && isPrefix(b, a) }

// isPrefix reports whether every link of a is the link of b at the same place.
func isPrefix(a, b chain) bool {
	if len(a) > len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].digest, b[i].digest) {
			return false
		}
	}
	return true
}

// chooseChain applies order rule 1 to two valid chains of one group. reported is
// true when the other chain is rejected, and not only an older state of the winner.
func chooseChain(a, b chain) (winner chain, reported bool) {
	switch {
	case isPrefix(a, b):
		return b, false
	case isPrefix(b, a):
		return a, false
	}
	if ra, rb := a.last().RecoveryNumber, b.last().RecoveryNumber; ra != rb {
		if ra > rb {
			return a, true
		}
		return b, true
	}
	i, j := a.lastRecovery(), b.lastRecovery()
	if c := bytes.Compare(a[i].digest, b[j].digest); c != 0 {
		if c < 0 {
			return a, true
		}
		return b, true
	}
	for k := range min(len(a), len(b)) {
		if c := bytes.Compare(a[k].digest, b[k].digest); c != 0 {
			if c < 0 {
				return a, true
			}
			break
		}
	}
	return b, true
}

// loses reports whether other is rejected against held by order rule 1.
func loses(held, other chain) bool {
	winner, reported := chooseChain(held, other)
	return reported && isPrefix(winner, held) && isPrefix(held, winner)
}

// checkFork refuses a chain that loses against the held chain.
func checkFork(held, other chain) error {
	if loses(held, other) {
		return refuse(refusalLostFork, "the chain loses against the held chain")
	}
	return nil
}

// signedBase is a checked base with its digest.
type signedBase struct {
	base
	digest []byte
}

// keyNumberCeiling is the highest group or vault key number that a base may carry
// under a link with recovery number r (G-04, G-05, R-24): 2^31 + r × 2^25. Its
// value for 63 is below 2^32, so it fits the field of the key number.
func keyNumberCeiling(recoveryNumber uint32) uint64 {
	return 1<<31 + uint64(recoveryNumber)<<25
}

// writingPersonalKey chooses, from the keys with the highest number of one personal
// vault, the key that is used for writing: the key whose SHA-256 is lowest, compared as
// bytes (G-17, R-05). The order of the keys does not change the result. The other keys
// stay for reading.
func writingPersonalKey(keys [][]byte) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("no key of the personal vault")
	}
	var best []byte
	var bestHash [sha256.Size]byte
	for i, k := range keys {
		if err := need("personal vault key", k, 32); err != nil {
			return nil, err
		}
		h := sha256.Sum256(k)
		if i == 0 || bytes.Compare(h[:], bestHash[:]) < 0 {
			best, bestHash = k, h
		}
	}
	return best, nil
}

// minKeyNumber is the lowest key number of a base under the link (G-21).
func minKeyNumber(l chainLink) (uint32, error) {
	if l.Kind == linkKindRecovery {
		return recoveryKeyNumber(l.LastKeyNumber, l.digest)
	}
	return max(l.LastKeyNumber, 1), nil
}

// Limits of the lists that the first base under a recovery link may shorten (R-23).
const (
	recoveryRemovedKept = 192
	recoveryCutoffsKept = 448
)

// recoveryRemoved returns the removed devices that the first base under a recovery
// link keeps (R-23). fresh are the removals of this recovery, which are always kept.
// old are the removed devices of the base that the recovery replaces. A device that
// the new list holds is always dropped. When the result would be longer than 192,
// old entries are dropped in this order, each group in ascending device identifier:
// devices that knows reports as not known, entries of persons without a device in the
// new list, and the others. The result is sorted by device identifier.
// knows reports whether the recovering device knows a device from a base that listed
// it, from an addition, or from a record.
func recoveryRemoved(old, fresh []removedDevice, listed []deviceEntry, knows func(device []byte) bool) []removedDevice {
	var rest []removedDevice
	for _, r := range old {
		if findDevice(listed, r.Device) == nil {
			rest = append(rest, r)
		}
	}
	group := func(r removedDevice) int {
		switch {
		case !knows(r.Device):
			return 1
		case !slices.ContainsFunc(listed, func(d deviceEntry) bool { return bytes.Equal(d.Person, r.Person) }):
			return 2
		default:
			return 3
		}
	}
	if room := recoveryRemovedKept - len(fresh); len(rest) > room {
		slices.SortFunc(rest, func(a, b removedDevice) int {
			if ga, gb := group(a), group(b); ga != gb {
				return ga - gb
			}
			return bytes.Compare(a.Device, b.Device)
		})
		rest = rest[len(rest)-max(room, 0):]
	}
	out := append(slices.Clone(fresh), rest...)
	slices.SortFunc(out, func(a, b removedDevice) int { return bytes.Compare(a.Device, b.Device) })
	return out
}

// recoveryCutoffs returns the vault cut-offs that the first base under a recovery
// link keeps (R-23). When there are more than 448, cut-offs are dropped in this
// order, each group in ascending key (vault, then device): devices that the new list
// and the new removed devices do not hold, vaults that the new base does not hold,
// cut-offs with a resume number, and the others. The result is sorted by key.
func recoveryCutoffs(cutoffs []vaultCutoff, devices []deviceEntry, removed []removedDevice, vaults []sharedVault) []vaultCutoff {
	key := func(c vaultCutoff) []byte { return append(slices.Clone(c.Vault), c.Device...) }
	out := slices.Clone(cutoffs)
	if len(out) > recoveryCutoffsKept {
		group := func(c vaultCutoff) int {
			switch {
			case findDevice(devices, c.Device) == nil && !slices.ContainsFunc(removed, func(r removedDevice) bool { return bytes.Equal(r.Device, c.Device) }):
				return 1
			case !slices.ContainsFunc(vaults, func(v sharedVault) bool { return bytes.Equal(v.Vault, c.Vault) }):
				return 2
			case c.Resume != 0:
				return 3
			default:
				return 4
			}
		}
		slices.SortFunc(out, func(a, b vaultCutoff) int {
			if ga, gb := group(a), group(b); ga != gb {
				return ga - gb
			}
			return bytes.Compare(key(a), key(b))
		})
		out = out[len(out)-recoveryCutoffsKept:]
	}
	slices.SortFunc(out, func(a, b vaultCutoff) int { return bytes.Compare(key(a), key(b)) })
	return out
}

// recoveryAttachment is the attachment of an INTRODUCTION in a recovery session
// (N-25 of PEER_NETWORK_SPEC.md): one to seven signed links and the transport key of
// the sender.
type recoveryAttachment struct {
	links     [][]byte
	transport []byte
}

// decodeRecoveryAttachment splits the attachment by its count and its length.
func decodeRecoveryAttachment(raw []byte) (recoveryAttachment, error) {
	if len(raw) < 1 {
		return recoveryAttachment{}, refuse(refusalMalformedMessage, "attachment without a count")
	}
	n := int(raw[0])
	if n < 1 || n > 7 {
		return recoveryAttachment{}, refuse(refusalMalformedMessage, "attachment holds 1 to 7 links")
	}
	if len(raw) != 1+n*linkSignedLength+mldsaPublicKeyLen {
		return recoveryAttachment{}, refuse(refusalMalformedMessage, "attachment length does not match its count")
	}
	var a recoveryAttachment
	for i := range n {
		start := 1 + i*linkSignedLength
		a.links = append(a.links, raw[start:start+linkSignedLength])
	}
	a.transport = raw[1+n*linkSignedLength:]
	return a, nil
}

// checkRecoveryAttachment checks the attachment in the order of N-25: the identifier
// is the hash of the transport key, the record signature fits that key (verifyRecord),
// the links connect to a link held and form a valid chain, the chain wins against the
// held chain, and the sender is listed, removed, or the administering device of the
// last link. It returns the chain of the sender.
func checkRecoveryAttachment(held chain, members []deviceEntry, removed []removedDevice, a recoveryAttachment,
	identifier []byte, verifyRecord func(transport []byte) error) (chain, error) {
	sender := sha256.Sum256(a.transport)
	if !bytes.Equal(sender[:], identifier) {
		return nil, refuse(refusalBadSignature, "the identifier is not the hash of the transport key")
	}
	if err := verifyRecord(a.transport); err != nil {
		return nil, err
	}
	var theirs chain
	var lastErr error
	for j := len(held) - 1; j >= 0 && theirs == nil; j-- {
		c := slices.Clone(held[:j+1])
		for _, raw := range a.links {
			l, err := checkLink(c, raw)
			if err != nil {
				lastErr = err
				c = nil
				break
			}
			c = append(c, l)
		}
		theirs = c
	}
	if theirs == nil {
		if lastErr == nil {
			lastErr = refuse(refusalBrokenChain, "the links do not connect to a link held")
		}
		return nil, lastErr
	}
	winner, _ := chooseChain(held, theirs)
	if !sameChain(theirs, winner) || sameChain(held, theirs) {
		return nil, refuse(refusalBrokenChain, "the chain of the sender does not win")
	}
	listed := findDevice(members, sender[:]) != nil
	wasRemoved := slices.ContainsFunc(removed, func(r removedDevice) bool { return bytes.Equal(r.Device, sender[:]) })
	if !listed && !wasRemoved && !bytes.Equal(theirs.last().AdminID, sender[:]) {
		return nil, refuse(refusalUnknownSigner, "the sender is not a member, a removed device or the admin of the last link")
	}
	return theirs, nil
}

// checkBase decides from the chain and the base alone.
func checkBase(c chain, raw []byte) (*signedBase, error) {
	body, sig, err := openBounded(raw, maxBaseSigned)
	if err != nil {
		return nil, err
	}
	b, err := decodeBase(body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(b.Group, c[0].digest) {
		return nil, refuse(refusalWrongGroup, "base of another group")
	}
	last := c.last()
	if !bytes.Equal(b.LinkDigest, last.digest) {
		return nil, refuse(refusalStaleLink, "base names a link that is not the last one")
	}
	if err := verifyObject(last.GroupSigningPublic, labelSignBase, body, sig); err != nil {
		return nil, err
	}
	if findDevice(b.Devices, last.AdminID) == nil {
		return nil, refuse(refusalAdminMissing, "the admin device is not in the base")
	}
	for _, r := range b.Removed {
		if findDevice(b.Devices, r.Device) != nil {
			return nil, refuse(refusalRemovedDevice, "a device is listed and removed")
		}
	}
	ceiling := keyNumberCeiling(last.RecoveryNumber)
	if uint64(b.KeyNumber) > ceiling {
		return nil, refuse(refusalLimitExceeded, "group key number is over the ceiling")
	}
	for _, v := range b.Vaults {
		if uint64(v.KeyNumber) > ceiling {
			return nil, refuse(refusalLimitExceeded, "shared vault key number is over the ceiling")
		}
	}
	lowest, err := minKeyNumber(last)
	if err != nil {
		return nil, err
	}
	if b.KeyNumber < lowest {
		return nil, refuse(refusalKeyNumberTooLow, "key number is below the rule")
	}
	return &signedBase{base: b, digest: digest(labelSignBase, body)}, nil
}

// chooseBase applies order rule 3 to two bases under the same link. It returns
// the base in force, and a refusal when next loses.
func chooseBase(held, next *signedBase) (*signedBase, error) {
	switch {
	case held == nil || next.Version > held.Version:
		return next, nil
	case next.Version < held.Version:
		return held, refuse(refusalOlderVersion, "a higher version is held")
	case bytes.Compare(next.digest, held.digest) > 0:
		return held, refuse(refusalSameVersionLost, "the held base has the lower digest")
	}
	return next, nil
}

func findDevice(devices []deviceEntry, id []byte) *deviceEntry {
	for i := range devices {
		if bytes.Equal(devices[i].Device, id) {
			return &devices[i]
		}
	}
	return nil
}

func isRemoved(b *signedBase, id []byte) bool {
	return slices.ContainsFunc(b.Removed, func(r removedDevice) bool { return bytes.Equal(r.Device, id) })
}

// signedAddition is a decoded addition. checked caches the signature check for
// each signer key, so that many evaluations stay fast.
type signedAddition struct {
	addition
	body, sig, digest, entry []byte
	checked                  map[string]error
}

func parseAddition(raw []byte) (*signedAddition, error) {
	body, sig, err := openBounded(raw, maxAdditionSigned)
	if err != nil {
		return nil, err
	}
	a, err := decodeAddition(body)
	if err != nil {
		return nil, err
	}
	entry, err := a.Entry.encode()
	if err != nil {
		return nil, err
	}
	return &signedAddition{
		addition: a, body: body, sig: sig, entry: entry,
		digest: digest(labelSignAddition, body), checked: map[string]error{},
	}, nil
}

func (a *signedAddition) verify(pub []byte) error {
	err, ok := a.checked[string(pub)]
	if !ok {
		err = verifyObject(pub, labelSignAddition, a.body, a.sig)
		a.checked[string(pub)] = err
	}
	return err
}

// judge applies steps 1 to 6 of order rule 4 to one addition. skip is true when
// the base already holds the device.
func judge(b *signedBase, a *signedAddition) (skip bool, err error) {
	switch {
	case !bytes.Equal(a.Group, b.Group):
		return false, refuse(refusalWrongGroup, "addition of another group")
	case findDevice(b.Devices, a.Entry.Device) != nil:
		return true, nil
	case isRemoved(b, a.Entry.Device):
		return false, refuse(refusalRemovedDevice, "addition of a removed device")
	case isRemoved(b, a.Signer):
		return false, refuse(refusalAdditionByRemoved, "signer is removed")
	}
	signer := findDevice(b.Devices, a.Signer)
	if signer == nil {
		return false, refuse(refusalUnknownSigner, "signer is not in the base")
	}
	if err := a.verify(signer.Record); err != nil {
		return false, err
	}
	if !bytes.Equal(a.Entry.Person, signer.Person) {
		return false, refuse(refusalOtherPerson, "addition for another person")
	}
	return false, nil
}

// evaluate takes the additions as a set against the base and returns the list of
// devices, and the refusal of each addition that has one, keyed by hex digest.
func evaluate(b *signedBase, additions []*signedAddition) (devices []deviceEntry, results map[string]refusal) {
	sorted := slices.Clone(additions)
	slices.SortFunc(sorted, func(x, y *signedAddition) int { return bytes.Compare(x.digest, y.digest) })
	devices = slices.Clone(b.Devices)
	results = map[string]refusal{}
	accepted := map[string]bool{}
	taken := map[string][]byte{}
	for _, a := range sorted {
		key := hex.EncodeToString(a.digest)
		skip, err := judge(b, a)
		if rule, refused := refusalOf(err); refused {
			// A copy with a bad signature must not hide a good one.
			if !accepted[key] {
				results[key] = rule
			}
			continue
		}
		accepted[key] = true
		delete(results, key)
		if skip {
			continue
		}
		id := string(a.Entry.Device)
		if entry, ok := taken[id]; ok {
			if !bytes.Equal(entry, a.entry) {
				results[key] = refusalAdditionConflict
			}
			continue
		}
		if len(devices) >= maxDevices {
			results[key] = refusalLimitExceeded
			continue
		}
		taken[id] = a.entry
		devices = append(devices, a.Entry)
	}
	slices.SortFunc(devices, func(x, y deviceEntry) int { return bytes.Compare(x.Device, y.Device) })
	return devices, results
}

// groupState holds what a device has received. The chain and base in force are
// computed from these sets alone.
type groupState struct {
	links, bases, additions, confirmations map[string][]byte
}

func newGroupState() *groupState {
	return &groupState{
		links: map[string][]byte{}, bases: map[string][]byte{},
		additions: map[string][]byte{}, confirmations: map[string][]byte{},
	}
}

func (s *groupState) receiveChain(raws ...[]byte) {
	for _, raw := range raws {
		s.links[string(raw)] = raw
	}
}

func (s *groupState) receiveBase(raw []byte)         { s.bases[string(raw)] = raw }
func (s *groupState) receiveAddition(raw []byte)     { s.additions[string(raw)] = raw }
func (s *groupState) receiveConfirmation(raw []byte) { s.confirmations[string(raw)] = raw }

// inForce returns the best pair of chain and base among everything received. A
// chain without a base under its last link is kept but not applied.
func (s *groupState) inForce() (chain, *signedBase) {
	var bestChain chain
	var bestBase *signedBase
	// Two recoveries that name the same link can take turns to replace each other.
	// Each chain is walked once, so the walk ends.
	seen := map[string]bool{}
	// Each link is decoded and hashed once: a long chain is walked link by link.
	type heldLink struct {
		raw, prev, digest []byte
		kind              uint8
	}
	var links []heldLink
	for _, raw := range s.links {
		body, _, err := openFixed(raw, linkSignedLength)
		if err != nil {
			continue
		}
		if l, err := decodeLink(body); err == nil {
			links = append(links, heldLink{raw: raw, prev: l.PrevDigest, digest: digest(labelSignLink, body), kind: l.Kind})
		}
	}
	var walk func(c chain)
	walk = func(c chain) {
		var key []byte
		for _, l := range c {
			key = append(key, l.digest...)
		}
		if seen[string(key)] {
			return
		}
		seen[string(key)] = true
		var here *signedBase
		for _, raw := range s.bases {
			if b, err := checkBase(c, raw); err == nil {
				here, _ = chooseBase(here, b)
			}
		}
		if here != nil {
			winner := c
			if bestChain != nil {
				winner, _ = chooseChain(bestChain, c)
			}
			if len(winner) == len(c) && isPrefix(winner, c) {
				bestChain, bestBase = c, here
			}
		}
		for _, p := range links {
			// A link can follow only the link that it names, so it is checked at that
			// place alone. A recovery may name any earlier link (take-over, R-02(a)); a
			// handover names the last link only. A link already in the chain is not
			// added again.
			j := c.index(p.prev)
			if j < 0 || (j < len(c)-1 && p.kind != linkKindRecovery) || c.index(p.digest) >= 0 {
				continue
			}
			if l, err := checkLink(c[:j+1], p.raw); err == nil {
				walk(append(slices.Clone(c[:j+1]), l))
			}
		}
	}
	for _, raw := range s.links {
		if l, err := checkLink(nil, raw); err == nil {
			walk(chain{l})
		}
	}
	return bestChain, bestBase
}

// checkUpdate checks a device update against the group identifier, the list and the
// update held for the same device, which may be nil.
func checkUpdate(group []byte, devices []deviceEntry, held *deviceUpdate, raw []byte) (*deviceUpdate, error) {
	body, sig, err := openBounded(raw, maxUpdateSigned)
	if err != nil {
		return nil, err
	}
	u, err := decodeUpdate(body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(u.Group, group) {
		return nil, refuse(refusalWrongGroup, "update of another group")
	}
	d := findDevice(devices, u.Device)
	if d == nil {
		return nil, refuse(refusalUnknownSigner, "device is not in the list")
	}
	if err := verifyObject(d.Transport, labelSignUpdate, body, sig); err != nil {
		return nil, err
	}
	if held != nil {
		heldBody, err := held.encode()
		if err != nil {
			return nil, err
		}
		if u.Counter < held.Counter ||
			(u.Counter == held.Counter && bytes.Compare(digest(labelSignUpdate, body), digest(labelSignUpdate, heldBody)) > 0) {
			return nil, refuse(refusalOldCounter, "a higher counter is held")
		}
	}
	return &u, nil
}

// checkConfirmation checks a confirmation under the last link of the chain.
func checkConfirmation(c chain, devices []deviceEntry, raw []byte) (*confirmation, error) {
	body, sig, err := openFixed(raw, confirmationSignedLength)
	if err != nil {
		return nil, err
	}
	conf, err := decodeConfirmation(body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(conf.Group, c[0].digest) {
		return nil, refuse(refusalWrongGroup, "confirmation of another group")
	}
	if !bytes.Equal(conf.LinkDigest, c.last().digest) {
		return nil, refuse(refusalStaleLink, "confirmation names a link that is not the last one")
	}
	d := findDevice(devices, conf.Device)
	if d == nil {
		return nil, refuse(refusalUnknownSigner, "device is not in the list")
	}
	if err := verifyObject(d.Transport, labelSignConfirmation, body, sig); err != nil {
		return nil, err
	}
	return &conf, nil
}

// sameList checks the two confirmations at the end of stage 2.
func sameList(a, b *confirmation) error {
	if !bytes.Equal(a.LinkDigest, b.LinkDigest) || !bytes.Equal(a.BaseDigest, b.BaseDigest) || a.KeyNumber != b.KeyNumber {
		return refuse(refusalListDiffers, "the confirmations name different lists")
	}
	return nil
}

// allConfirmed reports whether every device has confirmed the link and key number.
func allConfirmed(devices []deviceEntry, confirmations []*confirmation, linkDigest []byte, keyNumber uint32) bool {
	for _, d := range devices {
		if !slices.ContainsFunc(confirmations, func(c *confirmation) bool {
			return bytes.Equal(c.Device, d.Device) && bytes.Equal(c.LinkDigest, linkDigest) && c.KeyNumber == keyNumber
		}) {
			return false
		}
	}
	return true
}

// signedKeyMessage is a checked key message with its digest.
type signedKeyMessage struct {
	keyMessage
	digest []byte
}

// checkKeyMessage applies the obligations of section 8 for a recipient. readOnly
// is true for a key that only opens old entries.
func checkKeyMessage(c chain, b *signedBase, devices []deviceEntry, recipient, raw []byte) (m *signedKeyMessage, readOnly bool, err error) {
	body, sig, err := openFixed(raw, keyMessageSignedLength)
	if err != nil {
		return nil, false, err
	}
	k, err := decodeKeyMessage(body)
	if err != nil {
		return nil, false, err
	}
	if !bytes.Equal(k.Group, c[0].digest) {
		return nil, false, refuse(refusalWrongGroup, "key message of another group")
	}
	at := c.index(k.LinkDigest)
	if at < 0 {
		return nil, false, refuse(refusalStaleLink, "link is not in the chain in force")
	}
	var signer *deviceEntry
	var pub []byte
	if k.SignerKind == signerKindGroup {
		if !bytes.Equal(k.SignerDevice, c[at].AdminID) {
			return nil, false, refuse(refusalUnknownSigner, "signer is not the admin device of the link")
		}
		pub = c[at].GroupSigningPublic
	} else {
		signer = findDevice(devices, k.SignerDevice)
		if signer == nil || isRemoved(b, k.SignerDevice) {
			return nil, false, refuse(refusalUnknownSigner, "signer is not in the list")
		}
		pub = signer.Record
	}
	if err := verifyObject(pub, labelSignKey, body, sig); err != nil {
		return nil, false, err
	}
	if !bytes.Equal(k.Recipient, recipient) {
		return nil, false, refuse(refusalWrongRecipient, "message for another device")
	}
	to := findDevice(devices, recipient)
	if to == nil || (signer != nil && !bytes.Equal(signer.Person, to.Person)) {
		return nil, false, refuse(refusalNoAccess, "the person of the recipient has no access")
	}
	out := &signedKeyMessage{keyMessage: k, digest: digest(labelSignKey, body)}
	current, pending := b.KeyNumber, false
	if k.Kind == keyKindVaultKey {
		i := slices.IndexFunc(b.Vaults, func(v sharedVault) bool { return bytes.Equal(v.Vault, k.Vault) })
		if i < 0 {
			// A vault that is not in the base is personal.
			if k.SignerKind != signerKindDevice {
				return nil, false, refuse(refusalNoAccess, "a personal vault needs a device signer")
			}
			return out, false, nil
		}
		v := b.Vaults[i]
		if !slices.ContainsFunc(v.Access, func(a vaultAccess) bool { return bytes.Equal(a.Person, to.Person) }) {
			return nil, false, refuse(refusalNoAccess, "the person of the recipient has no access")
		}
		current, pending = v.KeyNumber, v.KeyPending == 1
	}
	if k.KeyNumber > current || (k.Kind == keyKindSessionPart && k.KeyNumber != current) {
		return nil, false, refuse(refusalWrongKeyNumber, "key number does not fit the base")
	}
	if k.KeyNumber < current || pending && k.Kind == keyKindVaultKey {
		return out, true, nil
	}
	if k.SignerKind == signerKindGroup {
		earliest := len(c) - 1
		if k.Kind == keyKindVaultKey {
			earliest = c.lastRecovery()
		}
		if at < earliest {
			return nil, false, refuse(refusalStaleLink, "current key under an earlier link")
		}
	}
	return out, false, nil
}

// betterKeyMessage reports whether a is preferred over b (G-33).
func betterKeyMessage(c chain, a, b *signedKeyMessage) bool {
	if a.SignerKind != b.SignerKind {
		return a.SignerKind == signerKindGroup
	}
	if i, j := c.index(a.LinkDigest), c.index(b.LinkDigest); i != j {
		return i > j
	}
	return bytes.Compare(a.digest, b.digest) < 0
}

// mayDropKeyMessage reports whether a holder may drop a signer kind 1 message
// after the confirmation of its recipient (G-37).
func mayDropKeyMessage(c chain, m *signedKeyMessage, cameWith *signedBase, conf *confirmation) bool {
	if m.SignerKind != signerKindGroup || conf == nil {
		return false
	}
	i, j := c.index(conf.LinkDigest), c.index(cameWith.LinkDigest)
	if i < 0 || j < 0 {
		return false
	}
	return i > j || (i == j && conf.BaseVersion >= cameWith.Version)
}

// openKeyMessage opens the sealed key with the receiving seed of the recipient.
func openKeyMessage(receivingSeed []byte, m *signedKeyMessage) ([]byte, error) {
	label := labelDeliverVaultKey
	switch m.Kind {
	case keyKindSessionPart:
		label = labelDeliverSession
	case keyKindGroupKey:
		label = labelDeliverGroupKey
	}
	priv, err := hpkeKeyPair(receivingSeed)
	if err != nil {
		return nil, err
	}
	context := join(m.Recipient, binary.BigEndian.AppendUint32(nil, m.KeyNumber))
	key, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info(label, context), m.Sealed)
	if err != nil {
		return nil, refuse(refusalKeyNotOpened, "the sealed key does not open")
	}
	return key, nil
}

// checkSessionPart checks a session part against the key check of the base.
func checkSessionPart(part, check []byte) error {
	got, err := keyCheck(part)
	if err != nil || !hmac.Equal(got, check) {
		return refuse(refusalKeyCheckFailed, "session part fails the key check")
	}
	return nil
}

// checkGroupKey checks that a group key gives the session part.
func checkGroupKey(groupKey, part []byte) error {
	got, err := sessionPart(groupKey)
	if err != nil || !hmac.Equal(got, part) {
		return refuse(refusalKeyCheckFailed, "group key does not give the session part")
	}
	return nil
}

// keysComplete decides whether a new base may be applied (G-23). The messages are
// those that passed checkKeyMessage for this device and are not read-only.
func keysComplete(b *signedBase, heldKeyCheck []byte, messages []*signedKeyMessage) error {
	if bytes.Equal(heldKeyCheck, b.KeyCheck) {
		return nil
	}
	has := func(kind uint8) bool {
		return slices.ContainsFunc(messages, func(m *signedKeyMessage) bool {
			return m.Kind == kind && m.KeyNumber == b.KeyNumber
		})
	}
	if has(keyKindSessionPart) && has(keyKindGroupKey) {
		return nil
	}
	return refuse(refusalKeysMissing, "session part or group key is missing")
}

// recordAllowed checks a record number against the removed entry and every
// cut-off of the device (G-18).
func recordAllowed(b *signedBase, vault, device []byte, number uint64) error {
	for _, r := range b.Removed {
		if bytes.Equal(r.Device, device) && number > r.LastRecord {
			return refuse(refusalRecordAfterCutoff, "record of a removed device")
		}
	}
	for _, c := range b.Cutoffs {
		if bytes.Equal(c.Vault, vault) && bytes.Equal(c.Device, device) &&
			number > c.LastRecord && (c.Resume == 0 || number < c.Resume) {
			return refuse(refusalRecordAfterCutoff, "record above a cut-off")
		}
	}
	return nil
}

// checkRemovalNotice checks the payload of REMOVAL_NOTICE against the chain that
// the device holds (G-19).
func checkRemovalNotice(held chain, own, payload []byte) error {
	d := newDecoder(payload)
	raw, err := d.take(removalNoticeSignedLength)
	if err != nil {
		return err
	}
	n, err := d.u8()
	if err != nil {
		return err
	}
	if int(n) > maxRemovalLinks {
		return refuse(refusalLimitExceeded, "too many links")
	}
	noticed := held
	for i := range int(n) {
		linkRaw, err := d.take(linkSignedLength)
		if err != nil {
			return err
		}
		if i == 0 {
			body, _, err := splitSigned(linkRaw)
			if err != nil {
				return err
			}
			l, err := decodeLink(body)
			if err != nil {
				return err
			}
			// A create link has no previous link. It must be the held one, and
			// checkLink then checks it as the start of a chain.
			at := held.index(l.PrevDigest)
			create := l.Kind == linkKindCreate && bytes.Equal(digest(labelSignLink, body), held[0].digest)
			if at < 0 && !create {
				return refuse(refusalBrokenChain, "the links do not connect to a held link")
			}
			noticed = held[:at+1]
		}
		next, err := checkLink(noticed, linkRaw)
		if err != nil {
			return err
		}
		noticed = append(slices.Clone(noticed), next)
	}
	if err := d.end(); err != nil {
		return err
	}
	if err := checkFork(held, noticed); err != nil {
		return err
	}
	winner, _ := chooseChain(held, noticed)
	body, sig, err := splitSigned(raw)
	if err != nil {
		return err
	}
	r, err := decodeRemovalNotice(body)
	if err != nil {
		return err
	}
	switch {
	case !bytes.Equal(r.Group, winner[0].digest):
		return refuse(refusalWrongGroup, "notice of another group")
	case !bytes.Equal(r.LinkDigest, winner.last().digest):
		return refuse(refusalStaleLink, "notice names a link that is not the last one")
	}
	if err := verifyObject(winner.last().GroupSigningPublic, labelSignRemoval, body, sig); err != nil {
		return err
	}
	if !bytes.Equal(r.Device, own) {
		return refuse(refusalWrongRecipient, "notice for another device")
	}
	return nil
}

// stateLinkDigest returns the link digest of a LIST_STATE payload.
func stateLinkDigest(state []byte) []byte {
	if len(state) != listStateLength {
		return nil
	}
	return state[8 : 8+identifierLength]
}

// mayOffer reports whether a device may offer the role in this session (G-41).
func mayOffer(ownState, otherState []byte, c chain, own []byte, holdsSigningKey bool) bool {
	return bytes.Equal(ownState, otherState) && bytes.Equal(c.last().AdminID, own) && holdsSigningKey
}

// mustHoldBack reports whether a device waits with its LIST_DONE (G-50).
func mustHoldBack(ownState, otherState []byte, c chain, own, other []byte, gotListDone, answeredOffer bool) bool {
	link := stateLinkDigest(ownState)
	return link != nil && bytes.Equal(link, stateLinkDigest(otherState)) &&
		bytes.Equal(c.last().AdminID, other) && !bytes.Equal(c.last().AdminID, own) &&
		!gotListDone && !answeredOffer
}

// checkHandoverOffer refuses an offer of a device that is not the administrator.
func checkHandoverOffer(c chain, sender []byte) error {
	if !bytes.Equal(c.last().AdminID, sender) {
		return refuse(refusalNotAdmin, "only the administrator offers the role")
	}
	return nil
}

// checkHandoverAccept checks the accept of the target under the last link.
func checkHandoverAccept(c chain, devices []deviceEntry, raw []byte) (*handoverAccept, error) {
	body, sig, err := openFixed(raw, handoverAcceptSignedLen)
	if err != nil {
		return nil, err
	}
	h, err := decodeHandoverAccept(body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(h.Group, c[0].digest) {
		return nil, refuse(refusalWrongGroup, "accept of another group")
	}
	if !bytes.Equal(h.CurrentLinkDigest, c.last().digest) {
		return nil, refuse(refusalStaleLink, "accept names another link")
	}
	d := findDevice(devices, h.Target)
	if d == nil {
		return nil, refuse(refusalUnknownSigner, "target is not in the list")
	}
	if err := verifyObject(d.Transport, labelSignHandoverAccept, body, sig); err != nil {
		return nil, err
	}
	return &h, nil
}

// recoveryAction is what the listener of a recovery session does.
type recoveryAction int

const (
	recoveryReceiveList recoveryAction = iota + 1
	recoverySendList
	recoverySendNotice
	recoverySendLinks
	recoveryClose
)

// recoveryAnswer decides the cases (a) to (c) of G-46.
func recoveryAnswer(held, dialler chain, diallerID []byte, listed, removed bool) recoveryAction {
	same := isPrefix(held, dialler) && isPrefix(dialler, held)
	winner, _ := chooseChain(held, dialler)
	wins := !same && len(winner) == len(dialler) && isPrefix(winner, dialler)
	switch {
	case wins && (listed || removed || bytes.Equal(dialler.last().AdminID, diallerID)):
		return recoveryReceiveList
	case wins:
		return recoveryClose
	case removed:
		return recoverySendNotice
	case listed:
		return recoverySendList
	case !same:
		return recoverySendLinks
	}
	return recoveryClose
}

// checkJoinProof compares a join proof in constant time.
func checkJoinProof(label string, proofKey, exporter, newcomerID, inviterID, mac []byte) error {
	want, err := joinMAC(label, proofKey, exporter, newcomerID, inviterID)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, mac) {
		return refuse(refusalWrongCode, "join proof does not match")
	}
	return nil
}

// checkOpening checks an opening against its commitment and the certificate key.
func checkOpening(label string, exporter, committed, openingBytes, certificateKey []byte) error {
	got, err := commitment(label, exporter, openingBytes)
	if err != nil {
		return err
	}
	if !hmac.Equal(got, committed) {
		return refuse(refusalCommitmentMismatch, "opening does not match its commitment")
	}
	o, err := decodeOpening(openingBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(o.Transport, certificateKey) {
		return refuse(refusalIdentityMismatch, "transport key is not that of the certificate")
	}
	return nil
}

// compareNumbers compares the two six-digit numbers.
func compareNumbers(a, b []byte) error {
	if !hmac.Equal(a, b) {
		return refuse(refusalNumbersDiffer, "the numbers differ")
	}
	return nil
}

const (
	invitationMs       = invitationSeconds * 1000
	invitationFailures = 5
)

// checkInvitation decides whether an invitation may still be used (G-55).
func checkInvitation(createdMs, nowMs uint64, failures, used, cancelled byte) error {
	switch {
	case used != 0:
		return refuse(refusalInvitationUsed, "the invitation was used")
	case cancelled != 0:
		return refuse(refusalInvitationCancelled, "the invitation was cancelled")
	case failures >= invitationFailures:
		return refuse(refusalTooManyAttempts, "too many failed proofs")
	case nowMs >= createdMs && nowMs-createdMs >= invitationMs:
		return refuse(refusalInvitationExpired, "the invitation expired")
	}
	return nil
}

// frameRule describes the length rule of one frame type: the exact length when
// exact is non-negative, otherwise the minimum and maximum payload lengths.
type frameRule struct {
	exact    int
	min, max int
}

// frameRules gives the payload rule of each frame type of sections 11 and 12.
var frameRules = map[frameType]frameRule{
	frameRemovalNotice:  {exact: -1, min: removalNoticeSignedLength + 1, max: maxRemovalPayload},
	frameListState:      {exact: listStateLength},
	frameListPart:       {exact: -1, min: listPartHeaderLength + 1, max: maxListPartFrame},
	frameListDone:       {exact: 0},
	frameConfirm:        {exact: confirmationSignedLength},
	frameHandoverOffer:  {exact: handoverOfferLength},
	frameHandoverAccept: {exact: handoverAcceptSignedLen},
	frameJoinProof:      {exact: macLength},
	frameJoinCommit:     {exact: identifierLength},
	frameJoinOpen:       {exact: -1, min: openingFixedLength, max: openingMaxLength},
	frameJoinDecision:   {exact: 1},
	frameJoinReady:      {exact: 0},
	frameJoinPackage:    {exact: -1, min: listPartHeaderLength + 1, max: maxListPartFrame},
	frameJoinDone:       {exact: confirmationSignedLength},
}

// checkGroupFrame applies the order of checks of PEER_SPEC P-24 to one frame:
// version, known type, length limit, type allowed in this stage, exact or
// minimum length, and then the header length. It returns the type and payload.
// allowed holds the frame types of the current stage or session.
func checkGroupFrame(data []byte, allowed map[frameType]bool) (frameType, []byte, error) {
	if len(data) < headerLength {
		return 0, nil, refuse(refusalMalformedMessage, "frame is shorter than its header")
	}
	if data[0] != protocolVersion {
		return 0, nil, errUnknownVersion
	}
	t := frameType(data[1])
	rule, known := frameRules[t]
	if !known {
		return 0, nil, refuse(refusalMalformedMessage, "frame type is not known")
	}
	payload := data[headerLength:]
	length := int64(binary.BigEndian.Uint32(data[2:6]))
	limit := rule.max
	if rule.exact >= 0 {
		limit = rule.exact
	}
	if length > int64(limit) {
		return 0, nil, refuse(refusalMessageTooLong, "frame is over its limit")
	}
	if !allowed[t] {
		return 0, nil, refuse(refusalMessageOutOfOrder, "frame is not allowed in this stage")
	}
	if rule.exact >= 0 && length != int64(rule.exact) {
		return 0, nil, refuse(refusalMalformedMessage, "frame has the wrong length")
	}
	if rule.exact < 0 && length < int64(rule.min) {
		return 0, nil, refuse(refusalMalformedMessage, "frame is shorter than its minimum")
	}
	if length != int64(len(payload)) {
		return 0, nil, refuse(refusalMalformedMessage, "header length does not match the payload")
	}
	return t, payload, nil
}

// objectLimits is the size limit of each object kind of LIST_PART.
var objectLimits = map[uint8]int{
	kindLink:          linkSignedLength,
	kindBase:          maxBaseSigned,
	kindAddition:      maxAdditionSigned,
	kindDeviceUpdate:  maxUpdateSigned,
	kindConfirmation:  confirmationSignedLength,
	kindRemovalNotice: removalNoticeSignedLength,
	kindLeaveNotice:   leaveNoticeSignedLength,
	kindKeyMessage:    keyMessageSignedLength,
	kindSealedKeys:    maxSealedKeys,
}

// assembler puts the parts of one session together.
type assembler struct {
	kind     uint8
	total    int
	buf      []byte
	reserved int
}

// add takes the payload of one part and returns the object when it is complete.
func (a *assembler) add(payload []byte) ([]byte, error) {
	if len(payload) <= listPartHeaderLength {
		return nil, refuse(refusalMalformedMessage, "part has no bytes")
	}
	kind := payload[0]
	total := int64(binary.BigEndian.Uint32(payload[1:5]))
	offset := int64(binary.BigEndian.Uint32(payload[5:9]))
	chunk := payload[listPartHeaderLength:]
	limit, known := objectLimits[kind]
	if !known {
		return nil, refuse(refusalMalformedMessage, "unknown object kind")
	}
	if total > int64(limit) {
		return nil, refuse(refusalLimitExceeded, "object is over the limit of its kind")
	}
	started := a.buf != nil
	if offset != int64(len(a.buf)) || (started && (kind != a.kind || total != int64(a.total))) ||
		int64(len(a.buf))+int64(len(chunk)) > total {
		return nil, refuse(refusalMalformedMessage, "part does not follow the bytes received")
	}
	if !started {
		if total > int64(maxSessionBytes-a.reserved) {
			return nil, refuse(refusalLimitExceeded, "session is over its limit")
		}
		a.kind, a.total = kind, int(total)
		a.reserved += a.total
		a.buf = make([]byte, 0, a.total)
	}
	a.buf = append(a.buf, chunk...)
	if len(a.buf) < a.total {
		return nil, nil
	}
	out := a.buf
	a.buf = nil
	return out, nil
}
