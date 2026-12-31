package peer

// Inputs: the key pairs and public keys of a group (ML-DSA-65 signing keys, HPKE
// public keys), the device identifiers, names and relay regions of the caller,
// and the signed bytes of a link or a base. Outputs: the bodies of a create link
// and of a base, their digests (G-04), their signatures, and the parsed fields as
// copies; errors that name the field, with CodeInvalidArgument from encode. Calls:
// crypto/mldsa, crypto/rand, crypto/sha256, encoding/binary, unicode/utf8 and
// labelled and the length constants of derive.go and identity.go. Nothing here
// writes to a log, and nothing here holds a secret.
//
// The byte layout is PEER_GROUPS_SPEC.md, sections 2 and 3. All integers are big-endian.
// This file builds the create link, the base, the confirmation and the removal notice, with all
// their fields, and it reads the create link and the head of a base. decode.go reads every object
// of the member list.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// Lengths and limits of the objects, each defined once. The limits are those of PEER_GROUPS_SPEC.md, section 21.
const (
	// objectFormat is the format byte of every object (section 3).
	objectFormat = 1
	// linkKindCreate, linkKindHandover and linkKindRecovery are the kinds of a link (section 3.1).
	linkKindCreate   = 1
	linkKindHandover = 2
	linkKindRecovery = 3
	// identifierLength is the length of a group identifier and of a digest.
	identifierLength = 32
	// signatureLength is the length of an ML-DSA-65 signature (section 2).
	signatureLength = 3309
	// linkBodyLength is the length of the body of a link that has the key of a group (section 3.1).
	linkBodyLength = 5230
	// personLength is the length of a person identifier (section 3.2).
	personLength = 16
	// vaultLength is the length of a vault identifier (section 3.3).
	vaultLength = 16
	// networkKeyLength is the length of the network key of a group, an X25519 public key.
	networkKeyLength = 32
	// baseHeadLength is the length of the fixed part of a base, before the group name (section 3.3).
	baseHeadLength = 109
	// recordHeadLength is the length of a device record before its addresses (section 3.5).
	recordHeadLength = 132
	// recordAddressLength is the length of one address of a device record: 16 bytes and a port.
	recordAddressLength = 18
	// recordRegions is the number of relay region slots of a device record.
	recordRegions = 3
	// confirmationBodyLength is the length of the body of a confirmation (section 3.5).
	confirmationBodyLength = 141
	// signedConfirmationLength is the length of a signed confirmation: the body and the signature (section 3.5).
	signedConfirmationLength = confirmationBodyLength + signatureLength
	// removalBodyLength is the length of the body of a removal notice (section 3.5).
	removalBodyLength = 113
	// signedRemovalLength is the length of a signed removal notice: the body and the signature (section 3.5).
	signedRemovalLength = removalBodyLength + signatureLength
	// Limits of section 21.
	maxPeople           = 64
	maxDevices          = 64
	maxRecoveries       = 63
	maxRemoved          = 256
	maxCutoffs          = 512
	maxSharedVaults     = 64
	maxAccess           = 64
	maxRelayRegions     = 16
	maxRecordAddresses  = 16
	maxDeviceName       = 100
	maxGroupName        = 200
	maxPersonName       = 200
	maxRelayListAddress = 200
	maxContact          = 1024
	// maxBaseSigned, maxAdditionSigned, maxUpdateSigned and maxRecordSigned limit the signed objects, in bytes.
	maxBaseSigned     = 2097152
	maxAdditionSigned = 9860
	maxUpdateSigned   = 4442
	maxRecordSigned   = recordHeadLength + maxRecordAddresses*recordAddressLength + signatureLength
	// relayListScheme is the only scheme of a relay list address that is not empty.
	relayListScheme = "https://"
)

// The labels of the signatures and of the derivations of the member list (section 2).
const (
	labelSignLink      = "sign-link"
	labelSignBase      = "sign-base"
	labelSignAddition  = "sign-addition"
	labelSignUpdate    = "sign-update"
	labelDeviceRecord  = "device-record"
	labelTunnelAddress = "tunnel-address"
	// labelSignConfirmation is the label of a confirmation, signed by the transport key of its device (section 2).
	labelSignConfirmation = "sign-confirmation"
	// labelSignRemoval is the label of a removal notice, signed by the group signing key of its link (section 2).
	labelSignRemoval = "sign-removal"
	// labelListDigest is the label of the digest of the member list (G-48).
	labelListDigest = "list-digest"
	// labelSignKey is the label of a key message, signed by the group signing key or the record-signing key (section 3.5, P-50).
	labelSignKey = "sign-key"
)

// Role is the role of a person in a shared vault (section 3.3).
type Role uint8

const (
	// RoleReader may read the vault.
	RoleReader Role = 1
	// RoleEditor may read and change the vault.
	RoleEditor Role = 2
)

// String returns the name of the role, or "invalid" for any other value.
func (r Role) String() string {
	switch r {
	case RoleReader:
		return "reader"
	case RoleEditor:
		return "editor"
	default:
		return "invalid"
	}
}

// Offsets of the fields of a create link (section 3.1).
const (
	linkGroupOffset             = 2
	linkPrevOffset              = 34
	linkSerialOffset            = 66
	linkRecoveryNumberOffset    = 70
	linkLastKeyOffset           = 74
	linkAdminOffset             = 78
	linkGroupSigningOffset      = 110
	linkRecoverySigningOffset   = 2062
	linkRecoveryReceivingOffset = 4014
)

// invalid returns the CodeInvalidArgument error of an encoder. Its text names the
// field and the limit, never a secret.
func invalid(format string, args ...any) error {
	return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf(format, args...)}
}

// malformed returns the MALFORMED_OBJECT error of a decoder. Its text names the field, never the content.
func malformed(format string, args ...any) error {
	return &Error{Code: MalformedObject, Err: fmt.Errorf(format, args...)}
}

// checkLength returns an error unless value has want bytes.
func checkLength(field string, value []byte, want int) error {
	if len(value) != want {
		return invalid("%s has %d bytes, want %d", field, len(value), want)
	}
	return nil
}

// byteCount returns n as a 1-byte count. A value outside 0 to 255 is refused, so that the conversion never
// truncates (gosec G115 sees the check in this function).
func byteCount(field string, n int) (byte, error) {
	if n < 0 || n > math.MaxUint8 {
		return 0, invalid("%s is %d, want at most %d", field, n, math.MaxUint8)
	}
	return byte(n), nil
}

// uint16Count returns n as a 2-byte count. A value outside 0 to 65535 is refused.
func uint16Count(field string, n int) (uint16, error) {
	if n < 0 || n > math.MaxUint16 {
		return 0, invalid("%s is %d, want at most %d", field, n, math.MaxUint16)
	}
	return uint16(n), nil
}

// uint32Count returns n as a 4-byte length. A value outside 0 to 2^32-1 is refused.
func uint32Count(field string, n int) (uint32, error) {
	if n < 0 || uint64(n) > math.MaxUint32 {
		return 0, invalid("%s is %d, want at most %d", field, n, uint64(math.MaxUint32))
	}
	return uint32(n), nil
}

// objectDigest returns the SHA-256 digest of the signed message of an object: the
// labelled body, without the signature (G-04). The group identifier is the digest of the create link.
func objectDigest(label string, body []byte) [identifierLength]byte {
	return sha256.Sum256(labelled(label, body))
}

// encodeConfirmation returns the body of a confirmation in the layout of section 3.5, which
// is confirmationBodyLength bytes. The fields are fixed in size, so the encoder cannot fail.
func encodeConfirmation(c confirmationBody) []byte {
	out := make([]byte, 0, confirmationBodyLength)
	out = append(out, objectFormat)
	out = append(out, c.group[:]...)
	out = append(out, c.device[:]...)
	out = append(out, c.link[:]...)
	out = binary.BigEndian.AppendUint64(out, c.baseVersion)
	out = append(out, c.baseDigest[:]...)
	return binary.BigEndian.AppendUint32(out, c.keyNumber)
}

// encodeRemoval returns the body of a removal notice in the layout of section 3.5, which is
// removalBodyLength bytes. The fields are fixed in size, so the encoder cannot fail.
func encodeRemoval(b removalBody) []byte {
	out := make([]byte, 0, removalBodyLength)
	out = append(out, objectFormat)
	out = append(out, b.group[:]...)
	out = append(out, b.link[:]...)
	out = binary.BigEndian.AppendUint64(out, b.baseVersion)
	out = append(out, b.device[:]...)
	return binary.BigEndian.AppendUint64(out, b.lastRecord)
}

// listDigest returns the digest of a member list (G-48): SHA-256 of the labelled
// list-digest, a count of 4 bytes and the digests in ascending order. The argument is
// copied before it is sorted, so the caller's order does not change.
func listDigest(digests [][identifierLength]byte) [identifierLength]byte {
	sorted := slices.Clone(digests)
	slices.SortFunc(sorted, func(a, b [identifierLength]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	// The count is 4 bytes. It is the low half of the 8-byte form, which is the same u32 for every count
	// below 2^32; a list of that many digests would need 128 GB, so no list reaches the limit.
	body := binary.BigEndian.AppendUint64(nil, uint64(len(sorted)))[4:]
	for _, d := range sorted {
		body = append(body, d[:]...)
	}
	return objectDigest(labelListDigest, body)
}

// signObject returns the body followed by its ML-DSA-65 signature of labelled(label, body).
// The signature is randomised. A nil key or a failure of the signing gives CodeKeyGeneration.
func signObject(key *mldsa.PrivateKey, label string, body []byte) ([]byte, error) {
	if key == nil {
		return nil, invalid("no signing key for %s", label)
	}
	sig, err := key.Sign(rand.Reader, labelled(label, body), &mldsa.Options{})
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("sign %s: %w", label, err)}
	}
	return slices.Concat(body, sig), nil
}

// verifySignature checks the signature of the labelled body with the public key. A
// key that does not parse and a signature that does not verify both give BAD_SIGNATURE.
func verifySignature(public []byte, label string, body, signature []byte) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return &Error{Code: BadSignature, Err: fmt.Errorf("signing key of %s: %w", label, err)}
	}
	if err := mldsa.Verify(pk, labelled(label, body), signature, &mldsa.Options{}); err != nil {
		return &Error{Code: BadSignature, Err: fmt.Errorf("signature of %s: %w", label, err)}
	}
	return nil
}

// openObject checks the signature at the end of a signed object with the public
// key and returns the body as a copy. A signed object must be longer than the
// signature. The caller adds the code of the error.
func openObject(public []byte, label string, signed []byte) (body []byte, err error) {
	if len(signed) <= signatureLength || len(signed) > maxBaseSigned {
		return nil, fmt.Errorf("signed object has %d bytes, want from %d to %d", len(signed), signatureLength+1, maxBaseSigned)
	}
	split := len(signed) - signatureLength
	body = slices.Clone(signed[:split])
	if err := verifySignature(public, label, body, signed[split:]); err != nil {
		return nil, err
	}
	return body, nil
}

// isZero reports whether every byte of b is zero.
func isZero(b []byte) bool {
	return bytes.Equal(b, make([]byte, len(b)))
}

// createLink is the body of the create link of a group, the first link (section 3.1).
// It names the admin, the group signing key and the recovery keys of the group.
type createLink struct {
	admin             DeviceID
	groupSigning      []byte
	recoverySigning   []byte
	recoveryReceiving []byte
}

// encode returns the body of the create link. The group identifier and the previous
// digest are zero, the serial is 1, and the recovery number and the last key number are 0.
// A key of the wrong length gives CodeInvalidArgument.
func (l createLink) encode() ([]byte, error) {
	if err := checkLength("group signing public key", l.groupSigning, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("recovery signing public key", l.recoverySigning, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("recovery receiving public key", l.recoveryReceiving, receivingPublicKeyLength); err != nil {
		return nil, err
	}
	body := make([]byte, 0, linkBodyLength)
	body = append(body, objectFormat, linkKindCreate)
	body = append(body, make([]byte, identifierLength)...) // group identifier: none before the link exists
	body = append(body, make([]byte, identifierLength)...) // previous digest: none
	body = binary.BigEndian.AppendUint32(body, 1)          // serial
	body = binary.BigEndian.AppendUint32(body, 0)          // recovery number
	body = binary.BigEndian.AppendUint32(body, 0)          // last key number
	body = append(body, l.admin[:]...)
	body = append(body, l.groupSigning...)
	body = append(body, l.recoverySigning...)
	body = append(body, l.recoveryReceiving...)
	return body, nil
}

// parseCreateLink reads a create link and checks its length and every fixed field.
// The result holds copies of the keys. A wrong format byte gives UNKNOWN_FORMAT,
// and every other violation gives MALFORMED_OBJECT.
func parseCreateLink(body []byte) (createLink, error) {
	if len(body) != linkBodyLength {
		return createLink{}, malformed("create link has %d bytes, want %d", len(body), linkBodyLength)
	}
	if body[0] != objectFormat {
		return createLink{}, &Error{Code: UnknownFormat, Err: fmt.Errorf("create link has format %d, want %d", body[0], objectFormat)}
	}
	if body[1] != linkKindCreate {
		return createLink{}, malformed("create link has kind %d, want %d", body[1], linkKindCreate)
	}
	if !isZero(body[linkGroupOffset:linkPrevOffset]) {
		return createLink{}, malformed("create link has a group identifier, want none")
	}
	if !isZero(body[linkPrevOffset:linkSerialOffset]) {
		return createLink{}, malformed("create link has a previous digest, want none")
	}
	if serial := binary.BigEndian.Uint32(body[linkSerialOffset:linkRecoveryNumberOffset]); serial != 1 {
		return createLink{}, malformed("create link has serial %d, want 1", serial)
	}
	if n := binary.BigEndian.Uint32(body[linkRecoveryNumberOffset:linkLastKeyOffset]); n != 0 {
		return createLink{}, malformed("create link has recovery number %d, want 0", n)
	}
	if n := binary.BigEndian.Uint32(body[linkLastKeyOffset:linkAdminOffset]); n != 0 {
		return createLink{}, malformed("create link has last key number %d, want 0", n)
	}
	var l createLink
	copy(l.admin[:], body[linkAdminOffset:linkGroupSigningOffset])
	l.groupSigning = slices.Clone(body[linkGroupSigningOffset:linkRecoverySigningOffset])
	l.recoverySigning = slices.Clone(body[linkRecoverySigningOffset:linkRecoveryReceivingOffset])
	l.recoveryReceiving = slices.Clone(body[linkRecoveryReceivingOffset:])
	return l, nil
}

// baseHead is the fixed part of a base (section 3.3): the group identifier, the
// digest of the link that the base follows, its version, its group key number and the key check.
type baseHead struct {
	group     [identifierLength]byte
	link      [identifierLength]byte
	version   uint64
	keyNumber uint32
	keyCheck  []byte
}

// personEntry is one person of a base: a person identifier and a name.
type personEntry struct {
	id   []byte
	name string
}

// deviceEntry is one device of a base (section 3.2).
type deviceEntry struct {
	id            DeviceID
	person        []byte
	name          string
	transport     []byte
	recordSigning []byte
	receiving1    []byte
	receiving2    []byte
}

// sharedVault is a vault of a base: its identifier, its key number, whether its key
// is pending, and the people with access to it (section 3.3).
type sharedVault struct {
	id         []byte
	keyNumber  uint32
	keyPending bool
	access     []vaultAccess
}

// vaultAccess is the role of one person in one vault.
type vaultAccess struct {
	person []byte
	role   Role
}

// removedDevice is a device that the group has removed: its identifier, its person,
// its record-signing key and the number of its last record (section 3.3).
type removedDevice struct {
	id            DeviceID
	person        []byte
	recordSigning []byte
	lastRecord    uint64
}

// vaultCutoff stops a removed or unknown device at a record number in a vault, and
// gives the number from which the device resumes, or 0 when it does not resume (section 3.3).
type vaultCutoff struct {
	vault      []byte
	device     DeviceID
	lastRecord uint64
	resume     uint64
}

// key returns the bytes by which the cut-offs of a base are ordered: vault, device and last record.
func (c vaultCutoff) key() []byte {
	out := make([]byte, 0, vaultLength+identifierLength+8)
	out = append(out, c.vault...)
	out = append(out, c.device[:]...)
	return binary.BigEndian.AppendUint64(out, c.lastRecord)
}

// baseBody is the body of a base, the member list of a group (section 3.3).
type baseBody struct {
	head             baseHead
	groupName        string
	relayRegions     []uint16
	relayListAddress string
	people           []personEntry
	devices          []deviceEntry
	vaults           []sharedVault
	removed          []removedDevice
	cutoffs          []vaultCutoff
}

// encode returns the body of the base. Each violation gives CodeInvalidArgument,
// and its text names the field and the limit. The version, the key number and the
// number of devices are at least 1. The relay regions keep the order of the group
// and have no duplicate; the people, the devices, the vaults, the removed devices and
// the cut-offs are strictly ascending by their keys, and every text is valid UTF-8 within its limit. A relay list address is
// empty or starts with https://. A vault key number is at least 1, its role is
// reader or editor, and a cut-off resumes above its last record or does not resume.
func (b baseBody) encode() ([]byte, error) {
	h := b.head
	if h.version < 1 {
		return nil, invalid("base version is %d, want at least 1", h.version)
	}
	if h.keyNumber < 1 {
		return nil, invalid("base key number is %d, want at least 1", h.keyNumber)
	}
	if err := checkLength("base key check", h.keyCheck, identifierLength); err != nil {
		return nil, err
	}
	if len(b.devices) < 1 {
		return nil, invalid("base has %d device entries, want at least 1", len(b.devices))
	}

	out := make([]byte, 0, baseHeadLength)
	out = append(out, objectFormat)
	out = append(out, h.group[:]...)
	out = append(out, h.link[:]...)
	out = binary.BigEndian.AppendUint64(out, h.version)
	out = binary.BigEndian.AppendUint32(out, h.keyNumber)
	out = append(out, h.keyCheck...)

	var err error
	if out, err = appendText(out, "group name", b.groupName, maxGroupName); err != nil {
		return nil, err
	}
	if out, err = appendCount(out, "relay regions", len(b.relayRegions), maxRelayRegions); err != nil {
		return nil, err
	}
	for i, r := range b.relayRegions {
		if slices.Contains(b.relayRegions[:i], r) {
			return nil, invalid("relay region %d is given twice", r)
		}
		out = binary.BigEndian.AppendUint16(out, r)
	}
	if b.relayListAddress != "" && !strings.HasPrefix(b.relayListAddress, relayListScheme) {
		return nil, invalid("relay list address does not start with %s", relayListScheme)
	}
	if out, err = appendText(out, "relay list address", b.relayListAddress, maxRelayListAddress); err != nil {
		return nil, err
	}

	if out, err = appendCount(out, "people", len(b.people), maxPeople); err != nil {
		return nil, err
	}
	for i, p := range b.people {
		if err := checkLength("person identifier", p.id, personLength); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(p.id, b.people[i-1].id) <= 0 {
			return nil, invalid("people are not strictly ascending at position %d", i)
		}
		out = append(out, p.id...)
		if out, err = appendText(out, "person name", p.name, maxPersonName); err != nil {
			return nil, err
		}
	}

	if out, err = appendCount(out, "device entries", len(b.devices), maxDevices); err != nil {
		return nil, err
	}
	for i, d := range b.devices {
		if i > 0 && bytes.Compare(d.id[:], b.devices[i-1].id[:]) <= 0 {
			return nil, invalid("device entries are not strictly ascending at position %d", i)
		}
		if out, err = appendDevice(out, d); err != nil {
			return nil, err
		}
	}
	return b.encodeTail(out)
}

// encodeTail appends the shared vaults, the removed devices and the vault cut-offs of a base, each with its count.
func (b baseBody) encodeTail(out []byte) ([]byte, error) {
	var err error
	if out, err = appendCount(out, "shared vaults", len(b.vaults), maxSharedVaults); err != nil {
		return nil, err
	}
	for i, v := range b.vaults {
		if err := checkLength("vault identifier", v.id, vaultLength); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(v.id, b.vaults[i-1].id) <= 0 {
			return nil, invalid("shared vaults are not strictly ascending at position %d", i)
		}
		if v.keyNumber < 1 {
			return nil, invalid("vault key number is %d, want at least 1", v.keyNumber)
		}
		out = append(out, v.id...)
		out = binary.BigEndian.AppendUint32(out, v.keyNumber)
		out = append(out, boolByte(v.keyPending))
		if out, err = appendCount(out, "vault access entries", len(v.access), maxAccess); err != nil {
			return nil, err
		}
		for j, a := range v.access {
			if err := checkLength("vault access person", a.person, personLength); err != nil {
				return nil, err
			}
			if j > 0 && bytes.Compare(a.person, v.access[j-1].person) <= 0 {
				return nil, invalid("vault access is not strictly ascending at position %d", j)
			}
			if a.role != RoleReader && a.role != RoleEditor {
				return nil, invalid("vault access role is %d, want reader or editor", a.role)
			}
			out = append(out, a.person...)
			out = append(out, byte(a.role))
		}
	}

	if out, err = appendCount(out, "removed devices", len(b.removed), maxRemoved); err != nil {
		return nil, err
	}
	for i, r := range b.removed {
		if i > 0 && bytes.Compare(r.id[:], b.removed[i-1].id[:]) <= 0 {
			return nil, invalid("removed devices are not strictly ascending at position %d", i)
		}
		if err := checkLength("removed device person", r.person, personLength); err != nil {
			return nil, err
		}
		if err := checkLength("removed device record-signing key", r.recordSigning, signingPublicKeyLength); err != nil {
			return nil, err
		}
		out = append(out, r.id[:]...)
		out = append(out, r.person...)
		out = append(out, r.recordSigning...)
		out = binary.BigEndian.AppendUint64(out, r.lastRecord)
	}

	if out, err = appendCount(out, "vault cut-offs", len(b.cutoffs), maxCutoffs); err != nil {
		return nil, err
	}
	for i, c := range b.cutoffs {
		if err := checkLength("cut-off vault", c.vault, vaultLength); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(c.key(), b.cutoffs[i-1].key()) <= 0 {
			return nil, invalid("vault cut-offs are not strictly ascending at position %d", i)
		}
		if c.resume != 0 && c.resume <= c.lastRecord {
			return nil, invalid("cut-off resumes at %d, which is not above its last record %d", c.resume, c.lastRecord)
		}
		out = append(out, c.vault...)
		out = append(out, c.device[:]...)
		out = binary.BigEndian.AppendUint64(out, c.lastRecord)
		out = binary.BigEndian.AppendUint64(out, c.resume)
	}
	return out, nil
}

// boolByte returns 1 for true and 0 for false.
func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// appendDevice appends one device entry: the identifier, the person, the name and the four public keys.
func appendDevice(dst []byte, d deviceEntry) ([]byte, error) {
	if err := checkLength("device person", d.person, personLength); err != nil {
		return nil, err
	}
	if err := checkLength("device transport key", d.transport, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("device record-signing key", d.recordSigning, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("device receiving key 1", d.receiving1, receivingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("device receiving key 2", d.receiving2, receivingPublicKeyLength); err != nil {
		return nil, err
	}
	dst = append(dst, d.id[:]...)
	dst = append(dst, d.person...)
	dst, err := appendText(dst, "device name", d.name, maxDeviceName)
	if err != nil {
		return nil, err
	}
	dst = append(dst, d.transport...)
	dst = append(dst, d.recordSigning...)
	dst = append(dst, d.receiving1...)
	dst = append(dst, d.receiving2...)
	return dst, nil
}

// encode returns the bytes of the device record (N-13). The tunnel address is the one that
// follows from the network key and the device, the used relay regions come first with zeros
// after them, and each address is 16 bytes and a port. The record is not checked for its
// key number, so that the join record and the other records can both be encoded.
func (r recordBody) encode() ([]byte, error) {
	if err := checkLength("network key", r.networkKey, networkKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("discovery key", r.discoveryKey, networkKeyLength); err != nil {
		return nil, err
	}
	if len(r.regions) > recordRegions {
		return nil, invalid("device record has %d regions, the limit is %d", len(r.regions), recordRegions)
	}
	if len(r.addresses) > maxRecordAddresses {
		return nil, invalid("device record has %d addresses, the limit is %d", len(r.addresses), maxRecordAddresses)
	}
	tunnel, err := tunnelAddress(r.networkKey, r.device)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, recordHeadLength+len(r.addresses)*recordAddressLength)
	out = append(out, recordVersion)
	out = append(out, r.device[:]...)
	out = binary.BigEndian.AppendUint32(out, r.keyNumber)
	out = binary.BigEndian.AppendUint64(out, r.sequence)
	out = append(out, r.networkKey...)
	out = append(out, r.discoveryKey...)
	tunnel16 := tunnel.As16()
	out = append(out, tunnel16[:]...)
	for i := range recordRegions {
		var slot uint16
		if i < len(r.regions) {
			slot = r.regions[i]
		}
		out = binary.BigEndian.AppendUint16(out, slot)
	}
	count, err := byteCount("device record addresses", len(r.addresses))
	if err != nil {
		return nil, err
	}
	out = append(out, count)
	for _, a := range r.addresses {
		addr16 := a.Addr().As16()
		out = append(out, addr16[:]...)
		out = binary.BigEndian.AppendUint16(out, a.Port())
	}
	return out, nil
}

// appendText appends a text as a u16 length and its bytes. The text must be valid UTF-8 and at most limit bytes.
func appendText(dst []byte, field, text string, limit int) ([]byte, error) {
	if !utf8.ValidString(text) {
		return nil, invalid("%s is not valid UTF-8", field)
	}
	n := len(text)
	if n > limit || n > math.MaxUint16 {
		return nil, invalid("%s has %d bytes, the limit is %d", field, n, limit)
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	return append(dst, text...), nil
}

// appendCount appends a count as u16. The count must be from 0 to limit.
func appendCount(dst []byte, field string, n, limit int) ([]byte, error) {
	if n < 0 || n > limit || n > math.MaxUint16 {
		return nil, invalid("%s has %d entries, the limit is %d", field, n, limit)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(n)), nil
}

// parseBaseHead reads the fixed part of a base. The result holds copies. It checks
// the length, the format, and that the version and the key number are at least 1.
// A wrong format byte gives UNKNOWN_FORMAT, and every other violation gives
// MALFORMED_OBJECT. The rest of the base is read by parseBase in decode.go.
func parseBaseHead(body []byte) (baseHead, error) {
	if len(body) < baseHeadLength {
		return baseHead{}, malformed("base has %d bytes, want at least %d", len(body), baseHeadLength)
	}
	if body[0] != objectFormat {
		return baseHead{}, &Error{Code: UnknownFormat, Err: fmt.Errorf("base has format %d, want %d", body[0], objectFormat)}
	}
	var h baseHead
	copy(h.group[:], body[1:33])
	copy(h.link[:], body[33:65])
	h.version = binary.BigEndian.Uint64(body[65:73])
	h.keyNumber = binary.BigEndian.Uint32(body[73:77])
	h.keyCheck = slices.Clone(body[77:baseHeadLength])
	if h.version < 1 {
		return baseHead{}, malformed("base has version %d, want at least 1", h.version)
	}
	if h.keyNumber < 1 {
		return baseHead{}, malformed("base has key number %d, want at least 1", h.keyNumber)
	}
	return h, nil
}
