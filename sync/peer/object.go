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
// Only the create link and the first base of a group are built here. Shared vaults,
// removed devices, vault cut-offs and a full decoder of a base belong to KR-031.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"unicode/utf8"
)

// Lengths and limits of the objects, each defined once. The limits are those of PEER_GROUPS_SPEC.md, section 21.
const (
	// objectFormat is the format byte of every object (section 3).
	objectFormat = 1
	// linkKindCreate is the kind of the create link (section 3.1).
	linkKindCreate = 1
	// identifierLength is the length of a group identifier and of a digest.
	identifierLength = 32
	// signatureLength is the length of an ML-DSA-65 signature (section 2).
	signatureLength = 3309
	// linkBodyLength is the length of the body of a link that has the key of a group (section 3.1).
	linkBodyLength = 5230
	// personLength is the length of a person identifier (section 3.2).
	personLength = 16
	// baseHeadLength is the length of the fixed part of a base, before the group name (section 3.3).
	baseHeadLength = 109
	// maxPeople, maxDevices, maxRelayRegions, maxDeviceName, maxGroupName and maxPersonName are limits of section 21.
	maxPeople       = 64
	maxDevices      = 64
	maxRelayRegions = 16
	maxDeviceName   = 100
	maxGroupName    = 200
	maxPersonName   = 200
	// maxRelayListAddress is the limit of the relay list address of a base.
	maxRelayListAddress = 200
	// maxBaseSigned is the limit of a signed base, in bytes (section 21).
	maxBaseSigned = 2097152
)

// The labels of the signatures of a link and a base (section 2).
const (
	labelSignLink = "sign-link"
	labelSignBase = "sign-base"
)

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

// checkLength returns an error unless value has want bytes.
func checkLength(field string, value []byte, want int) error {
	if len(value) != want {
		return invalid("%s has %d bytes, want %d", field, len(value), want)
	}
	return nil
}

// objectDigest returns the SHA-256 digest of the signed message of an object: the
// labelled body, without the signature (G-04). The group identifier is the digest of the create link.
func objectDigest(label string, body []byte) [identifierLength]byte {
	return sha256.Sum256(labelled(label, body))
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

// openObject checks the signature at the end of a signed object with the public
// key and returns the body as a copy. A signed object must be longer than the
// signature. The caller adds the code of the error.
func openObject(public []byte, label string, signed []byte) (body []byte, err error) {
	if len(signed) <= signatureLength || len(signed) > maxBaseSigned {
		return nil, fmt.Errorf("signed object has %d bytes, want from %d to %d", len(signed), signatureLength+1, maxBaseSigned)
	}
	split := len(signed) - signatureLength
	body = slices.Clone(signed[:split])
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if err := mldsa.Verify(pk, labelled(label, body), signed[split:], &mldsa.Options{}); err != nil {
		return nil, fmt.Errorf("signature of %s: %w", label, err)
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
// The result holds copies of the keys. The caller gives the error its code.
func parseCreateLink(body []byte) (createLink, error) {
	if len(body) != linkBodyLength {
		return createLink{}, fmt.Errorf("create link has %d bytes, want %d", len(body), linkBodyLength)
	}
	if body[0] != objectFormat {
		return createLink{}, fmt.Errorf("create link has format %d, want %d", body[0], objectFormat)
	}
	if body[1] != linkKindCreate {
		return createLink{}, fmt.Errorf("create link has kind %d, want %d", body[1], linkKindCreate)
	}
	if !isZero(body[linkGroupOffset:linkPrevOffset]) {
		return createLink{}, fmt.Errorf("create link has a group identifier, want none")
	}
	if !isZero(body[linkPrevOffset:linkSerialOffset]) {
		return createLink{}, fmt.Errorf("create link has a previous digest, want none")
	}
	if serial := binary.BigEndian.Uint32(body[linkSerialOffset:linkRecoveryNumberOffset]); serial != 1 {
		return createLink{}, fmt.Errorf("create link has serial %d, want 1", serial)
	}
	if n := binary.BigEndian.Uint32(body[linkRecoveryNumberOffset:linkLastKeyOffset]); n != 0 {
		return createLink{}, fmt.Errorf("create link has recovery number %d, want 0", n)
	}
	if n := binary.BigEndian.Uint32(body[linkLastKeyOffset:linkAdminOffset]); n != 0 {
		return createLink{}, fmt.Errorf("create link has last key number %d, want 0", n)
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

// baseBody is the body of a base, the member list of a group (section 3.3).
type baseBody struct {
	head         baseHead
	groupName    string
	relayRegions []uint16
	people       []personEntry
	devices      []deviceEntry
}

// encode returns the body of the base. It is the first member list of a group.
// Shared vaults, removed devices and vault cut-offs are not written yet: their three
// counts are zero, and their lists come with KR-031. Each violation gives
// CodeInvalidArgument, and its text names the field and the limit. The version,
// the key number and the number of devices are at least 1. The relay regions,
// the people and the devices are strictly ascending by their keys, and their
// texts are valid UTF-8 within their limits.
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
		if i > 0 && r <= b.relayRegions[i-1] {
			return nil, invalid("relay regions are not strictly ascending at position %d", i)
		}
		out = binary.BigEndian.AppendUint16(out, r)
	}
	// The relay list address is empty: the default list of N-28 is used.
	if out, err = appendText(out, "relay list address", "", maxRelayListAddress); err != nil {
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

	// The counts of shared vaults, removed devices and vault cut-offs: all zero in the first base (KR-031).
	return append(out, make([]byte, 3*2)...), nil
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
// Reading the people and the devices needs a full decoder, which KR-031 adds.
func parseBaseHead(body []byte) (baseHead, error) {
	if len(body) < baseHeadLength {
		return baseHead{}, fmt.Errorf("base has %d bytes, want at least %d", len(body), baseHeadLength)
	}
	if body[0] != objectFormat {
		return baseHead{}, fmt.Errorf("base has format %d, want %d", body[0], objectFormat)
	}
	var h baseHead
	copy(h.group[:], body[1:33])
	copy(h.link[:], body[33:65])
	h.version = binary.BigEndian.Uint64(body[65:73])
	h.keyNumber = binary.BigEndian.Uint32(body[73:77])
	h.keyCheck = slices.Clone(body[77:baseHeadLength])
	if h.version < 1 {
		return baseHead{}, fmt.Errorf("base has version %d, want at least 1", h.version)
	}
	if h.keyNumber < 1 {
		return baseHead{}, fmt.Errorf("base has key number %d, want at least 1", h.keyNumber)
	}
	return h, nil
}
