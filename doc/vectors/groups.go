package main

// This file holds the names, limits, encoders and derivations of
// doc/PEER_GROUPS_SPEC.md, a fixed test scenario of one group, and the valid
// vector definitions of groups.json. The vectors are listed in groupDefinitions
// in the order of section 17 of the specification. The checker and the invalid
// examples are in other files and use the functions of this file.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
)

const (
	groupsSpecPath    = "doc/PEER_GROUPS_SPEC.md"
	groupsSpecVersion = 2
	objectFormat      = 1

	personLength         = 16
	vaultLength          = 16
	recoverySecretLength = 32
	joinNonceLength      = 32
	aesTagLength         = 16
	nonceLength          = 12
)

// Sizes of the bodies and of the signed objects (section 3 and section 2).
const (
	linkBodyLength            = 5230
	linkSignedLength          = linkBodyLength + signatureLength
	deviceEntryFixedLength    = 6386
	additionFixedLength       = 6451
	deviceUpdateFixedLength   = 109
	confirmationLength        = 141
	confirmationSignedLength  = confirmationLength + signatureLength
	keyMessageLength          = 1319
	keyMessageSignedLength    = keyMessageLength + signatureLength
	removalNoticeLength       = 113
	removalNoticeSignedLength = removalNoticeLength + signatureLength
	leaveNoticeLength         = 73
	leaveNoticeSignedLength   = leaveNoticeLength + signatureLength
	handoverAcceptLength      = 2049
	handoverAcceptSignedLen   = handoverAcceptLength + signatureLength
	sealedKeyLength           = 1168
	removedDeviceLength       = 2008
	vaultCutoffLength         = 64
	openingFixedLength        = 6370
	openingMaxLength          = 6470
	listStateLength           = 112
	handoverOfferLength       = 64
	listPartHeaderLength      = 9
	// sealedKeysThreeLength is the size of the sealed keys with three key messages.
	sealedKeysThreeLength = 2 + 3*keyMessageSignedLength + aesTagLength
)

// Limits of the specification. All of them are proposed (section 21).
const (
	maxLinks          = 64
	maxRecoveries     = 63
	maxPeople         = 64
	maxDevices        = 64
	maxSharedVaults   = 64
	maxAccess         = 64
	maxRelayRegions   = 16
	maxRelayListAddr  = 200
	maxRemoved        = 256
	maxCutoffs        = 512
	maxRemovalLinks   = 7
	maxDeviceName     = 100
	maxGroupName      = 200
	maxPersonName     = 200
	maxContact        = 1024
	maxBaseSigned     = 2097152
	maxAdditionSigned = additionFixedLength + maxDeviceName + signatureLength
	maxUpdateSigned   = deviceUpdateFixedLength + maxContact + signatureLength
	maxUnknownSigners = 256
	maxListPart       = 65000
	maxListPartFrame  = listPartHeaderLength + maxListPart
	maxSealedKeys     = 1048576
	maxSealedMessages = (maxSealedKeys - aesTagLength - 2) / keyMessageSignedLength
	maxSessionBytes   = 33554432
	maxRemovalPayload = removalNoticeSignedLength + 1 + maxRemovalLinks*linkSignedLength
	// Times of the joining session, in seconds (section 12).
	invitationSeconds = 600
	silenceSeconds    = 60
	startSeconds      = 10
	joinNumberModulus = 1000000
)

// Labels of the signatures (section 2) and of the derivations and the joining
// session (sections 4, 12 and 3.3).
const (
	labelSignLink            = "sign-link"
	labelSignBase            = "sign-base"
	labelSignAddition        = "sign-addition"
	labelSignUpdate          = "sign-update"
	labelSignConfirmation    = "sign-confirmation"
	labelSignKey             = "sign-key"
	labelSignRemoval         = "sign-removal"
	labelSignLeave           = "sign-leave"
	labelSignHandoverAccept  = "sign-handover-accept"
	labelKeyCheck            = "key-check"
	labelRecoverySigningSeed = "recovery-signing-seed"
	labelRecoveryReceiving   = "recovery-receiving-seed"
	labelListDigest          = "list-digest"
	labelJoinProofKey        = "join-proof-key"
	labelJoinProofNewcomer   = "join-proof-newcomer"
	labelJoinProofInviter    = "join-proof-inviter"
	labelJoinCommitNewcomer  = "join-commit-newcomer"
	labelJoinCommitInviter   = "join-commit-inviter"
	labelJoinNumber          = "join-number"
	labelJoinDeliveryKey     = "join-delivery-key"
	labelJoinDeliveryNonce   = "join-delivery-nonce"
)

// Names of the valid vectors, in the order of section 17 of the specification.
const (
	gvecRecoverySigningPublicKey   = "recovery-signing-public-key"
	gvecRecoveryReceivingPublicKey = "recovery-receiving-public-key"
	gvecKeyCheck                   = "key-check"
	gvecLinkCreate                 = "link-create"
	gvecGroupIdentifier            = "group-identifier"
	gvecBase                       = "base"
	gvecAddition                   = "addition"
	gvecDeviceUpdate               = "device-update"
	gvecConfirmation               = "confirmation"
	gvecKeyMessageSessionPart      = "key-message-session-part"
	gvecKeyMessageGroupKey         = "key-message-group-key"
	gvecKeyMessageVaultKey         = "key-message-vault-key"
	gvecBaseRemoval                = "base-removal"
	gvecRemovalNotice              = "removal-notice"
	gvecBaseVaultAccess            = "base-vault-access"
	gvecLeaveNotice                = "leave-notice"
	gvecHandoverAccept             = "handover-accept"
	gvecLinkHandover               = "link-handover"
	gvecLinkRecovery               = "link-recovery"
	gvecRecoveryKeyNumber          = "recovery-key-number"
	gvecListDigest                 = "list-digest"
	gvecMessageRemovalNotice       = "message-removal-notice"
	gvecMessageListState           = "message-list-state"
	gvecMessageListPart            = "message-list-part"
	gvecMessageListDone            = "message-list-done"
	gvecMessageConfirm             = "message-confirm"
	gvecMessageHandoverOffer       = "message-handover-offer"
	gvecMessageHandoverAccept      = "message-handover-accept"
	gvecJoinProofKey               = "join-proof-key"
	gvecJoinProofNewcomer          = "join-proof-newcomer"
	gvecJoinProofInviter           = "join-proof-inviter"
	gvecJoinOpeningNewcomer        = "join-opening-newcomer"
	gvecJoinOpeningInviter         = "join-opening-inviter"
	gvecJoinCommitNewcomer         = "join-commit-newcomer"
	gvecJoinCommitInviter          = "join-commit-inviter"
	gvecJoinNumber                 = "join-number"
	gvecJoinDeliveryKey            = "join-delivery-key"
	gvecJoinDeliveryNonce          = "join-delivery-nonce"
	gvecJoinSealedKeys             = "join-sealed-keys"
	gvecMessageJoinProof           = "message-join-proof"
	gvecMessageJoinCommit          = "message-join-commit"
	gvecMessageJoinOpen            = "message-join-open"
	gvecMessageJoinDecision        = "message-join-decision"
	gvecMessageJoinReady           = "message-join-ready"
	gvecMessageJoinPackage         = "message-join-package"
	gvecMessageJoinDone            = "message-join-done"
)

// Frame types of stage 2 (section 11) and of the joining session (section 12).
const (
	frameRemovalNotice  frameType = 0x10
	frameListState      frameType = 0x11
	frameListPart       frameType = 0x12
	frameListDone       frameType = 0x13
	frameConfirm        frameType = 0x14
	frameHandoverOffer  frameType = 0x15
	frameHandoverAccept frameType = 0x16
	frameJoinProof      frameType = 0x20
	frameJoinCommit     frameType = 0x21
	frameJoinOpen       frameType = 0x22
	frameJoinDecision   frameType = 0x23
	frameJoinReady      frameType = 0x24
	frameJoinPackage    frameType = 0x25
	frameJoinDone       frameType = 0x26
)

// groupFrameNames holds the names of the frames of this document.
var groupFrameNames = map[frameType]string{
	frameRemovalNotice:  "REMOVAL_NOTICE",
	frameListState:      "LIST_STATE",
	frameListPart:       "LIST_PART",
	frameListDone:       "LIST_DONE",
	frameConfirm:        "CONFIRM",
	frameHandoverOffer:  "HANDOVER_OFFER",
	frameHandoverAccept: "HANDOVER_ACCEPT",
	frameJoinProof:      "JOIN_PROOF",
	frameJoinCommit:     "JOIN_COMMIT",
	frameJoinOpen:       "JOIN_OPEN",
	frameJoinDecision:   "JOIN_DECISION",
	frameJoinReady:      "JOIN_READY",
	frameJoinPackage:    "JOIN_PACKAGE",
	frameJoinDone:       "JOIN_DONE",
}

// Object kinds of LIST_PART (section 11).
const (
	kindLink          uint8 = 1
	kindBase          uint8 = 2
	kindAddition      uint8 = 3
	kindDeviceUpdate  uint8 = 4
	kindConfirmation  uint8 = 5
	kindRemovalNotice uint8 = 6
	kindLeaveNotice   uint8 = 7
	kindKeyMessage    uint8 = 8
	kindSealedKeys    uint8 = 9
)

// Values of the fields that are enumerations.
const (
	linkKindCreate   uint8 = 1
	linkKindHandover uint8 = 2
	linkKindRecovery uint8 = 3

	roleReader uint8 = 1
	roleEditor uint8 = 2

	keyKindSessionPart uint8 = 1
	keyKindGroupKey    uint8 = 2
	keyKindVaultKey    uint8 = 3

	signerKindGroup  uint8 = 1
	signerKindDevice uint8 = 2

	decisionApproved        uint8 = 1
	decisionNumbersDiffer   uint8 = 2
	decisionRejected        uint8 = 3
	decisionInvitationEnded uint8 = 4
)

// encoder builds an object body. It checks sizes and limits and keeps the first
// error. It does not check the order of lists or the meaning of the fields.
type encoder struct {
	buf []byte
	err error
}

// fail records an error unless one is already recorded.
func (e *encoder) fail(format string, args ...any) {
	if e.err == nil {
		e.err = fmt.Errorf(format, args...)
	}
}

// fixed writes exactly n bytes.
func (e *encoder) fixed(name string, b []byte, n int) {
	if e.err != nil {
		return
	}
	if len(b) != n {
		e.fail("%s has %d bytes, want %d", name, len(b), n)
		return
	}
	e.buf = append(e.buf, b...)
}

func (e *encoder) u8(v uint8) {
	if e.err == nil {
		e.buf = append(e.buf, v)
	}
}

func (e *encoder) u16(v uint16) {
	if e.err == nil {
		e.buf = binary.BigEndian.AppendUint16(e.buf, v)
	}
}

func (e *encoder) u32(v uint32) {
	if e.err == nil {
		e.buf = binary.BigEndian.AppendUint32(e.buf, v)
	}
}

func (e *encoder) u64(v uint64) {
	if e.err == nil {
		e.buf = binary.BigEndian.AppendUint64(e.buf, v)
	}
}

// length16 converts n to a two-byte length. It refuses n outside 0 to math.MaxUint16,
// so that the conversion cannot overflow.
func length16(n int) (uint16, bool) {
	if n < 0 || n > math.MaxUint16 {
		return 0, false
	}
	return uint16(n), true
}

// count writes the number of elements of a list, which is at most limit.
func (e *encoder) count(name string, n, limit int) {
	if e.err != nil {
		return
	}
	v, ok := length16(n)
	if !ok || n > limit {
		e.fail("%s has %d elements, the limit is %d", name, n, limit)
		return
	}
	e.buf = binary.BigEndian.AppendUint16(e.buf, v)
}

// varBytes writes a length of two bytes and the bytes, which are at most limit.
func (e *encoder) varBytes(name string, b []byte, limit int) {
	if e.err != nil {
		return
	}
	n := len(b)
	v, ok := length16(n)
	if !ok || n > limit {
		e.fail("%s has %d bytes, the limit is %d", name, n, limit)
		return
	}
	e.buf = binary.BigEndian.AppendUint16(e.buf, v)
	e.buf = append(e.buf, b...)
}

// text writes a text of at most limit bytes (section 2 of the specification).
func (e *encoder) text(name, s string, limit int) {
	e.varBytes(name, []byte(s), limit)
}

// result returns the bytes or the first error.
func (e *encoder) result() ([]byte, error) {
	if e.err != nil {
		return nil, e.err
	}
	return e.buf, nil
}

// link is the body of a link (section 3.1).
type link struct {
	Kind                    uint8
	GroupID                 []byte
	PrevDigest              []byte
	Serial                  uint32
	RecoveryNumber          uint32
	LastKeyNumber           uint32
	AdminID                 []byte
	GroupSigningPublic      []byte
	RecoverySigningPublic   []byte
	RecoveryReceivingPublic []byte
}

// encode returns the body of the link.
func (l link) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.u8(l.Kind)
	e.fixed("group identifier", l.GroupID, identifierLength)
	e.fixed("previous link digest", l.PrevDigest, identifierLength)
	e.u32(l.Serial)
	e.u32(l.RecoveryNumber)
	e.u32(l.LastKeyNumber)
	e.fixed("admin device identifier", l.AdminID, identifierLength)
	e.fixed("group signing public key", l.GroupSigningPublic, mldsaPublicKeyLen)
	e.fixed("recovery signing public key", l.RecoverySigningPublic, mldsaPublicKeyLen)
	e.fixed("recovery receiving public key", l.RecoveryReceivingPublic, hpkePublicKeyLen)
	return e.result()
}

// deviceEntry is a device entry (section 3.2).
type deviceEntry struct {
	Device     []byte
	Person     []byte
	Name       string
	Transport  []byte
	Record     []byte
	Receiving1 []byte
	Receiving2 []byte
}

// write appends the device entry to e.
func (d deviceEntry) write(e *encoder) {
	e.fixed("device identifier", d.Device, identifierLength)
	e.fixed("person", d.Person, personLength)
	e.text("device name", d.Name, maxDeviceName)
	e.fixed("transport public key", d.Transport, mldsaPublicKeyLen)
	e.fixed("record-signing public key", d.Record, mldsaPublicKeyLen)
	e.fixed("receiving public key 1", d.Receiving1, hpkePublicKeyLen)
	e.fixed("receiving public key 2", d.Receiving2, hpkePublicKeyLen)
}

// encode returns the device entry.
func (d deviceEntry) encode() ([]byte, error) {
	var e encoder
	d.write(&e)
	return e.result()
}

// person is an element of the people list of a base.
type person struct {
	ID   []byte
	Name string
}

// write appends the person to e.
func (p person) write(e *encoder) {
	e.fixed("person", p.ID, personLength)
	e.text("person name", p.Name, maxPersonName)
}

// encode returns the person.
func (p person) encode() ([]byte, error) {
	var e encoder
	p.write(&e)
	return e.result()
}

// vaultAccess is an element of the access list of a shared vault.
type vaultAccess struct {
	Person []byte
	Role   uint8
}

// write appends the access entry to e.
func (v vaultAccess) write(e *encoder) {
	e.fixed("person", v.Person, personLength)
	e.u8(v.Role)
}

// encode returns the access entry.
func (v vaultAccess) encode() ([]byte, error) {
	var e encoder
	v.write(&e)
	return e.result()
}

// sharedVault is an element of the shared vault list of a base.
type sharedVault struct {
	Vault      []byte
	KeyNumber  uint32
	KeyPending uint8
	Access     []vaultAccess
}

// write appends the shared vault to e.
func (v sharedVault) write(e *encoder) {
	e.fixed("vault", v.Vault, vaultLength)
	e.u32(v.KeyNumber)
	e.u8(v.KeyPending)
	e.count("access", len(v.Access), maxAccess)
	for _, a := range v.Access {
		a.write(e)
	}
}

// encode returns the shared vault.
func (v sharedVault) encode() ([]byte, error) {
	var e encoder
	v.write(&e)
	return e.result()
}

// removedDevice is an element of the removed list of a base.
type removedDevice struct {
	Device     []byte
	Person     []byte
	RecordKey  []byte
	LastRecord uint64
}

// write appends the removed device to e.
func (r removedDevice) write(e *encoder) {
	e.fixed("device identifier", r.Device, identifierLength)
	e.fixed("person", r.Person, personLength)
	e.fixed("record-signing public key", r.RecordKey, mldsaPublicKeyLen)
	e.u64(r.LastRecord)
}

// encode returns the removed device.
func (r removedDevice) encode() ([]byte, error) {
	var e encoder
	r.write(&e)
	return e.result()
}

// vaultCutoff is an element of the cut-off list of a base.
type vaultCutoff struct {
	Vault      []byte
	Device     []byte
	LastRecord uint64
	Resume     uint64
}

// write appends the cut-off to e.
func (c vaultCutoff) write(e *encoder) {
	e.fixed("vault", c.Vault, vaultLength)
	e.fixed("device identifier", c.Device, identifierLength)
	e.u64(c.LastRecord)
	e.u64(c.Resume)
}

// encode returns the cut-off.
func (c vaultCutoff) encode() ([]byte, error) {
	var e encoder
	c.write(&e)
	return e.result()
}

// base is the body of a base (section 3.3).
type base struct {
	Group        []byte
	LinkDigest   []byte
	Version      uint64
	KeyNumber    uint32
	KeyCheck     []byte
	GroupName    string
	RelayRegions []uint16
	// RelayListAddress is empty for the default list of N-28, or an https address.
	RelayListAddress string
	People           []person
	Devices          []deviceEntry
	Vaults           []sharedVault
	Removed          []removedDevice
	Cutoffs          []vaultCutoff
}

// encode returns the body of the base.
func (b base) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", b.Group, identifierLength)
	e.fixed("link digest", b.LinkDigest, identifierLength)
	e.u64(b.Version)
	e.u32(b.KeyNumber)
	e.fixed("key check", b.KeyCheck, identifierLength)
	e.text("group name", b.GroupName, maxGroupName)
	e.count("relay regions", len(b.RelayRegions), maxRelayRegions)
	for _, r := range b.RelayRegions {
		e.u16(r)
	}
	e.text("relay list address", b.RelayListAddress, maxRelayListAddr)
	e.count("people", len(b.People), maxPeople)
	for _, p := range b.People {
		p.write(&e)
	}
	e.count("device entries", len(b.Devices), maxDevices)
	for _, d := range b.Devices {
		d.write(&e)
	}
	e.count("shared vaults", len(b.Vaults), maxSharedVaults)
	for _, v := range b.Vaults {
		v.write(&e)
	}
	e.count("removed devices", len(b.Removed), maxRemoved)
	for _, r := range b.Removed {
		r.write(&e)
	}
	e.count("vault cut-offs", len(b.Cutoffs), maxCutoffs)
	for _, c := range b.Cutoffs {
		c.write(&e)
	}
	return e.result()
}

// addition is the body of an addition (section 3.4). It has no number and no time.
type addition struct {
	Group  []byte
	Signer []byte
	Entry  deviceEntry
}

// encode returns the body of the addition.
func (a addition) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", a.Group, identifierLength)
	e.fixed("signer device identifier", a.Signer, identifierLength)
	a.Entry.write(&e)
	return e.result()
}

// deviceUpdate is the body of a device update (section 3.5).
type deviceUpdate struct {
	Group      []byte
	Device     []byte
	Counter    uint64
	NetworkKey []byte
	Region     uint16
	Contact    []byte
}

// encode returns the body of the device update.
func (d deviceUpdate) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", d.Group, identifierLength)
	e.fixed("device identifier", d.Device, identifierLength)
	e.u64(d.Counter)
	e.fixed("network key", d.NetworkKey, identifierLength)
	e.u16(d.Region)
	e.varBytes("contact", d.Contact, maxContact)
	return e.result()
}

// confirmation is the body of a confirmation (section 3.5).
type confirmation struct {
	Group       []byte
	Device      []byte
	LinkDigest  []byte
	BaseVersion uint64
	BaseDigest  []byte
	KeyNumber   uint32
}

// encode returns the body of the confirmation.
func (c confirmation) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", c.Group, identifierLength)
	e.fixed("device identifier", c.Device, identifierLength)
	e.fixed("link digest", c.LinkDigest, identifierLength)
	e.u64(c.BaseVersion)
	e.fixed("base digest", c.BaseDigest, identifierLength)
	e.u32(c.KeyNumber)
	return e.result()
}

// keyMessage is the body of a key message (section 3.5).
type keyMessage struct {
	Group        []byte
	LinkDigest   []byte
	Kind         uint8
	Vault        []byte
	KeyNumber    uint32
	Recipient    []byte
	SignerKind   uint8
	SignerDevice []byte
	Sealed       []byte
}

// encode returns the body of the key message.
func (k keyMessage) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", k.Group, identifierLength)
	e.fixed("link digest", k.LinkDigest, identifierLength)
	e.u8(k.Kind)
	e.fixed("vault", k.Vault, vaultLength)
	e.u32(k.KeyNumber)
	e.fixed("recipient device identifier", k.Recipient, identifierLength)
	e.u8(k.SignerKind)
	e.fixed("signer device identifier", k.SignerDevice, identifierLength)
	e.fixed("sealed key", k.Sealed, sealedKeyLength)
	return e.result()
}

// removalNotice is the body of a removal notice (section 3.5).
type removalNotice struct {
	Group       []byte
	LinkDigest  []byte
	BaseVersion uint64
	Device      []byte
	LastRecord  uint64
}

// encode returns the body of the removal notice.
func (r removalNotice) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", r.Group, identifierLength)
	e.fixed("link digest", r.LinkDigest, identifierLength)
	e.u64(r.BaseVersion)
	e.fixed("device identifier", r.Device, identifierLength)
	e.u64(r.LastRecord)
	return e.result()
}

// leaveNotice is the body of a leave notice (section 3.5).
type leaveNotice struct {
	Group      []byte
	Device     []byte
	LastRecord uint64
}

// encode returns the body of the leave notice.
func (l leaveNotice) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", l.Group, identifierLength)
	e.fixed("device identifier", l.Device, identifierLength)
	e.u64(l.LastRecord)
	return e.result()
}

// handoverAccept is the body of a handover accept (section 3.5).
type handoverAccept struct {
	Group                 []byte
	CurrentLinkDigest     []byte
	Target                []byte
	NewGroupSigningPublic []byte
}

// encode returns the body of the handover accept.
func (h handoverAccept) encode() ([]byte, error) {
	var e encoder
	e.u8(objectFormat)
	e.fixed("group identifier", h.Group, identifierLength)
	e.fixed("current link digest", h.CurrentLinkDigest, identifierLength)
	e.fixed("target device identifier", h.Target, identifierLength)
	e.fixed("new group signing public key", h.NewGroupSigningPublic, mldsaPublicKeyLen)
	return e.result()
}

// opening is the opening of a joining session (section 12). It has no format byte.
type opening struct {
	Nonce      []byte
	Name       string
	Transport  []byte
	Record     []byte
	Receiving1 []byte
	Receiving2 []byte
}

// encode returns the opening.
func (o opening) encode() ([]byte, error) {
	var e encoder
	e.fixed("nonce", o.Nonce, joinNonceLength)
	e.text("device name", o.Name, maxDeviceName)
	e.fixed("transport public key", o.Transport, mldsaPublicKeyLen)
	e.fixed("record-signing public key", o.Record, mldsaPublicKeyLen)
	e.fixed("receiving public key 1", o.Receiving1, hpkePublicKeyLen)
	e.fixed("receiving public key 2", o.Receiving2, hpkePublicKeyLen)
	return e.result()
}

// signedMessage is the message that a signature of a label covers (section 2).
func signedMessage(label string, body []byte) []byte {
	return info(label, body)
}

// digest is the SHA-256 of the signed message of an object, without its signature.
func digest(label string, body []byte) []byte {
	h := sha256.Sum256(signedMessage(label, body))
	return h[:]
}

// signObject returns the body followed by the deterministic ML-DSA-65 signature
// of the signed message. The context is empty and the message is not pre-hashed.
func signObject(seed []byte, label string, body []byte) ([]byte, error) {
	key, err := transportKey(seed)
	if err != nil {
		return nil, fmt.Errorf("sign %s: %w", label, err)
	}
	sig, err := key.SignDeterministic(signedMessage(label, body), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sign %s: %w", label, err)
	}
	if err := need("signature", sig, signatureLength); err != nil {
		return nil, err
	}
	return join(body, sig), nil
}

// deriveContext is the key derivation of PEER_SPEC.md P-42 with a context.
func deriveContext(secret []byte, label string, context []byte) ([]byte, error) {
	out, err := hkdf.Key(sha256.New, secret, nil, string(info(label, context)), symmetricKeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", label, err)
	}
	return out, nil
}

// recoverySigningSeed returns the ML-DSA-65 seed of the recovery signing key.
func recoverySigningSeed(secret []byte) ([]byte, error) {
	if err := need("recovery secret", secret, recoverySecretLength); err != nil {
		return nil, err
	}
	return deriveContext(secret, labelRecoverySigningSeed, nil)
}

// recoveryReceivingSeed returns the HPKE seed of the recovery receiving pair.
func recoveryReceivingSeed(secret []byte) ([]byte, error) {
	if err := need("recovery secret", secret, recoverySecretLength); err != nil {
		return nil, err
	}
	return deriveContext(secret, labelRecoveryReceiving, nil)
}

// keyCheck returns the key check of a session part (section 3.3).
func keyCheck(part []byte) ([]byte, error) {
	if err := need("session part", part, symmetricKeyLen); err != nil {
		return nil, err
	}
	return deriveContext(part, labelKeyCheck, nil)
}

// recoveryKeyNumber returns the key number after a recovery: the last key number,
// plus 1, plus the first three bytes of the digest of the recovery link (G-21).
func recoveryKeyNumber(lastKeyNumber uint32, linkDigest []byte) (uint32, error) {
	if err := need("link digest", linkDigest, identifierLength); err != nil {
		return 0, err
	}
	prefix := uint64(linkDigest[0])<<16 | uint64(linkDigest[1])<<8 | uint64(linkDigest[2])
	n := uint64(lastKeyNumber) + 1 + prefix
	if n > math.MaxUint32 {
		return 0, fmt.Errorf("key number %d is above %d", n, uint64(math.MaxUint32))
	}
	return uint32(n), nil
}

// listDigest is the digest of the objects of a list (section 11). The digests are
// sorted in a copy, so the order of the input does not matter.
func listDigest(digests [][]byte) ([]byte, error) {
	n := len(digests)
	if n < 0 || int64(n) > math.MaxUint32 {
		return nil, fmt.Errorf("list has %d digests", n)
	}
	sorted := slices.Clone(digests)
	for _, d := range sorted {
		if err := need("digest", d, identifierLength); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(sorted, bytes.Compare)
	body := binary.BigEndian.AppendUint32(nil, uint32(n))
	for _, d := range sorted {
		body = append(body, d...)
	}
	h := sha256.Sum256(info(labelListDigest, body))
	return h[:], nil
}

// joinMAC returns the MAC of a join proof (section 12).
func joinMAC(label string, proofKey, exporter, newcomerID, inviterID []byte) ([]byte, error) {
	if err := need("proof key", proofKey, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("exporter", exporter, exporterLength); err != nil {
		return nil, err
	}
	if err := need("newcomer identifier", newcomerID, identifierLength); err != nil {
		return nil, err
	}
	if err := need("inviter identifier", inviterID, identifierLength); err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, proofKey)
	m.Write(info(label, join(exporter, newcomerID, inviterID)))
	return m.Sum(nil), nil
}

// commitment returns the commitment to an opening (section 12).
func commitment(label string, exporter, openingBytes []byte) ([]byte, error) {
	if err := need("exporter", exporter, exporterLength); err != nil {
		return nil, err
	}
	if n := len(openingBytes); n < openingFixedLength || n > openingMaxLength {
		return nil, fmt.Errorf("opening has %d bytes, want %d to %d", n, openingFixedLength, openingMaxLength)
	}
	h := sha256.Sum256(info(label, join(exporter, openingBytes)))
	return h[:], nil
}

// joinNumber returns the six digits that both sides compare (G-53). It covers
// the openings and not the commitments.
func joinNumber(newcomerOpening, inviterOpening []byte) []byte {
	h := sha256.Sum256(info(labelJoinNumber, join(newcomerOpening, inviterOpening)))
	v := binary.BigEndian.Uint64(h[:8]) % joinNumberModulus
	return []byte(fmt.Sprintf("%06d", v))
}

// deliveryCipher returns the AES-256-GCM cipher and the nonce of the sealed keys
// of a joining session (G-54).
func deliveryCipher(codeSecret, exporter []byte) (cipher.AEAD, []byte, error) {
	if err := need("code secret", codeSecret, joinSecretLength); err != nil {
		return nil, nil, err
	}
	if err := need("exporter", exporter, exporterLength); err != nil {
		return nil, nil, err
	}
	key, err := deriveContext(codeSecret, labelJoinDeliveryKey, exporter)
	if err != nil {
		return nil, nil, err
	}
	nonceSource, err := deriveContext(codeSecret, labelJoinDeliveryNonce, exporter)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("AES key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("GCM: %w", err)
	}
	return gcm, nonceSource[:nonceLength], nil
}

// sealKeys seals signed key messages for the joining newcomer. The plaintext is the
// count (2) and the messages; the result includes the tag.
func sealKeys(codeSecret, exporter []byte, messages [][]byte) ([]byte, error) {
	gcm, nonce, err := deliveryCipher(codeSecret, exporter)
	if err != nil {
		return nil, err
	}
	n := len(messages)
	if n < 0 || n > maxSealedMessages {
		return nil, fmt.Errorf("sealed keys hold %d messages, the limit is %d", n, maxSealedMessages)
	}
	plain := binary.BigEndian.AppendUint16(nil, uint16(n))
	for i, m := range messages {
		if err := need(fmt.Sprintf("key message %d", i+1), m, keyMessageSignedLength); err != nil {
			return nil, err
		}
		plain = append(plain, m...)
	}
	return gcm.Seal(nil, nonce, plain, nil), nil
}

// openKeys opens sealed keys and returns the signed key messages.
func openKeys(codeSecret, exporter, sealed []byte) ([][]byte, error) {
	gcm, nonce, err := deliveryCipher(codeSecret, exporter)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("open sealed keys: %w", err)
	}
	if len(plain) < 2 {
		return nil, fmt.Errorf("sealed keys hold %d bytes, want at least 2", len(plain))
	}
	n := int(binary.BigEndian.Uint16(plain[:2]))
	rest := plain[2:]
	if len(rest) != n*keyMessageSignedLength {
		return nil, fmt.Errorf("sealed keys hold %d bytes for %d messages", len(rest), n)
	}
	out := make([][]byte, 0, n)
	for i := range n {
		out = append(out, rest[i*keyMessageSignedLength:(i+1)*keyMessageSignedLength])
	}
	return out, nil
}

// listPart returns a LIST_PART frame, or a JOIN_PACKAGE frame for the type
// frameJoinPackage. The layout is kind (1), total length (4), offset (4) and the
// bytes (1 to 65,000). Sealed keys are sent only in a join, key messages only in
// a list.
func listPart(t frameType, kind uint8, total uint32, offset uint32, chunk []byte) ([]byte, error) {
	if t != frameListPart && t != frameJoinPackage {
		return nil, fmt.Errorf("%s does not carry object parts", groupFrameNames[t])
	}
	if kind < kindLink || kind > kindSealedKeys {
		return nil, fmt.Errorf("object kind %d is not known", kind)
	}
	if t == frameListPart && kind == kindSealedKeys {
		return nil, fmt.Errorf("sealed keys are sent only in a join")
	}
	if t == frameJoinPackage && kind == kindKeyMessage {
		return nil, fmt.Errorf("key messages are not sent in a join package")
	}
	if n := len(chunk); n < 1 || n > maxListPart {
		return nil, fmt.Errorf("part has %d bytes, want 1 to %d", n, maxListPart)
	}
	payload := []byte{kind}
	payload = binary.BigEndian.AppendUint32(payload, total)
	payload = binary.BigEndian.AppendUint32(payload, offset)
	return frame(t, append(payload, chunk...))
}

// removalNoticePayload returns the payload of REMOVAL_NOTICE: the signed removal
// notice, the number of links (0 to 7) and the signed links.
func removalNoticePayload(notice []byte, links [][]byte) ([]byte, error) {
	if err := need("removal notice", notice, removalNoticeSignedLength); err != nil {
		return nil, err
	}
	n := len(links)
	if n < 0 || n > maxRemovalLinks {
		return nil, fmt.Errorf("removal notice names %d links, the limit is %d", n, maxRemovalLinks)
	}
	out := join(notice, []byte{byte(n)})
	for _, l := range links {
		if err := need("link", l, linkSignedLength); err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// listStateFrame returns a LIST_STATE frame of 112 bytes (section 11).
func listStateFrame(recovery, serial, linkDigest, baseVersion, baseDigest, listDigestValue []byte) ([]byte, error) {
	if err := need("recovery number", recovery, keyNumberLength); err != nil {
		return nil, err
	}
	if err := need("serial", serial, keyNumberLength); err != nil {
		return nil, err
	}
	if err := need("link digest", linkDigest, identifierLength); err != nil {
		return nil, err
	}
	if err := need("base version", baseVersion, 8); err != nil {
		return nil, err
	}
	if err := need("base digest", baseDigest, identifierLength); err != nil {
		return nil, err
	}
	if err := need("list digest", listDigestValue, identifierLength); err != nil {
		return nil, err
	}
	payload := join(recovery, serial, linkDigest, baseVersion, baseDigest, listDigestValue)
	return frame(frameListState, payload)
}

// handoverOfferFrame returns a HANDOVER_OFFER frame of 64 bytes (section 11).
func handoverOfferFrame(linkDigest, target []byte) ([]byte, error) {
	if err := need("current link digest", linkDigest, identifierLength); err != nil {
		return nil, err
	}
	if err := need("target device identifier", target, identifierLength); err != nil {
		return nil, err
	}
	return frame(frameHandoverOffer, join(linkDigest, target))
}

// listPartFrame builds a part from the inputs kind, total, offset and chunk.
func listPartFrame(t frameType, in [][]byte) ([]byte, error) {
	if len(in) != 4 {
		return nil, fmt.Errorf("a part has 4 inputs, got %d", len(in))
	}
	if err := need("kind", in[0], 1); err != nil {
		return nil, err
	}
	if err := need("total length", in[1], keyNumberLength); err != nil {
		return nil, err
	}
	if err := need("offset", in[2], keyNumberLength); err != nil {
		return nil, err
	}
	return listPart(t, in[0][0], binary.BigEndian.Uint32(in[1]), binary.BigEndian.Uint32(in[2]), in[3])
}

// openingOf builds an opening from the inputs nonce, name, transport key, record
// key and the two receiving keys.
func openingOf(in [][]byte) ([]byte, error) {
	o := opening{Nonce: in[0], Name: string(in[1]), Transport: in[2], Record: in[3], Receiving1: in[4], Receiving2: in[5]}
	return o.encode()
}

// input is one input of a vector in groups.json. A chained input refers to the
// vector whose output it is; any other input is written as hex.
type groupInput struct {
	Name string `json:"name"`
	// Hex is a pointer so that an empty value is still written as "hex": "".
	Hex    *string `json:"hex,omitempty"`
	Vector string  `json:"vector,omitempty"`
}

// groupVector is one valid vector in groups.json.
type groupVector struct {
	Name   string       `json:"name"`
	Inputs []groupInput `json:"inputs"`
	Output string       `json:"output"`
}

// testDevice holds the seeds of one device of the scenario and its public values.
type testDevice struct {
	name           string
	person         []byte
	transportSeed  []byte
	recordSeed     []byte
	receiving1Seed []byte
	receiving2Seed []byte
	id             []byte
	transport      []byte
	record         []byte
	receiving1     []byte
	receiving2     []byte
}

// newTestDevice derives the public values of a device from its seeds. The transport
// and record-signing keys are both ML-DSA-65 keys.
func newTestDevice(name string, person, transportSeed, recordSeed, receiving1Seed, receiving2Seed []byte) (testDevice, error) {
	d := testDevice{
		name:           name,
		person:         person,
		transportSeed:  transportSeed,
		recordSeed:     recordSeed,
		receiving1Seed: receiving1Seed,
		receiving2Seed: receiving2Seed,
	}
	var err error
	if d.transport, err = transportPublicKey(transportSeed); err != nil {
		return testDevice{}, err
	}
	if d.id, err = deviceIdentifier(d.transport); err != nil {
		return testDevice{}, err
	}
	if d.record, err = transportPublicKey(recordSeed); err != nil {
		return testDevice{}, err
	}
	if d.receiving1, err = hpkePublicKey(receiving1Seed); err != nil {
		return testDevice{}, err
	}
	if d.receiving2, err = hpkePublicKey(receiving2Seed); err != nil {
		return testDevice{}, err
	}
	return d, nil
}

// entry returns the device entry of the device.
func (d testDevice) entry() deviceEntry {
	return deviceEntry{
		Device:     d.id,
		Person:     d.person,
		Name:       d.name,
		Transport:  d.transport,
		Record:     d.record,
		Receiving1: d.receiving1,
		Receiving2: d.receiving2,
	}
}

// scenario is one consistent group of test values. Admin device A of person 1,
// device B of person 2 that is the member, and a further device C of person 2
// that B adds. The outsider is a stranger. All values are visible test values.
type scenario struct {
	admin, member, further, outsider testDevice

	person1, person2 []byte
	sharedVault      []byte
	personalVault    []byte
	recoverySecret0  []byte
	recoverySecret1  []byte
	recoverySeed0    []byte
	groupSeed0       []byte
	groupSeed1       []byte
	groupSeed2       []byte
	groupKey1        []byte
	groupKey2        []byte
	vaultKey1        []byte
	sessionPart1     []byte
	keyCheck1        []byte
	codeSecret       []byte
	exporter         []byte
	newcomerNonce    []byte
	inviterNonce     []byte
	mlkemRandom      []byte
	x25519Ephemeral  []byte
	createDigest     []byte
	baseDigest       []byte
	recoveryDigest   []byte
	create           link
	handover         link
	recovery         link
	base             base
	baseRemoval      base
	baseVaultAccess  base
	addition         addition
	update           deviceUpdate
	confirmation     confirmation
	keyPart          keyMessage
	keyGroup         keyMessage
	keyVault         keyMessage
	removal          removalNotice
	leave            leaveNotice
	accept           handoverAccept
}

// sortedBy returns a sorted copy of items, ordered by the key as bytes. The
// specification sorts every list by its key.
func sortedBy[T any](items []T, key func(T) []byte) []T {
	out := slices.Clone(items)
	slices.SortFunc(out, func(a, b T) int { return bytes.Compare(key(a), key(b)) })
	return out
}

// zeros returns n zero bytes.
func zeros(n int) []byte {
	return make([]byte, n)
}

// newScenario builds the typed objects of the scenario from fixed seeds.
func newScenario() (*scenario, error) {
	s := &scenario{
		person1:         pattern(0xf1, personLength),
		person2:         pattern(0xf3, personLength),
		sharedVault:     pattern(0x71, vaultLength),
		personalVault:   pattern(0x73, vaultLength),
		recoverySecret0: pattern(0x07, recoverySecretLength),
		recoverySecret1: pattern(0x09, recoverySecretLength),
		groupSeed0:      pattern(0x0b, seedLength),
		groupSeed1:      pattern(0x2b, seedLength),
		groupSeed2:      pattern(0x4b, seedLength),
		groupKey1:       pattern(0x6b, symmetricKeyLen),
		groupKey2:       pattern(0x8b, symmetricKeyLen),
		vaultKey1:       pattern(0xab, symmetricKeyLen),
		codeSecret:      pattern(0xeb, joinSecretLength),
		exporter:        pattern(0x0d, exporterLength),
		newcomerNonce:   pattern(0x3d, joinNonceLength),
		inviterNonce:    pattern(0x5d, joinNonceLength),
		mlkemRandom:     pattern(0x9d, 32),
		x25519Ephemeral: pattern(0xbd, 32),
	}
	var err error
	if s.admin, err = newTestDevice("Admin laptop", s.person1, pattern(0x01, seedLength), pattern(0x21, seedLength), pattern(0x41, seedLength), pattern(0x61, seedLength)); err != nil {
		return nil, fmt.Errorf("device A: %w", err)
	}
	if s.member, err = newTestDevice("Phone", s.person2, pattern(0x81, seedLength), pattern(0xa1, seedLength), pattern(0xc1, seedLength), pattern(0xe1, seedLength)); err != nil {
		return nil, fmt.Errorf("device B: %w", err)
	}
	if s.further, err = newTestDevice("Tablet", s.person2, pattern(0x03, seedLength), pattern(0x23, seedLength), pattern(0x43, seedLength), pattern(0x63, seedLength)); err != nil {
		return nil, fmt.Errorf("device C: %w", err)
	}
	if s.outsider, err = newTestDevice("Stranger", pattern(0xf5, personLength), pattern(0x05, seedLength), pattern(0x25, seedLength), pattern(0x45, seedLength), pattern(0x65, seedLength)); err != nil {
		return nil, fmt.Errorf("outsider: %w", err)
	}

	// Recovery keys of the two secrets. The first is the kit of the create link.
	if s.recoverySeed0, err = recoverySigningSeed(s.recoverySecret0); err != nil {
		return nil, err
	}
	recoveryReceivingSeed0, err := recoveryReceivingSeed(s.recoverySecret0)
	if err != nil {
		return nil, err
	}
	recoverySigning0, err := transportPublicKey(s.recoverySeed0)
	if err != nil {
		return nil, err
	}
	recoveryReceiving0, err := hpkePublicKey(recoveryReceivingSeed0)
	if err != nil {
		return nil, err
	}
	recoverySeed1, err := recoverySigningSeed(s.recoverySecret1)
	if err != nil {
		return nil, err
	}
	recoverySigning1, err := transportPublicKey(recoverySeed1)
	if err != nil {
		return nil, err
	}
	recoveryReceivingSeed1, err := recoveryReceivingSeed(s.recoverySecret1)
	if err != nil {
		return nil, err
	}
	recoveryReceiving1, err := hpkePublicKey(recoveryReceivingSeed1)
	if err != nil {
		return nil, err
	}

	// Group signing keys and key checks.
	groupPublic0, err := transportPublicKey(s.groupSeed0)
	if err != nil {
		return nil, err
	}
	groupPublic1, err := transportPublicKey(s.groupSeed1)
	if err != nil {
		return nil, err
	}
	groupPublic2, err := transportPublicKey(s.groupSeed2)
	if err != nil {
		return nil, err
	}
	if s.sessionPart1, err = sessionPart(s.groupKey1); err != nil {
		return nil, err
	}
	if s.keyCheck1, err = keyCheck(s.sessionPart1); err != nil {
		return nil, err
	}
	sessionPart2, err := sessionPart(s.groupKey2)
	if err != nil {
		return nil, err
	}
	keyCheck2, err := keyCheck(sessionPart2)
	if err != nil {
		return nil, err
	}

	// The create link, then the handover and the recovery, which are alternatives.
	s.create = link{
		Kind:                    linkKindCreate,
		GroupID:                 zeros(identifierLength),
		PrevDigest:              zeros(identifierLength),
		Serial:                  1,
		AdminID:                 s.admin.id,
		GroupSigningPublic:      groupPublic0,
		RecoverySigningPublic:   recoverySigning0,
		RecoveryReceivingPublic: recoveryReceiving0,
	}
	createBody, err := s.create.encode()
	if err != nil {
		return nil, err
	}
	s.createDigest = digest(labelSignLink, createBody)

	s.handover = link{
		Kind:                    linkKindHandover,
		GroupID:                 s.createDigest,
		PrevDigest:              s.createDigest,
		Serial:                  2,
		LastKeyNumber:           1,
		AdminID:                 s.member.id,
		GroupSigningPublic:      groupPublic1,
		RecoverySigningPublic:   recoverySigning0,
		RecoveryReceivingPublic: recoveryReceiving0,
	}
	s.recovery = link{
		Kind:                    linkKindRecovery,
		GroupID:                 s.createDigest,
		PrevDigest:              s.createDigest,
		Serial:                  2,
		RecoveryNumber:          1,
		LastKeyNumber:           1,
		AdminID:                 s.admin.id,
		GroupSigningPublic:      groupPublic2,
		RecoverySigningPublic:   recoverySigning1,
		RecoveryReceivingPublic: recoveryReceiving1,
	}
	recoveryBody, err := s.recovery.encode()
	if err != nil {
		return nil, err
	}
	s.recoveryDigest = digest(labelSignLink, recoveryBody)

	// The lists of the bases, sorted by their keys.
	people := sortedBy([]person{{ID: s.person1, Name: "Person one"}, {ID: s.person2, Name: "Person two"}},
		func(p person) []byte { return p.ID })
	editors := sortedBy([]vaultAccess{{Person: s.person1, Role: roleEditor}, {Person: s.person2, Role: roleEditor}},
		func(a vaultAccess) []byte { return a.Person })
	devicesAB := sortedBy([]deviceEntry{s.admin.entry(), s.member.entry()}, func(d deviceEntry) []byte { return d.Device })
	devicesABC := sortedBy([]deviceEntry{s.admin.entry(), s.member.entry(), s.further.entry()}, func(d deviceEntry) []byte { return d.Device })
	cutoffs := sortedBy([]vaultCutoff{
		{Vault: s.sharedVault, Device: s.member.id, LastRecord: 7},
		{Vault: s.sharedVault, Device: s.further.id, LastRecord: 3},
	}, func(c vaultCutoff) []byte {
		return join(c.Vault, c.Device, binary.BigEndian.AppendUint64(nil, c.LastRecord))
	})

	s.base = base{
		Group:        s.createDigest,
		LinkDigest:   s.createDigest,
		Version:      1,
		KeyNumber:    1,
		KeyCheck:     s.keyCheck1,
		GroupName:    "Family",
		RelayRegions: []uint16{1},
		People:       people,
		Devices:      devicesAB,
		Vaults:       []sharedVault{{Vault: s.sharedVault, KeyNumber: 1, Access: editors}},
	}
	baseBody, err := s.base.encode()
	if err != nil {
		return nil, err
	}
	s.baseDigest = digest(labelSignBase, baseBody)

	s.baseRemoval = base{
		Group:        s.createDigest,
		LinkDigest:   s.createDigest,
		Version:      2,
		KeyNumber:    2,
		KeyCheck:     keyCheck2,
		GroupName:    "Family",
		RelayRegions: []uint16{1},
		People:       people,
		Devices:      sortedBy([]deviceEntry{s.admin.entry(), s.further.entry()}, func(d deviceEntry) []byte { return d.Device }),
		Vaults:       []sharedVault{{Vault: s.sharedVault, KeyNumber: 2, Access: editors}},
		Removed: []removedDevice{{
			Device:     s.member.id,
			Person:     s.person2,
			RecordKey:  s.member.record,
			LastRecord: 7,
		}},
	}

	s.baseVaultAccess = base{
		Group:            s.createDigest,
		LinkDigest:       s.createDigest,
		Version:          2,
		KeyNumber:        1,
		KeyCheck:         s.keyCheck1,
		GroupName:        "Family",
		RelayRegions:     []uint16{1},
		RelayListAddress: "https://relays.example.org/derpmap.json",
		People:           people,
		Devices:          devicesABC,
		Vaults: []sharedVault{{
			Vault:     s.sharedVault,
			KeyNumber: 2,
			Access:    []vaultAccess{{Person: s.person1, Role: roleEditor}},
		}},
		Cutoffs: cutoffs,
	}

	s.addition = addition{Group: s.createDigest, Signer: s.member.id, Entry: s.further.entry()}
	s.update = deviceUpdate{
		Group:      s.createDigest,
		Device:     s.admin.id,
		Counter:    1,
		NetworkKey: pattern(0x51, seedLength),
		Region:     1,
		Contact:    []byte("admin contact"),
	}
	s.confirmation = confirmation{
		Group:       s.createDigest,
		Device:      s.member.id,
		LinkDigest:  s.createDigest,
		BaseVersion: 1,
		BaseDigest:  s.baseDigest,
		KeyNumber:   1,
	}

	// Key messages for B under the create link, signed by the group signing key.
	number1 := binary.BigEndian.AppendUint32(nil, 1)
	sealedPart, err := deliverKey(labelDeliverSession, s.member.receiving1Seed, s.mlkemRandom, s.x25519Ephemeral, s.member.id, number1, s.sessionPart1)
	if err != nil {
		return nil, err
	}
	sealedGroup, err := deliverKey(labelDeliverGroupKey, s.member.receiving2Seed, s.mlkemRandom, s.x25519Ephemeral, s.member.id, number1, s.groupKey1)
	if err != nil {
		return nil, err
	}
	sealedVault, err := deliverKey(labelDeliverVaultKey, s.member.receiving2Seed, s.mlkemRandom, s.x25519Ephemeral, s.member.id, number1, s.vaultKey1)
	if err != nil {
		return nil, err
	}
	s.keyPart = keyMessage{
		Group: s.createDigest, LinkDigest: s.createDigest, Kind: keyKindSessionPart, Vault: zeros(vaultLength),
		KeyNumber: 1, Recipient: s.member.id, SignerKind: signerKindGroup, SignerDevice: s.admin.id, Sealed: sealedPart,
	}
	s.keyGroup = keyMessage{
		Group: s.createDigest, LinkDigest: s.createDigest, Kind: keyKindGroupKey, Vault: zeros(vaultLength),
		KeyNumber: 1, Recipient: s.member.id, SignerKind: signerKindGroup, SignerDevice: s.admin.id, Sealed: sealedGroup,
	}
	s.keyVault = keyMessage{
		Group: s.createDigest, LinkDigest: s.createDigest, Kind: keyKindVaultKey, Vault: s.sharedVault,
		KeyNumber: 1, Recipient: s.member.id, SignerKind: signerKindGroup, SignerDevice: s.admin.id, Sealed: sealedVault,
	}

	s.removal = removalNotice{Group: s.createDigest, LinkDigest: s.createDigest, BaseVersion: 2, Device: s.member.id, LastRecord: 7}
	s.leave = leaveNotice{Group: s.createDigest, Device: s.member.id, LastRecord: 7}
	s.accept = handoverAccept{
		Group:                 s.createDigest,
		CurrentLinkDigest:     s.createDigest,
		Target:                s.member.id,
		NewGroupSigningPublic: groupPublic1,
	}
	return s, nil
}

// signedDefinition is the definition of a signed object. Its inputs are the
// signing seed and the body.
func signedDefinition(name, label string, seed, body []byte) definition {
	return definition{
		name:    name,
		sources: []source{fixed("seed", seed), fixed("body", body)},
		compute: func(in [][]byte) ([]byte, error) { return signObject(in[0], label, in[1]) },
	}
}

// groupDefinitions lists the valid vectors of groups.json in the order of section 17.
func groupDefinitions(s *scenario) ([]definition, error) {
	var err error
	var createBody, handoverBody, recoveryBody, baseBody, baseRemovalBody, baseVaultAccessBody []byte
	var additionBody, updateBody, confirmationBody, keyPartBody, keyGroupBody, keyVaultBody []byte
	var removalBody, leaveBody, acceptBody []byte
	for _, item := range []struct {
		out *[]byte
		enc func() ([]byte, error)
	}{
		{&createBody, s.create.encode},
		{&handoverBody, s.handover.encode},
		{&recoveryBody, s.recovery.encode},
		{&baseBody, s.base.encode},
		{&baseRemovalBody, s.baseRemoval.encode},
		{&baseVaultAccessBody, s.baseVaultAccess.encode},
		{&additionBody, s.addition.encode},
		{&updateBody, s.update.encode},
		{&confirmationBody, s.confirmation.encode},
		{&keyPartBody, s.keyPart.encode},
		{&keyGroupBody, s.keyGroup.encode},
		{&keyVaultBody, s.keyVault.encode},
		{&removalBody, s.removal.encode},
		{&leaveBody, s.leave.encode},
		{&acceptBody, s.accept.encode},
	} {
		if *item.out, err = item.enc(); err != nil {
			return nil, err
		}
	}

	// Digests of the objects of the list digest. They are not signed objects.
	additionDigest := digest(labelSignAddition, additionBody)
	updateDigest := digest(labelSignUpdate, updateBody)
	confirmationDigest := digest(labelSignConfirmation, confirmationBody)
	removalDigest := digest(labelSignRemoval, removalBody)
	leaveDigest := digest(labelSignLeave, leaveBody)

	return []definition{
		{
			name:    gvecRecoverySigningPublicKey,
			sources: []source{fixed("recovery_secret", s.recoverySecret0)},
			compute: func(in [][]byte) ([]byte, error) {
				seed, err := recoverySigningSeed(in[0])
				if err != nil {
					return nil, err
				}
				return transportPublicKey(seed)
			},
		},
		{
			name:    gvecRecoveryReceivingPublicKey,
			sources: []source{fixed("recovery_secret", s.recoverySecret0)},
			compute: func(in [][]byte) ([]byte, error) {
				seed, err := recoveryReceivingSeed(in[0])
				if err != nil {
					return nil, err
				}
				return hpkePublicKey(seed)
			},
		},
		{
			name:    gvecKeyCheck,
			sources: []source{fixed("session_part", s.sessionPart1)},
			compute: func(in [][]byte) ([]byte, error) { return keyCheck(in[0]) },
		},
		signedDefinition(gvecLinkCreate, labelSignLink, s.groupSeed0, createBody),
		{
			name:    gvecGroupIdentifier,
			sources: []source{chained("link", gvecLinkCreate)},
			compute: func(in [][]byte) ([]byte, error) {
				n := len(in[0]) - signatureLength
				if n < 0 {
					return nil, fmt.Errorf("signed link has %d bytes", len(in[0]))
				}
				return digest(labelSignLink, in[0][:n]), nil
			},
		},
		signedDefinition(gvecBase, labelSignBase, s.groupSeed0, baseBody),
		signedDefinition(gvecAddition, labelSignAddition, s.member.recordSeed, additionBody),
		signedDefinition(gvecDeviceUpdate, labelSignUpdate, s.admin.transportSeed, updateBody),
		signedDefinition(gvecConfirmation, labelSignConfirmation, s.member.transportSeed, confirmationBody),
		signedDefinition(gvecKeyMessageSessionPart, labelSignKey, s.groupSeed0, keyPartBody),
		signedDefinition(gvecKeyMessageGroupKey, labelSignKey, s.groupSeed0, keyGroupBody),
		signedDefinition(gvecKeyMessageVaultKey, labelSignKey, s.groupSeed0, keyVaultBody),
		signedDefinition(gvecBaseRemoval, labelSignBase, s.groupSeed0, baseRemovalBody),
		signedDefinition(gvecRemovalNotice, labelSignRemoval, s.groupSeed0, removalBody),
		signedDefinition(gvecBaseVaultAccess, labelSignBase, s.groupSeed0, baseVaultAccessBody),
		signedDefinition(gvecLeaveNotice, labelSignLeave, s.member.transportSeed, leaveBody),
		signedDefinition(gvecHandoverAccept, labelSignHandoverAccept, s.member.transportSeed, acceptBody),
		signedDefinition(gvecLinkHandover, labelSignLink, s.groupSeed0, handoverBody),
		signedDefinition(gvecLinkRecovery, labelSignLink, s.recoverySeed0, recoveryBody),
		{
			name: gvecRecoveryKeyNumber,
			sources: []source{
				fixed("last_key_number", binary.BigEndian.AppendUint32(nil, 1)),
				fixed("link_digest", s.recoveryDigest),
			},
			compute: func(in [][]byte) ([]byte, error) {
				if err := need("last_key_number", in[0], keyNumberLength); err != nil {
					return nil, err
				}
				n, err := recoveryKeyNumber(binary.BigEndian.Uint32(in[0]), in[1])
				if err != nil {
					return nil, err
				}
				return binary.BigEndian.AppendUint32(nil, n), nil
			},
		},
		{
			name: gvecListDigest,
			sources: []source{
				chained("digest_link", gvecGroupIdentifier),
				fixed("digest_base", s.baseDigest),
				fixed("digest_addition", additionDigest),
				fixed("digest_update", updateDigest),
				fixed("digest_confirmation", confirmationDigest),
				fixed("digest_removal", removalDigest),
				fixed("digest_leave", leaveDigest),
			},
			compute: func(in [][]byte) ([]byte, error) { return listDigest(in) },
		},
		{
			name: gvecMessageRemovalNotice,
			sources: []source{
				chained("removal_notice", gvecRemovalNotice),
				chained("link", gvecLinkCreate),
			},
			compute: func(in [][]byte) ([]byte, error) {
				payload, err := removalNoticePayload(in[0], in[1:])
				if err != nil {
					return nil, err
				}
				return frame(frameRemovalNotice, payload)
			},
		},
		{
			name: gvecMessageListState,
			sources: []source{
				fixed("recovery_number", binary.BigEndian.AppendUint32(nil, 0)),
				fixed("serial", binary.BigEndian.AppendUint32(nil, 1)),
				chained("link_digest", gvecGroupIdentifier),
				fixed("base_version", binary.BigEndian.AppendUint64(nil, 1)),
				fixed("base_digest", s.baseDigest),
				chained("list_digest", gvecListDigest),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return listStateFrame(in[0], in[1], in[2], in[3], in[4], in[5])
			},
		},
		{
			name: gvecMessageListPart,
			sources: []source{
				fixed("kind", []byte{kindLink}),
				fixed("total", binary.BigEndian.AppendUint32(nil, linkSignedLength)),
				fixed("offset", binary.BigEndian.AppendUint32(nil, 0)),
				chained("chunk", gvecLinkCreate),
			},
			compute: func(in [][]byte) ([]byte, error) { return listPartFrame(frameListPart, in) },
		},
		{
			name:    gvecMessageListDone,
			compute: func(_ [][]byte) ([]byte, error) { return frame(frameListDone, nil) },
		},
		{
			name:    gvecMessageConfirm,
			sources: []source{chained("confirmation", gvecConfirmation)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameConfirm, in[0]) },
		},
		{
			name: gvecMessageHandoverOffer,
			sources: []source{
				chained("current_link_digest", gvecGroupIdentifier),
				fixed("target_device", s.member.id),
			},
			compute: func(in [][]byte) ([]byte, error) { return handoverOfferFrame(in[0], in[1]) },
		},
		{
			name:    gvecMessageHandoverAccept,
			sources: []source{chained("handover_accept", gvecHandoverAccept)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameHandoverAccept, in[0]) },
		},
		{
			name:    gvecJoinProofKey,
			sources: []source{fixed("code_secret", s.codeSecret)},
			compute: func(in [][]byte) ([]byte, error) {
				if err := need("code secret", in[0], joinSecretLength); err != nil {
					return nil, err
				}
				return deriveContext(in[0], labelJoinProofKey, nil)
			},
		},
		joinProofDefinition(gvecJoinProofNewcomer, labelJoinProofNewcomer, s),
		joinProofDefinition(gvecJoinProofInviter, labelJoinProofInviter, s),
		{
			name: gvecJoinOpeningNewcomer,
			sources: []source{
				fixed("nonce", s.newcomerNonce),
				fixed("name", []byte(s.further.name)),
				fixed("transport_public_key", s.further.transport),
				fixed("record_signing_public_key", s.further.record),
				fixed("receiving_public_key_1", s.further.receiving1),
				fixed("receiving_public_key_2", s.further.receiving2),
			},
			compute: openingOf,
		},
		{
			name: gvecJoinOpeningInviter,
			sources: []source{
				fixed("nonce", s.inviterNonce),
				fixed("name", nil),
				fixed("transport_public_key", s.member.transport),
				fixed("record_signing_public_key", s.member.record),
				fixed("receiving_public_key_1", s.member.receiving1),
				fixed("receiving_public_key_2", s.member.receiving2),
			},
			compute: openingOf,
		},
		{
			name: gvecJoinCommitNewcomer,
			sources: []source{
				fixed("exporter", s.exporter),
				chained("opening", gvecJoinOpeningNewcomer),
			},
			compute: func(in [][]byte) ([]byte, error) { return commitment(labelJoinCommitNewcomer, in[0], in[1]) },
		},
		{
			name: gvecJoinCommitInviter,
			sources: []source{
				fixed("exporter", s.exporter),
				chained("opening", gvecJoinOpeningInviter),
			},
			compute: func(in [][]byte) ([]byte, error) { return commitment(labelJoinCommitInviter, in[0], in[1]) },
		},
		{
			name: gvecJoinNumber,
			sources: []source{
				chained("newcomer_opening", gvecJoinOpeningNewcomer),
				chained("inviter_opening", gvecJoinOpeningInviter),
			},
			compute: func(in [][]byte) ([]byte, error) { return joinNumber(in[0], in[1]), nil },
		},
		{
			name: gvecJoinDeliveryKey,
			sources: []source{
				fixed("code_secret", s.codeSecret),
				fixed("exporter", s.exporter),
			},
			compute: func(in [][]byte) ([]byte, error) { return deriveContext(in[0], labelJoinDeliveryKey, in[1]) },
		},
		{
			name: gvecJoinDeliveryNonce,
			sources: []source{
				fixed("code_secret", s.codeSecret),
				fixed("exporter", s.exporter),
			},
			compute: func(in [][]byte) ([]byte, error) {
				k, err := deriveContext(in[0], labelJoinDeliveryNonce, in[1])
				if err != nil {
					return nil, err
				}
				return k[:nonceLength], nil
			},
		},
		{
			name: gvecJoinSealedKeys,
			sources: []source{
				fixed("code_secret", s.codeSecret),
				fixed("exporter", s.exporter),
				chained("key_message_session_part", gvecKeyMessageSessionPart),
				chained("key_message_group_key", gvecKeyMessageGroupKey),
				chained("key_message_vault_key", gvecKeyMessageVaultKey),
			},
			compute: func(in [][]byte) ([]byte, error) { return sealKeys(in[0], in[1], in[2:]) },
		},
		{
			name:    gvecMessageJoinProof,
			sources: []source{chained("mac", gvecJoinProofNewcomer)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameJoinProof, in[0]) },
		},
		{
			name:    gvecMessageJoinCommit,
			sources: []source{chained("commitment", gvecJoinCommitNewcomer)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameJoinCommit, in[0]) },
		},
		{
			name:    gvecMessageJoinOpen,
			sources: []source{chained("opening", gvecJoinOpeningNewcomer)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameJoinOpen, in[0]) },
		},
		{
			name:    gvecMessageJoinDecision,
			sources: []source{fixed("decision", []byte{decisionApproved})},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameJoinDecision, in[0]) },
		},
		{
			name:    gvecMessageJoinReady,
			compute: func(_ [][]byte) ([]byte, error) { return frame(frameJoinReady, nil) },
		},
		{
			name: gvecMessageJoinPackage,
			sources: []source{
				fixed("kind", []byte{kindSealedKeys}),
				fixed("total", binary.BigEndian.AppendUint32(nil, sealedKeysThreeLength)),
				fixed("offset", binary.BigEndian.AppendUint32(nil, 0)),
				chained("chunk", gvecJoinSealedKeys),
			},
			compute: func(in [][]byte) ([]byte, error) { return listPartFrame(frameJoinPackage, in) },
		},
		{
			name:    gvecMessageJoinDone,
			sources: []source{chained("confirmation", gvecConfirmation)},
			compute: func(in [][]byte) ([]byte, error) { return frame(frameJoinDone, in[0]) },
		},
	}, nil
}

// joinProofDefinition is the definition of a MAC of a join proof.
func joinProofDefinition(name, label string, s *scenario) definition {
	return definition{
		name: name,
		sources: []source{
			chained("proof_key", gvecJoinProofKey),
			fixed("exporter", s.exporter),
			fixed("newcomer_id", s.further.id),
			fixed("inviter_id", s.member.id),
		},
		compute: func(in [][]byte) ([]byte, error) { return joinMAC(label, in[0], in[1], in[2], in[3]) },
	}
}

// resolveGroups resolves the inputs of the definitions, in order, and computes
// every vector. A chained input must name a vector that comes before it.
func resolveGroups(defs []definition) ([]computed, error) {
	outputs := make(map[string][]byte)
	out := make([]computed, 0, len(defs))
	for _, d := range defs {
		in := make([][]byte, len(d.sources))
		for i, src := range d.sources {
			if src.from == "" {
				in[i] = src.value
				continue
			}
			v, ok := outputs[src.from]
			if !ok {
				return nil, fmt.Errorf("vector %s: input %s needs %s, which is not computed before it", d.name, src.name, src.from)
			}
			in[i] = v
		}
		o, err := d.run(in)
		if err != nil {
			return nil, err
		}
		outputs[d.name] = o
		out = append(out, computed{def: d, inputs: in, output: o})
	}
	return out, nil
}

// buildGroups computes the valid vectors of the scenario.
func buildGroups() ([]computed, error) {
	s, err := newScenario()
	if err != nil {
		return nil, fmt.Errorf("scenario: %w", err)
	}
	defs, err := groupDefinitions(s)
	if err != nil {
		return nil, err
	}
	return resolveGroups(defs)
}

// groupVectors returns the valid vectors in the form of groups.json.
func groupVectors() ([]groupVector, error) {
	cs, err := buildGroups()
	if err != nil {
		return nil, err
	}
	out := make([]groupVector, 0, len(cs))
	for _, c := range cs {
		v := groupVector{Name: c.def.name, Inputs: make([]groupInput, 0, len(c.inputs)), Output: hex.EncodeToString(c.output)}
		for i, in := range c.inputs {
			src := c.def.sources[i]
			gi := groupInput{Name: src.name}
			if src.from != "" {
				gi.Vector = src.from
			} else {
				h := hex.EncodeToString(in)
				gi.Hex = &h
			}
			v.Inputs = append(v.Inputs, gi)
		}
		out = append(out, v)
	}
	return out, nil
}
