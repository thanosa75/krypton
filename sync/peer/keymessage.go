package peer

// Key messages of the join (section 3.5 and P-50 to P-54 of the specifications): one key of the group
// or of a vault, sealed to one receiving key of one device and signed by the signer.
//
// Inputs: the fields of a key message (group identifier, link digest, kind, vault, key number, recipient
// device, signer kind and signer device), the 32-byte key to deliver, the receiving public key of the
// recipient (1,216 bytes), the ML-DSA-65 signing key of the signer (sealKeyMessage), the signed bytes of a
// key message with the group identifier, link digest, the keySigner the joining device expects (signer kind,
// signer device and public key), own device and key number (checkKeyMessage), and the receiving seed of the opening device
// (openKeyMessage; it comes from Identity.receivingSeed, identity.go).
// Outputs: the signed key message (keyMessageSigned bytes), the parsed message (*keyMessage), the 32-byte
// key of the message, and *Error values with a code from error.go: MALFORMED_OBJECT, WRONG_GROUP, STALE_LINK,
// UNKNOWN_SIGNER, BAD_SIGNATURE, WRONG_RECIPIENT, WRONG_KEY_NUMBER and KEY_NOT_OPENED. Nothing is written
// to a log. The caller clears the key after use.
// Calls to other components: hpke (crypto/hpke), info (joincode.go), signObject, verifySignature, invalid,
// malformed and checkLength (object.go), the reader of decode.go, and the constants keyMessageSigned
// (listexchange.go) and labelSignKey (object.go).
//
// Obligations:
//   - K-1 A key message is its body (1,319 bytes: format, group identifier, link digest, kind, vault, key
//     number, recipient, signer kind, signer device and the sealed key of 1,168 bytes), followed by its
//     ML-DSA-65 signature with the label sign-key. It is keyMessageSigned bytes (4,628).
//   - K-2 The sealed key is an HPKE base-mode seal with MLKEM768-X25519, HKDF-SHA-256 and AES-256-GCM. Its
//     info is info(label, recipient || key number), and its additional data is empty. The label follows the
//     kind: deliver-session-part, deliver-group-key or deliver-vault-key.
//   - K-3 checkKeyMessage checks in the order of section 14: the size (MALFORMED_OBJECT), the parsing of the
//     body, the group identifier (WRONG_GROUP), the link digest (STALE_LINK), the signer (UNKNOWN_SIGNER: the
//     signer kind and the signer device must be the keySigner the caller expects), the signature
//     (BAD_SIGNATURE, checked with the public key of that keySigner), the recipient (WRONG_RECIPIENT) and the
//     key number of kinds 1 and 2 (WRONG_KEY_NUMBER).
//   - K-4 The kind is 1 to 3, the signer kind is 1 or 2, the key number starts from 1, and the vault is zero
//     for kinds 1 and 2. A message that breaks one of these is MALFORMED_OBJECT.
//   - K-5 openKeyMessage opens the sealed key with the receiving seed. A key that does not open is KEY_NOT_OPENED.

import (
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/binary"
	"fmt"
	"slices"
)

const (
	// sealedKeyLength is the length of the sealed key: 1,120 bytes of HPKE encapsulation, 32 bytes of
	// ciphertext and a tag of 16 bytes (section 3.5).
	sealedKeyLength = 1168
	// keyMessageBodyLength is the length of the body of a key message, before its signature.
	keyMessageBodyLength = keyMessageSigned - signatureLength

	// labelDeliverSessionPart, labelDeliverGroupKey and labelDeliverVaultKey are the HPKE labels of P-50.
	labelDeliverSessionPart = "deliver-session-part"
	labelDeliverGroupKey    = "deliver-group-key"
	labelDeliverVaultKey    = "deliver-vault-key"
)

// keyKind is the kind of the key of a key message (section 3.5).
type keyKind uint8

const (
	keyKindSessionPart keyKind = 1
	keyKindGroup       keyKind = 2
	keyKindVault       keyKind = 3
)

// signerKind tells which key of the signer signed a key message (section 3.5).
type signerKind uint8

const (
	// signerKindGroup is the group signing key of the admin device of the link.
	signerKindGroup signerKind = 1
	// signerKindRecord is the record-signing key of the signer device.
	signerKindRecord signerKind = 2
)

// keySigner is the signer that a joining device expects for a key message: the kind of the signing key, the
// device that signs and the public key that verifies the signature. The group signing key of the admin device
// has kind signerKindGroup; the record-signing key of a device that the admin or a member has added has kind
// signerKindRecord.
type keySigner struct {
	kind   signerKind
	device DeviceID
	public []byte
}

// keyMessage holds the fields of a key message (section 3.5). The sealed key is kept as its bytes.
type keyMessage struct {
	group      [identifierLength]byte
	link       [identifierLength]byte
	kind       keyKind
	vault      [vaultLength]byte
	keyNumber  uint32
	recipient  DeviceID
	signerKind signerKind
	signer     DeviceID
	sealed     []byte
}

// deliveryLabel returns the HPKE label of a kind of key (P-50).
func deliveryLabel(kind keyKind) (string, error) {
	switch kind {
	case keyKindSessionPart:
		return labelDeliverSessionPart, nil
	case keyKindGroup:
		return labelDeliverGroupKey, nil
	case keyKindVault:
		return labelDeliverVaultKey, nil
	}
	return "", malformed("key kind %d is not defined", kind)
}

// checkKeyMessageFields checks the fields of a key message that the body format allows (K-4).
func checkKeyMessageFields(m keyMessage) error {
	if _, err := deliveryLabel(m.kind); err != nil {
		return err
	}
	if m.signerKind != signerKindGroup && m.signerKind != signerKindRecord {
		return malformed("signer kind %d is not defined", m.signerKind)
	}
	if m.keyNumber < 1 {
		return malformed("key message key number starts from 1")
	}
	if m.kind != keyKindVault && !isZero(m.vault[:]) {
		return malformed("vault of a key message of kind %d is not zero", m.kind)
	}
	return checkLength("sealed key", m.sealed, sealedKeyLength)
}

// deliveryInfo returns the HPKE info of a sealed key: the label, the recipient and the key number (P-50).
func deliveryInfo(label string, recipient DeviceID, keyNumber uint32) []byte {
	context := binary.BigEndian.AppendUint32(slices.Clone(recipient[:]), keyNumber)
	return info(label, context)
}

// encode returns the body of a key message, with the format byte first. It checks the fields (K-4).
func (m keyMessage) encode() ([]byte, error) {
	if err := checkKeyMessageFields(m); err != nil {
		return nil, err
	}
	out := make([]byte, 0, keyMessageBodyLength)
	out = append(out, objectFormat)
	out = append(out, m.group[:]...)
	out = append(out, m.link[:]...)
	out = append(out, byte(m.kind))
	out = append(out, m.vault[:]...)
	out = binary.BigEndian.AppendUint32(out, m.keyNumber)
	out = append(out, m.recipient[:]...)
	out = append(out, byte(m.signerKind))
	out = append(out, m.signer[:]...)
	out = append(out, m.sealed...)
	return out, nil
}

// parseKeyMessage decodes the body of a key message and checks its fields (K-4). The body must be
// keyMessageBodyLength bytes; the signature is checked by checkKeyMessage.
func parseKeyMessage(body []byte) (*keyMessage, error) {
	if len(body) != keyMessageBodyLength {
		return nil, malformed("key message body has %d bytes, want %d", len(body), keyMessageBodyLength)
	}
	r := &reader{b: body}
	r.format()
	var m keyMessage
	copy(m.group[:], r.take("group identifier", identifierLength))
	copy(m.link[:], r.take("link digest", identifierLength))
	m.kind = keyKind(r.u8("kind"))
	copy(m.vault[:], r.take("vault", vaultLength))
	m.keyNumber = r.u32("key number")
	copy(m.recipient[:], r.take("recipient device identifier", identifierLength))
	m.signerKind = signerKind(r.u8("signer kind"))
	copy(m.signer[:], r.take("signer device identifier", identifierLength))
	m.sealed = slices.Clone(r.take("sealed key", sealedKeyLength))
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := checkKeyMessageFields(m); err != nil {
		return nil, err
	}
	return &m, nil
}

// sealKeyMessage builds the signed key message of a key (K-1, K-2). The key is sealed to the receiving
// public key of the recipient, which the head names, and the body is signed with the key that the head's
// signer kind names (the caller passes that key: the group signing key or the record-signing key). The head
// gives every field but the sealed key. The result is keyMessageSigned bytes.
// The signature is randomised, so the bytes differ between calls.
func sealKeyMessage(signing *mldsa.PrivateKey, head keyMessage, receivingPublic, key []byte) ([]byte, error) {
	if err := checkLength("key", key, symmetricKeyLength); err != nil {
		return nil, err
	}
	label, err := deliveryLabel(head.kind)
	if err != nil {
		return nil, err
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(receivingPublic)
	if err != nil {
		return nil, invalid("receiving public key: %v", err)
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), deliveryInfo(label, head.recipient, head.keyNumber), key)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("seal %s: %w", label, err)}
	}
	head.sealed = sealed
	body, err := head.encode()
	if err != nil {
		return nil, err
	}
	return signObject(signing, labelSignKey, body)
}

// checkKeyMessage checks a signed key message as a joining device does, in the order of section 14 (K-3):
// the size, the parsing, the group identifier, the link digest, the signer, the signature, the recipient and
// the key number of kinds 1 and 2. It returns the parsed message, which still holds the sealed key. The signer
// must be the signer that the caller expects (signer: its signer kind, device and public key). The key number
// is that of the device's current group key.
func checkKeyMessage(signed []byte, group, linkDigest [identifierLength]byte, signer keySigner, own DeviceID, keyNumber uint32) (*keyMessage, error) {
	if len(signed) != keyMessageSigned {
		return nil, malformed("signed key message has %d bytes, want %d", len(signed), keyMessageSigned)
	}
	body := signed[:keyMessageBodyLength]
	signature := signed[keyMessageBodyLength:]
	m, err := parseKeyMessage(body)
	if err != nil {
		return nil, err
	}
	if m.group != group {
		return nil, &Error{Code: WrongGroup, Err: fmt.Errorf("key message is for another group")}
	}
	if m.link != linkDigest {
		return nil, &Error{Code: StaleLink, Err: fmt.Errorf("key message names another link")}
	}
	if m.signerKind != signer.kind || m.signer != signer.device {
		return nil, &Error{Code: UnknownSigner, Err: fmt.Errorf("key message is not signed by the expected signer")}
	}
	if err := verifySignature(signer.public, labelSignKey, body, signature); err != nil {
		return nil, err
	}
	if m.recipient != own {
		return nil, &Error{Code: WrongRecipient, Err: fmt.Errorf("key message is for another device")}
	}
	if m.kind != keyKindVault && m.keyNumber != keyNumber {
		return nil, &Error{Code: WrongKeyNumber, Err: fmt.Errorf("key message has key number %d, want %d", m.keyNumber, keyNumber)}
	}
	return m, nil
}

// openKeyMessage opens the sealed key of a checked key message with the receiving seed of the opening device
// (K-5). The caller has checked the message with checkKeyMessage. A key that does not open is KEY_NOT_OPENED.
// The returned key is a new slice, which the caller clears after use.
func openKeyMessage(seed []byte, m *keyMessage) ([]byte, error) {
	if m == nil {
		return nil, invalid("key message is nil")
	}
	label, err := deliveryLabel(m.kind)
	if err != nil {
		return nil, err
	}
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, invalid("receiving seed: %v", err)
	}
	key, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), deliveryInfo(label, m.recipient, m.keyNumber), m.sealed)
	if err != nil {
		return nil, &Error{Code: KeyNotOpened, Err: fmt.Errorf("open %s: %w", label, err)}
	}
	return key, nil
}
