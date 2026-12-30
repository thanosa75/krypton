package peer

// Messages of the join after the proof (G-52 to G-54 of PEER_GROUPS_SPEC.md): the opening and its
// commitment, the decision of JOIN_DECISION, and the sealed keys of JOIN_PACKAGE.
//
// Inputs: the fields of an opening (nonce, device name, transport key, record-signing key and the two
// receiving keys), the exporter of the join connection, the label of the role of the sender, the payload
// of JOIN_DECISION, the joining code (for the delivery keys of joincode.go) and the signed key messages
// of keymessage.go.
// Outputs: the encoded opening (6,370 to 6,470 bytes), the parsed opening (*joinOpening), the commitment
// (32 bytes), a checked decision, the sealed keys as one AES-256-GCM message, the messages that open from
// it, and *Error values with a code from error.go. The delivery key and nonce are cleared before a function
// returns. Nothing here writes to a log.
// Calls to other components: info (joincode.go), JoinCode.deliveryKeys (joincode.go), appendText,
// checkLength, invalid and malformed (object.go), the reader of decode.go, crypto/aes, crypto/cipher,
// crypto/sha256, encoding/binary and unicode/utf8.
//
// Obligations:
//   - J-1 An opening is the nonce (32 bytes), a device name (2-byte length, then 0 to 100 bytes of UTF-8),
//     the transport public key (1,952), the record-signing public key (1,952), and the receiving public
//     keys 1 and 2 (1,216 each). It is 6,370 to 6,470 bytes long. Decoding refuses any other length.
//   - J-2 A commitment is SHA-256 of info(label, exporter || opening), with the label of the role of the
//     sender (join-commit-newcomer or join-commit-inviter). It covers the opening, not the number (G-53).
//   - J-3 A decision is 1 (approved), 2 (numbers differ), 3 (rejected) or 4 (invitation ended). The
//     newcomer sends only 2 or 3.
//   - J-4 The sealed keys are a 2-byte count of messages (at least 1) and the messages, each exactly
//     keyMessageSigned bytes, encrypted with AES-256-GCM with no additional data, under the delivery key
//     and nonce of the join and the exporter (G-54). The result is at most 1,048,576 bytes with its tag.
//     A change to the bytes or the nonce fails to open and is MALFORMED_OBJECT. A count of 0, or a length that does not
//     match the count, is MALFORMED_OBJECT.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"unicode/utf8"
)

const (
	// labelJoinCommitNewcomer and labelJoinCommitInviter are the labels of the commitments of G-52.
	labelJoinCommitNewcomer = "join-commit-newcomer"
	labelJoinCommitInviter  = "join-commit-inviter"

	// joinOpeningFixedLength is the length of an opening without its device name: the random nonce
	// (32 bytes), the name length (2 bytes) and the four public keys (G-52).
	joinOpeningFixedLength = identifierLength + 2 + 2*signingPublicKeyLength + 2*receivingPublicKeyLength
	// joinOpeningMaxLength is the length of an opening with the longest device name.
	joinOpeningMaxLength = joinOpeningFixedLength + maxDeviceName

	// joinPackageMaxLength is the largest sealed-keys message of G-54, with its tag.
	joinPackageMaxLength = 1048576
	// joinCountLength is the length of the count of key messages at the front of the plaintext of G-54.
	joinCountLength = 2
)

// Decisions of JOIN_DECISION (section 12).
const (
	joinApproved        uint8 = 1
	joinNumbersDiffer   uint8 = 2
	joinRejected        uint8 = 3
	joinInvitationEnded uint8 = 4
)

// joinOpening is the opening of one device in a join (G-52). The inviter's opening has an empty name.
type joinOpening struct {
	nonce         [identifierLength]byte
	name          string
	transport     []byte
	recordSigning []byte
	receiving1    []byte
	receiving2    []byte
}

// encode returns the bytes of the opening. Every key must have its exact length, and the name must be
// valid UTF-8 and at most maxDeviceName bytes.
func (o joinOpening) encode() ([]byte, error) {
	if err := checkLength("transport key", o.transport, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("record-signing key", o.recordSigning, signingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("receiving key 1", o.receiving1, receivingPublicKeyLength); err != nil {
		return nil, err
	}
	if err := checkLength("receiving key 2", o.receiving2, receivingPublicKeyLength); err != nil {
		return nil, err
	}
	out := slices.Clone(o.nonce[:])
	out, err := appendText(out, "device name", o.name, maxDeviceName)
	if err != nil {
		return nil, err
	}
	out = append(out, o.transport...)
	out = append(out, o.recordSigning...)
	out = append(out, o.receiving1...)
	out = append(out, o.receiving2...)
	return out, nil
}

// parseJoinOpening decodes an opening. The length must be the fixed part plus the name that its
// length field gives, and the name must be valid UTF-8. Any other length is MALFORMED_OBJECT.
func parseJoinOpening(b []byte) (*joinOpening, error) {
	if len(b) < joinOpeningFixedLength || len(b) > joinOpeningMaxLength {
		return nil, malformed("join opening has %d bytes, want from %d to %d", len(b), joinOpeningFixedLength, joinOpeningMaxLength)
	}
	r := &reader{b: b}
	var o joinOpening
	copy(o.nonce[:], r.take("nonce", identifierLength))
	nameLength := int(r.u16("device name length"))
	r.require(nameLength <= maxDeviceName, "device name is longer than %d bytes", maxDeviceName)
	r.require(len(b) == joinOpeningFixedLength+nameLength, "join opening length does not match its device name")
	name := r.take("device name", nameLength)
	o.name = string(name)
	o.transport = r.take("transport key", signingPublicKeyLength)
	o.recordSigning = r.take("record-signing key", signingPublicKeyLength)
	o.receiving1 = r.take("receiving key 1", receivingPublicKeyLength)
	o.receiving2 = r.take("receiving key 2", receivingPublicKeyLength)
	if err := r.finish(); err != nil {
		return nil, err
	}
	if !utf8.Valid(name) {
		return nil, malformed("device name is not valid UTF-8")
	}
	return &o, nil
}

// joinCommitment returns the commitment of an opening under the label of the sender's role (G-52).
// The exporter binds it to the connection.
func joinCommitment(label string, exporter [identifierLength]byte, opening []byte) [32]byte {
	context := slices.Concat(exporter[:], opening)
	return sha256.Sum256(info(label, context))
}

// joinDecision is a checked value of JOIN_DECISION.
type joinDecision uint8

// parseJoinDecision checks the payload of JOIN_DECISION. Its value must be 1 to 4, and the newcomer
// may send only 2 or 3 (section 12). A payload of another length is MALFORMED_MESSAGE.
func parseJoinDecision(payload []byte, fromNewcomer bool) (joinDecision, error) {
	if len(payload) != joinDecisionLength {
		return 0, &Error{Code: CodeMalformedMessage, Err: errors.New("JOIN_DECISION is not one byte")}
	}
	v := payload[0]
	if v < joinApproved || v > joinInvitationEnded {
		return 0, &Error{Code: CodeMalformedMessage, Err: errors.New("JOIN_DECISION has a value that is not defined")}
	}
	if fromNewcomer && v != joinNumbersDiffer && v != joinRejected {
		return 0, &Error{Code: CodeMalformedMessage, Err: errors.New("the newcomer sent a JOIN_DECISION other than 2 or 3")}
	}
	return joinDecision(v), nil
}

// newJoinAEAD returns AES-256-GCM for a delivery key and a 12-byte nonce.
func newJoinAEAD(key, nonce []byte) (cipher.AEAD, error) {
	if len(key) != symmetricKeyLength {
		return nil, invalid("delivery key has %d bytes, want %d", len(key), symmetricKeyLength)
	}
	if len(nonce) != joinNonceLength {
		return nil, invalid("delivery nonce has %d bytes, want %d", len(nonce), joinNonceLength)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalid("delivery key: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, invalid("delivery key: %v", err)
	}
	return gcm, nil
}

// sealJoinKeys encrypts the key messages of JOIN_PACKAGE (G-54) under the delivery key and nonce of the join
// and the exporter. Each message must be keyMessageSigned bytes, and there must be at least one. The plaintext
// is the count, then the messages. The key, the nonce and the plaintext are cleared before the return (J-4).
func sealJoinKeys(code JoinCode, exporter [joinIdentifierLen]byte, messages [][]byte) ([]byte, error) {
	if len(messages) == 0 || len(messages) > 1<<16-1 {
		return nil, invalid("%d key messages, want from 1 to %d", len(messages), 1<<16-1)
	}
	count, err := uint16Count("key message count", len(messages))
	if err != nil {
		return nil, err
	}
	plain := binary.BigEndian.AppendUint16(make([]byte, 0, joinCountLength+len(messages)*keyMessageSigned), count)
	defer func() { clear(plain) }()
	for _, m := range messages {
		if err := checkLength("key message", m, keyMessageSigned); err != nil {
			return nil, err
		}
		plain = append(plain, m...)
	}
	key, nonce, err := code.deliveryKeys(exporter)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	defer clear(nonce)
	gcm, err := newJoinAEAD(key, nonce)
	if err != nil {
		return nil, err
	}
	if len(plain)+gcm.Overhead() > joinPackageMaxLength {
		return nil, &Error{Code: LimitExceeded, Err: errors.New("sealed keys are longer than the limit")}
	}
	return gcm.Seal(nil, nonce, plain, nil), nil
}

// openJoinKeys decrypts JOIN_PACKAGE under the delivery key and nonce of the join and the exporter, and returns
// its key messages, each a copy. A delivery that does not open is MALFORMED_OBJECT (J-4), as is a count of 0 or a
// length that does not match the count. A delivery above joinPackageMaxLength is LIMIT_EXCEEDED. The key, the nonce
// and the plaintext are cleared before the return.
func openJoinKeys(code JoinCode, exporter [joinIdentifierLen]byte, sealed []byte) ([][]byte, error) {
	if len(sealed) > joinPackageMaxLength {
		return nil, &Error{Code: LimitExceeded, Err: errors.New("sealed keys are longer than the limit")}
	}
	key, nonce, err := code.deliveryKeys(exporter)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	defer clear(nonce)
	gcm, err := newJoinAEAD(key, nonce)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, &Error{Code: MalformedObject, Err: errors.New("sealed keys do not open")}
	}
	defer clear(plain)
	if len(plain) < joinCountLength {
		return nil, malformed("sealed keys have %d bytes, want at least %d", len(plain), joinCountLength)
	}
	count := int(binary.BigEndian.Uint16(plain))
	if count == 0 {
		return nil, malformed("sealed keys hold no key message")
	}
	if len(plain) != joinCountLength+count*keyMessageSigned {
		return nil, malformed("sealed keys have %d bytes, want %d for %d key messages", len(plain), joinCountLength+count*keyMessageSigned, count)
	}
	out := make([][]byte, count)
	for i := range out {
		start := joinCountLength + i*keyMessageSigned
		out[i] = slices.Clone(plain[start : start+keyMessageSigned])
	}
	return out, nil
}
