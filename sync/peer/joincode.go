// Joining code (N-07 to N-09), the proofs of the code secret (G-51) and the keys
// derived from it for the join (G-54) and for the record exchange (N-15).
//
// Inputs: the relay region chosen by the inviting device, 16 random bytes from
// crypto/rand (newJoinCode), the text typed or scanned by the newcomer
// (ParseJoinCode) and the session binding of JoinBinding, which the caller
// fills from the connection (NewcomerProof, InviterProof), the exporter of the
// connection (deliveryKeys) and the label of the exchange message (exchangeKey).
// Outputs: JoinCode, its text (also the QR content), the proofs, the delivery
// key and nonce, the exchange key and *Error values with a code from error.go.
// No output holds the secret.
// Calls to other components: none. No network, no storage, no log.
package peer

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strings"
)

const (
	joinCodeVersion    = 1
	joinCodeLength     = 21 // bytes of a code, N-07
	joinCodeTextLength = 28 // characters of the text, N-08
	joinSecretLength   = 16 // bytes of the secret, N-07
	joinChecksumLength = 2
	joinIdentifierLen  = 32 // exporter, newcomer and inviter values of G-51
	symmetricKeyLength = 32

	// joinAlphabet is the base58 alphabet of N-08. It has no 0, O, I or l.
	joinAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

	joinNonceLength = 12 // bytes of the AES-256-GCM nonce of JOIN_PACKAGE, G-54

	labelPrefix            = "krypton/v1/"
	labelJoinCodeChecksum  = "join-code-checksum"
	labelJoinProofKey      = "join-proof-key"
	labelJoinProofNewcomer = "join-proof-newcomer"
	labelJoinProofInviter  = "join-proof-inviter"
	labelJoinDeliveryKey   = "join-delivery-key"
	labelJoinDeliveryNonce = "join-delivery-nonce"

	joinCodeHidden = "joining code (hidden)"
)

// Causes of the errors of ParseJoinCode. They are fixed texts, so that no
// error names the input.
var (
	errJoinAlphabet = errors.New("character is not in the alphabet")
	errJoinLength   = errors.New("wrong number of characters")
	errJoinSize     = errors.New("number is above 21 bytes")
)

// JoinCode is the content of a joining code (N-07). It holds a secret: printing or logging it shows only a fixed text.
type JoinCode struct {
	region uint16
	secret *[joinSecretLength]byte // a pointer, so that fmt does not print the bytes when a JoinCode is a field of another struct
}

// JoinBinding ties a proof to one session (G-51).
type JoinBinding struct {
	Exporter, Newcomer, Inviter [joinIdentifierLen]byte
}

// newJoinCode makes a code for a relay region with a new random secret. Region 0 means the local network only.
func newJoinCode(region uint16) (JoinCode, error) {
	secret := new([joinSecretLength]byte)
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return JoinCode{}, fmt.Errorf("joining code secret: %w", err)
	}
	return JoinCode{region: region, secret: secret}, nil
}

// ParseJoinCode reads the text of a code (N-09). Spaces, hyphens, tabs and line
// breaks are removed first. regions is the relay list; region 0 skips the check
// against it. Every error is an *Error whose text never holds the input or the secret.
func ParseJoinCode(text string, regions []uint16) (JoinCode, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '\t', '\n', '\r':
			return -1
		}
		return r
	}, text)

	// Step 1: the characters and the length. Only a text of the alphabet is converted below.
	for i := 0; i < len(clean); i++ {
		if strings.IndexByte(joinAlphabet, clean[i]) < 0 {
			return JoinCode{}, &Error{Code: JoinCodeMalformed, Err: errJoinAlphabet}
		}
	}
	if len(clean) != joinCodeTextLength {
		return JoinCode{}, &Error{Code: JoinCodeMalformed, Err: errJoinLength}
	}

	// Step 2: the size of the number. 28 characters cannot reach this limit:
	// 58^28 is about 2^164, and 21 bytes hold up to 2^168. The check stays, as N-09 asks.
	n := new(big.Int)
	base := big.NewInt(58)
	for i := 0; i < len(clean); i++ {
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(strings.IndexByte(joinAlphabet, clean[i]))))
	}
	if n.BitLen() > joinCodeLength*8 {
		return JoinCode{}, &Error{Code: JoinCodeMalformed, Err: errJoinSize}
	}
	raw := n.FillBytes(make([]byte, joinCodeLength))

	// Step 3: the version.
	if raw[0] != joinCodeVersion {
		return JoinCode{}, &Error{Code: JoinCodeUnknownVersion}
	}

	// Step 4: the checksum.
	if !bytes.Equal(raw[joinCodeLength-joinChecksumLength:], joinCodeChecksum(raw[:joinCodeLength-joinChecksumLength])) {
		return JoinCode{}, &Error{Code: JoinCodeChecksum}
	}

	// Step 5: the region. Region 0 is the local network and is not listed.
	region := binary.BigEndian.Uint16(raw[1:3])
	if region != 0 && !slices.Contains(regions, region) {
		return JoinCode{}, &Error{Code: RegionNotInList, Err: fmt.Errorf("region %d is not in the list", region)}
	}

	secret := new([joinSecretLength]byte)
	copy(secret[:], raw[3:19])
	return JoinCode{region: region, secret: secret}, nil
}

// Text returns the 28 characters of the code. The QR code holds the same text.
// The zero value gives "".
func (c JoinCode) Text() string {
	if c.secret == nil {
		return ""
	}
	return encodeText(c.codeBytes())
}

// Region returns the relay region of the code. 0 means the local network only.
func (c JoinCode) Region() uint16 {
	return c.region
}

// Format writes a fixed text for every verb, so that no verb prints the secret.
func (c JoinCode) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, joinCodeHidden)
}

// LogValue gives the same fixed text to slog.
func (c JoinCode) LogValue() slog.Value {
	return slog.StringValue(joinCodeHidden)
}

// NewcomerProof returns the newcomer's MAC of the binding (G-51). It is
// HMAC-SHA-256 with the proof key derived from the secret. The zero value
// gives CODE_MALFORMED.
func (c JoinCode) NewcomerProof(b JoinBinding) ([]byte, error) {
	return c.proof(labelJoinProofNewcomer, b)
}

// InviterProof returns the inviter's MAC of the binding (G-51), with label
// join-proof-inviter. The zero value gives CODE_MALFORMED.
func (c JoinCode) InviterProof(b JoinBinding) ([]byte, error) {
	return c.proof(labelJoinProofInviter, b)
}

// proof is the MAC of the binding under the proof key, with the given role label.
func (c JoinCode) proof(label string, b JoinBinding) ([]byte, error) {
	if c.secret == nil {
		return nil, &Error{Code: JoinCodeMalformed}
	}
	key, err := derive(c.secret[:], labelJoinProofKey, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	m := hmac.New(sha256.New, key)
	context := make([]byte, 0, 3*joinIdentifierLen)
	context = append(context, b.Exporter[:]...)
	context = append(context, b.Newcomer[:]...)
	context = append(context, b.Inviter[:]...)
	_, _ = m.Write(info(label, context))
	return m.Sum(nil), nil
}

// deliveryKeys returns the AES-256-GCM key and the 12-byte nonce that protect the
// JOIN_PACKAGE of one join (G-54). Both come from the join secret and the exporter
// of the connection. The zero value gives CODE_MALFORMED.
func (c JoinCode) deliveryKeys(exporter [joinIdentifierLen]byte) (key, nonce []byte, err error) {
	if c.secret == nil {
		return nil, nil, &Error{Code: JoinCodeMalformed}
	}
	key, err = derive(c.secret[:], labelJoinDeliveryKey, exporter[:])
	if err != nil {
		return nil, nil, fmt.Errorf("delivery key: %w", err)
	}
	nonce, err = derive(c.secret[:], labelJoinDeliveryNonce, exporter[:])
	if err != nil {
		return nil, nil, fmt.Errorf("delivery nonce: %w", err)
	}
	return key, nonce[:joinNonceLength], nil
}

// exchangeKey returns the key that protects a JOIN_REQUEST or JOIN_ANSWER message
// of the record exchange (N-15). It is derived from the join secret with the
// label of the message kind and an empty context. The zero value gives CODE_MALFORMED.
func (c JoinCode) exchangeKey(label string) ([]byte, error) {
	if c.secret == nil {
		return nil, &Error{Code: JoinCodeMalformed}
	}
	key, err := derive(c.secret[:], label, nil)
	if err != nil {
		return nil, fmt.Errorf("exchange key: %w", err)
	}
	return key, nil
}

// codeBytes returns the 21 bytes: version, region, secret and checksum (N-07).
// It is nil for the zero value.
func (c JoinCode) codeBytes() []byte {
	if c.secret == nil {
		return nil
	}
	head := make([]byte, 0, joinCodeLength)
	head = append(head, joinCodeVersion)
	head = binary.BigEndian.AppendUint16(head, c.region)
	head = append(head, c.secret[:]...)
	return append(head, joinCodeChecksum(head)...)
}

// joinCodeChecksum returns the first two bytes of SHA-256 of info(join-code-checksum, head).
func joinCodeChecksum(head []byte) []byte {
	sum := sha256.Sum256(info(labelJoinCodeChecksum, head))
	return sum[:joinChecksumLength]
}

// encodeText writes 21 bytes as one big-endian number in base58, with exactly
// 28 characters. Only a version 1 code is encoded: every such number fits in 28
// characters, so no overflow can occur for a code made in this package.
func encodeText(raw []byte) string {
	n := new(big.Int).SetBytes(raw)
	base := big.NewInt(58)
	digit := new(big.Int)
	out := make([]byte, joinCodeTextLength)
	for i := len(out) - 1; i >= 0; i-- {
		n.DivMod(n, base, digit)
		out[i] = joinAlphabet[digit.Int64()]
	}
	return string(out)
}

// info returns the input of a derivation or MAC: "krypton/v1/" || label || 0x00 || context.
func info(label string, context []byte) []byte {
	out := make([]byte, 0, len(labelPrefix)+len(label)+1+len(context))
	out = append(out, labelPrefix...)
	out = append(out, label...)
	out = append(out, 0)
	return append(out, context...)
}

// derive is the key derivation of PEER_SPEC.md, section 4.1: HKDF-SHA-256 with a nil salt.
func derive(secret []byte, label string, context []byte) ([]byte, error) {
	out, err := hkdf.Key(sha256.New, secret, nil, string(info(label, context)), symmetricKeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", label, err)
	}
	return out, nil
}
