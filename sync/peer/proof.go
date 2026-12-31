package peer

// Inputs: the Identity of this device, which gives the group key number and the
// Store with the session part (sessionProofKey); the TLS state of one connection,
// which gives the exporter (exporterValue); the groupProof of one session, built
// by the caller from the identifiers and the key number; the label of the role
// and the payload of the PROOF that the other device sent. Outputs: the proof key
// and the exporter, as copies that the caller overwrites; the payload of a PROOF;
// the check of a received PROOF (nil or an error with a code of error.go). The
// errors never hold a number, key, MAC or exporter. Calls: crypto/hmac,
// crypto/sha256, crypto/tls, context, encoding/binary, errors, fmt; derive.go
// (labelled, proofKey); store.go (readItem); identity.go (nameOf, errNotCreated);
// frame.go (proofLength). Nothing here writes to a log.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// exporterLabel is the label of the TLS exporter that both proofs bind (P-56).
	exporterLabel = "EXPORTER-krypton-peer-v1"
	// joinExporterLabel is the label of the TLS exporter that binds a join (section 12 of PEER_GROUPS_SPEC.md).
	// It differs from exporterLabel, so that a join proof cannot be replayed as a peer proof.
	joinExporterLabel = "EXPORTER-krypton-join-v1"
	// exporterLength is the length of the TLS exporter in bytes (P-56).
	exporterLength = 32
	// labelProofDialler is the label of a PROOF sent by the dialler (P-57).
	labelProofDialler = "proof-dialler"
	// labelProofListener is the label of a PROOF sent by the listener (P-57).
	labelProofListener = "proof-listener"
	// keyNumberLength is the length of the group key number in a PROOF (Table 2).
	keyNumberLength = 4
)

// Causes of the errors of this file. None of them holds a number, a key, a MAC or the exporter.
var (
	errNoGroupKey     = errors.New("this device has no group key number yet")
	errProofMAC       = errors.New("the proof does not match the group key")
	errProofKeyNumber = errors.New("the proof is made under another group key number")
	errKeyNumberZero  = errors.New("key number 0 is not valid")
)

// groupProof holds the values that both PROOF messages of one session are made from:
// the proof key of the group key number, the number, the TLS exporter of the
// connection and the identifiers of both devices. The caller overwrites the key.
type groupProof struct {
	key       []byte
	keyNumber uint32
	exporter  []byte
	dialler   DeviceID
	listener  DeviceID
}

// mac returns the HMAC-SHA-256 of one PROOF under the label of its role (P-57). The
// message is labelled(label, number || exporter || dialler || listener).
func (p *groupProof) mac(label string, keyNumber uint32) []byte {
	body := make([]byte, 0, keyNumberLength+exporterLength+2*DeviceIDLength)
	defer func() { clear(body) }()
	body = binary.BigEndian.AppendUint32(body, keyNumber)
	body = append(body, p.exporter...)
	body = append(body, p.dialler[:]...)
	body = append(body, p.listener[:]...)
	message := labelled(label, body)
	defer clear(message)

	h := hmac.New(sha256.New, p.key)
	h.Write(message)
	return h.Sum(nil)
}

// payload returns the payload of a PROOF of this device: the key number (4 bytes,
// big-endian) and the MAC (32 bytes). It returns a new slice.
func (p *groupProof) payload(label string) []byte {
	out := make([]byte, 0, proofLength)
	out = binary.BigEndian.AppendUint32(out, p.keyNumber)
	return append(out, p.mac(label, p.keyNumber)...)
}

// check tells whether the payload of a PROOF of the other device is valid under
// the label of its role (P-57). The length and the number 0 are malformed (P-62).
// A number other than the own one is refused: Table 7 of PEER_SPEC.md has the
// old-key session for a number that the device keeps, and KR-039 builds it. Until
// then any other number is refused (VD-56). The MAC is compared in constant time (P-58).
func (p *groupProof) check(label string, payload []byte) error {
	if len(payload) != proofLength {
		return &Error{Code: CodeMalformedMessage, Err: fmt.Errorf("proof has %d bytes, want %d", len(payload), proofLength)}
	}
	number := binary.BigEndian.Uint32(payload[:keyNumberLength])
	if number == 0 {
		return &Error{Code: CodeMalformedMessage, Err: errKeyNumberZero}
	}
	if number != p.keyNumber {
		return &Error{Code: CodeWrongGroupKey, Err: errProofKeyNumber}
	}
	want := p.mac(label, number)
	defer clear(want)
	if !hmac.Equal(payload[keyNumberLength:], want) {
		return &Error{Code: CodeWrongGroupKey, Err: errProofMAC}
	}
	return nil
}

// sessionProofKey derives the proof key of this device's group key number from the
// session part in the store (Table 5). It reads only the session part, which is
// usable while the group is locked. A device without a key number gives
// CodeInvalidArgument (N-15). The caller overwrites the returned key.
func (i *Identity) sessionProofKey(ctx context.Context) ([]byte, error) {
	if i == nil || i.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if i.keyNumber == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNoGroupKey}
	}
	part, err := readItem(ctx, i.store, nameOf(KeySessionPart, false, i.keyNumber), sessionPartLength)
	if err != nil {
		return nil, err
	}
	defer clear(part)
	return proofKey(part)
}

// exporterValue returns the TLS exporter of a completed handshake (P-56). The
// caller overwrites it. An error gives CodeHandshakeFailed.
func exporterValue(cs tls.ConnectionState) ([]byte, error) {
	return exportLabel(cs, exporterLabel)
}

// joinExporterValue returns the TLS exporter of a completed join handshake, with joinExporterLabel.
// The caller overwrites it. An error gives CodeHandshakeFailed.
func joinExporterValue(cs tls.ConnectionState) ([]byte, error) {
	return exportLabel(cs, joinExporterLabel)
}

// exportLabel is the shared body of the exporters: the exporter of label, 32 bytes, empty context.
func exportLabel(cs tls.ConnectionState, label string) ([]byte, error) {
	value, err := cs.ExportKeyingMaterial(label, []byte{}, exporterLength)
	if err != nil {
		return nil, &Error{Code: CodeHandshakeFailed, Err: fmt.Errorf("TLS exporter: %w", err)}
	}
	return value, nil
}
