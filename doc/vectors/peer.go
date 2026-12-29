package main

// This file holds the names, limits and derivations of doc/PEER_SPEC.md and the
// vector definitions that build peer.json. The HPKE part is in hpke.go.

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	specPath    = "doc/PEER_SPEC.md"
	specVersion = 2

	protocolVersion = 1
	headerLength    = 6

	seedLength        = 32
	symmetricKeyLen   = 32
	keyNumberLength   = 4
	exporterLength    = 32
	identifierLength  = 32
	macLength         = 32
	echoLength        = 8
	timeLength        = 8
	codeLength        = 2
	roundTripLength   = 4
	mldsaPublicKeyLen = 1952
	hpkePublicKeyLen  = 1216

	maxFramePayload = 65536
	maxCertificate  = 8192
	maxRoundTripMs  = 10000
	minTimeMs       = 1577836800000 // 2020-01-01T00:00:00Z
	maxTimeMs       = 4102444800000 // 2100-01-01T00:00:00Z

	commonName = "krypton-peer"
)

// Labels of HKDF and of the group key proof, as written in PEER_SPEC.md.
const (
	labelPrefix           = "krypton/v1/"
	labelGroupSessionPart = "group-session-part"
	labelGroupEntryPart   = "group-entry-part"
	labelProofKey         = "proof-key"
	labelEntryKey         = "entry-key"
	labelDeliverSession   = "deliver-session-part"
	labelDeliverGroupKey  = "deliver-group-key"
	labelDeliverVaultKey  = "deliver-vault-key"
	labelProofDialler     = "proof-dialler"
	labelProofListener    = "proof-listener"
	labelExporter         = "EXPORTER-krypton-peer-v1"
)

// Names of the vectors, in the order of PEER_SPEC.md, section 10.
const (
	vecTransportPublicKey  = "transport-public-key"
	vecDeviceIdentifier    = "device-identifier"
	vecCertificate         = "certificate"
	vecReceivingPublicKey  = "receiving-public-key"
	vecGroupSessionPart    = "group-session-part"
	vecGroupEntryPart      = "group-entry-part"
	vecProofKey            = "proof-key"
	vecEntryKey            = "entry-key"
	vecDeliverSessionPart  = "deliver-session-part"
	vecDeliverGroupKey     = "deliver-group-key"
	vecDeliverVaultKey     = "deliver-vault-key"
	vecProofDialler        = "proof-dialler"
	vecProofListener       = "proof-listener"
	vecMessageProof        = "message-proof"
	vecMessageClockRequest = "message-clock-request"
	vecMessageClockResp    = "message-clock-response"
	vecMessageRefuse       = "message-refuse"
	vecMessageData         = "message-data"
	vecClockDifference     = "clock-difference"
)

// frameType is the type byte of a frame (PEER_SPEC.md, Table 2).
type frameType byte

const (
	frameProof         frameType = 0x01
	frameClockRequest  frameType = 0x02
	frameClockResponse frameType = 0x03
	frameRefuse        frameType = 0x04
	frameData          frameType = 0x05
)

// Names of the frame types, as written in PEER_SPEC.md.
var frameNames = map[frameType]string{
	frameProof:         "PROOF",
	frameClockRequest:  "CLOCK_REQUEST",
	frameClockResponse: "CLOCK_RESPONSE",
	frameRefuse:        "REFUSE",
	frameData:          "DATA",
}

// errorCode is a refusal code (PEER_SPEC.md, Table 10).
type errorCode uint16

const (
	codePeerClassicalOnly errorCode = 1
	codeUnknownVersion    errorCode = 2
	codeWrongDeviceKey    errorCode = 3
	codeWrongGroupKey     errorCode = 4
	codeMessageTooLong    errorCode = 5
	codeMessageOutOfOrder errorCode = 6
	codeMalformedMessage  errorCode = 7
	codeTimedOut          errorCode = 8
	codeHandshakeFailed   errorCode = 9
	codeDeviceRemoved     errorCode = 10
)

// errorNames holds the name of each refusal code.
var errorNames = map[errorCode]string{
	codePeerClassicalOnly: "PEER_CLASSICAL_ONLY",
	codeUnknownVersion:    "UNKNOWN_VERSION",
	codeWrongDeviceKey:    "WRONG_DEVICE_KEY",
	codeWrongGroupKey:     "WRONG_GROUP_KEY",
	codeMessageTooLong:    "MESSAGE_TOO_LONG",
	codeMessageOutOfOrder: "MESSAGE_OUT_OF_ORDER",
	codeMalformedMessage:  "MALFORMED_MESSAGE",
	codeTimedOut:          "TIMED_OUT",
	codeHandshakeFailed:   "HANDSHAKE_FAILED",
	codeDeviceRemoved:     "DEVICE_REMOVED",
}

// input is one input of a vector in peer.json.
type input struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

// vector is one test vector in peer.json.
type vector struct {
	Name   string  `json:"name"`
	Inputs []input `json:"inputs"`
	Output string  `json:"output"`
}

// document is the top level of peer.json.
type document struct {
	Spec    string   `json:"spec"`
	Version int      `json:"version"`
	Vectors []vector `json:"vectors"`
}

// source is one input of a definition. A source either holds a fixed value or
// takes the output of an earlier vector, which keeps the vectors consistent.
type source struct {
	name  string
	value []byte
	from  string
}

// definition describes how one vector is computed from its inputs.
type definition struct {
	name    string
	sources []source
	compute func(in [][]byte) ([]byte, error)
}

// run checks the number of inputs and computes the output of the vector.
func (d definition) run(in [][]byte) ([]byte, error) {
	if len(in) != len(d.sources) {
		return nil, fmt.Errorf("vector %s takes %d inputs, got %d", d.name, len(d.sources), len(in))
	}
	out, err := d.compute(in)
	if err != nil {
		return nil, fmt.Errorf("vector %s: %w", d.name, err)
	}
	return out, nil
}

// computed is a vector after its inputs are resolved and its output is known.
type computed struct {
	def    definition
	inputs [][]byte
	output []byte
}

// generate returns peer.json: indented by two spaces, with a final newline.
func generate() ([]byte, error) {
	vs, err := build()
	if err != nil {
		return nil, err
	}
	return encode(specPath, specVersion, vs)
}

// encode returns the JSON document of computed vectors, indented by two spaces,
// with a final newline.
func encode(spec string, version int, vs []computed) ([]byte, error) {
	doc := document{Spec: spec, Version: version, Vectors: make([]vector, 0, len(vs))}
	for _, c := range vs {
		v := vector{Name: c.def.name, Output: hex.EncodeToString(c.output)}
		for i, in := range c.inputs {
			v.Inputs = append(v.Inputs, input{Name: c.def.sources[i].name, Hex: hex.EncodeToString(in)})
		}
		doc.Vectors = append(doc.Vectors, v)
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode peer.json: %w", err)
	}
	return append(data, '\n'), nil
}

// build resolves the inputs of every definition, in order, and computes it.
func build() ([]computed, error) {
	return buildFrom(definitions())
}

// buildFrom resolves the inputs of the definitions, in order, and computes each.
func buildFrom(defs []definition) ([]computed, error) {
	outputs := make(map[string][]byte)
	out := make([]computed, 0, len(defs))
	for _, d := range defs {
		in := make([][]byte, len(d.sources))
		for i, s := range d.sources {
			if s.from == "" {
				in[i] = s.value
				continue
			}
			v, ok := outputs[s.from]
			if !ok {
				return nil, fmt.Errorf("vector %s: input %s needs %s, which is not computed before it", d.name, s.name, s.from)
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

// fixed is a source with a fixed value.
func fixed(name string, value []byte) source {
	return source{name: name, value: value}
}

// chained is a source that takes the output of the vector from.
func chained(name, from string) source {
	return source{name: name, from: from}
}

// pattern returns n bytes that count up from start. The values are visible test
// values and must never be used as real keys.
func pattern(start byte, n int) []byte {
	b := make([]byte, n)
	v := start
	for i := range b {
		b[i] = v
		v++
	}
	return b
}

// definitions lists the vectors in the order of PEER_SPEC.md, section 10.
func definitions() []definition {
	seedTransport := pattern(0x10, seedLength)
	seedPair1 := pattern(0x30, seedLength)
	seedPair2 := pattern(0x50, seedLength)
	groupKey := pattern(0x70, symmetricKeyLen)
	vaultKey := pattern(0x90, symmetricKeyLen)
	mlkemRandom := pattern(0xb0, 32)
	x25519Ephemeral := pattern(0xd0, 32)
	recipientID := pattern(0xe0, identifierLength)
	keyNumber := binary.BigEndian.AppendUint32(nil, 5)
	exporter := pattern(0xa0, exporterLength)
	diallerID := pattern(0x40, identifierLength)
	listenerID := pattern(0x60, identifierLength)
	echo := pattern(0xc1, echoLength)
	ownTime := binary.BigEndian.AppendUint64(nil, 1798761600000) // 2027-01-01T00:00:00Z
	peerTime := binary.BigEndian.AppendUint64(nil, 1798761600000+120500)
	roundTrip := binary.BigEndian.AppendUint32(nil, 400)
	refuseCode := binary.BigEndian.AppendUint16(nil, uint16(codeWrongGroupKey))
	content := []byte("krypton peer test data")

	deliver := func(name, label string, seed []byte, plaintext source) definition {
		return definition{
			name: name,
			sources: []source{
				fixed("receiving_seed", seed),
				fixed("mlkem_random", mlkemRandom),
				fixed("x25519_ephemeral", x25519Ephemeral),
				fixed("recipient_id", recipientID),
				fixed("key_number", keyNumber),
				plaintext,
			},
			compute: func(in [][]byte) ([]byte, error) {
				return deliverKey(label, in[0], in[1], in[2], in[3], in[4], in[5])
			},
		}
	}
	proof := func(name, label string) definition {
		return definition{
			name: name,
			sources: []source{
				chained("proof_key", vecProofKey),
				fixed("key_number", keyNumber),
				fixed("exporter", exporter),
				fixed("dialler_id", diallerID),
				fixed("listener_id", listenerID),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return groupProof(label, in[0], in[1], in[2], in[3], in[4])
			},
		}
	}

	return []definition{
		{
			name:    vecTransportPublicKey,
			sources: []source{fixed("seed", seedTransport)},
			compute: func(in [][]byte) ([]byte, error) { return transportPublicKey(in[0]) },
		},
		{
			name:    vecDeviceIdentifier,
			sources: []source{chained("public_key", vecTransportPublicKey)},
			compute: func(in [][]byte) ([]byte, error) { return deviceIdentifier(in[0]) },
		},
		{
			name:    vecCertificate,
			sources: []source{fixed("seed", seedTransport)},
			compute: func(in [][]byte) ([]byte, error) { return certificateDER(in[0]) },
		},
		{
			name:    vecReceivingPublicKey,
			sources: []source{fixed("receiving_seed", seedPair1)},
			compute: func(in [][]byte) ([]byte, error) { return hpkePublicKey(in[0]) },
		},
		{
			name:    vecGroupSessionPart,
			sources: []source{fixed("group_key", groupKey)},
			compute: func(in [][]byte) ([]byte, error) { return sessionPart(in[0]) },
		},
		{
			name:    vecGroupEntryPart,
			sources: []source{fixed("group_key", groupKey)},
			compute: func(in [][]byte) ([]byte, error) { return entryPart(in[0]) },
		},
		{
			name:    vecProofKey,
			sources: []source{chained("session_part", vecGroupSessionPart)},
			compute: func(in [][]byte) ([]byte, error) { return proofKey(in[0]) },
		},
		{
			name: vecEntryKey,
			sources: []source{
				chained("entry_part", vecGroupEntryPart),
				fixed("vault_key", vaultKey),
			},
			compute: func(in [][]byte) ([]byte, error) { return entryKey(in[0], in[1]) },
		},
		deliver(vecDeliverSessionPart, labelDeliverSession, seedPair1, chained("plaintext", vecGroupSessionPart)),
		deliver(vecDeliverGroupKey, labelDeliverGroupKey, seedPair2, fixed("plaintext", groupKey)),
		deliver(vecDeliverVaultKey, labelDeliverVaultKey, seedPair2, fixed("plaintext", vaultKey)),
		proof(vecProofDialler, labelProofDialler),
		proof(vecProofListener, labelProofListener),
		{
			name: vecMessageProof,
			sources: []source{
				fixed("key_number", keyNumber),
				chained("mac", vecProofDialler),
			},
			compute: func(in [][]byte) ([]byte, error) { return messageProof(in[0], in[1]) },
		},
		{
			name:    vecMessageClockRequest,
			sources: []source{fixed("echo", echo)},
			compute: func(in [][]byte) ([]byte, error) { return messageClockRequest(in[0]) },
		},
		{
			name: vecMessageClockResp,
			sources: []source{
				fixed("echo", echo),
				fixed("time_ms", ownTime),
			},
			compute: func(in [][]byte) ([]byte, error) { return messageClockResponse(in[0], in[1]) },
		},
		{
			name:    vecMessageRefuse,
			sources: []source{fixed("code", refuseCode)},
			compute: func(in [][]byte) ([]byte, error) { return messageRefuse(in[0]) },
		},
		{
			name:    vecMessageData,
			sources: []source{fixed("content", content)},
			compute: func(in [][]byte) ([]byte, error) { return messageData(in[0]) },
		},
		{
			name: vecClockDifference,
			sources: []source{
				fixed("own_time_ms", ownTime),
				fixed("round_trip_ms", roundTrip),
				fixed("peer_time_ms", peerTime),
			},
			compute: func(in [][]byte) ([]byte, error) { return clockDifference(in[0], in[1], in[2]) },
		},
	}
}

// need returns an error unless b has exactly n bytes.
func need(name string, b []byte, n int) error {
	if len(b) != n {
		return fmt.Errorf("%s has %d bytes, want %d", name, len(b), n)
	}
	return nil
}

// join concatenates byte strings.
func join(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// info is the HKDF and HMAC context of PEER_SPEC.md, section 4.1.
func info(label string, context []byte) []byte {
	return join([]byte(labelPrefix), []byte(label), []byte{0}, context)
}

// derive is the key derivation of PEER_SPEC.md, section 4.1.
func derive(secret []byte, label string) ([]byte, error) {
	return deriveWith(secret, label, nil)
}

// deriveWith is derive with a context: the key is 32 bytes long and the info is
// info(label, context).
func deriveWith(secret []byte, label string, context []byte) ([]byte, error) {
	out, err := hkdf.Key(sha256.New, secret, nil, string(info(label, context)), symmetricKeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", label, err)
	}
	return out, nil
}

// transportKey builds the ML-DSA-65 transport key from its seed.
func transportKey(seed []byte) (*mldsa.PrivateKey, error) {
	if err := need("seed", seed, seedLength); err != nil {
		return nil, err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("transport key: %w", err)
	}
	return key, nil
}

// transportPublicKey returns the 1,952-byte ML-DSA-65 public key of a seed.
func transportPublicKey(seed []byte) ([]byte, error) {
	key, err := transportKey(seed)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

// deviceIdentifier returns the SHA-256 hash of a transport public key.
func deviceIdentifier(publicKey []byte) ([]byte, error) {
	if err := need("public_key", publicKey, mldsaPublicKeyLen); err != nil {
		return nil, err
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey); err != nil {
		return nil, fmt.Errorf("public_key: %w", err)
	}
	h := sha256.Sum256(publicKey)
	return h[:], nil
}

// detSigner signs with the deterministic form of ML-DSA-65, so that the
// certificate bytes do not depend on randomness.
type detSigner struct {
	key *mldsa.PrivateKey
}

// Public returns the public key of the signer.
func (s detSigner) Public() crypto.PublicKey {
	return s.key.PublicKey()
}

// Sign signs msg deterministically. The reader is not used.
func (s detSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.SignDeterministic(msg, opts)
}

// certificateDER returns the self-signed certificate of a transport seed.
func certificateDER(seed []byte) ([]byte, error) {
	key, err := transportKey(seed)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(bytes.NewReader(nil), tmpl, tmpl, key.PublicKey(), detSigner{key: key})
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	if len(der) > maxCertificate {
		return nil, fmt.Errorf("certificate has %d bytes, the limit is %d", len(der), maxCertificate)
	}
	return der, nil
}

// sessionPart derives the session part of a group key.
func sessionPart(groupKey []byte) ([]byte, error) {
	if err := need("group_key", groupKey, symmetricKeyLen); err != nil {
		return nil, err
	}
	return derive(groupKey, labelGroupSessionPart)
}

// entryPart derives the entry part of a group key.
func entryPart(groupKey []byte) ([]byte, error) {
	if err := need("group_key", groupKey, symmetricKeyLen); err != nil {
		return nil, err
	}
	return derive(groupKey, labelGroupEntryPart)
}

// proofKey derives the key of the group key proof from a session part.
func proofKey(sessionPart []byte) ([]byte, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	return derive(sessionPart, labelProofKey)
}

// entryKey derives the entry key from the entry part and the vault key.
func entryKey(entryPart, vaultKey []byte) ([]byte, error) {
	if err := need("entry_part", entryPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("vault_key", vaultKey, symmetricKeyLen); err != nil {
		return nil, err
	}
	return derive(join(entryPart, vaultKey), labelEntryKey)
}

// checkKeyNumber rejects key number 0, which PEER_SPEC.md forbids.
func checkKeyNumber(keyNumber []byte) error {
	if err := need("key_number", keyNumber, keyNumberLength); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(keyNumber) == 0 {
		return fmt.Errorf("key number 0 is not valid")
	}
	return nil
}

// groupProof returns the MAC of the group key proof (PEER_SPEC.md, section 5.1).
func groupProof(label string, proofKey, keyNumber, exporter, diallerID, listenerID []byte) ([]byte, error) {
	if err := need("proof_key", proofKey, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := checkKeyNumber(keyNumber); err != nil {
		return nil, err
	}
	if err := need("exporter", exporter, exporterLength); err != nil {
		return nil, err
	}
	if err := need("dialler_id", diallerID, identifierLength); err != nil {
		return nil, err
	}
	if err := need("listener_id", listenerID, identifierLength); err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, proofKey)
	m.Write(info(label, join(keyNumber, exporter, diallerID, listenerID)))
	return m.Sum(nil), nil
}

// deliverKey seals a 32-byte key to a receiving pair (PEER_SPEC.md, section 4.4).
func deliverKey(label string, seed, mlkemRandom, x25519Ephemeral, recipientID, keyNumber, plaintext []byte) ([]byte, error) {
	if err := need("receiving_seed", seed, seedLength); err != nil {
		return nil, err
	}
	if err := need("mlkem_random", mlkemRandom, 32); err != nil {
		return nil, err
	}
	if err := need("x25519_ephemeral", x25519Ephemeral, 32); err != nil {
		return nil, err
	}
	if err := need("recipient_id", recipientID, identifierLength); err != nil {
		return nil, err
	}
	if err := checkKeyNumber(keyNumber); err != nil {
		return nil, err
	}
	if err := need("plaintext", plaintext, symmetricKeyLen); err != nil {
		return nil, err
	}
	return sealDeterministic(seed, mlkemRandom, x25519Ephemeral, info(label, join(recipientID, keyNumber)), plaintext)
}

// frame returns a frame: version, type, a 4-byte payload length and the payload.
func frame(t frameType, payload []byte) ([]byte, error) {
	n := len(payload)
	if n < 0 || n > maxFramePayload {
		return nil, fmt.Errorf("%s payload has %d bytes, the limit is %d", frameNames[t], n, maxFramePayload)
	}
	out := make([]byte, 0, headerLength+n)
	out = append(out, protocolVersion, byte(t))
	out = binary.BigEndian.AppendUint32(out, uint32(n))
	return append(out, payload...), nil
}

// messageProof returns a PROOF frame.
func messageProof(keyNumber, mac []byte) ([]byte, error) {
	if err := checkKeyNumber(keyNumber); err != nil {
		return nil, err
	}
	if err := need("mac", mac, macLength); err != nil {
		return nil, err
	}
	return frame(frameProof, join(keyNumber, mac))
}

// messageClockRequest returns a CLOCK_REQUEST frame.
func messageClockRequest(echo []byte) ([]byte, error) {
	if err := need("echo", echo, echoLength); err != nil {
		return nil, err
	}
	return frame(frameClockRequest, echo)
}

// messageClockResponse returns a CLOCK_RESPONSE frame.
func messageClockResponse(echo, timeMs []byte) ([]byte, error) {
	if err := need("echo", echo, echoLength); err != nil {
		return nil, err
	}
	if err := need("time_ms", timeMs, timeLength); err != nil {
		return nil, err
	}
	if err := validTime(binary.BigEndian.Uint64(timeMs)); err != nil {
		return nil, err
	}
	return frame(frameClockResponse, join(echo, timeMs))
}

// messageRefuse returns a REFUSE frame. Only some codes may be sent.
func messageRefuse(code []byte) ([]byte, error) {
	if err := need("code", code, codeLength); err != nil {
		return nil, err
	}
	c := errorCode(binary.BigEndian.Uint16(code))
	if !refusable(c) {
		return nil, fmt.Errorf("refusal code %d (%s) is not sent in REFUSE", c, errorNames[c])
	}
	return frame(frameRefuse, code)
}

// refusable reports whether REFUSE may carry the code (PEER_SPEC.md, section 7).
func refusable(c errorCode) bool {
	switch c {
	case codeUnknownVersion, codeWrongGroupKey, codeMessageTooLong, codeMessageOutOfOrder,
		codeMalformedMessage, codeTimedOut, codeDeviceRemoved:
		return true
	default:
		return false
	}
}

// messageData returns a DATA frame. The content has 1 to 65,536 bytes.
func messageData(content []byte) ([]byte, error) {
	if len(content) == 0 {
		return nil, fmt.Errorf("DATA content is empty")
	}
	return frame(frameData, content)
}

// validTime checks a time in milliseconds since 1970 against the range of PEER_SPEC.md.
func validTime(ms uint64) error {
	if ms < minTimeMs || ms > maxTimeMs {
		return fmt.Errorf("time %d ms is outside 2020 to 2100", ms)
	}
	return nil
}

// clockDifference returns peer - (own + round trip / 2) as a signed 64-bit
// two's complement number (PEER_SPEC.md, section 6).
func clockDifference(own, roundTrip, peer []byte) ([]byte, error) {
	if err := need("own_time_ms", own, timeLength); err != nil {
		return nil, err
	}
	if err := need("round_trip_ms", roundTrip, roundTripLength); err != nil {
		return nil, err
	}
	if err := need("peer_time_ms", peer, timeLength); err != nil {
		return nil, err
	}
	ownMs := binary.BigEndian.Uint64(own)
	peerMs := binary.BigEndian.Uint64(peer)
	rt := binary.BigEndian.Uint32(roundTrip)
	if err := validTime(ownMs); err != nil {
		return nil, fmt.Errorf("own time: %w", err)
	}
	if err := validTime(peerMs); err != nil {
		return nil, fmt.Errorf("peer time: %w", err)
	}
	if rt > maxRoundTripMs {
		return nil, fmt.Errorf("round trip %d ms is above %d ms", rt, maxRoundTripMs)
	}
	base := ownMs + uint64(rt/2)
	out := make([]byte, 0, timeLength)
	if peerMs >= base {
		return binary.BigEndian.AppendUint64(out, peerMs-base), nil
	}
	// A negative value -m is written in two's complement as the complement of m-1.
	return binary.BigEndian.AppendUint64(out, ^(base - peerMs - 1)), nil
}
