package main

// peer.go calculates the 19 vectors of doc/vectors/peer.json from PEER_SPEC.md:
// identifiers, the certificate (P-06), the receiving keys and HPKE sealing
// (P-50 to P-54), the derived keys (P-42), the proofs (P-57), the frames of
// Table 2 (P-19) and the clock difference (P-67).
// Inputs: the named inputs of each vector. Outputs: the calculated bytes.
// It calls crypto.go only.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// peerNames is the expected list of valid vectors of peer.json, in the order of Table 12.
var peerNames = []string{
	"transport-public-key",
	"device-identifier",
	"certificate",
	"receiving-public-key",
	"group-session-part",
	"group-entry-part",
	"proof-key",
	"entry-key",
	"deliver-session-part",
	"deliver-group-key",
	"deliver-vault-key",
	"proof-dialler",
	"proof-listener",
	"message-proof",
	"message-clock-request",
	"message-clock-response",
	"message-refuse",
	"message-data",
	"clock-difference",
}

// peerCalculator returns the calculator of one peer vector, or nil if the name is not known.
func peerCalculator(name string) calculator {
	switch name {
	case "transport-public-key":
		return func(in inputs) ([]byte, error) {
			seed, err := in.get("seed", 32)
			if err != nil {
				return nil, err
			}
			return mldsaPublicKey(seed)
		}
	case "device-identifier":
		return func(in inputs) ([]byte, error) {
			pk, err := in.get("public_key", 1952)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(pk)
			return sum[:], nil
		}
	case "certificate":
		return func(in inputs) ([]byte, error) {
			seed, err := in.get("seed", 32)
			if err != nil {
				return nil, err
			}
			return certificateDER(seed)
		}
	case "receiving-public-key":
		return func(in inputs) ([]byte, error) {
			seed, err := in.get("receiving_seed", 32)
			if err != nil {
				return nil, err
			}
			pk, _, _, err := receivingPublicKey(seed)
			return pk, err
		}
	case "group-session-part":
		return deriveVector("group_key", "group-session-part")
	case "group-entry-part":
		return deriveVector("group_key", "group-entry-part")
	case "proof-key":
		return deriveVector("session_part", "proof-key")
	case "entry-key":
		return func(in inputs) ([]byte, error) {
			entry, err := in.get("entry_part", 32)
			if err != nil {
				return nil, err
			}
			vault, err := in.get("vault_key", 32)
			if err != nil {
				return nil, err
			}
			secret := append(append([]byte{}, entry...), vault...)
			return derive(secret, "entry-key", nil)
		}
	case "deliver-session-part":
		return deliverVector("deliver-session-part")
	case "deliver-group-key":
		return deliverVector("deliver-group-key")
	case "deliver-vault-key":
		return deliverVector("deliver-vault-key")
	case "proof-dialler":
		return proofVector("proof-dialler")
	case "proof-listener":
		return proofVector("proof-listener")
	case "message-proof":
		return func(in inputs) ([]byte, error) {
			keyNumber, err := in.get("key_number", 4)
			if err != nil {
				return nil, err
			}
			mac, err := in.get("mac", 32)
			if err != nil {
				return nil, err
			}
			return frame(0x01, append(append([]byte{}, keyNumber...), mac...))
		}
	case "message-clock-request":
		return func(in inputs) ([]byte, error) {
			echo, err := in.get("echo", 8)
			if err != nil {
				return nil, err
			}
			return frame(0x02, echo)
		}
	case "message-clock-response":
		return func(in inputs) ([]byte, error) {
			echo, err := in.get("echo", 8)
			if err != nil {
				return nil, err
			}
			t, err := in.get("time_ms", 8)
			if err != nil {
				return nil, err
			}
			return frame(0x03, append(append([]byte{}, echo...), t...))
		}
	case "message-refuse":
		return func(in inputs) ([]byte, error) {
			code, err := in.get("code", 2)
			if err != nil {
				return nil, err
			}
			return frame(0x04, code)
		}
	case "message-data":
		return func(in inputs) ([]byte, error) {
			content, err := in.get("content", -1)
			if err != nil {
				return nil, err
			}
			if len(content) < 1 || len(content) > 65536 {
				return nil, fmt.Errorf("DATA content of %d bytes is outside 1 to 65,536", len(content))
			}
			return frame(0x05, content)
		}
	case "clock-difference":
		return func(in inputs) ([]byte, error) {
			own, err := in.get("own_time_ms", 8)
			if err != nil {
				return nil, err
			}
			rt, err := in.get("round_trip_ms", 4)
			if err != nil {
				return nil, err
			}
			peer, err := in.get("peer_time_ms", 8)
			if err != nil {
				return nil, err
			}
			diff := int64(binary.BigEndian.Uint64(peer)) -
				(int64(binary.BigEndian.Uint64(own)) + int64(binary.BigEndian.Uint32(rt))/2)
			out := make([]byte, 8)
			binary.BigEndian.PutUint64(out, uint64(diff))
			return out, nil
		}
	}
	return nil
}

// deriveVector is a vector of the form derive(input, label, empty context).
func deriveVector(input, label string) calculator {
	return func(in inputs) ([]byte, error) {
		secret, err := in.get(input, 32)
		if err != nil {
			return nil, err
		}
		return derive(secret, label, nil)
	}
}

// deliverVector is an HPKE seal of P-50 with the label of Table in P-51.
func deliverVector(label string) calculator {
	return func(in inputs) ([]byte, error) {
		var args hpkeSealInputs
		var err error
		if args.receivingSeed, err = in.get("receiving_seed", 32); err != nil {
			return nil, err
		}
		if args.mlkemRandom, err = in.get("mlkem_random", 32); err != nil {
			return nil, err
		}
		if args.ephemeral, err = in.get("x25519_ephemeral", 32); err != nil {
			return nil, err
		}
		if args.recipientID, err = in.get("recipient_id", 32); err != nil {
			return nil, err
		}
		if args.keyNumber, err = in.get("key_number", 4); err != nil {
			return nil, err
		}
		if args.plaintext, err = in.get("plaintext", 32); err != nil {
			return nil, err
		}
		return hpkeSeal(label, args)
	}
}

// proofVector is the MAC of P-57: HMAC-SHA-256 with the proof key, over
// krypton/v1/ || label || 0x00 || key number || exporter || dialler || listener.
func proofVector(label string) calculator {
	return func(in inputs) ([]byte, error) {
		key, err := in.get("proof_key", 32)
		if err != nil {
			return nil, err
		}
		keyNumber, err := in.get("key_number", 4)
		if err != nil {
			return nil, err
		}
		exporter, err := in.get("exporter", 32)
		if err != nil {
			return nil, err
		}
		dialler, err := in.get("dialler_id", 32)
		if err != nil {
			return nil, err
		}
		listener, err := in.get("listener_id", 32)
		if err != nil {
			return nil, err
		}
		ctx := make([]byte, 0, 4+32+32+32)
		ctx = append(ctx, keyNumber...)
		ctx = append(ctx, exporter...)
		ctx = append(ctx, dialler...)
		ctx = append(ctx, listener...)
		mac := hmac.New(sha256.New, key)
		mac.Write(infoBytes(label, ctx))
		return mac.Sum(nil), nil
	}
}

// frame builds a frame of Table 2: version 1, type, 4-byte payload length, payload (P-19).
func frame(typ byte, payload []byte) ([]byte, error) {
	if uint64(len(payload)) > 0xffffffff {
		return nil, fmt.Errorf("payload too long for a frame")
	}
	out := make([]byte, 6, 6+len(payload))
	out[0] = 1
	out[1] = typ
	binary.BigEndian.PutUint32(out[2:6], uint32(len(payload)))
	return append(out, payload...), nil
}

// derTLV encodes one DER element with a definite length (X.690).
func derTLV(tag byte, content []byte) []byte {
	n := len(content)
	var head []byte
	if n < 0x80 {
		head = []byte{tag, byte(n)}
	} else {
		var lenBytes []byte
		for v := n; v > 0; v >>= 8 {
			lenBytes = append([]byte{byte(v)}, lenBytes...)
		}
		head = append([]byte{tag, 0x80 | byte(len(lenBytes))}, lenBytes...)
	}
	return append(head, content...)
}

// derCat joins DER elements.
func derCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Object identifiers of P-06, as their DER content bytes.
var (
	oidMLDSA65 = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12} // 2.16.840.1.101.3.4.3.18
	oidCN      = []byte{0x55, 0x04, 0x03}                                     // 2.5.4.3
)

// certificateDER builds the self-signed certificate of P-06 from a transport seed.
// The signature covers the DER bytes of the tbsCertificate, with an empty ML-DSA context.
func certificateDER(seed []byte) ([]byte, error) {
	pk, err := mldsaPublicKey(seed)
	if err != nil {
		return nil, err
	}
	algID := derTLV(0x30, derTLV(0x06, oidMLDSA65))
	version := derTLV(0xa0, derTLV(0x02, []byte{0x02}))
	serial := derTLV(0x02, []byte{0x01})
	name := derTLV(0x30, derTLV(0x31, derTLV(0x30, derCat(
		derTLV(0x06, oidCN),
		derTLV(0x13, []byte("krypton-peer")),
	))))
	validity := derTLV(0x30, derCat(
		derTLV(0x17, []byte("200101000000Z")),
		derTLV(0x18, []byte("99991231235959Z")),
	))
	spki := derTLV(0x30, derCat(algID, derTLV(0x03, append([]byte{0x00}, pk...))))
	tbs := derTLV(0x30, derCat(version, serial, algID, name, validity, name, spki))
	sig, err := mldsaSign(seed, tbs)
	if err != nil {
		return nil, fmt.Errorf("certificate signature: %w", err)
	}
	return derTLV(0x30, derCat(tbs, algID, derTLV(0x03, append([]byte{0x00}, sig...)))), nil
}
