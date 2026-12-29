package main

// network.go calculates the 25 vectors of doc/vectors/network.json from
// PEER_NETWORK_SPEC.md: the joining code and its text (N-07, N-08), the values
// derived from the secret (Table 4), the tunnel address (N-03), the device
// record (N-13, Table 5), the exchange messages (N-19, Table 6), the contact
// keys (N-02, N-19), the relay order (N-30) and the wait after a refusal (N-46).
// Inputs: the named inputs of each vector. Outputs: the calculated bytes.
// It calls crypto.go only.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"sort"
)

// networkNames is the expected list of valid vectors of network.json, in the order of Table 16.
var networkNames = []string{
	"join-code",
	"join-code-text",
	"join-relay-private-key",
	"join-relay-address",
	"join-request-key",
	"join-answer-key",
	"join-local-tag",
	"network-public-key",
	"tunnel-address",
	"device-record-join",
	"message-join-request",
	"message-join-answer",
	"device-record-member",
	"device-record-signature",
	"contact-relay-private-key",
	"contact-relay-address",
	"contact-seal-key",
	"message-introduction",
	"message-introduction-answer",
	"message-removal",
	"local-device-tag",
	"region-rank",
	"relay-order",
	"replacement-order",
	"relay-wait",
}

// base58Alphabet is the alphabet of N-08.
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// networkCalculator returns the calculator of one network vector, or nil for an unknown name.
func networkCalculator(name string) calculator {
	switch name {
	case "join-code":
		return func(in inputs) ([]byte, error) {
			region, err := in.get("relay_region", 2)
			if err != nil {
				return nil, err
			}
			secret, err := in.get("secret", 16)
			if err != nil {
				return nil, err
			}
			return joinCode(region, secret)
		}
	case "join-code-text":
		return func(in inputs) ([]byte, error) {
			code, err := in.get("code", 21)
			if err != nil {
				return nil, err
			}
			text, err := base58Text(code)
			if err != nil {
				return nil, err
			}
			return []byte(text), nil
		}
	case "join-relay-private-key":
		return deriveFromSecret("join-relay-key", nil)
	case "join-relay-address":
		return x25519PublicVector("private_key")
	case "join-request-key":
		return deriveFromSecret("join-request-key", nil)
	case "join-answer-key":
		return deriveFromSecret("join-answer-key", nil)
	case "join-local-tag":
		return func(in inputs) ([]byte, error) {
			secret, err := in.get("secret", 16)
			if err != nil {
				return nil, err
			}
			salt, err := in.get("salt", 16)
			if err != nil {
				return nil, err
			}
			key, err := derive(secret, "join-local-tag", salt)
			if err != nil {
				return nil, err
			}
			return key[:16], nil
		}
	case "network-public-key":
		return x25519PublicVector("private_key")
	case "tunnel-address":
		return func(in inputs) ([]byte, error) {
			networkKey, err := in.get("network_key", 32)
			if err != nil {
				return nil, err
			}
			deviceID, err := in.get("device_id", 32)
			if err != nil {
				return nil, err
			}
			return tunnelAddress(networkKey, deviceID)
		}
	case "device-record-join", "device-record-member":
		return func(in inputs) ([]byte, error) {
			return deviceRecordFromInputs(in)
		}
	case "message-join-request":
		return exchangeVector(0x01)
	case "message-join-answer":
		return exchangeVector(0x02)
	case "device-record-signature":
		return func(in inputs) ([]byte, error) {
			seed, err := in.get("seed", 32)
			if err != nil {
				return nil, err
			}
			record, err := in.get("record", 168)
			if err != nil {
				return nil, err
			}
			return mldsaSign(seed, infoBytes("device-record", record))
		}
	case "contact-relay-private-key":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			deviceID, err := in.get("device_id", 32)
			if err != nil {
				return nil, err
			}
			return derive(session, "contact-relay-key", deviceID)
		}
	case "contact-relay-address":
		return x25519PublicVector("private_key")
	case "contact-seal-key":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			recipient, err := in.get("recipient_id", 32)
			if err != nil {
				return nil, err
			}
			return derive(session, "contact-seal-key", recipient)
		}
	case "message-introduction":
		return introductionVector(0x03, true)
	case "message-introduction-answer":
		return introductionVector(0x04, false)
	case "message-removal":
		return func(in inputs) ([]byte, error) {
			key, err := in.get("key", 32)
			if err != nil {
				return nil, err
			}
			nonce, err := in.get("nonce", 12)
			if err != nil {
				return nil, err
			}
			removal, err := in.get("removal", 33)
			if err != nil {
				return nil, err
			}
			return exchangeMessage(key, nonce, 0x05, removal)
		}
	case "local-device-tag":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			salt, err := in.get("salt", 16)
			if err != nil {
				return nil, err
			}
			deviceID, err := in.get("device_id", 32)
			if err != nil {
				return nil, err
			}
			ctx := append(append([]byte{}, salt...), deviceID...)
			key, err := derive(session, "local-device-tag", ctx)
			if err != nil {
				return nil, err
			}
			return key[:16], nil
		}
	case "region-rank":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			region, err := in.get("region", 2)
			if err != nil {
				return nil, err
			}
			return derive(session, "region-rank", region)
		}
	case "relay-order":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			group, err := in.get("group_regions", 6)
			if err != nil {
				return nil, err
			}
			list, err := in.get("list_regions", 22)
			if err != nil {
				return nil, err
			}
			return relayOrder(session, group, list)
		}
	case "replacement-order":
		return func(in inputs) ([]byte, error) {
			session, err := in.get("session_part", 32)
			if err != nil {
				return nil, err
			}
			list, err := in.get("list_regions", 16)
			if err != nil {
				return nil, err
			}
			return relayOrder(session, nil, list)
		}
	case "relay-wait":
		return func(in inputs) ([]byte, error) {
			refusals, err := in.get("refusals", 4)
			if err != nil {
				return nil, err
			}
			random, err := in.get("random", 2)
			if err != nil {
				return nil, err
			}
			w, err := relayWait(binary.BigEndian.Uint32(refusals), binary.BigEndian.Uint16(random))
			if err != nil {
				return nil, err
			}
			out := make([]byte, 4)
			binary.BigEndian.PutUint32(out, uint32(w&math.MaxUint32))
			return out, nil
		}
	}
	return nil
}

// deriveFromSecret is derive(secret, label, context) with the secret as input "secret".
func deriveFromSecret(label string, context []byte) calculator {
	return func(in inputs) ([]byte, error) {
		secret, err := in.get("secret", 16)
		if err != nil {
			return nil, err
		}
		return derive(secret, label, context)
	}
}

// x25519PublicVector is the X25519 public key of the private key in the named input.
func x25519PublicVector(name string) calculator {
	return func(in inputs) ([]byte, error) {
		priv, err := in.get(name, 32)
		if err != nil {
			return nil, err
		}
		return x25519Public(priv)
	}
}

// x25519Public returns the X25519 public key of a private key (RFC 7748).
func x25519Public(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("X25519 private key: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

// joinCode builds the 21-byte code of N-07: version 1, region (2 bytes),
// secret (16 bytes), and a checksum of 2 bytes, the first 2 bytes of
// SHA-256 of info(join-code-checksum, bytes 0 to 18).
func joinCode(region, secret []byte) ([]byte, error) {
	code := make([]byte, 0, 21)
	code = append(code, 0x01)
	code = append(code, region...)
	code = append(code, secret...)
	sum := sha256.Sum256(infoBytes("join-code-checksum", code))
	return append(code, sum[:2]...), nil
}

// base58Text writes the code as one big-endian number in base58, padded
// with the zero digit to exactly 28 characters (N-08).
func base58Text(code []byte) (string, error) {
	n := new(big.Int).SetBytes(code)
	base := big.NewInt(58)
	zero := new(big.Int)
	var digits []byte
	for n.Cmp(zero) > 0 {
		mod := new(big.Int)
		n.DivMod(n, base, mod)
		digits = append(digits, base58Alphabet[mod.Int64()])
	}
	for len(digits) < 28 {
		digits = append(digits, base58Alphabet[0])
	}
	if len(digits) != 28 {
		return "", fmt.Errorf("code text has %d characters, want 28", len(digits))
	}
	out := make([]byte, 28)
	for i := range digits {
		out[i] = digits[len(digits)-1-i]
	}
	return string(out), nil
}

// tunnelAddress is the prefix fd 7a 11 5c a1 e0 and the first 10 bytes of
// derive(network public key, tunnel-address, device identifier) (N-03).
func tunnelAddress(networkKey, deviceID []byte) ([]byte, error) {
	key, err := derive(networkKey, "tunnel-address", deviceID)
	if err != nil {
		return nil, err
	}
	out := []byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}
	return append(out, key[:10]...), nil
}

// deviceRecordFromInputs builds the unsigned device record of Table 5 (N-13).
// The tunnel address is computed from the network key and the identifier.
func deviceRecordFromInputs(in inputs) ([]byte, error) {
	deviceID, err := in.get("device_id", 32)
	if err != nil {
		return nil, err
	}
	keyNumber, err := in.get("key_number", 4)
	if err != nil {
		return nil, err
	}
	sequence, err := in.get("sequence", 8)
	if err != nil {
		return nil, err
	}
	networkKey, err := in.get("network_key", 32)
	if err != nil {
		return nil, err
	}
	discoveryKey, err := in.get("discovery_key", 32)
	if err != nil {
		return nil, err
	}
	regions, err := in.get("relay_regions", 6)
	if err != nil {
		return nil, err
	}
	addresses, err := in.get("addresses", -1)
	if err != nil {
		return nil, err
	}
	if len(addresses)%18 != 0 {
		return nil, fmt.Errorf("addresses of %d bytes are not a multiple of 18", len(addresses))
	}
	count := len(addresses) / 18
	if count > 16 {
		return nil, fmt.Errorf("%d addresses, at most 16 are allowed", count)
	}
	tunnel, err := tunnelAddress(networkKey, deviceID)
	if err != nil {
		return nil, err
	}
	rec := make([]byte, 0, 132+len(addresses))
	rec = append(rec, 0x01)
	rec = append(rec, deviceID...)
	rec = append(rec, keyNumber...)
	rec = append(rec, sequence...)
	rec = append(rec, networkKey...)
	rec = append(rec, discoveryKey...)
	rec = append(rec, tunnel...)
	rec = append(rec, regions...)
	rec = append(rec, byte(count))
	rec = append(rec, addresses...)
	return rec, nil
}

// exchangeMessage seals a payload as N-19: version 1, kind, nonce, then
// AES-256-GCM ciphertext and tag. The additional data is the version and kind bytes.
func exchangeMessage(key, nonce []byte, kind byte, payload []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("nonce of %d bytes, want %d", len(nonce), gcm.NonceSize())
	}
	if len(payload) == 0 || len(payload) > 65536 {
		return nil, fmt.Errorf("payload of %d bytes is outside 1 to 65,536", len(payload))
	}
	aad := []byte{0x01, kind}
	sealed := gcm.Seal(nil, nonce, payload, aad)
	out := make([]byte, 0, 2+len(nonce)+len(sealed))
	out = append(out, aad...)
	out = append(out, nonce...)
	return append(out, sealed...), nil
}

// exchangeVector seals a device record of 168 bytes with the kind of the message.
func exchangeVector(kind byte) calculator {
	return func(in inputs) ([]byte, error) {
		key, err := in.get("key", 32)
		if err != nil {
			return nil, err
		}
		nonce, err := in.get("nonce", 12)
		if err != nil {
			return nil, err
		}
		payload, err := in.get("payload", 168)
		if err != nil {
			return nil, err
		}
		return exchangeMessage(key, nonce, kind, payload)
	}
}

// introductionVector builds the signed record payload of N-18 (record length,
// record, signature, optional attachment) and seals it under kind 0x03 or 0x04.
func introductionVector(kind byte, withAddition bool) calculator {
	return func(in inputs) ([]byte, error) {
		key, err := in.get("key", 32)
		if err != nil {
			return nil, err
		}
		nonce, err := in.get("nonce", 12)
		if err != nil {
			return nil, err
		}
		record, err := in.get("record", 168)
		if err != nil {
			return nil, err
		}
		sig, err := in.get("signature", 3309)
		if err != nil {
			return nil, err
		}
		payload := make([]byte, 2, 2+len(record)+len(sig)+34)
		binary.BigEndian.PutUint16(payload, uint16(len(record)&math.MaxUint16))
		payload = append(payload, record...)
		payload = append(payload, sig...)
		if withAddition {
			addition, err := in.get("addition", 34)
			if err != nil {
				return nil, err
			}
			payload = append(payload, addition...)
		}
		return exchangeMessage(key, nonce, kind, payload)
	}
}

// relayOrder computes the order of N-30. The regions of the group that are in
// the list come first, in the group's order. The other regions of the list
// follow in ascending order of rank, where rank = derive(session part,
// region-rank, region). Region 0 is left out.
func relayOrder(session, group, list []byte) ([]byte, error) {
	if len(group)%2 != 0 || len(list)%2 != 0 {
		return nil, fmt.Errorf("region lists of odd length")
	}
	inList := make(map[uint16]bool, len(list)/2)
	var listed []uint16
	for i := 0; i < len(list); i += 2 {
		r := binary.BigEndian.Uint16(list[i:])
		if r == 0 || inList[r] {
			continue
		}
		inList[r] = true
		listed = append(listed, r)
	}
	placed := make(map[uint16]bool, len(listed))
	var order []uint16
	for i := 0; i < len(group); i += 2 {
		r := binary.BigEndian.Uint16(group[i:])
		if inList[r] && !placed[r] {
			placed[r] = true
			order = append(order, r)
		}
	}
	type ranked struct {
		region uint16
		rank   []byte
	}
	var rest []ranked
	for _, r := range listed {
		if placed[r] {
			continue
		}
		var rb [2]byte
		binary.BigEndian.PutUint16(rb[:], r)
		rank, err := derive(session, "region-rank", rb[:])
		if err != nil {
			return nil, err
		}
		rest = append(rest, ranked{region: r, rank: rank})
	}
	sort.Slice(rest, func(i, j int) bool {
		return string(rest[i].rank) < string(rest[j].rank)
	})
	for _, x := range rest {
		order = append(order, x.region)
	}
	out := make([]byte, 0, 2*len(order))
	for _, r := range order {
		out = binary.BigEndian.AppendUint16(out, r)
	}
	return out, nil
}

// relayWait is the wait after the n-th refusal in milliseconds (N-46):
// base = min(1000 * 2^(n-1), 300000) for n up to 16, 300000 above; then
// wait = base + floor(base * r / 327680).
func relayWait(n uint32, r uint16) (uint64, error) {
	if n == 0 {
		return 0, fmt.Errorf("refusal count 0 is not defined")
	}
	const maxBase = 300000
	var base uint64
	if n > 16 {
		base = maxBase
	} else {
		base = uint64(1000) << (n - 1)
		if base > maxBase {
			base = maxBase
		}
	}
	return base + base*uint64(r)/327680, nil
}
