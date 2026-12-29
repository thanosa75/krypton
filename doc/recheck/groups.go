package main

// groups.go calculates the 46 valid vectors of doc/vectors/groups.json from
// PEER_GROUPS_SPEC.md. Inputs: the named inputs of each vector and the
// specification version. Outputs: the calculated bytes. A signed object is
// parsed as its table says and encoded again before it is signed.
// It calls crypto.go, peer.go (frames) and rules.go (parsers).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
)

// groupNames is the expected list of valid vectors of groups.json, in the order of section 17.
var groupNames = []string{
	"recovery-signing-public-key",
	"recovery-receiving-public-key",
	"key-check",
	"link-create",
	"group-identifier",
	"base",
	"addition",
	"device-update",
	"confirmation",
	"key-message-session-part",
	"key-message-group-key",
	"key-message-vault-key",
	"base-removal",
	"removal-notice",
	"base-vault-access",
	"leave-notice",
	"handover-accept",
	"link-handover",
	"link-recovery",
	"recovery-key-number",
	"list-digest",
	"message-removal-notice",
	"message-list-state",
	"message-list-part",
	"message-list-done",
	"message-confirm",
	"message-handover-offer",
	"message-handover-accept",
	"join-proof-key",
	"join-proof-newcomer",
	"join-proof-inviter",
	"join-opening-newcomer",
	"join-opening-inviter",
	"join-commit-newcomer",
	"join-commit-inviter",
	"join-number",
	"join-delivery-key",
	"join-delivery-nonce",
	"join-sealed-keys",
	"message-join-proof",
	"message-join-commit",
	"message-join-open",
	"message-join-decision",
	"message-join-ready",
	"message-join-package",
	"message-join-done",
}

// signedObject names the signing label (G-03) and the body check of a signed vector.
type signedObject struct {
	label string
	again func(body []byte, version int) ([]byte, error)
}

// signedObjects maps each signed vector to its label and layout.
var signedObjects = map[string]signedObject{
	"link-create":              {"sign-link", reencodeLink},
	"link-handover":            {"sign-link", reencodeLink},
	"link-recovery":            {"sign-link", reencodeLink},
	"base":                     {"sign-base", reencodeBase},
	"base-removal":             {"sign-base", reencodeBase},
	"base-vault-access":        {"sign-base", reencodeBase},
	"addition":                 {"sign-addition", reencodeAddition},
	"device-update":            {"sign-update", reencodeUpdate},
	"confirmation":             {"sign-confirmation", reencodeConfirmation},
	"key-message-session-part": {"sign-key", reencodeKeyMessage},
	"key-message-group-key":    {"sign-key", reencodeKeyMessage},
	"key-message-vault-key":    {"sign-key", reencodeKeyMessage},
	"removal-notice":           {"sign-removal", reencodeRemoval},
	"leave-notice":             {"sign-leave", reencodeLeave},
	"handover-accept":          {"sign-handover-accept", reencodeAccept},
}

// signedVector checks the body against its layout and appends the signature (G-02).
func signedVector(obj signedObject, version int) calculator {
	return func(in inputs) ([]byte, error) {
		seed, err := in.get("seed", 32)
		if err != nil {
			return nil, err
		}
		body, err := in.get("body", -1)
		if err != nil {
			return nil, err
		}
		encoded, err := obj.again(body, version)
		if err != nil {
			return nil, fmt.Errorf("parse body: %w", err)
		}
		if !bytes.Equal(encoded, body) {
			return nil, fmt.Errorf("body encoded again differs from the input")
		}
		sig, err := mldsaSign(seed, infoBytes(obj.label, body))
		if err != nil {
			return nil, err
		}
		return append(append([]byte{}, body...), sig...), nil
	}
}

// part is one input with its wanted length; -1 takes any length.
type part struct {
	name string
	size int
}

// with collects the named inputs and passes them to f in the same order.
func with(f func(v [][]byte) ([]byte, error), parts ...part) calculator {
	return func(in inputs) ([]byte, error) {
		values := make([][]byte, len(parts))
		for i, p := range parts {
			b, err := in.get(p.name, p.size)
			if err != nil {
				return nil, err
			}
			values[i] = b
		}
		return f(values)
	}
}

// framed puts the joined inputs into a frame of the given type.
func framed(typ byte, parts ...part) calculator {
	return with(func(v [][]byte) ([]byte, error) { return frame(typ, slices.Concat(v...)) }, parts...)
}

// hashInfo is SHA-256(`krypton/v1/` || label || 0x00 || the parts).
func hashInfo(label string, parts ...[]byte) []byte {
	sum := sha256.Sum256(infoBytes(label, slices.Concat(parts...)))
	return sum[:]
}

// derived is derive(input, label, context) with an input of the given size.
func derived(input string, size int, label string) calculator {
	return with(func(v [][]byte) ([]byte, error) { return derive(v[0], label, nil) }, part{input, size})
}

// deliveryKey is derive(code secret, label, exporter) of G-54.
func deliveryKey(label string, length int) calculator {
	return with(func(v [][]byte) ([]byte, error) {
		key, err := derive(v[0], label, v[1])
		if err != nil {
			return nil, err
		}
		return key[:length], nil
	}, part{"code_secret", 16}, part{"exporter", 32})
}

// joinMAC is the proof of G-51.
func joinMAC(key []byte, label string, exporter, newcomer, inviter []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(infoBytes(label, slices.Concat(exporter, newcomer, inviter)))
	return mac.Sum(nil)
}

func joinProof(label string) calculator {
	return with(func(v [][]byte) ([]byte, error) { return joinMAC(v[0], label, v[1], v[2], v[3]), nil },
		part{"proof_key", 32}, part{"exporter", 32}, part{"newcomer_id", 32}, part{"inviter_id", 32})
}

// joinOpening is the opening of G-52: nonce, device name as a text, four public keys.
func joinOpening() calculator {
	return with(func(v [][]byte) ([]byte, error) {
		if len(v[1]) > maxDeviceName {
			return nil, fmt.Errorf("device name of %d bytes, at most %d", len(v[1]), maxDeviceName)
		}
		return slices.Concat(v[0], appendText(nil, v[1]), v[2], v[3], v[4], v[5]), nil
	}, part{"nonce", 32}, part{"name", -1}, part{"transport_public_key", publicKeySize},
		part{"record_signing_public_key", publicKeySize}, part{"receiving_public_key_1", receivingKeySize},
		part{"receiving_public_key_2", receivingKeySize})
}

func joinCommit(label string) calculator {
	return with(func(v [][]byte) ([]byte, error) { return hashInfo(label, v[0], v[1]), nil },
		part{"exporter", 32}, part{"opening", -1})
}

// sealedKeys encrypts the count and the signed key messages with AES-256-GCM (G-54).
func sealedKeys(v [][]byte) ([]byte, error) {
	code, exporter, messages := v[0], v[1], v[2:]
	key, err := derive(code, "join-delivery-key", exporter)
	if err != nil {
		return nil, err
	}
	nonce, err := derive(code, "join-delivery-nonce", exporter)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}
	plain := binary.BigEndian.AppendUint16(nil, 0)
	for range messages {
		plain[1]++
	}
	plain = append(plain, slices.Concat(messages...)...)
	out := gcm.Seal(nil, nonce[:gcm.NonceSize()], plain, nil)
	if len(out) > maxSealedKeys {
		return nil, fmt.Errorf("sealed keys of %d bytes, at most %d", len(out), maxSealedKeys)
	}
	return out, nil
}

// groupCalculator returns the calculator of one group vector, or nil if the name is not known.
func groupCalculator(name string, version int) calculator {
	if obj, ok := signedObjects[name]; ok {
		return signedVector(obj, version)
	}
	listPart := []part{{"kind", 1}, {"total", 4}, {"offset", 4}, {"chunk", -1}}
	switch name {
	case "recovery-signing-public-key":
		return with(func(v [][]byte) ([]byte, error) {
			seed, err := derive(v[0], "recovery-signing-seed", nil)
			if err != nil {
				return nil, err
			}
			return mldsaPublicKey(seed)
		}, part{"recovery_secret", 32})
	case "recovery-receiving-public-key":
		return with(func(v [][]byte) ([]byte, error) {
			seed, err := derive(v[0], "recovery-receiving-seed", nil)
			if err != nil {
				return nil, err
			}
			pk, _, _, err := receivingPublicKey(seed)
			return pk, err
		}, part{"recovery_secret", 32})
	case "key-check":
		return derived("session_part", 32, "key-check")
	case "group-identifier":
		// G-04: the digest of the create link, without its signature.
		return with(func(v [][]byte) ([]byte, error) {
			return hashInfo("sign-link", v[0][:linkBodySize]), nil
		}, part{"link", linkBodySize + signatureSize})
	case "recovery-key-number":
		return with(func(v [][]byte) ([]byte, error) {
			return binary.BigEndian.AppendUint32(nil, recoveryKeyNumber(binary.BigEndian.Uint32(v[0]), v[1])), nil
		}, part{"last_key_number", 4}, part{"link_digest", 32})
	case "list-digest":
		return func(in inputs) ([]byte, error) {
			digests := make([][]byte, 0, len(in))
			for name := range in {
				b, err := in.get(name, 32)
				if err != nil {
					return nil, err
				}
				digests = append(digests, b)
			}
			slices.SortFunc(digests, bytes.Compare)
			count := []byte{0, 0, 0, 0}
			for range digests {
				count[3]++
			}
			return hashInfo("list-digest", count, slices.Concat(digests...)), nil
		}
	case "message-removal-notice":
		// G-19: the notice, the number of links (1 here) and the links.
		return with(func(v [][]byte) ([]byte, error) {
			return frame(0x10, slices.Concat(v[0], []byte{1}, v[1]))
		}, part{"removal_notice", removalSize}, part{"link", linkBodySize + signatureSize})
	case "message-list-state":
		return framed(0x11, part{"recovery_number", 4}, part{"serial", 4}, part{"link_digest", 32},
			part{"base_version", 8}, part{"base_digest", 32}, part{"list_digest", 32})
	case "message-list-part":
		return framed(0x12, listPart...)
	case "message-list-done":
		return framed(0x13)
	case "message-confirm":
		return framed(0x14, part{"confirmation", confirmationSize})
	case "message-handover-offer":
		return framed(0x15, part{"current_link_digest", 32}, part{"target_device", 32})
	case "message-handover-accept":
		return framed(0x16, part{"handover_accept", acceptSize})
	case "join-proof-key":
		return derived("code_secret", 16, "join-proof-key")
	case "join-proof-newcomer", "join-proof-inviter":
		return joinProof(name)
	case "join-opening-newcomer", "join-opening-inviter":
		return joinOpening()
	case "join-commit-newcomer", "join-commit-inviter":
		return joinCommit(name)
	case "join-number":
		return with(func(v [][]byte) ([]byte, error) {
			n := binary.BigEndian.Uint64(hashInfo("join-number", v[0], v[1])[:8])
			return fmt.Appendf(nil, "%06d", n%1_000_000), nil
		}, part{"newcomer_opening", -1}, part{"inviter_opening", -1})
	case "join-delivery-key":
		return deliveryKey(name, 32)
	case "join-delivery-nonce":
		return deliveryKey(name, 12)
	case "join-sealed-keys":
		return with(sealedKeys, part{"code_secret", 16}, part{"exporter", 32},
			part{"key_message_session_part", keyMessageSize}, part{"key_message_group_key", keyMessageSize},
			part{"key_message_vault_key", keyMessageSize})
	case "message-join-proof":
		return framed(0x20, part{"mac", 32})
	case "message-join-commit":
		return framed(0x21, part{"commitment", 32})
	case "message-join-open":
		return framed(0x22, part{"opening", -1})
	case "message-join-decision":
		return framed(0x23, part{"decision", 1})
	case "message-join-ready":
		return framed(0x24)
	case "message-join-package":
		return framed(0x25, listPart...)
	case "message-join-done":
		return framed(0x26, part{"confirmation", confirmationSize})
	}
	return nil
}
