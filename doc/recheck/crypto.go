// Package main recalculates the test vectors of the peer specifications.
//
// crypto.go holds the primitives: the derivation function of PEER_SPEC.md
// P-42, the ML-DSA-65 keys and signatures of P-02, the receiving key pair and
// the HPKE steps of P-54. Inputs: byte slices from the vector files or from
// the caller. Outputs: derived bytes. It calls only Go's standard library.
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
)

// labelPrefix is the first part of every info string (P-42, P-57, P-50).
const labelPrefix = "krypton/v1/"

// hpkeSuiteLabel is the ASCII of the X-Wing label, given as hex in P-54 step 4.
const hpkeSuiteLabelHex = "5c2e2f2f5e5c"

// infoBytes builds `krypton/v1/` || label || 0x00 || context (P-42).
func infoBytes(label string, context []byte) []byte {
	out := make([]byte, 0, len(labelPrefix)+len(label)+1+len(context))
	out = append(out, labelPrefix...)
	out = append(out, label...)
	out = append(out, 0x00)
	out = append(out, context...)
	return out
}

// derive is the function derive(secret, label, context) of P-42: HKDF-SHA-256
// with the salt of 32 zero bytes and 32 bytes of output.
func derive(secret []byte, label string, context []byte) ([]byte, error) {
	salt := make([]byte, sha256.Size)
	key, err := hkdf.Key(sha256.New, secret, salt, string(infoBytes(label, context)), sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive %q: %w", label, err)
	}
	return key, nil
}

// mldsaKey makes the ML-DSA-65 private key of a 32-byte seed (P-01, P-02).
func mldsaKey(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("ML-DSA seed of %d bytes, want 32", len(seed))
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key from seed: %w", err)
	}
	return sk, nil
}

// mldsaPublicKey returns the 1,952-byte public key of a seed (P-02).
func mldsaPublicKey(seed []byte) ([]byte, error) {
	sk, err := mldsaKey(seed)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey().Bytes(), nil
}

// mldsaSign signs a message with deterministic ML-DSA-65 and an empty context
// (P-06, P-10). The caller builds the message.
func mldsaSign(seed, message []byte) ([]byte, error) {
	sk, err := mldsaKey(seed)
	if err != nil {
		return nil, err
	}
	sig, err := sk.SignDeterministic(message, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	return sig, nil
}

// receivingPublicKey returns pk = pkM || pkX of a 32-byte receiving seed (P-54 step 1).
// It also returns the X25519 private key, which the recipient needs for decapsulation.
func receivingPublicKey(seed []byte) (pk []byte, pkM []byte, pkX []byte, err error) {
	if len(seed) != 32 {
		return nil, nil, nil, fmt.Errorf("receiving seed of %d bytes, want 32", len(seed))
	}
	x := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(x[0:64])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ML-KEM key from seed: %w", err)
	}
	pkM = dk.EncapsulationKey().Bytes()
	skX, err := ecdh.X25519().NewPrivateKey(x[64:96])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("X25519 key from seed: %w", err)
	}
	pkX = skX.PublicKey().Bytes()
	pk = append(append([]byte{}, pkM...), pkX...)
	return pk, pkM, pkX, nil
}

// labeledExtract is LabeledExtract of RFC 9180 with suite_id of P-54 step 6.
func labeledExtract(suiteID []byte, salt []byte, label string, ikm []byte) ([]byte, error) {
	in := make([]byte, 0, 7+len(suiteID)+len(label)+len(ikm))
	in = append(in, "HPKE-v1"...)
	in = append(in, suiteID...)
	in = append(in, label...)
	in = append(in, ikm...)
	prk, err := hkdf.Extract(sha256.New, in, salt)
	if err != nil {
		return nil, fmt.Errorf("HPKE extract %q: %w", label, err)
	}
	return prk, nil
}

// labeledExpand is LabeledExpand of RFC 9180 with suite_id of P-54 step 6.
func labeledExpand(suiteID []byte, prk []byte, label string, info []byte, length int) ([]byte, error) {
	in := make([]byte, 0, 2+7+len(suiteID)+len(label)+len(info))
	in = append(in, byte(length>>8&0xff), byte(length&0xff))
	in = append(in, "HPKE-v1"...)
	in = append(in, suiteID...)
	in = append(in, label...)
	in = append(in, info...)
	out, err := hkdf.Expand(sha256.New, prk, string(in), length)
	if err != nil {
		return nil, fmt.Errorf("HPKE expand %q: %w", label, err)
	}
	return out, nil
}

// hpkeSealInputs are the inputs of one HPKE base-mode seal (P-50, P-54).
type hpkeSealInputs struct {
	receivingSeed []byte // seed of the recipient, 32 bytes
	mlkemRandom   []byte // randomness of the ML-KEM encapsulation, 32 bytes
	ephemeral     []byte // X25519 ephemeral private key, 32 bytes
	recipientID   []byte // recipient device identifier, 32 bytes
	keyNumber     []byte // key number, 4 bytes, big-endian
	plaintext     []byte // 32 bytes
}

// hpkeSeal runs P-54 steps 1 to 11 for the label and returns
// enc || ciphertext || tag (1,168 bytes for a 32-byte plaintext).
func hpkeSeal(label string, in hpkeSealInputs) ([]byte, error) {
	if len(in.mlkemRandom) != 32 || len(in.ephemeral) != 32 || len(in.recipientID) != 32 ||
		len(in.keyNumber) != 4 || len(in.plaintext) != 32 {
		return nil, fmt.Errorf("HPKE seal %q: input of wrong length", label)
	}
	_, pkM, pkX, err := receivingPublicKey(in.receivingSeed)
	if err != nil {
		return nil, err
	}
	// Step 2: ML-KEM-768 encapsulation with fixed randomness.
	ek, err := mlkem.NewEncapsulationKey768(pkM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM encapsulation key: %w", err)
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, in.mlkemRandom)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM encapsulate: %w", err)
	}
	// Step 3: ephemeral X25519 key pair and shared secret.
	e, err := ecdh.X25519().NewPrivateKey(in.ephemeral)
	if err != nil {
		return nil, fmt.Errorf("X25519 ephemeral key: %w", err)
	}
	ctX := e.PublicKey().Bytes()
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, fmt.Errorf("X25519 recipient key: %w", err)
	}
	ssX, err := e.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("X25519 shared secret: %w", err)
	}
	// Step 4: shared = SHA3-256(ssM || ssX || ctX || pkX || label).
	label5c, err := hex.DecodeString(hpkeSuiteLabelHex)
	if err != nil {
		return nil, fmt.Errorf("suite label: %w", err)
	}
	var sharedIn []byte
	sharedIn = append(sharedIn, ssM...)
	sharedIn = append(sharedIn, ssX...)
	sharedIn = append(sharedIn, ctX...)
	sharedIn = append(sharedIn, pkX...)
	sharedIn = append(sharedIn, label5c...)
	shared := sha3.Sum256(sharedIn)
	// Step 5: enc = ctM || ctX.
	enc := append(append([]byte{}, ctM...), ctX...)
	// Step 6: suite_id = "HPKE" || KEM || KDF || AEAD.
	suiteID := []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}
	// Step 7: key schedule context.
	info := infoBytes(label, append(append([]byte{}, in.recipientID...), in.keyNumber...))
	pskIDHash, err := labeledExtract(suiteID, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, err
	}
	infoHash, err := labeledExtract(suiteID, nil, "info_hash", info)
	if err != nil {
		return nil, err
	}
	context := append(append([]byte{0x00}, pskIDHash...), infoHash...)
	// Step 8: secret.
	secret, err := labeledExtract(suiteID, shared[:], "secret", nil)
	if err != nil {
		return nil, err
	}
	// Step 9: key and base nonce.
	key, err := labeledExpand(suiteID, secret, "key", context, 32)
	if err != nil {
		return nil, err
	}
	baseNonce, err := labeledExpand(suiteID, secret, "base_nonce", context, 12)
	if err != nil {
		return nil, err
	}
	// Step 10: AES-256-GCM, no additional data. Seal returns ciphertext || tag.
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}
	sealed := gcm.Seal(nil, baseNonce, in.plaintext, nil)
	// Step 11: enc || ciphertext || tag.
	return append(enc, sealed...), nil
}
