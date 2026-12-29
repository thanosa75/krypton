package main

// This file holds the HPKE part of the key delivery (PEER_SPEC.md, section 4.4).
// crypto/hpke draws its own randomness, so the sealing step is written here
// with the randomness given as input. The result is checked against hpke.Open in
// hpke_test.go.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
)

const (
	mlkemEncapsulationKeyLen = 1184
	x25519KeyLen             = 32
	hpkeEncapsulatedLen      = 1120
	hpkeKEMRandomLen         = 32

	hpkeVersionLabel   = "HPKE-v1"
	hpkeLabelPSKIDHash = "psk_id_hash"
	hpkeLabelInfoHash  = "info_hash"
	hpkeLabelSecret    = "secret"
	hpkeLabelKey       = "key"
	hpkeLabelBaseNonce = "base_nonce"
	hpkeNonceLen       = 12
	hpkeKeyLen         = 32
)

// hpkeSuiteID is "HPKE" || KEM 0x647a || KDF 0x0001 || AEAD 0x0002 (PEER_SPEC.md, P-54).
var hpkeSuiteID = []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}

// hpkeCombinerLabel is the six bytes 0x5c 0x2e 0x2f 0x2f 0x5e 0x5c.
var hpkeCombinerLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// hpkeKeyPair builds the MLKEM768-X25519 key pair of a 32-byte receiving seed.
func hpkeKeyPair(seed []byte) (hpke.PrivateKey, error) {
	if err := need("receiving_seed", seed, seedLength); err != nil {
		return nil, err
	}
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("receiving key: %w", err)
	}
	return priv, nil
}

// hpkePublicKey returns the 1,216-byte public key of a receiving seed.
func hpkePublicKey(seed []byte) ([]byte, error) {
	priv, err := hpkeKeyPair(seed)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	if err := need("HPKE public key", pub, hpkePublicKeyLen); err != nil {
		return nil, err
	}
	return pub, nil
}

// sealDeterministic seals plaintext to the receiving seed with the given
// randomness and returns enc || ciphertext || tag (PEER_SPEC.md, P-54).
func sealDeterministic(receivingSeed, mlkemRandom, x25519Ephemeral, info, plaintext []byte) ([]byte, error) {
	if err := need("mlkem_random", mlkemRandom, hpkeKEMRandomLen); err != nil {
		return nil, err
	}
	if err := need("x25519_ephemeral", x25519Ephemeral, x25519KeyLen); err != nil {
		return nil, err
	}
	priv, err := hpkeKeyPair(receivingSeed)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	if err := need("HPKE public key", pub, hpkePublicKeyLen); err != nil {
		return nil, err
	}
	pkM, pkX := pub[:mlkemEncapsulationKeyLen], pub[mlkemEncapsulationKeyLen:]

	ek, err := mlkem.NewEncapsulationKey768(pkM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM key: %w", err)
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, mlkemRandom)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM encapsulation: %w", err)
	}
	eph, err := ecdh.X25519().NewPrivateKey(x25519Ephemeral)
	if err != nil {
		return nil, fmt.Errorf("X25519 ephemeral key: %w", err)
	}
	ctX := eph.PublicKey().Bytes()
	peerX, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, fmt.Errorf("X25519 public key: %w", err)
	}
	ssX, err := eph.ECDH(peerX)
	if err != nil {
		return nil, fmt.Errorf("X25519 agreement: %w", err)
	}
	shared := sha3.Sum256(join(ssM, ssX, ctX, pkX, hpkeCombinerLabel))
	enc := join(ctM, ctX)
	if len(enc) != hpkeEncapsulatedLen {
		return nil, fmt.Errorf("encapsulated key has %d bytes, want %d", len(enc), hpkeEncapsulatedLen)
	}

	// RFC 9180, base mode key schedule.
	pskIDHash, err := labeledExtract(nil, hpkeLabelPSKIDHash, nil)
	if err != nil {
		return nil, err
	}
	infoHash, err := labeledExtract(nil, hpkeLabelInfoHash, info)
	if err != nil {
		return nil, err
	}
	context := join([]byte{0}, pskIDHash, infoHash)
	secret, err := labeledExtract(shared[:], hpkeLabelSecret, nil)
	if err != nil {
		return nil, err
	}
	key, err := labeledExpand(secret, hpkeLabelKey, context, hpkeKeyLen)
	if err != nil {
		return nil, err
	}
	nonce, err := labeledExpand(secret, hpkeLabelBaseNonce, context, hpkeNonceLen)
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
	return join(enc, gcm.Seal(nil, nonce, plaintext, nil)), nil
}

// labeledExtract is LabeledExtract of RFC 9180, section 4. The secret comes
// first in crypto/hkdf, and the salt second.
func labeledExtract(salt []byte, label string, ikm []byte) ([]byte, error) {
	out, err := hkdf.Extract(sha256.New, join([]byte(hpkeVersionLabel), hpkeSuiteID, []byte(label), ikm), salt)
	if err != nil {
		return nil, fmt.Errorf("HPKE extract %s: %w", label, err)
	}
	return out, nil
}

// labeledExpand is LabeledExpand of RFC 9180, section 4.
func labeledExpand(prk []byte, label string, info []byte, length uint16) ([]byte, error) {
	labeledInfo := join(
		binary.BigEndian.AppendUint16(nil, length),
		[]byte(hpkeVersionLabel), hpkeSuiteID, []byte(label), info,
	)
	out, err := hkdf.Expand(sha256.New, prk, string(labeledInfo), int(length))
	if err != nil {
		return nil, fmt.Errorf("HPKE expand %s: %w", label, err)
	}
	return out, nil
}
