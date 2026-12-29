package main

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

// deliverVectors returns the three deliver vectors with their computed outputs.
func deliverVectors(t *testing.T) []computed {
	t.Helper()
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	var out []computed
	for _, c := range vs {
		switch c.def.name {
		case vecDeliverSessionPart, vecDeliverGroupKey, vecDeliverVaultKey:
			out = append(out, c)
		}
	}
	if len(out) != 3 {
		t.Fatalf("found %d deliver vectors, want 3", len(out))
	}
	return out
}

// TestDeliverRoundTrip opens each deliver vector with the receiving private key
// and checks that the plaintext comes back. It also checks that a wrong label in
// the info fails.
func TestDeliverRoundTrip(t *testing.T) {
	labels := map[string]string{
		vecDeliverSessionPart: labelDeliverSession,
		vecDeliverGroupKey:    labelDeliverGroupKey,
		vecDeliverVaultKey:    labelDeliverVaultKey,
	}
	for _, c := range deliverVectors(t) {
		if len(c.output) != 1168 {
			t.Fatalf("%s has %d bytes, want 1168", c.def.name, len(c.output))
		}
		priv, err := hpkeKeyPair(c.inputs[0])
		if err != nil {
			t.Fatal(err)
		}
		recipient := c.inputs[3]
		keyNumber := c.inputs[4]
		plaintext := c.inputs[5]
		label := labels[c.def.name]

		ctx := info(label, join(recipient, keyNumber))
		got, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), ctx, c.output)
		if err != nil {
			t.Errorf("%s: open: %v", c.def.name, err)
			continue
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("%s: opened %x, want %x", c.def.name, got, plaintext)
		}

		wrong := info(labelDeliverVaultKey+"x", join(recipient, keyNumber))
		if _, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), wrong, c.output); err == nil {
			t.Errorf("%s: open with a wrong info succeeded", c.def.name)
		}
	}
}

// TestHPKEPublicKeyMatchesStdlib checks that the public key of the generator is
// the public key of the standard library for the same seed.
func TestHPKEPublicKeyMatchesStdlib(t *testing.T) {
	seed := pattern(0x30, seedLength)
	priv, err := hpkeKeyPair(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpkePublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != hpkePublicKeyLen {
		t.Fatalf("public key has %d bytes, want %d", len(pub), hpkePublicKeyLen)
	}
	if !bytes.Equal(pub, priv.PublicKey().Bytes()) {
		t.Error("the public key differs from the standard library")
	}
}

// TestSealDeterministicIsRepeatable checks that the same inputs give the same
// ciphertext, and that a different ephemeral key gives a different one.
func TestSealDeterministicIsRepeatable(t *testing.T) {
	seed := pattern(0x30, seedLength)
	random := pattern(0x40, hpkeKEMRandomLen)
	eph := pattern(0x50, x25519KeyLen)
	info := []byte("info")
	msg := []byte("message")
	a, err := sealDeterministic(seed, random, eph, info, msg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sealDeterministic(seed, random, eph, info, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("the same inputs give different ciphertexts")
	}
	c, err := sealDeterministic(seed, random, pattern(0x51, x25519KeyLen), info, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, c) {
		t.Error("a different ephemeral key gives the same ciphertext")
	}
}

// TestHPKEBadInputs checks the errors of the HPKE functions for short inputs.
func TestHPKEBadInputs(t *testing.T) {
	seed := pattern(0x30, seedLength)
	random := pattern(0x40, hpkeKEMRandomLen)
	eph := pattern(0x50, x25519KeyLen)
	short := pattern(0x30, seedLength-1)
	cases := []struct {
		name string
		run  func() error
	}{
		{"key pair of a short seed", func() error { _, err := hpkeKeyPair(short); return err }},
		{"public key of a short seed", func() error { _, err := hpkePublicKey(short); return err }},
		{"seal with a short seed", func() error {
			_, err := sealDeterministic(short, random, eph, nil, nil)
			return err
		}},
		{"seal with a short KEM random", func() error {
			_, err := sealDeterministic(seed, random[:31], eph, nil, nil)
			return err
		}},
		{"seal with a short ephemeral key", func() error {
			_, err := sealDeterministic(seed, random, eph[:31], nil, nil)
			return err
		}},
	}
	for _, c := range cases {
		if err := c.run(); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}
