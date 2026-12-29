package main

import (
	"bytes"
	"testing"
)

func TestInfoBytes(t *testing.T) {
	got := infoBytes("proof-key", []byte{0xaa})
	want := append([]byte("krypton/v1/proof-key"), 0x00, 0xaa)
	if !bytes.Equal(got, want) {
		t.Errorf("infoBytes = %x, want %x", got, want)
	}
	if got := infoBytes("x", nil); got[len(got)-1] != 0x00 {
		t.Error("empty context does not end with 0x00")
	}
}

func TestDeriveLengthAndDomainSeparation(t *testing.T) {
	secret := make([]byte, 32)
	a, err := derive(secret, "label-a", nil)
	if err != nil || len(a) != 32 {
		t.Fatalf("derive: len %d, err %v", len(a), err)
	}
	b, err := derive(secret, "label-b", nil)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("two labels gave the same key")
	}
	c, _ := derive(secret, "label-a", []byte{1})
	if bytes.Equal(a, c) {
		t.Error("two contexts gave the same key")
	}
}

func TestMLDSAKeyRejectsWrongSeedLength(t *testing.T) {
	if _, err := mldsaPublicKey(make([]byte, 31)); err == nil {
		t.Error("31-byte seed accepted")
	}
	if _, err := mldsaSign(make([]byte, 33), []byte("m")); err == nil {
		t.Error("33-byte seed accepted for signing")
	}
}

func TestMLDSAPublicKeySize(t *testing.T) {
	pk, err := mldsaPublicKey(make([]byte, 32))
	if err != nil || len(pk) != 1952 {
		t.Fatalf("public key: %d bytes, err %v", len(pk), err)
	}
}

func TestReceivingPublicKeyRejectsWrongSeedLength(t *testing.T) {
	if _, _, _, err := receivingPublicKey(make([]byte, 16)); err == nil {
		t.Error("16-byte receiving seed accepted")
	}
}

func TestReceivingPublicKeySize(t *testing.T) {
	pk, pkM, pkX, err := receivingPublicKey(make([]byte, 32))
	if err != nil {
		t.Fatalf("receivingPublicKey: %v", err)
	}
	if len(pk) != 1216 || len(pkM) != 1184 || len(pkX) != 32 {
		t.Errorf("sizes %d %d %d", len(pk), len(pkM), len(pkX))
	}
}

func TestHPKESealRejectsWrongInputs(t *testing.T) {
	ok := hpkeSealInputs{
		receivingSeed: make([]byte, 32),
		mlkemRandom:   make([]byte, 32),
		ephemeral:     make([]byte, 32),
		recipientID:   make([]byte, 32),
		keyNumber:     make([]byte, 4),
		plaintext:     make([]byte, 32),
	}
	if out, err := hpkeSeal("deliver-session-part", ok); err != nil || len(out) != 1168 {
		t.Fatalf("valid seal: %d bytes, err %v", len(out), err)
	}
	short := ok
	short.plaintext = make([]byte, 31)
	if _, err := hpkeSeal("deliver-session-part", short); err == nil {
		t.Error("31-byte plaintext accepted")
	}
	badSeed := ok
	badSeed.receivingSeed = make([]byte, 5)
	if _, err := hpkeSeal("deliver-session-part", badSeed); err == nil {
		t.Error("short receiving seed accepted")
	}
}

func TestHPKESealDependsOnLabelAndKeyNumber(t *testing.T) {
	in := hpkeSealInputs{
		receivingSeed: bytes.Repeat([]byte{7}, 32),
		mlkemRandom:   bytes.Repeat([]byte{8}, 32),
		ephemeral:     bytes.Repeat([]byte{9}, 32),
		recipientID:   bytes.Repeat([]byte{10}, 32),
		keyNumber:     []byte{0, 0, 0, 1},
		plaintext:     bytes.Repeat([]byte{11}, 32),
	}
	a, err := hpkeSeal("deliver-session-part", in)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	b, _ := hpkeSeal("deliver-group-key", in)
	if bytes.Equal(a, b) {
		t.Error("two labels gave the same sealed bytes")
	}
	in.keyNumber = []byte{0, 0, 0, 2}
	c, _ := hpkeSeal("deliver-session-part", in)
	if bytes.Equal(a, c) {
		t.Error("two key numbers gave the same sealed bytes")
	}
}

func TestLabeledExtractAndExpand(t *testing.T) {
	suite := []byte("HPKE")
	prk, err := labeledExtract(suite, nil, "secret", nil)
	if err != nil || len(prk) != 32 {
		t.Fatalf("extract: %d bytes, err %v", len(prk), err)
	}
	out, err := labeledExpand(suite, prk, "key", nil, 12)
	if err != nil || len(out) != 12 {
		t.Fatalf("expand: %d bytes, err %v", len(out), err)
	}
	if _, err := labeledExpand(suite, prk, "key", nil, 255*32+1); err == nil {
		t.Error("expand above the HKDF limit accepted")
	}
}
