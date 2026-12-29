package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestJoinCodeLengthAndChecksum(t *testing.T) {
	code, err := joinCode([]byte{0, 10}, make([]byte, 16))
	if err != nil || len(code) != 21 || code[0] != 1 {
		t.Fatalf("join code: %x, err %v", code, err)
	}
	text, err := base58Text(code)
	if err != nil || len(text) != 28 {
		t.Fatalf("text %q, err %v", text, err)
	}
}

func TestBase58TextPadsZeroNumber(t *testing.T) {
	text, err := base58Text(make([]byte, 21))
	if err != nil {
		t.Fatalf("base58Text: %v", err)
	}
	if text != strings.Repeat("1", 28) {
		t.Errorf("zero code text = %q", text)
	}
}

// TestBase58TextLimit checks N-08: 28 characters hold every code with a version
// byte from 1 to 15, and a larger number does not fit, so it is an error.
func TestBase58TextLimit(t *testing.T) {
	fits := append([]byte{0x0f}, bytes.Repeat([]byte{0xff}, 20)...)
	if _, err := base58Text(fits); err != nil {
		t.Errorf("version 15 code refused: %v", err)
	}
	if _, err := base58Text(bytes.Repeat([]byte{0xff}, 21)); err == nil {
		t.Error("a number of 29 characters was accepted")
	}
}

func TestBase58TextAlphabet(t *testing.T) {
	code := append([]byte{0x0f}, bytes.Repeat([]byte{0xff}, 20)...)
	text, err := base58Text(code)
	if err != nil {
		t.Fatalf("base58Text: %v", err)
	}
	for _, c := range text {
		if !strings.ContainsRune(base58Alphabet, c) {
			t.Errorf("character %q is not in the alphabet", c)
		}
	}
	for _, bad := range "0OIl" {
		if strings.ContainsRune(base58Alphabet, bad) {
			t.Errorf("alphabet contains %q", bad)
		}
	}
}

func TestX25519PublicRejectsShortKey(t *testing.T) {
	if _, err := x25519Public(make([]byte, 31)); err == nil {
		t.Error("31-byte private key accepted")
	}
}

func TestTunnelAddressPrefix(t *testing.T) {
	addr, err := tunnelAddress(make([]byte, 32), make([]byte, 32))
	if err != nil || len(addr) != 16 {
		t.Fatalf("tunnel: %d bytes, err %v", len(addr), err)
	}
	if !bytes.Equal(addr[:6], []byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}) {
		t.Errorf("prefix %x", addr[:6])
	}
}

func TestDeviceRecordAddressRules(t *testing.T) {
	base := inputs{
		"device_id":     make([]byte, 32),
		"key_number":    make([]byte, 4),
		"sequence":      make([]byte, 8),
		"network_key":   make([]byte, 32),
		"discovery_key": make([]byte, 32),
		"relay_regions": make([]byte, 6),
	}
	withAddresses := func(n int) inputs {
		in := inputs{}
		for k, v := range base {
			in[k] = v
		}
		in["addresses"] = make([]byte, 18*n)
		return in
	}
	if _, err := deviceRecordFromInputs(withAddresses(0)); err != nil {
		t.Errorf("zero addresses refused: %v", err)
	}
	if _, err := deviceRecordFromInputs(withAddresses(16)); err != nil {
		t.Errorf("16 addresses refused: %v", err)
	}
	if _, err := deviceRecordFromInputs(withAddresses(17)); err == nil {
		t.Error("17 addresses accepted")
	}
	bad := withAddresses(1)
	bad["addresses"] = make([]byte, 17)
	if _, err := deviceRecordFromInputs(bad); err == nil {
		t.Error("address bytes that are not a multiple of 18 accepted")
	}
	missing := withAddresses(1)
	delete(missing, "sequence")
	if _, err := deviceRecordFromInputs(missing); err == nil {
		t.Error("record without sequence accepted")
	}
}

func TestExchangeMessageRules(t *testing.T) {
	key := make([]byte, 32)
	nonce := bytes.Repeat(key[:1], 12)
	if _, err := exchangeMessage(key[:31], nonce, 1, []byte{1}); err == nil {
		t.Error("31-byte key accepted")
	}
	if _, err := exchangeMessage(key, nonce[:11], 1, []byte{1}); err == nil {
		t.Error("11-byte nonce accepted")
	}
	if _, err := exchangeMessage(key, nonce, 1, nil); err == nil {
		t.Error("empty payload accepted")
	}
	if _, err := exchangeMessage(key, nonce, 1, make([]byte, 65537)); err == nil {
		t.Error("65,537-byte payload accepted")
	}
	out, err := exchangeMessage(key, nonce, 0x05, make([]byte, 33))
	if err != nil || len(out) != 63 || out[0] != 1 || out[1] != 0x05 {
		t.Errorf("removal message: %d bytes, err %v", len(out), err)
	}
}

func TestIntroductionPayloadLengthPrefix(t *testing.T) {
	in := inputs{
		"key":       make([]byte, 32),
		"nonce":     make([]byte, 12),
		"record":    make([]byte, 168),
		"signature": make([]byte, 3309),
	}
	out, err := introductionVector(0x04, false)(in)
	if err != nil || len(out) != 3509 {
		t.Fatalf("answer: %d bytes, err %v", len(out), err)
	}
	if _, err := introductionVector(0x03, true)(in); err == nil {
		t.Error("introduction without addition accepted")
	}
}

func TestRelayOrderGroupFirstThenRank(t *testing.T) {
	session := make([]byte, 32)
	list := []byte{0, 1, 0, 2, 0, 4}
	got, err := relayOrder(session, []byte{0, 4}, list)
	if err != nil {
		t.Fatalf("relayOrder: %v", err)
	}
	if len(got) < 2 || got[0] != 0 || got[1] != 4 {
		t.Errorf("group region 4 is not first: %x", got)
	}
	if bytes.Contains(got, []byte{0, 0}) {
		t.Errorf("region 0 appears in the order: %x", got)
	}
	if _, err := relayOrder(session, []byte{0}, list); err == nil {
		t.Error("odd group list accepted")
	}
	if _, err := relayOrder(session, nil, []byte{0}); err == nil {
		t.Error("odd region list accepted")
	}
}

func TestRelayWaitValues(t *testing.T) {
	cases := []struct {
		n    uint32
		r    uint16
		want uint64
	}{
		{1, 0, 1000},
		{2, 0, 2000},
		{9, 0x8000, 281600},
		{10, 0, 300000},
		{16, 0, 300000},
		{17, 0xffff, 300000 + 300000*65535/327680},
	}
	for _, c := range cases {
		got, err := relayWait(c.n, c.r)
		if err != nil || got != c.want {
			t.Errorf("relayWait(%d, %d) = %d, %v; want %d", c.n, c.r, got, err, c.want)
		}
	}
	if _, err := relayWait(0, 0); err == nil {
		t.Error("refusal count 0 accepted")
	}
}

func TestNetworkCalculatorsRejectMissingInputs(t *testing.T) {
	for _, name := range networkNames {
		f := networkCalculator(name)
		if f == nil {
			t.Errorf("%s has no calculator", name)
			continue
		}
		if _, err := f(inputs{}); err == nil {
			t.Errorf("%s accepted empty inputs", name)
		}
	}
	if networkCalculator("no-such-vector") != nil {
		t.Error("unknown name has a calculator")
	}
}
