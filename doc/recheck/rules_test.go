package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// Seeds of the test keys.
var (
	groupSeed    = bytes.Repeat([]byte{1}, 32)
	recoverySeed = bytes.Repeat([]byte{2}, 32)
	nextSeed     = bytes.Repeat([]byte{3}, 32)
	nextKitSeed  = bytes.Repeat([]byte{4}, 32)
)

func publicOf(t *testing.T, seed []byte) []byte {
	t.Helper()
	pk, err := mldsaPublicKey(seed)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return pk
}

func signed(t *testing.T, seed []byte, label string, body []byte) []byte {
	t.Helper()
	sig, err := mldsaSign(seed, infoBytes(label, body))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return append(bytes.Clone(body), sig...)
}

func testDevice(person byte) device {
	transport := bytes.Repeat([]byte{person}, publicKeySize)
	id := sha256.Sum256(transport)
	return device{
		id: id[:], person: bytes.Repeat([]byte{person}, 16), name: []byte("laptop"),
		transport: transport, record: make([]byte, publicKeySize),
		receiving1: make([]byte, receivingKeySize), receiving2: make([]byte, receivingKeySize),
	}
}

func createLink(t *testing.T, lastKey uint32) link {
	t.Helper()
	return link{
		kind: kindCreate, group: make([]byte, 32), previous: make([]byte, 32), serial: 1, lastKey: lastKey,
		admin: testDevice(9).id, signingKey: publicOf(t, groupSeed), recoveryKey: publicOf(t, recoverySeed),
		recoveryBox: make([]byte, receivingKeySize),
	}
}

func testChain(t *testing.T) []link {
	t.Helper()
	chain, err := addLink(nil, signed(t, groupSeed, "sign-link", createLink(t, 0).encode()), 2)
	if err != nil {
		t.Fatalf("create link: %v", err)
	}
	return chain
}

// testBase is a version 2 base with one device, under the last link of chain.
func testBase(chain []link) base {
	d := testDevice(9)
	return base{
		spec: 2, group: chain[0].digest, linkDigest: chain[len(chain)-1].digest, version: 1, keyNumber: 1,
		keyCheck: make([]byte, 32), name: []byte("family"),
		people: []person{{id: d.person, name: []byte("Ann")}}, devices: []device{d},
	}
}

func TestRelayListAddress(t *testing.T) {
	long := "https://" + strings.Repeat("a", maxName-len("https://"))
	cases := []struct {
		name, address string
		want          error
	}{
		{"empty", "", nil},
		{"valid", "https://example.org/relays", nil},
		{"wrong scheme", "http://example.org/relays", malformedObject},
		{"200 bytes", long, nil},
		{"201 bytes", long + "a", limitExceeded},
	}
	for _, c := range cases {
		b := testBase(testChain(t))
		b.relayList = []byte(c.address)
		if _, err := parseBase(b.encode(), 2); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestTruncatedAndLongerBodiesAreRefused(t *testing.T) {
	chain := testChain(t)
	b := testBase(chain).encode()
	l := chain[0].encode()
	for _, body := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 0)} {
		if _, err := parseBase(body, 2); !errors.Is(err, malformedObject) {
			t.Errorf("base of %d bytes: err = %v", len(body), err)
		}
	}
	for _, body := range [][]byte{l[:len(l)-1], append(bytes.Clone(l), 0)} {
		if _, err := parseLink(body); !errors.Is(err, malformedObject) {
			t.Errorf("link of %d bytes: err = %v", len(body), err)
		}
	}
	short := []byte{1, 0}
	if _, err := parseAddition(short); !errors.Is(err, malformedObject) {
		t.Errorf("addition: err = %v", err)
	}
	if _, err := parseUpdate(short); !errors.Is(err, malformedObject) {
		t.Errorf("update: err = %v", err)
	}
	if _, err := parseConfirmation(short); !errors.Is(err, malformedObject) {
		t.Errorf("confirmation: err = %v", err)
	}
	if _, err := parseKeyMessage(short); !errors.Is(err, malformedObject) {
		t.Errorf("key message: err = %v", err)
	}
	if err := checkRemovalPayload(chain, nil, short, 2); !errors.Is(err, malformedObject) {
		t.Errorf("removal payload: err = %v", err)
	}
}

func TestBaseKeyNumberCeiling(t *testing.T) {
	chain := testChain(t)
	limit := uint32(1 << 31)
	cases := []struct {
		name       string
		key, vault uint32
		want       error
	}{
		{"group key at the ceiling", limit, 1, nil},
		{"group key above", limit + 1, 1, limitExceeded},
		{"vault key at the ceiling", 1, limit, nil},
		{"vault key above", 1, limit + 1, limitExceeded},
	}
	for _, c := range cases {
		b := testBase(chain)
		b.keyNumber = c.key
		b.vaults = []vault{{id: make([]byte, 16), number: c.vault}}
		_, err := checkBase(chain, signed(t, groupSeed, "sign-base", b.encode()), 2)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestLinkKeyNumberCeiling(t *testing.T) {
	chain := testChain(t)
	for _, over := range []uint32{0, 1} {
		var want error
		if over == 1 {
			want = limitExceeded
		}
		next := chain[0]
		next.group, next.previous, next.serial = chain[0].digest, chain[0].digest, 2
		next.lastKey = 1<<31 + over
		next.admin, next.signingKey = testDevice(8).id, publicOf(t, nextSeed)

		handover := next
		handover.kind = kindHandover
		_, err := addLink(chain, signed(t, groupSeed, "sign-link", handover.encode()), 2)
		if !errors.Is(err, want) {
			t.Errorf("handover, %d above: err = %v, want %v", over, err, want)
		}

		recovery := next
		recovery.kind, recovery.recovery = kindRecovery, 1
		recovery.recoveryKey = publicOf(t, nextKitSeed)
		recovery.recoveryBox = bytes.Repeat([]byte{5}, receivingKeySize)
		_, err = addLink(chain, signed(t, recoverySeed, "sign-link", recovery.encode()), 2)
		if !errors.Is(err, want) {
			t.Errorf("recovery, %d above: err = %v, want %v", over, err, want)
		}
	}
}

func TestCreateLinkRules(t *testing.T) {
	for _, last := range []uint32{1, 1 << 31, 1<<31 + 1} {
		bad := createLink(t, last)
		if _, err := addLink(nil, signed(t, groupSeed, "sign-link", bad.encode()), 2); !errors.Is(err, malformedObject) {
			t.Errorf("create link with last key number %d: err = %v, want MALFORMED_OBJECT", last, err)
		}
	}
	if _, err := addLink(nil, signed(t, groupSeed, "sign-link", createLink(t, 0).encode()), 1); err != nil {
		t.Errorf("create link with last key number 0 under version 1: %v", err)
	}
	second := signed(t, groupSeed, "sign-link", createLink(t, 0).encode())
	if _, err := addLink(testChain(t), second, 2); !errors.Is(err, brokenChain) {
		t.Errorf("second create link: err = %v", err)
	}
}

func TestInvitationLimits(t *testing.T) {
	if err := checkInvitation(1000, 1000+invitationLifeMS-1, maxFailedProofs-1, 0, 0); err != nil {
		t.Errorf("inside the limits: %v", err)
	}
	if err := checkInvitation(1000, 1000+invitationLifeMS, 0, 0, 0); !errors.Is(err, invitationExpired) {
		t.Errorf("after ten minutes: %v", err)
	}
	if err := checkInvitation(1000, 1000, maxFailedProofs, 0, 0); !errors.Is(err, tooManyAttempts) {
		t.Errorf("five failures: %v", err)
	}
}

func TestFrameCheckOrder(t *testing.T) {
	cases := []struct {
		name  string
		frame []byte
		want  error
	}{
		{"complete", []byte{1, 0x13, 0, 0, 0, 0}, nil},
		{"length in the header over the limit", []byte{1, 0x13, 0, 0, 0, 1}, messageTooLong},
		{"payload missing", []byte{1, 0x23, 0, 0, 0, 1}, messageOutOfOrder},
		{"short header", []byte{1}, malformedMessage},
	}
	for _, c := range cases {
		if err := checkFrame([]byte{0x13}, c.frame); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestLongerChainWins(t *testing.T) {
	chain := testChain(t)
	next := chain[0]
	next.kind, next.digest = kindHandover, []byte{1}
	longer := append([]link{chain[0]}, next)
	if !wins(longer, chain) || wins(chain, longer) {
		t.Error("the longer chain does not win")
	}
}
