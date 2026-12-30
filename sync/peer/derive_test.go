package peer

import (
	"bytes"
	"testing"
)

// pattern returns n bytes start, start+1, ... modulo 256, as the vector generator in doc/vectors does.
func pattern(start byte, n int) []byte {
	b := make([]byte, n)
	v := start
	for i := range b {
		b[i] = v
		v++
	}
	return b
}

// TestLabelled pins the info of a derivation: the prefix, the label, a zero byte and the context (P-42).
func TestLabelled(t *testing.T) {
	if got, want := labelled("key-check", []byte{1, 2}), []byte("krypton/v1/key-check\x00\x01\x02"); !bytes.Equal(got, want) {
		t.Errorf("labelled with context = %q, want %q", got, want)
	}
	if got, want := labelled("x", nil), []byte("krypton/v1/x\x00"); !bytes.Equal(got, want) {
		t.Errorf("labelled without context = %q, want %q", got, want)
	}
}

// TestSessionAndEntryPartMatchVectors checks the session part and the entry part of peer.json against the vectors (criterion 2).
func TestSessionAndEntryPartMatchVectors(t *testing.T) {
	sessionKey := vectorBytes(t, "peer.json", "group-session-part", "group_key")
	gotSession, err := sessionPart(sessionKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "peer.json", "group-session-part", ""); !bytes.Equal(gotSession, want) {
		t.Errorf("sessionPart = %x, want %x", gotSession, want)
	}

	entryKey := vectorBytes(t, "peer.json", "group-entry-part", "group_key")
	gotEntry, err := entryPart(entryKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "peer.json", "group-entry-part", ""); !bytes.Equal(gotEntry, want) {
		t.Errorf("entryPart = %x, want %x", gotEntry, want)
	}
}

// TestKeyCheckMatchesVector checks the key check of groups.json against the vector.
func TestKeyCheckMatchesVector(t *testing.T) {
	part := vectorBytes(t, "groups.json", "key-check", "session_part")
	got, err := keyCheck(part)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "key-check", ""); !bytes.Equal(got, want) {
		t.Errorf("keyCheck = %x, want %x", got, want)
	}
}

// TestProofKeyMatchesVector checks the proof key of a session part against peer.json (Table 5).
func TestProofKeyMatchesVector(t *testing.T) {
	part := vectorBytes(t, "peer.json", "proof-key", "session_part")
	got, err := proofKey(part)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "peer.json", "proof-key", ""); !bytes.Equal(got, want) {
		t.Errorf("proofKey = %x, want %x", got, want)
	}
}

// TestRecoveryPublicKeysMatchVectors checks both public keys of the recovery secret against groups.json (G-06).
func TestRecoveryPublicKeysMatchVectors(t *testing.T) {
	secret := vectorBytes(t, "groups.json", "recovery-signing-public-key", "recovery_secret")
	signing, receiving, err := recoveryPublicKeys(secret)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorBytes(t, "groups.json", "recovery-signing-public-key", ""); !bytes.Equal(signing, want) {
		t.Errorf("recovery signing key has %d bytes that differ from the vector", len(signing))
	}
	if want := vectorBytes(t, "groups.json", "recovery-receiving-public-key", ""); !bytes.Equal(receiving, want) {
		t.Errorf("recovery receiving key has %d bytes that differ from the vector", len(receiving))
	}
}

// TestDeriveRefusesWrongSecretLength refuses every secret that is not 32 bytes, with a text that holds the length only.
func TestDeriveRefusesWrongSecretLength(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		secret := pattern(0x6b, n)
		if _, err := deriveSecret(secret, labelGroupSessionPart, nil); codeOf(err) != CodeInvalidArgument {
			t.Errorf("deriveSecret of %d bytes: error = %v, want %s", n, err, CodeInvalidArgument)
		}
		if _, err := sessionPart(secret); codeOf(err) != CodeInvalidArgument {
			t.Errorf("sessionPart of %d bytes: error = %v, want %s", n, err, CodeInvalidArgument)
		}
		if _, err := proofKey(secret); codeOf(err) != CodeInvalidArgument {
			t.Errorf("proofKey of %d bytes: error = %v, want %s", n, err, CodeInvalidArgument)
		}
		if _, _, err := recoveryPublicKeys(secret); codeOf(err) != CodeInvalidArgument {
			t.Errorf("recoveryPublicKeys of %d bytes: error = %v, want %s", n, err, CodeInvalidArgument)
		}
	}
	_, err := sessionPart(pattern(0x6b, 31))
	if want := "peer: INVALID_ARGUMENT: secret has 31 bytes, want 32"; err == nil || err.Error() != want {
		t.Errorf("Error() = %v, want %q", err, want)
	}
}

// TestSessionPartAndEntryPartDiffer checks that the two parts of one group key are different and 32 bytes long.
func TestSessionPartAndEntryPartDiffer(t *testing.T) {
	groupKey := pattern(0x6b, 32)
	session, err := sessionPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := entryPart(groupKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(session) != 32 || len(entry) != 32 {
		t.Fatalf("lengths %d and %d, want 32 and 32", len(session), len(entry))
	}
	if bytes.Equal(session, entry) {
		t.Error("the session part and the entry part are equal")
	}
}
