package peer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// vectorProof returns the groupProof of one vector of peer.json ("proof-dialler" or
// "proof-listener"): its proof key, key number, exporter and identifiers.
func vectorProof(t *testing.T, vector string) *groupProof {
	t.Helper()
	number := vectorBytes(t, "peer.json", vector, "key_number")
	if len(number) != keyNumberLength {
		t.Fatalf("%s: key_number has %d bytes", vector, len(number))
	}
	return &groupProof{
		key:       vectorBytes(t, "peer.json", vector, "proof_key"),
		keyNumber: binary.BigEndian.Uint32(number),
		exporter:  vectorBytes(t, "peer.json", vector, "exporter"),
		dialler:   deviceIDFrom(t, vectorBytes(t, "peer.json", vector, "dialler_id")),
		listener:  deviceIDFrom(t, vectorBytes(t, "peer.json", vector, "listener_id")),
	}
}

// deviceIDFrom returns the identifier of b, which must have DeviceIDLength bytes.
func deviceIDFrom(t *testing.T, b []byte) DeviceID {
	t.Helper()
	if len(b) != DeviceIDLength {
		t.Fatalf("identifier has %d bytes, want %d", len(b), DeviceIDLength)
	}
	var id DeviceID
	copy(id[:], b)
	return id
}

// checkNoSecret fails the test when the text of err holds the hex of one of the values.
func checkNoSecret(t *testing.T, err error, values ...[]byte) {
	t.Helper()
	if err == nil {
		t.Fatal("no error to check")
	}
	text := err.Error()
	for _, v := range values {
		if h := hex.EncodeToString(v); strings.Contains(text, h) {
			t.Errorf("error text %q holds %s", text, h)
		}
	}
}

// TestProofMatchesVectors checks the MACs of both roles, the PROOF frame and the check against peer.json (criterion 1).
func TestProofMatchesVectors(t *testing.T) {
	dialler := vectorProof(t, "proof-dialler")
	listener := vectorProof(t, "proof-listener")

	if got, want := dialler.mac(labelProofDialler, dialler.keyNumber), vectorBytes(t, "peer.json", "proof-dialler", ""); !bytes.Equal(got, want) {
		t.Errorf("dialler mac = %x, want %x", got, want)
	}
	if got, want := listener.mac(labelProofListener, listener.keyNumber), vectorBytes(t, "peer.json", "proof-listener", ""); !bytes.Equal(got, want) {
		t.Errorf("listener mac = %x, want %x", got, want)
	}

	// message-proof carries the dialler's MAC, so its frame is compared with the frame of this side.
	if mac := vectorBytes(t, "peer.json", "message-proof", "mac"); !bytes.Equal(mac, vectorBytes(t, "peer.json", "proof-dialler", "")) {
		t.Fatal("message-proof does not carry the dialler's MAC")
	}
	if got, want := encodeFrame(frameProof, dialler.payload(labelProofDialler)), vectorBytes(t, "peer.json", "message-proof", ""); !bytes.Equal(got, want) {
		t.Errorf("PROOF frame = %x, want %x", got, want)
	}

	if err := dialler.check(labelProofDialler, dialler.payload(labelProofDialler)); err != nil {
		t.Errorf("check of the dialler's own payload: %v", err)
	}
	if err := dialler.check(labelProofListener, listener.payload(labelProofListener)); err != nil {
		t.Errorf("check of the listener's payload: %v", err)
	}
}

// TestProofCheckRefuses checks that a proof is refused for every change of the values it binds (criteria 2 and 3).
func TestProofCheckRefuses(t *testing.T) {
	sender := vectorProof(t, "proof-listener")
	checker := vectorProof(t, "proof-dialler")
	payload := sender.payload(labelProofListener)

	// with returns a copy of the checker's values with one of them changed.
	with := func(edit func(q *groupProof)) *groupProof {
		q := *checker
		edit(&q)
		return &q
	}
	changed := slices.Clone(payload)
	changed[proofLength-1] ^= 1

	lower := *sender
	lower.keyNumber = sender.keyNumber - 1
	higher := *sender
	higher.keyNumber = sender.keyNumber + 1
	zero := *sender
	zero.keyNumber = 0

	tests := []struct {
		name    string
		checker *groupProof
		label   string
		payload []byte
		want    Code
	}{
		{"another key", with(func(q *groupProof) { q.key = pattern(0x33, 32) }), labelProofListener, payload, CodeWrongGroupKey},
		{"another exporter (replay)", with(func(q *groupProof) { q.exporter = pattern(0x80, 32) }), labelProofListener, payload, CodeWrongGroupKey},
		{"label of the other role", checker, labelProofDialler, payload, CodeWrongGroupKey},
		{"own proof sent back", checker, labelProofListener, checker.payload(labelProofDialler), CodeWrongGroupKey},
		{"swapped identifiers", with(func(q *groupProof) { q.dialler, q.listener = q.listener, q.dialler }), labelProofListener, payload, CodeWrongGroupKey},
		{"changed MAC byte", checker, labelProofListener, changed, CodeWrongGroupKey},
		{"lower key number", checker, labelProofListener, lower.payload(labelProofListener), CodeWrongGroupKey},
		{"higher key number", checker, labelProofListener, higher.payload(labelProofListener), CodeWrongGroupKey},
		{"key number 0", checker, labelProofListener, zero.payload(labelProofListener), CodeMalformedMessage},
		{"empty payload", checker, labelProofListener, []byte{}, CodeMalformedMessage},
		{"35 bytes", checker, labelProofListener, payload[:proofLength-1], CodeMalformedMessage},
		{"37 bytes", checker, labelProofListener, append(slices.Clone(payload), 0), CodeMalformedMessage},
	}
	secrets := [][]byte{
		checker.key,
		checker.exporter,
		sender.key,
		sender.exporter,
		payload[keyNumberLength:],
		checker.mac(labelProofListener, checker.keyNumber),
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.checker.check(tc.label, tc.payload)
			checkCode(t, err, tc.want)
			if err != nil {
				checkNoSecret(t, err, secrets...)
			}
		})
	}
}

// TestSessionProofKey checks the proof key that a session reads from the session part (criterion 5).
func TestSessionProofKey(t *testing.T) {
	ctx := t.Context()
	part := pattern(0x41, sessionPartLength)
	want, err := proofKey(part)
	if err != nil {
		t.Fatal(err)
	}

	store := newMemoryStore()
	id, err := Create(ctx, store, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.StoreSessionPart(ctx, 1, part); err != nil {
		t.Fatal(err)
	}
	got, err := id.sessionProofKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("sessionProofKey = %x, want %x", got, want)
	}
	store.lock()
	got, err = id.sessionProofKey(ctx)
	if err != nil {
		t.Fatalf("sessionProofKey of a locked store: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("sessionProofKey while locked = %x, want %x", got, want)
	}

	// A locked group gives the group key LOCKED, and still gives the proof key of its session part.
	groupStore := newMemoryStore()
	g, err := CreateGroup(ctx, groupStore, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	groupPart := slices.Clone(groupStore.raw(nameOf(KeySessionPart, false, firstKeyNumber)))
	wantGroup, err := proofKey(groupPart)
	if err != nil {
		t.Fatal(err)
	}
	groupStore.lock()
	if _, err := readItem(ctx, groupStore, nameOf(KeyGroup, false, firstKeyNumber), secretLength); codeOf(err) != CodeLocked {
		t.Errorf("reading the group key while locked: error = %v, want %s", err, CodeLocked)
	}
	got, err = g.Identity().sessionProofKey(ctx)
	if err != nil {
		t.Fatalf("sessionProofKey of a locked group: %v", err)
	}
	if !bytes.Equal(got, wantGroup) {
		t.Errorf("sessionProofKey of a locked group = %x, want %x", got, wantGroup)
	}

	// Without a session part, a key number 0 and a nil Identity, the calls fail with their codes.
	missing, err := Create(ctx, newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = missing.sessionProofKey(ctx)
	checkCode(t, err, CodeKeyMissing)

	joining, err := Create(ctx, newMemoryStore(), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = joining.sessionProofKey(ctx)
	checkCode(t, err, CodeInvalidArgument)

	var nilID *Identity
	_, err = nilID.sessionProofKey(ctx)
	checkCode(t, err, CodeInvalidArgument)
	_, err = (&Identity{}).sessionProofKey(ctx)
	checkCode(t, err, CodeInvalidArgument)
}

// TestProofMatchesSpec checks that PEER_SPEC.md names the exporter, the labels and the proof key, and the length of a PROOF.
func TestProofMatchesSpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "PEER_SPEC.md")) // #nosec G304 -- fixed path of a committed document
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, s := range []string{exporterLabel, labelProofDialler, labelProofListener, "`proof-key`", "exactly 36 bytes"} {
		if !strings.Contains(text, s) {
			t.Errorf("PEER_SPEC.md does not contain %q", s)
		}
	}
	if proofLength != 36 {
		t.Errorf("proofLength = %d, want 36", proofLength)
	}
	if exporterLength != 32 {
		t.Errorf("exporterLength = %d, want 32", exporterLength)
	}
}
