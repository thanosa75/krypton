package peer

// Tests of joinmessage.go against the opening, commitment and sealed-keys vectors of doc/vectors/groups.json,
// and of the refusals of J-1 to J-4 (the rules are in the header comment of joinmessage.go).
//
// Inputs: the vectors join-opening-newcomer, join-opening-inviter, join-commit-newcomer, join-commit-inviter,
// join-sealed-keys and the key-message vectors that join-sealed-keys refers to.
// Outputs: test results only.
// Calls: joinmessage.go, JoinCode.deliveryKeys (joincode.go), and the helpers of joincode_test.go and decode_test.go.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// joinMessageInput returns the bytes of a named input of a vector. An input that refers to another
// vector takes the output of that vector.
func joinMessageInput(t *testing.T, vectors map[string]joinTestVector, v joinTestVector, name string) []byte {
	t.Helper()
	for _, in := range v.Inputs {
		if in.Name != name {
			continue
		}
		if in.Vector == "" {
			return joinTestInputHex(t, v, name)
		}
		ref, ok := vectors[in.Vector]
		if !ok {
			t.Fatalf("vector %s refers to %s, which is not in groups.json", v.Name, in.Vector)
		}
		b, err := hex.DecodeString(ref.Output)
		if err != nil {
			t.Fatalf("vector %s: %v", ref.Name, err)
		}
		return b
	}
	t.Fatalf("vector %s has no input %s", v.Name, name)
	return nil
}

// joinMessageOpening builds the opening of an opening vector from its inputs.
func joinMessageOpening(t *testing.T, vectors map[string]joinTestVector, v joinTestVector) joinOpening {
	t.Helper()
	o := joinOpening{
		name:          string(joinMessageInput(t, vectors, v, "name")),
		transport:     joinMessageInput(t, vectors, v, "transport_public_key"),
		recordSigning: joinMessageInput(t, vectors, v, "record_signing_public_key"),
		receiving1:    joinMessageInput(t, vectors, v, "receiving_public_key_1"),
		receiving2:    joinMessageInput(t, vectors, v, "receiving_public_key_2"),
	}
	copy(o.nonce[:], joinMessageInput(t, vectors, v, "nonce"))
	return o
}

// TestJoinOpeningVectors encodes the opening vectors and parses their output (J-1).
func TestJoinOpeningVectors(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	for _, name := range []string{"join-opening-newcomer", "join-opening-inviter"} {
		t.Run(name, func(t *testing.T) {
			v := vectors[name]
			want := mustJoinTestHex(v.Output)
			o := joinMessageOpening(t, vectors, v)
			got, err := o.encode()
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encoded opening differs from the vector")
			}
			back, err := parseJoinOpening(want)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if back.name != o.name || back.nonce != o.nonce || !bytes.Equal(back.receiving2, o.receiving2) {
				t.Fatal("parsed opening differs from its inputs")
			}
			if !bytes.Equal(back.transport, o.transport) || !bytes.Equal(back.recordSigning, o.recordSigning) || !bytes.Equal(back.receiving1, o.receiving1) {
				t.Fatal("parsed keys differ from the inputs")
			}
		})
	}
}

// TestJoinOpeningRefusals checks the lengths and the name of an opening (J-1).
func TestJoinOpeningRefusals(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	valid := mustJoinTestHex(vectors["join-opening-newcomer"].Output)
	withByte := func(at int, v byte) []byte {
		out := slices.Clone(valid)
		out[at] = v
		return out
	}
	nonceLen := identifierLength
	cases := []struct {
		name string
		b    []byte
		want Code
	}{
		{"one byte short", valid[:len(valid)-1], MalformedObject},
		{"fixed part short", valid[:joinOpeningFixedLength-1], MalformedObject},
		{"one byte long", append(slices.Clone(valid), 0), MalformedObject},
		{"name length one more", withByte(nonceLen+1, 7), MalformedObject},
		{"name length one less", withByte(nonceLen+1, 5), MalformedObject},
		{"name longer than the limit", append(slices.Concat(valid[:nonceLen], []byte{0, 101}), make([]byte, joinOpeningFixedLength-nonceLen-2+101)...), MalformedObject},
		{"name not UTF-8", withByte(nonceLen+2, 0xff), MalformedObject},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseJoinOpening(c.b)
			wantRefusal(t, err, c.want)
		})
	}
}

// TestJoinOpeningNameLimit checks that a name of 100 bytes is accepted and one of 101 is refused (J-1).
func TestJoinOpeningNameLimit(t *testing.T) {
	t.Parallel()
	o := joinOpening{
		transport:     make([]byte, signingPublicKeyLength),
		recordSigning: make([]byte, signingPublicKeyLength),
		receiving1:    make([]byte, receivingPublicKeyLength),
		receiving2:    make([]byte, receivingPublicKeyLength),
	}
	o.name = strings.Repeat("n", maxDeviceName)
	if _, err := o.encode(); err != nil {
		t.Fatalf("a name of %d bytes is refused: %v", maxDeviceName, err)
	}
	o.name = strings.Repeat("n", maxDeviceName+1)
	if _, err := o.encode(); err == nil {
		t.Fatal("a name longer than the limit is encoded")
	}
	o.name = ""
	o.transport = o.transport[:1]
	if _, err := o.encode(); err == nil {
		t.Fatal("a transport key of 1 byte is encoded")
	}
}

// TestJoinCommitmentVectors checks the commitments of both roles against their vectors (J-2).
func TestJoinCommitmentVectors(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	cases := []struct {
		vector string
		label  string
	}{
		{"join-commit-newcomer", labelJoinCommitNewcomer},
		{"join-commit-inviter", labelJoinCommitInviter},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			v := vectors[c.vector]
			exporter := [identifierLength]byte(joinMessageInput(t, vectors, v, "exporter"))
			opening := joinMessageInput(t, vectors, v, "opening")
			got := joinCommitment(c.label, exporter, opening)
			if !bytes.Equal(got[:], mustJoinTestHex(v.Output)) {
				t.Fatalf("commitment is %x, want %s", got, v.Output)
			}
			other := joinCommitment(labelJoinCommitInviter, exporter, opening)
			if c.label == labelJoinCommitNewcomer && bytes.Equal(got[:], other[:]) {
				t.Fatal("the commitment does not depend on the role label")
			}
		})
	}
}

// TestJoinDecisionValues checks JOIN_DECISION by its sender (J-3).
func TestJoinDecisionValues(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		payload      []byte
		fromNewcomer bool
		want         Code
		ok           bool
	}{
		{"inviter approves", []byte{1}, false, "", true},
		{"inviter numbers differ", []byte{2}, false, "", true},
		{"inviter rejects", []byte{3}, false, "", true},
		{"inviter ends the invitation", []byte{4}, false, "", true},
		{"newcomer numbers differ", []byte{2}, true, "", true},
		{"newcomer rejects", []byte{3}, true, "", true},
		{"newcomer approves", []byte{1}, true, CodeMalformedMessage, false},
		{"newcomer ends the invitation", []byte{4}, true, CodeMalformedMessage, false},
		{"value 0", []byte{0}, false, CodeMalformedMessage, false},
		{"value 5", []byte{5}, false, CodeMalformedMessage, false},
		{"empty", nil, false, CodeMalformedMessage, false},
		{"two bytes", []byte{1, 1}, false, CodeMalformedMessage, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseJoinDecision(c.payload, c.fromNewcomer)
			if c.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if uint8(got) != c.payload[0] {
					t.Fatalf("decision is %d, want %d", got, c.payload[0])
				}
				return
			}
			wantRefusal(t, err, c.want)
		})
	}
}

// joinKeysFixture returns the code, the exporter, the vector of the sealed keys and its key messages.
func joinKeysFixture(t *testing.T) (JoinCode, [identifierLength]byte, joinTestVector, [][]byte) {
	t.Helper()
	vectors := joinTestReadVectors(t, false)
	v := vectors["join-sealed-keys"]
	code := joinTestCode(t, 0, joinMessageInput(t, vectors, v, "code_secret"))
	exporter := [identifierLength]byte(joinMessageInput(t, vectors, v, "exporter"))
	messages := [][]byte{
		joinMessageInput(t, vectors, v, "key_message_session_part"),
		joinMessageInput(t, vectors, v, "key_message_group_key"),
		joinMessageInput(t, vectors, v, "key_message_vault_key"),
	}
	return code, exporter, v, messages
}

// TestJoinKeysVector seals the three key messages of the vector and compares the bytes with the vector.
// AES-GCM with a fixed key and nonce is deterministic (G-54, J-4).
func TestJoinKeysVector(t *testing.T) {
	t.Parallel()
	code, exporter, v, messages := joinKeysFixture(t)
	sealed, err := sealJoinKeys(code, exporter, messages)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.Equal(sealed, mustJoinTestHex(v.Output)) {
		t.Fatal("sealed keys differ from the vector")
	}
	opened, err := openJoinKeys(code, exporter, sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if len(opened) != len(messages) {
		t.Fatalf("opened %d messages, want %d", len(opened), len(messages))
	}
	for i := range messages {
		if !bytes.Equal(opened[i], messages[i]) {
			t.Fatalf("message %d differs after opening", i)
		}
	}
}

// sealRawJoinKeys seals a plaintext as it is, for tests of the refusals of openJoinKeys (J-4).
func sealRawJoinKeys(t *testing.T, code JoinCode, exporter [identifierLength]byte, plain []byte) []byte {
	t.Helper()
	key, nonce, err := code.deliveryKeys(exporter)
	if err != nil {
		t.Fatalf("deliveryKeys: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(nil, nonce, plain, nil)
}

// TestJoinKeysRefusals checks sealJoinKeys and openJoinKeys against bad counts, lengths, tampering,
// another session and limits (J-4).
func TestJoinKeysRefusals(t *testing.T) {
	t.Parallel()
	code, exporter, _, messages := joinKeysFixture(t)
	message := messages[1]
	sealed, err := sealJoinKeys(code, exporter, messages)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	t.Run("seal with no message", func(t *testing.T) {
		if _, err := sealJoinKeys(code, exporter, nil); err == nil {
			t.Fatal("sealed zero messages")
		}
	})
	t.Run("seal with too many messages", func(t *testing.T) {
		_, err := sealJoinKeys(code, exporter, make([][]byte, 1<<16))
		wantRefusal(t, err, CodeInvalidArgument)
	})
	t.Run("seal a message of the wrong length", func(t *testing.T) {
		if _, err := sealJoinKeys(code, exporter, [][]byte{message[:keyMessageSigned-1]}); err == nil {
			t.Fatal("sealed a short message")
		}
	})
	t.Run("seal over the byte limit", func(t *testing.T) {
		msgs := make([][]byte, 227)
		for i := range msgs {
			msgs[i] = message
		}
		_, err := sealJoinKeys(code, exporter, msgs)
		wantRefusal(t, err, LimitExceeded)
	})
	t.Run("seal with a zero code", func(t *testing.T) {
		_, err := sealJoinKeys(JoinCode{}, exporter, messages)
		wantRefusal(t, err, JoinCodeMalformed)
	})
	t.Run("open with a changed byte", func(t *testing.T) {
		bad := slices.Clone(sealed)
		bad[len(bad)/2] ^= 0x01
		_, err := openJoinKeys(code, exporter, bad)
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open in another session", func(t *testing.T) {
		other := exporter
		other[0] ^= 0x01
		_, err := openJoinKeys(code, other, sealed)
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open with another code", func(t *testing.T) {
		secret := make([]byte, joinSecretLength)
		other := joinTestCode(t, 0, secret)
		_, err := openJoinKeys(other, exporter, sealed)
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open over the byte limit", func(t *testing.T) {
		_, err := openJoinKeys(code, exporter, make([]byte, joinPackageMaxLength+1))
		wantRefusal(t, err, LimitExceeded)
	})
	t.Run("open a count of zero", func(t *testing.T) {
		_, err := openJoinKeys(code, exporter, sealRawJoinKeys(t, code, exporter, []byte{0, 0}))
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open a count larger than the messages", func(t *testing.T) {
		plain := slices.Concat([]byte{0, 2}, message)
		_, err := openJoinKeys(code, exporter, sealRawJoinKeys(t, code, exporter, plain))
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open fewer bytes than the count", func(t *testing.T) {
		_, err := openJoinKeys(code, exporter, sealRawJoinKeys(t, code, exporter, []byte{0}))
		wantRefusal(t, err, MalformedObject)
	})
	t.Run("open returns copies", func(t *testing.T) {
		opened, err := openJoinKeys(code, exporter, sealed)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		opened[0][0] ^= 0xff
		again, err := openJoinKeys(code, exporter, sealed)
		if err != nil {
			t.Fatalf("open again: %v", err)
		}
		if bytes.Equal(again[0], opened[0]) {
			t.Fatal("a change to an opened message changed the next result")
		}
	})
}
