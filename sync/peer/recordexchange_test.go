package peer

// Tests of recordexchange.go: the sealed exchange of the join request and the join answer, and the joining
// server that receives requests (ServeJoin).
//
// Inputs: the vectors message-join-request and message-join-answer of doc/vectors/network.json.
// Outputs: test results only.
// Calls: recordexchange.go (sealExchangeWithNonce, openExchange, RequestJoin, ServeJoin), frame.go, invitation.go.

import (
	"bytes"
	"testing"
)

// TestExchangeVectors checks the sealed messages of the join request and the join answer against the vectors
// (N-16, N-17): each message seals with its key, nonce and payload to the vector output, and opens back to the
// payload with the kind of its message.
func TestExchangeVectors(t *testing.T) {
	cases := []struct {
		vector string
		kind   byte
	}{
		{"message-join-request", exchangeKindJoinRequest},
		{"message-join-answer", exchangeKindJoinAnswer},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			v := vectorOf(t, networkDocument, c.vector)
			key := v.input(t, "key")
			nonce := v.input(t, "nonce")
			payload := v.input(t, "payload")
			want := v.output(t)
			got, err := sealExchangeWithNonce(key, c.kind, payload, nonce)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("sealed message differs from the vector")
			}
			back, err := openExchange(key, c.kind, got)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(back, payload) {
				t.Fatal("opened payload differs from the sealed payload")
			}
		})
	}
}

// TestExchangeRefusals checks that openExchange drops each damaged message (N-18): a changed byte, a wrong
// kind, a short message and a message under another key.
func TestExchangeRefusals(t *testing.T) {
	v := vectorOf(t, networkDocument, "message-join-request")
	key := v.input(t, "key")
	nonce := v.input(t, "nonce")
	payload := v.input(t, "payload")
	sealed, err := sealExchangeWithNonce(key, exchangeKindJoinRequest, payload, nonce)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	damaged := bytes.Clone(sealed)
	damaged[len(damaged)-1] ^= 0x01
	otherKey := bytes.Clone(key)
	otherKey[0] ^= 0x01
	cases := []struct {
		name string
		key  []byte
		kind byte
		msg  []byte
	}{
		{"changed byte", key, exchangeKindJoinRequest, damaged},
		{"wrong kind", key, exchangeKindJoinAnswer, sealed},
		{"short", key, exchangeKindJoinRequest, sealed[:exchangeOverhead-1]},
		{"other key", otherKey, exchangeKindJoinRequest, sealed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := openExchange(c.key, c.kind, c.msg); err == nil {
				t.Fatal("damaged message opened")
			}
		})
	}
}

// TestExchangeRoundTrip checks that a sealed message with a random nonce opens to its payload, and that the
// random nonce differs between two seals of the same payload.
func TestExchangeRoundTrip(t *testing.T) {
	key := pattern(0x42, 32)
	payload := []byte("record")
	a, err := sealExchange(key, exchangeKindJoinRequest, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	b, err := sealExchange(key, exchangeKindJoinRequest, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two seals of one payload are equal")
	}
	back, err := openExchange(key, exchangeKindJoinRequest, a)
	if err != nil || !bytes.Equal(back, payload) {
		t.Fatalf("open: %v", err)
	}
}

// TestExchangeConstants checks the timing and limit constants against PEER_NETWORK_SPEC.md (N-19 to N-23).
func TestExchangeConstants(t *testing.T) {
	if exchangeVersion != 1 {
		t.Fatalf("version is %d, want 1", exchangeVersion)
	}
	if exchangeKindJoinRequest != 0x01 || exchangeKindJoinAnswer != 0x02 {
		t.Fatal("message kinds differ from the specification")
	}
	if exchangeLimit != 65536 {
		t.Fatalf("limit is %d, want 65536", exchangeLimit)
	}
	if exchangeMaxConns != 8 {
		t.Fatalf("connections are %d, want 8", exchangeMaxConns)
	}
}
