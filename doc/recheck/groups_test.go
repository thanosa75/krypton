package main

import (
	"bytes"
	"testing"
)

func TestGroupCalculatorsNeedTheirInputs(t *testing.T) {
	// These outputs are defined for no input: an empty list or an empty payload.
	empty := map[string]bool{"list-digest": true, "message-list-done": true, "message-join-ready": true}
	for _, name := range groupNames {
		f := groupCalculator(name, 2)
		if f == nil {
			t.Errorf("%s: no calculator", name)
			continue
		}
		if _, err := f(inputs{}); err == nil && !empty[name] {
			t.Errorf("%s: accepted without inputs", name)
		}
	}
	if groupCalculator("no-such-vector", 2) != nil {
		t.Error("calculator for an unknown name")
	}
}

func TestFramed(t *testing.T) {
	got, err := framed(0x13, part{name: "payload", size: 2})(inputs{"payload": {7, 8}})
	want := []byte{1, 0x13, 0, 0, 0, 2, 7, 8}
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("framed = %x, %v, want %x", got, err, want)
	}
}

func TestJoinMACDependsOnTheDirection(t *testing.T) {
	key, exporter := []byte{1}, []byte{2}
	newcomer := joinMAC(key, "join-proof-newcomer", exporter, []byte{3}, []byte{4})
	inviter := joinMAC(key, "join-proof-inviter", exporter, []byte{3}, []byte{4})
	if bytes.Equal(newcomer, inviter) {
		t.Error("both directions give the same MAC")
	}
}
