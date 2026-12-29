package main

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// mustFrame builds a frame with peer.go and fails the test on error.
func mustFrame(t *testing.T, ft frameType, payload []byte) []byte {
	t.Helper()
	f, err := frame(ft, payload)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// expectRefusal fails the test unless err refuses with the given rule.
func expectRefusal(t *testing.T, err error, want refusal) {
	t.Helper()
	got, ok := refusalOf(err)
	if !ok {
		t.Fatalf("got %v, want refusal %s", err, want)
	}
	if got != want {
		t.Fatalf("got refusal %s, want %s", got, want)
	}
}

// TestDecoderReadsFields checks that the decoder reads every field type in order.
func TestDecoderReadsFields(t *testing.T) {
	in := []byte{7, 0, 9, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 11, 0, 2, 'h', 'i', 0, 1, 'x'}
	d := newDecoder(in)
	if v, err := d.u8(); err != nil || v != 7 {
		t.Fatalf("u8 = %d, %v", v, err)
	}
	if v, err := d.u16(); err != nil || v != 9 {
		t.Fatalf("u16 = %d, %v", v, err)
	}
	if v, err := d.u32(); err != nil || v != 5 {
		t.Fatalf("u32 = %d, %v", v, err)
	}
	if v, err := d.u64(); err != nil || v != 11 {
		t.Fatalf("u64 = %d, %v", v, err)
	}
	if s, err := d.text(2); err != nil || s != "hi" {
		t.Fatalf("text = %q, %v", s, err)
	}
	if n, err := d.count(1); err != nil || n != 1 {
		t.Fatalf("count = %d, %v", n, err)
	}
	if _, err := d.take(1); err != nil {
		t.Fatal(err)
	}
	if err := d.end(); err != nil {
		t.Fatalf("end after all bytes: %v", err)
	}
}

// TestDecoderRefusesShortInput checks that every read past the end refuses
// with MALFORMED_OBJECT and never panics.
func TestDecoderRefusesShortInput(t *testing.T) {
	d := newDecoder([]byte{1})
	if _, err := d.u16(); err == nil {
		t.Fatal("u16 on one byte succeeded")
	} else {
		expectRefusal(t, err, refusalMalformedObject)
	}
	if _, err := newDecoder(nil).u32(); err == nil {
		t.Fatal("u32 on no bytes succeeded")
	}
	if _, err := newDecoder(nil).u64(); err == nil {
		t.Fatal("u64 on no bytes succeeded")
	}
	if _, err := newDecoder(nil).u8(); err == nil {
		t.Fatal("u8 on no bytes succeeded")
	}
	if _, err := newDecoder([]byte{0, 5, 'a'}).text(10); err == nil {
		t.Fatal("text with a length past the end succeeded")
	}
	if _, err := newDecoder([]byte{0}).count(10); err == nil {
		t.Fatal("count with no elements succeeded")
	}
	if _, err := newDecoder([]byte{1, 2}).take(-1); err == nil {
		t.Fatal("take of a negative length succeeded")
	}
}

// TestDecoderLimits checks that a text or count over its limit is LIMIT_EXCEEDED
// and that bytes left after the last field are MALFORMED_OBJECT.
func TestDecoderLimits(t *testing.T) {
	_, err := newDecoder([]byte{0, 3, 'a', 'b', 'c'}).text(2)
	expectRefusal(t, err, refusalLimitExceeded)
	_, err = newDecoder([]byte{0, 2}).count(1)
	expectRefusal(t, err, refusalLimitExceeded)
	err = newDecoder([]byte{1}).end()
	expectRefusal(t, err, refusalMalformedObject)
	_, err = newDecoder([]byte{0, 1, 0xc3}).text(5)
	expectRefusal(t, err, refusalMalformedObject)
}

// TestSplitSignedSeparatesSignature checks that the signature is the last
// signatureLength bytes and that a shorter input is refused.
func TestSplitSignedSeparatesSignature(t *testing.T) {
	signed := append([]byte{1, 2, 3}, make([]byte, signatureLength)...)
	body, sig, err := splitSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, []byte{1, 2, 3}) || len(sig) != signatureLength {
		t.Fatalf("body %d bytes, signature %d bytes", len(body), len(sig))
	}
	_, _, err = splitSigned(make([]byte, signatureLength))
	expectRefusal(t, err, refusalMalformedObject)
}

// TestRefusalOfUnwraps checks that refusalOf finds a refusal under other errors
// and reports false for an error that is not a refusal.
func TestRefusalOfUnwraps(t *testing.T) {
	err := fmt.Errorf("object: %w", refuse(refusalBadSignature, "signature"))
	expectRefusal(t, err, refusalBadSignature)
	if _, ok := refusalOf(errors.New("plain")); ok {
		t.Error("a plain error was reported as a refusal")
	}
	if got := refuse(refusalWrongGroup, "group").Error(); got != "WRONG_GROUP: group" {
		t.Errorf("Error() = %q", got)
	}
}

// TestFrameOrderFollowsP24 checks that the first failing check of P-24 is the one reported.
func TestFrameOrderFollowsP24(t *testing.T) {
	allowed := map[frameType]bool{frameListDone: true}
	none := map[frameType]bool{}
	tooLong := append(mustFrame(t, frameListDone, nil), 0)
	tooLong[5] = 1
	tests := []struct {
		name    string
		in      []byte
		allowed map[frameType]bool
		want    refusal
	}{
		{"version before length", []byte{9, byte(frameListDone), 0, 0, 0, 1, 0}, allowed, refusalUnknownFormat},
		{"type before length", []byte{protocolVersion, 0x7f, 0, 0, 0, 1, 0}, allowed, refusalMalformedMessage},
		{"length before order", tooLong, none, refusalMessageTooLong},
		{"order before exact length", []byte{protocolVersion, byte(frameJoinProof), 0, 0, 0, 0}, none, refusalMessageOutOfOrder},
		{"header length mismatch", []byte{protocolVersion, byte(frameListDone), 0, 0, 0, 5}, allowed, refusalMalformedMessage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := checkGroupFrame(tc.in, tc.allowed)
			expectRefusal(t, err, tc.want)
		})
	}
}

// TestFrameAcceptsEveryTypeAtItsLimits builds a frame of the smallest and the
// largest allowed payload of each type, and checks that both are accepted.
func TestFrameAcceptsEveryTypeAtItsLimits(t *testing.T) {
	for ft, rule := range frameRules {
		small, large := rule.exact, rule.exact
		if rule.exact < 0 {
			small, large = rule.min, rule.max
		}
		for _, n := range []int{small, large} {
			f := mustFrame(t, ft, make([]byte, n))
			got, payload, err := checkGroupFrame(f, map[frameType]bool{ft: true})
			if err != nil {
				t.Fatalf("%s with %d bytes: %v", groupFrameNames[ft], n, err)
			}
			if got != ft || len(payload) != n {
				t.Fatalf("%s: got type %#x and %d bytes", groupFrameNames[ft], byte(got), len(payload))
			}
		}
	}
}

// TestFrameRefusesOutsideItsLimits checks that one byte above the limit is
// MESSAGE_TOO_LONG and one byte below the minimum or exact length is MALFORMED_MESSAGE.
func TestFrameRefusesOutsideItsLimits(t *testing.T) {
	for ft, rule := range frameRules {
		allowed := map[frameType]bool{ft: true}
		over := rule.max + 1
		if rule.exact >= 0 {
			over = rule.exact + 1
		}
		_, _, err := checkGroupFrame(mustFrame(t, ft, make([]byte, over)), allowed)
		expectRefusal(t, err, refusalMessageTooLong)

		under := rule.exact - 1
		if rule.exact < 0 {
			under = rule.min - 1
		}
		if under < 0 {
			continue
		}
		_, _, err = checkGroupFrame(mustFrame(t, ft, make([]byte, under)), allowed)
		expectRefusal(t, err, refusalMalformedMessage)
	}
}

// TestFrameTableCoversEveryName checks that every frame name of the document has a length rule.
func TestFrameTableCoversEveryName(t *testing.T) {
	for ft := range groupFrameNames {
		if _, ok := frameRules[ft]; !ok {
			t.Errorf("frame %s has no length rule", groupFrameNames[ft])
		}
	}
	if len(frameRules) != len(groupFrameNames) {
		t.Errorf("%d length rules for %d frames", len(frameRules), len(groupFrameNames))
	}
}
