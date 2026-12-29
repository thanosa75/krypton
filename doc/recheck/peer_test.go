package main

import (
	"bytes"
	"testing"
)

func TestFrameHeader(t *testing.T) {
	f, err := frame(0x05, []byte{1, 2, 3})
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	want := []byte{1, 0x05, 0, 0, 0, 3, 1, 2, 3}
	if !bytes.Equal(f, want) {
		t.Errorf("frame = %x, want %x", f, want)
	}
}

func TestDERTLVShortAndLongLength(t *testing.T) {
	if got := derTLV(0x04, []byte{9}); !bytes.Equal(got, []byte{0x04, 0x01, 9}) {
		t.Errorf("short form = %x", got)
	}
	long := derTLV(0x04, make([]byte, 200))
	if !bytes.Equal(long[:3], []byte{0x04, 0x81, 200}) || len(long) != 203 {
		t.Errorf("one length byte: header %x, len %d", long[:3], len(long))
	}
	longer := derTLV(0x04, make([]byte, 300))
	if !bytes.Equal(longer[:4], []byte{0x04, 0x82, 0x01, 0x2c}) {
		t.Errorf("two length bytes: header %x", longer[:4])
	}
}

func TestDERCat(t *testing.T) {
	if got := derCat([]byte{1}, nil, []byte{2, 3}); !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Errorf("derCat = %x", got)
	}
}

func TestCertificateLengthAndTruncatedSeed(t *testing.T) {
	cert, err := certificateDER(make([]byte, 32))
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	if len(cert) != 5414 {
		t.Errorf("certificate has %d bytes, want 5414", len(cert))
	}
	if _, err := certificateDER(make([]byte, 10)); err == nil {
		t.Error("short seed accepted")
	}
}

func TestPeerCalculatorUnknownName(t *testing.T) {
	if peerCalculator("no-such-vector") != nil {
		t.Error("unknown name has a calculator")
	}
}

// TestPeerCalculatorsRejectMissingInputs runs every peer calculator with no
// inputs. Each must return an error, not a value and not a panic.
func TestPeerCalculatorsRejectMissingInputs(t *testing.T) {
	for _, name := range peerNames {
		f := peerCalculator(name)
		if f == nil {
			t.Errorf("%s has no calculator", name)
			continue
		}
		if _, err := f(inputs{}); err == nil {
			t.Errorf("%s accepted empty inputs", name)
		}
	}
}

func TestMessageDataLimits(t *testing.T) {
	f := peerCalculator("message-data")
	if _, err := f(inputs{"content": nil}); err == nil {
		t.Error("empty DATA accepted")
	}
	if _, err := f(inputs{"content": make([]byte, 65537)}); err == nil {
		t.Error("65,537-byte DATA accepted")
	}
	out, err := f(inputs{"content": make([]byte, 65536)})
	if err != nil || len(out) != 6+65536 {
		t.Errorf("65,536-byte DATA: %d bytes, err %v", len(out), err)
	}
}

func TestClockDifferenceFloorsHalfRoundTrip(t *testing.T) {
	f := peerCalculator("clock-difference")
	in := inputs{
		"own_time_ms":   be64(1000),
		"round_trip_ms": {0, 0, 0, 3},
		"peer_time_ms":  be64(1000),
	}
	out, err := f(in)
	if err != nil {
		t.Fatalf("clock-difference: %v", err)
	}
	// peer - (own + floor(3 / 2)) = 1000 - 1001 = -1
	if !bytes.Equal(out, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		t.Errorf("difference = %x, want -1", out)
	}
}

func TestClockDifferencePositive(t *testing.T) {
	f := peerCalculator("clock-difference")
	out, err := f(inputs{
		"own_time_ms":   be64(0),
		"round_trip_ms": {0, 0, 0, 10},
		"peer_time_ms":  be64(7),
	})
	if err != nil {
		t.Fatalf("clock-difference: %v", err)
	}
	if !bytes.Equal(out, be64(2)) {
		t.Errorf("difference = %x, want 2", out)
	}
}

func be64(v uint64) []byte {
	return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32),
		byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
