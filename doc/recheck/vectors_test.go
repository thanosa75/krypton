package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeInputs(t *testing.T) {
	in, err := decodeInputs([]namedHex{{Name: "a", Hex: "0102"}, {Name: "b", Hex: ""}})
	if err != nil {
		t.Fatalf("decodeInputs: %v", err)
	}
	if !bytes.Equal(in["a"], []byte{1, 2}) || len(in["b"]) != 0 {
		t.Fatalf("decoded %v", in)
	}
}

func TestDecodeInputsRejectsBadHexAndDuplicates(t *testing.T) {
	if _, err := decodeInputs([]namedHex{{Name: "a", Hex: "zz"}}); err == nil {
		t.Error("bad hex accepted")
	}
	if _, err := decodeInputs([]namedHex{{Name: "a", Hex: "01"}, {Name: "a", Hex: "02"}}); err == nil {
		t.Error("duplicate input accepted")
	}
	if _, err := decodeInputs([]namedHex{{Name: "a", Hex: "0"}}); err == nil {
		t.Error("odd-length hex accepted")
	}
}

func TestInputsGet(t *testing.T) {
	in := inputs{"a": []byte{1, 2, 3}}
	if _, err := in.get("missing", -1); err == nil {
		t.Error("missing input accepted")
	}
	if _, err := in.get("a", 2); err == nil {
		t.Error("wrong length accepted")
	}
	if b, err := in.get("a", 3); err != nil || len(b) != 3 {
		t.Errorf("get = %v, %v", b, err)
	}
	if b, err := in.get("a", -1); err != nil || len(b) != 3 {
		t.Errorf("get without length = %v, %v", b, err)
	}
}

func TestShortHex(t *testing.T) {
	if got := shortHex([]byte{0xab}); got != "ab" {
		t.Errorf("short value = %q", got)
	}
	long := bytes.Repeat([]byte{0x11}, 40)
	got := shortHex(long)
	if !strings.HasPrefix(got, strings.Repeat("11", 32)+"... (length 40, sha256 ") {
		t.Errorf("long value = %q", got)
	}
}

func TestReadVectorFileTruncated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cut.json")
	if err := os.WriteFile(path, []byte(`{"version": 1, "vectors": [`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := readVectorFile(path); err == nil {
		t.Error("truncated JSON accepted")
	}
	if _, err := readVectorFile(filepath.Join(dir, "absent.json")); err == nil {
		t.Error("absent file accepted")
	}
}

func TestCheckValidWithoutCalculator(t *testing.T) {
	vf := &vectorFile{Vectors: []vectorEntry{{Name: "x", Output: "00"}}}
	var buf bytes.Buffer
	n, err := checkValid(&buf, "f.json", vf, []string{"x"}, func(string) calculator { return nil })
	if err != nil || n != 1 || !strings.Contains(buf.String(), "f.json x ERROR no calculator") {
		t.Fatalf("n=%d err=%v out=%q", n, err, buf.String())
	}
}

func TestCheckOneErrors(t *testing.T) {
	cases := []struct {
		name string
		v    vectorEntry
		f    calculator
	}{
		{"bad input hex", vectorEntry{Name: "x", Inputs: []namedHex{{Name: "a", Hex: "q"}}, Output: "00"},
			func(inputs) ([]byte, error) { return nil, nil }},
		{"bad output hex", vectorEntry{Name: "x", Output: "q"},
			func(inputs) ([]byte, error) { return nil, nil }},
		{"calculator error", vectorEntry{Name: "x", Output: "00"},
			func(inputs) ([]byte, error) { return nil, os.ErrInvalid }},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		n, err := checkOne(&buf, "f.json", c.v, c.f)
		if err != nil || n != 1 || !strings.Contains(buf.String(), "ERROR") {
			t.Errorf("%s: n=%d err=%v out=%q", c.name, n, err, buf.String())
		}
	}
}

func TestCheckOneEqualAndDifferent(t *testing.T) {
	calc := func(inputs) ([]byte, error) { return []byte{0xaa}, nil }
	var buf bytes.Buffer
	if n, _ := checkOne(&buf, "f.json", vectorEntry{Name: "x", Output: "aa"}, calc); n != 0 {
		t.Errorf("equal value counted as difference: %d", n)
	}
	if n, _ := checkOne(&buf, "f.json", vectorEntry{Name: "x", Output: "bb"}, calc); n != 1 {
		t.Errorf("different value not counted: %d", n)
	}
	if !strings.Contains(buf.String(), "f.json x DIFFERENT expected bb calculated aa") {
		t.Errorf("output %q", buf.String())
	}
}
