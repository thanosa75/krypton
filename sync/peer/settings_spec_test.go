package peer

// Checks that the defaults of DefaultSettings are the values of Table 13 in
// doc/PEER_NETWORK_SPEC.md. Inputs: the fields of Settings (by reflection) and
// the rows of Table 13 in the specification. Outputs: test failures for a field
// without a row, a row without a field value that matches, or a default in a form
// that Table 13 does not use. Calls: reflect, os, strconv, strings, time. The
// test writes nothing and uses no network.

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// networkSpecPath is the specification, relative to this package.
const networkSpecPath = "../../doc/PEER_NETWORK_SPEC.md"

// parseSpecDefault reads a default of Table 13: a whole number and the unit s, min or h.
func parseSpecDefault(text string) (time.Duration, error) {
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return 0, fmt.Errorf("default %q is not a number and a unit", text)
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, fmt.Errorf("default %q: %w", text, err)
	}
	var unit time.Duration
	switch fields[1] {
	case "s":
		unit = time.Second
	case "min":
		unit = time.Minute
	case "h":
		unit = time.Hour
	default:
		return 0, fmt.Errorf("default %q has unit %q, want s, min or h", text, fields[1])
	}
	return time.Duration(n) * unit, nil
}

// parseSpecRate reads a rate of Table 13: a whole number and the unit KiB/s, in bytes per second.
func parseSpecRate(text string) (int64, error) {
	fields := strings.Fields(text)
	if len(fields) != 2 || fields[1] != "KiB/s" {
		return 0, fmt.Errorf("rate %q is not a number and KiB/s", text)
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("rate %q: %w", text, err)
	}
	return n * 1024, nil
}

// parseSpecPercent reads a percentage of Table 13: a whole number and the sign %.
func parseSpecPercent(text string) (int64, error) {
	num, ok := strings.CutSuffix(text, "%")
	if !ok {
		return 0, fmt.Errorf("percentage %q has no %%", text)
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("percentage %q: %w", text, err)
	}
	return n, nil
}

// specRowDefault returns the default text of the one row of Table 13 for the setting.
// It fails when there is no row or more than one.
func specRowDefault(doc, name string) (string, error) {
	prefix := "| `" + name + "` | "
	found := ""
	count := 0
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rest := strings.TrimPrefix(line, prefix)
		end := strings.Index(rest, " |")
		if end < 0 {
			return "", fmt.Errorf("row of %s has no closing cell", name)
		}
		found = rest[:end]
		count++
	}
	if count != 1 {
		return "", fmt.Errorf("Table 13 has %d rows for %s, want exactly 1", count, name)
	}
	return found, nil
}

// TestParseSpecRateAndPercent checks the rate and percentage forms of Table 13 (N-46, N-47).
func TestParseSpecRateAndPercent(t *testing.T) {
	if got, err := parseSpecRate("256 KiB/s"); err != nil || got != 262144 {
		t.Errorf("parseSpecRate(256 KiB/s) = %d, %v; want 262144", got, err)
	}
	for _, bad := range []string{"256", "256 KB/s", "256 s", "x KiB/s"} {
		if _, err := parseSpecRate(bad); err == nil {
			t.Errorf("parseSpecRate(%q) gave no error", bad)
		}
	}
	if got, err := parseSpecPercent("20%"); err != nil || got != 20 {
		t.Errorf("parseSpecPercent(20%%) = %d, %v; want 20", got, err)
	}
	for _, bad := range []string{"20", "20 %", "x%"} {
		if _, err := parseSpecPercent(bad); err == nil {
			t.Errorf("parseSpecPercent(%q) gave no error", bad)
		}
	}
}

// TestParseSpecDefault checks the forms that Table 13 uses, and that other forms are refused.
func TestParseSpecDefault(t *testing.T) {
	cases := []struct {
		text string
		want time.Duration
		ok   bool
	}{
		{"50 s", 50 * time.Second, true},
		{"5 min", 5 * time.Minute, true},
		{"24 h", 24 * time.Hour, true},
		{"10 s", 10 * time.Second, true},
		{"empty", 0, false},
		{"50", 0, false},
		{"50 ms", 0, false},
		{"x s", 0, false},
	}
	for _, c := range cases {
		got, err := parseSpecDefault(c.text)
		if (err == nil) != c.ok {
			t.Errorf("parseSpecDefault(%q) error = %v, want ok %v", c.text, err, c.ok)
			continue
		}
		if c.ok && got != c.want {
			t.Errorf("parseSpecDefault(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

// TestSettingsMatchTable13 compares each field of DefaultSettings with its row of Table 13.
// A field that has no row, or whose row has another default, fails the test.
func TestSettingsMatchTable13(t *testing.T) {
	b, err := os.ReadFile(networkSpecPath)
	if err != nil {
		t.Fatalf("read the specification: %v", err)
	}
	doc := string(b)

	v := reflect.ValueOf(DefaultSettings())
	typ := v.Type()
	durationType := reflect.TypeOf(time.Duration(0))
	int64Type := reflect.TypeOf(int64(0))
	intType := reflect.TypeOf(int(0))
	if typ.NumField() == 0 {
		t.Fatal("Settings has no fields")
	}
	for i := range typ.NumField() {
		field := typ.Field(i)
		text, err := specRowDefault(doc, field.Name)
		if err != nil {
			t.Errorf("Settings.%s: %v", field.Name, err)
			continue
		}
		var want int64
		switch field.Type {
		case durationType:
			d, err := parseSpecDefault(text)
			if err != nil {
				t.Errorf("Settings.%s: Table 13: %v", field.Name, err)
				continue
			}
			want = int64(d)
		case int64Type:
			want, err = parseSpecRate(text)
			if err != nil {
				t.Errorf("Settings.%s: Table 13: %v", field.Name, err)
				continue
			}
		case intType:
			want, err = parseSpecPercent(text)
			if err != nil {
				t.Errorf("Settings.%s: Table 13: %v", field.Name, err)
				continue
			}
		default:
			t.Errorf("Settings.%s has type %s, which this test does not know", field.Name, field.Type)
			continue
		}
		if got := v.Field(i).Int(); got != want {
			t.Errorf("Settings.%s is %v, Table 13 says %s", field.Name, got, text)
		}
	}
}
