package peer

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestDefaultSettingsMatchTable13 compares the defaults with the row of Table 13 in the specification.
func TestDefaultSettingsMatchTable13(t *testing.T) {
	raw, err := os.ReadFile("../../doc/PEER_NETWORK_SPEC.md")
	if err != nil {
		t.Fatalf("read specification: %v", err)
	}

	const prefix = "| `ListRefresh` | "
	var cell string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			cells, _, _ := strings.Cut(rest, " |")
			cell = cells
			break
		}
	}
	if cell == "" {
		t.Fatalf("no row starting with %q in the specification", prefix)
	}

	want, err := time.ParseDuration(strings.ReplaceAll(cell, " ", ""))
	if err != nil {
		t.Fatalf("parse %q from Table 13: %v", cell, err)
	}
	if got := DefaultSettings().ListRefresh; got != want {
		t.Errorf("DefaultSettings().ListRefresh = %v, want %v from Table 13", got, want)
	}
}
