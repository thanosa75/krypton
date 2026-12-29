package peer

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestDefaultSettingsMatchTable13 compares the defaults with the rows of Table 13 in the specification.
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

// TestDefaultSettingsMatchDocument checks the row of Table 13 for CodeLifetime
// against the default (N-43).
func TestDefaultSettingsMatchDocument(t *testing.T) {
	raw, err := os.ReadFile("../../doc/PEER_NETWORK_SPEC.md")
	if err != nil {
		t.Fatalf("read the specification: %v", err)
	}
	want := fmt.Sprintf("| `CodeLifetime` | %d min |", int64(DefaultSettings().CodeLifetime/time.Minute))
	rows := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, want) {
			rows++
		}
	}
	if rows != 1 {
		t.Fatalf("found %d rows that start with %q, want 1", rows, want)
	}
	if got := DefaultSettings().CodeLifetime; got != 10*time.Minute {
		t.Fatalf("CodeLifetime = %v, want 10m", got)
	}
}

// TestSystemClock checks the clock of the computer with a short timer and a long one.
func TestSystemClock(t *testing.T) {
	var clock Clock = systemClock{}
	if clock.Now().IsZero() {
		t.Fatal("system clock gives the zero time")
	}
	ran := make(chan struct{})
	clock.AfterFunc(0, func() { close(ran) })
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("timer of 0 did not run")
	}
	stop := clock.AfterFunc(time.Hour, func() {})
	if !stop() {
		t.Fatal("stop of a one-hour timer returned false")
	}
}
