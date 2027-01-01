package peer

import (
	"math"
	"testing"
	"time"
)

// retryStart is the simulated time at which the retry tests begin.
var retryStart = time.Date(2026, time.December, 30, 8, 0, 0, 0, time.UTC)

// zeroRandom and maxRandom are the two ends of the random value of N-46.
func zeroRandom() uint16 { return 0 }
func maxRandom() uint16  { return math.MaxUint16 }

// TestRelayWaitVector25 checks the vector of the specification: n = 9 and r = 0x8000 give 281,600 ms (N-46).
func TestRelayWaitVector25(t *testing.T) {
	got := relayWait(9, 0x8000, DefaultSettings())
	if want := 281600 * time.Millisecond; got != want {
		t.Errorf("relayWait(9, 0x8000) = %v, want %v", got, want)
	}
}

// TestRelayWaitSequence checks the bases of Table 14 without the random term (N-46).
func TestRelayWaitSequence(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300}
	for i, sec := range want {
		n := i + 1
		if got := relayWait(n, 0, DefaultSettings()); got != sec*time.Second {
			t.Errorf("relayWait(%d, 0) = %v, want %v", n, got, sec*time.Second)
		}
	}
}

// TestRelayWaitBounds checks that the random term adds 0 to just under 20 percent of the base,
// so a wait is never below its base and never 20 percent or more above it (N-46).
func TestRelayWaitBounds(t *testing.T) {
	s := DefaultSettings()
	for n := 1; n <= 20; n++ {
		base := tableBase(n)
		low := relayWait(n, 0, s)
		high := relayWait(n, math.MaxUint16, s)
		if low != base {
			t.Errorf("n=%d: wait %v with no random term, want the base %v", n, low, base)
		}
		if high < base {
			t.Errorf("n=%d: wait with the largest random value %v below base %v", n, high, base)
		}
		if 5*high >= 6*base {
			t.Errorf("n=%d: wait with the largest random value %v is 20 percent or more above base %v", n, high, base)
		}
	}
}

// tableBase is the base of the wait of Table 14 for the n-th refusal, written out
// independently of relayWait: 1 s doubled, at most 300 s.
func tableBase(n int) time.Duration {
	bases := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256}
	if n <= len(bases) {
		return bases[n-1] * time.Second
	}
	return 300 * time.Second
}

// TestRelayWaitVeryLargeN checks that a large refusal count gives the maximum base, without overflow.
func TestRelayWaitVeryLargeN(t *testing.T) {
	s := DefaultSettings()
	for _, n := range []int{1 << 20, math.MaxInt32, math.MaxInt} {
		if got := relayWait(n, 0, s); got != 5*time.Minute {
			t.Errorf("relayWait(%d, 0) = %v, want 5m0s", n, got)
		}
		top := relayWait(n, math.MaxUint16, s)
		if top < 5*time.Minute || top >= 6*time.Minute {
			t.Errorf("relayWait(%d, max) = %v, want from 5m to just under 6m", n, top)
		}
	}
	if got := relayWait(0, 0, s); got != time.Second {
		t.Errorf("relayWait(0, 0) = %v, want the wait of n = 1", got)
	}
	if got := relayWait(-5, 0, s); got != time.Second {
		t.Errorf("relayWait(-5, 0) = %v, want the wait of n = 1", got)
	}
}

// TestRelayWaitSaturates checks that settings far above the defaults do not overflow:
// the wait saturates at the largest duration instead of becoming negative (N-46).
func TestRelayWaitSaturates(t *testing.T) {
	s := DefaultSettings()
	s.RetryFirst = time.Duration(math.MaxInt64 / 2)
	s.RetryMax = time.Duration(math.MaxInt64)
	s.RetryVariation = 100
	if got := relayWait(3, math.MaxUint16, s); got != time.Duration(math.MaxInt64) {
		t.Errorf("relayWait with huge settings = %v, want the largest duration", got)
	}
	s.RetryMax = time.Duration(math.MaxInt64/2 + 1)
	got := relayWait(1, math.MaxUint16, s)
	if got < s.RetryFirst {
		t.Errorf("relayWait = %v, below its base %v", got, s.RetryFirst)
	}
}

// TestRelayRetrySimulatedHour runs an hour in which every attempt fails at once and the
// caller retries as soon as it is allowed. With no random term there are exactly 20
// attempts: 0 to 511 s by doubling, then every 300 s from 811 s to 3511 s (N-46, KR-044 criterion 3).
func TestRelayRetrySimulatedHour(t *testing.T) {
	var want []time.Duration
	for _, s := range []int{0, 1, 3, 7, 15, 31, 63, 127, 255, 511} {
		want = append(want, time.Duration(s)*time.Second)
	}
	for s := 811; s <= 3511; s += 300 {
		want = append(want, time.Duration(s)*time.Second)
	}
	got := failureTimes(t, newRelayRetry(DefaultSettings(), zeroRandom), time.Hour)
	if len(got) != 20 || len(want) != 20 {
		t.Fatalf("%d attempts, want %d (and %d in the expected list)", len(got), 20, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("attempt %d at %v, want %v", i+1, got[i], want[i])
		}
	}
}

// TestRelayRetrySimulatedHourWithRandom checks that the random term only lowers the number of
// attempts: with the largest random value the limit of 20 holds as well (N-46).
func TestRelayRetrySimulatedHourWithRandom(t *testing.T) {
	for name, random := range map[string]func() uint16{
		"middle": func() uint16 { return 0x8000 },
		"top":    maxRandom,
	} {
		got := failureTimes(t, newRelayRetry(DefaultSettings(), random), time.Hour)
		if len(got) > 20 {
			t.Errorf("%s random value: %d attempts in the first hour, want at most 20", name, len(got))
		}
	}
}

// failureTimes runs attempts that all fail at once, retrying as soon as the wait allows,
// for horizon. It returns the time of each attempt, counted from retryStart.
func failureTimes(t *testing.T, r *relayRetry, horizon time.Duration) []time.Duration {
	t.Helper()
	var at []time.Duration
	now := retryStart
	end := retryStart.Add(horizon)
	for now.Before(end) {
		if r.begin(now) {
			at = append(at, now.Sub(retryStart))
			now = r.end(now)
			continue
		}
		next, ok := r.waiting(now)
		if !ok {
			t.Fatalf("at %v the attempt is refused and no wait runs", now.Sub(retryStart))
		}
		now = next
	}
	return at
}

// refuseTimes makes n refusals in a row, each attempt starting when the wait allows, and
// returns the end of the last wait.
func refuseTimes(t *testing.T, r *relayRetry, now time.Time, n int) time.Time {
	t.Helper()
	for i := range n {
		if !r.begin(now) {
			t.Fatalf("refusal %d: begin refused at %v", i+1, now)
		}
		now = r.end(now)
	}
	return now
}

// TestRelayRetryReset checks the reset of N-46: a connection of at least RetryReset resets the
// count, one shorter does not, and the time of the dial does not count as connected time.
func TestRelayRetryReset(t *testing.T) {
	s := DefaultSettings()
	// After five refusals the count is 5, so a further refusal waits 32 s (base of n = 6).
	primed := func() (*relayRetry, time.Time) {
		r := newRelayRetry(s, zeroRandom)
		return r, refuseTimes(t, r, retryStart, 5)
	}

	t.Run("exactly one minute resets", func(t *testing.T) {
		r, now := primed()
		if !r.begin(now) {
			t.Fatal("begin refused")
		}
		r.established(now)
		until := r.end(now.Add(time.Minute))
		if want := now.Add(time.Minute + time.Second); !until.Equal(want) {
			t.Errorf("wait ends at %v, want %v: the count did not reset", until, want)
		}
	})

	t.Run("just below one minute does not reset", func(t *testing.T) {
		r, now := primed()
		if !r.begin(now) {
			t.Fatal("begin refused")
		}
		r.established(now)
		until := r.end(now.Add(time.Minute - time.Millisecond))
		if want := now.Add(time.Minute - time.Millisecond + 32*time.Second); !until.Equal(want) {
			t.Errorf("wait ends at %v, want %v", until, want)
		}
	})

	t.Run("time of the dial does not count", func(t *testing.T) {
		r, now := primed()
		if !r.begin(now) {
			t.Fatal("begin refused")
		}
		r.established(now.Add(30 * time.Second))
		until := r.end(now.Add(time.Minute))
		if want := now.Add(time.Minute + 32*time.Second); !until.Equal(want) {
			t.Errorf("wait ends at %v, want %v: the dial time counted as connected time", until, want)
		}
	})

	t.Run("a dial that never connects counts as a refusal", func(t *testing.T) {
		r, now := primed()
		if !r.begin(now) {
			t.Fatal("begin refused")
		}
		until := r.end(now.Add(2 * time.Minute))
		if want := now.Add(2*time.Minute + 32*time.Second); !until.Equal(want) {
			t.Errorf("wait ends at %v, want %v", until, want)
		}
	})
}

// TestRelayRetryBeginRefused checks that begin refuses while an attempt is open and while the wait runs (N-46).
func TestRelayRetryBeginRefused(t *testing.T) {
	r := newRelayRetry(DefaultSettings(), zeroRandom)
	if !r.begin(retryStart) {
		t.Fatal("first begin refused")
	}
	if r.begin(retryStart.Add(time.Hour)) {
		t.Error("begin allowed while an attempt is open")
	}
	until := r.end(retryStart)
	if want := retryStart.Add(time.Second); !until.Equal(want) {
		t.Fatalf("end returned %v, want %v", until, want)
	}
	if r.begin(until.Add(-time.Nanosecond)) {
		t.Error("begin allowed while the wait runs")
	}
	if wait, ok := r.waiting(until.Add(-time.Nanosecond)); !ok || !wait.Equal(until) {
		t.Errorf("waiting = %v, %v; want %v, true", wait, ok, until)
	}
	if !r.begin(until) {
		t.Error("begin refused when the wait has ended")
	}
	if _, ok := r.waiting(until); ok {
		t.Error("waiting reports a wait after its end")
	}
}

// TestRelayRetryEndWithoutAttempt checks that end without an open attempt changes nothing (N-46).
func TestRelayRetryEndWithoutAttempt(t *testing.T) {
	r := newRelayRetry(DefaultSettings(), zeroRandom)
	if got := r.end(retryStart); !got.IsZero() {
		t.Errorf("end without an attempt returned %v, want the zero time", got)
	}
	if r.count != 0 {
		t.Errorf("count = %d after end without an attempt, want 0", r.count)
	}
	established := newRelayRetry(DefaultSettings(), zeroRandom)
	established.established(retryStart)
	if established.up || established.open {
		t.Error("established without an attempt changed the state")
	}
}

// TestRelayRetryRestart checks that the state is not stored: a new state whose first attempt
// fails waits at least RetryFirst, even with the smallest random value (N-46).
func TestRelayRetryRestart(t *testing.T) {
	s := DefaultSettings()
	// Before the restart the region had many refusals.
	before := newRelayRetry(s, maxRandom)
	refuseTimes(t, before, retryStart, 12)

	after := newRelayRetry(s, zeroRandom)
	if !after.begin(retryStart) {
		t.Fatal("begin refused after a restart")
	}
	until := after.end(retryStart)
	if wait := until.Sub(retryStart); wait < s.RetryFirst {
		t.Errorf("first wait after a restart is %v, want at least %v", wait, s.RetryFirst)
	}
	if wait := until.Sub(retryStart); wait != s.RetryFirst {
		t.Errorf("first wait after a restart is %v, want exactly %v with no random term", wait, s.RetryFirst)
	}
}

// TestRelayRetryWaitingRandom checks the first wait with the largest random value stays below its variation.
func TestRelayRetryWaitingRandom(t *testing.T) {
	r := newRelayRetry(DefaultSettings(), maxRandom)
	if !r.begin(retryStart) {
		t.Fatal("begin refused")
	}
	until := r.end(retryStart)
	if wait := until.Sub(retryStart); wait < time.Second || wait >= 1200*time.Millisecond {
		t.Errorf("first wait with the largest random value is %v, want from 1s to just under 1.2s", wait)
	}
}

// TestRelayRetryEndByNodeN46 checks both sides of RetryNodeEnd for an end by the node: from
// 10 s the count does not rise and the wait is the first one; before that it is a refusal.
// A connection of RetryReset or more still resets the count.
func TestRelayRetryEndByNodeN46(t *testing.T) {
	s := DefaultSettings()
	cases := []struct {
		name      string
		connected bool
		lived     time.Duration
		refusal   bool
		count     int // after three refusals before the connection
		wait      time.Duration
	}{
		{"failed dial", false, time.Hour, true, 4, 8 * time.Second},
		{"just below 10 s", true, s.RetryNodeEnd - time.Nanosecond, true, 4, 8 * time.Second},
		{"exactly 10 s", true, s.RetryNodeEnd, false, 3, s.RetryFirst},
		{"just below 1 min", true, s.RetryReset - time.Nanosecond, false, 3, s.RetryFirst},
		{"1 min", true, s.RetryReset, false, 0, s.RetryFirst},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRelayRetry(s, zeroRandom)
			now := retryStart
			for range 3 {
				if !r.begin(now) {
					t.Fatal("begin refused")
				}
				now = r.end(now)
			}
			if !r.begin(now) {
				t.Fatal("begin after the wait refused")
			}
			if c.connected {
				r.established(now)
			}
			end := now.Add(c.lived)
			until, refusal := r.endByNode(end)
			if refusal != c.refusal || r.count != c.count || until.Sub(end) != c.wait {
				t.Fatalf("endByNode = wait %v, refusal %v, count %d; want %v, %v, %d",
					until.Sub(end), refusal, r.count, c.wait, c.refusal, c.count)
			}
			if r.begin(until.Add(-time.Nanosecond)) {
				t.Fatal("a new attempt started before the wait ended")
			}
			if !r.begin(until) {
				t.Fatal("no new attempt at the end of the wait")
			}
		})
	}
}

// TestRelayRetryEndByNodeVariesN46 checks the random variation of the pause, and that
// endByNode without an open attempt changes nothing.
func TestRelayRetryEndByNodeVariesN46(t *testing.T) {
	s := DefaultSettings()
	r := newRelayRetry(s, maxRandom)
	if until, refusal := r.endByNode(retryStart); !until.IsZero() || refusal {
		t.Fatalf("endByNode without an attempt = %v, %v", until, refusal)
	}
	r.begin(retryStart)
	r.established(retryStart)
	end := retryStart.Add(s.RetryNodeEnd)
	until, _ := r.endByNode(end)
	if got, want := until.Sub(end), relayWait(1, math.MaxUint16, s); got != want || got <= s.RetryFirst {
		t.Fatalf("pause = %v, want %v", got, want)
	}
}

// TestCryptoRandom16 checks that the production source returns values that change.
func TestCryptoRandom16(t *testing.T) {
	seen := map[uint16]bool{}
	for range 64 {
		seen[cryptoRandom16()] = true
	}
	if len(seen) < 2 {
		t.Errorf("cryptoRandom16 gave %d distinct values in 64 calls, want at least 2", len(seen))
	}
}
