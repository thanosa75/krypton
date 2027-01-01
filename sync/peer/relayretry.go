// Wait after a refusal of a relay region, and after an end by the node (N-46).
//
// Inputs: the Settings of the node (RetryFirst, RetryMax, RetryVariation, RetryReset,
// RetryNodeEnd), a random value from 0 to 65,535 for each wait, and the times that the caller
// passes in. Outputs: the time at which a new connection to the region may start,
// and whether a region is waiting now. Calls: crypto/rand, encoding/binary, math,
// math/bits and package time only. No clock, goroutine or lock: the caller of
// relayRetry holds its own lock. The state is not stored, so a restart begins anew.
package peer

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"math/bits"
	"time"
)

// relayVariationScale is 100 percent times 65,536: the divisor of the random term.
const relayVariationScale = 100 * 65536

// relayWait returns the wait after the n-th refusal (N-46). The base is RetryFirst
// doubled n-1 times and at most RetryMax. The random value r adds up to RetryVariation
// percent of the base, so the wait is never less than the base. Values of n below 1
// count as 1. Overflow saturates at the largest duration.
func relayWait(n int, r uint16, s Settings) time.Duration {
	if n < 1 {
		n = 1
	}
	base := s.RetryFirst
	if base > s.RetryMax {
		base = s.RetryMax
	}
	if base <= 0 {
		return 0
	}
	// Double until the maximum: at most about 63 steps, so a large n costs nothing.
	for i := 1; i < n && base < s.RetryMax; i++ {
		if base > s.RetryMax/2 {
			base = s.RetryMax
		} else {
			base *= 2
		}
	}
	variation := uint64(0)
	if s.RetryVariation > 0 {
		variation = uint64(s.RetryVariation)
	}
	// Extra = base * r * RetryVariation / (100 * 65,536), computed on 128 bits.
	hi, lo := bits.Mul64(uint64(base), uint64(r)*variation)
	if hi >= relayVariationScale {
		return time.Duration(math.MaxInt64)
	}
	extra, _ := bits.Div64(hi, lo, relayVariationScale)
	room := nonNegative(math.MaxInt64 - int64(base))
	if extra > room {
		return time.Duration(math.MaxInt64)
	}
	return base + time.Duration(clampInt64(extra))
}

// relayRetry is the state of one region of one group: the refusals in a row and the end
// of the current wait. The caller calls begin before a connection, established once the
// upstream connection exists, and end when the connection has ended or the dial failed.
type relayRetry struct {
	settings Settings
	random   func() uint16
	// count is the number of refusals in a row, since the last connection of RetryReset or more.
	count int
	// until is the end of the current wait. It is the zero time before the first refusal.
	until time.Time
	// open reports that an attempt is in progress, between begin and end.
	open bool
	// up reports that the upstream connection of the open attempt exists.
	up bool
	// since is the time from which the lifetime of the open connection counts.
	since time.Time
}

// newRelayRetry returns the state of a region that has no refusal yet.
func newRelayRetry(s Settings, random func() uint16) *relayRetry {
	return &relayRetry{settings: s, random: random}
}

// begin starts an attempt at now. It returns false while an attempt is open or the
// wait has not ended. A refused attempt does not count until end is called.
func (r *relayRetry) begin(now time.Time) bool {
	if r.open || now.Before(r.until) {
		return false
	}
	r.open = true
	r.up = false
	r.since = now
	return true
}

// established marks the open attempt as connected at now. Only the time from here counts
// as the lifetime of the connection, so the time of the dial does not.
func (r *relayRetry) established(now time.Time) {
	if r.open && !r.up {
		r.up = true
		r.since = now
	}
}

// end closes the open attempt at now and returns the end of the new wait. A connection
// that was established for at least RetryReset resets the count first. A failed dial
// always counts as a refusal. Without an open attempt, end changes nothing.
func (r *relayRetry) end(now time.Time) time.Time {
	if !r.open {
		return r.until
	}
	if r.up && now.Sub(r.since) >= r.settings.RetryReset {
		r.count = 0
	}
	r.count++
	r.until = now.Add(relayWait(r.count, r.random(), r.settings))
	r.open = false
	r.up = false
	return r.until
}

// endByNode closes the open attempt at now, for a connection that the node ended first.
// If the upstream connection existed for at least RetryNodeEnd, the end is no refusal:
// the count does not rise, and the wait is that of the first refusal. A connection of
// RetryReset or more resets the count, as in end. A shorter connection, and a dial that
// failed, are refusals, because the node also hangs up after a rate message. It returns
// the end of the wait and whether the attempt counted as a refusal. Without an open
// attempt, it changes nothing.
func (r *relayRetry) endByNode(now time.Time) (time.Time, bool) {
	if !r.open {
		return r.until, false
	}
	lived := now.Sub(r.since)
	if !r.up || lived < r.settings.RetryNodeEnd {
		return r.end(now), true
	}
	if lived >= r.settings.RetryReset {
		r.count = 0
	}
	r.until = now.Add(relayWait(1, r.random(), r.settings))
	r.open = false
	r.up = false
	return r.until, false
}

// waiting returns the end of the wait and true while the wait runs at now.
func (r *relayRetry) waiting(now time.Time) (time.Time, bool) {
	if now.Before(r.until) {
		return r.until, true
	}
	return time.Time{}, false
}

// cryptoRandom16 returns a random value from 0 to 65,535 from the operating system. If
// the system cannot give one, it returns the largest value: the longest wait is the
// safe choice, because the relay must not be burdened.
func cryptoRandom16() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return math.MaxUint16
	}
	return binary.BigEndian.Uint16(b[:])
}
