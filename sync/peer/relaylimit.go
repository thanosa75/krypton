// Traffic limit of one group through its relays (N-47).
//
// Inputs: Settings.RelayRate (bytes per second) and Settings.RelayWindow, the clock
// that gives the time, and the number of bytes that a caller wants to move. Outputs:
// the time to wait before those bytes may move (reserve), or an error from take when
// a caller asks for more than the bucket holds or its context ends. Calls: the Clock
// interface, math, math/bits, sync, context, fmt and time. The limiter is one token
// bucket for all relay connections of one group, in both directions together.
package peer

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"sync"
	"time"
)

// relayChunk is the largest number of bytes that a relay connection moves at once.
const relayChunk = 16 << 10

// relayMaxBytes caps the bytes of one window, so that the arithmetic stays in 64 bits.
const relayMaxBytes = math.MaxInt64 / 4

// nonNegative returns x as uint64. A negative x, which the limiter never produces, gives 0.
func nonNegative(x int64) uint64 {
	if x < 0 {
		return 0
	}
	return uint64(x)
}

// clampInt64 returns u as int64. A value above the largest int64 gives that largest value.
func clampInt64(u uint64) int64 {
	if u > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(u)
}

// relayLimiter is a token bucket. Its capacity is the bytes that may move at once, and
// its refill adds credit bytes in each RelayWindow. The credit is chosen so that the
// capacity and the refill together carry at most RelayRate bytes in any window.
type relayLimiter struct {
	clock Clock
	mu    sync.Mutex
	// capacity is C, the most tokens the bucket holds, in bytes.
	capacity int64
	// credit is the refill per window: the bytes per window less the capacity.
	credit int64
	// window is RelayWindow in nanoseconds.
	window int64
	// tokens is the number of bytes that may move now.
	tokens int64
	// anchor is the time up to which the refill has been counted.
	anchor time.Time
}

// newRelayLimiter returns a limiter whose bucket starts full. It assumes that the
// settings passed validate (node.go). For values that cannot be used, it returns a
// slow limiter that holds one byte and gives one more every 2 s, so that it never gives
// more than 2 bytes in any 2 s window. A window that would carry less than 2 bytes
// carries 2, so that the bucket can refill.
func newRelayLimiter(clock Clock, s Settings) *relayLimiter {
	rate := s.RelayRate
	window := int64(s.RelayWindow)
	if rate <= 0 || window <= 0 {
		rate, window = 1, int64(2*time.Second)
	}
	// Bytes in one window: rate * window / 1 s, computed on 128 bits.
	perWindow := int64(relayMaxBytes)
	hi, lo := bits.Mul64(uint64(rate), uint64(window))
	if hi < uint64(time.Second) {
		q, _ := bits.Div64(hi, lo, uint64(time.Second))
		perWindow = int64(min(q, uint64(relayMaxBytes)))
	}
	if perWindow < 2 {
		perWindow = 2
	}
	// C is RelayRate * 1 s. A window of 1 s or less uses half of the bytes of the
	// window, so that the refill stays above 0. C is at least 1 byte.
	capacity := rate
	if window <= int64(time.Second) || capacity >= perWindow {
		capacity = perWindow / 2
	}
	return &relayLimiter{
		clock:    clock,
		capacity: capacity,
		credit:   perWindow - capacity,
		window:   window,
		tokens:   capacity,
		anchor:   clock.Now(),
	}
}

// chunk returns the number of bytes that a relay connection reads at once: relayChunk,
// or the capacity when that is smaller.
func (l *relayLimiter) chunk() int {
	return int(min(int64(relayChunk), l.capacity))
}

// refill adds the credit earned from the anchor up to now. A time before the anchor adds
// nothing: the bucket waits until the clock has passed the anchor again, so a clock that
// goes back cannot give more bytes than the window allows. The anchor moves only by the
// time that the whole credit used, so the fractions of a byte are kept for the next call.
func (l *relayLimiter) refill(now time.Time) {
	if !now.After(l.anchor) {
		return
	}
	if l.tokens >= l.capacity {
		l.tokens = l.capacity
		l.anchor = now
		return
	}
	elapsed := nonNegative(int64(now.Sub(l.anchor)))
	need := nonNegative(l.capacity - l.tokens)
	// credit bytes = elapsed * credit / window, rounded down.
	hi, lo := bits.Mul64(elapsed, nonNegative(l.credit))
	if hi >= nonNegative(l.window) {
		l.tokens = l.capacity
		l.anchor = now
		return
	}
	added, _ := bits.Div64(hi, lo, nonNegative(l.window))
	if added >= need {
		l.tokens = l.capacity
		l.anchor = now
		return
	}
	l.tokens += clampInt64(added)
	// The time that the added bytes take, rounded up: it never exceeds elapsed.
	hi, lo = bits.Mul64(added, nonNegative(l.window))
	used, rem := bits.Div64(hi, lo, nonNegative(l.credit))
	if rem != 0 {
		used++
	}
	l.anchor = l.anchor.Add(time.Duration(clampInt64(used)))
}

// reserve moves the clock of the bucket to now and takes n bytes if they are present.
// It then returns 0. Otherwise it takes nothing and returns the time until n bytes will
// be present, rounded up and above 0. A request above the capacity never succeeds, so
// it returns the largest duration. The caller holds l.mu.
func (l *relayLimiter) reserve(now time.Time, n int) time.Duration {
	l.refill(now)
	if n <= 0 {
		return 0
	}
	if int64(n) > l.capacity {
		return time.Duration(math.MaxInt64)
	}
	need := int64(n) - l.tokens
	if need <= 0 {
		l.tokens -= int64(n)
		return 0
	}
	// Time for need bytes = need * window / credit, rounded up.
	hi, lo := bits.Mul64(nonNegative(need), nonNegative(l.window))
	if hi >= nonNegative(l.credit) {
		return time.Duration(math.MaxInt64)
	}
	wait, rem := bits.Div64(hi, lo, nonNegative(l.credit))
	if rem != 0 {
		wait++
	}
	if wait > math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(wait)
}

// take waits until n bytes may move, then takes them. The bytes are taken at the moment
// of release, not when the wait starts, so late timers cannot put bytes into one window.
// It returns an error when n is above the capacity, or when ctx ends first; the error
// of ctx wraps ctx.Err(). A count of 0 or less returns at once.
func (l *relayLimiter) take(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	if int64(n) > l.capacity {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("relay traffic of %d bytes is above the limit of %d bytes at once", n, l.capacity)}
	}
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("relay traffic limit: %w", err)
		}
		l.mu.Lock()
		wait := l.reserve(l.clock.Now(), n)
		l.mu.Unlock()
		if wait == 0 {
			return nil
		}
		woke := make(chan struct{}, 1)
		stop := l.clock.AfterFunc(wait, func() {
			select {
			case woke <- struct{}{}:
			default:
			}
		})
		select {
		case <-woke:
			stop()
		case <-ctx.Done():
			stop()
			return fmt.Errorf("relay traffic limit: %w", ctx.Err())
		}
	}
}
