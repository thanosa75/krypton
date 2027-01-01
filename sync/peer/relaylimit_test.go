package peer

import (
	"context"
	"errors"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"
)

// limitStart is the simulated time at which the limiter tests begin.
var limitStart = time.Date(2026, time.December, 30, 9, 0, 0, 0, time.UTC)

// release is one move of bytes that the limiter allowed, at the time it was allowed.
type release struct {
	at time.Time
	n  int
}

// limitOf returns the bytes that one window of s may carry: RelayRate times RelayWindow (N-47).
func limitOf(s Settings) int64 {
	return s.RelayRate * int64(s.RelayWindow) / int64(time.Second)
}

// checkWindows fails when a window of the given length, ending at a release, carries more
// than limit bytes. The window includes releases at its start. Releases must be in time order.
func checkWindows(t *testing.T, rel []release, window time.Duration, limit int64) {
	t.Helper()
	first := 0
	var sum int64
	for _, r := range rel {
		sum += int64(r.n)
		for rel[first].at.Before(r.at.Add(-window)) {
			sum -= int64(rel[first].n)
			first++
		}
		if sum > limit {
			t.Fatalf("the window of %v that ends at %v carries %d bytes, above the limit of %d", window, r.at.Sub(limitStart), sum, limit)
		}
	}
}

// total returns the bytes of all releases.
func total(rel []release) int {
	sum := 0
	for _, r := range rel {
		sum += r.n
	}
	return sum
}

// drive moves total bytes through l in chunks, as one connection does. When the limiter
// asks for a wait, the simulated time moves on by that wait plus the lateness of the
// timer for that wait, and the request is made again. It returns each release.
func drive(t *testing.T, l *relayLimiter, start time.Time, size int, lateness func(wait int) time.Duration) []release {
	t.Helper()
	var rel []release
	now := start
	remaining := size
	waits := 0
	for guard := 0; remaining > 0; guard++ {
		if guard > 1_000_000 {
			t.Fatal("the limiter does not release the bytes")
		}
		n := min(l.chunk(), remaining)
		if d := l.reserve(now, n); d > 0 {
			now = now.Add(d)
			if lateness != nil {
				now = now.Add(lateness(waits))
			}
			waits++
			continue
		}
		rel = append(rel, release{at: now, n: n})
		remaining -= n
	}
	return rel
}

// limitSettings returns the defaults with another RelayWindow.
func limitSettings(window time.Duration) Settings {
	s := DefaultSettings()
	s.RelayWindow = window
	return s
}

// TestRelayLimiterWindow moves 5 MiB in chunks with simulated time. All bytes arrive, and no
// window of 10 s carries more than 2,621,440 bytes (N-47, KR-044 criterion 2).
func TestRelayLimiterWindow(t *testing.T) {
	const size = 5 << 20
	s := DefaultSettings()
	l := newRelayLimiter(newFakeClock(limitStart), s)
	rel := drive(t, l, limitStart, size, nil)
	if got := total(rel); got != size {
		t.Fatalf("released %d bytes, want %d: none may be lost", got, size)
	}
	checkWindows(t, rel, s.RelayWindow, 2621440)
	if limit := limitOf(s); limit != 2621440 {
		t.Fatalf("limit of one window is %d, want 2621440", limit)
	}
	// The limit is used, not only kept: by 10 s the bucket has released almost all of its bytes.
	var early int64
	for _, r := range rel {
		if !r.at.After(limitStart.Add(10 * time.Second)) {
			early += int64(r.n)
		}
	}
	if early < 2621440-2*int64(l.chunk()) {
		t.Errorf("only %d bytes were released by 10 s, want close to 2,621,440", early)
	}
}

// TestRelayLimiterTwoUsers moves 5 MiB for each of two users through one limiter, in turns.
// Together they stay within the window, and each of them gets all of its bytes (N-47).
func TestRelayLimiterTwoUsers(t *testing.T) {
	const size = 5 << 20
	s := DefaultSettings()
	l := newRelayLimiter(newFakeClock(limitStart), s)
	remaining := [2]int{size, size}
	var rel []release
	var got [2]int
	now := limitStart
	turn := 0
	for guard := 0; remaining[0] > 0 || remaining[1] > 0; guard++ {
		if guard > 1_000_000 {
			t.Fatal("the limiter does not release the bytes of both users")
		}
		user := turn
		turn ^= 1
		if remaining[user] == 0 {
			continue
		}
		n := min(l.chunk(), remaining[user])
		if d := l.reserve(now, n); d > 0 {
			now = now.Add(d)
			continue
		}
		rel = append(rel, release{at: now, n: n})
		remaining[user] -= n
		got[user] += n
	}
	if got[0] != size || got[1] != size {
		t.Fatalf("users got %d and %d bytes, want %d each", got[0], got[1], size)
	}
	checkWindows(t, rel, s.RelayWindow, 2621440)
}

// TestRelayLimiterLateTimers moves 5 MiB when the timers fire late, by up to 3 s. The bytes are
// taken when they are released, so a late timer cannot put more bytes into one window (N-47).
func TestRelayLimiterLateTimers(t *testing.T) {
	const size = 5 << 20
	s := DefaultSettings()
	l := newRelayLimiter(newFakeClock(limitStart), s)
	late := func(wait int) time.Duration { return time.Duration((wait*397)%3000) * time.Millisecond }
	rel := drive(t, l, limitStart, size, late)
	if got := total(rel); got != size {
		t.Fatalf("released %d bytes, want %d", got, size)
	}
	checkWindows(t, rel, s.RelayWindow, 2621440)
}

// TestRelayLimiterOtherWindows applies the same bound to windows of other lengths, which use
// other capacities: a window of 1 s or less uses half of its bytes for the bucket (N-47).
func TestRelayLimiterOtherWindows(t *testing.T) {
	const size = 2 << 20
	for _, window := range []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 10 * time.Second} {
		s := limitSettings(window)
		l := newRelayLimiter(newFakeClock(limitStart), s)
		rel := drive(t, l, limitStart, size, nil)
		if got := total(rel); got != size {
			t.Errorf("window %v: released %d bytes, want %d", window, got, size)
		}
		checkWindows(t, rel, window, limitOf(s))
	}
}

// TestRelayLimiterReserveRounding checks that the wait is rounded up, so that after it the bytes
// are present, and that one nanosecond less is not enough (N-47).
func TestRelayLimiterReserveRounding(t *testing.T) {
	for _, n := range []int{1, 1000, 16384} {
		l := newRelayLimiter(newFakeClock(limitStart), DefaultSettings())
		if d := l.reserve(limitStart, int(l.capacity)); d != 0 {
			t.Fatalf("draining the full bucket waits %v", d)
		}
		d := l.reserve(limitStart, n)
		if d <= 0 {
			t.Fatalf("n=%d: wait %v on an empty bucket, want above 0", n, d)
		}
		if early := l.reserve(limitStart.Add(d-time.Nanosecond), n); early <= 0 {
			t.Errorf("n=%d: bytes were present one nanosecond before the wait ended", n)
		}
		if late := l.reserve(limitStart.Add(d), n); late != 0 {
			t.Errorf("n=%d: after the wait of %v the bytes are still not present (wait %v)", n, d, late)
		}
	}
}

// TestRelayLimiterChunk checks the size of one read: relayChunk, or the capacity when that is smaller.
func TestRelayLimiterChunk(t *testing.T) {
	if got := newRelayLimiter(newFakeClock(limitStart), DefaultSettings()).chunk(); got != relayChunk {
		t.Errorf("chunk = %d, want %d", got, relayChunk)
	}
	s := DefaultSettings()
	s.RelayRate = 1000
	if got := newRelayLimiter(newFakeClock(limitStart), s).chunk(); got != 1000 {
		t.Errorf("chunk with a capacity of 1000 bytes = %d, want 1000", got)
	}
}

// TestRelayLimiterInvalidSettings checks that unusable values give a slow limiter that never
// gives more than 2 bytes in any 2 s window, so it cannot exceed the limit (N-47).
func TestRelayLimiterInvalidSettings(t *testing.T) {
	s := DefaultSettings()
	s.RelayRate = 0
	l := newRelayLimiter(newFakeClock(limitStart), s)
	if l.chunk() != 1 {
		t.Fatalf("chunk = %d, want 1", l.chunk())
	}
	rel := drive(t, l, limitStart, 3, nil)
	if got := total(rel); got != 3 {
		t.Fatalf("released %d bytes, want 3", got)
	}
	checkWindows(t, rel, 2*time.Second, 2)
}

// pendingTimers counts the timers of c that have neither fired nor been stopped.
func pendingTimers(c *fakeClock) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, tm := range c.timers {
		if !tm.stopped && !tm.fired {
			n++
		}
	}
	return n
}

// waitForTimer polls until c has a pending timer, or fails after 10 s of real time.
func waitForTimer(t *testing.T, c *fakeClock) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for pendingTimers(c) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no timer was registered within 10 s")
		}
		runtime.Gosched()
	}
}

// TestRelayLimiterTakeWaits checks that take waits for the simulated time and then returns.
func TestRelayLimiterTakeWaits(t *testing.T) {
	clock := newFakeClock(limitStart)
	l := newRelayLimiter(clock, DefaultSettings())
	ctx := context.Background()
	if err := l.take(ctx, int(l.capacity)); err != nil {
		t.Fatalf("take of a full bucket: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- l.take(ctx, 16384) }()
	waitForTimer(t, clock)
	select {
	case err := <-done:
		t.Fatalf("take returned %v before the simulated time passed", err)
	default:
	}
	clock.Advance(time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("take after the wait: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("take did not return after the simulated time passed")
	}
}

// TestRelayLimiterTakeCancel checks that a context that ends during a wait ends the take,
// wraps ctx.Err(), and stops the timer.
func TestRelayLimiterTakeCancel(t *testing.T) {
	clock := newFakeClock(limitStart)
	l := newRelayLimiter(clock, DefaultSettings())
	if err := l.take(context.Background(), int(l.capacity)); err != nil {
		t.Fatalf("take of a full bucket: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- l.take(ctx, 16384) }()
	waitForTimer(t, clock)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("take after cancel: %v, want an error wrapping context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("take did not return after the context ended")
	}
	if n := pendingTimers(clock); n != 0 {
		t.Errorf("%d timers are pending after the take ended, want 0", n)
	}
}

// TestRelayLimiterTakeEdges checks the requests that take refuses at once: a count above the
// capacity, which could never be met, and a count of 0 or less, which needs nothing.
func TestRelayLimiterTakeEdges(t *testing.T) {
	l := newRelayLimiter(newFakeClock(limitStart), DefaultSettings())
	err := l.take(context.Background(), int(l.capacity)+1)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
		t.Errorf("take above the capacity: %v, want code %s", err, CodeInvalidArgument)
	}
	for _, n := range []int{0, -3} {
		if err := l.take(context.Background(), n); err != nil {
			t.Errorf("take(%d): %v, want nil", n, err)
		}
	}
	if d := l.reserve(limitStart, int(l.capacity)+1); d != time.Duration(math.MaxInt64) {
		t.Errorf("reserve above the capacity = %v, want the largest duration", d)
	}
}

// TestRelayLimiterClockBack checks that a clock that goes back adds nothing and does not stop
// the bucket. Once the clock passes the last time counted, the credit goes on as before (N-47).
func TestRelayLimiterClockBack(t *testing.T) {
	l := newRelayLimiter(newFakeClock(limitStart), DefaultSettings())
	if d := l.reserve(limitStart, int(l.capacity)); d != 0 {
		t.Fatalf("draining the full bucket waits %v", d)
	}
	back := limitStart.Add(-time.Hour)
	d := l.reserve(back, 16384)
	if d <= 0 || d == time.Duration(math.MaxInt64) {
		t.Fatalf("with the clock back the wait is %v, want a finite wait above 0", d)
	}
	if l.tokens != 0 {
		t.Errorf("tokens = %d after a request with the clock back, want 0", l.tokens)
	}
	// Ten milliseconds of credit are about 2,359 bytes, which is less than 16,384.
	if d := l.reserve(limitStart.Add(10*time.Millisecond), 16384); d <= 0 {
		t.Error("the clock going back gave credit that was not earned")
	}
	if d := l.reserve(limitStart.Add(time.Second), 16384); d != 0 {
		t.Errorf("after the clock passed the last time counted, the wait is %v, want 0", d)
	}
	if l.tokens > l.capacity {
		t.Errorf("tokens = %d, above the capacity %d", l.tokens, l.capacity)
	}
}

// TestRelayLimiterConcurrent takes bytes from eight goroutines at once, under the race
// detector. Every take returns, and the bucket never holds more than its capacity.
func TestRelayLimiterConcurrent(t *testing.T) {
	clock := newFakeClock(limitStart)
	l := newRelayLimiter(clock, DefaultSettings())
	const workers, takes = 8, 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*takes)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range takes {
				if err := l.take(context.Background(), 16<<10); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	for done := false; !done; {
		select {
		case <-finished:
			done = true
		case <-deadline.C:
			t.Fatal("the concurrent takes did not finish")
		default:
			clock.Advance(100 * time.Millisecond)
			runtime.Gosched()
		}
	}
	close(errs)
	for err := range errs {
		t.Errorf("concurrent take: %v", err)
	}
	l.mu.Lock()
	tokens := l.tokens
	l.mu.Unlock()
	if tokens < 0 || tokens > l.capacity {
		t.Errorf("tokens = %d after the takes, want between 0 and %d", tokens, l.capacity)
	}
}
