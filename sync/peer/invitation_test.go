package peer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// invitationStart is the simulated time at which the invitations of the tests are made.
var invitationStart = time.Date(2026, time.December, 29, 9, 0, 0, 0, time.UTC)

// fakeClock is a simulated clock. Advance moves it on and runs the callbacks that are
// due. It runs them without holding its lock, so that a callback may call the clock.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

// fakeTimer is one timer of fakeClock.
type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

// Now returns the simulated time.
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc registers a timer. The time of the simulated clock has no monotonic reading.
func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if t.stopped || t.fired {
			return false
		}
		t.stopped = true
		return true
	}
}

// Advance moves the simulated time on by d and runs the timers that are due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

// silentClock never runs the callbacks of its timers, so only the checks of the methods can end an invitation.
type silentClock struct {
	*fakeClock
}

// AfterFunc returns a timer that never fires.
func (silentClock) AfterFunc(time.Duration, func()) func() bool {
	return func() bool { return true }
}

// stopRecorder counts the calls of a stop function and reports each one on a channel.
type stopRecorder struct {
	calls atomic.Int32
	ran   chan struct{}
}

func newStopRecorder() *stopRecorder {
	return &stopRecorder{ran: make(chan struct{}, 64)}
}

func (r *stopRecorder) stop() {
	r.calls.Add(1)
	r.ran <- struct{}{}
}

// waitRan waits until a stop function has run in another goroutine.
func (r *stopRecorder) waitRan(t *testing.T) {
	t.Helper()
	select {
	case <-r.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("stop function did not run")
	}
}

func newTestInvitation(t *testing.T, ctx context.Context, clock Clock, s Settings) *Invitation {
	t.Helper()
	inv, err := NewInvitation(ctx, 0, s, clock)
	if err != nil {
		t.Fatalf("NewInvitation: %v", err)
	}
	return inv
}

func openCode(t *testing.T, inv *Invitation) JoinCode {
	t.Helper()
	code, err := inv.Code()
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	return code
}

func proofOf(t *testing.T, code JoinCode) []byte {
	t.Helper()
	mac, err := code.NewcomerProof(joinTestBinding)
	if err != nil {
		t.Fatalf("NewcomerProof: %v", err)
	}
	return mac
}

// mustProve proves the code with the fixed binding and fails the test when the proof is refused.
func mustProve(t *testing.T, inv *Invitation, mac []byte) *Join {
	t.Helper()
	j, err := inv.Prove(joinTestBinding, mac)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	return j
}

// wantCode checks that err is an *Error with the code want.
func wantCode(t *testing.T, err error, want Code) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != want {
		t.Fatalf("error = %v, want code %s", err, want)
	}
}

// TestJoinDeadlineIsTheLaterOfLifetimeAndProof pins the deadline of a join that has not opened (VD-64):
// the later of the end of the lifetime and joinTimeAfterProof after the proof. The invitation ends at
// the lifetime, but a join that proved in time keeps holding the code until its deadline.
func TestJoinDeadlineIsTheLaterOfLifetimeAndProof(t *testing.T) {
	t.Parallel()
	const lifetime = 10 * time.Minute
	t.Run("an early proof ends with the lifetime", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, Settings{CodeLifetime: lifetime})
		clock.Advance(time.Minute)
		j := mustProve(t, inv, proofOf(t, openCode(t, inv)))
		if want := invitationStart.Add(lifetime); !j.deadline().Equal(want) {
			t.Fatalf("deadline = %v, want %v", j.deadline(), want)
		}
		clock.Advance(lifetime - time.Minute - time.Millisecond)
		if err := j.Err(); err != nil {
			t.Fatalf("join Err just before the deadline = %v, want nil", err)
		}
		clock.Advance(time.Millisecond)
		wantCode(t, inv.Err(), InvitationExpired)
		wantCode(t, j.Err(), TimedOut)
	})

	t.Run("a late proof ends joinTimeAfterProof after the proof", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, Settings{CodeLifetime: lifetime})
		clock.Advance(9 * time.Minute)
		j := mustProve(t, inv, proofOf(t, openCode(t, inv)))
		want := invitationStart.Add(9*time.Minute + joinTimeAfterProof)
		if got := j.deadline(); !got.Equal(want) {
			t.Fatalf("deadline = %v, want %v", got, want)
		}
		clock.Advance(lifetime - 9*time.Minute) // the invitation expires; the join does not
		wantCode(t, inv.Err(), InvitationExpired)
		if err := j.Err(); err != nil {
			t.Fatalf("join Err at the lifetime = %v, want nil", err)
		}
		// Move to 119,999 ms after the proof: the lifetime has already passed, so this is that much less.
		clock.Advance(joinTimeAfterProof - time.Millisecond - (lifetime - 9*time.Minute))
		if err := j.Err(); err != nil {
			t.Fatalf("join Err at 119,999 ms after the proof = %v, want nil", err)
		}
		clock.Advance(time.Millisecond)
		wantCode(t, j.Err(), TimedOut)
		wantCode(t, j.Open(), TimedOut)
	})
}

// wantOpen checks that the invitation is open.
func wantOpen(t *testing.T, inv *Invitation) {
	t.Helper()
	if err := inv.Err(); err != nil {
		t.Fatalf("Err = %v, want nil while open", err)
	}
}

// wantDoneClosed checks that Done is closed now.
func wantDoneClosed(t *testing.T, inv *Invitation) {
	t.Helper()
	select {
	case <-inv.Done():
	default:
		t.Fatal("Done is not closed after the end")
	}
}

// TestInvitationSingleUse checks that a code used for one join is refused for a second device (G-55).
func TestInvitationSingleUse(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	rec := newStopRecorder()
	inv.OnEnd(rec.stop)
	mac := proofOf(t, openCode(t, inv))

	j := mustProve(t, inv, mac)
	if err := j.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}

	_, err := inv.Prove(joinTestBinding, mac)
	wantCode(t, err, InvitationUsed)
	if n := rec.calls.Load(); n != 1 {
		t.Fatalf("stop calls = %d, want 1", n)
	}
	wantDoneClosed(t, inv)
	wantCode(t, j.Open(), InvitationUsed)
	wantCode(t, inv.Err(), InvitationUsed)
}

// TestInvitationOneJoinAtATime checks that a join in progress blocks other devices without
// counting as a failed proof, and that a release frees the code only before the opening.
func TestInvitationOneJoinAtATime(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	mac := proofOf(t, openCode(t, inv))

	j1 := mustProve(t, inv, mac)
	for n := 0; n < 3; n++ {
		_, err := inv.Prove(joinTestBinding, mac)
		wantCode(t, err, InvitationUsed)
	}
	if inv.failures != 0 {
		t.Fatalf("failures = %d, want 0: a join in progress is not a failed proof", inv.failures)
	}
	if err := j1.Err(); err != nil {
		t.Fatalf("join Err = %v, want nil while it may go on", err)
	}

	j1.Release()
	wantCode(t, j1.Err(), TimedOut)
	j2 := mustProve(t, inv, mac) // the code is usable again

	// a repeated release of the old join does not free the newer one
	j1.Release()
	_, err := inv.Prove(joinTestBinding, mac)
	wantCode(t, err, InvitationUsed)

	j2.Release()
	j3 := mustProve(t, inv, mac)
	if err := j3.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	// a release after the opening does not free the code
	j3.Release()
	wantCode(t, inv.Err(), InvitationUsed)
	_, err = inv.Prove(joinTestBinding, mac)
	wantCode(t, err, InvitationUsed)
}

// TestInvitationExpiresAtTenMinutes checks the expiry on a simulated clock (G-55, criterion 4).
func TestInvitationExpiresAtTenMinutes(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	rec := newStopRecorder()
	inv.OnEnd(rec.stop)
	code := openCode(t, inv)
	mac := proofOf(t, code)

	clock.Advance(600*time.Second - time.Millisecond) // 599,999 ms
	wantOpen(t, inv)
	if _, err := inv.Code(); err != nil {
		t.Fatalf("Code at 599,999 ms: %v", err)
	}
	if n := rec.calls.Load(); n != 0 {
		t.Fatalf("stop calls at 599,999 ms = %d, want 0", n)
	}

	clock.Advance(time.Millisecond) // 600,000 ms: the timer ends the invitation inside Advance
	if n := rec.calls.Load(); n != 1 {
		t.Fatalf("stop calls after the timer = %d, want 1", n)
	}
	wantDoneClosed(t, inv)
	_, err := inv.Code()
	wantCode(t, err, InvitationExpired)
	_, err = inv.Prove(joinTestBinding, mac)
	wantCode(t, err, InvitationExpired)
	wantCode(t, inv.Err(), InvitationExpired)
}

// TestInvitationExpiryUsesTheLifetime checks that another CodeLifetime is respected.
func TestInvitationExpiryUsesTheLifetime(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, Settings{CodeLifetime: time.Minute})
	clock.Advance(59*time.Second + 999*time.Millisecond)
	wantOpen(t, inv)
	clock.Advance(time.Millisecond)
	wantCode(t, inv.Err(), InvitationExpired)
}

// TestInvitationChecksTimeWithoutCallbacks checks that the methods refuse an expired
// code even when the clock never runs the timer.
func TestInvitationChecksTimeWithoutCallbacks(t *testing.T) {
	clock := newFakeClock(invitationStart)
	silent := silentClock{clock}
	inv := newTestInvitation(t, context.Background(), silent, DefaultSettings())
	rec := newStopRecorder()
	inv.OnEnd(rec.stop)
	mac := proofOf(t, openCode(t, inv))

	clock.Advance(600*time.Second - time.Millisecond)
	wantOpen(t, inv)
	clock.Advance(time.Millisecond)
	if n := rec.calls.Load(); n != 0 {
		t.Fatalf("stop calls = %d, want 0: the timer never runs", n)
	}
	_, err := inv.Prove(joinTestBinding, mac)
	wantCode(t, err, InvitationExpired)
	if n := rec.calls.Load(); n != 1 {
		t.Fatalf("stop calls after the refresh = %d, want 1", n)
	}
	wantDoneClosed(t, inv)
}

// TestElapsedWithWallTimeOnly checks elapsed for times without a monotonic reading.
func TestElapsedWithWallTimeOnly(t *testing.T) {
	if got := elapsed(invitationStart, invitationStart.Add(time.Hour)); got != time.Hour {
		t.Fatalf("elapsed = %v, want 1h", got)
	}
	from := time.Now()
	if got := elapsed(from, from.Round(0).Add(time.Hour)); got != time.Hour {
		t.Fatalf("elapsed to a wall-clock time = %v, want 1h", got)
	}
	if got := elapsed(from, from.Add(time.Minute)); got != time.Minute {
		t.Fatalf("elapsed with monotonic readings = %v, want 1m", got)
	}
}

// TestJoinTimesAfterProof checks the 120 s of a proved join (G-55, criterion 4).
func TestJoinTimesAfterProof(t *testing.T) {
	t.Parallel()
	t.Run("a join proved before the expiry may open after it", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		mac := proofOf(t, openCode(t, inv))
		clock.Advance(599*time.Second + 999*time.Millisecond)
		j := mustProve(t, inv, mac)
		clock.Advance(time.Millisecond) // the invitation expires now
		wantCode(t, inv.Err(), InvitationExpired)
		if err := j.Err(); err != nil {
			t.Fatalf("join Err after the expiry = %v, want nil", err)
		}
		if err := j.Open(); err != nil {
			t.Fatalf("Open after the expiry: %v", err)
		}
		wantCode(t, inv.Err(), InvitationUsed)
	})

	t.Run("a late join that does not open in 120 s times out", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		mac := proofOf(t, openCode(t, inv))
		clock.Advance(9*time.Minute + 30*time.Second) // after this proof, 120 s end later than the lifetime
		j := mustProve(t, inv, mac)
		clock.Advance(120*time.Second - time.Millisecond)
		if err := j.Err(); err != nil {
			t.Fatalf("join Err at 119,999 ms = %v, want nil", err)
		}
		clock.Advance(time.Millisecond)
		wantCode(t, j.Err(), TimedOut)
		wantCode(t, j.Open(), TimedOut)
		wantCode(t, inv.Err(), InvitationExpired) // the lifetime ended the invitation before
	})

	t.Run("a silent early join does not block the next device before the lifetime", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, Settings{CodeLifetime: 3 * time.Minute})
		mac := proofOf(t, openCode(t, inv))
		j := mustProve(t, inv, mac)
		clock.Advance(120 * time.Second) // the join is still in its window: its deadline is the lifetime, 3 min
		if err := j.Err(); err != nil {
			t.Fatalf("join Err at 120 s = %v, want nil", err)
		}
		j.Release()
		wantCode(t, j.Err(), TimedOut)
		wantOpen(t, inv)
		j2 := mustProve(t, inv, mac) // a released join does not block the next device
		if err := j2.Open(); err != nil {
			t.Fatalf("Open of the next join: %v", err)
		}
		wantCode(t, inv.Err(), InvitationUsed)
	})

	t.Run("the 120 s do not apply after Open", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		mac := proofOf(t, openCode(t, inv))
		j := mustProve(t, inv, mac)
		if err := j.Open(); err != nil {
			t.Fatalf("Open: %v", err)
		}
		clock.Advance(300 * time.Second)
		if err := j.Err(); err != nil {
			t.Fatalf("Err after Open = %v, want nil", err)
		}
	})
}

// TestFailedProofsEndTheInvitation checks the limit of 5 failed proofs (G-55, criterion 5).
func TestFailedProofsEndTheInvitation(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	rec := newStopRecorder()
	inv.OnEnd(rec.stop)
	mac := proofOf(t, openCode(t, inv))

	flipped := bytes.Clone(mac)
	flipped[0] ^= 0xff
	mistakes := [][]byte{nil, mac[:31], make([]byte, 32), flipped}
	for k, bad := range mistakes {
		if k == 2 {
			// a join that was released does not reset the count
			j := mustProve(t, inv, mac)
			j.Release()
		}
		_, err := inv.Prove(joinTestBinding, bad)
		wantCode(t, err, WrongCode)
		wantOpen(t, inv)
	}
	if n := rec.calls.Load(); n != 0 {
		t.Fatalf("stop calls after 4 failed proofs = %d, want 0", n)
	}

	_, err := inv.Prove(joinTestBinding, append(bytes.Clone(mac), 0)) // 33 bytes
	wantCode(t, err, WrongCode)
	wantCode(t, inv.Err(), TooManyAttempts)
	wantDoneClosed(t, inv)
	if n := rec.calls.Load(); n != 1 {
		t.Fatalf("stop calls after 5 failed proofs = %d, want 1", n)
	}
	_, err = inv.Prove(joinTestBinding, mac)
	wantCode(t, err, TooManyAttempts)
}

// TestCancelAndContextEnd checks a cancel and the end of the context (G-55, criterion 6).
func TestCancelAndContextEnd(t *testing.T) {
	t.Run("cancel ends the invitation and a join that has not opened", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		rec := newStopRecorder()
		inv.OnEnd(rec.stop)
		mac := proofOf(t, openCode(t, inv))
		j := mustProve(t, inv, mac)

		inv.Cancel()
		wantCode(t, inv.Err(), InvitationCancelled)
		wantCode(t, j.Err(), InvitationCancelled)
		inv.Cancel()
		wantCode(t, inv.Err(), InvitationCancelled)
		if n := rec.calls.Load(); n != 1 {
			t.Fatalf("stop calls = %d, want 1", n)
		}
		wantCode(t, j.Open(), InvitationCancelled)
		wantDoneClosed(t, inv)
	})

	t.Run("the end of the context ends the invitation", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		ctx, cancel := context.WithCancel(context.Background())
		inv := newTestInvitation(t, ctx, clock, DefaultSettings())
		rec := newStopRecorder()
		inv.OnEnd(rec.stop)
		mac := proofOf(t, openCode(t, inv))
		j := mustProve(t, inv, mac)

		cancel()
		select {
		case <-inv.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("Done is not closed after the end of the context")
		}
		rec.waitRan(t)
		wantCode(t, inv.Err(), InvitationCancelled)
		wantCode(t, j.Err(), InvitationCancelled)
		if n := rec.calls.Load(); n != 1 {
			t.Fatalf("stop calls = %d, want 1", n)
		}
	})

	t.Run("cancel after the expiry keeps the reason and stops a join that has not opened", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		rec := newStopRecorder()
		inv.OnEnd(rec.stop)
		mac := proofOf(t, openCode(t, inv))
		clock.Advance(599*time.Second + 999*time.Millisecond)
		j := mustProve(t, inv, mac)
		clock.Advance(time.Millisecond)
		wantCode(t, inv.Err(), InvitationExpired)

		inv.Cancel()
		wantCode(t, inv.Err(), InvitationExpired)
		wantCode(t, j.Err(), InvitationCancelled)
		if n := rec.calls.Load(); n != 1 {
			t.Fatalf("stop calls = %d, want 1", n)
		}
	})

	t.Run("the end of the context after the expiry stops a join that has not opened", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		inv := newTestInvitation(t, ctx, clock, DefaultSettings())
		mac := proofOf(t, openCode(t, inv))
		clock.Advance(599*time.Second + 999*time.Millisecond)
		j := mustProve(t, inv, mac)
		clock.Advance(time.Millisecond)
		wantCode(t, inv.Err(), InvitationExpired)

		cancel()
		wantCode(t, j.Err(), InvitationCancelled)
		wantCode(t, inv.Err(), InvitationExpired)
	})

	t.Run("cancel after Open leaves the join, but the end of the context does not", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		inv := newTestInvitation(t, ctx, clock, DefaultSettings())
		mac := proofOf(t, openCode(t, inv))
		j := mustProve(t, inv, mac)
		if err := j.Open(); err != nil {
			t.Fatalf("Open: %v", err)
		}
		inv.Cancel()
		if err := j.Err(); err != nil {
			t.Fatalf("join Err after Open and Cancel = %v, want nil", err)
		}
		wantCode(t, inv.Err(), InvitationUsed)

		cancel()
		wantCode(t, j.Err(), InvitationCancelled)
	})

	t.Run("OnEnd after the end runs at once", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		inv.Cancel()
		ran := false
		inv.OnEnd(func() { ran = true })
		if !ran {
			t.Fatal("OnEnd after the end did not run its stop function at once")
		}
	})

	t.Run("refused construction and the system clock", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := NewInvitation(ctx, 0, DefaultSettings(), nil)
		wantCode(t, err, InvitationCancelled)
		_, err = NewInvitation(context.Background(), 0, Settings{}, nil)
		wantCode(t, err, InvalidSettings)
		_, err = NewInvitation(context.Background(), 0, Settings{CodeLifetime: -time.Second}, nil)
		wantCode(t, err, InvalidSettings)

		inv, err := NewInvitation(context.Background(), 10, DefaultSettings(), nil)
		if err != nil {
			t.Fatalf("NewInvitation with the system clock: %v", err)
		}
		if got := openCode(t, inv).Region(); got != 10 {
			t.Fatalf("Region = %d, want 10", got)
		}
		inv.Cancel()
		wantCode(t, inv.Err(), InvitationCancelled)
	})
}

// TestInvitationIsNotStored checks that a restart does not bring back an old code (G-55, criterion 6).
func TestInvitationIsNotStored(t *testing.T) {
	clock := newFakeClock(invitationStart)
	first := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	code := openCode(t, first)
	mac := proofOf(t, code)
	j := mustProve(t, first, mac)
	first.Cancel()

	// the restart: a new invitation with a new code refuses the old proof
	second := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	_, err := second.Prove(joinTestBinding, mac)
	wantCode(t, err, WrongCode)

	// the types have no exported fields, so they are marshalled inside a struct that has some
	raw, err := json.Marshal(struct{ Invitation *Invitation }{first})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	rawJoin, err := json.Marshal(struct{ Join *Join }{j})
	if err != nil {
		t.Fatalf("json.Marshal of the join: %v", err)
	}
	assertNoSecret(t, code, mac, nil, []any{first, j}, [][]byte{raw, rawJoin})
}

// TestNoStorageOrNetworkImports checks that the files that read and check a code import no
// storage and no network. A code is therefore checked before any connection.
func TestNoStorageOrNetworkImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, name := range []string{"joincode.go", "settings.go", "invitation.go"} {
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("import path of %s: %v", name, err)
			}
			if forbiddenImport(path) {
				t.Errorf("%s imports %s, which is storage or network", name, path)
			}
		}
	}
}

// forbiddenImport reports whether a package gives storage or network access.
func forbiddenImport(path string) bool {
	return path == "os" || path == "io/fs" || path == "io/ioutil" || path == "net" ||
		strings.HasPrefix(path, "net/") || strings.HasPrefix(path, "database/")
}

// inviteSecretForms returns the forms in which the secret and the proof must not appear:
// the text of the code, and the bytes as hex, base64 and a decimal list.
func inviteSecretForms(code JoinCode, mac []byte) []string {
	forms := []string{code.Text()}
	for _, b := range [][]byte{code.secret[:], mac} {
		h := hex.EncodeToString(b)
		forms = append(forms, h, strings.ToUpper(h), base64.StdEncoding.EncodeToString(b))
		forms = append(forms, byteListForms(b)...)
	}
	return forms
}

// assertNoSecret checks that neither the error texts, the fmt output, the slog output of
// both handlers nor the extra raw outputs hold a form of the secret or of the proof.
func assertNoSecret(t *testing.T, code JoinCode, mac []byte, errs []error, values []any, raw [][]byte) {
	t.Helper()
	var out bytes.Buffer
	for _, err := range errs {
		_, _ = fmt.Fprintf(&out, "%v %+v %#v %s\n", err, err, err, err.Error())
	}
	for _, v := range values {
		_, _ = fmt.Fprintf(&out, "%v %+v %#v\n", v, v, v)
	}
	for _, r := range raw {
		_, _ = out.Write(r)
		_, _ = out.WriteString("\n")
	}
	for _, l := range []*slog.Logger{
		slog.New(slog.NewTextHandler(&out, nil)),
		slog.New(slog.NewJSONHandler(&out, nil)),
	} {
		for _, err := range errs {
			l.Info("ended", "err", err)
		}
		for _, v := range values {
			l.Info("value", "v", v)
		}
	}
	for _, form := range inviteSecretForms(code, mac) {
		if bytes.Contains(out.Bytes(), []byte(form)) {
			t.Errorf("output holds a form of the secret or the proof (%d bytes of form)", len(form))
		}
	}
}

// TestNoSecretInErrors checks that no error, log line or format of an ended invitation
// holds the secret, for each reason (G-55, criterion 7).
func TestNoSecretInErrors(t *testing.T) {
	t.Run("used", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		code := openCode(t, inv)
		mac := proofOf(t, code)
		j := mustProve(t, inv, mac)
		if err := j.Open(); err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, err := inv.Prove(joinTestBinding, mac)
		wantCode(t, err, InvitationUsed)
		wantCode(t, inv.Err(), InvitationUsed)
		assertNoSecret(t, code, mac, []error{err, inv.Err()}, []any{inv, j}, nil)
	})

	t.Run("expired", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		code := openCode(t, inv)
		mac := proofOf(t, code)
		clock.Advance(599*time.Second + 999*time.Millisecond)
		j := mustProve(t, inv, mac)
		clock.Advance(time.Millisecond)
		err := inv.Err()
		wantCode(t, err, InvitationExpired)
		_, err2 := inv.Code()
		wantCode(t, err2, InvitationExpired)
		assertNoSecret(t, code, mac, []error{err, err2}, []any{inv, j}, nil)
	})

	t.Run("too many attempts", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		code := openCode(t, inv)
		mac := proofOf(t, code)
		var last error
		for n := 0; n < maxFailedProofs; n++ {
			_, last = inv.Prove(joinTestBinding, nil)
		}
		wantCode(t, last, WrongCode)
		end := inv.Err()
		wantCode(t, end, TooManyAttempts)
		assertNoSecret(t, code, mac, []error{last, end}, []any{inv}, nil)
	})

	t.Run("cancelled", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		code := openCode(t, inv)
		mac := proofOf(t, code)
		j := mustProve(t, inv, mac)
		inv.Cancel()
		jerr := j.Err()
		wantCode(t, jerr, InvitationCancelled)
		wantCode(t, inv.Err(), InvitationCancelled)
		assertNoSecret(t, code, mac, []error{jerr, inv.Err()}, []any{inv, j}, nil)
	})

	t.Run("wrong code", func(t *testing.T) {
		clock := newFakeClock(invitationStart)
		inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
		code := openCode(t, inv)
		mac := proofOf(t, code)
		_, err := inv.Prove(joinTestBinding, nil)
		wantCode(t, err, WrongCode)
		assertNoSecret(t, code, mac, []error{err}, []any{inv}, nil)
	})
}

// TestCodeWithChangedSecretIsRefused checks that a code with a correct checksum and another
// secret parses, and that its proof is refused (G-51, criterion 2).
func TestCodeWithChangedSecretIsRefused(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	mac := proofOf(t, openCode(t, inv))

	head := []byte{joinCodeVersion, 0, 0}
	head = append(head, bytes.Repeat([]byte{0x41}, joinSecretLength)...)
	raw := append(head, joinCodeChecksum(head)...)
	forged, err := ParseJoinCode(encodeText(raw), nil)
	if err != nil {
		t.Fatalf("a code with a correct checksum must parse: %v", err)
	}
	forgedMAC := proofOf(t, forged)
	_, err = inv.Prove(joinTestBinding, forgedMAC)
	wantCode(t, err, WrongCode)
	wantOpen(t, inv)
	mustProve(t, inv, mac) // the real code still works
}

// vectorMillis reads an 8-byte big-endian count of milliseconds from a vector.
func vectorMillis(t *testing.T, b []byte) int64 {
	t.Helper()
	if len(b) != 8 {
		t.Fatalf("time input has %d bytes, want 8", len(b))
	}
	// binary.Read decodes straight into an int64, so no unchecked conversion is needed
	var v int64
	if err := binary.Read(bytes.NewReader(b), binary.BigEndian, &v); err != nil {
		t.Fatalf("decode time input: %v", err)
	}
	if v < 0 {
		t.Fatalf("time input %d is negative", v)
	}
	return v
}

// TestInvitationVectors checks the invalid invitation vectors of groups.json (G-55).
func TestInvitationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../doc/vectors/groups.json")
	if err != nil {
		t.Fatalf("read the vectors: %v", err)
	}
	var file struct {
		Invalid []struct {
			Name   string          `json:"name"`
			Rule   string          `json:"rule"`
			Inputs []joinTestInput `json:"inputs"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse the vectors: %v", err)
	}
	wanted := map[string]bool{
		"invitation-used-twice":          true,
		"invitation-after-ten-minutes":   true,
		"invitation-after-five-failures": true,
		"invitation-cancelled":           true,
	}
	found := 0
	for _, v := range file.Invalid {
		if !wanted[v.Name] {
			continue
		}
		found++
		t.Run(v.Name, func(t *testing.T) {
			inputs := make(map[string][]byte, len(v.Inputs))
			for _, in := range v.Inputs {
				b, err := hex.DecodeString(in.Hex)
				if err != nil {
					t.Fatalf("input %s: %v", in.Name, err)
				}
				inputs[in.Name] = b
			}
			created := vectorMillis(t, inputs["created_ms"])
			now := vectorMillis(t, inputs["now_ms"])
			clock := newFakeClock(time.UnixMilli(created))
			inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
			mac := proofOf(t, openCode(t, inv))
			clock.Advance(time.Duration(now-created) * time.Millisecond)

			if len(inputs["used"]) == 1 && inputs["used"][0] == 1 {
				j := mustProve(t, inv, mac)
				if err := j.Open(); err != nil {
					t.Fatalf("Open: %v", err)
				}
			}
			if len(inputs["cancelled"]) == 1 && inputs["cancelled"][0] == 1 {
				inv.Cancel()
			}
			if len(inputs["failures"]) != 1 {
				t.Fatal("failures input has the wrong length")
			}
			for range int(inputs["failures"][0]) {
				_, _ = inv.Prove(joinTestBinding, nil)
			}
			_, err := inv.Prove(joinTestBinding, mac)
			wantCode(t, err, Code(v.Rule))
		})
	}
	if found != len(wanted) {
		t.Fatalf("found %d of the %d invitation vectors", found, len(wanted))
	}
}

// thousands writes n with a comma between each group of three digits, as the specification does.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// TestGroupsSpecMatchesConstants checks that the G-55 paragraph states the values of the code (criterion 4 and 5).
func TestGroupsSpecMatchesConstants(t *testing.T) {
	raw, err := os.ReadFile("../../doc/PEER_GROUPS_SPEC.md")
	if err != nil {
		t.Fatalf("read the specification: %v", err)
	}
	var line string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "**G-55 Invitation.**") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("the G-55 paragraph is not in the specification")
	}
	for _, want := range []string{
		thousands(DefaultSettings().CodeLifetime.Milliseconds()) + " ms",
		fmt.Sprintf("%d failed proofs", maxFailedProofs),
		fmt.Sprintf("%d s", int64(joinTimeAfterProof/time.Second)),
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the G-55 paragraph lacks %q", want)
		}
	}
}

// TestConcurrentProofs checks that exactly one of many simultaneous proofs gets a join.
func TestConcurrentProofs(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	mac := proofOf(t, openCode(t, inv))

	const n = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	var won atomic.Int32
	errs := make([]error, n)
	for k := range n {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			<-start
			j, err := inv.Prove(joinTestBinding, mac)
			if err == nil && j != nil {
				won.Add(1)
				return
			}
			errs[k] = err
		}(k)
	}
	close(start)
	wg.Wait()
	if got := won.Load(); got != 1 {
		t.Fatalf("joins = %d, want exactly 1", got)
	}
	for k, err := range errs {
		if err == nil {
			continue
		}
		var e *Error
		if !errors.As(err, &e) || e.Code != InvitationUsed {
			t.Errorf("refused proof %d = %v, want INVITATION_USED", k, err)
		}
	}
}

// TestInvitationConcurrentUse checks that cancel, state reads, OnEnd and proofs at the same time
// are safe, and that each stop function runs exactly once.
func TestInvitationConcurrentUse(t *testing.T) {
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, context.Background(), clock, DefaultSettings())
	mac := proofOf(t, openCode(t, inv))

	recs := make([]*stopRecorder, 10)
	for k := range recs {
		recs[k] = newStopRecorder()
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for k := range 30 {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			<-start
			switch {
			case k < 10:
				inv.OnEnd(recs[k].stop)
			case k < 20:
				_, _ = inv.Prove(joinTestBinding, mac)
			case k < 25:
				inv.Cancel()
			default:
				_ = inv.Err()
				_, _ = inv.Code()
				select {
				case <-inv.Done():
				default:
				}
			}
		}(k)
	}
	close(start)
	wg.Wait()

	wantCode(t, inv.Err(), InvitationCancelled)
	wantDoneClosed(t, inv)
	for k, rec := range recs {
		if n := rec.calls.Load(); n != 1 {
			t.Errorf("stop function %d ran %d times, want 1", k, n)
		}
	}
}
