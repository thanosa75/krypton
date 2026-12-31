// Invitation of one joining code: single use, expiry, failed proofs and cancel (G-55, N-10).
//
// Inputs: the context of the app (its end cancels the invitation), the relay
// region and the settings (CodeLifetime) given by the caller, the clock, the
// session binding and the MAC of the newcomer, which the caller takes from the
// connection (Prove), and the time of the connection (Join.Err, Join.Open).
// Outputs: the joining code while the invitation is open, the reason of its end
// as an *Error with a code from error.go, a Join for each connection that proved
// the code, and the stop functions given to OnEnd, which the owner of a listener
// calls when the invitation ends.
// Calls to other components: the clock (Now and AfterFunc), the context (Err and
// AfterFunc), NewcomerProof of joincode.go, and the stop functions given to OnEnd
// and to the clock. No network, no storage, no log. An invitation lives in
// memory only: after a restart there is no invitation, so an old code is refused.
package peer

import (
	"context"
	"crypto/hmac"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

const (
	maxFailedProofs    = 5                 // G-55
	joinTimeAfterProof = 120 * time.Second // G-55: a proved join may finish within this time
	invitationHidden   = "invitation (hidden)"
)

// Invitation is one joining code that works once and only for a limited time (G-55).
// Every method first refreshes the state, so the limits hold even when a timer
// or a context callback comes late. All fields are guarded by mu.
type Invitation struct {
	mu        sync.Mutex
	ctx       context.Context
	clock     Clock
	created   time.Time
	lifetime  time.Duration
	code      JoinCode // zero after the end
	failures  int      // failed proofs; a join in progress is not a failure
	active    *Join    // the last join that proved the code
	ended     bool
	reason    Code
	done      chan struct{}
	onEnd     []func() // stop functions waiting for the end
	pending   []func() // stop functions to run once mu is released
	stopTimer func() bool
	stopCtx   func() bool
}

// Join is one connection that has proved the code. It holds the invitation
// until it is released or opened, or until its deadline (deadline).
type Join struct {
	inv      *Invitation
	proved   time.Time
	opened   bool
	released bool
	stopped  bool // a cancel ended it before it opened (VD-50)
}

// NewInvitation makes an invitation with a new random code. region 0 means the
// local network only. A nil clock is the system clock. The end of ctx, for
// example when the app closes, cancels the invitation. The clock must not run
// the callback of AfterFunc before AfterFunc returns, because this constructor
// holds mu while it starts the timer.
func NewInvitation(ctx context.Context, region uint16, s Settings, clock Clock) (*Invitation, error) {
	if s.CodeLifetime <= 0 {
		return nil, &Error{Code: InvalidSettings}
	}
	if ctx.Err() != nil {
		return nil, &Error{Code: InvitationCancelled}
	}
	if clock == nil {
		clock = systemClock{}
	}
	code, err := newJoinCode(region)
	if err != nil {
		return nil, fmt.Errorf("new invitation: %w", err)
	}
	i := &Invitation{
		ctx:      ctx,
		clock:    clock,
		created:  clock.Now(),
		lifetime: s.CodeLifetime,
		code:     code,
		done:     make(chan struct{}),
	}
	i.mu.Lock()
	i.stopTimer = clock.AfterFunc(s.CodeLifetime, i.onTimer)
	i.stopCtx = context.AfterFunc(ctx, i.Cancel)
	i.mu.Unlock()
	return i, nil
}

// Code returns the joining code while the invitation is open. After the end it
// returns the zero JoinCode and the reason.
func (i *Invitation) Code() (JoinCode, error) {
	i.lock()
	defer i.unlock()
	if i.ended {
		return JoinCode{}, &Error{Code: i.reason}
	}
	return i.code, nil
}

// OnEnd registers stop, which runs once when the invitation ends. If the
// invitation has ended already, stop runs at once. The owner of a listener
// closes it here. The listener is closed, but a connection that has proved the
// code is not.
func (i *Invitation) OnEnd(stop func()) {
	i.lock()
	defer i.unlock()
	if i.ended {
		i.pending = append(i.pending, stop)
		return
	}
	i.onEnd = append(i.onEnd, stop)
}

// Done returns a channel that is closed at the end. The channel may close a
// little before the stop functions of OnEnd have returned: they run after mu is released.
func (i *Invitation) Done() <-chan struct{} {
	i.lock()
	defer i.unlock()
	return i.done
}

// Err returns nil while the invitation is open, and then an *Error with the reason.
func (i *Invitation) Err() error {
	i.lock()
	defer i.unlock()
	if !i.ended {
		return nil
	}
	return &Error{Code: i.reason}
}

// Cancel ends an open invitation. It also stops a proved join that has not
// opened. This narrows G-55 as VD-50 of doc/DECISIONS.md records: the person who
// cancels is the one who would have to approve the join, so finishing it serves
// nobody. A cancel after the expiry keeps the reason INVITATION_EXPIRED, but
// still stops such a join. After Open, Cancel has no effect.
func (i *Invitation) Cancel() {
	now := i.lock()
	defer i.unlock()
	if j := i.active; j != nil && j.liveLocked(now) {
		j.stopped = true
	}
	i.endLocked(InvitationCancelled)
}

// Prove checks the newcomer's MAC of the binding against the code (G-51). The
// checks run in this order: the end of the invitation, a join in progress
// (INVITATION_USED, not counted as a failed proof, N-23), then the MAC. A wrong
// MAC of any length, nil included, is a failed proof and gives WRONG_CODE. The
// fifth failed proof also ends the invitation with TOO_MANY_ATTEMPTS. A right
// MAC gives the join, which holds the invitation from now on.
func (i *Invitation) Prove(b JoinBinding, mac []byte) (*Join, error) {
	now := i.lock()
	defer i.unlock()
	if i.ended {
		return nil, &Error{Code: i.reason}
	}
	if j := i.active; j != nil && j.liveLocked(now) {
		return nil, &Error{Code: InvitationUsed}
	}
	want, err := i.code.NewcomerProof(b)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(mac, want) {
		i.failures++
		if i.failures >= maxFailedProofs {
			i.endLocked(TooManyAttempts)
		}
		return nil, &Error{Code: WrongCode}
	}
	i.active = &Join{inv: i, proved: now}
	return i.active, nil
}

// Format writes a fixed text for every verb, so that no verb shows the code.
func (i *Invitation) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, invitationHidden)
}

// LogValue gives the same fixed text to slog.
func (i *Invitation) LogValue() slog.Value {
	return slog.StringValue(invitationHidden)
}

// Open is called directly before JOIN_OPEN is sent. It uses up the invitation.
// It returns what Err would return, unless this join has opened already.
// Opening after the expiry is allowed for a join that proved in time: its reason
// then becomes INVITATION_USED, because used comes before the time in the order of reasons.
func (j *Join) Open() error {
	now := j.inv.lock()
	defer j.inv.unlock()
	if j.opened {
		return &Error{Code: InvitationUsed}
	}
	if err := j.stateLocked(now); err != nil {
		return err
	}
	j.opened = true
	if j.inv.ended {
		j.inv.reason = InvitationUsed
	} else {
		j.inv.endLocked(InvitationUsed)
	}
	return nil
}

// Release is called when the connection was lost. Before Open the code can be
// used again. After Open it has no effect. A repeated call has no effect either,
// and a release of an old join does not free a newer one, because each join
// sets only its own flag.
func (j *Join) Release() {
	j.inv.lock()
	defer j.inv.unlock()
	if !j.opened {
		j.released = true
	}
}

// deadline is the time at which a join that has not opened ends by time: the later of the end of
// the invitation and joinTimeAfterProof after its proof (VD-64). A waiting join sets its timer to
// this instant. The fields it reads do not change after NewInvitation, so no lock is needed.
func (j *Join) deadline() time.Time {
	d := j.proved.Add(joinTimeAfterProof)
	if end := j.inv.created.Add(j.inv.lifetime); end.After(d) {
		d = end
	}
	return d
}

// timeUpLocked reports whether both windows have passed: the lifetime of the code and the
// joinTimeAfterProof after the proof. It is the same test as the deadline. It must hold the lock of the invitation.
func (j *Join) timeUpLocked(now time.Time) bool {
	return elapsed(j.proved, now) >= joinTimeAfterProof && elapsed(j.inv.created, now) >= j.inv.lifetime
}

// Err returns nil while the join may go on. Otherwise it gives INVITATION_CANCELLED
// when the context has ended or a cancel stopped the join, and TIMED_OUT when the join
// was released, or when the deadline (deadline) has passed before it opened.
func (j *Join) Err() error {
	now := j.inv.lock()
	defer j.inv.unlock()
	return j.stateLocked(now)
}

// stateLocked gives the state of the join. It must hold the lock of the invitation.
// The deadline applies only before Open: after it, the join has sent JOIN_OPEN and is not stopped by time.
func (j *Join) stateLocked(now time.Time) error {
	if j.inv.ctx.Err() != nil || j.stopped {
		return &Error{Code: InvitationCancelled}
	}
	if j.opened {
		return nil
	}
	if j.released || j.timeUpLocked(now) {
		return &Error{Code: TimedOut}
	}
	return nil
}

// liveLocked reports whether the join still holds the invitation: it has not
// been released or opened, and the deadline has not passed. It must hold the lock of the invitation.
func (j *Join) liveLocked(now time.Time) bool {
	return !j.released && !j.opened && !j.timeUpLocked(now)
}

// lock takes mu and refreshes the state at the current time, which it returns.
// The caller must call unlock.
func (i *Invitation) lock() time.Time {
	i.mu.Lock()
	now := i.clock.Now()
	i.refreshLocked(now)
	return now
}

// unlock releases mu and then runs the stop functions that the end left
// pending. A stop function may call back into the invitation, so it runs without mu.
func (i *Invitation) unlock() {
	stops := i.pending
	i.pending = nil
	i.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
}

// refreshLocked ends an open invitation whose context has ended or whose time has run
// out. The context is checked first. It must hold mu.
func (i *Invitation) refreshLocked(now time.Time) {
	if i.ended {
		return
	}
	if i.ctx.Err() != nil {
		i.endLocked(InvitationCancelled)
		return
	}
	if elapsed(i.created, now) >= i.lifetime {
		i.endLocked(InvitationExpired)
	}
}

// onTimer is the callback of the timer. It ends an open invitation with
// INVITATION_EXPIRED, unless the context has ended first, which gives the cancel reason.
func (i *Invitation) onTimer() {
	i.mu.Lock()
	defer i.unlock()
	if i.ctx.Err() != nil {
		i.endLocked(InvitationCancelled)
		return
	}
	i.endLocked(InvitationExpired)
}

// endLocked ends an open invitation with reason. It must hold mu. It drops the
// code, stops the timer and the context callback, closes Done and moves the
// stop functions of OnEnd to pending, to run after mu is released.
func (i *Invitation) endLocked(reason Code) {
	if i.ended {
		return
	}
	i.ended = true
	i.reason = reason
	i.code = JoinCode{}
	i.stopTimer()
	i.stopCtx()
	close(i.done)
	i.pending = append(i.pending, i.onEnd...)
	i.onEnd = nil
}

// elapsed returns the time from one instant to another. It takes the larger of the
// monotonic and the wall-clock difference. The monotonic clock can stand still
// while a computer sleeps, and the wall clock can be set back.
func elapsed(from, now time.Time) time.Duration {
	d := now.Sub(from)
	if w := now.Round(0).Sub(from.Round(0)); w > d {
		d = w
	}
	return d
}
