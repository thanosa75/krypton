package peer

// Inputs: the Identity of this device (its session part, read from the store), the
// relay regions of the signed member list (Group), the relay list in use (List), the
// Settings, a Clock, and the probe of one region. Outputs: RegionState (the three
// regions of N-30 and the ones that answer, in order), the definitions of the usable
// regions for the node (Relays), a channel that closes at the next change, CodeNoRelay
// through RegionState.Err and Check, and one Info log line per change of the usable
// regions, with region numbers only. Calls: regionorder.go (order, slots, netRegions),
// regionprobe.go (regionProbe, probeError), store.go (readItem), settings.go (Clock),
// node.go (stoppedError). Timers only wake the worker goroutine; every evaluation runs
// under evalMu, in the worker or in a caller of Update or Check.

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"time"
)

// errNoUsableRegion is the cause of CodeNoRelay in RegionState.Err.
var errNoUsableRegion = errors.New("no relay region can be reached")

// regionRetryPause is the wait between two attempts on the home region while RegionTimeout
// runs, 1 s. The home region counts as lost only when no attempt answers in that time.
const regionRetryPause = time.Second

// RegionsConfig is what OpenRegions needs for one group.
type RegionsConfig struct {
	Identity *Identity     // gives the session part, from which the order is derived (N-30)
	Group    []uint16      // relay regions of the signed member list, in order
	List     []RelayRegion // the relay list in use
	Logger   *slog.Logger
	Settings Settings
	Clock    Clock // nil means the system clock

	// pause waits d between two attempts on the home region. Nil waits on Clock. Tests replace it.
	pause func(ctx context.Context, d time.Duration) error
}

// RegionState is the state of the three regions of a group.
type RegionState struct {
	Order  []uint16 // the three regions of N-30, in order
	Usable []uint16 // those that answer, in the same order; the first is the home region (N-31)
}

// Err returns CodeNoRelay when no region answers, else nil.
func (s RegionState) Err() error {
	if len(s.Usable) == 0 {
		return &Error{Code: CodeNoRelay, Err: errNoUsableRegion}
	}
	return nil
}

// Regions follows the three relay regions of one group (N-31, N-34). It is safe for
// concurrent use. Create it with OpenRegions and end it with Close.
type Regions struct {
	clock    Clock
	logger   *slog.Logger
	settings Settings
	probe    regionProbe
	pause    func(ctx context.Context, d time.Duration) error

	life       context.Context
	cancelLife context.CancelFunc
	wake       chan struct{} // holds at most one pending wake of the worker
	wg         sync.WaitGroup

	// evalMu serialises the evaluations and guards the fields below. Only code that holds
	// evalMu writes r.state, so it may read r.state without mu.
	evalMu    sync.Mutex
	session   []byte           // private copy of the session part; cleared by Close
	order     []uint16         // the three regions of N-30
	all       []NetRelayRegion // definitions of order, same index
	backoff   time.Duration    // wait before the next probe while no region answers
	nextHome  time.Time        // next check of the home region; zero means none
	nextFull  time.Time        // next probe of all three regions; zero means none
	stopTimer func() bool

	mu      sync.Mutex // guards the fields below
	state   RegionState
	relays  []NetRelayRegion // definitions for the node (Relays)
	changed chan struct{}    // closed at the next change of state or definitions
	closed  bool
}

// OpenRegions reads the session part, probes the three regions of the group once and
// starts following them. No answering region is not an error: RegionState.Err reports it.
func OpenRegions(ctx context.Context, cfg RegionsConfig) (*Regions, error) {
	return openRegions(ctx, cfg, newRegionProbe(nil))
}

// openRegions is OpenRegions with the probe as a parameter, so that tests can give a fake one.
func openRegions(ctx context.Context, cfg RegionsConfig, probe regionProbe) (*Regions, error) {
	if cfg.Logger == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNoRegionLogger}
	}
	if err := cfg.Settings.validate(); err != nil {
		return nil, err
	}
	session, err := readSessionPart(ctx, cfg.Identity)
	if err != nil {
		return nil, err
	}
	order, all, err := orderAndDefs(session, cfg.Group, cfg.List)
	if err != nil {
		clear(session)
		return nil, err
	}

	r := newRegions(cfg, probe, session)
	r.evalMu.Lock()
	defer r.evalMu.Unlock()
	if err := r.evaluateLocked(ctx, order, all, 0); err != nil {
		r.cancelLife()
		clear(session)
		return nil, err
	}
	r.wg.Add(1)
	go r.work()
	return r, nil
}

// newRegions returns a Regions with no state yet and no worker.
func newRegions(cfg RegionsConfig, probe regionProbe, session []byte) *Regions {
	clock := cfg.Clock
	if clock == nil {
		clock = systemClock{}
	}
	life, cancel := context.WithCancel(context.Background())
	r := &Regions{
		clock:      clock,
		logger:     cfg.Logger,
		settings:   cfg.Settings,
		probe:      probe,
		pause:      cfg.pause,
		life:       life,
		cancelLife: cancel,
		wake:       make(chan struct{}, 1),
		session:    session,
		backoff:    cfg.Settings.RegionTimeout,
		changed:    make(chan struct{}),
	}
	if r.pause == nil {
		r.pause = r.waitOnClock
	}
	return r
}

// readSessionPart reads the session part of the group key of the identity, as proof.go does.
func readSessionPart(ctx context.Context, id *Identity) ([]byte, error) {
	if id == nil || id.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if id.keyNumber == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNoGroupKey}
	}
	return readItem(ctx, id.store, nameOf(KeySessionPart, false, id.keyNumber), sessionPartLength)
}

// orderAndDefs returns the three regions of N-30 for the group and the relay list, and
// their definitions, in the same order. Regions that have no usable relay are not in the order.
func orderAndDefs(session []byte, group []uint16, list []RelayRegion) ([]uint16, []NetRelayRegion, error) {
	catalog := netRegions(list)
	ids := make([]uint16, 0, len(catalog))
	for _, c := range catalog {
		ids = append(ids, c.ID)
	}
	full, err := regionOrder(session, group, ids)
	if err != nil {
		return nil, nil, err
	}
	order := regionSlots(full)
	all := make([]NetRelayRegion, 0, len(order))
	for _, id := range order {
		d, ok := definitionOf(id, catalog)
		if !ok {
			return nil, nil, &Error{Code: CodeInvalidArgument, Err: errNoRegionList}
		}
		all = append(all, d)
	}
	return order, all, nil
}

// definitionOf returns the definition of region id in defs.
func definitionOf(id uint16, defs []NetRelayRegion) (NetRelayRegion, bool) {
	i := slices.IndexFunc(defs, func(d NetRelayRegion) bool { return d.ID == id })
	if i < 0 {
		return NetRelayRegion{}, false
	}
	return defs[i], true
}

// definitionsOf returns the definitions of the regions in ids that defs holds, in the order of ids.
func definitionsOf(ids []uint16, defs []NetRelayRegion) []NetRelayRegion {
	out := make([]NetRelayRegion, 0, len(ids))
	for _, id := range ids {
		if d, ok := definitionOf(id, defs); ok {
			out = append(out, d)
		}
	}
	return out
}

// copyDefinitions returns a copy that shares no slices with defs.
func copyDefinitions(defs []NetRelayRegion) []NetRelayRegion {
	out := make([]NetRelayRegion, len(defs))
	for i, d := range defs {
		d.Relays = slices.Clone(d.Relays)
		out[i] = d
	}
	return out
}

// Current returns the state and a channel that closes at the next change of the state or of
// the definitions in Relays. Call Current again after the channel closes.
func (r *Regions) Current() (RegionState, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RegionState{Order: slices.Clone(r.state.Order), Usable: slices.Clone(r.state.Usable)}, r.changed
}

// Relays returns the definitions of the usable regions, in order, for the node. When none
// answers, it returns the last usable ones, or all three when there were none yet.
func (r *Regions) Relays() []NetRelayRegion {
	r.mu.Lock()
	defer r.mu.Unlock()
	return copyDefinitions(r.relays)
}

// Update replaces the group regions and the relay list and probes the new three regions
// once. On an invalid input or a cancelled ctx the state stays as it was.
func (r *Regions) Update(ctx context.Context, group []uint16, list []RelayRegion) error {
	r.evalMu.Lock()
	defer r.evalMu.Unlock()
	if err := r.checkOpen(); err != nil {
		return err
	}
	order, all, err := orderAndDefs(r.session, group, list)
	if err != nil {
		return err
	}
	ectx, cancel := r.callContext(ctx)
	defer cancel()
	return r.evaluateLocked(ectx, order, all, 0) // a new choice: one probe for each region
}

// Check checks now: the home region when one answers, otherwise all three regions. It returns
// CodeNoRelay when none answers.
func (r *Regions) Check(ctx context.Context) error {
	r.evalMu.Lock()
	defer r.evalMu.Unlock()
	if err := r.checkOpen(); err != nil {
		return err
	}
	ectx, cancel := r.callContext(ctx)
	defer cancel()
	if len(r.state.Usable) == 0 {
		if err := r.evaluateLocked(ectx, r.order, r.all, 0); err != nil {
			return err
		}
	} else {
		r.homeCheckLocked(ectx)
		r.armLocked()
		if err := ectx.Err(); err != nil {
			return probeError(ectx, err)
		}
	}
	return r.state.Err()
}

// Close stops the timers and the worker, waits for the probes in progress and clears the
// session part. It may be called more than once.
func (r *Regions) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.mu.Unlock()

	r.cancelLife()
	r.wg.Wait()

	r.evalMu.Lock()
	defer r.evalMu.Unlock()
	if r.stopTimer != nil {
		r.stopTimer()
		r.stopTimer = nil
	}
	clear(r.session)
	r.session = nil
}

// checkOpen returns CodeNodeStopped once Close has been called.
func (r *Regions) checkOpen() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return stoppedError()
	}
	return nil
}

// callContext returns a context that ends with ctx or with Close, and its cancel function.
func (r *Regions) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ectx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.life, cancel)
	return ectx, func() {
		stop()
		cancel()
	}
}

// work runs the due evaluations until Close. Each wake comes from a timer.
func (r *Regions) work() {
	defer r.wg.Done()
	for {
		select {
		case <-r.life.Done():
			return
		case <-r.wake:
		}
		r.evalMu.Lock()
		r.runDueLocked()
		r.evalMu.Unlock()
	}
}

// runDueLocked runs the evaluation that is due, if any, and arms the timer again.
func (r *Regions) runDueLocked() {
	if r.life.Err() != nil {
		return
	}
	now := r.clock.Now()
	switch {
	case !r.nextFull.IsZero() && !now.Before(r.nextFull):
		var home uint16 // 0 is no region
		if len(r.state.Usable) > 0 {
			home = r.state.Usable[0]
		}
		_ = r.evaluateLocked(r.life, r.order, r.all, home)
	case !r.nextHome.IsZero() && !now.Before(r.nextHome):
		r.homeCheckLocked(r.life)
	}
	r.armLocked()
}

// homeCheckLocked checks the home region (N-31). Only when homeAnswers reports it lost,
// dropHomeLocked runs.
func (r *Regions) homeCheckLocked(ctx context.Context) {
	if len(r.state.Usable) == 0 {
		return
	}
	home := r.state.Usable[0]
	d, ok := definitionOf(home, r.all)
	if !ok {
		return
	}
	if r.homeAnswers(ctx, d) {
		r.nextHome = r.clock.Now().Add(r.settings.PathLost)
		return
	}
	if ctx.Err() != nil {
		return
	}
	r.dropHomeLocked(ctx, home)
}

// homeAnswers reports whether the home region answers (N-54). Attempts are repeated after
// regionRetryPause until one answers or RegionTimeout has passed on the clock since the
// first one. No attempt gets more than the time that is left. False with a ctx that has not
// ended means that the home region is lost.
func (r *Regions) homeAnswers(ctx context.Context, d NetRelayRegion) bool {
	start := r.clock.Now()
	left := r.settings.RegionTimeout
	for {
		if r.reachable(ctx, d, left) {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		left = r.settings.RegionTimeout - r.clock.Now().Sub(start)
		if left <= 0 {
			return false
		}
		if err := r.pause(ctx, min(regionRetryPause, left)); err != nil {
			return false
		}
		left = r.settings.RegionTimeout - r.clock.Now().Sub(start)
		if left <= 0 {
			return false
		}
	}
}

// dropHomeLocked publishes the state without the lost home region. The other regions of the
// order are probed once, in parallel; those that answer stay usable, in order.
func (r *Regions) dropHomeLocked(ctx context.Context, home uint16) {
	var defs []NetRelayRegion
	for i, id := range r.order {
		if id != home {
			defs = append(defs, r.all[i])
		}
	}
	ok := r.probeAll(ctx, defs, 0)
	if ctx.Err() != nil {
		return
	}
	answers := make(map[uint16]bool, len(defs))
	for i, d := range defs {
		answers[d.ID] = ok[i]
	}
	usable := make([]uint16, 0, len(r.order))
	for _, id := range r.order {
		if answers[id] {
			usable = append(usable, id)
		}
	}
	r.publishLocked(RegionState{Order: slices.Clone(r.order), Usable: usable}, r.all)
	r.scheduleLocked(r.clock.Now())
}

// evaluateLocked probes all the regions in parallel, publishes the new state and schedules
// the next checks. The region home, when it is not 0, is not dropped for one failed probe: it
// gets the attempts of homeAnswers. A cancelled ctx leaves the state as it was.
func (r *Regions) evaluateLocked(ctx context.Context, order []uint16, all []NetRelayRegion, home uint16) error {
	ok := r.probeAll(ctx, all, home)
	if err := ctx.Err(); err != nil {
		return probeError(ctx, err)
	}
	usable := make([]uint16, 0, len(order))
	for i, id := range order {
		if ok[i] {
			usable = append(usable, id)
		}
	}
	r.order = slices.Clone(order)
	r.all = all
	r.publishLocked(RegionState{Order: slices.Clone(order), Usable: usable}, all)
	r.scheduleLocked(r.clock.Now())
	r.armLocked()
	return nil
}

// probeAll probes the regions in parallel and reports which ones answer. Each region gets
// one probe, except the region home, which gets the attempts of homeAnswers.
func (r *Regions) probeAll(ctx context.Context, defs []NetRelayRegion, home uint16) []bool {
	ok := make([]bool, len(defs))
	var wg sync.WaitGroup
	for i := range defs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if defs[i].ID == home {
				ok[i] = r.homeAnswers(ctx, defs[i])
				return
			}
			ok[i] = r.reachable(ctx, defs[i], r.settings.RegionTimeout)
		}()
	}
	wg.Wait()
	return ok
}

// reachable reports whether the region answers within timeout.
func (r *Regions) reachable(ctx context.Context, d NetRelayRegion, timeout time.Duration) bool {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := r.probe(pctx, d)
	return err == nil
}

// scheduleLocked sets the times of the next checks from the state just published (N-31, N-34).
// With no usable region it backs off: RegionTimeout, doubling, up to EarlierRegionRetry.
// Otherwise it checks the home region every PathLost, and it probes all three regions every
// EarlierRegionRetry, so that an earlier region that comes back is taken again.
func (r *Regions) scheduleLocked(now time.Time) {
	r.nextHome = time.Time{}
	r.nextFull = time.Time{}
	if len(r.state.Usable) == 0 {
		r.nextFull = now.Add(r.backoff)
		r.backoff = min(2*r.backoff, r.settings.EarlierRegionRetry)
		return
	}
	r.backoff = r.settings.RegionTimeout
	r.nextHome = now.Add(r.settings.PathLost)
	r.nextFull = now.Add(r.settings.EarlierRegionRetry)
}

// armLocked starts the timer for the earliest of the due checks; its callback only wakes the worker.
func (r *Regions) armLocked() {
	if r.stopTimer != nil {
		r.stopTimer()
		r.stopTimer = nil
	}
	due := r.nextHome
	if !r.nextFull.IsZero() && (due.IsZero() || r.nextFull.Before(due)) {
		due = r.nextFull
	}
	if due.IsZero() {
		return
	}
	d := max(due.Sub(r.clock.Now()), 0)
	r.stopTimer = r.clock.AfterFunc(d, r.kick)
}

// kick wakes the worker without blocking; a wake already pending is enough.
func (r *Regions) kick() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// publishLocked stores the new state and definitions. It publishes only when they differ
// from the stored ones, and logs a change of the usable regions with their numbers.
func (r *Regions) publishLocked(state RegionState, all []NetRelayRegion) {
	usable := definitionsOf(state.Usable, all)
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.state
	relays := r.relays
	switch {
	case len(usable) > 0:
		relays = usable
	case relays == nil:
		relays = all
	}
	if slices.Equal(prev.Order, state.Order) && slices.Equal(prev.Usable, state.Usable) && reflect.DeepEqual(r.relays, relays) {
		return
	}
	if !slices.Equal(prev.Usable, state.Usable) {
		r.logger.Info("relay regions changed", "usable", state.Usable)
	}
	r.state = state
	r.relays = relays
	close(r.changed)
	r.changed = make(chan struct{})
}

// waitOnClock waits d on the clock, or until ctx ends.
func (r *Regions) waitOnClock(ctx context.Context, d time.Duration) error {
	fired := make(chan struct{})
	stop := r.clock.AfterFunc(d, func() { close(fired) })
	defer stop()
	select {
	case <-fired:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
