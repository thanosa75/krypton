package peer

// Tests of regions.go: the running choice of the relay region of one group (N-31, N-34).
// Inputs: a simulated clock, a fake probe that answers for chosen regions, the test session
// of the region-rank vector. Outputs: pass or fail. Calls: openRegions, Regions methods,
// regionorder.go to compute the expected order, waitFor from control_test.go. No test
// contacts a network, and none sleeps: time moves only through regionTestClock.Advance.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// regionTestClock is a simulated clock. Time moves only in Advance, which runs the timers that are due.
type regionTestClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*regionTestTimer
	regs   int // number of AfterFunc calls so far
}

type regionTestTimer struct {
	due  time.Time
	f    func()
	done bool // fired or stopped
}

func newRegionTestClock() *regionTestClock {
	return &regionTestClock{now: time.Unix(1_000_000, 0)}
}

// Now returns the simulated time.
func (c *regionTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc registers f to run when the simulated time reaches now+d.
func (c *regionTestClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &regionTestTimer{due: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	c.regs++
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if t.done {
			return false
		}
		t.done = true
		return true
	}
}

// registrations counts the timers ever registered. The worker registers one each time it
// has finished a check and waits for the next, so a rise shows that a check has run.
func (c *regionTestClock) registrations() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.regs
}

// pending counts the timers that have neither fired nor been stopped.
func (c *regionTestClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.done {
			n++
		}
	}
	return n
}

// Advance moves the simulated time forward by d and runs the timers that are due, in this goroutine.
func (c *regionTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var due *regionTestTimer
		for _, t := range c.timers {
			if !t.done && !t.due.After(c.now) {
				t.done = true
				due = t
				break
			}
		}
		c.mu.Unlock()
		if due == nil {
			return
		}
		due.f()
	}
}

// regionTestProbe answers for the regions that are marked up. It counts its calls.
type regionTestProbe struct {
	mu       sync.Mutex
	up       map[uint16]bool
	failNext map[uint16]int // the next n probes of the region fail
	calls    int
	block    bool // when set, a probe waits until its context ends
}

func newRegionTestProbe(list []RelayRegion) *regionTestProbe {
	p := &regionTestProbe{up: map[uint16]bool{}, failNext: map[uint16]int{}}
	for _, r := range list {
		p.up[r.ID] = true
	}
	return p
}

// probe is the regionProbe of the test.
func (p *regionTestProbe) probe(ctx context.Context, d NetRelayRegion) (time.Duration, error) {
	p.mu.Lock()
	p.calls++
	if p.block {
		p.mu.Unlock()
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if p.failNext[d.ID] > 0 {
		p.failNext[d.ID]--
		p.mu.Unlock()
		return 0, errors.New("probe failed once")
	}
	ok := p.up[d.ID]
	p.mu.Unlock()
	if !ok {
		return 0, errors.New("region does not answer")
	}
	return time.Millisecond, nil
}

func (p *regionTestProbe) set(id uint16, up bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.up[id] = up
}

func (p *regionTestProbe) setAll(up bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.up {
		p.up[id] = up
	}
}

func (p *regionTestProbe) failNextProbes(id uint16, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failNext[id] = n
}

func (p *regionTestProbe) setBlock(block bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.block = block
}

func (p *regionTestProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// regionTestGroup is the group of example 1 of Table 8: regions 10, 4 and 25.
func regionTestGroup() []uint16 {
	return []uint16{10, 4, 25}
}

// regionTestRelays is the relay list of device A in Table 8, one relay per region.
func regionTestRelays() []RelayRegion {
	ids := []uint16{1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25}
	out := make([]RelayRegion, 0, len(ids))
	for _, id := range ids {
		out = append(out, RelayRegion{ID: id, Relays: []Relay{{
			HostName: fmt.Sprintf("relay-%d.example.test", id),
			IPv4:     "127.0.0.1",
			DERPPort: 443,
		}}})
	}
	return out
}

// wantOrder is the first three regions of N-30 for the group and the list, as regionorder.go computes them.
func wantOrder(t *testing.T, group []uint16, list []RelayRegion) []uint16 {
	t.Helper()
	ids := make([]uint16, 0, len(list))
	for _, r := range list {
		ids = append(ids, r.ID)
	}
	full, err := regionOrder(testSession(t), group, ids)
	if err != nil {
		t.Fatal(err)
	}
	return regionSlots(full)
}

func discardRegionLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// regionTestIdentity returns an identity under key number keyNumber. For a key number above 0
// its store holds the test session part; for 0 (a joining device) it holds none.
func regionTestIdentity(t *testing.T, keyNumber uint32) *Identity {
	t.Helper()
	ctx := context.Background()
	id, err := Create(ctx, newMemoryStore(), keyNumber)
	if err != nil {
		t.Fatal(err)
	}
	if keyNumber > 0 {
		if err := id.StoreSessionPart(ctx, keyNumber, testSession(t)); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// openRegionTest opens the regions with the fake probe and the simulated clock, and closes them at the end of the test.
func openRegionTest(t *testing.T, group []uint16, list []RelayRegion, probe *regionTestProbe, clock *regionTestClock) *Regions {
	t.Helper()
	r, err := openRegions(context.Background(), RegionsConfig{
		Identity: regionTestIdentity(t, 1),
		Group:    group,
		List:     list,
		Logger:   discardRegionLogger(),
		Settings: DefaultSettings(),
		Clock:    clock,
	}, probe.probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestRegionsFirstRegionDownAtStart(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	probe.set(order[0], false)
	r := openRegionTest(t, regionTestGroup(), list, probe, newRegionTestClock())

	st, _ := r.Current()
	if !slices.Equal(st.Order, order) {
		t.Fatalf("order = %v, want %v", st.Order, order)
	}
	if !slices.Equal(st.Usable, order[1:]) {
		t.Fatalf("usable = %v, want %v", st.Usable, order[1:])
	}
	if err := st.Err(); err != nil {
		t.Fatalf("Err with two usable regions = %v", err)
	}
	defs := r.Relays()
	if len(defs) != 2 || defs[0].ID != order[1] || defs[1].ID != order[2] {
		t.Fatalf("Relays IDs = %v, want %v", regionIDsOf(defs), order[1:])
	}
}

// tick moves the simulated clock forward one second and waits until the worker has run the
// check that the second made due and armed its next wait.
func tick(t *testing.T, clock *regionTestClock) {
	t.Helper()
	base := clock.registrations()
	clock.Advance(time.Second)
	waitFor(t, "worker armed its next check", func() bool { return clock.registrations() > base })
}

// startCheck moves the simulated clock by d, which makes the worker run the check that is due at its end,
// and waits until the worker has armed its next wait.
func startCheck(t *testing.T, clock *regionTestClock, d time.Duration) {
	t.Helper()
	base := clock.registrations()
	clock.Advance(d)
	waitFor(t, "worker armed its next check", func() bool { return clock.registrations() > base })
}

// tickUntil moves the clock one second at a time, at most limit times, until cond holds.
func tickUntil(t *testing.T, clock *regionTestClock, what string, limit int, cond func() bool) {
	t.Helper()
	for range limit {
		if cond() {
			return
		}
		tick(t, clock)
	}
	waitFor(t, what, cond)
}

// TestRegionsHomeLostSwitchesAfterRegionTimeout: a silent home region is kept for RegionTimeout
// of attempts, and is dropped only when that time has passed.
func TestRegionsHomeLostSwitchesAfterRegionTimeout(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)
	_, changed := r.Current()

	probe.set(order[0], false)
	startCheck(t, clock, settings.PathLost)
	for elapsed := 1; elapsed < int(settings.RegionTimeout/time.Second); elapsed++ {
		tick(t, clock)
		st, _ := r.Current()
		if len(st.Usable) == 0 || st.Usable[0] != order[0] {
			t.Fatalf("after %d s of failures usable = %v, want the home region %d still first", elapsed, st.Usable, order[0])
		}
	}
	select {
	case <-changed:
		t.Fatal("home region dropped before RegionTimeout had passed")
	default:
	}

	tick(t, clock)
	waitFor(t, "switch to the second region", func() bool {
		st, _ := r.Current()
		return slices.Equal(st.Usable, order[1:])
	})
	select {
	case <-changed:
	default:
		t.Fatal("change channel not closed by the switch")
	}
}

func TestRegionsOneFailureDoesNotSwitch(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)
	_, changed := r.Current()

	probe.failNextProbes(order[0], 1)
	startCheck(t, clock, DefaultSettings().PathLost)
	tick(t, clock) // the retry answers

	st, _ := r.Current()
	if len(st.Usable) == 0 || st.Usable[0] != order[0] {
		t.Fatalf("usable = %v, want the home region %d to stay first", st.Usable, order[0])
	}
	select {
	case <-changed:
		t.Fatal("one short failure changed the regions")
	default:
	}
}

// TestRegionsOneFailureInFullProbeDoesNotSwitch: one failed probe of the home region during
// the probe of all three regions, after EarlierRegionRetry, is repeated and changes nothing.
func TestRegionsOneFailureInFullProbeDoesNotSwitch(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)
	_, changed := r.Current()

	base := probe.count()
	probe.failNextProbes(order[0], 1)
	startCheck(t, clock, DefaultSettings().EarlierRegionRetry)
	tick(t, clock) // the retry answers

	waitFor(t, "full probe and one retry", func() bool { return probe.count() == base+4 })
	st, _ := r.Current()
	if !slices.Equal(st.Usable, order) {
		t.Fatalf("usable = %v, want %v with the home region still first", st.Usable, order)
	}
	select {
	case <-changed:
		t.Fatal("one short failure in the full probe changed the regions")
	default:
	}
}

// TestRegionsHomeAttemptsLimitedToTimeLeft: a repeated attempt on the home region gets only
// the rest of RegionTimeout, so a check does not stretch to twice that time.
func TestRegionsHomeAttemptsLimitedToTimeLeft(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	const used = 6 * time.Second // simulated time that the first attempt takes
	var fail atomic.Bool
	var mu sync.Mutex
	var limits []time.Duration // time that each attempt on the home region got
	fake := func(ctx context.Context, d NetRelayRegion) (time.Duration, error) {
		if !fail.Load() || d.ID != order[0] {
			return probe.probe(ctx, d)
		}
		deadline, _ := ctx.Deadline()
		mu.Lock()
		defer mu.Unlock()
		limits = append(limits, time.Until(deadline))
		if len(limits) == 1 {
			clock.Advance(used)
		}
		return 0, context.DeadlineExceeded
	}
	r, err := openRegions(context.Background(), RegionsConfig{
		Identity: regionTestIdentity(t, 1),
		Group:    regionTestGroup(),
		List:     list,
		Logger:   discardRegionLogger(),
		Settings: settings,
		Clock:    clock,
		pause: func(_ context.Context, d time.Duration) error {
			clock.Advance(d)
			return nil
		},
	}, fake)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	fail.Store(true)
	if err := r.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(limits) < 2 {
		t.Fatalf("attempts = %d, want at least 2", len(limits))
	}
	if left := settings.RegionTimeout - used - regionRetryPause; limits[1] > left {
		t.Fatalf("second attempt got %v, want at most the %v left", limits[1], left)
	}
}

// TestRegionsHangingHomeDroppedInTime uses DefaultSettings and a home region that never answers:
// each attempt takes its whole RegionTimeout of simulated time. The home region must be dropped
// within PathLost + 2*RegionTimeout, which leaves room inside the 60 s of criterion 2.
func TestRegionsHangingHomeDroppedInTime(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	var hang atomic.Bool
	fake := func(ctx context.Context, d NetRelayRegion) (time.Duration, error) {
		if hang.Load() && d.ID == order[0] {
			clock.Advance(settings.RegionTimeout)
			return 0, context.DeadlineExceeded
		}
		return probe.probe(ctx, d)
	}
	r, err := openRegions(context.Background(), RegionsConfig{
		Identity: regionTestIdentity(t, 1),
		Group:    regionTestGroup(),
		List:     list,
		Logger:   discardRegionLogger(),
		Settings: settings,
		Clock:    clock,
	}, fake)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	hang.Store(true)
	start := clock.Now()
	startCheck(t, clock, settings.PathLost)
	waitFor(t, "home region dropped", func() bool {
		st, _ := r.Current()
		return len(st.Usable) > 0 && st.Usable[0] != order[0]
	})
	if lost := clock.Now().Sub(start); lost > settings.PathLost+2*settings.RegionTimeout {
		t.Fatalf("silent home region dropped after %v, want within %v", lost, settings.PathLost+2*settings.RegionTimeout)
	}
}

func TestRegionsLaterRegionReturns(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	probe.set(order[1], false)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)

	want := []uint16{order[0], order[2]}
	if st, _ := r.Current(); !slices.Equal(st.Usable, want) {
		t.Fatalf("usable at start = %v, want %v", st.Usable, want)
	}

	// The second region answers again. The home region does not change, and the second region
	// is taken again at the next full probe, after EarlierRegionRetry.
	probe.set(order[1], true)
	startCheck(t, clock, settings.EarlierRegionRetry-time.Second)
	if st, _ := r.Current(); !slices.Equal(st.Usable, want) {
		t.Fatalf("usable = %v before EarlierRegionRetry, want %v", st.Usable, want)
	}
	clock.Advance(time.Second)
	waitFor(t, "second region back in use", func() bool {
		st, _ := r.Current()
		return slices.Equal(st.Usable, order)
	})
	if st, _ := r.Current(); st.Usable[0] != order[0] {
		t.Fatalf("home region = %d, want %d", st.Usable[0], order[0])
	}
}

func TestRegionsReturnsOnlyAfterEarlierRegionRetry(t *testing.T) {
	list := regionTestRelays()
	order := wantOrder(t, regionTestGroup(), list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)

	probe.set(order[0], false)
	startCheck(t, clock, settings.PathLost)
	tickUntil(t, clock, "switch to the second region", 2*int(settings.RegionTimeout/time.Second), func() bool {
		st, _ := r.Current()
		return len(st.Usable) > 0 && st.Usable[0] == order[1]
	})

	// The first region answers again, but the device stays where it is until EarlierRegionRetry.
	probe.set(order[0], true)
	startCheck(t, clock, settings.EarlierRegionRetry-time.Second)
	if st, _ := r.Current(); st.Usable[0] != order[1] {
		t.Fatalf("returned to region %d before EarlierRegionRetry", order[0])
	}
	clock.Advance(2 * time.Second)
	waitFor(t, "return to the first region", func() bool {
		st, _ := r.Current()
		return len(st.Usable) > 0 && st.Usable[0] == order[0]
	})
}

func TestRegionsNoneUsableIsNoRelay(t *testing.T) {
	list := regionTestRelays()
	probe := newRegionTestProbe(list)
	probe.setAll(false)
	r := openRegionTest(t, regionTestGroup(), list, probe, newRegionTestClock())

	st, _ := r.Current()
	if len(st.Usable) != 0 {
		t.Fatalf("usable = %v, want none", st.Usable)
	}
	if codeOf(st.Err()) != CodeNoRelay {
		t.Fatalf("Err = %v, want %s", st.Err(), CodeNoRelay)
	}
	if err := r.Check(context.Background()); codeOf(err) != CodeNoRelay {
		t.Fatalf("Check = %v, want %s", err, CodeNoRelay)
	}
	if got := r.Relays(); len(got) != 3 {
		t.Fatalf("Relays with none usable and none before = %d, want all three", len(got))
	}
}

func TestRegionsBackoffDoublesAndResets(t *testing.T) {
	list := regionTestRelays()
	probe := newRegionTestProbe(list)
	probe.setAll(false)
	clock := newRegionTestClock()
	settings := DefaultSettings()
	r := openRegionTest(t, regionTestGroup(), list, probe, clock)
	waitFor(t, "first wait armed", func() bool { return clock.pending() > 0 })

	// Waits: RegionTimeout, then twice that, then twice again.
	base := probe.count()
	clock.Advance(settings.RegionTimeout)
	waitFor(t, "probe after RegionTimeout", func() bool { return probe.count() == base+3 })
	waitFor(t, "second wait armed", func() bool { return clock.pending() > 0 })

	clock.Advance(2*settings.RegionTimeout - time.Second)
	if got := probe.count(); got != base+3 {
		t.Fatalf("probes before the doubled wait = %d, want %d", got, base+3)
	}
	clock.Advance(time.Second)
	waitFor(t, "probe after the doubled wait", func() bool { return probe.count() == base+6 })
	waitFor(t, "third wait armed", func() bool { return clock.pending() > 0 })

	// Recovery resets the wait to RegionTimeout.
	probe.setAll(true)
	clock.Advance(4 * settings.RegionTimeout)
	waitFor(t, "recovery", func() bool {
		st, _ := r.Current()
		return len(st.Usable) > 0
	})
	waitFor(t, "home check armed", func() bool { return clock.pending() > 0 })

	probe.setAll(false)
	startCheck(t, clock, settings.PathLost)
	tickUntil(t, clock, "none usable again", 2*int(settings.RegionTimeout/time.Second), func() bool {
		st, _ := r.Current()
		return len(st.Usable) == 0
	})

	before := probe.count()
	clock.Advance(settings.RegionTimeout)
	waitFor(t, "probe after RegionTimeout again", func() bool { return probe.count() > before })
}

func TestRegionsUpdateReplacesRegions(t *testing.T) {
	list := regionTestRelays()
	group := regionTestGroup()
	probe := newRegionTestProbe(list)
	r := openRegionTest(t, group, list, probe, newRegionTestClock())

	newList := slices.DeleteFunc(regionTestRelays(), func(x RelayRegion) bool { return x.ID == group[0] })
	want := wantOrder(t, group, newList)
	if err := r.Update(context.Background(), group, newList); err != nil {
		t.Fatalf("Update: %v", err)
	}
	st, _ := r.Current()
	if !slices.Equal(st.Order, want) || !slices.Equal(st.Usable, want) {
		t.Fatalf("after Update: order %v usable %v, want both %v", st.Order, st.Usable, want)
	}
}

func TestRegionsUpdateAllGone(t *testing.T) {
	list := regionTestRelays()
	group := regionTestGroup()
	probe := newRegionTestProbe(list)
	r := openRegionTest(t, group, list, probe, newRegionTestClock())
	before := regionIDsOf(r.Relays())

	// The list now holds only region 7, which does not answer: none of the group's regions is left (N-35).
	only7 := []RelayRegion{{ID: 7, Relays: []Relay{{HostName: "relay-7.example.test", IPv4: "127.0.0.1", DERPPort: 443}}}}
	probe.set(7, false)
	want := wantOrder(t, group, only7)
	if err := r.Update(context.Background(), group, only7); err != nil {
		t.Fatalf("Update: %v", err)
	}
	st, _ := r.Current()
	if !slices.Equal(st.Order, want) {
		t.Fatalf("order = %v, want %v", st.Order, want)
	}
	if codeOf(st.Err()) != CodeNoRelay {
		t.Fatalf("Err = %v, want %s", st.Err(), CodeNoRelay)
	}
	if got := regionIDsOf(r.Relays()); !slices.Equal(got, before) {
		t.Fatalf("Relays = %v, want the last usable %v", got, before)
	}
}

func TestRegionsUpdateInvalidKeepsState(t *testing.T) {
	list := regionTestRelays()
	group := regionTestGroup()
	probe := newRegionTestProbe(list)
	r := openRegionTest(t, group, list, probe, newRegionTestClock())
	before, _ := r.Current()

	if err := r.Update(context.Background(), []uint16{0}, list); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("Update with region 0 = %v, want %s", err, CodeInvalidArgument)
	}
	after, _ := r.Current()
	if !slices.Equal(after.Order, before.Order) || !slices.Equal(after.Usable, before.Usable) {
		t.Fatalf("state changed by an invalid Update: %v, want %v", after, before)
	}
}

func TestRegionsCloseEndsProbes(t *testing.T) {
	list := regionTestRelays()
	group := regionTestGroup()
	probe := newRegionTestProbe(list)
	r := openRegionTest(t, group, list, probe, newRegionTestClock())

	probe.setBlock(true)
	before := probe.count()
	done := make(chan error, 1)
	go func() { done <- r.Update(context.Background(), group, list) }()
	waitFor(t, "probe in progress", func() bool { return probe.count() > before })

	r.Close()
	var got error
	waitFor(t, "Update ended", func() bool {
		select {
		case got = <-done:
			return true
		default:
			return false
		}
	})
	if codeOf(got) != CodeCanceled {
		t.Fatalf("Update after Close = %v, want %s", got, CodeCanceled)
	}
	if err := r.Update(context.Background(), group, list); codeOf(err) != CodeNodeStopped {
		t.Fatalf("Update after Close = %v, want %s", err, CodeNodeStopped)
	}
	if err := r.Check(context.Background()); codeOf(err) != CodeNodeStopped {
		t.Fatalf("Check after Close = %v, want %s", err, CodeNodeStopped)
	}
	r.evalMu.Lock()
	cleared := r.session == nil
	r.evalMu.Unlock()
	if !cleared {
		t.Fatal("session part still held after Close")
	}
}

func TestRegionsConcurrentUse(t *testing.T) {
	list := regionTestRelays()
	group := regionTestGroup()
	order := wantOrder(t, group, list)
	probe := newRegionTestProbe(list)
	clock := newRegionTestClock()
	r := openRegionTest(t, group, list, probe, clock)

	errs := make(chan error, 100)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				r.Current()
				r.Relays()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			if err := r.Check(context.Background()); err != nil {
				errs <- err
				return
			}
			if err := r.Update(context.Background(), group, list); err != nil {
				errs <- err
				return
			}
		}
	}()
	for range 5 {
		clock.Advance(DefaultSettings().PathLost)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent call: %v", err)
	}
	st, _ := r.Current()
	if !slices.Equal(st.Usable, order) {
		t.Fatalf("usable = %v, want %v", st.Usable, order)
	}
}

func TestRegionsOpenRefusesBadInput(t *testing.T) {
	ctx := context.Background()
	list := regionTestRelays()
	probe := newRegionTestProbe(list)
	settings := DefaultSettings()

	noLogger := RegionsConfig{Identity: regionTestIdentity(t, 1), Group: regionTestGroup(), List: list, Settings: settings}
	if _, err := openRegions(ctx, noLogger, probe.probe); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("no logger: %v, want %s", err, CodeInvalidArgument)
	}

	noIdentity := RegionsConfig{Group: regionTestGroup(), List: list, Logger: discardRegionLogger(), Settings: settings}
	if _, err := openRegions(ctx, noIdentity, probe.probe); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("no identity: %v, want %s", err, CodeInvalidArgument)
	}

	joining := RegionsConfig{Identity: regionTestIdentity(t, 0), Group: regionTestGroup(), List: list, Logger: discardRegionLogger(), Settings: settings}
	if _, err := openRegions(ctx, joining, probe.probe); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("no group key: %v, want %s", err, CodeInvalidArgument)
	}

	badSettings := RegionsConfig{Identity: regionTestIdentity(t, 1), Group: regionTestGroup(), List: list, Logger: discardRegionLogger()}
	if _, err := openRegions(ctx, badSettings, probe.probe); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("zero settings: %v, want %s", err, CodeInvalidArgument)
	}
}

func TestRegionsOpenCancelledFails(t *testing.T) {
	list := regionTestRelays()
	probe := newRegionTestProbe(list)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := openRegions(ctx, RegionsConfig{
		Identity: regionTestIdentity(t, 1),
		Group:    regionTestGroup(),
		List:     list,
		Logger:   discardRegionLogger(),
		Settings: DefaultSettings(),
		Clock:    newRegionTestClock(),
	}, probe.probe)
	if err == nil {
		t.Fatal("OpenRegions with a cancelled context returned no error")
	}
}

// regionIDsOf returns the region numbers of the definitions, in order.
func regionIDsOf(defs []NetRelayRegion) []uint16 {
	out := make([]uint16, 0, len(defs))
	for _, d := range defs {
		out = append(out, d.ID)
	}
	return out
}
