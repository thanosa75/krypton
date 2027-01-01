package peer

// Tests of the relay gate (relaygate.go). The local side is a real TCP listener on
// 127.0.0.1; the relay side is a fake dial that returns one end of a net.Pipe. Time is
// simulated by fakeClock, so no test waits for a real delay.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateStart is the simulated time at which each gate of these tests starts.
var gateStart = time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)

// fakeRelay is the dial of a gate in the tests. Each dial that succeeds sends the relay
// end of its pipe on ends; the test reads it there and plays the relay.
type fakeRelay struct {
	mu     sync.Mutex
	count  int
	err    error
	panics bool
	hold   chan struct{}           // when set, a dial waits for it or for the context
	wrap   func(net.Conn) net.Conn // when set, wraps the gate's end of each connection
	ends   chan net.Conn
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{ends: make(chan net.Conn, 64)}
}

// dial implements dialFunc.
func (f *fakeRelay) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	f.mu.Lock()
	f.count++
	err, panics, hold, wrap := f.err, f.panics, f.hold, f.wrap
	f.mu.Unlock()
	if panics {
		panic("dial failed in the test")
	}
	if err != nil {
		return nil, err
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	gateSide, relaySide := net.Pipe()
	f.ends <- relaySide
	if wrap != nil {
		return wrap(gateSide), nil
	}
	return gateSide, nil
}

// dials returns the number of dials so far.
func (f *fakeRelay) dials() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

// setErr makes the next dials fail with err; nil makes them succeed again.
func (f *fakeRelay) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// next returns the relay end of the next connection that the gate opened.
func (f *fakeRelay) next(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-f.ends:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("the gate opened no connection to the relay within 10 s")
		return nil
	}
}

// gateFixture is a gate with its fake relay and simulated clock.
type gateFixture struct {
	clock *fakeClock
	relay *fakeRelay
	gate  *relayGate
}

// newGateFixture starts a gate for regions with the given settings, a zero random
// addition to each wait, and a fake relay. The gate is closed when the test ends.
func newGateFixture(t *testing.T, regions []NetRelayRegion, s Settings) gateFixture {
	t.Helper()
	clock := newFakeClock(gateStart)
	relay := newFakeRelay()
	g, err := newRelayGate(relayGateConfig{
		regions:  regions,
		settings: s,
		clock:    clock,
		dial:     relay.dial,
		random:   func() uint16 { return 0 },
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })
	return gateFixture{clock: clock, relay: relay, gate: g}
}

// closeGateForTest closes g and fails the test when it does not drain within 10 s.
func closeGateForTest(t *testing.T, g *relayGate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.close(ctx); err != nil {
		t.Errorf("close relay gate: %v", err)
	}
}

// gateRegionsFor returns one region for each identifier, with one relay each, whose
// STUN port is none, so that the entries of the control server are the gated ones.
func gateRegionsFor(ids ...uint16) []NetRelayRegion {
	out := make([]NetRelayRegion, 0, len(ids))
	for _, id := range ids {
		out = append(out, NetRelayRegion{
			ID:   id,
			Code: "R" + strconv.Itoa(int(id)),
			Relays: []NetRelay{{
				Host:     "relay.test",
				IPv4:     netip.MustParseAddr("192.0.2.10"),
				DERPPort: 443,
				STUNPort: -1,
				CertName: "sha256-raw:00",
			}},
		})
	}
	return out
}

// stateOf returns the state of the region with id.
func stateOf(t *testing.T, g *relayGate, id uint16) RelayRegionState {
	t.Helper()
	states, _ := g.states()
	for _, s := range states {
		if s.Region == id {
			return s
		}
	}
	t.Fatalf("no state for region %d", id)
	return RelayRegionState{}
}

// dialGate opens a local connection to the listener on port, as the DERP client does.
func dialGate(t *testing.T, port int) *net.TCPConn {
	t.Helper()
	c, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: gateAddr.AsSlice(), Port: port})
	if err != nil {
		t.Fatalf("dial the gate: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// expectClosed checks that the gate closed the local connection, without any data.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	buf := make([]byte, 1)
	n, err := c.Read(buf)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("local connection: read %d bytes, error %v; want the gate to close it", n, err)
	}
}

// refuseOnce opens a local connection to port, expects the gate to close it, and waits
// until the gate has counted the refusal. It returns the state of the region.
func refuseOnce(t *testing.T, g *relayGate, id uint16, port int) RelayRegionState {
	t.Helper()
	expectClosed(t, dialGate(t, port))
	var s RelayRegionState
	waitFor(t, "refusal is counted", func() bool {
		s = stateOf(t, g, id)
		return s.Status == RelayWaiting && s.Reason != nil
	})
	return s
}

// fireNext moves the simulated clock to the earliest pending timer and runs the timers that are due.
func fireNext(c *fakeClock) bool {
	c.mu.Lock()
	var next time.Time
	found := false
	for _, tm := range c.timers {
		if !tm.stopped && !tm.fired && (!found || tm.at.Before(next)) {
			next, found = tm.at, true
		}
	}
	now := c.now
	c.mu.Unlock()
	if !found {
		return false
	}
	if d := next.Sub(now); d > 0 {
		c.Advance(d)
	} else {
		c.Advance(0)
	}
	return true
}

// driveClock fires the pending timers of c one after another until done is closed.
func driveClock(c *fakeClock, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		default:
		}
		if !fireNext(c) {
			runtime.Gosched()
		}
	}
}

// TestRelayStatusString checks the names of the statuses.
func TestRelayStatusString(t *testing.T) {
	cases := map[RelayStatus]string{
		RelayConnected: "connected",
		RelayWaiting:   "waiting",
		RelayRefused:   "refused",
		RelayStatus(0): "unknown",
	}
	for s, want := range cases {
		if got := s.String(); got != want {
			t.Errorf("status %d: String = %q, want %q", int(s), got, want)
		}
	}
}

// TestNewRelayGateRefusesBadConfig checks the inputs that newRelayGate refuses.
func TestNewRelayGateRefusesBadConfig(t *testing.T) {
	dial := newFakeRelay().dial
	cases := map[string]relayGateConfig{
		"zero settings": {regions: gateRegionsFor(1), dial: dial},
		"no dial":       {regions: gateRegionsFor(1), settings: DefaultSettings()},
		"region ID 0":   {regions: gateRegionsFor(0), settings: DefaultSettings(), dial: dial},
	}
	for name, cfg := range cases {
		if g, err := newRelayGate(cfg); err == nil || g != nil {
			t.Errorf("%s: newRelayGate = %v, %v; want an error", name, g, err)
		}
	}
}

// TestNewRelayGateClosesListenersOnError checks that a listener that fails to open
// closes the listeners that were opened before it.
func TestNewRelayGateClosesListenersOnError(t *testing.T) {
	var opened []net.Listener
	listen := func(network, address string) (net.Listener, error) {
		if len(opened) == 1 {
			return nil, errors.New("no more ports in the test")
		}
		ln, err := net.Listen(network, address)
		if err == nil {
			opened = append(opened, ln)
		}
		return ln, err
	}
	regions := []NetRelayRegion{{ID: 1, Code: "R1", Relays: []NetRelay{
		{Host: "relay.test", DERPPort: 443, STUNPort: -1},
		{Host: "relay2.test", DERPPort: 443, STUNPort: -1},
	}}}
	_, err := newRelayGate(relayGateConfig{
		regions: regions, settings: DefaultSettings(), dial: newFakeRelay().dial, listen: listen,
	})
	if err == nil {
		t.Fatal("newRelayGate with a failing listener returned no error")
	}
	if len(opened) != 1 {
		t.Fatalf("opened %d listeners before the failure, want 1", len(opened))
	}
	if c, err := net.Dial("tcp", opened[0].Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("the listener opened before the failure still accepts connections")
	}
}

// TestRelayGateCopiesBothWays checks that bytes pass in both directions, and that the
// region is connected while the connection is open.
func TestRelayGateCopiesBothWays(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write to the gate: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(relay, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("relay read %q, %v; want hello", buf, err)
	}
	if _, err := relay.Write([]byte("world")); err != nil {
		t.Fatalf("write from the relay: %v", err)
	}
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "world" {
		t.Fatalf("local read %q, %v; want world", buf, err)
	}
	if s := stateOf(t, f.gate, 1); s.Status != RelayConnected || s.Reason != nil {
		t.Fatalf("state while connected = %+v, want connected without a reason", s)
	}
}

// TestRelayGateOneConnectionPerRegion checks that a second local connection of a region
// is closed without a second dial while the first is open (N-49).
func TestRelayGateOneConnectionPerRegion(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	port := f.gate.groups[0].ports[0]
	_ = dialGate(t, port)
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	expectClosed(t, dialGate(t, port))
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

// TestRelayGateRefusalWaitsThenRetries checks the first wait after a refusal (N-46),
// the reason that the state keeps, and the next attempt after the wait.
func TestRelayGateRefusalWaitsThenRetries(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	port := f.gate.groups[0].ports[0]
	f.relay.setErr(errors.New("relay refused in the test"))

	refusedAt := f.clock.Now()
	st := refuseOnce(t, f.gate, 1, port)
	if st.Status != RelayWaiting || !st.Until.Equal(refusedAt.Add(s.RetryFirst)) {
		t.Fatalf("state after refusal = %+v, want waiting until %v", st, refusedAt.Add(s.RetryFirst))
	}
	if st.Reason == nil {
		t.Fatal("reason after the refusal is nil, want the cause")
	}

	// A connection during the wait is closed without a dial.
	expectClosed(t, dialGate(t, port))
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials during the wait = %d, want 1", got)
	}

	f.clock.Advance(s.RetryFirst)
	if st := stateOf(t, f.gate, 1); st.Status != RelayRefused {
		t.Fatalf("state after the wait = %+v, want refused until a new attempt", st)
	}
	f.relay.setErr(nil)
	_ = dialGate(t, port)
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()
	if got := f.relay.dials(); got != 2 {
		t.Fatalf("dials after the wait = %d, want 2", got)
	}
}

// TestRelayGateHoldsConnectionThatFollowsShortProbe plays what a node does when its STUN
// probes get no answer: the latency probe over HTTPS of tailscale's netcheck opens a short
// connection through the gate, and the DERP connection follows at once. The gate cannot
// read TLS, so it counts the probe as a refusal (N-46). It keeps the DERP connection open
// and dials for it when the wait is over, so that the node does not lose its first packets.
func TestRelayGateHoldsConnectionThatFollowsShortProbe(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	port := f.gate.groups[0].ports[0]

	shortProbe(t, f, port)

	derp := dialGate(t, port)
	waitFor(t, "the DERP connection is held", func() bool { return gateHolds(f.gate) })
	// A second connection finds the slot of the region taken (N-49).
	expectClosed(t, dialGate(t, port))
	if _, err := derp.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(s.RetryFirst - time.Millisecond)
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials before RetryFirst = %d, want only the probe", got)
	}

	f.clock.Advance(time.Millisecond)
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()
	got := make([]byte, 5)
	if _, err := io.ReadFull(relay, got); err != nil || string(got) != "hello" {
		t.Fatalf("relay read %q, %v, want the bytes sent during the wait", got, err)
	}
	waitFor(t, "the DERP connection is open", func() bool {
		return stateOf(t, f.gate, 1).Status == RelayConnected
	})
}

// TestRelayGateCloseEndsHeldConnection checks that close ends a held connection without a dial.
func TestRelayGateCloseEndsHeldConnection(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	port := f.gate.groups[0].ports[0]

	shortProbe(t, f, port)
	derp := dialGate(t, port)
	waitFor(t, "the DERP connection is held", func() bool { return gateHolds(f.gate) })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := f.gate.close(ctx); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, derp)
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials = %d, want only the probe", got)
	}
}

// TestRelayGateKeepsRegionDuringHeldWait plays a node with two regions whose latency probe is
// counted as a refusal. The map must keep the region while the gate holds the DERP connection,
// because the node closes its connection to a region that the map leaves out (N-48). The next
// wait is longer than the gate holds a connection for, so the region is left out until it ends.
func TestRelayGateKeepsRegionDuringHeldWait(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1, 2), s)
	port := f.gate.groups[0].ports[0]
	before := f.gate.regions()

	shortProbe(t, f, port)
	derp := dialGate(t, port)
	waitFor(t, "the DERP connection is held", func() bool { return gateHolds(f.gate) })
	if got := f.gate.regions(); !reflect.DeepEqual(got, before) {
		t.Fatalf("regions while a connection is held = %+v, want the map unchanged: %+v", got, before)
	}
	f.clock.Advance(s.RetryFirst)
	relay := f.relay.next(t)
	waitFor(t, "the DERP connection is open", func() bool {
		return stateOf(t, f.gate, 1).Status == RelayConnected
	})

	_ = relay.Close()
	expectClosed(t, derp)
	waitFor(t, "the second refusal is counted", func() bool {
		return stateOf(t, f.gate, 1).Status == RelayWaiting
	})
	leftOut := func(when string) {
		t.Helper()
		if got := f.gate.regions(); len(got) != 1 || got[0].ID != 2 {
			t.Fatalf("regions %s = %+v, want only region 2", when, got)
		}
	}
	leftOut("at the start of the second wait")
	// The rest of the wait is now short, but the region does not return before its end.
	f.clock.Advance(2*s.RetryFirst - time.Millisecond)
	leftOut("just before the end of the second wait")
	f.clock.Advance(time.Millisecond)
	if got := f.gate.regions(); !reflect.DeepEqual(got, before) {
		t.Fatalf("regions after the second wait = %+v, want %+v", got, before)
	}
	if got := f.relay.dials(); got != 2 {
		t.Fatalf("dials = %d, want 2: the probe and the held connection", got)
	}
}

// TestRelayGateKeepsRelayAfterOneProbe plays two latency probes of a node without UDP in a
// region with two relays. The first leaves the map unchanged, because the node measures again
// after each change. The second starts a wait for which the gate holds no connection, so the
// region leaves the map and returns with its next relay.
func TestRelayGateKeepsRelayAfterOneProbe(t *testing.T) {
	s := DefaultSettings()
	regions := gateRegionsFor(1, 2)
	second := regions[0].Relays[0]
	second.Host = "second.example.com"
	regions[0].Relays = append(regions[0].Relays, second)
	f := newGateFixture(t, regions, s)
	port := f.gate.groups[0].ports[0]
	before := f.gate.regions()

	shortProbe(t, f, port)
	if got := f.gate.regions(); !reflect.DeepEqual(got, before) {
		t.Fatalf("regions after the first probe = %+v, want the map unchanged: %+v", got, before)
	}
	f.clock.Advance(s.RetryFirst)
	shortProbe(t, f, port)
	if got := f.gate.regions(); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("regions after the second probe = %+v, want only region 2", got)
	}
	f.clock.Advance(2 * s.RetryFirst)
	if got := f.gate.regions(); len(got) != 2 || reflect.DeepEqual(got[0], before[0]) {
		t.Fatalf("regions after the second wait = %+v, want both, with the next relay", got)
	}
}

// TestRelayGateReleasesHeldConnectionThatNodeCloses plays a node that closes the held
// connection itself. The gate must then dial nothing when the wait ends and count no second
// refusal (N-46), and the region must hold the next connection during the same wait.
func TestRelayGateReleasesHeldConnectionThatNodeCloses(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1, 2), s)
	port := f.gate.groups[0].ports[0]

	shortProbe(t, f, port)
	for range 2 {
		derp := dialGate(t, port)
		waitFor(t, "the DERP connection is held", func() bool { return gateHolds(f.gate) })
		if _, err := derp.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		_ = derp.Close()
		waitFor(t, "the closed connection is released", func() bool { return !gateHolds(f.gate) })
	}

	f.clock.Advance(s.RetryFirst)
	if got := f.gate.regions(); len(got) != 2 {
		t.Fatalf("regions after the wait = %+v, want both", got)
	}
	// The next connection is the second dial, and its refusal is the second one.
	shortProbe(t, f, port)
	if got := f.relay.dials(); got != 2 {
		t.Fatalf("dials = %d, want 2: none for the connections that the node closed", got)
	}
	if got, want := stateOf(t, f.gate, 1).Until, f.clock.Now().Add(2*s.RetryFirst); !got.Equal(want) {
		t.Fatalf("wait ends at %v, want %v, the wait after the second refusal", got, want)
	}
}

// shortProbe opens a connection through the gate, closes it at once and waits until the
// gate has counted it.
func shortProbe(t *testing.T, f gateFixture, port int) {
	t.Helper()
	probe := dialGate(t, port)
	relay := f.relay.next(t)
	t.Cleanup(func() { _ = relay.Close() })
	_ = probe.Close()
	waitFor(t, "the probe is counted", func() bool {
		st := stateOf(t, f.gate, 1)
		return st.Status == RelayWaiting && st.Reason != nil
	})
}

// gateHolds reports whether the first region of the gate holds a connection.
func gateHolds(g *relayGate) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.groups[0].held
}

// TestRelayGateDialsAtMostTwentyTimesAnHour runs refused attempts for one simulated hour,
// each one at the end of the wait before it, and counts the dials (N-46).
func TestRelayGateDialsAtMostTwentyTimesAnHour(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	port := f.gate.groups[0].ports[0]
	f.relay.setErr(errors.New("relay refused in the test"))

	start := f.clock.Now()
	for f.clock.Now().Before(start.Add(time.Hour)) {
		st := refuseOnce(t, f.gate, 1, port)
		// Local connections that come during the wait are closed without a dial.
		expectClosed(t, dialGate(t, port))
		expectClosed(t, dialGate(t, port))
		f.clock.Advance(st.Until.Sub(f.clock.Now()))
	}
	if got := f.relay.dials(); got > 20 {
		t.Fatalf("dials in one hour = %d, want at most 20", got)
	}
	if got := f.relay.dials(); got < 2 {
		t.Fatalf("dials in one hour = %d, want the waits to lead to new attempts", got)
	}
}

// TestRelayGateResetsCountAfterLongConnection checks that a connection that lasts
// RetryReset resets the count of refusals, so the next wait is the first one again.
func TestRelayGateResetsCountAfterLongConnection(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	port := f.gate.groups[0].ports[0]

	// Four refusals first, so that the count is high before the long connection.
	f.relay.setErr(errors.New("relay refused in the test"))
	for i := 0; i < 4; i++ {
		st := refuseOnce(t, f.gate, 1, port)
		f.clock.Advance(st.Until.Sub(f.clock.Now()))
	}
	f.relay.setErr(nil)
	_ = dialGate(t, port)
	relay := f.relay.next(t)
	waitFor(t, "connection is up", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })

	f.clock.Advance(s.RetryReset)
	_ = relay.Close()
	var st RelayRegionState
	waitFor(t, "end of the long connection is counted", func() bool {
		st = stateOf(t, f.gate, 1)
		return st.Status == RelayWaiting && st.Reason != nil
	})
	if got := st.Until.Sub(f.clock.Now()); got != s.RetryFirst {
		t.Fatalf("wait after the long connection = %v, want %v", got, s.RetryFirst)
	}
}

// TestRelayGateLimitsTraffic checks that 1 MiB through one connection takes simulated
// time, because the traffic goes through the limiter (N-47). The limit is one RelayRate
// per second, and the bucket starts full, so 1 MiB needs at least 3 s after the first 256 KiB.
func TestRelayGateLimitsTraffic(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	const total = 1 << 20
	done := make(chan struct{})
	defer close(done)
	go driveClock(f.clock, done)

	got := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(io.Discard, relay)
		got <- n
	}()
	start := f.clock.Now()
	if _, err := c.Write(make([]byte, total)); err != nil {
		t.Fatalf("write to the gate: %v", err)
	}
	_ = c.CloseWrite()
	if n := <-got; n != total {
		t.Fatalf("relay received %d bytes, want %d", n, total)
	}
	if elapsed := f.clock.Now().Sub(start); elapsed < 2*time.Second {
		t.Fatalf("1 MiB took %v of simulated time, want at least 2 s", elapsed)
	}
}

// TestRelayGateRegionsLeavesOutWaitingRegion checks N-48: a region in a wait is left out
// while another region is not waiting, and is back when the wait ends or all regions wait.
func TestRelayGateRegionsLeavesOutWaitingRegion(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1, 2), s)
	f.relay.setErr(errors.New("relay refused in the test"))

	ids := func() []uint16 {
		var out []uint16
		for _, r := range f.gate.regions() {
			out = append(out, uint16(r.ID))
		}
		return out
	}
	if got := ids(); len(got) != 2 {
		t.Fatalf("regions before any attempt = %v, want both", got)
	}

	refuseOnce(t, f.gate, 1, f.gate.groups[0].ports[0])
	if got := ids(); len(got) != 1 || got[0] != 2 {
		t.Fatalf("regions while region 1 waits = %v, want only region 2", got)
	}

	refuseOnce(t, f.gate, 2, f.gate.groups[1].ports[0])
	if got := ids(); len(got) != 2 {
		t.Fatalf("regions while all regions wait = %v, want both", got)
	}

	f.clock.Advance(s.RetryFirst)
	if got := ids(); len(got) != 2 {
		t.Fatalf("regions after the wait of region 1 = %v, want both", got)
	}
}

// TestRelayGateRegionsStunAndGate checks the entries of a region: one STUN-only entry for
// each relay with a STUN port, and one gated entry for the current relay on 127.0.0.1.
func TestRelayGateRegionsStunAndGate(t *testing.T) {
	regions := []NetRelayRegion{{ID: 1, Code: "R1", Relays: []NetRelay{{
		Host:     "relay.test",
		IPv4:     netip.MustParseAddr("192.0.2.10"),
		DERPPort: 443,
		STUNPort: 3478,
		CertName: "sha256-raw:00",
	}}}}
	f := newGateFixture(t, regions, DefaultSettings())
	out := f.gate.regions()
	if len(out) != 1 || len(out[0].Relays) != 2 {
		t.Fatalf("regions = %+v, want one region with a STUN entry and a gated entry", out)
	}
	if again := f.gate.regions(); !reflect.DeepEqual(out, again) {
		t.Fatalf("regions changed without a change of state: %+v and %+v", out, again)
	}
	stun, gated := out[0].Relays[0], out[0].Relays[1]
	if !stun.stunOnly || stun.gated || stun.STUNPort != 3478 {
		t.Errorf("STUN entry = %+v, want STUN-only on port 3478", stun)
	}
	if !gated.gated || gated.stunOnly || gated.STUNPort != -1 || gated.IPv4 != gateAddr {
		t.Errorf("gated entry = %+v, want the gate on 127.0.0.1 without STUN", gated)
	}
	if gated.DERPPort != f.gate.groups[0].ports[0] {
		t.Errorf("gated DERP port = %d, want the listener %d", gated.DERPPort, f.gate.groups[0].ports[0])
	}
}

// TestRelayGateRotatesRelays checks that after a refusal the region gives the next relay,
// and that a connection to the listener of the old relay is closed without a dial.
func TestRelayGateRotatesRelays(t *testing.T) {
	regions := []NetRelayRegion{{ID: 1, Code: "R1", Relays: []NetRelay{
		{Host: "relay.test", DERPPort: 443, STUNPort: -1},
		{Host: "relay2.test", DERPPort: 443, STUNPort: -1},
	}}}
	f := newGateFixture(t, regions, DefaultSettings())
	oldPort, newPort := f.gate.groups[0].ports[0], f.gate.groups[0].ports[1]
	f.relay.setErr(errors.New("relay refused in the test"))

	refuseOnce(t, f.gate, 1, oldPort)
	if got := f.gate.regions()[0].Relays[0].DERPPort; got != newPort {
		t.Fatalf("gated port after the refusal = %d, want the second listener %d", got, newPort)
	}
	expectClosed(t, dialGate(t, oldPort))
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

// TestRelayGateRecoversFromPanic checks that a panic of the dial is a refusal with its cause.
func TestRelayGateRecoversFromPanic(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	f.relay.mu.Lock()
	f.relay.panics = true
	f.relay.mu.Unlock()

	st := refuseOnce(t, f.gate, 1, f.gate.groups[0].ports[0])
	if !errors.Is(st.Reason, errRelayPanic) {
		t.Fatalf("reason = %v, want the panic cause", st.Reason)
	}
}

// TestRelayGateStatesChangeChannel checks that the channel of states closes at a change.
func TestRelayGateStatesChangeChannel(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	_, changed := f.gate.states()
	f.relay.setErr(errors.New("relay refused in the test"))
	refuseOnce(t, f.gate, 1, f.gate.groups[0].ports[0])
	select {
	case <-changed:
	default:
		t.Fatal("the channel of states did not close at the refusal")
	}
}

// TestRelayGateNoRelaysRefused checks that a region without relays is refused, with its cause.
func TestRelayGateNoRelaysRefused(t *testing.T) {
	regions := []NetRelayRegion{{ID: 1, Code: "R1"}}
	f := newGateFixture(t, regions, DefaultSettings())
	st := stateOf(t, f.gate, 1)
	if st.Status != RelayRefused || !errors.Is(st.Reason, errRelayNoRelays) {
		t.Fatalf("state = %+v, want refused for no relays", st)
	}
	if out := f.gate.regions(); len(out) != 1 || len(out[0].Relays) != 0 {
		t.Fatalf("regions = %+v, want one region without relays", out)
	}
}

// TestRelayGateCloseDuringDial checks that close cancels a dial in progress.
func TestRelayGateCloseDuringDial(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	f.relay.mu.Lock()
	f.relay.hold = make(chan struct{})
	f.relay.mu.Unlock()

	_ = dialGate(t, f.gate.groups[0].ports[0])
	waitFor(t, "dial has started", func() bool { return f.relay.dials() == 1 })
	closeGateForTest(t, f.gate)

	if st := stateOf(t, f.gate, 1); st.Status != RelayRefused || !errors.Is(st.Reason, errNodeStopped) {
		t.Fatalf("state after close = %+v, want refused because the node is stopped", st)
	}
}

// TestRelayGateCloseWaitsForCallbacks checks that close waits for a change callback that
// runs, that a second close returns at once, and that the gate refuses after close.
func TestRelayGateCloseWaitsForCallbacks(t *testing.T) {
	clock := newFakeClock(gateStart)
	relay := newFakeRelay()
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	g, err := newRelayGate(relayGateConfig{
		regions:  gateRegionsFor(1),
		settings: DefaultSettings(),
		clock:    clock,
		dial:     relay.dial,
		onChange: func() {
			entered <- struct{}{}
			<-release
		},
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	relay.setErr(errors.New("relay refused in the test"))
	_ = dialGate(t, g.groups[0].ports[0])
	<-entered

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.close(expired); err == nil {
		t.Fatal("close with an expired context returned no error while a callback runs")
	}
	close(release)
	closeGateForTest(t, g)
	if err := g.close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// TestRelayGateCallbackPanicIsLogged checks that a panic of the change callback does not stop the gate.
func TestRelayGateCallbackPanicIsLogged(t *testing.T) {
	clock := newFakeClock(gateStart)
	relay := newFakeRelay()
	relay.setErr(errors.New("relay refused in the test"))
	g, err := newRelayGate(relayGateConfig{
		regions:  gateRegionsFor(1),
		settings: DefaultSettings(),
		clock:    clock,
		dial:     relay.dial,
		onChange: func() { panic("callback failed in the test") },
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })
	refuseOnce(t, g, 1, g.groups[0].ports[0])
	if st := stateOf(t, g, 1); st.Status != RelayWaiting {
		t.Fatalf("state after a panic of the callback = %+v, want waiting", st)
	}
}

// releaseLog records each write that the gate makes to a relay, with the simulated time
// of the write. The limiter takes the bytes just before the write, and the simulated
// clock moves only while a limiter wait is pending, so the time is the time of release.
type releaseLog struct {
	clock *fakeClock
	mu    sync.Mutex
	at    []time.Time
	n     []int
}

// recordingConn is a connection whose writes are recorded in a releaseLog.
type recordingConn struct {
	net.Conn
	log *releaseLog
}

// Write records the write and passes it on.
func (c recordingConn) Write(p []byte) (int, error) {
	c.log.mu.Lock()
	c.log.at = append(c.log.at, c.log.clock.Now())
	c.log.n = append(c.log.n, len(p))
	c.log.mu.Unlock()
	return c.Conn.Write(p)
}

// checkWindows fails the test when some window of the given length carries more than
// limit bytes, and returns the total of the bytes that were recorded.
func (l *releaseLog) checkWindows(t *testing.T, window time.Duration, limit int64) int64 {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var total int64
	for _, n := range l.n {
		total += int64(n)
	}
	for i := range l.at {
		var sum int64
		for j := i; j < len(l.at) && l.at[j].Before(l.at[i].Add(window)); j++ {
			sum += int64(l.n[j])
		}
		if sum > limit {
			t.Fatalf("%d bytes were released in the window from %v, above the limit of %d", sum, l.at[i], limit)
		}
	}
	return total
}

// addrRecorder is a slog handler that keeps the address of each relay gate listener.
type addrRecorder struct {
	mu    sync.Mutex
	addrs []string
}

// Enabled reports true for every level.
func (a *addrRecorder) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps the address of a relay gate line.
func (a *addrRecorder) Handle(_ context.Context, r slog.Record) error {
	if r.Message != relayGateListenMsg {
		return nil
	}
	r.Attrs(func(at slog.Attr) bool {
		if at.Key == relayGateAddressAttr {
			a.mu.Lock()
			a.addrs = append(a.addrs, at.Value.String())
			a.mu.Unlock()
		}
		return true
	})
	return nil
}

// WithAttrs returns the handler itself.
func (a *addrRecorder) WithAttrs([]slog.Attr) slog.Handler { return a }

// WithGroup returns the handler itself.
func (a *addrRecorder) WithGroup(string) slog.Handler { return a }

// list returns the addresses that were kept.
func (a *addrRecorder) list() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.addrs...)
}

// TestRelayGateSendsFiveMiBInOrderWithinLimit checks that 5 MiB sent at once arrive
// complete and in order, and that no window of 10 s carries more than RelayRate times
// 10 bytes (N-47). The delay is in simulated time, so the test is quick.
func TestRelayGateSendsFiveMiBInOrderWithinLimit(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	log := &releaseLog{clock: f.clock}
	f.relay.mu.Lock()
	f.relay.wrap = func(c net.Conn) net.Conn { return recordingConn{Conn: c, log: log} }
	f.relay.mu.Unlock()
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	const total = 5 << 20
	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	done := make(chan struct{})
	defer close(done)
	go driveClock(f.clock, done)

	got := make([]byte, total)
	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(relay, got)
		readErr <- err
	}()
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write to the gate: %v", err)
	}
	if err := <-readErr; err != nil {
		t.Fatalf("relay read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the relay received other bytes than were sent, or out of order")
	}
	limit := s.RelayRate * int64(s.RelayWindow/time.Second)
	if sent := log.checkWindows(t, s.RelayWindow, limit); sent != total {
		t.Fatalf("the gate released %d bytes, want %d", sent, total)
	}
}

// TestRelayGateSharesBudgetBothDirections checks that the two directions of one connection
// draw on one budget: the bytes of both, moved in simulated time, need at least the time
// that the rate allows beyond the bucket (N-47).
func TestRelayGateSharesBudgetBothDirections(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	const each = 1 << 20
	done := make(chan struct{})
	defer close(done)
	go driveClock(f.clock, done)

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- fn()
		}()
	}
	run(func() error { _, err := c.Write(make([]byte, each)); return err })
	run(func() error { _, err := io.ReadFull(relay, make([]byte, each)); return err })
	run(func() error { _, err := relay.Write(make([]byte, each)); return err })
	run(func() error { _, err := io.ReadFull(c, make([]byte, each)); return err })
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("transfer: %v", err)
		}
	}
	// Up to the capacity, the bucket can give at once; after that, RelayRate per second.
	// So the 2 MiB need at least (2 MiB - capacity) / RelayRate seconds.
	elapsed := f.clock.Now().Sub(gateStart)
	if elapsed <= 0 {
		t.Fatal("no simulated time passed; the limiter did not wait")
	}
	moved := float64(2 * each)
	capacity := float64(s.RelayRate)
	if moved > capacity+float64(s.RelayRate)*elapsed.Seconds() {
		t.Fatalf("%.0f bytes moved in %v of simulated time, above the shared limit of %d bytes per second",
			moved, elapsed, s.RelayRate)
	}
}

// TestRelayGateShortConnectionKeepsCount checks that a connection shorter than RetryReset
// does not reset the count of refusals, so the next wait is the second one (N-46).
func TestRelayGateShortConnectionKeepsCount(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	port := f.gate.groups[0].ports[0]
	f.relay.setErr(errors.New("relay refused in the test"))
	st := refuseOnce(t, f.gate, 1, port)
	f.clock.Advance(st.Until.Sub(f.clock.Now()))

	f.relay.setErr(nil)
	_ = dialGate(t, port)
	relay := f.relay.next(t)
	waitFor(t, "connection is up", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })
	f.clock.Advance(s.RetryReset - time.Second)
	_ = relay.Close()

	waitFor(t, "end of the short connection is counted", func() bool {
		st = stateOf(t, f.gate, 1)
		return st.Status == RelayWaiting && st.Reason != nil
	})
	// This wait is longer than a first wait, so a new connection is not held.
	expectClosed(t, dialGate(t, port))
	if got := st.Until.Sub(f.clock.Now()); got != 2*s.RetryFirst {
		t.Fatalf("wait after the short connection = %v, want %v", got, 2*s.RetryFirst)
	}
}

// TestRelayGateRestartBeginsAnew checks a gate that starts after a restart: its region
// waits from the start, its first wait after a refusal is at least RetryFirst, and it
// keeps one upstream connection for the region (N-46, N-49).
func TestRelayGateRestartBeginsAnew(t *testing.T) {
	s := DefaultSettings()
	clock := newFakeClock(gateStart)
	relay := newFakeRelay()
	relay.setErr(errors.New("relay refused in the test"))
	g, err := newRelayGate(relayGateConfig{
		regions:  gateRegionsFor(1),
		settings: s,
		clock:    clock,
		dial:     relay.dial,
		random:   func() uint16 { return 0 },
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })
	port := g.groups[0].ports[0]

	if st := stateOf(t, g, 1); st.Status != RelayWaiting || !st.Until.Equal(gateStart) || st.Reason != nil {
		t.Fatalf("state of a new gate = %+v, want waiting from the start", st)
	}
	st := refuseOnce(t, g, 1, port)
	if got := st.Until.Sub(clock.Now()); got < s.RetryFirst {
		t.Fatalf("first wait of a new gate = %v, want at least %v", got, s.RetryFirst)
	}
	expectClosed(t, dialGate(t, port))
	if got := relay.dials(); got != 1 {
		t.Fatalf("dials of the new gate = %d, want 1", got)
	}
}

// TestRelayGateStatesAndReasons walks one region through every status: waiting before
// the first attempt and during a first dial, connected, waiting with the cause of the
// end of a connection, and refused once the wait is over, with the cause in each case.
func TestRelayGateStatesAndReasons(t *testing.T) {
	s := DefaultSettings()
	f := newGateFixture(t, gateRegionsFor(1), s)
	port := f.gate.groups[0].ports[0]
	refusal := errors.New("refusal of the test")

	if st := stateOf(t, f.gate, 1); st.Status != RelayWaiting || !st.Until.Equal(gateStart) || st.Reason != nil {
		t.Fatalf("state before the first attempt = %+v, want waiting from the start without a reason", st)
	}

	hold := make(chan struct{})
	f.relay.mu.Lock()
	f.relay.hold = hold
	f.relay.mu.Unlock()
	_ = dialGate(t, port)
	waitFor(t, "dial has started", func() bool { return f.relay.dials() == 1 })
	if st := stateOf(t, f.gate, 1); st.Status != RelayWaiting || !st.Until.Equal(gateStart) || st.Reason != nil {
		t.Fatalf("state during the first dial = %+v, want waiting from the start without a reason", st)
	}

	close(hold)
	relay := f.relay.next(t)
	waitFor(t, "connection is up", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })
	if st := stateOf(t, f.gate, 1); st.Reason != nil || !st.Until.IsZero() {
		t.Fatalf("state while connected = %+v, want no reason and no end", st)
	}

	_ = relay.Close()
	waitFor(t, "end of the connection is counted", func() bool {
		st := stateOf(t, f.gate, 1)
		return st.Status == RelayWaiting && st.Reason != nil
	})
	st := stateOf(t, f.gate, 1)
	if !errors.Is(st.Reason, errRelayEnded) || !st.Until.Equal(f.clock.Now().Add(s.RetryFirst)) {
		t.Fatalf("state after the end of a short connection = %+v, want a wait of %v for the end", st, s.RetryFirst)
	}

	f.relay.setErr(refusal)
	f.clock.Advance(s.RetryFirst)
	if st := stateOf(t, f.gate, 1); st.Status != RelayRefused || !errors.Is(st.Reason, errRelayEnded) {
		t.Fatalf("state when the wait is over = %+v, want refused with the last cause", st)
	}
	_ = dialGate(t, port)
	waitFor(t, "refusal of the dial is counted", func() bool {
		st := stateOf(t, f.gate, 1)
		return st.Status == RelayWaiting && errors.Is(st.Reason, refusal)
	})
	f.clock.Advance(2 * s.RetryFirst)
	if st := stateOf(t, f.gate, 1); st.Status != RelayRefused || !errors.Is(st.Reason, refusal) {
		t.Fatalf("state after the second wait = %+v, want refused with the cause of the dial", st)
	}
}

// TestRelayGateCloseDuringLimiterWait checks that close ends a connection that waits in
// the limiter, and that the gate then refuses (N-47).
func TestRelayGateCloseDuringLimiterWait(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	// The clock is not driven, so after the bucket is empty the gate waits in the limiter.
	var received atomic.Int64
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := relay.Read(buf)
			received.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	go func() { _, _ = c.Write(make([]byte, 512<<10)) }()
	// The bucket holds 256 KiB; the last chunk may be only partly covered, so the wait
	// accepts one chunk less. The gate must never pass more than the bucket holds.
	waitFor(t, "the bucket is empty", func() bool { return received.Load() >= 256<<10-relayChunk })
	if got := received.Load(); got > 256<<10 {
		t.Fatalf("received %d bytes before any refill, want at most %d", got, 256<<10)
	}

	closeGateForTest(t, f.gate)
	if st := stateOf(t, f.gate, 1); st.Status != RelayRefused || !errors.Is(st.Reason, errNodeStopped) {
		t.Fatalf("state after close = %+v, want refused because the node is stopped", st)
	}
}

// TestRelayGateBoundsLocalConnections checks that the gate serves at most maxGateConnections
// local connections at once: a connection beyond the bound is closed without a dial.
func TestRelayGateBoundsLocalConnections(t *testing.T) {
	regions := gateRegionsFor(seqIDs(maxGateConnections + 1)...)
	f := newGateFixture(t, regions, DefaultSettings())
	f.relay.mu.Lock()
	f.relay.hold = make(chan struct{}) // dials wait, so each connection stays open
	f.relay.mu.Unlock()

	for i := 0; i < maxGateConnections; i++ {
		_ = dialGate(t, f.gate.groups[i].ports[0])
	}
	waitFor(t, "every allowed connection is dialling", func() bool { return f.relay.dials() == maxGateConnections })
	expectClosed(t, dialGate(t, f.gate.groups[maxGateConnections].ports[0]))
	if got := f.relay.dials(); got != maxGateConnections {
		t.Fatalf("dials = %d, want %d: the connection beyond the bound must not dial", got, maxGateConnections)
	}
}

// TestRelayGateSetRegionsKeepsRetryState checks that a region that leaves the relay list
// loses its listener, and that its wait after a refusal still holds when it returns (N-46).
func TestRelayGateSetRegionsKeepsRetryState(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1, 2), DefaultSettings())
	port := f.gate.groups[0].ports[0]
	f.relay.setErr(errors.New("relay refused in the test"))
	before := refuseOnce(t, f.gate, 1, port)
	f.relay.setErr(nil)

	setGateRegions(t, f.gate, gateRegionsFor(2))
	if states, _ := f.gate.states(); len(states) != 1 || states[0].Region != 2 {
		t.Fatalf("states = %+v, want region 2 only", states)
	}
	if c, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: gateAddr.AsSlice(), Port: port}); err == nil {
		_ = c.Close()
		t.Fatal("the listener of the removed region still accepts connections")
	}

	setGateRegions(t, f.gate, gateRegionsFor(1, 2))
	st := stateOf(t, f.gate, 1)
	if st.Status != RelayWaiting || !st.Until.Equal(before.Until) {
		t.Fatalf("state of the returned region = %+v, want waiting until %v", st, before.Until)
	}
	expectClosed(t, dialGate(t, f.gate.groups[0].ports[0]))
	if got := f.relay.dials(); got != 1 {
		t.Fatalf("dials = %d, want 1: the wait holds for the new listener", got)
	}
}

// TestRelayGateSetRegionsKeepsUnchangedRegion checks that a region with the same relays keeps
// its listener and its open connection, and that a new region gets a listener.
func TestRelayGateSetRegionsKeepsUnchangedRegion(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	port := f.gate.groups[0].ports[0]
	c := dialGate(t, port)
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()

	setGateRegions(t, f.gate, gateRegionsFor(2, 1))
	if got := f.gate.groups[1].ports[0]; got != port {
		t.Fatalf("port of region 1 = %d, want %d as before", got, port)
	}
	if got := f.gate.regions(); got[0].later || !got[1].later {
		t.Fatalf("regions = %+v, want only the second marked as later", got)
	}
	go func() { _, _ = c.Write([]byte("hello")) }()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(relay, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("relay read %q, %v; want hello", buf, err)
	}

	_ = dialGate(t, f.gate.groups[0].ports[0])
	other := f.relay.next(t)
	defer func() { _ = other.Close() }()
}

// TestRelayGateSetRegionsReplacesRelay checks that a changed relay closes the connection to
// the old one without counting a refusal, and that a new connection dials at once.
func TestRelayGateSetRegionsReplacesRelay(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	c := dialGate(t, f.gate.groups[0].ports[0])
	relay := f.relay.next(t)
	defer func() { _ = relay.Close() }()
	waitFor(t, "the region is connected", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })

	changed := gateRegionsFor(1)
	changed[0].Relays[0].Host = "other.test"
	setGateRegions(t, f.gate, changed)
	expectClosed(t, c)
	if st := stateOf(t, f.gate, 1); st.Status == RelayConnected || st.Reason != nil || st.Until.After(f.clock.Now()) {
		t.Fatalf("state after the change = %+v, want no connection, no refusal and no wait", st)
	}

	_ = dialGate(t, f.gate.groups[0].ports[0])
	next := f.relay.next(t)
	defer func() { _ = next.Close() }()
}

// TestRelayGateSetRegionsRefusesAndKeeps checks that a list that is not valid, a listener
// that does not open and a closed gate give an error, and that the gate keeps its regions.
func TestRelayGateSetRegionsRefusesAndKeeps(t *testing.T) {
	var fail atomic.Bool
	relay := newFakeRelay()
	g, err := newRelayGate(relayGateConfig{
		regions:  gateRegionsFor(1),
		settings: DefaultSettings(),
		dial:     relay.dial,
		listen: func(network, address string) (net.Listener, error) {
			if fail.Load() {
				return nil, errors.New("no more ports in the test")
			}
			return net.Listen(network, address)
		},
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })
	port := g.groups[0].ports[0]

	if err := g.setRegions(gateRegionsFor(0)); err == nil {
		t.Fatal("setRegions with region 0 returned no error")
	}
	fail.Store(true)
	var pe *Error
	if err := g.setRegions(gateRegionsFor(2)); !errors.As(err, &pe) || pe.Code != CodeNodeFailed {
		t.Fatalf("setRegions with a failing listener = %v, want the code %s", err, CodeNodeFailed)
	}
	if got := gateRegionIDs(g); !reflect.DeepEqual(got, []uint16{1}) {
		t.Fatalf("regions after the errors = %v, want region 1", got)
	}
	_ = dialGate(t, port)
	end := relay.next(t)
	defer func() { _ = end.Close() }()

	closeGateForTest(t, g)
	if err := g.setRegions(gateRegionsFor(2)); !errors.Is(err, errNodeStopped) {
		t.Fatalf("setRegions after close = %v, want node stopped", err)
	}
}

// setGateRegions changes the relay list of g and fails the test on an error.
func setGateRegions(t *testing.T, g *relayGate, regions []NetRelayRegion) {
	t.Helper()
	if err := g.setRegions(regions); err != nil {
		t.Fatalf("setRegions: %v", err)
	}
}

// gateRegionIDs returns the identifiers of the regions that the gate gives to the control server.
func gateRegionIDs(g *relayGate) []uint16 {
	var out []uint16
	for _, r := range g.regions() {
		out = append(out, uint16(r.ID))
	}
	return out
}

// TestRelayGateWaitEndRestoresRegion checks N-48 through the timer of the gate: a region in
// a wait is left out of regions while another region is free, and the end of the wait calls
// onChange and gives the region back.
func TestRelayGateWaitEndRestoresRegion(t *testing.T) {
	s := DefaultSettings()
	clock := newFakeClock(gateStart)
	relay := newFakeRelay()
	relay.setErr(errors.New("relay refused in the test"))
	var calls atomic.Int64
	g, err := newRelayGate(relayGateConfig{
		regions:  gateRegionsFor(1, 2),
		settings: s,
		clock:    clock,
		dial:     relay.dial,
		random:   func() uint16 { return 0 },
		onChange: func() { calls.Add(1) },
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })

	refuseOnce(t, g, 1, g.groups[0].ports[0])
	// The callback of the refusal runs after the state is set, so wait for it first.
	waitFor(t, "refusal calls onChange", func() bool { return calls.Load() >= 1 })
	if got := gateRegionIDs(g); !reflect.DeepEqual(got, []uint16{2}) {
		t.Fatalf("regions while region 1 waits = %v, want only region 2", got)
	}

	before := calls.Load()
	clock.Advance(s.RetryFirst)
	waitFor(t, "end of the wait calls onChange", func() bool { return calls.Load() > before })
	if got := gateRegionIDs(g); !reflect.DeepEqual(got, []uint16{1, 2}) {
		t.Fatalf("regions after the wait of region 1 = %v, want both", got)
	}
	if st := stateOf(t, g, 1); st.Status != RelayRefused || st.Reason == nil {
		t.Fatalf("state after the wait = %+v, want refused with the cause", st)
	}
}

// TestRelayGateDestinationRefusedStatus checks that a dial refused by the destination policy
// shows as refused with the cause, and that errors.As still finds the code (N-42).
func TestRelayGateDestinationRefusedStatus(t *testing.T) {
	f := newGateFixture(t, gateRegionsFor(1), DefaultSettings())
	port := f.gate.groups[0].ports[0]
	f.relay.setErr(refused("relay.test:443", errNotAllowed))

	expectClosed(t, dialGate(t, port))
	waitFor(t, "refusal of the policy is counted", func() bool {
		st := stateOf(t, f.gate, 1)
		return st.Status == RelayRefused && st.Reason != nil
	})
	st := stateOf(t, f.gate, 1)
	var pe *Error
	if !errors.As(st.Reason, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("reason = %v, want the code %s", st.Reason, CodeDestinationRefused)
	}
	if !errors.Is(st.Reason, errNotAllowed) {
		t.Fatalf("reason = %v, want the cause of the policy", st.Reason)
	}
}

// TestRelayGateWhoEndedFirstN46 checks who ended a connection, on both sides of
// RetryNodeEnd. Only an end by the node from 10 s on is no refusal: the gate then stays
// with the same relay, reports no reason and allows a new connection after RetryFirst.
// Every other end moves to the next relay.
func TestRelayGateWhoEndedFirstN46(t *testing.T) {
	s := DefaultSettings()
	cases := []struct {
		name    string
		byNode  bool
		lived   time.Duration
		refusal bool
	}{
		{"node before 10 s", true, s.RetryNodeEnd - time.Millisecond, true},
		{"node at 10 s", true, s.RetryNodeEnd, false},
		{"node after 1 min", true, s.RetryReset, false},
		{"relay at 10 s", false, s.RetryNodeEnd, true},
		{"relay after 1 min", false, s.RetryReset, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			regions := gateRegionsFor(1, 2)
			second := regions[0].Relays[0]
			second.Host = "second.example.com"
			regions[0].Relays = append(regions[0].Relays, second)
			f := newGateFixture(t, regions, s)

			local := dialGate(t, f.gate.groups[0].ports[0])
			relay := f.relay.next(t)
			defer func() { _ = relay.Close() }()
			waitFor(t, "connection is up", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })
			f.clock.Advance(c.lived)
			if c.byNode {
				_ = local.Close()
			} else {
				_ = relay.Close()
			}
			var st RelayRegionState
			waitFor(t, "the end is counted", func() bool {
				st = stateOf(t, f.gate, 1)
				return st.Status == RelayWaiting && st.Until.After(f.clock.Now())
			})

			wantCur := 0
			if c.refusal && !c.byNode { // a first end by the node can be a latency probe
				wantCur = 1
			}
			f.gate.mu.Lock()
			cur := f.gate.groups[0].cur
			f.gate.mu.Unlock()
			if cur != wantCur || (st.Reason != nil) != c.refusal {
				t.Fatalf("relay %d, reason %v; want relay %d, refusal %v", cur, st.Reason, wantCur, c.refusal)
			}
			// Each of these waits is a first one after an attempt that reached the relay, so the
			// region stays in the map (N-48).
			if got := f.gate.regions(); len(got) != 2 {
				t.Fatalf("regions in the map = %+v, want both", got)
			}
			if got := st.Until.Sub(f.clock.Now()); got != s.RetryFirst {
				t.Fatalf("wait = %v, want %v", got, s.RetryFirst)
			}
			if c.refusal {
				return
			}

			// The node connects again at once: the gate holds it and dials after the pause.
			_ = dialGate(t, f.gate.groups[0].ports[0])
			waitFor(t, "the new connection is held", func() bool { return gateHolds(f.gate) })
			if got := f.relay.dials(); got != 1 {
				t.Fatalf("dials before the pause ended = %d, want 1", got)
			}
			f.clock.Advance(s.RetryFirst)
			again := f.relay.next(t)
			defer func() { _ = again.Close() }()
			waitFor(t, "connected again", func() bool { return stateOf(t, f.gate, 1).Status == RelayConnected })
		})
	}
}

// seqIDs returns the identifiers 1 to n.
func seqIDs(n int) []uint16 {
	out := make([]uint16, n)
	for i := range out {
		out[i] = uint16(i + 1)
	}
	return out
}
