// Relay gate between the node and its relays (N-46 to N-49).
//
// Inputs: a relayGateConfig with the relay regions of the group, the Settings (the retry
// times of N-46, RelayRate and RelayWindow of N-47), a Clock, a logger, the dial function
// that opens a connection to a relay (node.go passes netPolicy.dial with the purpose of a
// relay), an optional listen function, an optional random source, and a callback for
// changes. The inputs at run time are the local TCP connections of the DERP client of
// tailscale to the listeners on 127.0.0.1. Outputs: the relay regions that the control
// server gives to the node (regions), the state of each region with a channel that closes
// at the next change (states), and the bytes that pass between a local connection and its
// relay, at the rate of the limiter. The gate copies bytes and never reads them as TLS.
// A change of the relay list (setRegions) opens listeners for new relays and closes those of
// removed ones. A region with the same relays keeps its listeners and its connection, and a
// region keeps its retry state also while the list leaves it out.
// Calls: relayRetry (relayretry.go), relayLimiter (relaylimit.go), validateRegions and
// NetRelay (netpolicy.go), the Clock, the callback, and package net. Log lines hold the
// region and the cause, never a key or a token.
//
// Obligations: N-46 the retry state of each region is relayRetry. A connection that ended
// counts as a refusal, except one that the node ended first after RetryNodeEnd or more:
// then the region keeps its relay and pauses for the first wait. N-47 every byte of the
// relay connections goes through the one limiter of the gate. N-48 regions in a wait
// after a refusal are left out of regions while another region is not in such a wait, except
// for a wait for which the gate holds a connection (see below).
// N-49 at most one upstream connection per region, and no second local connection is
// dialled while one is open.
//
// When the last attempt reached the relay and the wait is no longer than the longest first
// wait, the gate holds one local connection of the region and dials for it when the wait is
// over. The latency probe over HTTPS of tailscale's netcheck is such an attempt and counts as
// a refusal, and the DERP connection follows it at once; closing that one would lose the
// first packets of the node. For the same reason the map keeps the region during such a wait:
// the node closes its connection to a region that the map leaves out, the change of the map
// starts another netcheck, and each further probe would double the wait. When the node closes
// the held connection, the gate dials nothing for it. In every other wait the gate closes a
// new local connection at once.
//
// After a longer wait the map lists the region again, and a probe that came first would start
// the next, longer wait. So the engine connects the home region as soon as the map lists it
// (connectRegion in engine.go), and the gate closes the probe while that connection is open.
package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	// relayGateListenMsg is the message of the debug line that reports each listener.
	// The network trace test reads the address attribute of this line.
	relayGateListenMsg = "relay gate listens"
	// relayGateAddressAttr is the attribute of relayGateListenMsg that holds the address.
	relayGateAddressAttr = "address"
	// relayDialTimeout bounds one dial to a relay.
	relayDialTimeout = 10 * time.Second
	// maxGateConnections bounds the local connections that the gate serves at once (AGENTS.md section 6).
	maxGateConnections = 16
	// gateAcceptWait is the wait after an accept error that does not come from a close.
	gateAcceptWait = 10 * time.Millisecond
	// gateHost is the address of every listener: a literal, so that no name lookup is made.
	gateHost = "127.0.0.1"
)

// gateAddr is gateHost as an address.
var gateAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// errRelayEnded is the cause of an attempt that ended without an error, such as a
// connection that the relay closed cleanly.
var errRelayEnded = errors.New("relay connection ended")

// errRelayNoRelays is the cause of a region that has no relay.
var errRelayNoRelays = errors.New("region has no relays")

// errRelayPanic is the cause of a connection that failed inside the gate.
var errRelayPanic = errors.New("relay connection failed inside the gate")

// RelayStatus is the state of one relay region of a group.
type RelayStatus int

const (
	// RelayConnected means that the connection to the region is open.
	RelayConnected RelayStatus = iota + 1
	// RelayWaiting means that a wait after a refusal runs, or that there is no refusal to
	// report: before the first one, and after an end by the node that is none (N-46).
	RelayWaiting
	// RelayRefused means that the wait is over, or that the region cannot be used, and no connection exists.
	RelayRefused
)

// String returns the name of the status: connected, waiting or refused.
func (s RelayStatus) String() string {
	switch s {
	case RelayConnected:
		return "connected"
	case RelayWaiting:
		return "waiting"
	case RelayRefused:
		return "refused"
	default:
		return "unknown"
	}
}

// RelayRegionState is the state of one relay region, as the caller of Node.RelayStates gets it.
type RelayRegionState struct {
	// Region is the identifier of the region in the relay list.
	Region uint16
	// Status is connected, waiting or refused.
	Status RelayStatus
	// Until is the end of the wait when Status is RelayWaiting. Before the first attempt
	// it is the time at which the gate started. After an end by the node that is no refusal,
	// it is the time from which a new attempt may start, which can be in the past.
	Until time.Time
	// Reason is the last refusal when the region waits, and the cause when it is refused.
	// It is nil when the region is connected, when the first attempt has not failed, and
	// after an end by the node that is no refusal.
	Reason error
}

// relayGateConfig holds what newRelayGate needs.
type relayGateConfig struct {
	regions  []NetRelayRegion
	settings Settings
	clock    Clock                                               // nil means the system clock
	logger   *slog.Logger                                        // nil discards the log
	dial     dialFunc                                            // opens a connection to a relay; required
	listen   func(network, address string) (net.Listener, error) // nil means net.Listen
	random   func() uint16                                       // nil means cryptoRandom16
	onChange func()                                              // nil does nothing
}

// gateRegion is the state of one region: its relays, the relay that the map gives, and its retry.
// The gate keeps it while the relay list leaves the region out, so that the retry state stays.
type gateRegion struct {
	id     uint16
	code   string
	relays []NetRelay // the real relays, in the order of the list
	ports  []int      // the TCP port of the listener of each relay
	cur    int        // the index of the relay that the map gives
	retry  *relayRetry
	up     bool        // the upstream connection of the open attempt exists
	held   bool        // a local connection waits for the end of the wait
	reach  bool        // the last attempt that ended had reached the relay
	brief  bool        // the current wait is one for which the gate holds a connection
	last   error       // the last refusal; nil before the first and after an end that is none
	stop   func() bool // stops the timer that ends the current wait; nil when none runs

	listeners []net.Listener     // the listener of each relay, in the order of relays
	ctx       context.Context    // ends the attempts for these relays; nil while the list leaves the region out
	cancel    context.CancelFunc // cancels ctx
	gen       int                // counts the removals of relays; an attempt of an older one is dropped
}

// gateAttempt is what one local connection keeps from the time it was accepted: its region,
// and the relay, the generation and the context of the listener.
type gateAttempt struct {
	r     *gateRegion
	gen   int
	idx   int
	relay NetRelay
	ctx   context.Context
}

// relayGate is the loopback stand-in for the relays of one node. It is safe for concurrent use.
//
// Lock order: the gate's lock is taken alone or inside the lock of the node, never the
// other way round. The gate calls neither the dial function nor onChange while it holds its lock.
type relayGate struct {
	logger   *slog.Logger
	clock    Clock
	dial     dialFunc
	onChange func()
	limiter  *relayLimiter
	started  time.Time
	maxHold  time.Duration // the longest wait for which a local connection is held
	listen   func(network, address string) (net.Listener, error)
	newRetry func() *relayRetry
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup // accept loops and connection handlers
	calls    sync.WaitGroup // calls of onChange that are in progress
	drained  chan struct{}  // closed when every goroutine and call has ended

	mu      sync.Mutex
	closed  bool
	changed chan struct{}            // closed at the next change of a state or of the map
	groups  []*gateRegion            // the regions of the relay list, in its order
	known   map[uint16]*gateRegion   // every region that a relay list held, by identifier
	served  int                      // local connections that the gate serves
	conns   map[net.Conn]*gateRegion // local and upstream connections, closed by close
}

// newRelayGate checks the configuration, opens one listener on 127.0.0.1 for each relay,
// and starts to accept. On an error it closes the listeners it has opened.
func newRelayGate(cfg relayGateConfig) (*relayGate, error) {
	if err := cfg.settings.validate(); err != nil {
		return nil, err
	}
	if cfg.dial == nil {
		return nil, invalidControl("relay gate needs a dial function")
	}
	clock := cfg.clock
	if clock == nil {
		clock = systemClock{}
	}
	logger := cfg.logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	listen := cfg.listen
	if listen == nil {
		listen = func(network, address string) (net.Listener, error) { return net.Listen(network, address) }
	}
	random := cfg.random
	if random == nil {
		random = cryptoRandom16
	}
	onChange := cfg.onChange
	if onChange == nil {
		onChange = func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &relayGate{
		logger:   logger,
		clock:    clock,
		dial:     cfg.dial,
		onChange: onChange,
		limiter:  newRelayLimiter(clock, cfg.settings),
		started:  clock.Now(),
		maxHold:  relayWait(1, math.MaxUint16, cfg.settings),
		listen:   listen,
		newRetry: func() *relayRetry { return newRelayRetry(cfg.settings, random) },
		ctx:      ctx,
		cancel:   cancel,
		drained:  make(chan struct{}),
		changed:  make(chan struct{}),
		known:    map[uint16]*gateRegion{},
		conns:    map[net.Conn]*gateRegion{},
	}
	if err := g.setRegions(cfg.regions); err != nil {
		cancel()
		return nil, err
	}
	return g, nil
}

// setRegions replaces the relay list of the gate. It opens a listener for each relay of a
// region that is new or whose relays changed, and closes the listeners and connections that
// such a region, or a region that the list leaves out, had before. An attempt that ends that
// way is not a refusal. A region whose relays are the same keeps them. Every region keeps its
// retry state (N-46). On an error nothing changes. It does not call onChange.
func (g *relayGate) setRegions(regions []NetRelayRegion) error {
	if err := validateRegions(regions); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errNodeStopped
	}
	// Every new listener is opened before anything changes, so that a failure leaves the gate as it was.
	opened := map[uint16][]net.Listener{}
	fail := func(err error) error {
		for _, lns := range opened {
			closeListeners(lns)
		}
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("relay gate: %w", err)}
	}
	listed := make(map[uint16]bool, len(regions))
	for _, reg := range regions {
		listed[reg.ID] = true
		if r := g.known[reg.ID]; r != nil && r.ctx != nil && slices.Equal(r.relays, reg.Relays) {
			continue
		}
		opened[reg.ID] = nil
		for range reg.Relays {
			ln, err := g.listen("tcp", net.JoinHostPort(gateHost, "0"))
			if err != nil {
				return fail(err)
			}
			opened[reg.ID] = append(opened[reg.ID], ln)
			if _, ok := ln.Addr().(*net.TCPAddr); !ok {
				return fail(errors.New("listener has no TCP address"))
			}
		}
	}
	for _, r := range g.groups {
		if !listed[r.id] {
			g.retireLocked(r)
		}
	}
	g.groups = make([]*gateRegion, 0, len(regions))
	for _, reg := range regions {
		r := g.known[reg.ID]
		if r == nil {
			r = &gateRegion{id: reg.ID, retry: g.newRetry()}
			g.known[reg.ID] = r
		}
		r.code = reg.Code
		g.groups = append(g.groups, r)
		if lns, changed := opened[reg.ID]; changed {
			g.retireLocked(r)
			g.openLocked(r, reg.Relays, lns)
		}
	}
	g.changedLocked()
	return nil
}

// openLocked gives the region its relays and their listeners, and starts to accept.
// The caller holds g.mu.
func (g *relayGate) openLocked(r *gateRegion, relays []NetRelay, lns []net.Listener) {
	r.relays = slices.Clone(relays)
	r.listeners = lns
	r.ports = make([]int, len(lns))
	r.cur = 0
	r.ctx, r.cancel = context.WithCancel(g.ctx)
	for i, ln := range lns {
		if addr, ok := ln.Addr().(*net.TCPAddr); ok { // setRegions has checked the type
			r.ports[i] = addr.Port
		}
		g.logger.Debug(relayGateListenMsg, relayGateAddressAttr, ln.Addr().String())
		g.wg.Add(1)
		go g.acceptLoop(gateAttempt{r: r, gen: r.gen, idx: i, relay: r.relays[i], ctx: r.ctx}, ln)
	}
}

// retireLocked closes the listeners and connections of the region and drops its open attempt
// without counting it. The count of refusals and the wait stay. The caller holds g.mu.
func (g *relayGate) retireLocked(r *gateRegion) {
	if r.ctx == nil {
		return
	}
	r.cancel()
	r.ctx, r.cancel = nil, nil
	closeListeners(r.listeners)
	r.listeners = nil
	for c, of := range g.conns {
		if of == r {
			_ = c.Close()
		}
	}
	r.gen++
	r.retry.open = false
	r.up, r.held = false, false
}

// closeListeners closes each listener.
func closeListeners(lns []net.Listener) {
	for _, ln := range lns {
		_ = ln.Close()
	}
}

// acceptLoop accepts the local connections of one listener until the gate closes or the
// relays of the region change. from holds what each of these connections keeps.
func (g *relayGate) acceptLoop(from gateAttempt, ln net.Listener) {
	defer g.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if from.ctx.Err() != nil {
				return
			}
			// An accept error that is not a close waits a little. The wait ends at once on close.
			t := time.NewTimer(gateAcceptWait)
			select {
			case <-from.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		g.accepted(from, c)
	}
}

// accepted decides whether a new local connection is served. It is closed at once when
// the gate is closed, when the relays of the region have changed since, when the listener
// is not the relay that the map gives, when the bound is reached, when the region has an open attempt or a held connection (N-49), or
// when it waits, unless the last attempt reached the relay and the wait is at most maxHold.
// Such a connection sends nothing out and is not counted. In the excepted case the
// connection is held, and nothing is dialled for it before the wait is over (N-46).
func (g *relayGate) accepted(a gateAttempt, local net.Conn) {
	r := a.r
	g.mu.Lock()
	now := g.clock.Now()
	var waited chan struct{} // closed when the wait of a held connection is over
	ok := !g.closed && r.gen == a.gen && r.cur == a.idx && g.served < maxGateConnections && !r.held
	if ok && !r.retry.begin(now) {
		until, waiting := r.retry.waiting(now)
		if ok = waiting && g.holdable(r, until.Sub(now)); ok {
			r.held = true
			waited = make(chan struct{})
			// The timer is not stopped on close: the handler then ends through a.ctx, and the
			// timer only closes a channel that nothing reads.
			g.clock.AfterFunc(until.Sub(now), func() { close(waited) })
		}
	}
	if !ok {
		g.mu.Unlock()
		_ = local.Close()
		return
	}
	g.served++
	g.conns[local] = r
	g.wg.Add(1)
	g.mu.Unlock()
	go g.serve(a, local, waited)
}

// serve runs one attempt: the wait of a held connection, the dial, then the copy of both
// directions. The attempt ends with finish, which counts it as a refusal (N-46).
func (g *relayGate) serve(a gateAttempt, local net.Conn, waited <-chan struct{}) {
	defer g.wg.Done()
	src := local
	if waited != nil {
		early, ok := g.awaitAttempt(a, local, waited)
		if !ok {
			return
		}
		src = &earlyConn{Conn: local, early: early}
	}
	var up net.Conn
	byNode, cause := g.carry(a, src, &up)
	g.finish(a, local, up, byNode, cause)
}

// awaitAttempt waits for the end of the wait of a held connection and opens its attempt. It
// returns the bytes that the node sent during the wait. It reports false, with the connection
// closed and nothing counted, when the node or the gate has closed, or the attempt cannot be
// opened.
func (g *relayGate) awaitAttempt(a gateAttempt, local net.Conn, waited <-chan struct{}) ([]byte, bool) {
	r := a.r
	early := make(chan earlyBytes, 1)
	go func() { early <- readEarly(local, g.limiter.chunk()) }()
	var got earlyBytes
	select {
	case got = <-early:
		if got.err == nil { // the buffer is full, so the end of the connection cannot be seen
			select {
			case <-waited:
			case <-a.ctx.Done():
			}
		}
	case <-waited:
		_ = local.SetReadDeadline(time.Unix(1, 0)) // ends the read
		got = <-early
		_ = local.SetReadDeadline(time.Time{})
	case <-a.ctx.Done():
		_ = local.Close()
		got = <-early
	}
	open := got.err == nil || errors.Is(got.err, os.ErrDeadlineExceeded)
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.gen == a.gen {
		r.held = false
		if open && !g.closed && r.retry.begin(g.clock.Now()) {
			return got.data, true
		}
	}
	delete(g.conns, local)
	g.served--
	_ = local.Close()
	return nil, false
}

// earlyBytes is what a node sent on a held connection, and the error that ended the read.
type earlyBytes struct {
	data []byte
	err  error
}

// readEarly reads from c until limit bytes are there, which gives no error, or a read fails.
func readEarly(c net.Conn, limit int) earlyBytes {
	buf := make([]byte, limit)
	n, err := io.ReadFull(c, buf)
	return earlyBytes{data: buf[:n], err: err}
}

// earlyConn is a local connection whose first reads return the bytes read during the wait.
// Only one goroutine reads from it.
type earlyConn struct {
	net.Conn
	early []byte
}

// Read returns the early bytes first, then reads from the connection.
func (c *earlyConn) Read(p []byte) (int, error) {
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// carry dials the relay of the listener and copies the bytes until one side ends. It
// reports whether the side of the node ended first, and returns the cause of the end.
// A panic becomes errRelayPanic, so that finish always runs.
func (g *relayGate) carry(a gateAttempt, local net.Conn, up *net.Conn) (byNode bool, cause error) {
	defer func() {
		if p := recover(); p != nil {
			g.logger.Error("relay gate connection failed", "region", a.r.id)
			byNode, cause = false, errRelayPanic
		}
	}()
	address := net.JoinHostPort(a.relay.Host, strconv.Itoa(a.relay.derpPort()))
	dctx, cancel := context.WithTimeout(a.ctx, relayDialTimeout)
	conn, err := g.dial(dctx, "tcp", address)
	cancel()
	if err != nil {
		return false, err
	}
	*up = conn
	if err := g.established(a, conn); err != nil {
		return false, err
	}
	return g.copyBoth(a.ctx, local, conn)
}

// established records that the upstream connection exists. It fails when the gate has closed
// or the relays of the region have changed.
func (g *relayGate) established(a gateAttempt, up net.Conn) error {
	r := a.r
	g.mu.Lock()
	if g.closed || r.gen != a.gen {
		g.mu.Unlock()
		return errNodeStopped
	}
	g.conns[up] = r
	r.retry.established(g.clock.Now())
	r.up = true
	g.changedLocked()
	call := g.callbackLocked()
	g.mu.Unlock()
	if call {
		g.runCallback()
	}
	return nil
}

// pumpEnd says how one direction of a copy ended: the connection whose read or write
// failed, or nil when neither connection did, and the error.
type pumpEnd struct {
	side net.Conn
	err  error
}

// copyBoth copies both directions. When one direction ends, both connections close, and
// the function returns after the other direction has ended too. The direction that ends
// first says which side ended the connection: it reports true for the side of the node.
func (g *relayGate) copyBoth(parent context.Context, local, up net.Conn) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ends := make(chan pumpEnd, 2)
	go func() { ends <- g.pump(ctx, up, local) }()
	go func() { ends <- g.pump(ctx, local, up) }()
	first := <-ends
	cancel()
	_ = local.Close()
	_ = up.Close()
	second := <-ends
	cause := first.err
	if cause == nil {
		cause = second.err
	}
	return first.side == local, cause
}

// pump copies from src to dst. Each read is taken from the limiter before it is written,
// so a read waits while the limiter waits. The bytes read before an end are written first.
func (g *relayGate) pump(ctx context.Context, dst, src net.Conn) (end pumpEnd) {
	defer func() {
		if p := recover(); p != nil {
			g.logger.Error("relay gate copy failed")
			end = pumpEnd{err: errRelayPanic}
		}
	}()
	buf := make([]byte, g.limiter.chunk())
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := g.limiter.take(ctx, n); err != nil {
				return pumpEnd{err: err}
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return pumpEnd{side: dst, err: err}
			}
		}
		if rerr != nil {
			return pumpEnd{side: src, err: rerr}
		}
	}
}

// finish closes the connections of an attempt and ends it (N-46). A refusal moves the
// region to its next relay, which the map then gives. An end by the node keeps the relay
// when it is no refusal, and when the gate holds a connection in the wait after it. A wait
// follows in every case. An attempt for relays that the region no longer has is only closed.
func (g *relayGate) finish(a gateAttempt, local, up net.Conn, byNode bool, cause error) {
	r := a.r
	_ = local.Close()
	if up != nil {
		_ = up.Close()
	}
	if cause == nil || errors.Is(cause, io.EOF) {
		cause = errRelayEnded
	}
	g.mu.Lock()
	delete(g.conns, local)
	if up != nil {
		delete(g.conns, up)
	}
	g.served--
	if r.gen != a.gen {
		g.mu.Unlock()
		return
	}
	var until time.Time
	refusal := true
	if byNode {
		until, refusal = r.retry.endByNode(g.clock.Now())
	} else {
		until = r.retry.end(g.clock.Now())
	}
	r.up = false
	r.reach = up != nil
	r.brief = g.holdable(r, until.Sub(g.clock.Now()))
	r.last = nil
	if refusal {
		r.last = cause
		// Without UDP the node measures its home region with a short connection each time the
		// map changes, and ends it first. Another relay would change the map, so the node would
		// measure again and not stay connected. So the relay stays after such an end, while the
		// gate holds the next connection.
		if n := len(r.relays); n > 0 && (!byNode || !r.brief) {
			r.cur = (r.cur + 1) % n
		}
	}
	g.logger.Debug("relay gate attempt ended", "region", r.id, "byNode", byNode, "refusal", refusal, "error", cause)
	g.armLocked(r, until)
	g.changedLocked()
	call := g.callbackLocked()
	g.mu.Unlock()
	if call {
		g.runCallback()
	}
}

// armLocked starts the timer that ends the wait of a region at until, and stops the old one.
// The caller holds g.mu.
func (g *relayGate) armLocked(r *gateRegion, until time.Time) {
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
	if g.closed {
		return
	}
	d := until.Sub(g.clock.Now())
	if d <= 0 {
		return
	}
	r.stop = g.clock.AfterFunc(d, g.waitOver)
}

// waitOver is the timer of a wait. It reports the change, so that the map gets the region again.
func (g *relayGate) waitOver() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.changedLocked()
	call := g.callbackLocked()
	g.mu.Unlock()
	if call {
		g.runCallback()
	}
}

// changedLocked wakes the waiters of states. The caller holds g.mu.
func (g *relayGate) changedLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// callbackLocked reports whether onChange may be called now, and if so counts the call, so
// that close waits for it. The caller holds g.mu.
func (g *relayGate) callbackLocked() bool {
	if g.closed {
		return false
	}
	g.calls.Add(1)
	return true
}

// runCallback calls onChange without the lock. A panic is logged and does not stop the gate.
func (g *relayGate) runCallback() {
	defer g.calls.Done()
	defer func() {
		if p := recover(); p != nil {
			g.logger.Error("relay gate change callback failed")
		}
	}()
	g.onChange()
}

// holdable reports whether the gate holds a connection of the region during a wait of which
// left remains: the last attempt reached the relay, and left is at most maxHold.
func (g *relayGate) holdable(r *gateRegion, left time.Duration) bool {
	return r.reach && left <= g.maxHold
}

// leftOut reports whether the region waits after a refusal at now, in a wait for which the
// gate holds no connection. The pause after an end by the node that is no refusal does not
// count. The caller holds g.mu.
func (g *relayGate) leftOut(r *gateRegion, now time.Time) bool {
	_, ok := r.retry.waiting(now)
	return ok && r.last != nil && !r.brief
}

// regions returns the relay regions for the control server. Each region gives one STUN-only
// entry for each relay with a STUN port, and one gated entry for its current relay. Every
// region but the first of the relay list is marked as later, also when it is given first. A region
// in a wait after a refusal is left out while another region is not in one (N-48); when all
// are, all stay. A wait for which the gate holds a connection does not leave the region out:
// the node would close that connection.
// The result is the same for the same state, so that the control server sees no change.
func (g *relayGate) regions() []NetRelayRegion {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	free := 0
	for _, r := range g.groups {
		if !g.leftOut(r, now) {
			free++
		}
	}
	out := make([]NetRelayRegion, 0, len(g.groups))
	for i, r := range g.groups {
		if free > 0 && g.leftOut(r, now) {
			continue
		}
		m := mapRegion(r)
		m.later = i > 0
		out = append(out, m)
	}
	return out
}

// mapRegion returns the entries of one region for the control server. The caller holds g.mu.
func mapRegion(r *gateRegion) NetRelayRegion {
	out := NetRelayRegion{ID: r.id, Code: r.code}
	for _, relay := range r.relays {
		if relay.stunPort() > 0 {
			stun := relay
			stun.stunOnly = true
			out.Relays = append(out.Relays, stun)
		}
	}
	if len(r.relays) > 0 {
		cur := r.relays[r.cur]
		out.Relays = append(out.Relays, NetRelay{
			Host:     cur.Host,
			IPv4:     gateAddr,
			DERPPort: r.ports[r.cur],
			STUNPort: -1,
			CertName: cur.CertName,
			gated:    true,
		})
	}
	return out
}

// states returns the state of each region and the channel that closes at the next change.
// After close, every region is refused, and the call does not block.
func (g *relayGate) states() ([]RelayRegionState, <-chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	out := make([]RelayRegionState, 0, len(g.groups))
	for _, r := range g.groups {
		out = append(out, g.stateLocked(r, now))
	}
	return out, g.changed
}

// stateLocked returns the state of one region at now. The caller holds g.mu.
func (g *relayGate) stateLocked(r *gateRegion, now time.Time) RelayRegionState {
	s := RelayRegionState{Region: r.id}
	refused := func(cause error) RelayRegionState {
		s.Status = RelayRefused
		s.Reason = reasonOf(r.id, cause)
		return s
	}
	switch {
	case g.closed:
		return refused(errNodeStopped)
	case len(r.relays) == 0:
		return refused(errRelayNoRelays)
	case r.up:
		s.Status = RelayConnected
		return s
	case destinationRefused(r.last):
		// The policy refused the destination, so the caller sees refused with the cause (N-42).
		// The wait of N-46 still runs in the background.
		return refused(r.last)
	}
	if until, ok := r.retry.waiting(now); ok {
		s.Status, s.Until, s.Reason = RelayWaiting, until, reasonOf(r.id, r.last)
		return s
	}
	if r.last == nil {
		// Before the first attempt, during the first dial, and after an end by the node
		// that is no refusal, there is no refusal to report.
		s.Status, s.Until = RelayWaiting, r.retry.until
		if s.Until.IsZero() {
			s.Until = g.started
		}
		return s
	}
	return refused(r.last)
}

// destinationRefused reports whether cause is a refusal of the destination policy (N-42).
func destinationRefused(cause error) bool {
	var e *Error
	return errors.As(cause, &e) && e.Code == CodeDestinationRefused
}

// reasonOf returns the cause with the region, or nil for no cause.
func reasonOf(id uint16, cause error) error {
	if cause == nil {
		return nil
	}
	return fmt.Errorf("relay region %d: %w", id, cause)
}

// close stops the listeners and the connections, cancels the dials and the timers, and waits
// for the goroutines and the calls of onChange until ctx ends. It may be called twice.
func (g *relayGate) close(ctx context.Context) error {
	g.mu.Lock()
	if !g.closed {
		g.closed = true
		g.cancel()
		for _, r := range g.known {
			if r.stop != nil {
				r.stop()
				r.stop = nil
			}
			closeListeners(r.listeners)
		}
		for c := range g.conns {
			_ = c.Close()
		}
		g.changedLocked()
		go g.drain()
	}
	g.mu.Unlock()
	select {
	case <-g.drained:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("close relay gate: %w", ctx.Err())
	}
}

// drain waits for the goroutines and the calls of onChange, then reports that the gate has drained.
func (g *relayGate) drain() {
	g.wg.Wait()
	g.calls.Wait()
	close(g.drained)
}
