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
// Calls: relayRetry (relayretry.go), relayLimiter (relaylimit.go), validateRegions and
// NetRelay (netpolicy.go), the Clock, the callback, and package net. Log lines hold the
// region and the cause, never a key or a token.
//
// Obligations: N-46 the retry state of each region is relayRetry. A connection that ended
// counts as a refusal, except one that the node ended first after RetryNodeEnd or more:
// then the region keeps its relay and pauses for the first wait. N-47 every byte of the
// relay connections goes through the one limiter of the gate. N-48 regions in a wait
// after a refusal are left out of regions while another region is not in such a wait.
// N-49 at most one upstream connection per region, and no second local connection is
// dialled while one is open.
//
// When the last attempt reached the relay and the wait is no longer than the longest first
// wait, the gate holds one local connection of the region and dials for it when the wait is
// over. The latency probe over HTTPS of tailscale's netcheck is such an attempt and counts as
// a refusal, and the DERP connection follows it at once; closing that one would lose the
// first packets of the node. When the node closes the held connection, the gate dials nothing
// for it. In every other wait the gate closes a new local connection at once.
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
	last   error       // the last refusal; nil before the first and after an end that is none
	stop   func() bool // stops the timer that ends the current wait; nil when none runs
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
	groups   []*gateRegion
	// listeners holds the listener of each relay, in the order of the regions.
	listeners []net.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup // accept loops and connection handlers
	calls     sync.WaitGroup // calls of onChange that are in progress
	drained   chan struct{}  // closed when every goroutine and call has ended

	mu      sync.Mutex
	closed  bool
	changed chan struct{}         // closed at the next change of a state or of the map
	served  int                   // local connections that the gate serves
	conns   map[net.Conn]struct{} // local and upstream connections, closed by close
}

// newRelayGate checks the configuration, opens one listener on 127.0.0.1 for each relay,
// and starts to accept. On an error it closes the listeners it has opened.
func newRelayGate(cfg relayGateConfig) (*relayGate, error) {
	if err := cfg.settings.validate(); err != nil {
		return nil, err
	}
	if err := validateRegions(cfg.regions); err != nil {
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
		ctx:      ctx,
		cancel:   cancel,
		drained:  make(chan struct{}),
		changed:  make(chan struct{}),
		conns:    map[net.Conn]struct{}{},
	}
	type opened struct {
		r   *gateRegion
		idx int
		ln  net.Listener
	}
	var lns []opened
	fail := func(err error) (*relayGate, error) {
		for _, o := range lns {
			_ = o.ln.Close()
		}
		cancel()
		return nil, &Error{Code: CodeNodeFailed, Err: fmt.Errorf("relay gate: %w", err)}
	}
	for _, reg := range cfg.regions {
		r := &gateRegion{
			id:     reg.ID,
			code:   reg.Code,
			relays: slices.Clone(reg.Relays),
			retry:  newRelayRetry(cfg.settings, random),
		}
		r.ports = make([]int, len(r.relays))
		g.groups = append(g.groups, r)
		for j := range r.relays {
			ln, err := listen("tcp", net.JoinHostPort(gateHost, "0"))
			if err != nil {
				return fail(err)
			}
			lns = append(lns, opened{r, j, ln})
			addr, ok := ln.Addr().(*net.TCPAddr)
			if !ok {
				return fail(errors.New("listener has no TCP address"))
			}
			r.ports[j] = addr.Port
		}
	}
	for _, o := range lns {
		g.listeners = append(g.listeners, o.ln)
		g.logger.Debug(relayGateListenMsg, relayGateAddressAttr, o.ln.Addr().String())
		g.wg.Add(1)
		go g.acceptLoop(o.r, o.idx, o.ln)
	}
	return g, nil
}

// acceptLoop accepts the local connections of one listener until the gate closes.
func (g *relayGate) acceptLoop(r *gateRegion, idx int, ln net.Listener) {
	defer g.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if g.ctx.Err() != nil {
				return
			}
			// An accept error that is not a close waits a little. The wait ends at once on close.
			t := time.NewTimer(gateAcceptWait)
			select {
			case <-g.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		g.accepted(r, idx, c)
	}
}

// accepted decides whether a new local connection is served. It is closed at once when
// the gate is closed, when the listener is not the relay that the map gives, when the
// bound is reached, when the region has an open attempt or a held connection (N-49), or
// when it waits, unless the last attempt reached the relay and the wait is at most maxHold.
// Such a connection sends nothing out and is not counted. In the excepted case the
// connection is held, and nothing is dialled for it before the wait is over (N-46).
func (g *relayGate) accepted(r *gateRegion, idx int, local net.Conn) {
	g.mu.Lock()
	now := g.clock.Now()
	var waited chan struct{} // closed when the wait of a held connection is over
	ok := !g.closed && r.cur == idx && g.served < maxGateConnections && !r.held
	if ok && !r.retry.begin(now) {
		until, waiting := r.retry.waiting(now)
		if ok = waiting && r.reach && until.Sub(now) <= g.maxHold; ok {
			r.held = true
			waited = make(chan struct{})
			// The timer is not stopped on close: the handler then ends through g.ctx, and the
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
	g.conns[local] = struct{}{}
	g.wg.Add(1)
	g.mu.Unlock()
	go g.serve(r, idx, local, waited)
}

// serve runs one attempt: the wait of a held connection, the dial, then the copy of both
// directions. The attempt ends with finish, which counts it as a refusal (N-46).
func (g *relayGate) serve(r *gateRegion, idx int, local net.Conn, waited <-chan struct{}) {
	defer g.wg.Done()
	src := local
	if waited != nil {
		early, ok := g.awaitAttempt(r, local, waited)
		if !ok {
			return
		}
		src = &earlyConn{Conn: local, early: early}
	}
	var up net.Conn
	byNode, cause := g.carry(r, idx, src, &up)
	g.finish(r, local, up, byNode, cause)
}

// awaitAttempt waits for the end of the wait of a held connection and opens its attempt. It
// returns the bytes that the node sent during the wait. It reports false, with the connection
// closed and nothing counted, when the node or the gate has closed, or the attempt cannot be
// opened. The node closes a held connection when the map leaves the region out (N-48).
func (g *relayGate) awaitAttempt(r *gateRegion, local net.Conn, waited <-chan struct{}) ([]byte, bool) {
	early := make(chan earlyBytes, 1)
	go func() { early <- readEarly(local, g.limiter.chunk()) }()
	var got earlyBytes
	select {
	case got = <-early:
		if got.err == nil { // the buffer is full, so the end of the connection cannot be seen
			select {
			case <-waited:
			case <-g.ctx.Done():
			}
		}
	case <-waited:
		_ = local.SetReadDeadline(time.Unix(1, 0)) // ends the read
		got = <-early
		_ = local.SetReadDeadline(time.Time{})
	case <-g.ctx.Done():
		_ = local.Close()
		got = <-early
	}
	open := got.err == nil || errors.Is(got.err, os.ErrDeadlineExceeded)
	g.mu.Lock()
	defer g.mu.Unlock()
	r.held = false
	if open && !g.closed && r.retry.begin(g.clock.Now()) {
		return got.data, true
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
func (g *relayGate) carry(r *gateRegion, idx int, local net.Conn, up *net.Conn) (byNode bool, cause error) {
	defer func() {
		if p := recover(); p != nil {
			g.logger.Error("relay gate connection failed", "region", r.id)
			byNode, cause = false, errRelayPanic
		}
	}()
	relay := r.relays[idx]
	address := net.JoinHostPort(relay.Host, strconv.Itoa(relay.derpPort()))
	dctx, cancel := context.WithTimeout(g.ctx, relayDialTimeout)
	conn, err := g.dial(dctx, "tcp", address)
	cancel()
	if err != nil {
		return false, err
	}
	*up = conn
	if err := g.established(r, conn); err != nil {
		return false, err
	}
	return g.copyBoth(local, conn)
}

// established records that the upstream connection exists. It fails when the gate has closed.
func (g *relayGate) established(r *gateRegion, up net.Conn) error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return errNodeStopped
	}
	g.conns[up] = struct{}{}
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
func (g *relayGate) copyBoth(local, up net.Conn) (bool, error) {
	ctx, cancel := context.WithCancel(g.ctx)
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
// region to its next relay, which the map then gives. An end by the node that is no
// refusal keeps the relay. In both cases a wait follows.
func (g *relayGate) finish(r *gateRegion, local, up net.Conn, byNode bool, cause error) {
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
	var until time.Time
	refusal := true
	if byNode {
		until, refusal = r.retry.endByNode(g.clock.Now())
	} else {
		until = r.retry.end(g.clock.Now())
	}
	r.up = false
	r.reach = up != nil
	r.last = nil
	if refusal {
		r.last = cause
		if n := len(r.relays); n > 0 {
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

// inRefusalWait reports whether the region waits after a refusal at now. The pause after an
// end by the node that is no refusal does not count. The caller holds g.mu.
func (g *relayGate) inRefusalWait(r *gateRegion, now time.Time) bool {
	_, ok := r.retry.waiting(now)
	return ok && r.last != nil
}

// regions returns the relay regions for the control server. Each region gives one STUN-only
// entry for each relay with a STUN port, and one gated entry for its current relay. A region
// in a wait after a refusal is left out while another region is not in one (N-48); when all
// are, all stay.
// The result is the same for the same state, so that the control server sees no change.
func (g *relayGate) regions() []NetRelayRegion {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	free := 0
	for _, r := range g.groups {
		if !g.inRefusalWait(r, now) {
			free++
		}
	}
	out := make([]NetRelayRegion, 0, len(g.groups))
	for _, r := range g.groups {
		if free > 0 && g.inRefusalWait(r, now) {
			continue
		}
		out = append(out, mapRegion(r))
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
		for _, r := range g.groups {
			if r.stop != nil {
				r.stop()
				r.stop = nil
			}
		}
		for _, ln := range g.listeners {
			_ = ln.Close()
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
