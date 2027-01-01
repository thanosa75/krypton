package peer

// Inputs: an engineConfig (state directory, network secret, the control server,
// the destination policy and a logger). Outputs: a running tsnet node of the
// group whose control connection goes to the controlServer, tunnel connections
// dialled through the tailnet stack, listeners on tunnel ports, and the answer
// whether a device is loaded in the node. Calls: tailscale.com/tsnet,
// tailscale.com/logtail (Disable), tailscale.com/ipn/ipnstate, magicsock (the home
// region) and this package's newNodeState, controlServer, derpMap and netPolicy.
// Log lines of the node go to the logger at debug level; nothing is written to
// stdout or stderr.
//
// Findings for the specification (what was read in the source, or seen in a test):
//   - B-03: read: the control client of tsnet sends its requests through
//     tsnet.Server.SystemDial, the hook for host-network dials. Seen: in
//     TestEnginesConnect the control server logs only the paths of Table 11
//     (/key, /ts2021, /machine/register, /machine/map). The 50 s keep-alive was
//     not seen, because the test ends sooner. Logout at close was not checked.
//   - B-04: seen: in TestEnginesConnect each node reports its discovery key through
//     the non-stream and stream map requests (control.go, reportLocal), and the
//     other node is given that record. Seen in TestRelaySessionMiB, with the
//     addresses left out, the bytes go through the test relay. Which path a
//     connection takes when the addresses are known was not checked.
//   - B-05: seen: TestEnginesConnect starts each node with a tunnel address, and the
//     exchange runs on the IPv6 /128 of N-03. The absence of IPv4 addresses was not checked.
//   - B-06: seen in the regions integration tests (regions_integration_test.go). With
//     four relays in four regions, two devices meet in the second region when the
//     first is down before the start, and again after the first stops while they are
//     connected; the packets pass the second relay and not the third, so the forced
//     home region holds. A device whose list lacks the first region meets the other one
//     in the second region in both dial directions. The contact ping is needed: with
//     it switched off, TestOneSideSeesFirstRegion fails in both cases. When the first
//     region returns, the home region returns to it, and a transfer that spans the
//     change arrives complete. The return needs preferRelay: without it a netcheck
//     that ran during the outage can leave the second region as home, and netcheck
//     keeps it while traffic arrives from it. regionReturned clears a home region that
//     magicsock kept without a connection. The relay gate takes part: it keeps a region in
//     the map during a short wait, because magicsock closes the connection of a region that
//     leaves the map or changes (setDERPMap, read in the source of v1.106.8). With UDP
//     blocked, netcheck measures the home region over HTTPS each time the map lists it
//     again, and the gate counts that probe as a refusal, which starts the next wait. So
//     connectRegion connects the first region of each map at once (ForceSetNearestDERP), and
//     the gate closes the probe while that connection is open. Seen too: after a netcheck
//     that sent no UDP packet, magicsock closes every connection to the gate at the next
//     change of the map. This was so while the home region was left out, and always for
//     relays without STUN; udpCheck (control.go) prevents it. The home region then returns at
//     the end of the wait in which its relay returned, which with the default Settings is at
//     most 6 min. Until then the other region stays connected.
//     TestRelayGateHomeReturnsWithoutUDP checks this on Linux with a shorter RetryMax. If a
//     probe still comes first, the return takes one more wait. Netcheck measures a region at
//     /derp/latency-check (net/netcheck/netcheck.go); the test relays answer that path too,
//     so the choice of home in the tests does not depend on a missing answer.
//   - B-07: partly confirmed. The doc comment of tsnet.Server.SystemDial says it "is
//     not used for DERP or WireGuard traffic", and the DERP client of v1.106.8 does
//     not call it (KR-044). So DERP connections are led through the relay gate
//     (relaygate.go), which dials each relay with netPolicy.dial. WireGuard and STUN
//     UDP connections still do not pass netPolicy.dial: tailscale.com/net/netns,
//     tailscale.com/net/tsdial and tailscale.com/tsd export no hook for UDP sockets.
//     Their destinations are limited only by the relay list and the peer records
//     that the control server gives the node.
//   - Proxy environment variables: the DERP client reads HTTP proxy variables
//     (derphttp, HookProxyFromEnvironment). A proxy set in the environment can take
//     the DERP connection past the gate. The gate does not stop this; the variables
//     are not read by Krypton. Limit, not fixed.
//   - Port mapping (UPnP, NAT-PMP, PCP): not checked. No setting turns it off here.
//   - Name lookups: not checked for tsnet. The control address is a literal IP, so
//     the control connection makes no name lookup.
//
// Log upload: logtail.Disable is a process-wide kill switch. Its doc comment says
// it disables uploads "for the lifetime of the process", and that it takes
// precedence over the logger settings. The switch only turns upload off, so it
// is acceptable for LIB-04 to set it in each newTsnetEngine call. The call stores
// the same value each time and has no other effect.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/mem"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"
)

// nodeHostname is the fixed host name that the node presents. It does not name the device.
const nodeHostname = "krypton-node"

const (
	// homeMapInterval is the time between two looks at the relay map of the node (connectHome).
	homeMapInterval = 10 * time.Millisecond
	// homeMapTimeout bounds the wait for a relay map that lists the region.
	homeMapTimeout = 10 * time.Second
)

// engine runs the tailnet node of one group.
type engine interface {
	// start connects the node and returns when it runs with its tunnel address.
	start(ctx context.Context) error
	// loaded reports whether the device with the given network key is in the node's peer list.
	loaded(ctx context.Context, networkKey [32]byte) (bool, error)
	// dial connects to an address of a tunnel. It never uses the ordinary network.
	dial(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	// listen listens on a port of the tunnel.
	listen(port uint16) (net.Listener, error)
	// contact sends a disco ping to an address of the tunnel, so that the node reaches the
	// relay region of the peer (N-32). It returns when the peer answers or ctx ends.
	contact(ctx context.Context, to netip.Addr) error
	// preferRelay makes a relay region the home region of a running node at its next check of
	// the regions, also while the node still receives from another region (N-31, N-34).
	preferRelay(region uint16)
	// regionReturned tells the node that its map lists a region again, or for the first time.
	regionReturned(code string)
	// connectRegion makes the first region of the map the home region and connects it, without
	// a wait for a measurement. It does not block. A new call replaces the one before.
	connectRegion(region NetRelayRegion)
	// close stops the node. It does not close the control server.
	close() error
}

// engineConfig holds what newTsnetEngine needs.
type engineConfig struct {
	dir           string
	networkSecret []byte
	control       *controlServer
	policy        *netPolicy
	logger        *slog.Logger
}

// tsnetEngine is the engine that runs a tsnet node.
type tsnetEngine struct {
	srv     *tsnet.Server
	control *controlServer
	policy  *netPolicy
	logger  *slog.Logger
	started atomic.Bool // set by start; dial and loaded may run in other goroutines

	wg            sync.WaitGroup // the goroutines of connectRegion
	mu            sync.Mutex     // guards the fields below and a change of the home region
	closed        bool
	cancelConnect context.CancelFunc // ends the last connectRegion; nil before the first
}

// newTsnetEngine checks the configuration and prepares the node. The node does
// not connect until start. A secret of the wrong length is refused.
func newTsnetEngine(cfg engineConfig) (engine, error) {
	if cfg.dir == "" {
		return nil, invalidControl("engine state directory is empty")
	}
	if cfg.control == nil || cfg.policy == nil {
		return nil, invalidControl("engine needs a control server and a destination policy")
	}
	logger := cfg.logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	logtail.Disable()

	logf := func(format string, args ...any) {
		logger.Debug("tsnet", "message", strings.TrimSpace(fmt.Sprintf(format, args...)))
	}
	state, machine, err := newNodeState(cfg.networkSecret, cfg.control.url(), logf)
	if err != nil {
		return nil, err
	}
	cfg.control.expect(machine)

	e := &tsnetEngine{control: cfg.control, policy: cfg.policy, logger: logger}
	e.srv = &tsnet.Server{
		Dir:        cfg.dir,
		Store:      state,
		ControlURL: cfg.control.url(),
		Hostname:   nodeHostname,
		// tsnet refuses an in-memory store unless the node is ephemeral. The
		// state is in memory only, so the node is ephemeral in any case.
		Ephemeral:  true,
		Logf:       logf,
		UserLogf:   logf,
		SystemDial: e.systemDial,
	}
	return e, nil
}

// systemDial is the host-network dialer of the node. The control address goes
// to the control server; any other address passes the destination policy for relays.
func (e *tsnetEngine) systemDial(ctx context.Context, network, address string) (net.Conn, error) {
	if address == controlAddress {
		return e.control.dialControl(ctx)
	}
	return e.policy.dial(ctx, purposeRelay, network, address)
}

// start connects the node. It returns when the node runs and has a tunnel address.
func (e *tsnetEngine) start(ctx context.Context) error {
	status, err := e.srv.Up(ctx)
	if err != nil {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("start node: %w", err)}
	}
	if len(status.TailscaleIPs) == 0 {
		return &Error{Code: CodeNodeFailed, Err: errors.New("node runs without a tunnel address")}
	}
	e.started.Store(true)
	return nil
}

// loaded reports whether the node lists the device with the given network key as a peer.
func (e *tsnetEngine) loaded(ctx context.Context, networkKey [32]byte) (bool, error) {
	lc, err := e.srv.LocalClient()
	if err != nil {
		return false, &Error{Code: CodeNodeFailed, Err: fmt.Errorf("local client: %w", err)}
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return false, &Error{Code: CodeNodeFailed, Err: fmt.Errorf("node status: %w", err)}
	}
	_, ok := status.Peer[key.NodePublicFromRaw32(mem.B(networkKey[:]))]
	return ok, nil
}

// dial connects to a tunnel address through the tailnet stack. An address
// outside the tunnel network is refused, so that no connection leaves the tunnel.
func (e *tsnetEngine) dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if !e.started.Load() {
		return nil, &Error{Code: CodeNodeStopped, Err: errors.New("node is not running")}
	}
	if !tunnelNetwork.Contains(to.Addr()) {
		return nil, refused(to.String(), errors.New("address is outside the tunnel"))
	}
	d := e.srv.Sys().Dialer.Get()
	if d == nil || d.NetstackDialTCP == nil {
		return nil, &Error{Code: CodeNodeFailed, Err: errors.New("tunnel stack is not ready")}
	}
	return d.NetstackDialTCP(ctx, to)
}

// contact sends a disco ping through the tailnet to a tunnel address. An address
// outside the tunnel network is refused. A ping that the peer does not answer gives an error.
func (e *tsnetEngine) contact(ctx context.Context, to netip.Addr) error {
	if !e.started.Load() {
		return &Error{Code: CodeNodeStopped, Err: errors.New("node is not running")}
	}
	if !tunnelNetwork.Contains(to) {
		return refused(to.String(), errors.New("address is outside the tunnel"))
	}
	lc, err := e.srv.LocalClient()
	if err != nil {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("local client: %w", err)}
	}
	res, err := lc.Ping(ctx, to, tailcfg.PingDisco)
	if err != nil {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("ping: %w", err)}
	}
	if res.Err != "" {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("ping: %s", res.Err)}
	}
	return nil
}

// preferRelay sets the home region that netcheck takes. Without it netcheck keeps the old home
// while the node hears from it and does not measure it, which is so for every region with
// NoMeasureNoHome: a busy session would not return to an earlier region. The call is a debug
// call of magicsock, so an update of tailscale has to be checked against it.
func (e *tsnetEngine) preferRelay(region uint16) {
	if !e.started.Load() {
		return
	}
	if ms, ok := e.srv.Sys().MagicSock.GetOK(); ok {
		ms.DebugForcePreferDERP(tailcfg.DERPRegionID(region))
	}
}

// regionReturned clears the home region of magicsock when it is the returned region or unset,
// so that the next netcheck connects to it. A netcheck that was running while the region left
// the map can still take it as home. magicsock then has no connection to it, and sees no change
// when the region returns. A home in another region is not touched.
func (e *tsnetEngine) regionReturned(code string) {
	if !e.started.Load() {
		return
	}
	ms, ok := e.srv.Sys().MagicSock.GetOK()
	if !ok {
		return
	}
	e.mu.Lock() // so that connectHome sets no home region between the check and the change
	defer e.mu.Unlock()
	var sb ipnstate.StatusBuilder
	ms.UpdateStatus(&sb)
	// The relay is empty when the home region is unset or not in the map of magicsock.
	if home := sb.Status().Self.Relay; home != "" && home != code {
		return
	}
	ms.SetHomeless(true)
	ms.SetHomeless(false)
}

// connectRegion connects the region in the background, as soon as the node has the map.
// Without UDP, magicsock would choose its home region only after a latency probe over HTTPS,
// which the relay gate counts as a refusal (N-46), or at random when no probe is answered.
func (e *tsnetEngine) connectRegion(region NetRelayRegion) {
	if !e.started.Load() {
		return
	}
	ms, ok := e.srv.Sys().MagicSock.GetOK()
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if e.cancelConnect != nil {
		e.cancelConnect()
	}
	ctx, cancel := context.WithTimeout(context.Background(), homeMapTimeout)
	e.cancelConnect = cancel
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		if err := e.connectHome(ctx, region, ms); err != nil && !errors.Is(err, context.Canceled) {
			e.logger.Debug("relay region not connected at once", "region", region.ID, "error", err)
		}
	}()
}

// connectHome waits until the node has the map with the region as given, and makes the region
// the home region of magicsock, which connects to it at once. magicsock ignores the call before
// it has the map. The end of ctx ends the wait.
func (e *tsnetEngine) connectHome(ctx context.Context, region NetRelayRegion, ms *magicsock.Conn) error {
	lc, err := e.srv.LocalClient()
	if err != nil {
		return fmt.Errorf("local client: %w", err)
	}
	id := tailcfg.DERPRegionID(region.ID)
	want := derpMap([]NetRelayRegion{region}).Regions[id]
	tick := time.NewTicker(homeMapInterval)
	defer tick.Stop()
	for {
		dm, err := lc.CurrentDERPMap(ctx)
		if err != nil {
			return fmt.Errorf("relay map of the node: %w", err)
		}
		if reflect.DeepEqual(dm.Regions[id], want) {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("relay map of the node: %w", ctx.Err())
		case <-tick.C:
		}
	}
	// The node stores the map and gives it to magicsock under one lock. The status takes that
	// lock, so magicsock has the map when the call returns.
	if _, err := lc.StatusWithoutPeers(ctx); err != nil {
		return fmt.Errorf("node status: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("relay region: %w", err)
	}
	ms.ForceSetNearestDERP(id)
	return nil
}

// listen listens for TCP connections on the tunnel address and the given port.
func (e *tsnetEngine) listen(port uint16) (net.Listener, error) {
	ln, err := e.srv.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, &Error{Code: CodeNodeFailed, Err: fmt.Errorf("listen on port %d: %w", port, err)}
	}
	return ln, nil
}

// close stops the node. The control server stays open.
func (e *tsnetEngine) close() error {
	e.mu.Lock()
	e.closed = true
	if e.cancelConnect != nil {
		e.cancelConnect()
	}
	e.mu.Unlock()
	e.wg.Wait()
	if err := e.srv.Close(); err != nil {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("stop node: %w", err)}
	}
	return nil
}
