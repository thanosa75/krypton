//go:build integration

package peer

// Integration tests of the relay gate with a real DERP server (relaygate.go): the
// DERP frames of a client that dials the gate reach the other client, and a full node
// reaches the region through the gate with one upstream connection (N-49).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRelayGateRefusesDERPClientAnHour runs the DERP client of tailscale against a relay
// that answers 429, through the gate, for one simulated hour. Each refusal is a connection
// that ends early, so the gate counts it (N-46). The relay gets at most 20 connections in
// the hour, and no connection during a wait reaches the relay (N-46, N-49).
func TestRelayGateRefusesDERPClientAnHour(t *testing.T) {
	parallelTest(t)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()

	var accepted atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "too many requests in the test", http.StatusTooManyRequests)
	}))
	ts.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			accepted.Add(1)
		}
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	port := ts.Listener.Addr().(*net.TCPAddr).Port
	region := NetRelayRegion{ID: 1, Code: "test", Relays: []NetRelay{{
		Host:     "127.0.0.1",
		IPv4:     netip.MustParseAddr("127.0.0.1"),
		DERPPort: port,
		STUNPort: -1,
		CertName: "sha256-raw:" + hex.EncodeToString(sum[:]),
	}}}
	policy := newNetPolicy()
	if err := policy.setRelays([]NetRelayRegion{region}); err != nil {
		t.Fatalf("setRelays: %v", err)
	}
	clock := newFakeClock(gateStart)
	var upstream atomic.Int32
	g, err := newRelayGate(relayGateConfig{
		regions:  []NetRelayRegion{region},
		settings: DefaultSettings(),
		clock:    clock,
		dial:     countingPolicyDial(policy, &upstream),
		random:   func() uint16 { return 0 },
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })

	client := derphttp.NewRegionClient(key.NewNode(), func(string, ...any) {}, netmon.NewStatic(),
		func() *tailcfg.DERPRegion { return derpMap(g.regions()).Regions[1] })
	t.Cleanup(func() { _ = client.Close() })

	end := clock.Now().Add(time.Hour)
	for attempts := 0; clock.Now().Before(end); attempts++ {
		if attempts > 100 {
			t.Fatal("the client made more than 100 attempts in one simulated hour")
		}
		now := clock.Now()
		cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
		err := client.Connect(cctx)
		ccancel()
		if err == nil {
			t.Fatal("the DERP client connected to a relay that answers 429")
		}
		var st RelayRegionState
		waitFor(t, "the refusal is counted", func() bool {
			st = stateOf(t, g, 1)
			return st.Status == RelayWaiting && st.Until.After(now)
		})
		clock.Advance(st.Until.Sub(clock.Now()))
	}
	if n := accepted.Load(); n < 2 || n > 20 {
		t.Fatalf("connections to the relay in one hour = %d, want 2 to 20", n)
	}
	if n := upstream.Load(); n != accepted.Load() {
		t.Fatalf("upstream dials = %d, connections at the relay = %d; want them equal", n, accepted.Load())
	}
}

// countingPolicyDial returns a dial of policy for relays that counts its calls.
func countingPolicyDial(policy *netPolicy, count *atomic.Int32) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		count.Add(1)
		return policy.dial(ctx, purposeRelay, network, address)
	}
}

// TestRelayGateCarriesDERPFrames checks that a DERP client that dials the gate reaches
// the other client through the relay, with TLS end to end, and that one upstream
// connection is used.
func TestRelayGateCarriesDERPFrames(t *testing.T) {
	parallelTest(t)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	r := startRecordingRelay(t)
	policy := newNetPolicy()
	if err := policy.setRelays([]NetRelayRegion{r.region}); err != nil {
		t.Fatalf("setRelays: %v", err)
	}
	var upstream atomic.Int32
	g, err := newRelayGate(relayGateConfig{
		regions:  []NetRelayRegion{r.region},
		settings: DefaultSettings(),
		dial:     countingPolicyDial(policy, &upstream),
	})
	if err != nil {
		t.Fatalf("newRelayGate: %v", err)
	}
	t.Cleanup(func() { closeGateForTest(t, g) })

	via := &testRelay{addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(g.groups[0].ports[0])), pool: r.pool}
	privA, privB := key.NewNode(), key.NewNode()
	a := via.dialRaw(t, ctx, privA)
	b := r.dialRaw(t, ctx, privB)
	got := receivedPackets(b)

	if err := a.Send(privB.Public(), []byte("through the gate")); err != nil {
		t.Fatalf("send through the gate: %v", err)
	}
	select {
	case p, ok := <-got:
		if !ok || string(p.Data) != "through the gate" || p.Source != privA.Public() {
			t.Fatalf("received %q from %v (open %v); want the packet from a", p.Data, p.Source, ok)
		}
	case <-ctx.Done():
		t.Fatal("the packet did not arrive through the gate")
	}
	if dials := upstream.Load(); dials != 1 {
		t.Fatalf("upstream connections = %d, want 1", dials)
	}
	if s := stateOf(t, g, r.region.ID); s.Status != RelayConnected {
		t.Fatalf("state through the gate = %+v, want connected", s)
	}
}

// openConns counts the upstream connections that are open at once.
type openConns struct {
	mu      sync.Mutex
	open    int
	maxOpen int
	dials   int
}

// track counts c as open until it is closed, and returns it wrapped.
func (o *openConns) track(c net.Conn) net.Conn {
	o.mu.Lock()
	o.dials++
	o.open++
	o.maxOpen = max(o.maxOpen, o.open)
	o.mu.Unlock()
	return &gateCountedConn{Conn: c, o: o}
}

// gateCountedConn is an upstream connection that leaves the count when it is closed.
type gateCountedConn struct {
	net.Conn
	o    *openConns
	once sync.Once
}

func (c *gateCountedConn) Close() error {
	c.once.Do(func() {
		c.o.mu.Lock()
		c.o.open--
		c.o.mu.Unlock()
	})
	return c.Conn.Close()
}

// TestRelayGateRebindIsNoRefusal is the regression test for a rebind of the node on a
// relay without STUN. tailscale closes the DERP connection to the gate when it binds its
// sockets again. The node ended that connection, so after RetryNodeEnd it is no refusal:
// the region reports no reason and is connected again (N-46). RetryNodeEnd is shortened,
// so that the test does not wait 10 s.
func TestRelayGateRebindIsNoRefusal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the rebind is provoked and checked on Linux only")
	}
	parallelTest(t)
	region := startTestRelay(t)
	region.Relays[0].STUNPort = -1
	settings := DefaultSettings()
	settings.RetryNodeEnd = 100 * time.Millisecond
	var logs syncBuffer
	cfg := NodeConfig{
		Identity: deviceIdentity(t),
		Dir:      t.TempDir(),
		Relays:   []NetRelayRegion{region},
		Logger:   slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Settings: settings,
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var eng *tsnetEngine
	n, err := startWithin(ctx, func(ctx context.Context) (*Node, error) {
		return startNode(ctx, cfg, func(ec engineConfig) (engine, error) {
			ec.policy.mu.Lock()
			prev := ec.policy.dialer
			if prev == nil {
				prev = (&net.Dialer{}).DialContext
			}
			ec.policy.dialer = loopbackDialer(prev)
			ec.policy.mu.Unlock()
			e, err := newTsnetEngine(ec)
			if err == nil {
				eng, _ = e.(*tsnetEngine)
			}
			return e, err
		})
	})
	if err != nil {
		t.Fatalf("start node: %v\n%s", err, relayDiagnostics(logs.String()))
	}
	t.Cleanup(func() { _ = n.Close() })
	logOnFailure(t, n, &logs)

	// The first connections are short ones of the netcheck. Wait for one that stays open
	// well beyond RetryNodeEnd.
	var since time.Time
	var changed <-chan struct{}
	waitUntil(t, "a connection to the region stays open", func() bool {
		states, next := n.RelayStates()
		if next != changed || states[0].Status != RelayConnected {
			changed, since = next, time.Now()
			return false
		}
		return time.Since(since) > 5*settings.RetryNodeEnd
	})

	lc, err := eng.srv.LocalClient()
	if err != nil {
		t.Fatalf("local client: %v", err)
	}
	if err := lc.DebugAction(ctx, "rebind"); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	var st RelayRegionState
	waitUntil(t, "the rebind ends the connection", func() bool {
		states, next := n.RelayStates()
		st = states[0]
		return next != changed
	})
	if st.Status == RelayRefused || st.Reason != nil {
		t.Fatalf("state after the rebind = %v, reason %v; want no refusal", st.Status, st.Reason)
	}
	waitUntil(t, "the region is connected again", func() bool {
		states, _ := n.RelayStates()
		return states[0].Status == RelayConnected
	})
}

// TestRelayGateStaysConnectedWithoutUDP runs a node with two regions whose relays answer no
// STUN, as on a network that blocks UDP. The netcheck of tailscale then measures the home
// region over HTTPS through the gate, which counts each probe as a refusal (N-46). The home
// region must still get connected within a few waits and stay so, also when it has several
// relays. TestRelayGateHomeReturnsWithoutUDP covers the return after an outage.
func TestRelayGateStaysConnectedWithoutUDP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		relays int
	}{{"one relay", 1}, {"three relays", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			limitTest(t)
			home := startRegionRelay(t, 1, 0).region
			for range tc.relays - 1 {
				home.Relays = append(home.Relays, startRegionRelay(t, 1, 0).region.Relays...)
			}
			later := startRegionRelay(t, 2, 0).region
			for _, r := range []NetRelayRegion{home, later} {
				for i := range r.Relays {
					r.Relays[i].STUNPort = -1
				}
			}
			var logs syncBuffer
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			n, err := startLoopbackNode(ctx, NodeConfig{
				Identity: deviceIdentity(t),
				Dir:      t.TempDir(),
				Relays:   []NetRelayRegion{home, later},
				Logger:   slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				Settings: DefaultSettings(),
			})
			if err != nil {
				t.Fatalf("start node: %v\n%s", err, relayDiagnostics(logs.String()))
			}
			t.Cleanup(func() { _ = n.Close() })
			logOnFailure(t, n, &logs)

			start := time.Now()
			var since time.Time
			var changed <-chan struct{}
			waitUntil(t, "a connection to the home region stays open", func() bool {
				states, next := n.RelayStates()
				if next != changed || states[0].Status != RelayConnected {
					changed, since = next, time.Now()
					return false
				}
				return time.Since(since) > 5*time.Second
			})
			// Four waits of N-46 and the probes between them take less than this.
			if took := since.Sub(start); took > 30*time.Second {
				t.Fatalf("the home region was connected after %v, want at most 30 s", took)
			}
		})
	}
}

// TestRelayGateHomeReturnsWithoutUDP stops the relay of the home region, before the start
// of the node and while it is connected, on a network without STUN. The other region takes
// over and stays connected, and after the restart of the relay the home region is connected
// again and stays so (N-34, N-46, N-48). The netcheck of tailscale measures the home region
// with a probe each time the region returns to the map, and the probe counts as a refusal:
// the engine must connect the region first. RetryMax is shortened, so that a wait is at
// most 9.6 s. The limit leaves room for a second wait, for a probe that comes first.
func TestRelayGateHomeReturnsWithoutUDP(t *testing.T) {
	t.Parallel()
	const (
		retryMax = 8 * time.Second
		limit    = 25 * time.Second
	)
	for _, tc := range []struct {
		name        string
		beforeStart bool
		noSTUN      bool // the relays have no STUN port, so that the probe starts at once
	}{
		{"down before the start", true, false},
		{"down while connected", false, false},
		{"down before the start, no STUN port", true, true},
		{"down while connected, no STUN port", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parallelTest(t) // the cases share nothing and mostly wait
			home, later := startRegionRelay(t, 1, 0), startRegionRelay(t, 2, 0)
			regions := []NetRelayRegion{home.region, later.region}
			// STUN requests are sent and get no answer, as behind a firewall that drops UDP.
			silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatalf("listen for STUN: %v", err)
			}
			t.Cleanup(func() { _ = silent.Close() })
			for _, r := range regions {
				r.Relays[0].STUNPort = silent.LocalAddr().(*net.UDPAddr).Port
				if tc.noSTUN {
					r.Relays[0].STUNPort = -1
				}
			}
			if tc.beforeStart {
				home.stop()
			}
			settings := DefaultSettings()
			settings.RetryMax = retryMax
			var logs syncBuffer
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			n, err := startLoopbackNode(ctx, NodeConfig{
				Identity: deviceIdentity(t),
				Dir:      t.TempDir(),
				Relays:   regions,
				Logger:   slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				Settings: settings,
			})
			if err != nil {
				t.Fatalf("start node: %v\n%s", err, relayDiagnostics(logs.String()))
			}
			t.Cleanup(func() { _ = n.Close() })
			// To compare with the listeners of the gate, so that a failure shows who held a port.
			t.Logf("test relays: region 1 at %s, region 2 at %s", home.addr, later.addr)
			logOnFailure(t, n, &logs)

			if !tc.beforeStart {
				waitStaysConnected(t, n, 0, limit)
				home.stop()
			}
			waitStaysConnected(t, n, 1, limit)
			// The outage lasts until the home region is in a long wait.
			waitUntil(t, "the home region is in a long wait", func() bool {
				states, _ := n.RelayStates()
				return states[0].Status == RelayWaiting && time.Until(states[0].Until) > retryMax/2
			})
			home.restart()
			restarted := time.Now()
			waitUntil(t, "the home region is connected", func() bool {
				states, _ := n.RelayStates()
				if states[0].Status == RelayConnected {
					return true
				}
				if states[1].Status != RelayConnected {
					t.Fatalf("no region connected %v after the restart: %+v", time.Since(restarted), states)
				}
				return false
			})
			t.Logf("home region connected %v after the restart", time.Since(restarted))
			waitStaysConnected(t, n, 0, limit)
		})
	}
}

// waitStaysConnected waits until the region at index i has been connected for 5 s without
// a change, and fails when that has not begun within limit.
func waitStaysConnected(t *testing.T, n *Node, i int, limit time.Duration) {
	t.Helper()
	start := time.Now()
	var since time.Time
	var changed <-chan struct{}
	waitUntil(t, "region "+strconv.Itoa(i+1)+" stays connected", func() bool {
		states, next := n.RelayStates()
		if next != changed || states[i].Status != RelayConnected {
			changed, since = next, time.Now()
			if time.Since(start) > limit {
				t.Fatalf("region %d was not connected within %v: %+v", i+1, limit, states)
			}
			return false
		}
		return time.Since(since) > 5*time.Second
	})
}

// TestRelayGateNodeConnects checks that a node reaches its region through the gate: the
// state of the region is connected, and the upstream connections of the region are never
// open at the same time (N-49). The relay may end a connection, so the node can dial again.
func TestRelayGateNodeConnects(t *testing.T) {
	parallelTest(t)
	relays := startTestRelay(t)
	var open openConns
	var logs syncBuffer
	// The identity and the folder are made here, on the test goroutine: t.Fatal must not
	// run in the goroutine that startWithin starts.
	cfg := NodeConfig{
		Identity: deviceIdentity(t),
		Dir:      t.TempDir(),
		Relays:   []NetRelayRegion{relays},
		Logger:   slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Settings: DefaultSettings(),
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	n, err := startWithin(ctx, func(ctx context.Context) (*Node, error) {
		return startNode(ctx, cfg, func(ec engineConfig) (engine, error) {
			ec.policy.mu.Lock()
			prev := ec.policy.dialer
			if prev == nil {
				prev = (&net.Dialer{}).DialContext
			}
			base := loopbackDialer(prev)
			ec.policy.dialer = func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := base(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return open.track(c), nil
			}
			ec.policy.mu.Unlock()
			return newTsnetEngine(ec)
		})
	})
	if err != nil {
		t.Fatalf("start node: %v\n%s", err, relayDiagnostics(logs.String()))
	}
	t.Cleanup(func() { _ = n.Close() })
	logOnFailure(t, n, &logs)

	waitUntil(t, "the region is connected", func() bool {
		states, _ := n.RelayStates()
		return len(states) == 1 && states[0].Status == RelayConnected
	})
	open.mu.Lock()
	defer open.mu.Unlock()
	if open.dials < 1 {
		t.Fatalf("upstream connections = 0, want the region connected through the gate")
	}
	if open.maxOpen != 1 {
		t.Fatalf("at most %d upstream connections were open at once, want 1 (N-49)", open.maxOpen)
	}
}
