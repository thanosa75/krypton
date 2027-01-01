package peer

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeEngine stands in for the tunnel engine. The test sets what it loads and what it fails with.
type fakeEngine struct {
	mu          sync.Mutex
	startErr    error
	loadErr     error
	dialErr     error
	listenErr   error
	closeErr    error
	loadedKeys  map[[32]byte]bool
	dialHook    func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	closeGate   chan struct{} // when set, close waits until it is closed
	contactErr  error
	contactHook func(ctx context.Context, to netip.Addr) error // when set, replaces the answer of contact
	listener    *fakeListener
	started     int
	closed      int
	dialed      []netip.AddrPort
	contacted   []netip.Addr
	preferred   []uint16
	returned    []string
	connected   []uint16
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{loadedKeys: map[[32]byte]bool{}}
}

func (f *fakeEngine) start(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started++
	return f.startErr
}

func (f *fakeEngine) loaded(_ context.Context, key [32]byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return false, f.loadErr
	}
	return f.loadedKeys[key], nil
}

func (f *fakeEngine) dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, to)
	hook, derr := f.dialHook, f.dialErr
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, to)
	}
	if derr != nil {
		return nil, derr
	}
	return newTrackConn(), nil
}

func (f *fakeEngine) listen(uint16) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listenErr != nil {
		return nil, f.listenErr
	}
	f.listener = newFakeListener()
	return f.listener, nil
}

// contact records the address and answers with contactHook, or with contactErr when no hook is set.
func (f *fakeEngine) contact(ctx context.Context, to netip.Addr) error {
	f.mu.Lock()
	f.contacted = append(f.contacted, to)
	hook, err := f.contactHook, f.contactErr
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, to)
	}
	return err
}

// contactedAddrs returns the addresses that contact was given, in order.
func (f *fakeEngine) contactedAddrs() []netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.contacted)
}

func (f *fakeEngine) preferRelay(region uint16) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.preferred = append(f.preferred, region)
}

func (f *fakeEngine) regionReturned(code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.returned = append(f.returned, code)
}

func (f *fakeEngine) connectRegion(region NetRelayRegion) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connected = append(f.connected, region.ID)
}

// connectedRegions returns the regions that connectRegion was given, in order.
func (f *fakeEngine) connectedRegions() []uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.connected)
}

// returnedRegions returns the codes that regionReturned was given, in order.
func (f *fakeEngine) returnedRegions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.returned)
}

// preferredRegion returns the region that the node last asked to be its home, or 0.
func (f *fakeEngine) preferredRegion() uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.preferred) == 0 {
		return 0
	}
	return f.preferred[len(f.preferred)-1]
}

func (f *fakeEngine) close() error {
	f.mu.Lock()
	gate := f.closeGate
	f.mu.Unlock()
	if gate != nil {
		<-gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return f.closeErr
}

// setLoaded makes the engine load or unload a network key.
func (f *fakeEngine) setLoaded(key [32]byte, loaded bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadedKeys[key] = loaded
}

// counts returns the number of starts, closes and dials.
func (f *fakeEngine) counts() (started, closed, dialed int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.closed, len(f.dialed)
}

// trackConn is a connection that records whether it was closed.
type trackConn struct {
	net.Conn
	closed atomic.Bool
}

func newTrackConn() *trackConn {
	c1, c2 := net.Pipe()
	_ = c2
	return &trackConn{Conn: c1}
}

func (c *trackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// addrConn is an accepted connection with a chosen source address.
type addrConn struct {
	*trackConn
	remote net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }

// strAddr is a net.Addr with a fixed text.
type strAddr string

func (a strAddr) Network() string { return "test" }
func (a strAddr) String() string  { return string(a) }

// fakeListener yields the connections that the test pushes.
type fakeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{ch: make(chan net.Conn, 16), done: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return strAddr("fake") }

// testNodeIdentity is one identity of group 1, created once for all node tests.
var testNodeIdentity = sync.OnceValues(func() (*Identity, error) {
	return Create(context.Background(), newMemoryStore(), 1)
})

// testNodeConfig returns a valid configuration with the manual clock.
func testNodeConfig(t *testing.T, clock Clock) NodeConfig {
	t.Helper()
	id, err := testNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NodeConfig{
		Identity: id,
		Dir:      t.TempDir(),
		Relays:   testRelays(),
		Logger:   logger,
		Settings: DefaultSettings(),
		Clock:    clock,
	}
}

// startTestNode starts a node with the fake engine and closes it at the end of the test.
func startTestNode(t *testing.T, eng *fakeEngine, clock *manualClock) *Node {
	t.Helper()
	n, err := startNode(t.Context(), testNodeConfig(t, clock), func(engineConfig) (engine, error) { return eng, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// TestNodeFailedStartClosesGate checks that a node which fails to start leaves no relay
// gate open: each listener that the gate logged refuses connections afterwards.
func TestNodeFailedStartClosesGate(t *testing.T) {
	rec := &addrRecorder{}
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Logger = slog.New(rec)
	eng := newFakeEngine()
	eng.startErr = errors.New("engine failed in the test")
	_, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) { return eng, nil })
	if err == nil {
		t.Fatal("startNode with a failing engine returned no error")
	}
	addrs := rec.list()
	if len(addrs) != len(testRelays()) {
		t.Fatalf("gate listeners logged = %v, want one per relay", addrs)
	}
	for _, a := range addrs {
		if c, err := net.Dial("tcp", a); err == nil {
			_ = c.Close()
			t.Fatalf("listener %s of the failed start still accepts connections", a)
		}
	}
}

// TestRelayStatesDuringNode checks the state of a running node while its relay refuses:
// the region waits and the cause is kept, as the caller of RelayStates sees it (N-46).
func TestRelayStatesDuringNode(t *testing.T) {
	rec := &addrRecorder{}
	clock := &manualClock{}
	cfg := testNodeConfig(t, clock)
	cfg.Logger = slog.New(rec)
	refusal := errors.New("relay refused in the test")
	n, err := startNode(t.Context(), cfg, func(ec engineConfig) (engine, error) {
		ec.policy.mu.Lock()
		ec.policy.dialer = func(context.Context, string, string) (net.Conn, error) { return nil, refusal }
		ec.policy.mu.Unlock()
		return newFakeEngine(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	addrs := rec.list()
	if len(addrs) != 1 {
		t.Fatalf("gate listeners logged = %v, want one", addrs)
	}
	c, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatalf("dial the gate: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	waitFor(t, "the refusal is counted", func() bool {
		states, _ := n.RelayStates()
		return len(states) == 1 && states[0].Status == RelayWaiting && errors.Is(states[0].Reason, refusal)
	})
}

// TestRelayStatesOfNode checks the states that Node.RelayStates reports: a region waits
// before its first attempt, and every region is refused once the node has stopped.
func TestRelayStatesOfNode(t *testing.T) {
	clock := &manualClock{}
	n := startTestNode(t, newFakeEngine(), clock)
	id := testRelays()[0].ID

	states, _ := n.RelayStates()
	if len(states) != 1 || states[0].Region != id || states[0].Status != RelayWaiting || states[0].Reason != nil {
		t.Fatalf("states of a running node = %+v, want region %d waiting without a reason", states, id)
	}
	if err := n.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	states, _ = n.RelayStates()
	if len(states) != 1 || states[0].Status != RelayRefused || !errors.Is(states[0].Reason, errNodeStopped) {
		t.Fatalf("states of a stopped node = %+v, want refused because the node is stopped", states)
	}
}

// controlRelaysOf returns the relay regions that the control server of the node serves.
func controlRelaysOf(n *Node) []NetRelayRegion {
	n.control.mu.Lock()
	defer n.control.mu.Unlock()
	return append([]NetRelayRegion(nil), n.control.relays...)
}

// controlRegionIDsOf returns the identifiers of the regions that the control server serves.
func controlRegionIDsOf(n *Node) []uint16 {
	var out []uint16
	for _, r := range controlRelaysOf(n) {
		out = append(out, uint16(r.ID))
	}
	return out
}

// TestNodeControlServesGatedRelays checks what the running node hands to the control server
// after SetDevices: each relay entry is STUN-only or gated on 127.0.0.1 with the port of the
// gate, so that no relay connection of the engine goes past the gate (N-45, N-49).
func TestNodeControlServesGatedRelays(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	if err := n.SetDevices(t.Context(), devicesOf(memberDevice(t, 7, AccessMember))); err != nil {
		t.Fatalf("SetDevices: %v", err)
	}
	regions := controlRelaysOf(n)
	if len(regions) != 1 || len(regions[0].Relays) != 2 {
		t.Fatalf("control relays = %+v, want one region with a STUN entry and a gated entry", regions)
	}
	stun, gated := regions[0].Relays[0], regions[0].Relays[1]
	if !stun.stunOnly || stun.gated || stun.STUNPort != 3478 {
		t.Errorf("STUN entry = %+v, want STUN-only on port 3478", stun)
	}
	if !gated.gated || gated.stunOnly || gated.IPv4 != gateAddr || gated.STUNPort != -1 {
		t.Errorf("gated entry = %+v, want the gate on 127.0.0.1 without STUN", gated)
	}
	if want := n.gate.groups[0].ports[0]; gated.DERPPort != want {
		t.Errorf("gated DERP port = %d, want the listener %d", gated.DERPPort, want)
	}
}

// TestNodeControlLeavesOutWaitingRegion checks N-48 in the node: a refusal of one region
// takes it out of the relays of the control server while the other region is free, and the
// end of its wait gives it back. The engine is told of the return of that region only, and
// connects the first region of each map.
func TestNodeControlLeavesOutWaitingRegion(t *testing.T) {
	eng := newFakeEngine()
	rec := &addrRecorder{}
	clock := newFakeClock(gateStart)
	cfg := testNodeConfig(t, clock)
	cfg.Logger = slog.New(rec)
	cfg.Relays = gateRegionsFor(1, 2)
	refusal := errors.New("relay refused in the test")
	n, err := startNode(t.Context(), cfg, func(ec engineConfig) (engine, error) {
		ec.policy.mu.Lock()
		ec.policy.dialer = func(context.Context, string, string) (net.Conn, error) { return nil, refusal }
		ec.policy.mu.Unlock()
		return eng, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	addrs := rec.list()
	if len(addrs) != 2 {
		t.Fatalf("gate listeners logged = %v, want one per region", addrs)
	}
	if got := controlRegionIDsOf(n); len(got) != 2 {
		t.Fatalf("control regions before any refusal = %v, want both", got)
	}

	// The listeners are logged in the order of the regions, so addrs[0] is region 1.
	c, err := net.Dial("tcp", addrs[0])
	if err != nil {
		t.Fatalf("dial the gate: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	waitFor(t, "region 1 is left out", func() bool {
		return reflect.DeepEqual(controlRegionIDsOf(n), []uint16{2})
	})

	// The node draws the jitter of N-46 at random, so the wait ends at the time that it reports.
	states, _ := n.RelayStates()
	if len(states) != 2 || states[0].Status != RelayWaiting || states[0].Until.IsZero() {
		t.Fatalf("states while region 1 waits = %+v, want region 1 waiting with an end", states)
	}
	if got := eng.returnedRegions(); len(got) != 0 {
		t.Fatalf("regions reported as returned during the wait = %v, want none", got)
	}
	clock.Advance(states[0].Until.Sub(clock.Now()))
	waitFor(t, "region 1 is back", func() bool {
		return reflect.DeepEqual(controlRegionIDsOf(n), []uint16{1, 2})
	})
	waitFor(t, "the engine is told of the return of region 1", func() bool {
		return reflect.DeepEqual(eng.returnedRegions(), []string{cfg.Relays[0].Code})
	})
	// After the start, while region 1 is left out, and after its return.
	waitFor(t, "the engine connects the first region of each map", func() bool {
		return reflect.DeepEqual(eng.connectedRegions(), []uint16{1, 2, 1})
	})
}

// wantNodeCode fails the test unless err has the code.
func wantNodeCode(t *testing.T, err error, code Code) {
	t.Helper()
	if codeOf(err) != code {
		t.Fatalf("error %v has code %q, want %q", err, codeOf(err), code)
	}
}

// waitDone fails the test if the node does not stop; it does not wait for a fixed time.
func waitDone(t *testing.T, n *Node) {
	t.Helper()
	select {
	case <-n.Done():
	case <-t.Context().Done():
		t.Fatal("node did not stop")
	}
}

// served reports whether the node serves the device.
func served(n *Node, id DeviceID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.effective[id]
	return ok
}

// memberDevice returns a member device that the fake engine can load.
func memberDevice(t *testing.T, seed byte, access NetAccess) NetDevice {
	t.Helper()
	return ctlDevice(t, seed, access)
}

// devicesOf returns its arguments as a list of devices.
func devicesOf(devs ...NetDevice) []NetDevice { return devs }

func TestStartNodeRefusesBadConfig(t *testing.T) {
	cases := map[string]func(*NodeConfig){
		"no identity":     func(c *NodeConfig) { c.Identity = nil },
		"no logger":       func(c *NodeConfig) { c.Logger = nil },
		"relative folder": func(c *NodeConfig) { c.Dir = "relative" },
		"bad settings":    func(c *NodeConfig) { c.Settings = Settings{} },
		"bad relays":      func(c *NodeConfig) { c.Relays = []NetRelayRegion{{}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testNodeConfig(t, &manualClock{})
			mutate(&cfg)
			_, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) {
				t.Error("engine built for a bad configuration")
				return nil, errors.New("unexpected")
			})
			wantNodeCode(t, err, CodeInvalidArgument)
		})
	}
}

func TestStartNodeAddressAndFolder(t *testing.T) {
	eng := newFakeEngine()
	cfg := testNodeConfig(t, &manualClock{})
	var gotDir string
	n, err := startNode(t.Context(), cfg, func(c engineConfig) (engine, error) {
		gotDir = c.dir
		return eng, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })

	pub := cfg.Identity.PublicKey(KeyNetwork)
	want := filepath.Join(cfg.Dir, nodeDirPrefix+hex.EncodeToString(pub[:nodeDirKeyBytes]))
	if gotDir != want {
		t.Fatalf("engine folder %q, want %q", gotDir, want)
	}
	info, err := os.Stat(want)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a folder", want)
	}
	// Windows has no Unix mode bits: Go reports a writable folder there as 0777.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %v, want 0700", info.Mode().Perm())
	}
	var netKey [32]byte
	copy(netKey[:], pub)
	addr, err := tunnelAddress(netKey[:], cfg.Identity.DeviceID())
	if err != nil {
		t.Fatal(err)
	}
	if n.Address() != addr {
		t.Fatalf("address %v, want %v", n.Address(), addr)
	}
	if started, _, _ := eng.counts(); started != 1 {
		t.Fatalf("engine started %d times, want 1", started)
	}
}

func TestStartNodeFolderIsAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Dir = file
	_, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) { return newFakeEngine(), nil })
	wantNodeCode(t, err, CodeNodeFailed)
}

// newTestIdentity returns a new identity of the given group with its own store.
func newTestIdentity(t *testing.T, keyNumber uint32) *Identity {
	t.Helper()
	id, err := Create(t.Context(), newMemoryStore(), keyNumber)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestStartNodeTwoGroupsSeparate starts one node per group in the same folder. The two
// nodes must use different engine folders and different tunnel addresses.
func TestStartNodeTwoGroupsSeparate(t *testing.T) {
	dir := t.TempDir()
	var engineDirs []string
	var addrs []netip.Addr
	for _, id := range []*Identity{newTestIdentity(t, 1), newTestIdentity(t, 2)} {
		cfg := testNodeConfig(t, &manualClock{})
		cfg.Identity = id
		cfg.Dir = dir
		var engineDir string
		n, err := startNode(t.Context(), cfg, func(c engineConfig) (engine, error) {
			engineDir = c.dir
			return newFakeEngine(), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		engineDirs = append(engineDirs, engineDir)
		addrs = append(addrs, n.Address())
	}
	if engineDirs[0] == engineDirs[1] {
		t.Fatalf("both groups use the engine folder %q", engineDirs[0])
	}
	if addrs[0] == addrs[1] {
		t.Fatalf("both groups use the tunnel address %v", addrs[0])
	}
	for _, d := range engineDirs {
		if filepath.Dir(d) != dir {
			t.Errorf("engine folder %q is not directly under %q", d, dir)
		}
	}
}

// TestStartNodeSecretReadFails checks that a node does not start an engine when the store
// does not return the network secret.
func TestStartNodeSecretReadFails(t *testing.T) {
	store := newMemoryStore()
	id, err := Create(t.Context(), store, 1)
	if err != nil {
		t.Fatal(err)
	}
	store.getErr[nameOf(KeyNetwork, false, 1)] = errors.New("disk read failed")
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Identity = id
	built := false
	_, err = startNode(t.Context(), cfg, func(engineConfig) (engine, error) {
		built = true
		return newFakeEngine(), nil
	})
	wantNodeCode(t, err, CodeNodeFailed)
	if built {
		t.Fatal("the engine was built without the network secret")
	}
}

func TestStartNodeEngineFailures(t *testing.T) {
	t.Run("constructor", func(t *testing.T) {
		_, err := startNode(t.Context(), testNodeConfig(t, &manualClock{}), func(engineConfig) (engine, error) {
			return nil, errors.New("no engine")
		})
		wantNodeCode(t, err, CodeNodeFailed)
	})
	t.Run("start", func(t *testing.T) {
		eng := newFakeEngine()
		eng.startErr = errors.New("no start")
		_, err := startNode(t.Context(), testNodeConfig(t, &manualClock{}), func(engineConfig) (engine, error) { return eng, nil })
		wantNodeCode(t, err, CodeNodeFailed)
		if _, closed, _ := eng.counts(); closed != 1 {
			t.Fatalf("engine closed %d times after a failed start, want 1", closed)
		}
	})
}

func TestStartNodeStopsWhenContextEnds(t *testing.T) {
	eng := newFakeEngine()
	ctx, cancel := context.WithCancel(t.Context())
	n, err := startNode(ctx, testNodeConfig(t, &manualClock{}), func(engineConfig) (engine, error) { return eng, nil })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	waitDone(t, n)
	if _, closed, _ := eng.counts(); closed != 1 {
		t.Fatalf("engine closed %d times, want 1", closed)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, n)
	if _, closed, _ := eng.counts(); closed != 1 {
		t.Fatalf("engine closed %d times, want 1", closed)
	}
}

func TestCloseReturnsEngineError(t *testing.T) {
	eng := newFakeEngine()
	eng.closeErr = errors.New("engine did not close cleanly")
	n := startTestNode(t, eng, &manualClock{})
	if err := n.Close(); err == nil {
		t.Fatal("Close returned nil, want the engine error")
	}
}

func TestCloseTimesOut(t *testing.T) {
	eng := newFakeEngine()
	eng.closeGate = make(chan struct{})
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	result := make(chan error, 1)
	go func() { result <- n.Close() }()
	waitFor(t, "the stop deadline", func() bool { return clock.pending() > 0 })
	clock.fire()
	wantNodeCode(t, <-result, CodeTimeout)
	close(eng.closeGate)
	waitDone(t, n)
}

func TestCloseClosesConnections(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), dev.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if !c.(*Conn).Conn.(*trackConn).closed.Load() {
		t.Fatal("connection still open after the node closed")
	}
	// Closing the connection after the node stopped must not publish or block.
	_ = c.Close()
	clock.fire()
}

func TestSetDevicesRefusesInvalidLists(t *testing.T) {
	cases := map[string]func(t *testing.T, n *Node, good NetDevice) []NetDevice{
		"own identifier": func(t *testing.T, n *Node, good NetDevice) []NetDevice {
			d := good
			d.ID = n.id
			return devicesOf(d)
		},
		"own network key": func(t *testing.T, n *Node, good NetDevice) []NetDevice {
			d := good
			d.NetworkKey = n.netKey
			return devicesOf(d)
		},
		"duplicate identifier": func(t *testing.T, n *Node, good NetDevice) []NetDevice {
			other := memberDevice(t, 3, AccessMember)
			other.ID = good.ID
			return devicesOf(good, other)
		},
		"duplicate network key": func(t *testing.T, n *Node, good NetDevice) []NetDevice {
			other := memberDevice(t, 4, AccessMember)
			other.NetworkKey = good.NetworkKey
			return devicesOf(good, other)
		},
		"invalid device": func(t *testing.T, n *Node, good NetDevice) []NetDevice {
			return devicesOf(NetDevice{})
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			eng := newFakeEngine()
			n := startTestNode(t, eng, &manualClock{})
			good := memberDevice(t, 2, AccessMember)
			eng.setLoaded(good.NetworkKey, true)
			if err := n.SetDevices(t.Context(), devicesOf(good)); err != nil {
				t.Fatal(err)
			}
			err := n.SetDevices(t.Context(), build(t, n, good))
			wantNodeCode(t, err, CodeInvalidArgument)
			if !served(n, good.ID) {
				t.Fatal("refused list changed the served devices")
			}
		})
	}
}

func TestSetDevicesAfterCloseRefused(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	wantNodeCode(t, n.SetDevices(t.Context(), nil), CodeNodeStopped)
}

func TestSetDevicesAddsWithoutWaiting(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	if !served(n, dev.ID) {
		t.Fatal("added device is not served")
	}
}

func TestSetDevicesRemovalTimesOutAndClosesConnections(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), dev.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- n.SetDevices(t.Context(), nil) }()
	waitFor(t, "the removal deadline", func() bool { return clock.pending() > 0 })
	clock.fire()
	wantNodeCode(t, <-result, CodeTimeout)
	if !c.(*Conn).Conn.(*trackConn).closed.Load() {
		t.Fatal("connection of the removed device is still open")
	}
	if served(n, dev.ID) {
		t.Fatal("removed device is still served")
	}
}

func TestSetDevicesRemovalCompletesWhenEngineUnloads(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	eng.setLoaded(dev.NetworkKey, false)
	if err := n.SetDevices(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestSetDevicesRemovalKeyChangeClosesConnection(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), dev.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	changed := dev
	changed.NetworkKey = memberDevice(t, 5, AccessMember).NetworkKey
	eng.setLoaded(dev.NetworkKey, false)
	if err := n.SetDevices(t.Context(), devicesOf(changed)); err != nil {
		t.Fatal(err)
	}
	if !c.(*Conn).Conn.(*trackConn).closed.Load() {
		t.Fatal("connection to the device with a changed key is still open")
	}
}

func TestSetDevicesAccessChangeClosesConnection(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), dev.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	dev.Access = AccessJoining
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	if !c.(*Conn).Conn.(*trackConn).closed.Load() {
		t.Fatal("connection of a device whose access changed is still open")
	}
}

func TestSetDevicesWaitEnds(t *testing.T) {
	t.Run("context", func(t *testing.T) {
		eng := newFakeEngine()
		n := startTestNode(t, eng, &manualClock{})
		dev := memberDevice(t, 2, AccessMember)
		eng.setLoaded(dev.NetworkKey, true)
		if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := n.SetDevices(ctx, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v, want context.Canceled", err)
		}
	})
	t.Run("engine error", func(t *testing.T) {
		eng := newFakeEngine()
		n := startTestNode(t, eng, &manualClock{})
		dev := memberDevice(t, 2, AccessMember)
		eng.setLoaded(dev.NetworkKey, true)
		if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
			t.Fatal(err)
		}
		eng.mu.Lock()
		eng.loadErr = errors.New("engine query failed")
		eng.mu.Unlock()
		if err := n.SetDevices(t.Context(), nil); err == nil {
			t.Fatal("SetDevices returned nil after an engine error")
		}
	})
	t.Run("node stops", func(t *testing.T) {
		eng := newFakeEngine()
		clock := &manualClock{}
		n := startTestNode(t, eng, clock)
		dev := memberDevice(t, 2, AccessMember)
		eng.setLoaded(dev.NetworkKey, true)
		if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- n.SetDevices(t.Context(), nil) }()
		waitFor(t, "the removal deadline", func() bool { return clock.pending() > 0 })
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
		wantNodeCode(t, <-result, CodeNodeStopped)
	})
}

func TestDialRefusesBadArguments(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	_, err := n.Dial(t.Context(), dev.ID, 80)
	wantNodeCode(t, err, CodeInvalidArgument)
	_, err = n.Dial(t.Context(), n.id, SessionPort)
	wantNodeCode(t, err, CodeInvalidArgument)
}

func TestDialUnlistedWaitsForContext(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := n.Dial(ctx, memberDevice(t, 2, AccessMember).ID, SessionPort)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
	if _, _, dialed := eng.counts(); dialed != 0 {
		t.Fatalf("engine dialed %d times for an unlisted device", dialed)
	}
}

func TestDialWaitsForListedDeviceThenConnects(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	result := make(chan error, 1)
	go func() {
		_, err := n.Dial(t.Context(), dev.ID, JoinPort)
		result <- err
	}()
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("Dial: %v", err)
	}
}

func TestDialWaitsForEngineToLoad(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := n.Dial(ctx, dev.ID, SessionPort)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
	if _, _, dialed := eng.counts(); dialed != 0 {
		t.Fatalf("engine dialed %d times before the device was loaded", dialed)
	}
}

func TestDialEngineErrors(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	dialErr := errors.New("tunnel refused")
	eng.mu.Lock()
	eng.dialErr = dialErr
	eng.mu.Unlock()
	if _, err := n.Dial(t.Context(), dev.ID, SessionPort); !errors.Is(err, dialErr) {
		t.Fatalf("error %v, want the engine error", err)
	}
	eng.mu.Lock()
	eng.dialErr = nil
	eng.loadErr = errors.New("query failed")
	eng.mu.Unlock()
	if _, err := n.Dial(t.Context(), dev.ID, SessionPort); err == nil {
		t.Fatal("Dial returned nil after a load error")
	}
}

func TestDialAfterCloseRefused(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := n.Dial(t.Context(), memberDevice(t, 2, AccessMember).ID, SessionPort)
	wantNodeCode(t, err, CodeNodeStopped)
}

func TestRecoveryOneConnection(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	rec := memberDevice(t, 2, AccessRecovery)
	eng.setLoaded(rec.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), rec.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.(*Conn).Access(); got != AccessRecovery {
		t.Fatalf("access %v, want AccessRecovery", got)
	}
	if got := c.(*Conn).Device(); got != rec.ID {
		t.Fatalf("device %v, want %v", got, rec.ID)
	}
	_, err = n.Dial(t.Context(), rec.ID, SessionPort)
	wantNodeCode(t, err, CodeDeviceRemoved)

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if served(n, rec.ID) {
		t.Fatal("recovery device is served after its session")
	}
	// A list that still holds the device keeps it spent.
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	if served(n, rec.ID) {
		t.Fatal("spent recovery device came back with the same list")
	}
	// A list without the device ends the entry, so a new list can start a new session.
	if err := n.SetDevices(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	if !served(n, rec.ID) {
		t.Fatal("recovery device is not served after a list without it")
	}
}

func TestRecoveryExpiresWithoutConnection(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	rec := memberDevice(t, 2, AccessRecovery)
	eng.setLoaded(rec.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	if !served(n, rec.ID) {
		t.Fatal("recovery device is not served at first")
	}
	clock.fire()
	if served(n, rec.ID) {
		t.Fatal("recovery device without a connection is still served after RecoveryWait")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := n.Dial(ctx, rec.ID, SessionPort)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial to an expired recovery device: %v, want the context error", err)
	}
}

func TestRecoveryConnectedIsNotExpired(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	rec := memberDevice(t, 2, AccessRecovery)
	eng.setLoaded(rec.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	c, err := n.Dial(t.Context(), rec.ID, SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	clock.fire()
	if !served(n, rec.ID) {
		t.Fatal("connected recovery device was removed by the timer")
	}
	if c.(*Conn).Conn.(*trackConn).closed.Load() {
		t.Fatal("timer closed the recovery connection")
	}
}

func TestRecoveryDialReservationAndErrors(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	rec := memberDevice(t, 2, AccessRecovery)
	eng.setLoaded(rec.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	var calls atomic.Int32
	eng.mu.Lock()
	eng.dialHook = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-gate
			return nil, errors.New("first dial failed")
		}
		return newTrackConn(), nil
	}
	eng.mu.Unlock()

	first := make(chan error, 1)
	go func() {
		_, err := n.Dial(t.Context(), rec.ID, SessionPort)
		first <- err
	}()
	<-entered
	_, err := n.Dial(t.Context(), rec.ID, SessionPort)
	wantNodeCode(t, err, CodeDeviceRemoved)
	close(gate)
	if err := <-first; err == nil {
		t.Fatal("first dial returned nil after the engine error")
	}
	// The failed dial released its reservation, so the next dial gets the one connection.
	if _, err := n.Dial(t.Context(), rec.ID, SessionPort); err != nil {
		t.Fatalf("dial after a failed dial: %v", err)
	}
}

func TestRecoveryRemovedDuringDial(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	rec := memberDevice(t, 2, AccessRecovery)
	eng.setLoaded(rec.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	conn := newTrackConn()
	eng.mu.Lock()
	eng.dialHook = func(context.Context, netip.AddrPort) (net.Conn, error) {
		entered <- struct{}{}
		<-gate
		return conn, nil
	}
	eng.mu.Unlock()

	result := make(chan error, 1)
	go func() {
		_, err := n.Dial(t.Context(), rec.ID, SessionPort)
		result <- err
	}()
	<-entered
	eng.setLoaded(rec.NetworkKey, false)
	if err := n.SetDevices(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	close(gate)
	wantNodeCode(t, <-result, CodeDeviceRemoved)
	if !conn.closed.Load() {
		t.Fatal("connection made for a removed device is still open")
	}
}

func TestDialRemovedDeviceDuringDialIsClosed(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	conn := newTrackConn()
	eng.mu.Lock()
	eng.dialHook = func(context.Context, netip.AddrPort) (net.Conn, error) {
		entered <- struct{}{}
		<-gate
		return conn, nil
	}
	eng.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, err := n.Dial(t.Context(), dev.ID, SessionPort)
		result <- err
	}()
	<-entered
	eng.setLoaded(dev.NetworkKey, false)
	if err := n.SetDevices(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	close(gate)
	wantNodeCode(t, <-result, CodeDeviceRemoved)
	if !conn.closed.Load() {
		t.Fatal("connection to a removed device is still open")
	}
}

func TestListenAdmitsOnlyListedDevices(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	member := memberDevice(t, 2, AccessMember)
	joining := memberDevice(t, 3, AccessJoining)
	recovery := memberDevice(t, 4, AccessRecovery)
	stranger := memberDevice(t, 5, AccessMember)
	if err := n.SetDevices(t.Context(), devicesOf(member, joining, recovery)); err != nil {
		t.Fatal(err)
	}
	ln, err := n.Listen(SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	addrOf := func(d NetDevice) net.Addr {
		a, err := d.TunnelAddress()
		if err != nil {
			t.Fatal(err)
		}
		return strAddr(netip.AddrPortFrom(a, 40000).String())
	}
	mk := func(remote net.Addr) *addrConn {
		return &addrConn{trackConn: newTrackConn(), remote: remote}
	}
	refused := []*addrConn{
		mk(addrOf(stranger)),           // not in the list
		mk(addrOf(joining)),            // joining device on the session port
		mk(strAddr("192.0.2.9:40000")), // not a tunnel address
		mk(strAddr("pipe")),            // no address
		mk(nil),                        // no remote address at all
	}
	accepted := mk(addrOf(member))
	second := mk(addrOf(recovery))
	again := mk(addrOf(recovery))
	fl := eng.listener

	for _, c := range refused {
		fl.ch <- c
	}
	fl.ch <- accepted
	got, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got.(*Conn).Device() != member.ID {
		t.Fatal("accepted connection has the wrong device")
	}
	for i, c := range refused {
		if !c.closed.Load() {
			t.Fatalf("refused connection %d is open", i)
		}
	}

	fl.ch <- second
	if _, err := ln.Accept(); err != nil {
		t.Fatal(err)
	}
	fl.ch <- again // the second connection of a recovery device
	fl.ch <- &addrConn{trackConn: newTrackConn(), remote: addrOf(member)}
	if _, err := ln.Accept(); err != nil {
		t.Fatal(err)
	}
	if !again.closed.Load() {
		t.Fatal("second recovery connection is open")
	}
}

func TestListenJoinPortAdmitsJoining(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	joining := memberDevice(t, 3, AccessJoining)
	if err := n.SetDevices(t.Context(), devicesOf(joining)); err != nil {
		t.Fatal(err)
	}
	ln, err := n.Listen(JoinPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	a, err := joining.TunnelAddress()
	if err != nil {
		t.Fatal(err)
	}
	eng.listener.ch <- &addrConn{trackConn: newTrackConn(), remote: strAddr(netip.AddrPortFrom(a, 1).String())}
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.(*Conn).Access() != AccessJoining {
		t.Fatalf("access %v, want AccessJoining", c.(*Conn).Access())
	}
}

func TestListenErrors(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	_, err := n.Listen(80)
	wantNodeCode(t, err, CodeInvalidArgument)

	eng.mu.Lock()
	eng.listenErr = errors.New("port busy")
	eng.mu.Unlock()
	if _, err := n.Listen(SessionPort); err == nil {
		t.Fatal("Listen returned nil after an engine error")
	}

	eng.mu.Lock()
	eng.listenErr = nil
	eng.mu.Unlock()
	ln, err := n.Listen(SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("Accept returned nil after the listener closed")
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = n.Listen(SessionPort)
	wantNodeCode(t, err, CodeNodeStopped)
}

func TestLocalReportsChanges(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	first, ch := n.Local()
	if len(first.Addresses) != 0 {
		t.Fatal("new node reports addresses")
	}
	same := Local{}
	n.setLocal(same)
	select {
	case <-ch:
		t.Fatal("channel closed for an unchanged value")
	default:
	}
	addr := netip.MustParseAddrPort("198.51.100.1:41641")
	n.setLocal(Local{Addresses: []netip.AddrPort{addr}})
	select {
	case <-ch:
	default:
		t.Fatal("channel not closed after a change")
	}
	got, _ := n.Local()
	if len(got.Addresses) != 1 || got.Addresses[0] != addr {
		t.Fatalf("local addresses %v", got.Addresses)
	}
	got.Addresses[0] = netip.AddrPort{}
	again, _ := n.Local()
	if again.Addresses[0] != addr {
		t.Fatal("caller changed the stored addresses")
	}
}

func TestPublishedListIsSortedAndRemovalsAreDetected(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	a := memberDevice(t, 9, AccessMember)
	b := memberDevice(t, 2, AccessMember)
	eng.setLoaded(a.NetworkKey, true)
	eng.setLoaded(b.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(a, b)); err != nil {
		t.Fatal(err)
	}
	if !served(n, a.ID) || !served(n, b.ID) {
		t.Fatal("both devices should be served")
	}
	if compareIDs(b.ID, a.ID) >= 0 {
		t.Fatal("compareIDs does not order the identifiers")
	}
	devs := sortedDevices(map[DeviceID]NetDevice{a.ID: a, b.ID: b})
	if devs[0].ID != b.ID {
		t.Fatal("sortedDevices is not in identifier order")
	}
	removed := removedKeys(map[DeviceID]NetDevice{a.ID: a, b.ID: b}, map[DeviceID]NetDevice{b.ID: b})
	if len(removed) != 1 || removed[0] != a.NetworkKey {
		t.Fatalf("removedKeys = %v", removed)
	}
}

func TestRecoveryTimerAfterCloseDoesNothing(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	rec := memberDevice(t, 2, AccessRecovery)
	if err := n.SetDevices(t.Context(), devicesOf(rec)); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	clock.fire()
	waitDone(t, n)
}

func TestStartNodeRefusesMissingIdentity(t *testing.T) {
	_, err := StartNode(t.Context(), NodeConfig{})
	wantNodeCode(t, err, CodeInvalidArgument)
}

// relaysOf returns one region per ID, each with one relay of its own host name at 127.0.0.1.
func relaysOf(ids ...uint16) []NetRelayRegion {
	out := make([]NetRelayRegion, 0, len(ids))
	for _, id := range ids {
		host := "relay-" + strconv.Itoa(int(id)) + ".test"
		out = append(out, NetRelayRegion{ID: id, Code: strconv.Itoa(int(id)), Relays: []NetRelay{{
			Host:     host,
			IPv4:     netip.MustParseAddr("127.0.0.1"),
			DERPPort: 443,
			STUNPort: 3478,
			CertName: host,
		}}})
	}
	return out
}

// startNodeCfg starts a node with the configuration and the fake engine, and closes it at the end of the test.
func startNodeCfg(t *testing.T, cfg NodeConfig, eng *fakeEngine) *Node {
	t.Helper()
	n, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) { return eng, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// openNodeRegions opens the regions of the test group over the list, with the probe of the test.
// The pause between two probes does not wait.
func openNodeRegions(t *testing.T, list []RelayRegion, probe *regionTestProbe) *Regions {
	t.Helper()
	r, err := openRegions(t.Context(), RegionsConfig{
		Identity: regionTestIdentity(t, 1),
		Group:    regionTestGroup(),
		List:     list,
		Logger:   discardRegionLogger(),
		Settings: DefaultSettings(),
		Clock:    newRegionTestClock(),
		pause:    func(context.Context, time.Duration) error { return nil },
	}, probe.probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// nodeRelayIDs returns the identifiers of the relay regions in use.
func nodeRelayIDs(n *Node) []uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return relayIDs(n.relays)
}

// servedRegion returns the Region that the node computed for the served device.
func servedRegion(n *Node, id DeviceID) uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.effective[id].Region
}

// contactArmed reports whether the next contact with the device waits for its timer.
func contactArmed(n *Node, id DeviceID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.contacts[id]
	return c != nil && !c.running && c.timer != nil
}

// contactIDs returns the devices that the node contacts in their region.
func contactIDs(n *Node) []DeviceID {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]DeviceID, 0, len(n.contacts))
	for id := range n.contacts {
		out = append(out, id)
	}
	return out
}

func TestStartNodeRefusesRelaysAndRegions(t *testing.T) {
	list := regionTestRelays()
	regions := openNodeRegions(t, list, newRegionTestProbe(list))
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Regions = regions
	_, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) { return newFakeEngine(), nil })
	wantNodeCode(t, err, CodeInvalidArgument)
}

func TestNodeFollowsRegionsChange(t *testing.T) {
	list := regionTestRelays()
	probe := newRegionTestProbe(list)
	regions := openNodeRegions(t, list, probe)
	state, _ := regions.Current()
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Relays = nil
	cfg.Regions = regions
	eng := newFakeEngine()
	n := startNodeCfg(t, cfg, eng)
	if got := eng.preferredRegion(); got != state.Usable[0] {
		t.Fatalf("home region at start %d, want %d", got, state.Usable[0])
	}
	if !slices.Equal(nodeRelayIDs(n), state.Usable) {
		t.Fatalf("node relays %v, want the usable regions %v", nodeRelayIDs(n), state.Usable)
	}

	// The first region stops answering: the group is updated, and the node follows.
	probe.set(state.Usable[0], false)
	if err := regions.Update(t.Context(), regionTestGroup(), list); err != nil {
		t.Fatal(err)
	}
	want := state.Usable[1:]
	waitFor(t, "the node follows the change of regions", func() bool {
		return slices.Equal(nodeRelayIDs(n), want)
	})
	waitFor(t, "the node asks for the new home region", func() bool {
		return eng.preferredRegion() == want[0]
	})
}

func TestComputedRegionFromDeviceRegions(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	if err := n.setRelays(relaysOf(10, 4, 25), []uint16{10, 4, 25}); err != nil {
		t.Fatal(err)
	}
	shared := memberDevice(t, 2, AccessMember) // shares 4 and 25 with the node
	shared.Region = 9
	shared.Regions = []uint16{4, 25, 21}
	none := memberDevice(t, 3, AccessMember) // shares no region
	none.Regions = []uint16{1, 2, 3}
	plain := memberDevice(t, 4, AccessMember) // no Regions: the given Region is kept
	plain.Region = 25
	if err := n.SetDevices(t.Context(), devicesOf(shared, none, plain)); err != nil {
		t.Fatal(err)
	}
	if got := servedRegion(n, shared.ID); got != 4 {
		t.Fatalf("region of the shared device %d, want 4", got)
	}
	if got := servedRegion(n, none.ID); got != 0 {
		t.Fatalf("region of the device without a shared region %d, want 0", got)
	}
	if got := servedRegion(n, plain.ID); got != 25 {
		t.Fatalf("region of the plain device %d, want 25", got)
	}
	n.mu.Lock()
	listed := n.listed[shared.ID]
	n.mu.Unlock()
	if listed.Region != 9 || !slices.Equal(listed.Regions, []uint16{4, 25, 21}) {
		t.Fatalf("listed device %d %v: the caller's values were changed", listed.Region, listed.Regions)
	}
}

// TestSetRelaysFailedPublishRestoresOldState lets the relay list pass and the control update
// fail, after the policy has already taken the new relays and devices.
func TestSetRelaysFailedPublishRestoresOldState(t *testing.T) {
	n := startTestNode(t, newFakeEngine(), &manualClock{})
	if err := n.setRelays(relaysOf(10, 4), []uint16{10, 4}); err != nil {
		t.Fatal(err)
	}
	dev := memberDevice(t, 2, AccessMember)
	dev.Regions = []uint16{25, 4}
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	// A second device with the same network key makes the control server refuse the update.
	twin := dev
	twin.ID = DeviceID{3}
	twin.Addresses = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.8:41641")}
	n.mu.Lock()
	n.listed = map[DeviceID]NetDevice{dev.ID: n.listed[dev.ID], twin.ID: twin}
	relays, usable, effective := n.relays, slices.Clone(n.usable), maps.Clone(n.effective)
	n.mu.Unlock()
	policyState := func() ([]NetRelay, map[netip.AddrPort]struct{}) {
		n.policy.mu.Lock()
		defer n.policy.mu.Unlock()
		return slices.Clone(n.policy.relays), maps.Clone(n.policy.devices)
	}
	policyRelays, policyDevices := policyState()

	wantNodeCode(t, n.setRelays(relaysOf(25, 4), []uint16{25, 4}), CodeInvalidArgument)

	gotRelays, gotDevices := policyState()
	if !reflect.DeepEqual(gotRelays, policyRelays) || !maps.Equal(gotDevices, policyDevices) {
		t.Fatalf("policy %v %v, want %v %v", gotRelays, gotDevices, policyRelays, policyDevices)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !reflect.DeepEqual(n.relays, relays) || !slices.Equal(n.usable, usable) {
		t.Fatalf("relays %v usable %v, want %v %v", relayIDs(n.relays), n.usable, relayIDs(relays), usable)
	}
	if !reflect.DeepEqual(n.effective, effective) {
		t.Fatalf("served devices %v, want %v", n.effective, effective)
	}
	// The gate is back on the old list, and the control server has its new ports.
	if served, want := controlRelaysOf(n), n.gate.regions(); !reflect.DeepEqual(served, want) {
		t.Fatalf("control relays = %+v, want those of the gate %+v", served, want)
	}
}

// TestSetRelaysChangesGate checks that a change of the relay list opens a listener for a new
// relay, closes that of a removed one, keeps that of an unchanged one, and that the control
// server gets the gated ports and the positions of the new list.
func TestSetRelaysChangesGate(t *testing.T) {
	cfg := testNodeConfig(t, &manualClock{})
	cfg.Relays = relaysOf(10, 4)
	n := startNodeCfg(t, cfg, newFakeEngine())
	gatedPorts := func() map[uint16]int {
		out := map[uint16]int{}
		for _, r := range controlRelaysOf(n) {
			for _, relay := range r.Relays {
				if relay.gated {
					out[r.ID] = relay.DERPPort
				}
			}
		}
		return out
	}
	before := gatedPorts()

	if err := n.setRelays(relaysOf(25, 4), []uint16{25, 4}); err != nil {
		t.Fatal(err)
	}
	after := gatedPorts()
	if len(after) != 2 || after[25] == 0 || after[4] != before[4] {
		t.Fatalf("gated ports = %v after %v, want region 25 and region 4 as before", after, before)
	}
	regions := controlRelaysOf(n)
	if regions[0].ID != 25 || regions[0].later || !regions[1].later {
		t.Fatalf("control relays = %+v, want region 25 first and region 4 later", regions)
	}
	if c, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: gateAddr.AsSlice(), Port: before[10]}); err == nil {
		_ = c.Close()
		t.Fatal("the listener of the removed region still accepts connections")
	}
}

func TestSetRelaysRefusedKeepsOldState(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	dev := memberDevice(t, 2, AccessMember)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}
	before := nodeRelayIDs(n)

	bad := relaysOf(10)
	bad[0].Relays[0].Host = ""
	wantNodeCode(t, n.setRelays(bad, []uint16{10}), CodeInvalidArgument)
	if !slices.Equal(nodeRelayIDs(n), before) || !served(n, dev.ID) {
		t.Fatal("refused relay list changed the node")
	}

	if err := n.setRelays(relaysOf(10, 4, 25), []uint16{10, 4, 25}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nodeRelayIDs(n), []uint16{10, 4, 25}) || !served(n, dev.ID) {
		t.Fatalf("relays %v after the change", nodeRelayIDs(n))
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	wantNodeCode(t, n.setRelays(relaysOf(10), []uint16{10}), CodeNodeStopped)
}

// TestSetRelaysFailedUpdateRestoresState makes the control update fail after the policy
// has taken the new relays and devices: everything is as before.
func TestSetRelaysFailedUpdateRestoresState(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	if err := n.setRelays(relaysOf(10, 4, 25), []uint16{4, 25}); err != nil {
		t.Fatal(err)
	}
	dev := memberDevice(t, 2, AccessMember)
	dev.Regions = []uint16{4}
	dev.Addresses = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:4000")}
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}

	// The control server refuses a device with the network key of the node. No caller can
	// list such a device, so the test puts it in the list itself.
	bad := memberDevice(t, 3, AccessMember)
	bad.NetworkKey = n.netKey
	bad.Addresses = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.3:4000")}
	n.mu.Lock()
	n.listed[bad.ID] = bad
	effective := maps.Clone(n.effective)
	n.mu.Unlock()
	policyState := func() ([]NetRelay, map[netip.AddrPort]struct{}) {
		n.policy.mu.Lock()
		defer n.policy.mu.Unlock()
		return slices.Clone(n.policy.relays), maps.Clone(n.policy.devices)
	}
	relays, addresses := policyState()

	wantNodeCode(t, n.setRelays(relaysOf(5), []uint16{5}), CodeInvalidArgument)

	if got := nodeRelayIDs(n); !slices.Equal(got, []uint16{10, 4, 25}) {
		t.Fatalf("node relays %v after the failed change", got)
	}
	gotRelays, gotAddresses := policyState()
	if !reflect.DeepEqual(gotRelays, relays) || !maps.Equal(gotAddresses, addresses) {
		t.Fatalf("policy %v %v, want %v %v", gotRelays, gotAddresses, relays, addresses)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Equal(n.usable, []uint16{4, 25}) {
		t.Fatalf("usable regions %v after the failed change", n.usable)
	}
	if !reflect.DeepEqual(n.effective, effective) {
		t.Fatalf("served devices %v, want %v", n.effective, effective)
	}
}

func TestContactOnlyOutsideHomeRegion(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	if err := n.setRelays(relaysOf(10, 4, 25), []uint16{10, 4, 25}); err != nil {
		t.Fatal(err)
	}
	home := memberDevice(t, 2, AccessMember)
	home.Region = 10
	far := memberDevice(t, 3, AccessMember)
	far.Region = 4
	none := memberDevice(t, 4, AccessMember)
	none.Region = 0
	for _, d := range []NetDevice{home, far, none} {
		eng.setLoaded(d.NetworkKey, true)
	}
	if err := n.SetDevices(t.Context(), devicesOf(home, far, none)); err != nil {
		t.Fatal(err)
	}
	if ids := contactIDs(n); !slices.Equal(ids, []DeviceID{far.ID}) {
		t.Fatalf("contacts %v, want only the device outside the home region", ids)
	}
	farAddr, err := far.TunnelAddress()
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first contact", func() bool { return len(eng.contactedAddrs()) == 1 })
	if got := eng.contactedAddrs(); got[0] != farAddr {
		t.Fatalf("contacted %v, want %v", got, farAddr)
	}

	// The next contact waits for the timer of PathLost; firing it makes the second one.
	waitFor(t, "the next contact is armed", func() bool { return contactArmed(n, far.ID) })
	clock.fire()
	waitFor(t, "the second contact after PathLost", func() bool { return len(eng.contactedAddrs()) == 2 })

	// A removed device gets no contact, even when its timer fires.
	waitFor(t, "the next contact is armed again", func() bool { return contactArmed(n, far.ID) })
	eng.setLoaded(far.NetworkKey, false)
	if err := n.SetDevices(t.Context(), devicesOf(home, none)); err != nil {
		t.Fatal(err)
	}
	clock.fire()
	if len(contactIDs(n)) != 0 || len(eng.contactedAddrs()) != 2 {
		t.Fatalf("contacts %v and %d pings after removal", contactIDs(n), len(eng.contactedAddrs()))
	}
}

func TestContactEndsAtClose(t *testing.T) {
	eng := newFakeEngine()
	clock := &manualClock{}
	n := startTestNode(t, eng, clock)
	if err := n.setRelays(relaysOf(10, 4), []uint16{10, 4}); err != nil {
		t.Fatal(err)
	}
	far := memberDevice(t, 2, AccessMember)
	far.Region = 4
	eng.setLoaded(far.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(far)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first contact", func() bool { return len(eng.contactedAddrs()) == 1 })
	waitFor(t, "the next contact is armed", func() bool { return contactArmed(n, far.ID) })
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	clock.fire()
	if got := len(eng.contactedAddrs()); got != 1 {
		t.Fatalf("%d contacts after Close, want 1", got)
	}
}

func TestRegionChangeKeepsConnectionAndDial(t *testing.T) {
	eng := newFakeEngine()
	n := startTestNode(t, eng, &manualClock{})
	if err := n.setRelays(relaysOf(10, 4, 25), []uint16{10, 4, 25}); err != nil {
		t.Fatal(err)
	}
	dev := memberDevice(t, 2, AccessMember)
	dev.Regions = []uint16{4, 25}
	eng.setLoaded(dev.NetworkKey, true)
	if err := n.SetDevices(t.Context(), devicesOf(dev)); err != nil {
		t.Fatal(err)
	}

	// The region changes while the dial is in progress: the dial still succeeds.
	eng.dialHook = func(context.Context, netip.AddrPort) (net.Conn, error) {
		if err := n.setRelays(relaysOf(10, 25), []uint16{10, 25}); err != nil {
			return nil, err
		}
		return newTrackConn(), nil
	}
	conn, err := n.Dial(t.Context(), dev.ID, SessionPort)
	if err != nil {
		t.Fatalf("dial during a region change: %v", err)
	}
	eng.dialHook = nil
	inner := conn.(*Conn).Conn.(*trackConn)

	// Another change, which leaves the device without a region, does not close the connection.
	if err := n.setRelays(relaysOf(10), []uint16{10}); err != nil {
		t.Fatal(err)
	}
	if servedRegion(n, dev.ID) != 0 {
		t.Fatalf("region %d after the change, want 0", servedRegion(n, dev.ID))
	}
	if inner.closed.Load() {
		t.Fatal("a region change closed the open connection")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStartNodeClockDefaultsToSystem(t *testing.T) {
	cfg := testNodeConfig(t, nil)
	n, err := startNode(t.Context(), cfg, func(engineConfig) (engine, error) { return newFakeEngine(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
}
