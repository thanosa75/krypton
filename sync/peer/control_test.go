package peer

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/control/controlhttp"
	"tailscale.com/health"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/zstdframe"
)

// syncBuffer is a bytes.Buffer that the server goroutines may write to while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// manualClock runs the timers of the keep-alive only when a test fires them.
type manualClock struct {
	mu     sync.Mutex
	timers []func()
}

// Now returns a fixed time, because the tests of the keep-alive do not depend on the time.
func (c *manualClock) Now() time.Time { return time.Unix(0, 0) }

func (c *manualClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timers = append(c.timers, f)
	return func() bool { return true }
}

// pending returns the number of armed timers.
func (c *manualClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// fire runs and removes every armed timer.
func (c *manualClock) fire() {
	c.mu.Lock()
	timers := c.timers
	c.timers = nil
	c.mu.Unlock()
	for _, f := range timers {
		f()
	}
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// testControl is a control server for tests, with its clock and its log.
type testControl struct {
	srv    *controlServer
	clock  *manualClock
	logs   *syncBuffer
	locals chan Local
	netKey key.NodePublic
}

const testKeepAlive = 50 * time.Second

func newTestControl(t *testing.T) *testControl {
	t.Helper()
	network := key.NewNode().Public()
	raw := rawNode(network)
	id := DeviceID{0x01}
	addr, err := tunnelAddress(raw[:], id)
	if err != nil {
		t.Fatal(err)
	}
	tc := &testControl{clock: &manualClock{}, logs: &syncBuffer{}, locals: make(chan Local, 16), netKey: network}
	logger := slog.New(slog.NewTextHandler(tc.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := controlConfig{
		networkKey: raw,
		id:         id,
		address:    addr,
		keepAlive:  testKeepAlive,
		clock:      tc.clock,
		logger:     logger,
		onLocal:    func(l Local) { tc.locals <- l },
	}
	srv, err := newControlServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc.srv = srv
	t.Cleanup(func() { _ = srv.close() })
	return tc
}

// rawNode returns the 32 bytes of a node public key.
func rawNode(k key.NodePublic) [32]byte {
	var raw [32]byte
	copy(raw[:], k.AppendTo(make([]byte, 0, len(raw))))
	return raw
}

// testRelays is one region with one relay at a loopback address.
func testRelays() []NetRelayRegion {
	return []NetRelayRegion{{
		ID:   1,
		Code: "test",
		Relays: []NetRelay{{
			Host:     "relay.test",
			IPv4:     netip.MustParseAddr("127.0.0.1"),
			DERPPort: 443,
			STUNPort: 3478,
			CertName: "relay.test",
		}},
	}}
}

// ctlDevice returns a member device with a new network key and discovery key.
func ctlDevice(t *testing.T, seed byte, access NetAccess) NetDevice {
	t.Helper()
	return NetDevice{
		ID:           DeviceID{seed},
		NetworkKey:   rawNode(key.NewNode().Public()),
		DiscoveryKey: discoRaw(key.NewDisco().Public()),
		Region:       1,
		Addresses:    []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41641")},
		Access:       access,
	}
}

// dialTo returns the in-memory dialer of the test server, for plain HTTP requests.
func dialTo(s *controlServer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return s.dialControl(ctx)
	}
}

// noiseClient performs the Noise handshake with the machine key and returns an
// HTTP client for the requests inside the connection.
func noiseClient(t *testing.T, s *controlServer, machine key.MachinePrivate) (*http.Client, error) {
	t.Helper()
	// The tracker is set because tailscale warns, in tests, about a nil one.
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	dialer := controlhttp.Dialer{
		Hostname:        "192.0.2.1",
		MachineKey:      machine,
		ControlKey:      s.machinePub,
		ProtocolVersion: uint16(tailcfg.CurrentCapabilityVersion),
		HTTPPort:        "80",
		HTTPSPort:       controlhttp.NoPort,
		Dialer:          dialTo(s),
		HealthTracker:   health.NewTracker(bus),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cc, err := dialer.Dial(ctx)
	if err != nil {
		return nil, err
	}
	// The Noise connection is the only connection of the transport, so the dial
	// returns it once. HTTP/2 without TLS runs over it.
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols: protocols,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return cc.Conn, nil
		},
	}
	conn, err := tr.NewClientConn(ctx, "http", controlAddress)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &http.Client{Transport: clientConnTransport{conn}}, nil
}

// clientConnTransport sends the requests of an http.Client over one connection.
type clientConnTransport struct{ conn *http.ClientConn }

// RoundTrip sends the request over the connection.
func (t clientConnTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.conn.RoundTrip(req)
}

// connect expects a new machine key, then opens a Noise connection with it.
func connect(t *testing.T, tc *testControl) (*http.Client, key.MachinePrivate) {
	t.Helper()
	machine := key.NewMachine()
	tc.srv.expect(machine.Public())
	client, err := noiseClient(t, tc.srv, machine)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return client, machine
}

// post sends a JSON request inside the Noise connection and returns the status and body.
func post(t *testing.T, client *http.Client, path string, v any) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://192.0.2.1:80"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

// streamReader reads the frames of one long-running map request.
type streamReader struct {
	t        *testing.T
	body     io.ReadCloser
	compress bool
	cancel   context.CancelFunc
}

// openStream starts a long-running map request and returns a reader of its frames.
func openStream(t *testing.T, client *http.Client, tc *testControl, compress bool) *streamReader {
	t.Helper()
	req := tailcfg.MapRequest{Version: tailcfg.CurrentCapabilityVersion, NodeKey: tc.netKey, Stream: true}
	if compress {
		req.Compress = "zstd"
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://192.0.2.1:80/machine/map", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status %d", resp.StatusCode)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return &streamReader{t: t, body: resp.Body, compress: compress, cancel: cancel}
}

// next reads one frame and returns its MapResponse and the raw JSON fields.
func (r *streamReader) next() (tailcfg.MapResponse, map[string]json.RawMessage) {
	r.t.Helper()
	var n [4]byte
	if _, err := io.ReadFull(r.body, n[:]); err != nil {
		r.t.Fatalf("read frame length: %v", err)
	}
	body := make([]byte, binary.LittleEndian.Uint32(n[:]))
	if _, err := io.ReadFull(r.body, body); err != nil {
		r.t.Fatalf("read frame body: %v", err)
	}
	if r.compress {
		var err error
		body, err = zstdframe.AppendDecode(nil, body)
		if err != nil {
			r.t.Fatalf("decompress frame: %v", err)
		}
	}
	var resp tailcfg.MapResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		r.t.Fatalf("decode frame: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		r.t.Fatal(err)
	}
	return resp, fields
}

func TestControlKeyAnswer(t *testing.T) {
	tc := newTestControl(t)
	client := &http.Client{Transport: &http.Transport{DialContext: dialTo(tc.srv)}}
	resp, err := client.Get("http://192.0.2.1:80/key")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var got tailcfg.OverTLSPublicKeyResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.PublicKey != tc.srv.machinePub {
		t.Fatal("GET /key gave another public key")
	}
	for _, req := range []struct{ method, path string }{{http.MethodPost, "/key"}, {http.MethodGet, "/machine/map"}, {http.MethodGet, "/nope"}} {
		r, err := http.NewRequest(req.method, "http://192.0.2.1:80"+req.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s: status %d, want 404", req.method, req.path, res.StatusCode)
		}
	}
}

func TestControlRefusesBeforeExpect(t *testing.T) {
	tc := newTestControl(t)
	_, err := noiseClient(t, tc.srv, key.NewMachine())
	if err == nil {
		t.Fatal("handshake succeeded before expect")
	}
}

func TestControlRefusesWrongMachineKey(t *testing.T) {
	tc := newTestControl(t)
	tc.srv.expect(key.NewMachine().Public())
	if _, err := noiseClient(t, tc.srv, key.NewMachine()); err == nil {
		t.Fatal("handshake with a wrong machine key succeeded")
	}
}

func TestControlRegisterAndRefuseOtherNodeKey(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)

	status, body := post(t, client, "/machine/register", tailcfg.RegisterRequest{Version: tailcfg.CurrentCapabilityVersion, NodeKey: tc.netKey})
	if status != http.StatusOK {
		t.Fatalf("register status %d", status)
	}
	var resp tailcfg.RegisterResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.MachineAuthorized || resp.NodeKeyExpired {
		t.Fatalf("register answer %+v: want authorised, no expiry", resp)
	}

	other := key.NewNode().Public()
	if status, _ := post(t, client, "/machine/register", tailcfg.RegisterRequest{Version: tailcfg.CurrentCapabilityVersion, NodeKey: other}); status != http.StatusForbidden {
		t.Fatalf("register of another node key: status %d, want 403", status)
	}
	if status, _ := post(t, client, "/machine/dns", tailcfg.RegisterRequest{}); status != http.StatusNotFound {
		t.Fatalf("unknown request: status %d, want 404", status)
	}
}

func TestControlRefusesBodyOverLimit(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)
	big := bytes.Repeat([]byte("a"), maxRequestBody+1)
	req, err := http.NewRequest(http.MethodPost, "http://192.0.2.1:80/machine/map", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", resp.StatusCode)
	}
}

func TestControlFirstAnswerHoldsOwnNodeDevicesAndFilter(t *testing.T) {
	for _, compress := range []bool{false, true} {
		tc := newTestControl(t)
		if err := tc.srv.update(testRelays(), nil); err != nil {
			t.Fatal(err)
		}
		client, _ := connect(t, tc)
		stream := openStream(t, client, tc, compress)
		first, fields := stream.next()

		if first.Node == nil || first.Node.Key != tc.netKey || len(first.Node.Addresses) != 1 || first.Node.Addresses[0].Addr().Is4() {
			t.Fatalf("compress=%v: own node %+v", compress, first.Node)
		}
		if !first.Node.Addresses[0].Addr().Is6() || first.Node.Addresses[0].Bits() != 128 {
			t.Fatalf("compress=%v: own address is not an IPv6 /128", compress)
		}
		if first.Node.CapMap == nil {
			t.Fatalf("compress=%v: own node has no capability map", compress)
		}
		if _, ok := first.Node.CapMap["disable-captive-portal-detection"]; !ok {
			t.Fatalf("compress=%v: captive portal detection not disabled", compress)
		}
		if first.DERPMap == nil || !first.DERPMap.OmitDefaultRegions || len(first.DERPMap.Regions) != 1 {
			t.Fatalf("compress=%v: DERP map %+v", compress, first.DERPMap)
		}
		if first.DNSConfig != nil || first.SSHPolicy != nil {
			t.Fatalf("compress=%v: DNS or SSH is configured", compress)
		}
		if rules, ok := first.PacketFilters["base"]; !ok || rules == nil || len(rules) != 0 {
			t.Fatalf("compress=%v: empty filter is not an empty list", compress)
		}
		if string(fields["Peers"]) != "[]" {
			t.Fatalf("compress=%v: Peers = %s, want an empty list", compress, fields["Peers"])
		}
		if string(fields["PacketFilters"]) == "" || !strings.Contains(string(fields["PacketFilters"]), `"base":[]`) {
			t.Fatalf("compress=%v: filter JSON %s", compress, fields["PacketFilters"])
		}
	}
}

// threeRegions returns three relay regions with IDs 7, 3 and 9, in this order.
func threeRegions() []NetRelayRegion {
	var out []NetRelayRegion
	for _, id := range []uint16{7, 3, 9} {
		r := testRelays()[0]
		r.ID = id
		r.Code = strconv.Itoa(int(id))
		out = append(out, r)
	}
	return out
}

func TestDERPMapFirstRegionIsHome(t *testing.T) {
	m := derpMap(threeRegions())
	if len(m.Regions) != 3 {
		t.Fatalf("%d regions, want 3", len(m.Regions))
	}
	for id, want := range map[tailcfg.DERPRegionID]bool{7: false, 3: true, 9: true} {
		r := m.Regions[id]
		if r == nil {
			t.Fatalf("region %d missing", id)
		}
		if r.NoMeasureNoHome != want {
			t.Fatalf("region %d: NoMeasureNoHome = %v, want %v", id, r.NoMeasureNoHome, want)
		}
	}
}

// TestDERPMapLaterRegionGivenFirst checks that a later region of the relay list does not
// become the home region when the gate leaves out the regions before it (N-48).
func TestDERPMapLaterRegionGivenFirst(t *testing.T) {
	regions := threeRegions()[1:]
	regions[0].later, regions[1].later = true, true
	m := derpMap(regions)
	for _, region := range regions {
		if !m.Regions[tailcfg.DERPRegionID(region.ID)].NoMeasureNoHome {
			t.Fatalf("region %d: NoMeasureNoHome = false, want true", region.ID)
		}
	}
}

// TestDERPMapAlwaysHasUDPCheck checks that the engine has an address for a UDP packet in each
// map, or it would close the connections to the relay gate at a change of the map. The extra
// region has no relay and a number that no region of the relay list can have.
func TestDERPMapAlwaysHasUDPCheck(t *testing.T) {
	later := threeRegions()[1:]
	later[0].later, later[1].later = true, true
	noSTUN := threeRegions()
	for _, r := range noSTUN {
		r.Relays[0].STUNPort = -1
	}
	relay := later[0].Relays[0]
	for _, tc := range []struct {
		name    string
		regions []NetRelayRegion
		host    string // the host of the extra region, or "" when there is none
		port    int
	}{
		{"the home region has STUN", threeRegions(), "", 0},
		{"the home region is left out", later, relay.Host, relay.stunPort()},
		{"no region has STUN", noSTUN, gateHost, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := derpMap(tc.regions)
			check := m.Regions[udpCheckRegion]
			if tc.host == "" {
				if check != nil {
					t.Fatalf("extra region = %+v, want none", check)
				}
				return
			}
			if check == nil || check.NoMeasureNoHome || check.CanServeDERP() || len(check.Nodes) != 1 {
				t.Fatalf("extra region = %+v, want one measured STUN-only entry", check)
			}
			if n := check.Nodes[0]; n.HostName != tc.host || n.STUNPort != tc.port || n.RegionID != udpCheckRegion {
				t.Fatalf("extra entry = %+v, want %s port %d", n, tc.host, tc.port)
			}
			if len(m.Regions) != len(tc.regions)+1 {
				t.Fatalf("%d regions, want %d", len(m.Regions), len(tc.regions)+1)
			}
		})
	}
}

func TestControlRegionOrderChangeQueuesDERPMap(t *testing.T) {
	tc := newTestControl(t)
	if err := tc.srv.update(threeRegions(), nil); err != nil {
		t.Fatal(err)
	}
	client, _ := connect(t, tc)
	stream := openStream(t, client, tc, false)
	first, _ := stream.next()
	if first.DERPMap == nil || first.DERPMap.Regions[7].NoMeasureNoHome {
		t.Fatalf("first answer: region 7 is not the home region: %+v", first.DERPMap)
	}

	// Move region 3 to the front: it becomes the home region, and region 7 gets the flag.
	moved := threeRegions()
	moved[0], moved[1] = moved[1], moved[0]
	if err := tc.srv.update(moved, nil); err != nil {
		t.Fatal(err)
	}
	change, _ := stream.next()
	if change.DERPMap == nil {
		t.Fatal("order change did not queue a new DERP map")
	}
	if change.DERPMap.Regions[3].NoMeasureNoHome || !change.DERPMap.Regions[7].NoMeasureNoHome {
		t.Fatalf("flags after the change: region 3 %v, region 7 %v",
			change.DERPMap.Regions[3].NoMeasureNoHome, change.DERPMap.Regions[7].NoMeasureNoHome)
	}
}

func TestControlFilterPerAccess(t *testing.T) {
	tc := newTestControl(t)
	member := ctlDevice(t, 0x10, AccessMember)
	joining := ctlDevice(t, 0x11, AccessJoining)
	recovery := ctlDevice(t, 0x12, AccessRecovery)
	if err := tc.srv.update(testRelays(), []NetDevice{member, joining, recovery}); err != nil {
		t.Fatal(err)
	}
	client, _ := connect(t, tc)
	stream := openStream(t, client, tc, false)
	first, _ := stream.next()

	rules := first.PacketFilters["base"]
	if len(rules) != 3 {
		t.Fatalf("%d rules, want 3", len(rules))
	}
	raw := rawNode(tc.netKey)
	ownTunnel, err := tunnelAddress(raw[:], DeviceID{0x01})
	if err != nil {
		t.Fatal(err)
	}
	devices := []NetDevice{member, joining, recovery}
	wantPort := []uint16{SessionPort, JoinPort, SessionPort}
	for i, d := range devices {
		addr, err := d.TunnelAddress()
		if err != nil {
			t.Fatal(err)
		}
		rule := rules[i]
		if len(rule.SrcIPs) != 1 || rule.SrcIPs[0] != netip.PrefixFrom(addr, 128).String() {
			t.Fatalf("rule %d source %v, want the tunnel address of the device", i, rule.SrcIPs)
		}
		if len(rule.DstPorts) != 1 || rule.DstPorts[0].IP != netip.PrefixFrom(ownTunnel, 128).String() {
			t.Fatalf("rule %d destination %+v, want the own tunnel address", i, rule.DstPorts)
		}
		port := rule.DstPorts[0].Ports
		if port.First != wantPort[i] || port.Last != wantPort[i] {
			t.Fatalf("rule %d port %d-%d, want %d", i, port.First, port.Last, wantPort[i])
		}
		if len(rule.IPProto) != 1 || rule.IPProto[0] != 6 {
			t.Fatalf("rule %d protocol %v, want TCP", i, rule.IPProto)
		}
	}
}

func TestControlStreamChanges(t *testing.T) {
	tc := newTestControl(t)
	d1 := ctlDevice(t, 0x10, AccessMember)
	d2 := ctlDevice(t, 0x11, AccessMember)
	if err := tc.srv.update(testRelays(), []NetDevice{d1, d2}); err != nil {
		t.Fatal(err)
	}
	client, _ := connect(t, tc)
	stream := openStream(t, client, tc, true)
	first, _ := stream.next()
	if len(first.Peers) != 2 {
		t.Fatalf("first answer has %d peers, want 2", len(first.Peers))
	}
	for _, p := range first.Peers {
		if len(p.AllowedIPs) != 1 || p.AllowedIPs[0].Bits() != 128 {
			t.Fatalf("peer %d allows %v, want only its /128", p.ID, p.AllowedIPs)
		}
	}
	firstID := first.Peers[0].ID

	// Change d1, remove d2, add d3.
	d1.Addresses = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.8:41641")}
	d3 := ctlDevice(t, 0x12, AccessMember)
	if err := tc.srv.update(testRelays(), []NetDevice{d1, d3}); err != nil {
		t.Fatal(err)
	}
	change, _ := stream.next()
	if len(change.PeersChanged) != 2 {
		t.Fatalf("changed %d peers, want 2 (the changed and the new device)", len(change.PeersChanged))
	}
	if len(change.PeersRemoved) != 1 {
		t.Fatalf("removed %v, want one node", change.PeersRemoved)
	}
	if change.PeersRemoved[0] == firstID {
		t.Fatal("removed the node of the wrong device")
	}

	// Remove the last device: the filter becomes empty and the peers are removed.
	if err := tc.srv.update(testRelays(), nil); err != nil {
		t.Fatal(err)
	}
	last, fields := stream.next()
	if len(last.PeersRemoved) != 2 {
		t.Fatalf("removed %v, want two nodes", last.PeersRemoved)
	}
	if rules, ok := last.PacketFilters["base"]; !ok || rules == nil || len(rules) != 0 {
		t.Fatalf("filter after the last device is not an empty list: %v", last.PacketFilters)
	}
	if !strings.Contains(string(fields["PacketFilters"]), `"base":[]`) {
		t.Fatalf("filter JSON %s", fields["PacketFilters"])
	}
}

func TestControlUpdateRefusesBadDevices(t *testing.T) {
	tc := newTestControl(t)
	own := ctlDevice(t, 0x10, AccessMember)
	own.NetworkKey = rawNode(tc.netKey)
	base := ctlDevice(t, 0x13, AccessMember)
	dupKey := ctlDevice(t, 0x11, AccessMember)
	dupKey.NetworkKey = base.NetworkKey
	dupID := ctlDevice(t, 0x13, AccessMember)
	cases := map[string][]NetDevice{
		"own network key": {own},
		"duplicate key":   {base, dupKey},
		"duplicate ID":    {base, dupID},
		"zero device ID":  {{NetworkKey: rawNode(key.NewNode().Public())}},
	}
	for name, devices := range cases {
		err := tc.srv.update(testRelays(), devices)
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
			t.Fatalf("%s: error %v, want CodeInvalidArgument", name, err)
		}
	}
}

func TestControlKeepAlive(t *testing.T) {
	tc := newTestControl(t)
	if err := tc.srv.update(testRelays(), nil); err != nil {
		t.Fatal(err)
	}
	client, _ := connect(t, tc)
	stream := openStream(t, client, tc, false)
	stream.next()
	for i := 0; i < 2; i++ {
		waitFor(t, "the keep-alive timer", func() bool { return tc.clock.pending() > 0 })
		tc.clock.fire()
		keep, _ := stream.next()
		if !keep.KeepAlive {
			t.Fatalf("frame %d is not a keep-alive", i)
		}
	}
}

func TestControlSingleUpdateReportsLocal(t *testing.T) {
	tc := newTestControl(t)
	disco := key.NewDisco().Public()
	req := tailcfg.MapRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   tc.netKey,
		DiscoKey:  disco,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.9:41641")},
		Hostinfo:  &tailcfg.Hostinfo{NetInfo: &tailcfg.NetInfo{PreferredDERP: 7}},
	}
	client, _ := connect(t, tc)
	status, body := post(t, client, "/machine/map", req)
	if status != http.StatusOK || string(body) != "{}" {
		t.Fatalf("single update: status %d body %q, want 200 and an empty answer", status, body)
	}
	local := <-tc.locals
	if local.DiscoveryKey != discoRaw(disco) || local.Region != 7 || len(local.Addresses) != 1 {
		t.Fatalf("local values %+v", local)
	}
	// The same values again are not reported a second time.
	post(t, client, "/machine/map", req)
	select {
	case again := <-tc.locals:
		t.Fatalf("unchanged local values reported again: %+v", again)
	default:
	}
}

func TestControlGuardLogsMethodAndPathOnly(t *testing.T) {
	tc := newTestControl(t)
	h := tc.srv.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodPost, "/machine/map?queryMarker=1", strings.NewReader("bodyMarker"))
	h.ServeHTTP(httptest.NewRecorder(), req)
	logs := tc.logs.String()
	if !strings.Contains(logs, "POST") || !strings.Contains(logs, "/machine/map") {
		t.Fatalf("log lacks method and path: %s", logs)
	}
	if strings.Contains(logs, "queryMarker") || strings.Contains(logs, "bodyMarker") {
		t.Fatalf("log holds the query or the body: %s", logs)
	}
}

func TestControlGuardRecoversPanic(t *testing.T) {
	tc := newTestControl(t)
	h := tc.srv.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("panicMarker")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/machine/map", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	logs := tc.logs.String()
	if !strings.Contains(logs, "panicked") {
		t.Fatalf("panic not logged: %s", logs)
	}
	if strings.Contains(logs, "panicMarker") {
		t.Fatalf("log holds the value of the panic: %s", logs)
	}
}

func TestControlConnectionLimit(t *testing.T) {
	tc := newTestControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodeEnds := []net.Conn{}
	for i := 0; i < maxConnections; i++ {
		c, err := tc.srv.dialControl(ctx)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		nodeEnds = append(nodeEnds, c)
	}
	_, err := tc.srv.dialControl(ctx)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("connection %d: error %v, want refusal", maxConnections+1, err)
	}
	for _, c := range nodeEnds {
		_ = c.Close()
	}
}

func TestControlClosedRefusesAndIsIdempotent(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)
	stream := openStream(t, client, tc, false)
	stream.next()

	if err := tc.srv.close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := tc.srv.close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := tc.srv.dialControl(context.Background()); err == nil {
		t.Fatal("a closed server accepted a connection")
	}
}

// TestControlStreamReportsLocal checks that a long-running map request reports
// the local values too, not only a single update. The report happens before the
// first frame, so the value is ready when the response headers arrive.
func TestControlStreamReportsLocal(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)
	openStream(t, client, tc, false)
	select {
	case <-tc.locals:
	default:
		t.Fatal("a long-running map request did not report its local values")
	}
}

// TestControlNewStreamEndsOld checks that a new stream replaces the old one, and
// that the old answer ends.
func TestControlNewStreamEndsOld(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)
	old := openStream(t, client, tc, false)
	old.next()
	openStream(t, client, tc, false)

	var b [1]byte
	if _, err := old.body.Read(b[:]); err == nil {
		t.Fatal("the old stream still delivers data after a new stream started")
	}
}

// TestControlCloseLeavesNoGoroutine checks that close ends every goroutine of
// control.go. It polls with a deadline, because the goroutines end asynchronously.
func TestControlCloseLeavesNoGoroutine(t *testing.T) {
	tc := newTestControl(t)
	client, _ := connect(t, tc)
	openStream(t, client, tc, false)
	if err := tc.srv.close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	waitFor(t, "the goroutines of control.go to end", func() bool {
		return !controlGoroutineRunning()
	})
}

// controlGoroutineRunning reports whether a goroutine has a frame in control.go.
// The frames of this test file do not match, because the file name differs.
func controlGoroutineRunning() bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Contains(string(buf[:n]), "peer/control.go")
}

// TestDERPMapGateEntries checks the DERP map of each kind of entry: a plain relay keeps
// its name, a STUN-only entry is marked, and a gated entry is on 127.0.0.1 with no IPv6
// address and no STUN port (N-49).
func TestDERPMapGateEntries(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.10")
	regions := []NetRelayRegion{{ID: 7, Code: "R7", Relays: []NetRelay{
		{Host: "relay.test", IPv4: v4, IPv6: netip.MustParseAddr("2001:db8::10"), DERPPort: 443, STUNPort: 3478},
		{Host: "relay.test", IPv4: v4, STUNPort: 3478, stunOnly: true},
		{Host: "relay.test", IPv4: gateAddr, DERPPort: 40000, STUNPort: -1, gated: true},
	}}}
	nodes := derpMap(regions).Regions[7].Nodes
	if len(nodes) != 3 {
		t.Fatalf("nodes = %d, want 3", len(nodes))
	}
	if n := nodes[0]; n.Name != "7relay.test" || n.STUNOnly || n.IPv6 != "2001:db8::10" || n.STUNPort != 3478 {
		t.Errorf("plain node = %+v", n)
	}
	if n := nodes[1]; n.Name != "7relay.test-stun-1" || !n.STUNOnly || n.STUNPort != 3478 {
		t.Errorf("STUN-only node = %+v", n)
	}
	if n := nodes[2]; n.Name != "7relay.test-gate" || n.STUNOnly || n.IPv4 != "127.0.0.1" || n.IPv6 != "none" ||
		n.STUNPort != -1 || n.DERPPort != 40000 {
		t.Errorf("gated node = %+v", n)
	}
}

func TestNewControlServerRefusesBadConfig(t *testing.T) {
	tc := newTestControl(t)
	good := tc.srv.cfg
	cases := map[string]func(c *controlConfig){
		"zero keep-alive": func(c *controlConfig) { c.keepAlive = 0 },
		"address of another device": func(c *controlConfig) {
			c.address = netip.MustParseAddr("fd7a:115c:a1e0::1")
		},
	}
	for name, change := range cases {
		cfg := good
		change(&cfg)
		_, err := newControlServer(cfg)
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
			t.Fatalf("%s: error %v, want CodeInvalidArgument", name, err)
		}
	}
}
