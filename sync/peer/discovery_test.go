package peer

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// serveTable stands for the other devices of the tests. A dial to an address reaches the function that
// serves it; an address without one refuses the connection.
type serveTable struct {
	mu    sync.Mutex
	serve map[string]func(net.Conn)
}

func newServeTable() *serveTable {
	return &serveTable{serve: map[string]func(net.Conn){}}
}

func (s *serveTable) set(addr string, fn func(net.Conn)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serve[addr] = fn
}

func (s *serveTable) unset(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.serve, addr)
}

// dial matches the signature of netPolicy.dialer. It connects over net.Pipe, which uses no socket.
func (s *serveTable) dial(_ context.Context, _, address string) (net.Conn, error) {
	s.mu.Lock()
	fn, ok := s.serve[address]
	s.mu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	client, server := net.Pipe()
	go fn(server)
	return client, nil
}

// policyWith returns a policy that dials through the table.
func policyWith(serve *serveTable) *netPolicy {
	p := newNetPolicy()
	p.dialer = serve.dial
	return p
}

// simOpen opens the local network of a simulated host.
func simOpen(h *simHost) openLocalNetwork {
	return func(heard func(sighting)) (localNetwork, error) {
		return startMDNS(h.open(), systemClock{}, nil, heard), nil
	}
}

// startDiscovery starts a discovery on a simulated host with the default settings.
func startDiscovery(t *testing.T, ctx context.Context, id *Identity, port uint16, h *simHost, p *netPolicy, older ...uint32) *Discovery {
	t.Helper()
	d, err := newDiscovery(ctx, DiscoveryConfig{
		Identity:        id,
		OlderKeyNumbers: older,
		Port:            port,
		Settings:        DefaultSettings(),
		Clock:           systemClock{},
	}, p, simOpen(h))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// acceptResult is what the serving side of a test got from Accept.
type acceptResult struct {
	sess *Session
	err  error
}

// fixture is two devices of one group on a simulated link: A at 10.0.0.1 with port 40001, B at 10.0.0.2 with
// port 40002. Each lists the other as a member, and B serves sessions at its address.
type fixture struct {
	ctx          context.Context
	net          *simNet
	hostA, hostB *simHost
	idA, idB     *Identity
	serve        *serveTable
	a, b         *Discovery
	accepted     chan acceptResult
}

func newFixture(t *testing.T, ctx context.Context) *fixture {
	t.Helper()
	part := testSessionPart()
	f := &fixture{ctx: ctx, net: newSimNet(), serve: newServeTable(), accepted: make(chan acceptResult, 8)}
	f.hostA = f.net.host("10.0.0.1")
	f.hostB = f.net.host("10.0.0.2")
	f.idA = identityWithKey(t, 1, part)
	f.idB = identityWithKey(t, 1, part)
	f.a = startDiscovery(t, ctx, f.idA, 40001, f.hostA, policyWith(f.serve))
	f.b = startDiscovery(t, ctx, f.idB, 40002, f.hostB, policyWith(f.serve))
	if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
		t.Fatal(err)
	}
	if err := f.b.SetDevices([]DeviceID{f.idA.DeviceID()}); err != nil {
		t.Fatal(err)
	}
	f.serveAt("10.0.0.2:40002")
	return f
}

// serveAt makes an address serve sessions as device B, and reports each result on the accepted channel.
func (f *fixture) serveAt(addr string) {
	f.serve.set(addr, func(conn net.Conn) {
		sess, err := Accept(f.ctx, conn, f.idB, []DeviceID{f.idA.DeviceID()})
		f.accepted <- acceptResult{sess: sess, err: err}
	})
}

// close stops both discoveries.
func (f *fixture) close() {
	_ = f.a.Close()
	_ = f.b.Close()
}

// waitView advances the simulated clock until the view satisfies want, and fails after limit.
func waitView(t *testing.T, d *Discovery, limit time.Duration, want func(LocalView) bool) LocalView {
	t.Helper()
	start := time.Now()
	for {
		synctest.Wait()
		v, _ := d.View()
		if want(v) {
			return v
		}
		if time.Since(start) > limit {
			t.Fatalf("view not reached within %v; state %v, %d devices", limit, v.State, len(v.Devices))
		}
		advance(100 * time.Millisecond)
	}
}

// listed reports whether the view lists the device.
func listed(v LocalView, id DeviceID) bool {
	for _, dev := range v.Devices {
		if dev.ID == id {
			return true
		}
	}
	return false
}

// newTestAnnouncement makes an announcement with fixed random values, from a session part and a device.
func newTestAnnouncement(t *testing.T, part []byte, id DeviceID, port uint16, seed byte) announcement {
	t.Helper()
	a, err := newDeviceAnnouncement(part, id, port, bytes.NewReader(pattern(seed, 64)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// packetOf encodes an announcement with one IPv4 address.
func packetOf(t *testing.T, a announcement, addr string) []byte {
	t.Helper()
	b, err := encodeAnnouncement(a, []netip.Addr{mustAddr(addr)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// txtStrings returns every TXT string of a packet, in order.
func txtStrings(t *testing.T, packet []byte) []string {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(packet); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	var out []string
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Type != dnsmessage.TypeTXT {
			if err := p.SkipAnswer(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		r, err := p.TXTResource()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r.TXT...)
	}
	return out
}

// fakeLocal is a localNetwork that tests script: a publish error, an echo, and an open error.
type fakeLocal struct {
	mu         sync.Mutex
	publishErr error
	openErr    error
	echo       bool
	heard      func(sighting)
	opened     bool
	closed     bool
}

func (f *fakeLocal) open(heard func(sighting)) (localNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return nil, f.openErr
	}
	f.opened = true
	f.heard = heard
	return f, nil
}

func (f *fakeLocal) set(fn func(*fakeLocal)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// publish returns the scripted error. With echo, the own announcement comes back on the link.
func (f *fakeLocal) publish(a announcement) error {
	f.mu.Lock()
	err, echo, heard := f.publishErr, f.echo, f.heard
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if echo {
		heard(sighting{announcement: a, address: netip.MustParseAddrPort("10.0.0.1:40001")})
	}
	return nil
}

func (f *fakeLocal) addresses() ([]netip.Addr, error) {
	return []netip.Addr{mustAddr("10.0.0.1")}, nil
}

func (f *fakeLocal) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// lockedBuffer collects the log output of a discovery.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDiscoveryFindsAndOpensSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		v := waitView(t, f.a, time.Minute, func(v LocalView) bool {
			return v.State == LocalSearching && len(v.Devices) == 1
		})
		dev := v.Devices[0]
		if dev.ID != f.idB.DeviceID() || dev.KeyNumber != 1 {
			t.Fatalf("device %v key %d, want B with key 1", dev.ID, dev.KeyNumber)
		}
		if len(dev.Addresses) != 1 || dev.Addresses[0] != netip.MustParseAddrPort("10.0.0.2:40002") {
			t.Fatalf("addresses %v, want 10.0.0.2:40002", dev.Addresses)
		}
		sess, err := f.a.Open(t.Context(), f.idB.DeviceID())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		res := <-f.accepted
		if res.err != nil {
			t.Fatal(res.err)
		}
		defer func() { _ = res.sess.Close() }()
		if sess.Peer() != f.idB.DeviceID() || res.sess.Peer() != f.idA.DeviceID() {
			t.Fatal("the sessions do not name each other")
		}
	})
}

func TestDiscoveryViewIsCopy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		v := waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		v.Devices[0].Addresses[0] = netip.MustParseAddrPort("192.0.2.1:1")
		v.Devices = nil
		again, _ := f.a.View()
		if len(again.Devices) != 1 || again.Devices[0].Addresses[0] != netip.MustParseAddrPort("10.0.0.2:40002") {
			t.Fatal("a change of the returned view reached the discovery")
		}
	})
}

func TestDiscoveryIgnoresOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		part := testSessionPart()
		n := newSimNet()
		hostA := n.host("10.0.0.1")
		hostB := n.host("10.0.0.2")
		hostC := n.host("10.0.0.3") // same group, not a member of A
		hostD := n.host("10.0.0.4") // a member of A, but another group
		idA := identityWithKey(t, 1, part)
		idB := identityWithKey(t, 1, part)
		idC := identityWithKey(t, 1, part)
		idD := identityWithKey(t, 1, pattern(0x77, sessionPartLength))
		a := startDiscovery(t, ctx, idA, 40001, hostA, newNetPolicy())
		defer func() { _ = a.Close() }()
		for _, x := range []struct {
			id *Identity
			h  *simHost
			p  uint16
		}{{idB, hostB, 40002}, {idC, hostC, 40003}, {idD, hostD, 40004}} {
			d := startDiscovery(t, ctx, x.id, x.p, x.h, newNetPolicy())
			defer func() { _ = d.Close() }()
			if err := d.SetDevices([]DeviceID{idA.DeviceID()}); err != nil {
				t.Fatal(err)
			}
		}
		if err := a.SetDevices([]DeviceID{idB.DeviceID(), idD.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		waitView(t, a, time.Minute, func(v LocalView) bool { return listed(v, idB.DeviceID()) })
		advance(30 * time.Second)
		synctest.Wait()
		v, _ := a.View()
		if len(v.Devices) != 1 || listed(v, idC.DeviceID()) || listed(v, idD.DeviceID()) {
			t.Fatalf("view lists %d devices, want only the member B", len(v.Devices))
		}
	})
}

func TestAnnouncementHoldsOnlySpecFields(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		allowed := map[string]bool{"v": true, "k": true, "s": true, "t": true}
		seen := 0
		for _, packet := range f.net.captured() {
			for _, s := range txtStrings(t, packet) {
				key, _, _ := strings.Cut(s, "=")
				if !allowed[key] {
					t.Fatalf("TXT key %q is not one of v, k, s, t", key)
				}
				seen++
			}
		}
		if seen == 0 {
			t.Fatal("no announcement was sent")
		}
	})
}

func TestDiscoveryStates(t *testing.T) {
	permission := &Error{Code: CodeLocalPermission, Err: errors.New("denied")}
	t.Run("permission refused at open, then granted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fake := &fakeLocal{openErr: permission, echo: true}
			d, err := newDiscovery(t.Context(), DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}, newNetPolicy(), fake.open)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			v := waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalNoPermission })
			if codeOf(v.Err) != CodeLocalPermission {
				t.Fatalf("error code %v, want %v", codeOf(v.Err), CodeLocalPermission)
			}
			fake.set(func(f *fakeLocal) { f.openErr = nil })
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
		})
	})
	t.Run("permission refused at publish", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fake := &fakeLocal{publishErr: permission, echo: true}
			d, err := newDiscovery(t.Context(), DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}, newNetPolicy(), fake.open)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalNoPermission })
			fake.set(func(f *fakeLocal) { f.publishErr = nil })
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
		})
	})
	t.Run("no own announcement comes back", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fake := &fakeLocal{}
			d, err := newDiscovery(t.Context(), DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}, newNetPolicy(), fake.open)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			v := waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalBlocked })
			if codeOf(v.Err) != CodeMulticastBlocked {
				t.Fatalf("error code %v, want %v", codeOf(v.Err), CodeMulticastBlocked)
			}
			// The announcement comes back once the link carries it: the state recovers.
			fake.set(func(f *fakeLocal) { f.echo = true })
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
		})
	})
	t.Run("the link blocks multicast", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newSimNet()
			h := n.host("10.0.0.1")
			h.block(errors.New("multicast is not allowed"))
			d := startDiscovery(t, t.Context(), identityWithKey(t, 1, testSessionPart()), 40001, h, newNetPolicy())
			defer func() { _ = d.Close() }()
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalBlocked })
		})
	})
	t.Run("own announcement is not a device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fake := &fakeLocal{echo: true}
			id := identityWithKey(t, 1, testSessionPart())
			d, err := newDiscovery(t.Context(), DiscoveryConfig{Identity: id, Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}, newNetPolicy(), fake.open)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if err := d.SetDevices([]DeviceID{id.DeviceID()}); err != nil {
				t.Fatal(err)
			}
			v := waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
			if len(v.Devices) != 0 {
				t.Fatalf("%d devices listed; the own announcement must not be one", len(v.Devices))
			}
		})
	})
}

func TestLocalNetworkIsReplaceable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fake := &fakeLocal{echo: true}
		d, err := newDiscovery(t.Context(), DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}, newNetPolicy(), fake.open)
		if err != nil {
			t.Fatal(err)
		}
		waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if !fake.opened || !fake.closed {
			t.Fatal("the replacement network was not opened and closed by discovery")
		}
	})
}

func TestDiscoveryRemovesDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		if err := f.a.SetDevices(nil); err != nil {
			t.Fatal(err)
		}
		v, _ := f.a.View()
		if len(v.Devices) != 0 {
			t.Fatalf("%d devices after removal, want 0", len(v.Devices))
		}
	})
}

func TestDiscoveryFindsOlderKeyNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		part1 := testSessionPart()
		part2 := pattern(0x31, sessionPartLength)
		n := newSimNet()
		hostA := n.host("10.0.0.1")
		hostB := n.host("10.0.0.2")
		// A is at key 2 and keeps the session part of key 1, so it verifies B's announcement with key 1.
		idA := identityWithKey(t, 2, part2)
		if err := idA.StoreSessionPart(ctx, 1, part1); err != nil {
			t.Fatal(err)
		}
		idB := identityWithKey(t, 1, part1)
		a := startDiscovery(t, ctx, idA, 40001, hostA, newNetPolicy(), 1)
		defer func() { _ = a.Close() }()
		b := startDiscovery(t, ctx, idB, 40002, hostB, newNetPolicy())
		defer func() { _ = b.Close() }()
		if err := a.SetDevices([]DeviceID{idB.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		if err := b.SetDevices([]DeviceID{idA.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		v := waitView(t, a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		if v.Devices[0].KeyNumber != 1 {
			t.Fatalf("key number %d, want 1", v.Devices[0].KeyNumber)
		}
	})
}

func TestDiscoveryAfterAddressChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		// B moves to another address of the same network. A learns the new address from its announcement.
		f.hostB.setAddr("10.0.0.9")
		f.serveAt("10.0.0.9:40002")
		// The original address stays listed first until it expires; the new one follows.
		waitView(t, f.a, 30*time.Second, func(v LocalView) bool {
			return len(v.Devices) == 1 && slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.9:40002")
		})
		sess, err := f.a.Open(t.Context(), f.idB.DeviceID())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		res := <-f.accepted
		if res.err != nil {
			t.Fatal(res.err)
		}
		defer func() { _ = res.sess.Close() }()
	})
}

// slicesContainsAddr reports whether the list has the address text.
func slicesContainsAddr(list []netip.AddrPort, text string) bool {
	for _, ap := range list {
		if ap.String() == text {
			return true
		}
	}
	return false
}

func TestFalseAnnouncement(t *testing.T) {
	t.Run("wrong tag", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			n := newSimNet()
			hostA := n.host("10.0.0.1")
			idA := identityWithKey(t, 1, testSessionPart())
			idB := identityWithKey(t, 1, testSessionPart())
			a := startDiscovery(t, ctx, idA, 40001, hostA, newNetPolicy())
			defer func() { _ = a.Close() }()
			if err := a.SetDevices([]DeviceID{idB.DeviceID()}); err != nil {
				t.Fatal(err)
			}
			// The tag is made with another session part, so no member's part verifies it.
			bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), idB.DeviceID(), 40002, 0x10)
			n.inject(netip.MustParseAddrPort("10.0.0.2:5353"), packetOf(t, bogus, "10.0.0.2"))
			advance(time.Second)
			synctest.Wait()
			v, _ := a.View()
			if len(v.Devices) != 0 {
				t.Fatal("an announcement with a wrong tag was listed")
			}
		})
	})
	t.Run("invitation kind", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			n := newSimNet()
			hostA := n.host("10.0.0.1")
			idA := identityWithKey(t, 1, testSessionPart())
			idB := identityWithKey(t, 1, testSessionPart())
			a := startDiscovery(t, ctx, idA, 40001, hostA, newNetPolicy())
			defer func() { _ = a.Close() }()
			if err := a.SetDevices([]DeviceID{idB.DeviceID()}); err != nil {
				t.Fatal(err)
			}
			good := newTestAnnouncement(t, testSessionPart(), idB.DeviceID(), 40002, 0x20)
			good.kind = kindInvitation
			n.inject(netip.MustParseAddrPort("10.0.0.2:5353"), packetOf(t, good, "10.0.0.2"))
			advance(time.Second)
			synctest.Wait()
			v, _ := a.View()
			if len(v.Devices) != 0 {
				t.Fatal("an invitation was listed as a device")
			}
		})
	})
	t.Run("flood", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			attacker := netip.MustParseAddrPort("10.0.0.7:5353")
			for i := range 200 {
				bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), f.idB.DeviceID(), 40002, byte(i))
				f.net.inject(attacker, packetOf(t, bogus, "10.0.0.7"))
			}
			// The flood comes from one source. The real device, which sends from another, is still listed.
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
		})
	})
}

func TestDiscoveryBadConfiguration(t *testing.T) {
	part := testSessionPart()
	valid := func(t *testing.T) DiscoveryConfig {
		return DiscoveryConfig{Identity: identityWithKey(t, 2, part), Port: 40001, Settings: DefaultSettings()}
	}
	tests := []struct {
		name   string
		change func(*DiscoveryConfig)
	}{
		{"no identity", func(c *DiscoveryConfig) { c.Identity = nil }},
		{"no group key", func(c *DiscoveryConfig) { c.Identity = &Identity{store: newMemoryStore()} }},
		{"port 0", func(c *DiscoveryConfig) { c.Port = 0 }},
		{"announce interval 0", func(c *DiscoveryConfig) { c.Settings.AnnounceInterval = 0 }},
		{"older key 0", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{0} }},
		{"older key equal to own", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{2} }},
		{"older key above own", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{3} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := valid(t)
				tt.change(&cfg)
				p := newNetPolicy()
				opened := false
				_, err := newDiscovery(t.Context(), cfg, p, func(func(sighting)) (localNetwork, error) {
					opened = true
					return nil, errors.New("not expected")
				})
				if codeOf(err) != CodeInvalidArgument {
					t.Fatalf("error %v, want code %v", err, CodeInvalidArgument)
				}
				synctest.Wait()
				if opened {
					t.Fatal("the local network was opened with a bad configuration")
				}
			})
		})
	}
	t.Run("no group key error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := DiscoveryConfig{Identity: &Identity{store: newMemoryStore()}, Port: 40001, Settings: DefaultSettings()}
			_, err := newDiscovery(t.Context(), cfg, newNetPolicy(), (&fakeLocal{}).open)
			if !errors.Is(err, errNoGroupKey) {
				t.Fatalf("error %v, want errNoGroupKey", err)
			}
		})
	})
}

func TestDiscoveryClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		if err := f.a.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.a.Close(); err != nil {
			t.Fatal("second Close:", err)
		}
		v, _ := f.a.View()
		if v.State != LocalStopped || len(v.Devices) != 0 {
			t.Fatalf("after Close: state %v, %d devices", v.State, len(v.Devices))
		}
		if codeOf(f.a.SetDevices(nil)) != CodeNodeStopped {
			t.Fatal("SetDevices after Close did not give CodeNodeStopped")
		}
		if _, err := f.a.Open(t.Context(), f.idB.DeviceID()); codeOf(err) != CodeNodeStopped {
			t.Fatalf("Open after Close: %v", err)
		}
		if _, err := f.a.OpenAddress(t.Context(), f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.2:40002")); codeOf(err) != CodeNodeStopped {
			t.Fatalf("OpenAddress after Close: %v", err)
		}
	})
}

func TestDiscoveryStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		n := newSimNet()
		h := n.host("10.0.0.1")
		d := startDiscovery(t, ctx, identityWithKey(t, 1, testSessionPart()), 40001, h, newNetPolicy())
		synctest.Wait()
		cancel()
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		v, _ := d.View()
		if v.State != LocalStopped {
			t.Fatalf("state %v after the context ended, want stopped", v.State)
		}
	})
}

func TestDialFailure(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	tests := []struct {
		name string
		goos string
		err  error
		want Code
	}{
		{"refused connection", "linux", refused, CodeDestinationRefused},
		{"other error", "linux", errors.New("reset"), CodeConnectionFailed},
		{"permission refused on macOS", "darwin", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}, CodeLocalPermission},
		{"coded error keeps its code", "linux", &Error{Code: CodeWrongDeviceKey, Err: errors.New("key")}, CodeWrongDeviceKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := codeOf(dialFailure(tt.goos, tt.err)); got != tt.want {
				t.Fatalf("code %v, want %v", got, tt.want)
			}
		})
	}
	t.Run("no address", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newSimNet()
			h := n.host("10.0.0.1")
			d := startDiscovery(t, t.Context(), identityWithKey(t, 1, testSessionPart()), 40001, h, newNetPolicy())
			defer func() { _ = d.Close() }()
			if _, err := d.Open(t.Context(), DeviceID{1}); codeOf(err) != CodeDeviceNotFound {
				t.Fatalf("Open without an address: %v", err)
			}
		})
	})
	t.Run("refused by the device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
			f.serve.unset("10.0.0.2:40002")
			_, err := f.a.Open(t.Context(), f.idB.DeviceID())
			if codeOf(err) != CodeDestinationRefused {
				t.Fatalf("Open to a refusing address: %v", err)
			}
		})
	})
	t.Run("typed address with a bad port", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newSimNet()
			h := n.host("10.0.0.1")
			d := startDiscovery(t, t.Context(), identityWithKey(t, 1, testSessionPart()), 40001, h, newNetPolicy())
			defer func() { _ = d.Close() }()
			_, err := d.OpenAddress(t.Context(), DeviceID{1}, netip.MustParseAddrPort("10.0.0.2:0"))
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("OpenAddress with port 0: %v", err)
			}
		})
	})
}

func TestDiscoveryLogsNoSecrets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf lockedBuffer
		f := newFixture(t, t.Context())
		defer f.close()
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		// The fixture logs nothing; a second discovery with the logger shows what discovery writes.
		d, err := newDiscovery(t.Context(), DiscoveryConfig{
			Identity: f.idA, Port: 40001, Logger: logger, Settings: DefaultSettings(), Clock: systemClock{},
		}, newNetPolicy(), simOpen(f.net.host("10.0.0.5")))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		secrets := []string{
			f.idA.DeviceID().String(),
			f.idB.DeviceID().String(),
			hex.EncodeToString(testSessionPart()),
		}
		for _, packet := range f.net.captured() {
			for _, s := range txtStrings(t, packet) {
				if _, value, ok := strings.Cut(s, "="); ok && len(value) >= 16 {
					secrets = append(secrets, value)
				}
			}
		}
		out := buf.String()
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Fatalf("the log holds a secret value: %q", secret[:8])
			}
		}
		if !strings.Contains(out, "state") {
			t.Fatalf("no state was logged: %s", out)
		}
	})
}
