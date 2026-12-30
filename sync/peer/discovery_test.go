package peer

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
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

// sentPacket is what a captured packet holds: the names of its records, the port of its SRV record, and its TXT strings.
type sentPacket struct {
	names []string
	port  uint16
	txt   []string
}

// parseSent reads the answers of a packet.
func parseSent(t *testing.T, packet []byte) sentPacket {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(packet); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	var out sentPacket
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		out.names = append(out.names, h.Name.String())
		switch h.Type {
		case dnsmessage.TypeSRV:
			r, err := p.SRVResource()
			if err != nil {
				t.Fatal(err)
			}
			out.port = r.Port
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err != nil {
				t.Fatal(err)
			}
			out.txt = append(out.txt, r.TXT...)
		default:
			if err := p.SkipAnswer(); err != nil {
				t.Fatal(err)
			}
		}
	}
	return out
}

// lowerHex reports whether s is lowercase hexadecimal text of n bytes.
func lowerHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && s == strings.ToLower(s)
}

// checkSent holds a captured announcement to Table 9 (N-36, N-37): the names, and the TXT keys v, k, s and t
// in this order with their forms. It returns the instance name. A packet without answers is a query, which
// carries no announcement, and gives "".
func checkSent(t *testing.T, p sentPacket) string {
	t.Helper()
	if len(p.names) == 0 {
		return ""
	}
	instance := ""
	for _, name := range p.names {
		if name == "_krypton-peer._tcp.local." {
			continue
		}
		label, rest, _ := strings.Cut(name, ".")
		if !strings.HasPrefix(label, "k-") || !lowerHex(label[2:], instanceRandomLength) ||
			(rest != "local." && rest != "_krypton-peer._tcp.local.") {
			t.Fatalf("record name %q is not one of Table 9", name)
		}
		if instance != "" && instance != label {
			t.Fatalf("one announcement names two instances, %q and %q", instance, label)
		}
		instance = label
	}
	if instance == "" {
		t.Fatal("announcement has no instance name")
	}
	if p.port == 0 {
		t.Fatal("SRV record has port 0")
	}
	keys := []string{"v", "k", "s", "t"}
	if len(p.txt) != len(keys) {
		t.Fatalf("%d TXT strings, want the %d of Table 9: %q", len(p.txt), len(keys), p.txt)
	}
	for i, s := range p.txt {
		key, value, _ := strings.Cut(s, "=")
		if key != keys[i] {
			t.Fatalf("TXT key %q at place %d, want %q", key, i, keys[i])
		}
		switch key {
		case "v":
			if value != announcementVersion {
				t.Fatalf("TXT v is %q, want %q", value, announcementVersion)
			}
		case "k":
			if value != kindDevice {
				t.Fatalf("TXT k is %q, want %q for a device", value, kindDevice)
			}
		case "s":
			if !lowerHex(value, localSaltLength) {
				t.Fatal("TXT s is not 16 bytes of lowercase hex")
			}
		case "t":
			if !lowerHex(value, localTagLength) {
				t.Fatal("TXT t is not 16 bytes of lowercase hex")
			}
		}
	}
	return instance
}

// instancesSent checks every captured packet with checkSent and returns the set of instance names of the
// announcements; queries are left out.
func instancesSent(t *testing.T, packets [][]byte) map[string]bool {
	t.Helper()
	set := map[string]bool{}
	for _, packet := range packets {
		if name := checkSent(t, parseSent(t, packet)); name != "" {
			set[name] = true
		}
	}
	return set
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

// freshDiscovery starts a discovery with its own identity on a simulated host, with no devices.
func freshDiscovery(t *testing.T, ctx context.Context, h *simHost) *Discovery {
	t.Helper()
	return startDiscovery(t, ctx, identityWithKey(t, 1, testSessionPart()), 40001, h, newNetPolicy())
}

func TestDiscoveryFindsAndOpensSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		v := waitView(t, f.a, 10*time.Second, func(v LocalView) bool {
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
		v := waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return len(v.Devices) == 1 })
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

// TestAnnouncementHoldsOnlySpecFields holds every captured packet to Table 9: the names, the TXT keys and their
// forms (LD-6). It also checks that the device identifier is in no packet, and that a new instance name is sent
// after AnnounceInterval (N-37).
func TestAnnouncementHoldsOnlySpecFields(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return len(v.Devices) == 1 })
		before := instancesSent(t, f.net.captured())
		if len(before) == 0 {
			t.Fatal("no announcement was sent")
		}
		idB := f.idB.DeviceID()
		for _, packet := range f.net.captured() {
			if bytes.Contains(packet, idB[:]) {
				t.Fatal("a captured packet holds the device identifier in clear text")
			}
		}
		advance(f.a.cfg.Settings.AnnounceInterval + time.Second)
		synctest.Wait()
		fresh := 0
		for name := range instancesSent(t, f.net.captured()) {
			if !before[name] {
				fresh++
			}
		}
		if fresh == 0 {
			t.Fatal("no new instance name after AnnounceInterval")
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
			d := freshDiscovery(t, t.Context(), h)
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
	t.Run("typed address opens while multicast is blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
			f.hostA.block(errors.New("multicast is not allowed"))
			// The next announcement fails to send, so the state becomes blocked.
			waitView(t, f.a, 2*time.Minute, func(v LocalView) bool { return v.State == LocalBlocked })
			sess, err := f.a.OpenAddress(t.Context(), f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.2:40002"))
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

// TestDiscoverySetDevicesRemoves checks LD-3: a member that is removed leaves the view when SetDevices returns,
// and a removed member is not found again until it is a member once more.
func TestDiscoverySetDevicesRemoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		if err := f.a.SetDevices(nil); err != nil {
			t.Fatal(err)
		}
		v, _ := f.a.View()
		if len(v.Devices) != 0 {
			t.Fatalf("%d devices right after removal, want 0", len(v.Devices))
		}
		if _, err := f.a.Open(t.Context(), f.idB.DeviceID()); codeOf(err) != CodeDeviceNotFound {
			t.Fatalf("Open of a removed member: %v", err)
		}
		if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		waitView(t, f.a, 2*time.Minute, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
	})
}

// TestDiscoveryOpenWithoutAddress checks LD-4: a member that has no listed address gives CodeDeviceNotFound,
// and so does a device that is not a member at all.
func TestDiscoveryOpenWithoutAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("10.0.0.1")
		d := freshDiscovery(t, t.Context(), h)
		defer func() { _ = d.Close() }()
		member := DeviceID{1}
		if err := d.SetDevices([]DeviceID{member}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Open(t.Context(), member); codeOf(err) != CodeDeviceNotFound {
			t.Fatalf("Open of a member without an address: %v", err)
		}
		if _, err := d.Open(t.Context(), DeviceID{2}); codeOf(err) != CodeDeviceNotFound {
			t.Fatalf("Open of a device that is not a member: %v", err)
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

// TestDiscoveryAfterAddressChange checks LD-10 and the expiry of an address (N-37, N-38): when B moves, its
// announcement changes its instance name and the new address is listed; the old address expires after
// 2 × AnnounceInterval, and a session still opens at the new address.
func TestDiscoveryAfterAddressChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
		oldNames := instancesSent(t, f.net.captured())
		// B moves to another address of the same network.
		f.hostB.setAddr("10.0.0.9")
		f.serveAt("10.0.0.9:40002")
		waitView(t, f.a, 30*time.Second, func(v LocalView) bool {
			return len(v.Devices) == 1 && slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.9:40002")
		})
		fresh := 0
		for name := range instancesSent(t, f.net.captured()) {
			if !oldNames[name] {
				fresh++
			}
		}
		if fresh == 0 {
			t.Fatal("no new announcement after the change of address")
		}
		// The old address was not heard for 2 × AnnounceInterval, so it expires. The new one is refreshed.
		for range 130 {
			advance(time.Second)
		}
		synctest.Wait()
		v, _ := f.a.View()
		if len(v.Devices) != 1 || slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.2:40002") {
			t.Fatalf("the old address was not expired: %v", v.Devices)
		}
		if !slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.9:40002") {
			t.Fatal("the new address was expired")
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

// TestFalseAnnouncement checks LD-1, LD-9 and LD-11 with announcements that no member can verify, and with
// a replay of a genuine one.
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
	t.Run("flood from one source", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
			attacker := netip.MustParseAddrPort("10.0.0.7:5353")
			// The same bogus packet 10,000 times in one simulated second: the source limit drops the excess.
			bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), f.idB.DeviceID(), 40002, 0x30)
			packet := packetOf(t, bogus, "10.0.0.7")
			for range 10000 {
				f.net.inject(attacker, packet)
			}
			advance(time.Second)
			synctest.Wait()
			v, _ := f.a.View()
			if len(v.Devices) != 1 || !listed(v, f.idB.DeviceID()) {
				t.Fatalf("view lists %d devices after the flood, want only B", len(v.Devices))
			}
		})
	})
	t.Run("many sources", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
			// More sources than the rate limit remembers, each with one bogus announcement in the same second.
			bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), f.idB.DeviceID(), 40002, 0x31)
			packet := packetOf(t, bogus, "10.0.1.1")
			for i := range localSources + 36 {
				src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)}), 5353)
				f.net.inject(src, packet)
			}
			advance(time.Second)
			synctest.Wait()
			v, _ := f.a.View()
			if len(v.Devices) != 1 || !listed(v, f.idB.DeviceID()) {
				t.Fatalf("view lists %d devices after the sources, want only B", len(v.Devices))
			}
		})
	})
	t.Run("replay from another address", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
			// A genuine announcement of B, sent from its address, then replayed from another source once a second.
			genuine := newTestAnnouncement(t, testSessionPart(), f.idB.DeviceID(), 40002, 0x40)
			packet := packetOf(t, genuine, "10.0.0.2")
			f.net.inject(netip.MustParseAddrPort("10.0.0.2:5353"), packet)
			advance(time.Second)
			replay := netip.MustParseAddrPort("10.0.0.7:5353")
			for range 20 {
				f.net.inject(replay, packet)
				advance(time.Second)
			}
			synctest.Wait()
			v, _ := f.a.View()
			var dev LocalDevice
			for _, d := range v.Devices {
				if d.ID == f.idB.DeviceID() {
					dev = d
				}
			}
			if len(dev.Addresses) == 0 || dev.Addresses[0] != netip.MustParseAddrPort("10.0.0.2:40002") {
				t.Fatalf("addresses of B %v; the genuine address must stay first", dev.Addresses)
			}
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
		if codeOf(d.SetDevices(nil)) != CodeNodeStopped {
			t.Fatal("SetDevices after the context ended did not give CodeNodeStopped")
		}
	})
}

// TestDialFailure checks the code of each failed unicast dial (LD-4, dialFailure). A refused connection is not a
// permission problem. The cause stays in the error.
func TestDialFailure(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	unreachable := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}
	tests := []struct {
		name  string
		goos  string
		err   error
		state LocalState
		want  Code
	}{
		{"refused connection", "linux", refused, LocalSearching, CodeConnectionFailed},
		{"refused connection on macOS", "darwin", refused, LocalSearching, CodeConnectionFailed},
		{"other error", "linux", errors.New("reset"), LocalSearching, CodeConnectionFailed},
		{"permission refused", "linux", fmt.Errorf("dial: %w", fs.ErrPermission), LocalSearching, CodeLocalPermission},
		{"unreachable on macOS while no permission", "darwin", unreachable, LocalNoPermission, CodeLocalPermission},
		{"unreachable on macOS while searching", "darwin", unreachable, LocalSearching, CodeConnectionFailed},
		{"unreachable on Linux while no permission", "linux", unreachable, LocalNoPermission, CodeConnectionFailed},
		{"coded error keeps its code", "linux", &Error{Code: CodeWrongDeviceKey, Err: errors.New("key")}, LocalSearching, CodeWrongDeviceKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dialFailure(tt.goos, tt.err, tt.state)
			if codeOf(got) != tt.want {
				t.Fatalf("code %v, want %v", codeOf(got), tt.want)
			}
			if !errors.Is(got, tt.err) {
				t.Fatalf("the cause is lost: %v", got)
			}
		})
	}
	t.Run("nil stays nil", func(t *testing.T) {
		if dialFailure("linux", nil, LocalSearching) != nil {
			t.Fatal("a nil error gave an error")
		}
	})
	t.Run("refused by the device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, time.Minute, func(v LocalView) bool { return len(v.Devices) == 1 })
			f.serve.unset("10.0.0.2:40002")
			_, err := f.a.Open(t.Context(), f.idB.DeviceID())
			if codeOf(err) != CodeConnectionFailed {
				t.Fatalf("Open to a refusing address: %v", err)
			}
		})
	})
	t.Run("typed address with a bad port", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := freshDiscovery(t, t.Context(), newSimNet().host("10.0.0.1"))
			defer func() { _ = d.Close() }()
			_, err := d.OpenAddress(t.Context(), DeviceID{1}, netip.MustParseAddrPort("10.0.0.2:0"))
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("OpenAddress with port 0: %v", err)
			}
		})
	})
	t.Run("typed tunnel address is refused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := freshDiscovery(t, t.Context(), newSimNet().host("10.0.0.1"))
			defer func() { _ = d.Close() }()
			if _, err := d.OpenAddress(t.Context(), DeviceID{1}, netip.MustParseAddrPort("[fd7a:115c:a1e0::1]:40002")); err == nil {
				t.Fatal("OpenAddress to a tunnel address did not fail")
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
			for _, s := range parseSent(t, packet).txt {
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
