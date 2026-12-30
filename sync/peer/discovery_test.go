package peer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	client, server := pipeConns()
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

// discoveryGroup returns a group with the identity id, for a discovery that opens no session or only refused ones.
// Its member list holds the admin device of the scenario (seed 0x01).
func discoveryGroup(t *testing.T, id *Identity) *Group {
	t.Helper()
	return groupAs(t, newScenarioGroup(t, newMemoryStore()), id)
}

// pairGroups returns two devices of one group with the session part part. The first is the admin, which has added
// the second ("Laptop 2", seed 0x31). The second holds the list from before its addition, so it does not list itself
// until an exchange of the member list.
func pairGroups(t *testing.T, part []byte) (admin, added *Group) {
	t.Helper()
	scenario := newScenarioGroup(t, newMemoryStore())
	device := func(seed byte) *Group {
		id, err := create(t.Context(), newMemoryStore(), 1, memberSeeds(seed))
		check(t, err)
		check(t, id.StoreSessionPart(t.Context(), 1, part))
		return groupAs(t, scenario, id)
	}
	admin, added = device(0x01), device(0x31)
	f := fixtures(t)
	addJoiner(t, admin, f, joiner(t, f))
	return admin, added
}

// testDiscoveryConfig adds to cfg the group of its identity.
func testDiscoveryConfig(t *testing.T, cfg DiscoveryConfig) DiscoveryConfig {
	t.Helper()
	cfg.Group = discoveryGroup(t, cfg.Identity)
	return cfg
}

// startDiscovery starts a discovery on a simulated host with the default settings.
func startDiscovery(t *testing.T, ctx context.Context, id *Identity, port uint16, h *simHost, p *netPolicy, older ...uint32) *Discovery {
	t.Helper()
	return startGroupDiscovery(t, ctx, discoveryGroup(t, id), port, h, p, older...)
}

// startGroupDiscovery is startDiscovery for the device of the group g.
func startGroupDiscovery(t *testing.T, ctx context.Context, g *Group, port uint16, h *simHost, p *netPolicy, older ...uint32) *Discovery {
	t.Helper()
	d, err := newDiscovery(ctx, DiscoveryConfig{
		Identity:        g.Identity(),
		Group:           g,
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

// localAcceptResult is what the serving side of a test got from Accept.
type localAcceptResult struct {
	sess *Session
	err  error
}

// discoveryBubble runs f in a synctest bubble whose clock is first moved to 2027-01-01. The clock of a bubble
// starts on 2000-01-01, which P-70 refuses, and Discovery opens its sessions with the system clock, so the tests
// cannot give those sessions another clock. The move is made at once by the simulated clock; nothing waits for it.
func discoveryBubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))
		f(t)
	})
}

// fixture is two devices of one group on a simulated link: A at 10.0.0.1 with port 40001, B at 10.0.0.2 with
// port 40002. A is the admin of pairGroups and B the device it added. Each lists the other as a member, and B
// serves sessions at its address with Group.Accept.
type fixture struct {
	ctx          context.Context
	net          *simNet
	hostA, hostB *simHost
	idA, idB     *Identity
	groupA       *Group
	groupB       *Group
	serve        *serveTable
	a, b         *Discovery
	accepted     chan localAcceptResult
}

func newFixture(t *testing.T, ctx context.Context) *fixture {
	t.Helper()
	part := testSessionPart()
	f := &fixture{ctx: ctx, net: newSimNet(), serve: newServeTable(), accepted: make(chan localAcceptResult, 8)}
	f.hostA = f.net.host("10.0.0.1")
	f.hostB = f.net.host("10.0.0.2")
	f.pair(t, part)
	f.a = startGroupDiscovery(t, ctx, f.groupA, 40001, f.hostA, policyWith(f.serve))
	f.b = startGroupDiscovery(t, ctx, f.groupB, 40002, f.hostB, policyWith(f.serve))
	if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
		t.Fatal(err)
	}
	if err := f.b.SetDevices([]DeviceID{f.idA.DeviceID()}); err != nil {
		t.Fatal(err)
	}
	f.serveAt("10.0.0.2:40002")
	return f
}

// pair sets the groups and identities of the two devices.
func (f *fixture) pair(t *testing.T, part []byte) {
	t.Helper()
	f.groupA, f.groupB = pairGroups(t, part)
	f.idA, f.idB = f.groupA.Identity(), f.groupB.Identity()
}

// serveAt makes an address serve sessions as device B, and reports each result on the accepted channel.
func (f *fixture) serveAt(addr string) {
	f.serve.set(addr, func(conn net.Conn) {
		sess, err := f.groupB.Accept(f.ctx, conn)
		f.accepted <- localAcceptResult{sess: sess, err: err}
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

// exchangeAccepted sends one message in each direction of a session that was just accepted, and closes both ends.
func exchangeAccepted(t *testing.T, sess *Session, accepted <-chan localAcceptResult) {
	t.Helper()
	defer func() { _ = sess.Close() }()
	res := <-accepted
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer func() { _ = res.sess.Close() }()
	for _, x := range []struct {
		from, to *Session
		text     string
	}{{sess, res.sess, "ping"}, {res.sess, sess, "pong"}} {
		if err := x.from.Send([]byte(x.text)); err != nil {
			t.Fatal(err)
		}
		if got, err := x.to.Receive(); err != nil || string(got) != x.text {
			t.Fatalf("received %q, %v; want %q", got, err, x.text)
		}
	}
}

// TestDiscoveryFindsAndOpensSession covers criterion 1: without a relay or a node, each device finds the other
// within 10 seconds of the start of the second one, and a session carries a message both ways.
func TestDiscoveryFindsAndOpensSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost time.Duration // time from the start of B in which every packet is lost
	}{{"all packets arrive", 0}, {"first packets lost", 900 * time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
				ctx := t.Context()
				f := &fixture{ctx: ctx, net: newSimNet(), serve: newServeTable(), accepted: make(chan localAcceptResult, 8)}
				f.hostA, f.hostB = f.net.host("10.0.0.1"), f.net.host("10.0.0.2")
				f.pair(t, testSessionPart())
				f.a = startGroupDiscovery(t, ctx, f.groupA, 40001, f.hostA, policyWith(f.serve))
				defer func() { _ = f.a.Close() }()
				if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
					t.Fatal(err)
				}
				advance(30 * time.Second)

				f.hostA.mute(tc.lost > 0)
				f.hostB.mute(tc.lost > 0)
				start := time.Now()
				f.b = startGroupDiscovery(t, ctx, f.groupB, 40002, f.hostB, policyWith(f.serve))
				defer func() { _ = f.b.Close() }()
				if err := f.b.SetDevices([]DeviceID{f.idA.DeviceID()}); err != nil {
					t.Fatal(err)
				}
				f.serveAt("10.0.0.2:40002")
				if tc.lost > 0 {
					advance(tc.lost)
					f.hostA.mute(false)
					f.hostB.mute(false)
				}
				found := func(id *Identity) func(LocalView) bool {
					return func(v LocalView) bool { return v.State == LocalSearching && listed(v, id.DeviceID()) }
				}
				v := waitView(t, f.a, 10*time.Second, found(f.idB))
				waitView(t, f.b, 10*time.Second, found(f.idA))
				if d := time.Since(start); d > 10*time.Second {
					t.Fatalf("found each other after %v, want at most 10 s", d)
				}
				dev := v.Devices[0]
				if len(v.Devices) != 1 || dev.KeyNumber != 1 ||
					len(dev.Addresses) != 1 || dev.Addresses[0] != netip.MustParseAddrPort("10.0.0.2:40002") {
					t.Fatalf("devices %d, key %d, addresses %v", len(v.Devices), dev.KeyNumber, dev.Addresses)
				}
				sess, err := f.a.Open(ctx, f.idB.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				if sess.Peer() != f.idB.DeviceID() {
					t.Fatal("the session does not name B")
				}
				exchangeAccepted(t, sess, f.accepted)
			})
		})
	}
}

// TestDiscoveryOpenExchangesMemberList checks that Open and OpenAddress give a session with a device that listens
// with Group.Accept, and only after the exchange of the member list: the addition that only A holds is held by B
// when they return.
func TestDiscoveryOpenExchangesMemberList(t *testing.T) {
	for _, typed := range []bool{false, true} {
		t.Run(fmt.Sprintf("typed address %t", typed), func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
				f := newFixture(t, t.Context())
				defer f.close()
				waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
				if listsDevice(f.groupB.Members(), f.idB.DeviceID()) {
					t.Fatal("B lists itself before any session")
				}
				var sess *Session
				var err error
				if typed {
					sess, err = f.a.OpenAddress(t.Context(), f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.2:40002"))
				} else {
					sess, err = f.a.Open(t.Context(), f.idB.DeviceID())
				}
				if err != nil {
					t.Fatal(err)
				}
				if !listsDevice(f.groupB.Members(), f.idB.DeviceID()) {
					t.Fatal("B does not hold the addition when the session is returned")
				}
				exchangeAccepted(t, sess, f.accepted)
			})
		})
	}
}

func TestDiscoveryViewIsCopy(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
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
	discoveryBubble(t, func(t *testing.T) {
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
		// {1} is a member for the packets below: none of them may list it, although they carry a tag that verifies.
		if err := a.SetDevices([]DeviceID{idB.DeviceID(), idD.DeviceID(), {1}}); err != nil {
			t.Fatal(err)
		}
		good := newTestAnnouncement(t, part, DeviceID{1}, 40009, 0x50)
		from := netip.MustParseAddrPort("10.0.0.9:5353")
		n.inject(from, printerPacket(t, good.txt()))
		n.inject(from, pattern(0x5a, 300))
		n.inject(from, pattern(0x00, maxMDNSPacket))
		invitation := good
		invitation.kind = kindInvitation
		n.inject(from, packetOf(t, invitation, "10.0.0.9"))
		advance(30 * time.Second)
		synctest.Wait()
		v, _ := a.View()
		if len(v.Devices) != 1 || listed(v, idC.DeviceID()) || listed(v, idD.DeviceID()) {
			t.Fatalf("view lists %d devices, want only the member B", len(v.Devices))
		}
	})
}

// printerPacket is the announcement of another application, a printer, with the given TXT strings.
func printerPacket(t *testing.T, txt []string) []byte {
	t.Helper()
	service := dnsmessage.MustNewName("_ipp._tcp.local.")
	instance := dnsmessage.MustNewName("k-0123456789abcdef._ipp._tcp.local.")
	header := func(name dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: mdnsTTL}
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Authoritative: true},
		Answers: []dnsmessage.Resource{
			{Header: header(service), Body: &dnsmessage.PTRResource{PTR: instance}},
			{Header: header(instance), Body: &dnsmessage.SRVResource{Port: 631, Target: service}},
			{Header: header(instance), Body: &dnsmessage.TXTResource{TXT: txt}},
		},
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// recordTypes returns the number of questions, the types of the answers and the number of other records.
func recordTypes(t *testing.T, packet []byte) (questions int, answers []dnsmessage.Type, others int) {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	for _, r := range msg.Answers {
		answers = append(answers, r.Header.Type)
	}
	return len(msg.Questions), answers, len(msg.Authorities) + len(msg.Additionals)
}

// announcementsFrom returns the distinct announcements with the port that are in the packets.
func announcementsFrom(packets [][]byte, port uint16) map[announcement]bool {
	set := map[announcement]bool{}
	for _, p := range packets {
		found, _ := decodeLocalPacket(p)
		for _, a := range found {
			if a.port == port {
				set[a] = true
			}
		}
	}
	return set
}

// TestAnnouncementHoldsOnlySpecFields covers criterion 2 and LD-6: every captured packet of 3 minutes is a
// query, or a response of PTR, SRV, TXT and A with the TXT keys of Table 9; no packet holds an identifier in
// any usual form, a name of a person, a group or a device, or the host name; and the values change (N-37).
// Discovery is given no names at all, so the names stand for what a caller would show for these devices.
func TestAnnouncementHoldsOnlySpecFields(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return len(v.Devices) == 1 })
		first := f.net.captured()
		advance(3 * time.Minute)
		synctest.Wait()
		packets := f.net.captured()
		instancesSent(t, packets)

		secrets := []string{"Alexandra Papadopoulou", "Harbour Street Family", "Kitchen Laptop"}
		if host, err := os.Hostname(); err == nil && len(host) >= 4 {
			secrets = append(secrets, host)
		}
		for _, id := range []DeviceID{f.idA.DeviceID(), f.idB.DeviceID()} {
			for _, part := range [][]byte{id[:], id[:8]} {
				secrets = append(secrets, string(part), hex.EncodeToString(part), strings.ToUpper(hex.EncodeToString(part)),
					base64.RawStdEncoding.EncodeToString(part), base64.RawURLEncoding.EncodeToString(part))
			}
		}
		for _, packet := range packets {
			for i, secret := range secrets {
				if bytes.Contains(packet, []byte(secret)) {
					t.Fatalf("a captured packet holds secret %d", i)
				}
			}
			questions, answers, others := recordTypes(t, packet)
			query := questions == 1 && len(answers) == 0
			response := questions == 0 && slices.Equal(answers,
				[]dnsmessage.Type{dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT, dnsmessage.TypeA})
			if others != 0 || (!query && !response) {
				t.Fatalf("packet has %d questions, answers %v and %d other records", questions, answers, others)
			}
		}

		for _, port := range []uint16{40001, 40002} {
			before := announcementsFrom(first, port)
			all := announcementsFrom(packets, port)
			if len(before) == 0 || len(all) < len(before)+2 {
				t.Fatalf("port %d: %d announcements at first, %d after 3 minutes", port, len(before), len(all))
			}
			instances, salts, tags := map[string]bool{}, map[[localSaltLength]byte]bool{}, map[[localTagLength]byte]bool{}
			for a := range all {
				instances[a.instance], salts[a.salt], tags[a.tag] = true, true, true
			}
			if len(instances) != len(all) || len(salts) != len(all) || len(tags) != len(all) {
				t.Fatalf("port %d: %d announcements repeat an instance, a salt or a tag", port, len(all))
			}
		}
	})
}

func TestDiscoveryStates(t *testing.T) {
	permission := &Error{Code: CodeLocalPermission, Err: errors.New("denied")}
	t.Run("permission refused at open, then granted", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
			fake := &fakeLocal{openErr: permission, echo: true}
			d, err := newDiscovery(t.Context(), testDiscoveryConfig(t, DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}), newNetPolicy(), fake.open)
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
		discoveryBubble(t, func(t *testing.T) {
			fake := &fakeLocal{publishErr: permission, echo: true}
			d, err := newDiscovery(t.Context(), testDiscoveryConfig(t, DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}), newNetPolicy(), fake.open)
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
		discoveryBubble(t, func(t *testing.T) {
			fake := &fakeLocal{}
			d, err := newDiscovery(t.Context(), testDiscoveryConfig(t, DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}), newNetPolicy(), fake.open)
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
		discoveryBubble(t, func(t *testing.T) {
			n := newSimNet()
			h := n.host("10.0.0.1")
			h.block(errors.New("multicast is not allowed"))
			d := freshDiscovery(t, t.Context(), h)
			defer func() { _ = d.Close() }()
			waitView(t, d, 10*time.Second, func(v LocalView) bool { return v.State == LocalBlocked })
		})
	})
	t.Run("own announcement is not a device", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
			fake := &fakeLocal{echo: true}
			id := identityWithKey(t, 1, testSessionPart())
			d, err := newDiscovery(t.Context(), testDiscoveryConfig(t, DiscoveryConfig{Identity: id, Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}), newNetPolicy(), fake.open)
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
	permissionError := &net.OpError{Op: "write", Net: "udp4", Err: fs.ErrPermission}
	otherError := errors.New("multicast is not allowed")
	openFails := func(cause error) func(*simHost, *atomic.Pointer[error]) {
		return func(_ *simHost, e *atomic.Pointer[error]) {
			err := localFailure(runtime.GOOS, cause)
			e.Store(&err)
		}
	}
	for _, fault := range []struct {
		name    string
		set     func(*simHost, *atomic.Pointer[error])
		want    LocalState
		wantErr Code
	}{
		{"send refused by permission", func(h *simHost, _ *atomic.Pointer[error]) { h.block(permissionError) }, LocalNoPermission, CodeLocalPermission},
		{"send fails", func(h *simHost, _ *atomic.Pointer[error]) { h.block(otherError) }, LocalBlocked, CodeMulticastBlocked},
		{"packets vanish", func(h *simHost, _ *atomic.Pointer[error]) { h.mute(true) }, LocalBlocked, CodeMulticastBlocked},
		{"open refused by permission", openFails(permissionError), LocalNoPermission, CodeLocalPermission},
		{"open fails", openFails(otherError), LocalBlocked, CodeMulticastBlocked},
	} {
		// Criterion 5: each fault gives its own state, a typed address still works, and discovery recovers.
		t.Run(fault.name, func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
				ctx := t.Context()
				f := &fixture{ctx: ctx, net: newSimNet(), serve: newServeTable(), accepted: make(chan localAcceptResult, 8)}
				host := f.net.host("10.0.0.1")
				f.pair(t, testSessionPart())
				f.serveAt("10.0.0.2:40002")
				other := discoveryGroup(t, identityWithKey(t, 1, testSessionPart()))
				f.serve.set("10.0.0.7:40002", func(conn net.Conn) {
					if sess, err := other.Accept(ctx, conn); err == nil {
						_ = sess.Close()
					}
				})

				var openErr atomic.Pointer[error]
				fault.set(host, &openErr)
				sim := simOpen(host)
				a, err := newDiscovery(ctx, DiscoveryConfig{Identity: f.idA, Group: f.groupA, Port: 40001, Settings: DefaultSettings()},
					policyWith(f.serve), func(heard func(sighting)) (localNetwork, error) {
						if e := openErr.Load(); e != nil {
							return nil, *e
						}
						return sim(heard)
					})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = a.Close() }()

				v := waitView(t, a, 10*time.Second, func(v LocalView) bool { return v.State == fault.want })
				if codeOf(v.Err) != fault.wantErr {
					t.Fatalf("error code %v, want %v", codeOf(v.Err), fault.wantErr)
				}
				sess, err := a.OpenAddress(ctx, f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.2:40002"))
				if err != nil {
					t.Fatal(err)
				}
				exchangeAccepted(t, sess, f.accepted)
				_, err = a.OpenAddress(ctx, f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.7:40002"))
				if codeOf(err) != CodeWrongDeviceKey {
					t.Fatalf("OpenAddress to another device: %v", err)
				}
				_, err = a.OpenAddress(ctx, f.idB.DeviceID(), netip.MustParseAddrPort("[fd7a:115c:a1e0::1]:40002"))
				if codeOf(err) != CodeDestinationRefused {
					t.Fatalf("OpenAddress to a tunnel address: %v", err)
				}

				host.block(nil)
				host.mute(false)
				openErr.Store(nil)
				v = waitView(t, a, 10*time.Second, func(v LocalView) bool { return v.State == LocalSearching })
				if v.Err != nil {
					t.Fatalf("error after recovery: %v", v.Err)
				}
			})
		})
	}
}

func TestLocalNetworkIsReplaceable(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		fake := &fakeLocal{echo: true}
		d, err := newDiscovery(t.Context(), testDiscoveryConfig(t, DiscoveryConfig{Identity: identityWithKey(t, 1, testSessionPart()), Port: 40001, Settings: DefaultSettings(), Clock: systemClock{}}), newNetPolicy(), fake.open)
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
	discoveryBubble(t, func(t *testing.T) {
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

// TestDiscoverySetDevicesPublishes checks LD-13: a member that is added after the fast wakes is listed at once,
// because SetDevices sends the query again, and not only at its next announcement.
func TestDiscoverySetDevicesPublishes(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		if err := f.a.SetDevices(nil); err != nil {
			t.Fatal(err)
		}
		advance(20 * time.Second)
		synctest.Wait()
		if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		waitView(t, f.a, 3*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
	})
}

// brokenAddresses is a localNetwork whose addresses cannot be read while fail is set.
type brokenAddresses struct {
	localNetwork
	fail  atomic.Bool
	calls atomic.Int64
}

func (b *brokenAddresses) addresses() ([]netip.Addr, error) {
	// The limit ends a busy loop, in which the simulated time would never advance.
	if b.fail.Load() && b.calls.Add(1) <= 1000 {
		return nil, errors.New("too many open files")
	}
	return b.localNetwork.addresses()
}

// TestDiscoveryAddressFailure checks LD-12: while the own addresses cannot be read, the loop wakes at its
// usual pace, and an address that is not heard any more still expires.
func TestDiscoveryAddressFailure(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		ctx := t.Context()
		n := newSimNet()
		idA := identityWithKey(t, 1, testSessionPart())
		idB := identityWithKey(t, 1, testSessionPart())
		sim := simOpen(n.host("10.0.0.1"))
		broken := &brokenAddresses{}
		a, err := newDiscovery(ctx, testDiscoveryConfig(t, DiscoveryConfig{Identity: idA, Port: 40001, Settings: DefaultSettings()}),
			newNetPolicy(), func(heard func(sighting)) (localNetwork, error) {
				var err error
				broken.localNetwork, err = sim(heard)
				return broken, err
			})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close() }()
		if err := a.SetDevices([]DeviceID{idB.DeviceID()}); err != nil {
			t.Fatal(err)
		}
		b := startDiscovery(t, ctx, idB, 40002, n.host("10.0.0.2"), newNetPolicy())
		waitView(t, a, 10*time.Second, func(v LocalView) bool { return len(v.Devices) == 1 })
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		broken.fail.Store(true)
		advance(3 * time.Minute)
		synctest.Wait()
		// 3 minutes of wakes every localPoll are 36, and a few more for the fast ones.
		if got := broken.calls.Load(); got == 0 || got > 40 {
			t.Fatalf("%d address checks in 3 minutes, want one for each wake", got)
		}
		if v, _ := a.View(); len(v.Devices) != 0 {
			t.Fatal("the address of a device that is gone did not expire")
		}
	})
}

// TestDiscoveryOpenWithoutAddress checks LD-4: a member that has no listed address gives CodeDeviceNotFound,
// and so does a device that is not a member at all.
func TestDiscoveryOpenWithoutAddress(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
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
	discoveryBubble(t, func(t *testing.T) {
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

// firstAddress returns the first listed address of the device, or "".
func firstAddress(v LocalView, id DeviceID) string {
	for _, dev := range v.Devices {
		if dev.ID == id && len(dev.Addresses) > 0 {
			return dev.Addresses[0].String()
		}
	}
	return ""
}

// TestDiscoveryAfterAddressChange covers criterion 4, LD-10 and the expiry of an address (N-37, N-38): when B
// moves, it sends a new instance and salt, the new address is listed first within 10 s (the criterion allows
// 2 minutes), a session opens there, and the old address is gone after 2 × AnnounceInterval and one poll.
func TestDiscoveryAfterAddressChange(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		f := newFixture(t, t.Context())
		defer f.close()
		waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return len(v.Devices) == 1 })
		advance(10 * time.Second)
		old := announcementsFrom(f.net.captured(), 40002)
		// B moves to another address of the same network.
		f.hostB.setAddr("10.0.0.9")
		f.serveAt("10.0.0.9:40002")
		moved := time.Now()
		waitView(t, f.a, 10*time.Second, func(v LocalView) bool {
			return firstAddress(v, f.idB.DeviceID()) == "10.0.0.9:40002"
		})
		fresh := 0
		for a := range announcementsFrom(f.net.captured(), 40002) {
			if old[a] {
				continue
			}
			fresh++
			for o := range old {
				if a.instance == o.instance || a.salt == o.salt {
					t.Fatal("the announcement after the change repeats the instance or the salt")
				}
			}
		}
		if fresh == 0 {
			t.Fatal("no new announcement after the change of address")
		}
		sess, err := f.a.Open(t.Context(), f.idB.DeviceID())
		if err != nil {
			t.Fatal(err)
		}
		exchangeAccepted(t, sess, f.accepted)

		advance(2*f.a.cfg.Settings.AnnounceInterval + localPoll - time.Since(moved))
		synctest.Wait()
		v, _ := f.a.View()
		if len(v.Devices) != 1 || slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.2:40002") {
			t.Fatalf("the old address was not expired: %v", v.Devices)
		}
		if !slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.9:40002") {
			t.Fatal("the new address was expired")
		}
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

// capturedOf returns one announcement with the port from the captured packets, as an attacker would record it.
func capturedOf(t *testing.T, n *simNet, port uint16) announcement {
	t.Helper()
	for a := range announcementsFrom(n.captured(), port) {
		return a
	}
	t.Fatalf("no announcement with port %d was captured", port)
	return announcement{}
}

// TestFalseAnnouncement checks LD-1, LD-9 and LD-11 with announcements that no member can verify, and with
// a replay of a genuine one.
func TestFalseAnnouncement(t *testing.T) {
	t.Run("wrong tag", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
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
		discoveryBubble(t, func(t *testing.T) {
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
	// Criterion 3, LD-9: after 4 packets of one source in a second the fifth is checked, after more the next is not.
	t.Run("flood from one source", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
			advance(10 * time.Second)
			bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), f.idB.DeviceID(), 40002, 0x30)
			// send injects n bogus packets and then a genuine one, all from one address in one instant.
			send := func(host string, n int, port uint16, seed byte) {
				from := netip.AddrPortFrom(mustAddr(host), mdnsPort)
				packet := packetOf(t, bogus, host)
				for range n {
					f.net.inject(from, packet)
					synctest.Wait()
				}
				f.net.inject(from, packetOf(t, newTestAnnouncement(t, testSessionPart(), f.idB.DeviceID(), port, seed), host))
				synctest.Wait()
			}
			has := func(addr string) bool {
				v, _ := f.a.View()
				return len(v.Devices) == 1 && slicesContainsAddr(v.Devices[0].Addresses, addr)
			}
			send("10.0.0.6", localRate-1, 40600, 0x31)
			if !has("10.0.0.6:40600") {
				t.Fatal("a sighting within the limit was dropped")
			}
			send("10.0.0.7", 10000, 40700, 0x32)
			if has("10.0.0.7:40700") {
				t.Fatal("a sighting above the limit of its source was taken")
			}
			// A new device is still found after the flood.
			idC := identityWithKey(t, 1, testSessionPart())
			if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID(), idC.DeviceID()}); err != nil {
				t.Fatal(err)
			}
			c := startDiscovery(t, t.Context(), idC, 40003, f.net.host("10.0.0.3"), newNetPolicy())
			defer func() { _ = c.Close() }()
			waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, idC.DeviceID()) })
		})
	})
	// LD-9: when the table of sources is full, a new source is refused, but a listed one is not.
	t.Run("many sources", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
			f := newFixture(t, t.Context())
			defer f.close()
			waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
			advance(10 * time.Second)
			bogus := newTestAnnouncement(t, pattern(0x66, sessionPartLength), f.idB.DeviceID(), 40002, 0x31)
			packet := packetOf(t, bogus, "10.0.0.100")
			for i := range localSources + 1 {
				f.net.inject(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(100 + i)}), mdnsPort), packet)
				synctest.Wait()
			}
			for _, x := range []struct {
				host string
				port uint16
				seed byte
			}{{"10.0.0.250", 40700, 0x32}, {"10.0.0.2", 40800, 0x33}} {
				genuine := newTestAnnouncement(t, testSessionPart(), f.idB.DeviceID(), x.port, x.seed)
				f.net.inject(netip.AddrPortFrom(mustAddr(x.host), mdnsPort), packetOf(t, genuine, x.host))
				synctest.Wait()
			}
			v, _ := f.a.View()
			if slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.250:40700") {
				t.Fatal("a new source got a place in the full table")
			}
			if !slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.2:40800") {
				t.Fatal("a listed source was refused while the table was full")
			}
		})
	})
	// Criterion 3: a false announcement leads to a refused session and does not stop discovery. The attacker
	// replays the values of B with its own port, first with other keys, then with the session part of the group.
	for _, tc := range []struct {
		name string
		part []byte
	}{
		{"refused session with other keys", pattern(0x66, sessionPartLength)},
		{"refused session with the session part", testSessionPart()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
				ctx := t.Context()
				f := newFixture(t, ctx)
				defer f.close()
				waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
				attacker := discoveryGroup(t, identityWithKey(t, 1, tc.part))
				f.serve.set("10.0.0.7:40666", func(conn net.Conn) {
					if sess, err := attacker.Accept(ctx, conn); err == nil {
						_ = sess.Close()
					}
				})
				replayed := capturedOf(t, f.net, 40002)
				replayed.port = 40666
				f.net.inject(netip.MustParseAddrPort("10.0.0.7:5353"), packetOf(t, replayed, "10.0.0.7"))
				waitView(t, f.a, time.Second, func(v LocalView) bool {
					return len(v.Devices) == 1 && slicesContainsAddr(v.Devices[0].Addresses, "10.0.0.7:40666")
				})
				_, err := f.a.OpenAddress(ctx, f.idB.DeviceID(), netip.MustParseAddrPort("10.0.0.7:40666"))
				if codeOf(err) != CodeWrongDeviceKey {
					t.Fatalf("session with the attacker: %v", err)
				}
				sess, err := f.a.Open(ctx, f.idB.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				exchangeAccepted(t, sess, f.accepted)
				if v, _ := f.a.View(); v.State != LocalSearching {
					t.Fatalf("state %v, want searching", v.State)
				}
				idC := identityWithKey(t, 1, testSessionPart())
				if err := f.a.SetDevices([]DeviceID{f.idB.DeviceID(), idC.DeviceID()}); err != nil {
					t.Fatal(err)
				}
				c := startDiscovery(t, ctx, idC, 40003, f.net.host("10.0.0.3"), newNetPolicy())
				defer func() { _ = c.Close() }()
				waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, idC.DeviceID()) })
			})
		})
	}
	// Criterion 3, LD-11: a replay repeated for 70 s never displaces the genuine address, and a later change of
	// the address of B still gets through (criterion 4).
	for _, tc := range []struct {
		name string
		from func(i int) netip.AddrPort // address and port of the i-th replay
	}{
		{"replay with six ports", func(i int) netip.AddrPort {
			return netip.MustParseAddrPort(fmt.Sprintf("10.0.0.7:%d", 40700+i))
		}},
		{"replay from six addresses", func(i int) netip.AddrPort {
			return netip.MustParseAddrPort(fmt.Sprintf("10.0.0.%d:40700", 11+i))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
				f := newFixture(t, t.Context())
				defer f.close()
				waitView(t, f.a, 10*time.Second, func(v LocalView) bool { return listed(v, f.idB.DeviceID()) })
				replayed := capturedOf(t, f.net, 40002)
				for range 70 {
					for i := range 6 {
						src := tc.from(i)
						replayed.port = src.Port()
						f.net.inject(netip.AddrPortFrom(src.Addr(), mdnsPort), packetOf(t, replayed, src.Addr().String()))
						synctest.Wait()
					}
					v, _ := f.a.View()
					if firstAddress(v, f.idB.DeviceID()) != "10.0.0.2:40002" || len(v.Devices[0].Addresses) > maxLocalAddresses {
						t.Fatalf("devices %v; the genuine address must be first of at most %d", v.Devices, maxLocalAddresses)
					}
					advance(time.Second)
				}
				sess, err := f.a.Open(t.Context(), f.idB.DeviceID())
				if err != nil {
					t.Fatal(err)
				}
				exchangeAccepted(t, sess, f.accepted)
				f.hostB.setAddr("10.0.0.9")
				waitView(t, f.a, 10*time.Second, func(v LocalView) bool {
					return firstAddress(v, f.idB.DeviceID()) == "10.0.0.9:40002"
				})
			})
		})
	}
	t.Run("replay from another address", func(t *testing.T) {
		discoveryBubble(t, func(t *testing.T) {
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
		return testDiscoveryConfig(t, DiscoveryConfig{Identity: identityWithKey(t, 2, part), Port: 40001, Settings: DefaultSettings()})
	}
	tests := []struct {
		name   string
		change func(*DiscoveryConfig)
	}{
		{"no identity", func(c *DiscoveryConfig) { c.Identity = nil }},
		{"no group key", func(c *DiscoveryConfig) { c.Identity = &Identity{store: newMemoryStore()} }},
		{"no group", func(c *DiscoveryConfig) { c.Group = nil }},
		{"zero group", func(c *DiscoveryConfig) { c.Group = &Group{} }},
		{"group of another identity", func(c *DiscoveryConfig) { c.Group = discoveryGroup(t, identityWithKey(t, 2, part)) }},
		{"port 0", func(c *DiscoveryConfig) { c.Port = 0 }},
		{"announce interval 0", func(c *DiscoveryConfig) { c.Settings.AnnounceInterval = 0 }},
		{"older key 0", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{0} }},
		{"older key equal to own", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{2} }},
		{"older key above own", func(c *DiscoveryConfig) { c.OlderKeyNumbers = []uint32{3} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			discoveryBubble(t, func(t *testing.T) {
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
		discoveryBubble(t, func(t *testing.T) {
			cfg := DiscoveryConfig{Identity: &Identity{store: newMemoryStore()}, Port: 40001, Settings: DefaultSettings()}
			_, err := newDiscovery(t.Context(), cfg, newNetPolicy(), (&fakeLocal{}).open)
			if !errors.Is(err, errNoGroupKey) {
				t.Fatalf("error %v, want errNoGroupKey", err)
			}
		})
	})
}

func TestDiscoveryClose(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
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
	discoveryBubble(t, func(t *testing.T) {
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
		{"unreachable on macOS while starting", "darwin", unreachable, LocalStarting, CodeConnectionFailed},
		{"unreachable on macOS while blocked", "darwin", unreachable, LocalBlocked, CodeConnectionFailed},
		{"unreachable on Windows while no permission", "windows", unreachable, LocalNoPermission, CodeConnectionFailed},
		{"permission refused on macOS", "darwin", fs.ErrPermission, LocalSearching, CodeLocalPermission},
		{"permission refused on Windows", "windows", fs.ErrPermission, LocalSearching, CodeLocalPermission},
		{"WSAEACCES on Windows", "windows", &net.OpError{Op: "dial", Err: syscall.Errno(10013)}, LocalSearching, CodeLocalPermission},
		{"timeout", "linux", &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}, LocalSearching, CodeConnectionFailed},
		{"refused by the policy", "darwin", &Error{Code: CodeDestinationRefused, Err: errTunnel}, LocalNoPermission, CodeDestinationRefused},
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
		discoveryBubble(t, func(t *testing.T) {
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
		discoveryBubble(t, func(t *testing.T) {
			d := freshDiscovery(t, t.Context(), newSimNet().host("10.0.0.1"))
			defer func() { _ = d.Close() }()
			_, err := d.OpenAddress(t.Context(), DeviceID{1}, netip.MustParseAddrPort("10.0.0.2:0"))
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("OpenAddress with port 0: %v", err)
			}
		})
	})
}

func TestDiscoveryLogsNoSecrets(t *testing.T) {
	discoveryBubble(t, func(t *testing.T) {
		var buf lockedBuffer
		f := newFixture(t, t.Context())
		defer f.close()
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		// The fixture logs nothing; a second discovery with the logger shows what discovery writes.
		d, err := newDiscovery(t.Context(), DiscoveryConfig{
			Identity: f.idA, Group: f.groupA, Port: 40001, Logger: logger, Settings: DefaultSettings(), Clock: systemClock{},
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
