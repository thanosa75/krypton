package peer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// simNet is a simulated local link for the tests of local discovery. A packet that a connection sends
// reaches every open connection of the hosts with an interface in the same /24 network, the sender
// included, unless the sending host is muted. It is used inside testing/synctest: its channels are made
// by the connections, and it uses no socket and no sleep.
type simNet struct {
	mu    sync.Mutex
	hosts []*simHost
	sent  [][]byte
}

// newSimNet returns a simulated link without hosts.
func newSimNet() *simNet {
	return &simNet{}
}

// simHost is one computer of the simulated link. It has one interface with index 1, more can be added.
type simHost struct {
	net      *simNet
	mu       sync.Mutex
	ifaces   []*simIface
	conns    []*simConn
	blockErr error // returned by every send while set
	muted    bool  // sends of this host are not delivered
}

// simIface is one interface of a simulated host. An invalid address means that it has none.
type simIface struct {
	index int
	addr  netip.Addr
}

// simPacket is one packet waiting in the receive queue of a connection.
type simPacket struct {
	from netip.AddrPort
	data []byte
}

// simConn is a multicastConn of a simulated host.
type simConn struct {
	host      *simHost
	in        chan simPacket // buffered; a packet that does not fit is dropped
	done      chan struct{}
	closeOnce sync.Once
}

var _ multicastConn = (*simConn)(nil)

// parseSimAddr returns the address of the text, or the zero address for "".
func parseSimAddr(addr string) netip.Addr {
	if addr == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(addr)
}

// host adds a host with one interface of the given IPv4 address, in a /24 network. "" gives an interface without an address.
func (n *simNet) host(addr string) *simHost {
	h := &simHost{net: n, ifaces: []*simIface{{index: 1, addr: parseSimAddr(addr)}}}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hosts = append(n.hosts, h)
	return h
}

// captured returns copies of all packets that were sent, in order.
func (n *simNet) captured() [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([][]byte, len(n.sent))
	for i, p := range n.sent {
		out[i] = slices.Clone(p)
	}
	return out
}

// inject delivers a raw packet, from the given source, to every open connection of every host.
func (n *simNet) inject(from netip.AddrPort, packet []byte) {
	n.mu.Lock()
	hosts := slices.Clone(n.hosts)
	n.mu.Unlock()
	for _, h := range hosts {
		h.mu.Lock()
		conns := slices.Clone(h.conns)
		h.mu.Unlock()
		for _, c := range conns {
			c.push(simPacket{from: from, data: slices.Clone(packet)})
		}
	}
}

// open returns a new connection of the host. A host may have several.
func (h *simHost) open() *simConn {
	c := &simConn{host: h, in: make(chan simPacket, 256), done: make(chan struct{})}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.conns = append(h.conns, c)
	return c
}

// setAddr changes the address of the first interface. "" removes it.
func (h *simHost) setAddr(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ifaces[0].addr = parseSimAddr(addr)
}

// addInterface adds an interface with the given address and returns its index.
func (h *simHost) addInterface(addr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	index := len(h.ifaces) + 1
	h.ifaces = append(h.ifaces, &simIface{index: index, addr: parseSimAddr(addr)})
	return index
}

// block makes every send of the host return err. nil clears it.
func (h *simHost) block(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.blockErr = err
}

// mute makes the sends of the host succeed without anybody receiving them, the sender included.
func (h *simHost) mute(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.muted = on
}

// iface returns the interface with the index, or nil. The caller holds h.mu.
func (h *simHost) iface(index int) *simIface {
	for _, ifc := range h.ifaces {
		if ifc.index == index {
			return ifc
		}
	}
	return nil
}

// inSubnet reports whether one interface of the host is in the /24 network of addr. The caller holds h.mu.
func (h *simHost) inSubnet(addr netip.Addr) bool {
	for _, ifc := range h.ifaces {
		if ifc.addr.IsValid() && netip.PrefixFrom(addr, 24).Contains(ifc.addr) {
			return true
		}
	}
	return false
}

// interfaces lists the interfaces of the host with an address, each with its /24 prefix.
func (c *simConn) interfaces() ([]localInterface, error) {
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	var out []localInterface
	for _, ifc := range c.host.ifaces {
		if !ifc.addr.IsValid() {
			continue
		}
		out = append(out, localInterface{index: ifc.index, prefixes: []netip.Prefix{netip.PrefixFrom(ifc.addr, 24)}})
	}
	return out, nil
}

// join succeeds for an interface of the host.
func (c *simConn) join(index int) error {
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	if c.host.iface(index) == nil {
		return fmt.Errorf("no interface %d", index)
	}
	return nil
}

// send captures the packet and delivers it on the link, unless the host is muted. A blocked host returns its error.
func (c *simConn) send(index int, packet []byte) error {
	h := c.host
	h.mu.Lock()
	ifc := h.iface(index)
	if h.blockErr != nil {
		err := h.blockErr
		h.mu.Unlock()
		return err
	}
	if ifc == nil || !ifc.addr.IsValid() {
		h.mu.Unlock()
		return fmt.Errorf("interface %d has no address", index)
	}
	src := ifc.addr
	muted := h.muted
	h.mu.Unlock()

	n := h.net
	n.mu.Lock()
	n.sent = append(n.sent, slices.Clone(packet))
	n.mu.Unlock()
	if muted {
		return nil
	}
	from := netip.AddrPortFrom(src, mdnsPort)
	n.mu.Lock()
	hosts := slices.Clone(n.hosts)
	n.mu.Unlock()
	for _, other := range hosts {
		other.mu.Lock()
		reached := other.inSubnet(src)
		conns := slices.Clone(other.conns)
		other.mu.Unlock()
		if !reached {
			continue
		}
		for _, oc := range conns {
			oc.push(simPacket{from: from, data: slices.Clone(packet)})
		}
	}
	return nil
}

// push queues a packet unless the connection is closed or its queue is full.
func (c *simConn) push(p simPacket) {
	select {
	case <-c.done:
		return
	default:
	}
	select {
	case c.in <- p:
	default:
	}
}

// receive waits for a packet, or returns net.ErrClosed when the connection is closed.
func (c *simConn) receive(buf []byte) (int, netip.AddrPort, error) {
	select {
	case p := <-c.in:
		return copy(buf, p.data), p.from, nil
	case <-c.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

// close ends a blocked receive. It may be called twice.
func (c *simConn) close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return nil
}

// sightings collects the sightings that a network reports.
type sightings struct {
	mu   sync.Mutex
	list []sighting
}

// add is a heard function.
func (s *sightings) add(x sighting) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, x)
}

// all returns a copy of the collected sightings.
func (s *sightings) all() []sighting {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.list)
}

// testMDNSAnnouncement is an announcement with fixed values. Its salt is the example of section 6 of the specification.
// closeMDNS closes m at the end of a test and fails the test when close returns an error.
func closeMDNS(t *testing.T, m *mdnsNetwork) {
	t.Helper()
	if err := m.close(); err != nil {
		t.Error(err)
	}
}

func testMDNSAnnouncement() announcement {
	var a announcement
	a.instance = "k-0a0b0c0d0e0f1011"
	a.port = 40123
	a.kind = kindDevice
	copy(a.salt[:], pattern(0x30, localSaltLength))
	copy(a.tag[:], pattern(0x40, localTagLength))
	return a
}

// mustAddr parses an IPv4 address of a test.
func mustAddr(s string) netip.Addr {
	return netip.MustParseAddr(s)
}

// advance moves the simulated time forward by d. Inside a testing/synctest bubble the timer fires at once
// in simulated time, so the test waits on the timer and not on a sleep.
func advance(d time.Duration) {
	done := make(chan struct{})
	systemClock{}.AfterFunc(d, func() { close(done) })
	<-done
}

// sendQuery sends a query from the connection, on its interface 1.
func sendQuery(t *testing.T, c *simConn) {
	t.Helper()
	q, err := encodeLocalQuery()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.send(1, q); err != nil {
		t.Fatal(err)
	}
}

// aRecords returns the addresses of the A records of an encoded message.
func aRecords(t *testing.T, packet []byte) []netip.Addr {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(packet); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, r := range answers {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(a.A))
		}
	}
	return out
}

// describeResource gives one record as text: name, type, class, TTL and data.
func describeResource(r dnsmessage.Resource) string {
	typ := strings.TrimPrefix(r.Header.Type.String(), "Type")
	head := fmt.Sprintf("%s %s %#04x ttl=%d", r.Header.Name.String(), typ, uint16(r.Header.Class), r.Header.TTL)
	switch b := r.Body.(type) {
	case *dnsmessage.PTRResource:
		return head + " " + b.PTR.String()
	case *dnsmessage.SRVResource:
		return fmt.Sprintf("%s prio=%d weight=%d port=%d target=%s", head, b.Priority, b.Weight, b.Port, b.Target.String())
	case *dnsmessage.TXTResource:
		return fmt.Sprintf("%s %q", head, b.TXT)
	case *dnsmessage.AResource:
		return head + " " + netip.AddrFrom4(b.A).String()
	}
	return head + " unexpected body"
}

// buildMessage packs a message of a test and stops the test on an error.
func buildMessage(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	packet, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

// testName returns a fully qualified name of a test.
func testName(t *testing.T, s string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// srvRecord returns an SRV record of an instance name.
func srvRecord(t *testing.T, instance string, class dnsmessage.Class, ttl uint32, port uint16) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: testName(t, instance), Type: dnsmessage.TypeSRV, Class: class, TTL: ttl},
		Body:   &dnsmessage.SRVResource{Port: port, Target: testName(t, "host.local.")},
	}
}

// txtRecord returns a TXT record of an instance name.
func txtRecord(t *testing.T, instance string, class dnsmessage.Class, ttl uint32, txt []string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: testName(t, instance), Type: dnsmessage.TypeTXT, Class: class, TTL: ttl},
		Body:   &dnsmessage.TXTResource{TXT: txt},
	}
}

// announcementRecords returns the SRV and TXT records of an announcement, as a sender of the group would send them.
func announcementRecords(t *testing.T, a announcement) []dnsmessage.Resource {
	instance := a.instance + "." + localServiceName
	return []dnsmessage.Resource{
		srvRecord(t, instance, flushClass, mdnsTTL, a.port),
		txtRecord(t, instance, flushClass, mdnsTTL, a.txt()),
	}
}

func TestMDNSRoundTripAnnouncement(t *testing.T) {
	a := testMDNSAnnouncement()
	packet, err := encodeAnnouncement(a, []netip.Addr{mustAddr("192.168.1.10"), mustAddr("192.168.1.11")})
	if err != nil {
		t.Fatal(err)
	}
	found, asked := decodeLocalPacket(packet)
	if asked {
		t.Error("an announcement was taken for a query")
	}
	if len(found) != 1 || found[0] != a {
		t.Fatalf("decoded %v, want the announcement that was encoded", found)
	}
}

// TestMDNSAnnouncementRecords checks every record of an encoded announcement: name, type, class, TTL and data.
func TestMDNSAnnouncementRecords(t *testing.T) {
	a := testMDNSAnnouncement()
	packet, err := encodeAnnouncement(a, []netip.Addr{mustAddr("192.168.1.10"), mustAddr("10.2.3.4")})
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(packet)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Response || !h.Authoritative || h.ID != 0 || h.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("header = %+v, want a response, authoritative, ID 0", h)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	authorities, err := p.AllAuthorities()
	if err != nil {
		t.Fatal(err)
	}
	additionals, err := p.AllAdditionals()
	if err != nil {
		t.Fatal(err)
	}
	if len(authorities) != 0 || len(additionals) != 0 {
		t.Errorf("message holds %d authorities and %d additionals, want none", len(authorities), len(additionals))
	}
	var got []string
	for _, r := range answers {
		got = append(got, describeResource(r))
	}
	instance := a.instance + "._krypton-peer._tcp.local."
	want := []string{
		"_krypton-peer._tcp.local. PTR 0x0001 ttl=120 " + instance,
		fmt.Sprintf("%s SRV 0x8001 ttl=120 prio=0 weight=0 port=%d target=%s.local.", instance, a.port, a.instance),
		fmt.Sprintf("%s TXT 0x8001 ttl=120 %q", instance, a.txt()),
		fmt.Sprintf("%s.local. A 0x8001 ttl=120 192.168.1.10", a.instance),
		fmt.Sprintf("%s.local. A 0x8001 ttl=120 10.2.3.4", a.instance),
	}
	if !slices.Equal(got, want) {
		t.Errorf("records:\n got %q\nwant %q", got, want)
	}
}

func TestMDNSQueryRoundTrip(t *testing.T) {
	packet, err := encodeLocalQuery()
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(packet)
	if err != nil {
		t.Fatal(err)
	}
	if h.Response || h.ID != 0 {
		t.Errorf("header = %+v, want a query with ID 0", h)
	}
	questions, err := p.AllQuestions()
	if err != nil {
		t.Fatal(err)
	}
	if len(questions) != 1 || questions[0].Type != dnsmessage.TypePTR || questions[0].Class != dnsmessage.ClassINET ||
		questions[0].Name.String() != "_krypton-peer._tcp.local." {
		t.Errorf("questions = %+v, want one PTR of class IN for the service type", questions)
	}
	found, asked := decodeLocalPacket(packet)
	if !asked || len(found) != 0 {
		t.Errorf("decode of a query = %v, %v; want no announcement and asked", found, asked)
	}
}

// TestMDNSDecodeIgnores checks that decodeLocalPacket ignores what is not a local announcement or query.
func TestMDNSDecodeIgnores(t *testing.T) {
	a := testMDNSAnnouncement()
	other := a.instance + "._ipp._tcp.local."
	good := announcementRecords(t, a)
	withClass := func(c dnsmessage.Class) []dnsmessage.Resource {
		return []dnsmessage.Resource{
			srvRecord(t, a.instance+"._krypton-peer._tcp.local.", c, mdnsTTL, a.port),
			txtRecord(t, a.instance+"._krypton-peer._tcp.local.", c, mdnsTTL, a.txt()),
		}
	}
	cases := []struct {
		name    string
		packet  []byte
		asked   bool
		wantLen int
	}{
		{"other service type", buildMessage(t, dnsmessage.Message{
			Header: dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{
				srvRecord(t, other, flushClass, mdnsTTL, a.port),
				txtRecord(t, other, flushClass, mdnsTTL, a.txt()),
			},
		}), false, 0},
		{"TTL 0", buildMessage(t, dnsmessage.Message{
			Header:  dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{srvRecord(t, a.instance+"._krypton-peer._tcp.local.", flushClass, 0, a.port), txtRecord(t, a.instance+"._krypton-peer._tcp.local.", flushClass, 0, a.txt())},
		}), false, 0},
		{"missing SRV", buildMessage(t, dnsmessage.Message{
			Header:  dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{txtRecord(t, a.instance+"._krypton-peer._tcp.local.", flushClass, mdnsTTL, a.txt())},
		}), false, 0},
		{"missing TXT", buildMessage(t, dnsmessage.Message{
			Header:  dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{srvRecord(t, a.instance+"._krypton-peer._tcp.local.", flushClass, mdnsTTL, a.port)},
		}), false, 0},
		{"class CH", buildMessage(t, dnsmessage.Message{
			Header: dnsmessage.Header{Response: true}, Answers: withClass(dnsmessage.Class(3)),
		}), false, 0},
		{"name with an extra label", buildMessage(t, dnsmessage.Message{
			Header: dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{
				srvRecord(t, "x.k-0a0b0c0d0e0f1011._krypton-peer._tcp.local.", flushClass, mdnsTTL, a.port),
				txtRecord(t, "x.k-0a0b0c0d0e0f1011._krypton-peer._tcp.local.", flushClass, mdnsTTL, a.txt()),
			},
		}), false, 0},
		{"response with a question, not a query", buildMessage(t, dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true},
			Questions: []dnsmessage.Question{{Name: testName(t, "_krypton-peer._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
		}), false, 0},
		{"query for an A record", buildMessage(t, dnsmessage.Message{
			Questions: []dnsmessage.Question{{Name: testName(t, "_krypton-peer._tcp.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}), false, 0},
		{"query for another service", buildMessage(t, dnsmessage.Message{
			Questions: []dnsmessage.Question{{Name: testName(t, "_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
		}), false, 0},
		{"query of class CH", buildMessage(t, dnsmessage.Message{
			Questions: []dnsmessage.Question{{Name: testName(t, "_krypton-peer._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.Class(3)}},
		}), false, 0},
		{"query with the unicast bit", buildMessage(t, dnsmessage.Message{
			Questions: []dnsmessage.Question{{Name: testName(t, "_krypton-peer._tcp.local."), Type: dnsmessage.TypePTR, Class: flushClass}},
		}), true, 0},
		{"query for ANY", buildMessage(t, dnsmessage.Message{
			Questions: []dnsmessage.Question{{Name: testName(t, "_KRYPTON-PEER._tcp.LOCAL."), Type: dnsmessage.TypeALL, Class: dnsmessage.ClassINET}},
		}), true, 0},
		{"announcement with a good record", buildMessage(t, dnsmessage.Message{
			Header: dnsmessage.Header{Response: true}, Answers: good,
		}), false, 1},
		{"random bytes", []byte{0xde, 0xad, 0xbe, 0xef, 0x01}, false, 0},
		{"empty", nil, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			found, asked := decodeLocalPacket(tc.packet)
			if asked != tc.asked || len(found) != tc.wantLen {
				t.Errorf("decode = %d announcements, asked %v; want %d, asked %v", len(found), asked, tc.wantLen, tc.asked)
			}
		})
	}
}

// TestMDNSDecodeLimits checks the limits of records and of announcements per message.
func TestMDNSDecodeLimits(t *testing.T) {
	var five []dnsmessage.Resource
	var wantNames []string
	for i := range 5 {
		a := testMDNSAnnouncement()
		a.instance = fmt.Sprintf("k-%016x", i+1)
		wantNames = append(wantNames, a.instance)
		five = append(five, announcementRecords(t, a)...)
	}
	found, _ := decodeLocalPacket(buildMessage(t, dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: five}))
	var gotNames []string
	for _, a := range found {
		gotNames = append(gotNames, a.instance)
	}
	if !slices.Equal(gotNames, wantNames[:maxMDNSInstances]) {
		t.Errorf("instances = %v, want the first %d in order: %v", gotNames, maxMDNSInstances, wantNames[:maxMDNSInstances])
	}

	noise := func(n int) []dnsmessage.Resource {
		var out []dnsmessage.Resource
		for range n {
			out = append(out, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: testName(t, "host.local."), Type: dnsmessage.TypeA, Class: flushClass, TTL: mdnsTTL},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}},
			})
		}
		return out
	}
	a := testMDNSAnnouncement()
	srv := announcementRecords(t, a)
	// 62 records of noise, then the SRV and the TXT: 64 records, the last one is read.
	fits := append(noise(maxMDNSRecords-2), srv...)
	if found, _ := decodeLocalPacket(buildMessage(t, dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: fits})); len(found) != 1 {
		t.Errorf("64 records: %d announcements, want 1", len(found))
	}
	// 63 records of noise, then the SRV and the TXT: the TXT is the 65th record and is not read.
	beyond := append(noise(maxMDNSRecords-1), srv...)
	if found, _ := decodeLocalPacket(buildMessage(t, dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: beyond})); len(found) != 0 {
		t.Errorf("65 records: %d announcements, want 0", len(found))
	}
}

// TestMDNSDecodeTruncated checks that every prefix of a valid message decodes without a panic, and that a
// prefix gives either nothing or the complete announcement.
func TestMDNSDecodeTruncated(t *testing.T) {
	a := testMDNSAnnouncement()
	full, err := encodeAnnouncement(a, []netip.Addr{mustAddr("192.168.1.10")})
	if err != nil {
		t.Fatal(err)
	}
	for i := range len(full) {
		found, asked := decodeLocalPacket(full[:i])
		if asked {
			t.Errorf("prefix of %d bytes was taken for a query", i)
		}
		for _, f := range found {
			if f != a {
				t.Errorf("prefix of %d bytes gave %v", i, f)
			}
		}
	}
	found, _ := decodeLocalPacket(full)
	if len(found) != 1 || found[0] != a {
		t.Errorf("whole message gave %v", found)
	}
}

// FuzzDecodeLocalPacket checks that decoding never panics, and that every announcement it returns passes parseAnnouncement.
func FuzzDecodeLocalPacket(f *testing.F) {
	a := testMDNSAnnouncement()
	valid, err := encodeAnnouncement(a, []netip.Addr{mustAddr("192.168.1.10")})
	if err != nil {
		f.Fatal(err)
	}
	query, err := encodeLocalQuery()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(query)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte("not a dns message at all"))
	f.Add([]byte{0, 0, 0x84, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0xff})
	f.Fuzz(func(t *testing.T, packet []byte) {
		found, _ := decodeLocalPacket(packet)
		if len(found) > maxMDNSInstances {
			t.Fatalf("%d announcements, more than %d", len(found), maxMDNSInstances)
		}
		for _, got := range found {
			if _, ok := parseAnnouncement(got.instance, got.port, got.txt()); !ok {
				t.Fatalf("decoded announcement %v does not pass parseAnnouncement", got)
			}
		}
	})
}

func TestMDNSPublishPerInterface(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		h.addInterface("10.20.30.40")
		m := startMDNS(h.open(), systemClock{}, nil, nil)
		defer closeMDNS(t, m)
		a := testMDNSAnnouncement()
		if err := m.publish(a); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		sent := n.captured()
		// Per interface: the announcement, then the query.
		if len(sent) != 4 {
			t.Fatalf("%d packets sent, want 4", len(sent))
		}
		if got := aRecords(t, sent[0]); !slices.Equal(got, []netip.Addr{mustAddr("192.168.1.10")}) {
			t.Errorf("first interface announces %v", got)
		}
		if got := aRecords(t, sent[2]); !slices.Equal(got, []netip.Addr{mustAddr("10.20.30.40")}) {
			t.Errorf("second interface announces %v", got)
		}
		for i, want := range []bool{false, true, false, true} {
			if _, asked := decodeLocalPacket(sent[i]); asked != want {
				t.Errorf("packet %d asked = %v, want %v", i, asked, want)
			}
		}
		if found, _ := decodeLocalPacket(sent[2]); len(found) != 1 || found[0] != a {
			t.Errorf("second interface sent %v, want the announcement", found)
		}
	})
}

func TestMDNSAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		h.addInterface("10.20.30.40")
		m := startMDNS(h.open(), systemClock{}, nil, nil)
		defer closeMDNS(t, m)
		got, err := m.addresses()
		if err != nil {
			t.Fatal(err)
		}
		if want := []netip.Addr{mustAddr("10.20.30.40"), mustAddr("192.168.1.10")}; !slices.Equal(got, want) {
			t.Errorf("addresses = %v, want %v", got, want)
		}
	})
}

func TestMDNSPublishNoInterface(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("")
		m := startMDNS(h.open(), systemClock{}, nil, nil)
		defer closeMDNS(t, m)
		err := m.publish(testMDNSAnnouncement())
		var e *Error
		if !errors.As(err, &e) || e.Code != CodeMulticastBlocked {
			t.Errorf("publish = %v, want CodeMulticastBlocked", err)
		}
	})
}

func TestMDNSPublishBlocked(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want Code
	}{
		{"refused by the system", &net.OpError{Op: "write", Net: "udp", Err: fs.ErrPermission}, CodeLocalPermission},
		{"other failure", errors.New("sending failed"), CodeMulticastBlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newSimNet()
				h := n.host("192.168.1.10")
				m := startMDNS(h.open(), systemClock{}, nil, nil)
				defer closeMDNS(t, m)
				h.block(tc.err)
				err := m.publish(testMDNSAnnouncement())
				var e *Error
				if !errors.As(err, &e) || e.Code != tc.want {
					t.Errorf("publish = %v, want %s", err, tc.want)
				}
				if !errors.Is(err, tc.err) {
					t.Errorf("the cause of %v is not the send error", err)
				}
			})
		})
	}
}

// TestMDNSAnswersQueryOncePerSecond checks that a query is answered with the stored announcement, and that
// answers are sent at most once per second.
func TestMDNSAnswersQueryOncePerSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		a := n.host("192.168.1.10")
		b := n.host("192.168.1.20")
		m := startMDNS(a.open(), systemClock{}, nil, nil)
		defer closeMDNS(t, m)
		other := b.open()
		if err := m.publish(testMDNSAnnouncement()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// count returns how many packets were sent since before, after a query of b and the time for the network.
		step := func(d time.Duration, wantSent int, why string) {
			t.Helper()
			advance(d)
			before := len(n.captured())
			sendQuery(t, other)
			synctest.Wait()
			if got := len(n.captured()) - before; got != wantSent {
				t.Errorf("%s: %d packets after the query, want %d", why, got, wantSent)
			}
		}
		step(0, 1, "query right after publish: only the query of b, the gap holds")
		step(time.Second, 2, "query one second later: the answer is sent")
		step(500*time.Millisecond, 1, "query half a second after the answer: no answer")
		step(500*time.Millisecond, 2, "query a second after the answer: answer again")
	})
}

// TestMDNSDropsForeignSources checks that packets from another port or from outside the local link are
// dropped, and that a packet of the local link is heard with its source address.
func TestMDNSDropsForeignSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		rec := &sightings{}
		m := startMDNS(h.open(), systemClock{}, nil, rec.add)
		defer closeMDNS(t, m)
		packet, err := encodeAnnouncement(testMDNSAnnouncement(), []netip.Addr{mustAddr("192.168.1.30")})
		if err != nil {
			t.Fatal(err)
		}
		n.inject(netip.MustParseAddrPort("192.168.1.30:5354"), packet)
		synctest.Wait()
		if got := rec.all(); len(got) != 0 {
			t.Errorf("port 5354 heard %d announcements, want none", len(got))
		}
		n.inject(netip.MustParseAddrPort("10.0.0.5:5353"), packet)
		synctest.Wait()
		if got := rec.all(); len(got) != 0 {
			t.Errorf("address outside the link heard %d announcements, want none", len(got))
		}
		n.inject(netip.MustParseAddrPort("192.168.1.30:5353"), packet)
		synctest.Wait()
		got := rec.all()
		if len(got) != 1 || got[0].address != netip.MustParseAddrPort("192.168.1.30:40123") {
			t.Errorf("link packet heard %v, want one sighting at 192.168.1.30:40123", got)
		}
	})
}

// TestMDNSAddressRecordDoesNotChangeSighting checks that an A record with another address does not change
// the address of the sighting, which is the source of the packet.
func TestMDNSAddressRecordDoesNotChangeSighting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		rec := &sightings{}
		m := startMDNS(h.open(), systemClock{}, nil, rec.add)
		defer closeMDNS(t, m)
		packet, err := encodeAnnouncement(testMDNSAnnouncement(), []netip.Addr{mustAddr("10.9.9.9")})
		if err != nil {
			t.Fatal(err)
		}
		n.inject(netip.MustParseAddrPort("192.168.1.30:5353"), packet)
		synctest.Wait()
		got := rec.all()
		if len(got) != 1 || got[0].address != netip.MustParseAddrPort("192.168.1.30:40123") {
			t.Errorf("heard %v, want the source 192.168.1.30 with the announced port", got)
		}
	})
}

// TestMDNSHeardOwnAnnouncement checks that heard gets the own announcement.
func TestMDNSHeardOwnAnnouncement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		rec := &sightings{}
		m := startMDNS(h.open(), systemClock{}, nil, rec.add)
		defer closeMDNS(t, m)
		a := testMDNSAnnouncement()
		if err := m.publish(a); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		got := rec.all()
		want := sighting{announcement: a, address: netip.MustParseAddrPort("192.168.1.10:40123")}
		if len(got) != 1 || got[0] != want {
			t.Errorf("heard %v, want %v", got, want)
		}
	})
}

// TestMDNSMutedHostSendsWithoutReceivers checks the simulated mute: the packets are captured and
// sent, but no host hears them, the sender included, until mute is cleared.
func TestMDNSMutedHostSendsWithoutReceivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		other := n.host("192.168.1.20")
		own := &sightings{}
		peer := &sightings{}
		m := startMDNS(h.open(), systemClock{}, nil, own.add)
		defer closeMDNS(t, m)
		p := startMDNS(other.open(), systemClock{}, nil, peer.add)
		defer closeMDNS(t, p)

		h.mute(true)
		if err := m.publish(testMDNSAnnouncement()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(n.captured()) == 0 {
			t.Error("the muted host sent nothing")
		}
		if got := own.all(); len(got) != 0 {
			t.Errorf("the muted sender heard %d packets, want none", len(got))
		}
		if got := peer.all(); len(got) != 0 {
			t.Errorf("the other host heard %d packets while muted, want none", len(got))
		}

		h.mute(false)
		if err := m.publish(testMDNSAnnouncement()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := peer.all(); len(got) == 0 {
			t.Error("the other host heard nothing after mute was cleared")
		}
	})
}

// TestMDNSPanicInHeard checks that a panic in heard does not end the receive loop, and that its value is not logged.
func TestMDNSPanicInHeard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		var logs syncBuffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		rec := &sightings{}
		calls := 0
		m := startMDNS(h.open(), systemClock{}, logger, func(s sighting) {
			calls++
			if calls == 1 {
				panic("value-that-must-not-be-logged")
			}
			rec.add(s)
		})
		defer closeMDNS(t, m)
		first := testMDNSAnnouncement()
		second := testMDNSAnnouncement()
		second.instance = "k-1111111111111111"
		p1, err := encodeAnnouncement(first, []netip.Addr{mustAddr("192.168.1.30")})
		if err != nil {
			t.Fatal(err)
		}
		p2, err := encodeAnnouncement(second, []netip.Addr{mustAddr("192.168.1.30")})
		if err != nil {
			t.Fatal(err)
		}
		n.inject(netip.MustParseAddrPort("192.168.1.30:5353"), p1)
		synctest.Wait()
		n.inject(netip.MustParseAddrPort("192.168.1.30:5353"), p2)
		synctest.Wait()
		got := rec.all()
		if len(got) != 1 || got[0].announcement != second {
			t.Errorf("after the panic heard %v, want the second announcement", got)
		}
		if bytes.Contains([]byte(logs.String()), []byte("value-that-must-not-be-logged")) {
			t.Error("the value of the panic reached the log")
		}
	})
}

// TestMDNSCloseTwiceAndBlockedReceive checks that close ends a blocked receive, may be called twice, and
// that publish fails after it.
func TestMDNSCloseTwiceAndBlockedReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newSimNet()
		h := n.host("192.168.1.10")
		m := startMDNS(h.open(), systemClock{}, nil, nil)
		if err := m.close(); err != nil {
			t.Fatal(err)
		}
		if err := m.close(); err != nil {
			t.Fatalf("second close: %v", err)
		}
		err := m.publish(testMDNSAnnouncement())
		var e *Error
		if !errors.As(err, &e) || e.Code != CodeNodeStopped {
			t.Errorf("publish after close = %v, want CodeNodeStopped", err)
		}
	})
}

// TestLocalFailure checks the classification of multicast errors for each system.
func TestLocalFailure(t *testing.T) {
	blocked := &Error{Code: CodeMulticastBlocked, Err: errors.New("blocked")}
	refused := &Error{Code: CodeLocalPermission, Err: errors.New("refused")}
	cases := []struct {
		name string
		goos string
		err  error
		want Code
	}{
		{"permission on linux", "linux", fs.ErrPermission, CodeLocalPermission},
		{"permission on darwin", "darwin", fs.ErrPermission, CodeLocalPermission},
		{"permission on windows", "windows", fs.ErrPermission, CodeLocalPermission},
		{"WSAEACCES on windows", "windows", syscall.Errno(10013), CodeLocalPermission},
		{"WSAEACCES on linux", "linux", syscall.Errno(10013), CodeMulticastBlocked},
		{"EHOSTUNREACH on darwin", "darwin", syscall.EHOSTUNREACH, CodeLocalPermission},
		{"EHOSTUNREACH on linux", "linux", syscall.EHOSTUNREACH, CodeMulticastBlocked},
		{"EHOSTUNREACH on windows", "windows", syscall.EHOSTUNREACH, CodeMulticastBlocked},
		{"other error on windows", "windows", errors.New("other"), CodeMulticastBlocked},
		{"other error on darwin", "darwin", errors.New("other"), CodeMulticastBlocked},
		{"permission inside net.OpError", "linux", &net.OpError{Op: "send", Err: fs.ErrPermission}, CodeLocalPermission},
		{"already refused", "linux", refused, CodeLocalPermission},
		{"already blocked", "darwin", blocked, CodeMulticastBlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := localFailure(tc.goos, tc.err)
			var e *Error
			if !errors.As(got, &e) || e.Code != tc.want {
				t.Fatalf("localFailure = %v, want code %s", got, tc.want)
			}
			if !errors.Is(got, tc.err) {
				t.Error("the classified error does not keep its cause")
			}
		})
	}
	if got := localFailure("linux", nil); got != nil {
		t.Errorf("localFailure of nil = %v, want nil", got)
	}
	if got := localFailure("linux", refused); !errors.Is(got, refused) {
		t.Error("an error that already has a local code is not returned unchanged")
	}
	if got := localFailure("darwin", blocked); !errors.Is(got, blocked) {
		t.Error("an error that already has a local code is not returned unchanged")
	}
}

// TestLocalPermissionRefused checks which errors count as a refusal of the system.
func TestLocalPermissionRefused(t *testing.T) {
	cases := []struct {
		name string
		goos string
		err  error
		want bool
	}{
		{"fs.ErrPermission on linux", "linux", fs.ErrPermission, true},
		{"fs.ErrPermission on windows", "windows", fs.ErrPermission, true},
		{"WSAEACCES on windows", "windows", syscall.Errno(10013), true},
		{"WSAEACCES on linux", "linux", syscall.Errno(10013), false},
		{"EHOSTUNREACH on darwin", "darwin", syscall.EHOSTUNREACH, false},
		{"connection refused on linux", "linux", syscall.ECONNREFUSED, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := permissionRefused(tc.goos, tc.err); got != tc.want {
				t.Errorf("permissionRefused = %v, want %v", got, tc.want)
			}
		})
	}
}
