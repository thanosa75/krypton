package peer

// Inputs: a multicastConn of mdnssocket.go, or a simulated one in the tests; the
// announcement of this device; a Clock; a logger; the function that receives the
// sightings. Outputs: the DNS packets of N-36 and N-37 (encodeAnnouncement,
// encodeLocalQuery), the decoded announcements of a received packet
// (decodeLocalPacket), the localNetwork that Discovery uses, and the classification
// of multicast errors (localFailure). Calls: golang.org/x/net/dns/dnsmessage,
// parseAnnouncement and the Clock. The packets carry only the fields of Table 9:
// the device identifier, the group name and the names of people never go into them,
// and nothing is written to a log except the kind of an error. The log lines of this
// file never hold a tag, a salt or the content of a packet.

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// KR-006 was deferred and chose no implementation (VD-44). The working default, VD-59, is one Go
// implementation of multicast DNS over IPv4 for macOS, Windows and Linux: this file and mdnssocket.go.
// A system Bonjour implementation (needed on iOS, GAP-23) would replace it behind localNetwork.

// sighting is one announcement heard on the local network, and where it came from.
type sighting struct {
	announcement announcement
	address      netip.AddrPort // source address of the packet with the announced port
}

// localNetwork is the one interface between Discovery and the system.
// KR-006 was deferred and chose nothing. VD-59 uses this one implementation on macOS, Windows and Linux;
// a system Bonjour implementation (needed on iOS, GAP-23) would replace it here.
type localNetwork interface {
	// publish replaces the announcement of this device, sends it, and asks the other devices to announce themselves. It may be called again with the same value.
	publish(a announcement) error
	// addresses returns the current own addresses on which announcements are sent, sorted.
	addresses() ([]netip.Addr, error)
	// close stops sending and receiving and returns after its goroutine has ended. It may be called twice.
	close() error
}

// openLocalNetwork starts an implementation. heard is called from one goroutine, for the own announcement too, and must not block.
type openLocalNetwork func(heard func(sighting)) (localNetwork, error)

// localInterface holds the IPv4 addresses of one interface with their masks.
type localInterface struct {
	index    int
	prefixes []netip.Prefix
}

// multicastConn is the lower seam of the multicast implementation. Tests simulate it.
type multicastConn interface {
	interfaces() ([]localInterface, error) // usable interfaces only
	join(index int) error
	send(index int, packet []byte) error
	receive(buf []byte) (n int, from netip.AddrPort, err error)
	close() error // ends a blocked receive
}

// Constants of multicast DNS (RFC 6762) as used by N-36 to N-39.
const (
	mdnsPort         = 5353
	mdnsTTL          = 120 // seconds, on every record
	maxMDNSPacket    = 9000
	maxMDNSRecords   = 64 // records read per message
	maxMDNSInstances = 4  // announcements taken per message
	mdnsAnswerGap    = time.Second
)

// flushClass is the class IN with the cache-flush bit, used by SRV, TXT and A records.
const flushClass = dnsmessage.Class(0x8001)

// errNoLocalInterface is the cause of CodeMulticastBlocked when no interface can carry multicast.
var errNoLocalInterface = errors.New("no interface with an IPv4 address and multicast")

// errLocalClosed is the cause of CodeNodeStopped when the local network is closed.
var errLocalClosed = errors.New("local network is closed")

// localServiceName is the service type in its domain, as a fully qualified name with the final dot.
const localServiceName = localServiceType + "." + localDomain

// encodeAnnouncement packs the announcement of a device with the given IPv4 addresses (N-36, Table 9).
// The message has ID 0, the flags Response and Authoritative, and no question. Its answers have TTL 120:
// PTR from the service type to the instance; SRV and TXT of the instance; one A record of the host name
// for each address. Nothing else is in the message.
func encodeAnnouncement(a announcement, addrs []netip.Addr) ([]byte, error) {
	if a.port == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("announced port is 0")}
	}
	service, err := dnsmessage.NewName(localServiceName)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: err}
	}
	instance, err := dnsmessage.NewName(a.instance + "." + localServiceName)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: err}
	}
	host, err := dnsmessage.NewName(a.instance + "." + localDomain)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: err}
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Authoritative: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: service, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: mdnsTTL},
				Body:   &dnsmessage.PTRResource{PTR: instance},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: instance, Type: dnsmessage.TypeSRV, Class: flushClass, TTL: mdnsTTL},
				Body:   &dnsmessage.SRVResource{Priority: 0, Weight: 0, Port: a.port, Target: host},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: instance, Type: dnsmessage.TypeTXT, Class: flushClass, TTL: mdnsTTL},
				Body:   &dnsmessage.TXTResource{TXT: a.txt()},
			},
		},
	}
	for _, addr := range addrs {
		if !addr.Is4() {
			return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("address %s is not IPv4", addr)}
		}
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: host, Type: dnsmessage.TypeA, Class: flushClass, TTL: mdnsTTL},
			Body:   &dnsmessage.AResource{A: addr.As4()},
		})
	}
	return msg.Pack()
}

// encodeLocalQuery packs a query with one PTR question for the service type, class IN, ID 0.
func encodeLocalQuery() ([]byte, error) {
	service, err := dnsmessage.NewName(localServiceName)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: err}
	}
	msg := dnsmessage.Message{
		Questions: []dnsmessage.Question{{Name: service, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
	}
	return msg.Pack()
}

// decodeLocalPacket reads a received message. It never panics and never returns an error. asked is true
// for a query that holds a PTR or ANY question for the service type. For a response it reads the answers
// and the additionals, skips the authorities, and reads at most maxMDNSRecords records. It keeps the SRV
// and TXT records of names of the form <label>._krypton-peer._tcp.local. and parses the announcement of
// each instance that has both. A record with TTL 0 or another class is ignored. On a parse error it
// returns what was complete up to there. At most maxMDNSInstances announcements are returned, in the
// order of appearance.
func decodeLocalPacket(packet []byte) (found []announcement, asked bool) {
	var p dnsmessage.Parser
	h, err := p.Start(packet)
	if err != nil {
		return nil, false
	}
	if !h.Response {
		return nil, queryAsksLocal(&p)
	}
	return readLocalResponse(&p), false
}

// queryAsksLocal reads the questions of a query, at most maxMDNSRecords of them, and reports whether one
// asks for the service type with a PTR or ANY question of class IN.
func queryAsksLocal(p *dnsmessage.Parser) bool {
	for range maxMDNSRecords {
		q, err := p.Question()
		if err != nil {
			return false
		}
		if (q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL) &&
			q.Class&0x7fff == dnsmessage.ClassINET && strings.EqualFold(q.Name.String(), localServiceName) {
			return true
		}
	}
	return false
}

// localRecords collects the SRV and TXT records of the instances of one message.
type localRecords struct {
	budget int                 // records that may still be read
	order  []string            // instance labels in order of first appearance
	srv    map[string]uint16   // port by instance label
	txt    map[string][]string // TXT strings by instance label
}

// readLocalResponse reads the sections of a response and returns the announcements it holds.
// The questions are skipped. Answers and additionals count against maxMDNSRecords.
func readLocalResponse(p *dnsmessage.Parser) []announcement {
	r := &localRecords{budget: maxMDNSRecords, srv: map[string]uint16{}, txt: map[string][]string{}}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}
	if r.read(p.Answer) && p.SkipAllAuthorities() == nil {
		r.read(p.Additional)
	}
	return r.announcements()
}

// read reads the records of one section with next until the section ends, a parse error occurs, or the
// budget is used up. It reports whether the section was read to its end.
func (r *localRecords) read(next func() (dnsmessage.Resource, error)) bool {
	for r.budget > 0 {
		res, err := next()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return true
		}
		if err != nil {
			return false
		}
		r.budget--
		r.add(res)
	}
	return false
}

// add keeps an SRV or TXT record of an instance name. Other records, records with TTL 0 and records of
// another class are ignored. The first record of each kind counts.
func (r *localRecords) add(res dnsmessage.Resource) {
	if res.Header.Class&0x7fff != dnsmessage.ClassINET || res.Header.TTL == 0 {
		return
	}
	label, ok := instanceLabel(strings.ToLower(res.Header.Name.String()))
	if !ok {
		return
	}
	switch body := res.Body.(type) {
	case *dnsmessage.SRVResource:
		r.note(label)
		if _, seen := r.srv[label]; !seen {
			r.srv[label] = body.Port
		}
	case *dnsmessage.TXTResource:
		r.note(label)
		if _, seen := r.txt[label]; !seen {
			r.txt[label] = body.TXT
		}
	}
}

// note remembers the order of appearance of an instance label.
func (r *localRecords) note(label string) {
	if !slices.Contains(r.order, label) {
		r.order = append(r.order, label)
	}
}

// announcements parses each instance that has both an SRV and a TXT record, in order of appearance, and
// returns at most maxMDNSInstances of the valid ones.
func (r *localRecords) announcements() []announcement {
	var out []announcement
	for _, label := range r.order {
		if len(out) == maxMDNSInstances {
			break
		}
		port, hasSRV := r.srv[label]
		txt, hasTXT := r.txt[label]
		if !hasSRV || !hasTXT {
			continue
		}
		if a, ok := parseAnnouncement(label, port, txt); ok {
			out = append(out, a)
		}
	}
	return out
}

// instanceLabel returns the label of a name of the form <label>._krypton-peer._tcp.local. The name is
// lowercase. A label with a dot or an escape character is not accepted.
func instanceLabel(name string) (string, bool) {
	label, ok := strings.CutSuffix(name, "."+localServiceName)
	if !ok || label == "" || strings.ContainsAny(label, ".\\") {
		return "", false
	}
	return label, true
}

// mdnsNetwork implements localNetwork over a multicastConn.
type mdnsNetwork struct {
	conn   multicastConn
	clock  Clock
	logger *slog.Logger
	heard  func(sighting)

	closeOnce sync.Once
	closing   chan struct{} // closed by close
	done      chan struct{} // closed when the receive goroutine has ended

	mu          sync.Mutex
	own         announcement
	hasOwn      bool
	ifaces      []localInterface // from the last publish, or the last refresh
	lastSent    time.Time        // time of the last sending, for the answer limit
	hasSent     bool
	refreshedAt time.Time // time of the last refresh of ifaces on behalf of a source
	closed      bool
}

// startMDNS starts the receive goroutine of a multicast connection. heard is called for every
// announcement that the packets of the local link hold, the own one included.
func startMDNS(conn multicastConn, clock Clock, logger *slog.Logger, heard func(sighting)) *mdnsNetwork {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if heard == nil {
		heard = func(sighting) {}
	}
	m := &mdnsNetwork{
		conn:    conn,
		clock:   clock,
		logger:  logger,
		heard:   heard,
		closing: make(chan struct{}),
		done:    make(chan struct{}),
	}
	go m.run()
	return m
}

// publish stores the announcement, joins the group on each interface, sends the announcement with the
// addresses of that interface only, and then sends a query. It returns nil when the announcement was
// sent on at least one interface. With no usable interface it gives CodeMulticastBlocked. Otherwise it
// returns the classified send error, or CodeLocalPermission when one of the errors is a refusal.
func (m *mdnsNetwork) publish(a announcement) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return &Error{Code: CodeNodeStopped, Err: errLocalClosed}
	}
	m.own = a
	m.hasOwn = true
	m.mu.Unlock()

	ifaces, err := m.conn.interfaces()
	if err != nil {
		return localFailure(runtime.GOOS, err)
	}
	m.mu.Lock()
	m.ifaces = ifaces
	m.mu.Unlock()
	if len(ifaces) == 0 {
		return &Error{Code: CodeMulticastBlocked, Err: errNoLocalInterface}
	}

	m.mu.Lock()
	m.lastSent = m.clock.Now()
	m.hasSent = true
	m.mu.Unlock()

	var sent bool
	var failures []error
	for _, ifc := range ifaces {
		if err := m.conn.join(ifc.index); err != nil {
			// A join error does not stop the sending: an interface that is already joined reports one.
			m.logger.Debug("local network join failed", "interface", ifc.index, "err", err)
			failures = append(failures, err)
		}
		if err := m.sendOn(ifc, a, true); err != nil {
			failures = append(failures, err)
			continue
		}
		sent = true
	}
	if sent {
		return nil
	}
	return firstFailure(failures)
}

// firstFailure classifies a list of multicast errors. A refusal of the system is returned in preference to the others.
func firstFailure(failures []error) error {
	var first error
	for _, f := range failures {
		c := localFailure(runtime.GOOS, f)
		var e *Error
		if errors.As(c, &e) && e.Code == CodeLocalPermission {
			return c
		}
		if first == nil {
			first = c
		}
	}
	return first
}

// sendOn sends the announcement with the addresses of one interface, and a query when query is set.
func (m *mdnsNetwork) sendOn(ifc localInterface, a announcement, query bool) error {
	addrs := make([]netip.Addr, 0, len(ifc.prefixes))
	for _, p := range ifc.prefixes {
		addrs = append(addrs, p.Addr())
	}
	packet, err := encodeAnnouncement(a, addrs)
	if err != nil {
		return err
	}
	if err := m.conn.send(ifc.index, packet); err != nil {
		return err
	}
	if !query {
		return nil
	}
	q, err := encodeLocalQuery()
	if err != nil {
		return err
	}
	return m.conn.send(ifc.index, q)
}

// addresses returns the IPv4 addresses of the usable interfaces, sorted and without repeats.
func (m *mdnsNetwork) addresses() ([]netip.Addr, error) {
	ifaces, err := m.conn.interfaces()
	if err != nil {
		return nil, localFailure(runtime.GOOS, err)
	}
	var out []netip.Addr
	for _, ifc := range ifaces {
		for _, p := range ifc.prefixes {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

// close stops the receive goroutine and the connection. It is idempotent and waits for the goroutine.
func (m *mdnsNetwork) close() error {
	var err error
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.closing)
		err = m.conn.close()
	})
	<-m.done
	return err
}

// run receives packets until the network is closed. A receive error is logged at debug level, and the
// receive is tried again after one second of the clock.
func (m *mdnsNetwork) run() {
	defer close(m.done)
	buf := make([]byte, maxMDNSPacket)
	for {
		n, from, err := m.conn.receive(buf)
		if err != nil {
			if m.isClosing() {
				return
			}
			m.logger.Debug("local network receive failed", "err", err)
			if !m.pause() {
				return
			}
			continue
		}
		m.handle(buf[:n], from)
	}
}

// isClosing reports whether close has been called.
func (m *mdnsNetwork) isClosing() bool {
	select {
	case <-m.closing:
		return true
	default:
		return false
	}
}

// pause waits one second of the clock. It returns false when the network is closed first.
func (m *mdnsNetwork) pause() bool {
	wake := make(chan struct{}, 1)
	stop := m.clock.AfterFunc(time.Second, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	defer stop()
	select {
	case <-wake:
		return true
	case <-m.closing:
		return false
	}
}

// handle processes one packet. A packet is dropped unless its source port is 5353 and its source is an
// IPv4 address of a current interface (RFC 6762 section 11, the local link). Each announcement of the
// packet is passed to heard with the source address and the announced port. Addresses in A records are
// never used: a forged one could point outside the local network. A query is answered with the stored
// announcement, at most once per mdnsAnswerGap. A panic is recovered and logged without its value.
func (m *mdnsNetwork) handle(packet []byte, from netip.AddrPort) {
	defer func() {
		if r := recover(); r != nil {
			m.logger.Warn("local network packet dropped after an internal failure")
		}
	}()
	src := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if src.Port() != mdnsPort || !src.Addr().Is4() || !m.onLink(src.Addr()) {
		return
	}
	found, asked := decodeLocalPacket(packet)
	for _, a := range found {
		m.heard(sighting{announcement: a, address: netip.AddrPortFrom(src.Addr(), a.port)})
	}
	if asked {
		m.answer()
	}
}

// onLink reports whether addr is inside a prefix of a current interface. The list is refreshed when addr does
// not fit, at most once per second.
func (m *mdnsNetwork) onLink(addr netip.Addr) bool {
	m.mu.Lock()
	if prefixesContain(m.ifaces, addr) {
		m.mu.Unlock()
		return true
	}
	now := m.clock.Now()
	if !m.refreshedAt.IsZero() && now.Sub(m.refreshedAt) < time.Second {
		m.mu.Unlock()
		return false
	}
	m.refreshedAt = now
	m.mu.Unlock()

	ifaces, err := m.conn.interfaces()
	if err != nil {
		m.logger.Debug("local network interfaces failed", "err", err)
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ifaces = ifaces
	return prefixesContain(ifaces, addr)
}

// prefixesContain reports whether one prefix of the interfaces contains addr.
func prefixesContain(ifaces []localInterface, addr netip.Addr) bool {
	for _, ifc := range ifaces {
		for _, p := range ifc.prefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// answer sends the stored announcement on every interface of the cache, without a query, when one has been
// stored and at least mdnsAnswerGap has passed since the last sending.
func (m *mdnsNetwork) answer() {
	now := m.clock.Now()
	m.mu.Lock()
	if !m.hasOwn || (m.hasSent && now.Sub(m.lastSent) < mdnsAnswerGap) {
		m.mu.Unlock()
		return
	}
	a := m.own
	ifaces := m.ifaces
	m.lastSent = now
	m.hasSent = true
	m.mu.Unlock()

	for _, ifc := range ifaces {
		if err := m.sendOn(ifc, a, false); err != nil {
			m.logger.Debug("local network answer failed", "interface", ifc.index, "err", err)
		}
	}
}

// localFailure classifies an error of the multicast side. It returns nil for nil. An error that already is an
// *Error of CodeLocalPermission or CodeMulticastBlocked is returned unchanged. CodeLocalPermission is returned
// when permissionRefused reports a refusal, and on darwin for EHOSTUNREACH: macOS refuses the local network
// with this error when multicast is sent. That case has not been verified on a Mac; the manual check of
// KR-048 covers it. Anything else gives CodeMulticastBlocked. Do NOT use localFailure for the errors of a
// unicast dial: there EHOSTUNREACH also means that the other device is switched off. dialFailure of
// discovery.go does that.
func localFailure(goos string, err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) && (e.Code == CodeLocalPermission || e.Code == CodeMulticastBlocked) {
		return err
	}
	if permissionRefused(goos, err) || (goos == "darwin" && errors.Is(err, syscall.EHOSTUNREACH)) {
		return &Error{Code: CodeLocalPermission, Err: err}
	}
	return &Error{Code: CodeMulticastBlocked, Err: err}
}

// permissionRefused reports whether err is a refusal of the system: fs.ErrPermission, or on windows WSAEACCES (10013).
func permissionRefused(goos string, err error) bool {
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	return goos == "windows" && errors.Is(err, syscall.Errno(10013))
}
