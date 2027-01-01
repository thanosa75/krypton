package peer

// Inputs: the relay regions of the group, the device records that the node
// holds, the https address of the relay list, the router addresses, the TCP
// addresses that local discovery found with a valid tag, the typed or last known
// addresses of a caller, and the network and address of each connection that a
// caller wants to open on the ordinary network, with the purpose of that
// connection. Outputs: connections
// from the dial function, and CodeDestinationRefused errors that name the
// refused address. Calls: net.Dialer.DialContext by default, and the tests
// replace it; net/netip, net/url. Nothing here writes to a log.
//
// N-42: dial is the one function of this package that opens a connection to the
// ordinary network. It allows the destinations of Table 12 and refuses all
// others. It never dials after a refusal. A tunnel address (fd7a:115c:a1e0::/48)
// is always refused. Table 12 allows the addresses with a valid local tag and the
// typed or last known addresses over TCP, for local discovery (purposeLocal).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Default ports of a relay (N-42, Table 12).
const (
	defaultDERPPort = 443
	defaultSTUNPort = 3478
	// defaultListPort is the port of the relay list when its URL has none.
	defaultListPort = 443
)

// Errors that give the cause of a refusal. They hold no value of the caller.
var (
	errTunnel     = errors.New("tunnel addresses never reach the ordinary network")
	errNotAllowed = errors.New("not allowed by the destination policy")
	errListURL    = errors.New("relay list address must be an https URL with a host and a valid port")
)

// NetRelay is one relay of a region, as the group's relay list gives it.
type NetRelay struct {
	Host     string     // host name, or the text of an IP literal
	IPv4     netip.Addr // literal IPv4 address, invalid when none is given
	IPv6     netip.Addr // literal IPv6 address, invalid when none is given
	DERPPort int        // TCP port; 0 means 443
	STUNPort int        // UDP port; 0 means 3478, -1 means that the relay has no STUN
	// CertName is the certificate name of the DERP list. The form sha256-raw:<hex> pins a self-signed certificate.
	CertName string
	// stunOnly marks an entry that the control server gives for STUN alone (control.go).
	stunOnly bool
	// gated marks the entry of a region's current relay, which points at the relay gate (relaygate.go).
	gated bool
}

// derpPort returns the TCP port of the relay.
func (r NetRelay) derpPort() int {
	if r.DERPPort == 0 {
		return defaultDERPPort
	}
	return r.DERPPort
}

// stunPort returns the UDP port of the relay, or -1 when it has none.
func (r NetRelay) stunPort() int {
	switch r.STUNPort {
	case 0:
		return defaultSTUNPort
	default:
		return r.STUNPort
	}
}

// literal returns the literal IP address of the relay for a network family ("4", "6" or "" for any).
func (r NetRelay) literal(family string) (netip.Addr, bool) {
	switch {
	case family == "6":
		return r.IPv6.Unmap(), r.IPv6.IsValid()
	case family == "4":
		return r.IPv4.Unmap(), r.IPv4.IsValid()
	case r.IPv4.IsValid():
		return r.IPv4.Unmap(), true
	default:
		return r.IPv6.Unmap(), r.IPv6.IsValid()
	}
}

// hasAddress reports whether the relay is the destination: by its literal IP
// address, when the destination has one, or else by its host name.
func (r NetRelay) hasAddress(d destination) bool {
	if d.ip.IsValid() {
		return sameAddr(d.ip, r.IPv4) || sameAddr(d.ip, r.IPv6)
	}
	return d.host == normalizeHost(r.Host)
}

// NetRelayRegion is one region of the relay list of a group.
type NetRelayRegion struct {
	ID     uint16 // 0 is not valid; each ID is used once
	Code   string
	Relays []NetRelay
	// later is set by the relay gate on every region but the first of the relay list. It
	// keeps NoMeasureNoHome when the gate leaves out the regions before it (N-48).
	later bool
}

// validateRegions refuses a region with ID 0, a repeated ID, a relay without a
// host, or a port outside its range. The errors name the position of the relay.
func validateRegions(regions []NetRelayRegion) error {
	seen := make(map[uint16]bool, len(regions))
	for i, reg := range regions {
		if reg.ID == 0 {
			return invalidRelays(fmt.Sprintf("region %d has ID 0", i))
		}
		if seen[reg.ID] {
			return invalidRelays(fmt.Sprintf("region %d repeats an ID", i))
		}
		seen[reg.ID] = true
		for j, r := range reg.Relays {
			switch {
			case r.Host == "":
				return invalidRelays(fmt.Sprintf("relay %d of region %d has no host", j, i))
			case r.DERPPort < 0 || r.DERPPort > 65535:
				return invalidRelays(fmt.Sprintf("relay %d of region %d has a DERP port outside 0 to 65535", j, i))
			case r.STUNPort < -1 || r.STUNPort > 65535:
				return invalidRelays(fmt.Sprintf("relay %d of region %d has a STUN port outside -1 to 65535", j, i))
			}
		}
	}
	return nil
}

// invalidRelays returns CodeInvalidArgument with a text that names the problem.
func invalidRelays(problem string) error {
	return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("relay list: %s", problem)}
}

// purpose tells the policy why a connection is opened.
type purpose int

const (
	// purposeRelay is a connection to a relay of the group's list.
	purposeRelay purpose = iota
	// purposeDevice is a connection to an address of a device record.
	purposeDevice
	// purposeList is a connection to the relay list.
	purposeList
	// purposeMulticast is local discovery, on UDP to a multicast address.
	purposeMulticast
	// purposeRouter is port mapping with the local router.
	purposeRouter
	// purposeLocal is a TCP connection to an address that local discovery found with a valid
	// tag, or to a typed or last known address (Table 12, N-39).
	purposeLocal
)

// dialFunc opens a connection. The default is net.Dialer.DialContext.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// netPolicy holds what the destination policy allows. It is safe for concurrent use.
type netPolicy struct {
	mu       sync.Mutex
	relays   []NetRelay
	devices  map[netip.AddrPort]struct{} // exact addresses of the devices
	listHost string                      // normalised host of the relay list; "" when none is set
	listPort uint16
	routers  map[netip.Addr]struct{}
	local    map[netip.AddrPort]struct{} // addresses that local discovery found with a valid tag
	typed    map[netip.AddrPort]struct{} // typed or last known addresses
	dialer   dialFunc
}

// newNetPolicy returns a policy that allows nothing, and dials with net.Dialer.
func newNetPolicy() *netPolicy {
	return &netPolicy{
		devices: map[netip.AddrPort]struct{}{},
		routers: map[netip.Addr]struct{}{},
		local:   map[netip.AddrPort]struct{}{},
		typed:   map[netip.AddrPort]struct{}{},
		dialer:  (&net.Dialer{}).DialContext,
	}
}

// usableLocal reports whether an address can be dialled for local discovery: it is valid, its port is not 0,
// and it is neither unspecified nor multicast.
func usableLocal(ap netip.AddrPort) bool {
	return ap.IsValid() && ap.Port() != 0 && !ap.Addr().IsUnspecified() && !ap.Addr().IsMulticast()
}

// setLocal replaces the addresses with a valid local tag. Unusable entries are skipped.
func (n *netPolicy) setLocal(addrs []netip.AddrPort) {
	set := make(map[netip.AddrPort]struct{}, len(addrs))
	for _, ap := range addrs {
		if usableLocal(ap) {
			set[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = struct{}{}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.local = set
}

// addTyped adds one typed or last known address. An unusable address gives CodeInvalidArgument.
func (n *netPolicy) addTyped(addr netip.AddrPort) error {
	if !usableLocal(addr) {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("address %s is not a usable device address", addr.Addr())}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.typed[netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())] = struct{}{}
	return nil
}

// setRelays replaces the relays of the group. It refuses an invalid list and keeps the old one.
func (n *netPolicy) setRelays(regions []NetRelayRegion) error {
	if err := validateRegions(regions); err != nil {
		return err
	}
	var relays []NetRelay
	for _, reg := range regions {
		relays = append(relays, reg.Relays...)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.relays = relays
	return nil
}

// setDevices replaces the device addresses. It validates every device first and keeps the old list when one fails.
func (n *netPolicy) setDevices(devices []NetDevice) error {
	set := make(map[netip.AddrPort]struct{})
	for _, d := range devices {
		if err := d.validate(); err != nil {
			return err
		}
		for _, ap := range d.Addresses {
			set[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = struct{}{}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.devices = set
	return nil
}

// setListAddress sets the host and port of the relay list from its https URL.
// The port defaults to 443. Any other scheme, or a URL without a host, gives CodeInvalidArgument.
func (n *netPolicy) setListAddress(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return &Error{Code: CodeInvalidArgument, Err: errListURL}
	}
	port := uint16(defaultListPort)
	if text := u.Port(); text != "" {
		v, err := parsePort(text)
		if err != nil {
			return &Error{Code: CodeInvalidArgument, Err: errListURL}
		}
		port = v
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listHost = normalizeHost(u.Hostname())
	n.listPort = port
	return nil
}

// setRouters replaces the addresses of the local router.
func (n *netPolicy) setRouters(addrs []netip.Addr) {
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			set[a.Unmap()] = struct{}{}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routers = set
}

// allowed returns nil when the policy allows the connection, else CodeDestinationRefused.
func (n *netPolicy) allowed(p purpose, network, address string) error {
	_, err := n.resolve(p, network, address)
	return err
}

// dial calls allowed first and opens the connection only when it is allowed.
func (n *netPolicy) dial(ctx context.Context, p purpose, network, address string) (net.Conn, error) {
	target, err := n.resolve(p, network, address)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	dial := n.dialer
	n.mu.Unlock()
	return dial(ctx, network, target)
}

// resolve returns the address to dial for an allowed connection. A relay that
// is named by a host and has a literal IP address is dialled at the IP address,
// so that no name lookup is needed.
func (n *netPolicy) resolve(p purpose, network, address string) (string, error) {
	d, err := parseDestination(network, address)
	if err != nil {
		return "", refused(address, err)
	}
	if d.ip.IsValid() && tunnelNetwork.Contains(d.ip) {
		return "", refused(address, errTunnel)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if target, ok := n.allow(p, d); ok {
		return target, nil
	}
	return "", refused(address, errNotAllowed)
}

// allow applies the rows of Table 12 for one purpose. The caller holds n.mu.
func (n *netPolicy) allow(p purpose, d destination) (string, bool) {
	switch p {
	case purposeRelay:
		return n.relayTarget(d)
	case purposeDevice:
		if d.ip.IsValid() {
			if _, ok := n.devices[netip.AddrPortFrom(d.ip, d.port)]; ok {
				return d.hostPort(), true
			}
		}
	case purposeList:
		if d.proto == "tcp" && n.listHost != "" && d.host == n.listHost && d.port == n.listPort {
			return d.hostPort(), true
		}
	case purposeMulticast:
		if d.proto == "udp" && d.ip.IsValid() && d.ip.IsMulticast() {
			return d.hostPort(), true
		}
	case purposeRouter:
		if _, ok := n.routers[d.ip]; ok && d.ip.IsValid() {
			return d.hostPort(), true
		}
	case purposeLocal:
		if d.proto == "tcp" && d.ip.IsValid() {
			key := netip.AddrPortFrom(d.ip, d.port)
			_, local := n.local[key]
			_, typed := n.typed[key]
			if local || typed {
				return d.hostPort(), true
			}
		}
	}
	return "", false
}

// relayTarget allows a relay on its DERP port over TCP and on its STUN port over UDP.
// The caller holds n.mu.
func (n *netPolicy) relayTarget(d destination) (string, bool) {
	for _, r := range n.relays {
		port := -1
		switch d.proto {
		case "tcp":
			port = r.derpPort()
		case "udp":
			port = r.stunPort()
		}
		if int(d.port) != port || !r.hasAddress(d) {
			continue
		}
		if d.ip.IsValid() {
			return d.hostPort(), true
		}
		if ip, ok := r.literal(d.family); ok {
			return net.JoinHostPort(ip.String(), d.portText()), true
		}
		return d.hostPort(), true
	}
	return "", false
}

// destination is a parsed network and address.
type destination struct {
	proto  string     // "tcp" or "udp"
	family string     // "4", "6", or "" as in the network name
	host   string     // normalised host name, or the text of the IP literal
	ip     netip.Addr // unmapped IP literal; invalid when the host is a name
	port   uint16
}

// portText returns the port as decimal text.
func (d destination) portText() string {
	return strconv.FormatUint(uint64(d.port), 10)
}

// hostPort returns the address with its port, as net.Dial takes it.
func (d destination) hostPort() string {
	return net.JoinHostPort(d.host, d.portText())
}

// parsePort reads a TCP or UDP port in 1 to 65535.
func parsePort(text string) (uint16, error) {
	v, err := strconv.ParseUint(text, 10, 16)
	if err != nil || v == 0 {
		return 0, errors.New("port is not in 1 to 65535")
	}
	return uint16(v), nil
}

// parseDestination reads a network such as tcp or udp6 and an address host:port.
// Any other form is an error.
func parseDestination(network, address string) (destination, error) {
	var d destination
	var rest string
	switch {
	case strings.HasPrefix(network, "tcp"):
		d.proto, rest = "tcp", network[len("tcp"):]
	case strings.HasPrefix(network, "udp"):
		d.proto, rest = "udp", network[len("udp"):]
	default:
		return d, fmt.Errorf("network %q is not tcp or udp", network)
	}
	switch rest {
	case "":
	case "4", "6":
		d.family = rest
	default:
		return d, fmt.Errorf("network %q is not tcp or udp", network)
	}
	host, text, err := net.SplitHostPort(address)
	if err != nil {
		return d, errors.New("address is not host:port")
	}
	port, err := parsePort(text)
	if err != nil {
		return d, err
	}
	if host == "" {
		return d, errors.New("address has no host")
	}
	d.port = port
	if ip, err := netip.ParseAddr(host); err == nil {
		d.ip = ip.Unmap()
		d.host = d.ip.String()
	} else {
		d.host = normalizeHost(host)
	}
	return d, nil
}

// normalizeHost compares host names without regard to case and to a trailing dot.
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// sameAddr reports whether b is a valid address equal to a, with IPv4-mapped addresses unmapped.
func sameAddr(a, b netip.Addr) bool {
	return b.IsValid() && a == b.Unmap()
}

// refused returns CodeDestinationRefused, and its text names the address.
func refused(address string, cause error) error {
	return &Error{Code: CodeDestinationRefused, Err: fmt.Errorf("destination %s: %w", address, cause)}
}
