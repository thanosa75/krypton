package peer

// Inputs: the destination policy (netPolicy, purposeMulticast), a Clock, a logger, the network
// interfaces of the computer and a UDP socket of the system. Outputs: the openLocalNetwork of the
// system, which returns a localNetwork (mdns.go) or an error classified by localFailure. Calls:
// net (ListenConfig, Interfaces, InterfaceByIndex), golang.org/x/net/ipv4, runtime.GOOS and
// startMDNS. The multicast packets are sent on this socket and not through netPolicy.dial, because
// they go to a multicast address (N-42). Nothing here writes to a log except through the logger of
// startMDNS.

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"

	"golang.org/x/net/ipv4"
)

// mdnsGroupIP is the IPv4 group of multicast DNS.
var mdnsGroupIP = net.IPv4(224, 0, 0, 251)

// systemLocalNetwork returns the function that opens local discovery on the computer. It first asks the
// policy for the multicast destination (N-42), then opens the socket and starts the implementation.
// Errors are classified by localFailure.
func systemLocalNetwork(policy *netPolicy, clock Clock, logger *slog.Logger) openLocalNetwork {
	return func(heard func(sighting)) (localNetwork, error) {
		if err := policy.allowed(purposeMulticast, "udp4", net.JoinHostPort(mdnsGroupIP.String(), "5353")); err != nil {
			return nil, localFailure(runtime.GOOS, err)
		}
		conn, err := openMulticastSocket()
		if err != nil {
			return nil, localFailure(runtime.GOOS, err)
		}
		return startMDNS(conn, clock, logger, heard), nil
	}
}

// openMulticastSocket opens the UDP socket of multicast DNS on port 5353.
//
// The address 224.0.0.0:5353 is a multicast prefix, so net.ListenConfig sets address reuse
// (SO_REUSEADDR on Linux, Windows and BSD, and SO_REUSEPORT on BSD) and binds the wildcard address
// of the family. The port is therefore shared with the mDNS service of the system. The code of the
// standard library is in net/sock_posix.go (listenDatagram) and net/sockopt_*.go (setDefaultMulticastSockopts).
// net.ListenMulticastUDP is not used, because it turns multicast loopback off.
// Control messages are not requested, because Windows does not support them.
func openMulticastSocket() (multicastConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", "224.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(pc)
	if err := p.SetMulticastTTL(255); err != nil {
		_ = pc.Close()
		return nil, err
	}
	if err := p.SetMulticastLoopback(true); err != nil {
		_ = pc.Close()
		return nil, err
	}
	return &udpMulticastConn{
		raw:   pc,
		p:     p,
		group: &net.UDPAddr{IP: mdnsGroupIP, Port: mdnsPort},
	}, nil
}

// udpMulticastConn is the real multicastConn: the UDP socket with the group of multicast DNS.
type udpMulticastConn struct {
	raw   net.PacketConn
	p     *ipv4.PacketConn
	group *net.UDPAddr
	mu    sync.Mutex // guards SetMulticastInterface together with WriteTo
}

// interfaces returns the interfaces that can carry multicast on the local link: up, multicast-capable,
// neither loopback nor point-to-point, and with at least one IPv4 address. Interfaces whose addresses
// cannot be read are skipped.
func (c *udpMulticastConn) interfaces() ([]localInterface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []localInterface
	for _, ifi := range all {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 ||
			ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var prefixes []netip.Prefix
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits == 128 {
				ones -= 96
			}
			if ones < 0 || ones > 32 {
				continue
			}
			// The host address stays in the prefix: Contains masks it, and the announcement needs the address itself.
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones))
		}
		if len(prefixes) == 0 {
			continue
		}
		out = append(out, localInterface{index: ifi.Index, prefixes: prefixes})
	}
	return out, nil
}

// join adds the socket to the group on the interface with the given index.
func (c *udpMulticastConn) join(index int) error {
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return err
	}
	return c.p.JoinGroup(ifi, c.group)
}

// send writes the packet to the group on the interface with the given index.
func (c *udpMulticastConn) send(index int, packet []byte) error {
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.p.SetMulticastInterface(ifi); err != nil {
		return err
	}
	_, err = c.p.WriteTo(packet, nil, c.group)
	return err
}

// receive reads one packet. The source is returned as an address and port; an unknown source gives the zero value.
func (c *udpMulticastConn) receive(buf []byte) (int, netip.AddrPort, error) {
	n, _, src, err := c.p.ReadFrom(buf)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	udp, ok := src.(*net.UDPAddr)
	if !ok {
		return n, netip.AddrPort{}, nil
	}
	return n, udp.AddrPort(), nil
}

// close closes the socket. It ends a receive that is blocked.
func (c *udpMulticastConn) close() error {
	return c.raw.Close()
}
