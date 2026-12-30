package peer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// dialRecorder replaces the dial function. It records each address and returns one end of a pipe.
type dialRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *dialRecorder) dial(_ context.Context, network, address string) (net.Conn, error) {
	r.mu.Lock()
	r.calls = append(r.calls, network+" "+address)
	r.mu.Unlock()
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

// count returns the number of dials so far.
func (r *dialRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// last returns the last recorded dial, or "" when there is none.
func (r *dialRecorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) == 0 {
		return ""
	}
	return r.calls[len(r.calls)-1]
}

// testPolicy returns a policy with two relays, a relay list, one device and a router, and a recorder for its dials.
func testPolicy(t *testing.T) (*netPolicy, *dialRecorder) {
	t.Helper()
	n := newNetPolicy()
	rec := &dialRecorder{}
	n.dialer = rec.dial
	regions := []NetRelayRegion{
		{ID: 1, Code: "test-a", Relays: []NetRelay{{
			Host: "relay-a.test",
			IPv4: netip.MustParseAddr("192.0.2.10"),
			IPv6: netip.MustParseAddr("2001:db8::10"),
		}}},
		{ID: 2, Code: "test-b", Relays: []NetRelay{{
			Host:     "relay-b.test",
			IPv4:     netip.MustParseAddr("198.51.100.20"),
			DERPPort: 8443,
			STUNPort: -1,
		}}},
	}
	if err := n.setRelays(regions); err != nil {
		t.Fatal(err)
	}
	if err := n.setListAddress("https://list.test/relays.json"); err != nil {
		t.Fatal(err)
	}
	if err := n.setDevices([]NetDevice{testDevice()}); err != nil {
		t.Fatal(err)
	}
	n.setRouters([]netip.Addr{netip.MustParseAddr("192.168.1.1")})
	n.setLocal([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.70:41641")})
	if err := n.addTyped(netip.MustParseAddrPort("198.51.100.80:41641")); err != nil {
		t.Fatal(err)
	}
	return n, rec
}

// testDevice returns a device with one IPv4 and one IPv6 address.
func testDevice() NetDevice {
	return NetDevice{
		ID:           DeviceID{1},
		NetworkKey:   [32]byte{2},
		DiscoveryKey: [32]byte{3},
		Addresses: []netip.AddrPort{
			netip.MustParseAddrPort("192.0.2.50:41641"),
			netip.MustParseAddrPort("[2001:db8::50]:41641"),
		},
	}
}

// TestPolicyTable checks every row of Table 12 of PEER_NETWORK_SPEC.md, and the refusals that follow from them.
func TestPolicyTable(t *testing.T) {
	tests := []struct {
		name     string
		p        purpose
		network  string
		address  string
		ok       bool
		dialAddr string // the address that dial opens, when ok
	}{
		// Relays of the group's list (Table 12, first row).
		{"relay by name, DERP port", purposeRelay, "tcp", "relay-a.test:443", true, "192.0.2.10:443"},
		{"relay by IPv4 literal", purposeRelay, "tcp", "192.0.2.10:443", true, "192.0.2.10:443"},
		{"relay by IPv6 literal", purposeRelay, "tcp", "[2001:db8::10]:443", true, "[2001:db8::10]:443"},
		{"relay by name over tcp6 dials its IPv6", purposeRelay, "tcp6", "relay-a.test:443", true, "[2001:db8::10]:443"},
		{"relay by name over tcp4 dials its IPv4", purposeRelay, "tcp4", "relay-a.test:443", true, "192.0.2.10:443"},
		{"relay name in other case with trailing dot", purposeRelay, "tcp", "RELAY-A.test.:443", true, "192.0.2.10:443"},
		{"relay by IPv4-mapped IPv6 literal", purposeRelay, "tcp", "[::ffff:192.0.2.10]:443", true, "192.0.2.10:443"},
		{"relay STUN port, UDP", purposeRelay, "udp", "relay-a.test:3478", true, "192.0.2.10:3478"},
		{"relay STUN port over TCP refused", purposeRelay, "tcp", "relay-a.test:3478", false, ""},
		{"relay DERP port over UDP refused", purposeRelay, "udp", "relay-a.test:443", false, ""},
		{"relay with its own DERP port", purposeRelay, "tcp", "198.51.100.20:8443", true, "198.51.100.20:8443"},
		{"relay on the default DERP port refused when it has another", purposeRelay, "tcp", "relay-b.test:443", false, ""},
		{"relay without STUN refused on UDP 3478", purposeRelay, "udp", "relay-b.test:3478", false, ""},
		{"relay host not in the list refused", purposeRelay, "tcp", "other.test:443", false, ""},
		{"relay wrong port refused", purposeRelay, "tcp", "relay-a.test:444", false, ""},

		// Devices: exact IP and port only.
		{"device address, TCP", purposeDevice, "tcp", "192.0.2.50:41641", true, "192.0.2.50:41641"},
		{"device address, UDP", purposeDevice, "udp", "192.0.2.50:41641", true, "192.0.2.50:41641"},
		{"device IPv6 address", purposeDevice, "udp", "[2001:db8::50]:41641", true, "[2001:db8::50]:41641"},
		{"device IPv4-mapped address", purposeDevice, "udp", "[::ffff:192.0.2.50]:41641", true, "192.0.2.50:41641"},
		{"device other port refused", purposeDevice, "udp", "192.0.2.50:41642", false, ""},
		{"device other address refused", purposeDevice, "tcp", "192.0.2.51:41641", false, ""},
		{"device by name refused", purposeDevice, "tcp", "device.test:41641", false, ""},

		// The relay list: its host and port only, over TCP.
		{"relay list", purposeList, "tcp", "list.test:443", true, "list.test:443"},
		{"relay list in other port refused", purposeList, "tcp", "list.test:8443", false, ""},
		{"relay list over UDP refused", purposeList, "udp", "list.test:443", false, ""},
		{"relay list host is not a relay", purposeRelay, "tcp", "list.test:443", false, ""},
		{"relay list host is not a device", purposeDevice, "tcp", "list.test:443", false, ""},

		// Multicast, for local discovery: UDP to a multicast address only.
		{"multicast IPv4", purposeMulticast, "udp", "224.0.0.251:5353", true, "224.0.0.251:5353"},
		{"multicast IPv6", purposeMulticast, "udp", "[ff02::fb]:5353", true, "[ff02::fb]:5353"},
		{"multicast over TCP refused", purposeMulticast, "tcp", "224.0.0.251:5353", false, ""},
		{"unicast UDP for multicast refused", purposeMulticast, "udp", "192.0.2.50:5353", false, ""},

		// The local router, for port mapping.
		{"router, NAT-PMP port", purposeRouter, "udp", "192.168.1.1:5351", true, "192.168.1.1:5351"},
		{"router, UPnP port", purposeRouter, "tcp", "192.168.1.1:1900", true, "192.168.1.1:1900"},
		{"router IPv4-mapped", purposeRouter, "udp", "[::ffff:192.168.1.1]:5351", true, "192.168.1.1:5351"},
		{"router is not a device", purposeDevice, "udp", "192.168.1.1:5351", false, ""},
		{"router is not a relay", purposeRelay, "udp", "192.168.1.1:3478", false, ""},
		{"other host on the router's network refused", purposeRouter, "udp", "192.168.1.2:5351", false, ""},

		// Local discovery: TCP to an address with a valid local tag, or to a typed address (N-39, Table 12).
		{"local address, TCP", purposeLocal, "tcp", "192.0.2.70:41641", true, "192.0.2.70:41641"},
		{"local address, IPv4-mapped form", purposeLocal, "tcp", "[::ffff:192.0.2.70]:41641", true, "192.0.2.70:41641"},
		{"typed address, TCP", purposeLocal, "tcp", "198.51.100.80:41641", true, "198.51.100.80:41641"},
		{"typed address, tcp4", purposeLocal, "tcp4", "198.51.100.80:41641", true, "198.51.100.80:41641"},
		{"local address, UDP refused", purposeLocal, "udp", "192.0.2.70:41641", false, ""},
		{"local address, other port refused", purposeLocal, "tcp", "192.0.2.70:41642", false, ""},
		{"local address by name refused", purposeLocal, "tcp", "device.test:41641", false, ""},
		{"local address is not a device", purposeDevice, "tcp", "192.0.2.70:41641", false, ""},
		{"typed address is not a device", purposeDevice, "tcp", "198.51.100.80:41641", false, ""},
		{"address of another purpose is not local", purposeLocal, "tcp", "192.0.2.50:41641", false, ""},

		// Everything else.
		{"public DNS refused", purposeRelay, "udp", "8.8.8.8:53", false, ""},
		{"public DNS refused for multicast", purposeMulticast, "udp", "8.8.8.8:53", false, ""},
		{"unknown network refused", purposeRelay, "unix", "relay-a.test:443", false, ""},
		{"sctp refused", purposeRelay, "sctp", "relay-a.test:443", false, ""},
		{"address without port refused", purposeRelay, "tcp", "relay-a.test", false, ""},
		{"port 0 refused", purposeDevice, "tcp", "192.0.2.50:0", false, ""},
		{"port above 65535 refused", purposeRelay, "tcp", "relay-a.test:70000", false, ""},
		{"empty host refused", purposeDevice, "tcp", ":41641", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, rec := testPolicy(t)
			conn, err := n.dial(t.Context(), tt.p, tt.network, tt.address)
			if tt.ok {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				_ = conn.Close()
				if got, want := rec.last(), tt.network+" "+tt.dialAddr; got != want {
					t.Errorf("dialled %q, want %q", got, want)
				}
				return
			}
			if codeOf(err) != CodeDestinationRefused {
				t.Fatalf("dial: %v, want %s", err, CodeDestinationRefused)
			}
			if rec.count() != 0 {
				t.Errorf("a refused connection was dialled: %q", rec.last())
			}
			if err := n.allowed(tt.p, tt.network, tt.address); codeOf(err) != CodeDestinationRefused {
				t.Errorf("allowed: %v, want %s", err, CodeDestinationRefused)
			}
		})
	}
}

// TestRefusalNamesAddress checks that a refusal names the address and wraps its cause.
func TestRefusalNamesAddress(t *testing.T) {
	n, _ := testPolicy(t)
	err := n.allowed(purposeRelay, "tcp", "8.8.8.8:443")
	if err == nil {
		t.Fatal("allowed gave no error")
	}
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("error %v, want code %s", err, CodeDestinationRefused)
	}
	if want := "peer: DESTINATION_REFUSED: destination 8.8.8.8:443: not allowed by the destination policy"; err.Error() != want {
		t.Errorf("error text = %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, errNotAllowed) {
		t.Error("the cause is not wrapped")
	}
}

// TestTailscaleServersRefused checks that the control and log servers of Tailscale are refused with an error
// for every purpose except the relay list, also when the relay list URL names one of them.
func TestTailscaleServersRefused(t *testing.T) {
	hosts := []string{
		"controlplane.tailscale.com:443",
		"login.tailscale.com:443",
		"log.tailscale.com:443",
		"log.tailscale.io:443",
	}
	for _, setList := range []string{"https://list.test/relays.json", "https://controlplane.tailscale.com/relays.json"} {
		n, rec := testPolicy(t)
		if err := n.setListAddress(setList); err != nil {
			t.Fatal(err)
		}
		for _, host := range hosts {
			for _, p := range []purpose{purposeRelay, purposeDevice, purposeMulticast, purposeRouter, purposeLocal} {
				err := n.allowed(p, "tcp", host)
				if codeOf(err) != CodeDestinationRefused {
					t.Errorf("list %s, purpose %d, %s: allowed gave %v, want %s", setList, p, host, err, CodeDestinationRefused)
				}
				if _, err := n.dial(t.Context(), p, "tcp", host); codeOf(err) != CodeDestinationRefused {
					t.Errorf("list %s, purpose %d, %s: dial gave %v, want %s", setList, p, host, err, CodeDestinationRefused)
				}
			}
		}
		if rec.count() != 0 {
			t.Errorf("list %s: %d connections were dialled", setList, rec.count())
		}
	}
}

// TestTunnelAddressRefused checks that an address in fd7a:115c:a1e0::/48 is refused for every purpose,
// even when a device record lists it.
func TestTunnelAddressRefused(t *testing.T) {
	n, rec := testPolicy(t)
	inTunnel := netip.MustParseAddrPort("[fd7a:115c:a1e0::1]:7410")
	if err := n.setDevices([]NetDevice{{
		ID:           DeviceID{4},
		NetworkKey:   [32]byte{5},
		DiscoveryKey: [32]byte{6},
		Addresses:    []netip.AddrPort{inTunnel},
	}}); err != nil {
		t.Fatal(err)
	}
	n.setRouters([]netip.Addr{inTunnel.Addr()})
	for _, p := range []purpose{purposeRelay, purposeDevice, purposeList, purposeMulticast, purposeRouter, purposeLocal} {
		if _, err := n.dial(t.Context(), p, "udp", inTunnel.String()); codeOf(err) != CodeDestinationRefused {
			t.Errorf("purpose %d: dial gave %v, want %s", p, err, CodeDestinationRefused)
		}
	}
	if rec.count() != 0 {
		t.Errorf("a tunnel address was dialled: %q", rec.last())
	}
}

// TestTunnelAddressRefusedAfterTyped checks that a typed or local address in the tunnel range is still refused,
// because the check of resolve comes before the purpose is looked at.
func TestTunnelAddressRefusedAfterTyped(t *testing.T) {
	n, rec := testPolicy(t)
	tunnel := netip.MustParseAddrPort("[fd7a:115c:a1e0::1]:7410")
	if err := n.addTyped(tunnel); err != nil {
		t.Fatalf("addTyped: %v", err)
	}
	n.setLocal([]netip.AddrPort{tunnel})
	if _, err := n.dial(t.Context(), purposeLocal, "tcp", tunnel.String()); codeOf(err) != CodeDestinationRefused {
		t.Errorf("tunnel address after addTyped and setLocal: dial gave %v, want %s", err, CodeDestinationRefused)
	}
	if rec.count() != 0 {
		t.Errorf("a tunnel address was dialled: %q", rec.last())
	}
}

// TestSetLocalReplacesAndSkips checks that a later setLocal removes the earlier addresses, and that
// unusable entries are skipped.
func TestSetLocalReplacesAndSkips(t *testing.T) {
	n, _ := testPolicy(t)
	if err := n.allowed(purposeLocal, "tcp", "192.0.2.70:41641"); err != nil {
		t.Fatalf("local address before the update refused: %v", err)
	}
	n.setLocal([]netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.71:41641"),
		netip.MustParseAddrPort("192.0.2.72:0"),
		netip.MustParseAddrPort("0.0.0.0:41641"),
		netip.MustParseAddrPort("224.0.0.251:41641"),
		{},
	})
	if err := n.allowed(purposeLocal, "tcp", "192.0.2.70:41641"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("address removed by setLocal: %v, want %s", err, CodeDestinationRefused)
	}
	if err := n.allowed(purposeLocal, "tcp", "192.0.2.71:41641"); err != nil {
		t.Errorf("new local address refused: %v", err)
	}
	if err := n.allowed(purposeLocal, "tcp", "192.0.2.72:0"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("skipped port 0 address allowed: %v", err)
	}
	if err := n.allowed(purposeLocal, "tcp", "224.0.0.251:41641"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("skipped multicast address allowed: %v", err)
	}
	if err := n.allowed(purposeLocal, "tcp", "198.51.100.80:41641"); err != nil {
		t.Errorf("typed address removed by setLocal: %v", err)
	}
}

// TestAddTypedRefusesBadValues checks that addTyped refuses an invalid, port 0, unspecified or multicast address.
func TestAddTypedRefusesBadValues(t *testing.T) {
	bad := []netip.AddrPort{
		{},
		netip.MustParseAddrPort("198.51.100.80:0"),
		netip.MustParseAddrPort("0.0.0.0:41641"),
		netip.MustParseAddrPort("[::]:41641"),
		netip.MustParseAddrPort("224.0.0.251:41641"),
		netip.MustParseAddrPort("[ff02::fb]:41641"),
	}
	for _, ap := range bad {
		n := newNetPolicy()
		if err := n.addTyped(ap); codeOf(err) != CodeInvalidArgument {
			t.Errorf("addTyped(%v): %v, want %s", ap, err, CodeInvalidArgument)
		}
		if err := n.allowed(purposeLocal, "tcp", ap.String()); codeOf(err) != CodeDestinationRefused {
			t.Errorf("refused value %v is allowed after the error: %v", ap, err)
		}
	}
}

// TestLocalIPv4MappedStoredUnmapped checks that a typed IPv4-mapped address is stored in its plain form.
func TestLocalIPv4MappedStoredUnmapped(t *testing.T) {
	n := newNetPolicy()
	if err := n.addTyped(netip.MustParseAddrPort("[::ffff:198.51.100.80]:41641")); err != nil {
		t.Fatal(err)
	}
	if err := n.allowed(purposeLocal, "tcp", "198.51.100.80:41641"); err != nil {
		t.Errorf("typed address stored mapped is refused: %v", err)
	}
}

// TestRemovedDeviceRefused checks that an address of a device that was taken off the list is refused.
func TestRemovedDeviceRefused(t *testing.T) {
	n, rec := testPolicy(t)
	if _, err := n.dial(t.Context(), purposeDevice, "tcp", "192.0.2.50:41641"); err != nil {
		t.Fatalf("listed device: %v", err)
	}
	if err := n.setDevices(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := n.dial(t.Context(), purposeDevice, "tcp", "192.0.2.50:41641"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("removed device: %v, want %s", err, CodeDestinationRefused)
	}
	if err := n.setDevices([]NetDevice{testDevice()}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.dial(t.Context(), purposeDevice, "tcp", "192.0.2.50:41641"); err != nil {
		t.Errorf("device listed again: %v", err)
	}
	if rec.count() != 2 {
		t.Errorf("dials = %d, want 2", rec.count())
	}
}

// TestSetDevicesKeepsOldOnError checks that an invalid device list does not replace the old one.
func TestSetDevicesKeepsOldOnError(t *testing.T) {
	n, _ := testPolicy(t)
	bad := testDevice()
	bad.Addresses = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:1")}
	err := n.setDevices([]NetDevice{bad})
	if codeOf(err) != CodeInvalidArgument {
		t.Fatalf("setDevices with a multicast address: %v, want %s", err, CodeInvalidArgument)
	}
	if err := n.allowed(purposeDevice, "tcp", "192.0.2.50:41641"); err != nil {
		t.Errorf("old device refused after a failed update: %v", err)
	}
}

// TestSetRelaysValidation checks the list of regions: its IDs, hosts and ports.
func TestSetRelaysValidation(t *testing.T) {
	tests := []struct {
		name    string
		regions []NetRelayRegion
	}{
		{"region ID 0", []NetRelayRegion{{ID: 0, Relays: []NetRelay{{Host: "relay.test"}}}}},
		{"repeated region ID", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test"}}}, {ID: 1, Relays: []NetRelay{{Host: "b.test"}}}}},
		{"relay without host", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{}}}}},
		{"DERP port below 0", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test", DERPPort: -1}}}}},
		{"DERP port above 65535", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test", DERPPort: 70000}}}}},
		{"STUN port -2", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test", STUNPort: -2}}}}},
		{"STUN port above 65535", []NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test", STUNPort: 70000}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, rec := testPolicy(t)
			err := n.setRelays(tt.regions)
			if codeOf(err) != CodeInvalidArgument {
				t.Fatalf("setRelays: %v, want %s", err, CodeInvalidArgument)
			}
			if err := n.allowed(purposeRelay, "tcp", "relay-a.test:443"); err != nil {
				t.Errorf("old relay refused after a failed update: %v", err)
			}
			if rec.count() != 0 {
				t.Error("setRelays dialled")
			}
		})
	}
}

// TestSetRelaysAcceptsPorts checks the special values of the ports: 0 is the default and -1 means no STUN.
func TestSetRelaysAcceptsPorts(t *testing.T) {
	n := newNetPolicy()
	err := n.setRelays([]NetRelayRegion{{ID: 1, Relays: []NetRelay{{Host: "a.test", DERPPort: 0, STUNPort: -1}}}})
	if err != nil {
		t.Fatalf("setRelays: %v", err)
	}
	if err := n.allowed(purposeRelay, "tcp", "a.test:443"); err != nil {
		t.Errorf("default DERP port refused: %v", err)
	}
	if err := n.allowed(purposeRelay, "udp", "a.test:3478"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("STUN port of a relay without STUN: %v, want %s", err, CodeDestinationRefused)
	}
}

// TestSetListAddress checks that the relay list needs an https URL with a host and a valid port.
func TestSetListAddress(t *testing.T) {
	bad := []string{
		"http://list.test/relays.json",
		"ftp://list.test/relays.json",
		"https://",
		"https://list.test:0/relays.json",
		"https://list.test:70000/relays.json",
		"https://list.test:port/relays.json",
		"%zz",
		"",
	}
	for _, raw := range bad {
		n := newNetPolicy()
		if err := n.setListAddress(raw); codeOf(err) != CodeInvalidArgument {
			t.Errorf("setListAddress(%q): %v, want %s", raw, err, CodeInvalidArgument)
		}
	}

	n := newNetPolicy()
	if err := n.setListAddress("https://List.test./relays.json"); err != nil {
		t.Fatal(err)
	}
	if err := n.allowed(purposeList, "tcp", "list.test:443"); err != nil {
		t.Errorf("list host with default port refused: %v", err)
	}
	if err := n.allowed(purposeList, "tcp", "list.test:80"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("list at port 80: %v, want %s", err, CodeDestinationRefused)
	}
	if err := n.setListAddress("https://list.test:8443/relays.json"); err != nil {
		t.Fatal(err)
	}
	if err := n.allowed(purposeList, "tcp", "list.test:8443"); err != nil {
		t.Errorf("list at its own port refused: %v", err)
	}
}

// TestNoListMeansNoList checks that a policy without a relay list refuses the list purpose at every address.
func TestNoListMeansNoList(t *testing.T) {
	n := newNetPolicy()
	if err := n.allowed(purposeList, "tcp", "list.test:443"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("list without a configured list: %v, want %s", err, CodeDestinationRefused)
	}
}

// TestSetRoutersIgnoresInvalid checks that an invalid router address is ignored and an IPv4-mapped one is unmapped.
func TestSetRoutersIgnoresInvalid(t *testing.T) {
	n := newNetPolicy()
	n.setRouters([]netip.Addr{{}, netip.MustParseAddr("::ffff:10.0.0.1")})
	if err := n.allowed(purposeRouter, "udp", "10.0.0.1:5351"); err != nil {
		t.Errorf("mapped router refused: %v", err)
	}
	if err := n.allowed(purposeRouter, "udp", "0.0.0.0:5351"); codeOf(err) != CodeDestinationRefused {
		t.Errorf("unspecified address is not a router: %v, want %s", err, CodeDestinationRefused)
	}
}

// TestPolicyConcurrentUse uses the policy from several goroutines at once, while the device list changes.
func TestPolicyConcurrentUse(t *testing.T) {
	n, _ := testPolicy(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if err := n.allowed(purposeRelay, "tcp", "relay-a.test:443"); err != nil {
					t.Errorf("relay refused: %v", err)
					return
				}
				if err := n.allowed(purposeRelay, "tcp", "other.test:443"); codeOf(err) != CodeDestinationRefused {
					t.Errorf("other host: %v, want %s", err, CodeDestinationRefused)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			devices := []NetDevice{testDevice()}
			if i%2 == 0 {
				devices = nil
			}
			if err := n.setDevices(devices); err != nil {
				t.Errorf("setDevices: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
