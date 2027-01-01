package peer

// Inputs: a dialFunc to wrap, and the relay regions of a test group. Outputs: a
// dialFunc that calls the wrapped function only for a literal loopback address, and
// an error that wraps errNotLoopback for every other address or relay. Calls: net,
// net/netip and fmt only; the tests of this file dial nothing.
//
// The DERP connections of a node reach the dialler through the relay gate, which
// dials each relay with netPolicy.dial (relaygate.go). The WireGuard and STUN UDP
// connections do not use the dialler (finding B-07 in engine.go). So
// startLoopbackNode also checks the relay list with checkLoopbackRelays before a
// test node starts.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

// errNotLoopback is wrapped by every refusal of the test dialler and of the relay check.
var errNotLoopback = errors.New("test nodes reach only literal loopback addresses")

// isLoopbackHost reports whether host is a literal loopback IP address. A host name,
// an empty host, an address with a zone and a malformed text are not.
func isLoopbackHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// loopbackDialer returns a dialFunc that calls next only for "host:port" with a
// literal loopback address. Every other address gives an error that wraps
// errNotLoopback, and next is not called.
func loopbackDialer(next dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: address has no host and port", errNotLoopback)
		}
		if !isLoopbackHost(host) {
			return nil, fmt.Errorf("%w: host is not a literal loopback address", errNotLoopback)
		}
		return next(ctx, network, address)
	}
}

// checkLoopbackRelays returns an error that wraps errNotLoopback when a relay of the
// regions has a host name, or a literal IP address that is not loopback, or when a
// relay has no address at all.
func checkLoopbackRelays(regions []NetRelayRegion) error {
	for i, reg := range regions {
		for j, r := range reg.Relays {
			where := fmt.Sprintf("relay %d of region %d", j, i)
			if !r.IPv4.IsValid() && !r.IPv6.IsValid() && r.Host == "" {
				return fmt.Errorf("%w: %s has no address", errNotLoopback, where)
			}
			if r.Host != "" && !isLoopbackHost(r.Host) {
				return fmt.Errorf("%w: host of %s is not a literal loopback address", errNotLoopback, where)
			}
			if r.IPv4.IsValid() && !r.IPv4.Unmap().IsLoopback() {
				return fmt.Errorf("%w: IPv4 of %s is not loopback", errNotLoopback, where)
			}
			if r.IPv6.IsValid() && !r.IPv6.Unmap().IsLoopback() {
				return fmt.Errorf("%w: IPv6 of %s is not loopback", errNotLoopback, where)
			}
		}
	}
	return nil
}

// fakeDial returns a dialFunc that counts its calls in calls and returns one end of a pipe.
// Nothing is dialled.
func fakeDial(calls *int) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		*calls++
		local, remote := net.Pipe()
		_ = remote.Close()
		return local, nil
	}
}

// TestLoopbackDialer checks that the dialler calls the wrapped function for loopback
// addresses only, and that it refuses every other kind of address without calling it.
func TestLoopbackDialer(t *testing.T) {
	accepted := []string{
		"127.0.0.1:1",
		"127.8.9.1:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:1",
	}
	refused := []string{
		"localhost:443",
		"derp1.example.com:443",
		":443",
		"0.0.0.0:443",
		"[::]:443",
		"10.0.0.1:443",
		"192.168.1.1:80",
		"8.8.8.8:53",
		"[::ffff:10.0.0.1]:443",
		"[2001:4860:4860::8888]:443",
		"[fd00::1]:443",
		"100.64.0.1:443",
		"[fd7a:115c:a1e0::1]:443",
		"[::1%eth0]:443",
		"127.0.0.1",
		"256.0.0.1:443",
		"not an address",
	}
	for _, addr := range accepted {
		t.Run("accepts "+addr, func(t *testing.T) {
			calls := 0
			conn, err := loopbackDialer(fakeDial(&calls))(t.Context(), "tcp", addr)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			_ = conn.Close()
			if calls != 1 {
				t.Fatalf("next called %d times, want 1", calls)
			}
		})
	}
	for _, addr := range refused {
		t.Run("refuses "+addr, func(t *testing.T) {
			calls := 0
			conn, err := loopbackDialer(fakeDial(&calls))(t.Context(), "tcp", addr)
			if conn != nil {
				_ = conn.Close()
				t.Fatal("a connection was returned")
			}
			if !errors.Is(err, errNotLoopback) {
				t.Fatalf("error %v; want errNotLoopback", err)
			}
			if calls != 0 {
				t.Fatalf("next called %d times, want 0", calls)
			}
		})
	}
}

// TestLoopbackRelays checks that the relay check accepts a region of loopback relays
// and refuses a host name, a public IPv4 or IPv6 address, and a relay without an address.
func TestLoopbackRelays(t *testing.T) {
	cases := []struct {
		name  string
		relay NetRelay
		ok    bool
	}{
		{"loopback", NetRelay{Host: "127.0.0.1", IPv4: netip.MustParseAddr("127.0.0.1")}, true},
		{"loopback IPv6", NetRelay{Host: "::1", IPv6: netip.MustParseAddr("::1")}, true},
		{"host name", NetRelay{Host: "derp1.example.com", IPv4: netip.MustParseAddr("127.0.0.1")}, false},
		{"public IPv4", NetRelay{IPv4: netip.MustParseAddr("192.0.2.1")}, false},
		{"public IPv6", NetRelay{IPv6: netip.MustParseAddr("2001:db8::1")}, false},
		{"no address", NetRelay{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			regions := []NetRelayRegion{{ID: 1, Code: "test", Relays: []NetRelay{c.relay}}}
			err := checkLoopbackRelays(regions)
			if c.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, errNotLoopback) {
				t.Fatalf("error %v; want errNotLoopback", err)
			}
		})
	}
}
