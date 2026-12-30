package peer

import (
	"log/slog"
	"net"
	"testing"
)

// These tests send no packet and bind no port: the sending is tested by the integration test of
// discovery_integration_test.go.

// TestSystemLocalNetworkPolicy checks that the policy of N-42 allows the multicast destination of
// multicast DNS and refuses an ordinary UDP destination.
func TestSystemLocalNetworkPolicy(t *testing.T) {
	policy := newNetPolicy()
	if err := policy.allowed(purposeMulticast, "udp4", "224.0.0.251:5353"); err != nil {
		t.Errorf("multicast destination refused: %v", err)
	}
	if err := policy.allowed(purposeMulticast, "udp4", "192.168.1.1:5353"); err == nil {
		t.Error("an ordinary UDP destination is allowed as multicast")
	}
	if open := systemLocalNetwork(policy, systemClock{}, slog.New(slog.DiscardHandler)); open == nil {
		t.Error("systemLocalNetwork returned nil")
	}
	if mdnsGroupIP.String() != "224.0.0.251" {
		t.Errorf("group address = %s, want 224.0.0.251", mdnsGroupIP)
	}
}

// TestSystemInterfacesAreUsable checks the interfaces of the computer that multicast DNS would use: none is
// a loopback or point-to-point interface, and each has an IPv4 prefix.
func TestSystemInterfacesAreUsable(t *testing.T) {
	conn := &udpMulticastConn{}
	ifaces, err := conn.interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		system, err := net.InterfaceByIndex(ifc.index)
		if err != nil {
			t.Fatal(err)
		}
		if system.Flags&net.FlagLoopback != 0 || system.Flags&net.FlagPointToPoint != 0 {
			t.Errorf("interface %s is loopback or point-to-point", system.Name)
		}
		if len(ifc.prefixes) == 0 {
			t.Errorf("interface %s has no IPv4 prefix", system.Name)
		}
		for _, p := range ifc.prefixes {
			if !p.Addr().Is4() || p.Addr().IsLoopback() {
				t.Errorf("interface %s has the prefix %s", system.Name, p)
			}
		}
	}
}
