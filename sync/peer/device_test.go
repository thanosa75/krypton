package peer

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

// deviceFromVector returns the device of the tunnel-address vector of network.json.
func deviceFromVector(t *testing.T) Device {
	t.Helper()
	var d Device
	copy(d.NetworkKey[:], vectorBytes(t, "network.json", "tunnel-address", "network_key"))
	copy(d.ID[:], vectorBytes(t, "network.json", "tunnel-address", "device_id"))
	d.DiscoveryKey[0] = 1
	d.Addresses = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
	return d
}

func TestTunnelAddressMatchesVector(t *testing.T) {
	d := deviceFromVector(t)
	want := vectorBytes(t, "network.json", "tunnel-address", "")
	got, err := d.TunnelAddress()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.AsSlice(), want) {
		t.Errorf("TunnelAddress() = %s, want the vector %x", got, want)
	}
	if !tunnelNetwork.Contains(got) {
		t.Errorf("TunnelAddress() = %s is outside %s", got, tunnelNetwork)
	}
	if !got.Is6() || got.Is4In6() {
		t.Errorf("TunnelAddress() = %s is not an IPv6 address", got)
	}
}

func TestTunnelAddressDependsOnInputs(t *testing.T) {
	d := deviceFromVector(t)
	base, err := d.TunnelAddress()
	if err != nil {
		t.Fatal(err)
	}
	other := d
	other.ID[0] ^= 1
	if got, _ := other.TunnelAddress(); got == base {
		t.Error("another device identifier gives the same tunnel address")
	}
	other = d
	other.NetworkKey[0] ^= 1
	if got, _ := other.TunnelAddress(); got == base {
		t.Error("another network key gives the same tunnel address")
	}
}

func TestTunnelAddressWrongKeyLength(t *testing.T) {
	_, err := tunnelAddress(make([]byte, 31), DeviceID{1})
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
		t.Errorf("tunnelAddress with 31 bytes: %v, want %s", err, CodeInvalidArgument)
	}
}

func TestDeriveDomainSeparation(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	a, err := derive(secret, "label-a", []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 {
		t.Errorf("derive returned %d bytes, want 32", len(a))
	}
	b, err := derive(secret, "label-b", []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	c, err := derive(secret, "label-a", []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Error("derive does not separate labels or contexts")
	}
	again, _ := derive(secret, "label-a", []byte{1})
	if !bytes.Equal(a, again) {
		t.Error("derive is not deterministic")
	}
}

func TestAccessPort(t *testing.T) {
	tests := []struct {
		access Access
		want   uint16
	}{
		{AccessMember, 7410},
		{AccessRecovery, 7410},
		{AccessJoining, 7411},
	}
	for _, tt := range tests {
		if got := tt.access.port(); got != tt.want {
			t.Errorf("access %d: port() = %d, want %d", int(tt.access), got, tt.want)
		}
	}
	if AccessMember != 0 {
		t.Error("AccessMember is not the zero value")
	}
}

func TestDeviceValidate(t *testing.T) {
	valid := deviceFromVector(t)
	if err := valid.validate(); err != nil {
		t.Fatalf("valid device: %v", err)
	}

	many := make([]netip.AddrPort, maxDeviceAddresses+1)
	for i := range many {
		many[i] = netip.MustParseAddrPort("192.0.2.1:1")
	}
	tests := []struct {
		name   string
		mutate func(d *Device)
		ok     bool
	}{
		{"at the address limit", func(d *Device) { d.Addresses = many[:maxDeviceAddresses] }, true},
		{"no addresses", func(d *Device) { d.Addresses = nil }, true},
		{"joining access", func(d *Device) { d.Access = AccessJoining }, true},
		{"recovery access", func(d *Device) { d.Access = AccessRecovery }, true},
		{"all-zero ID", func(d *Device) { d.ID = DeviceID{} }, false},
		{"all-zero network key", func(d *Device) { d.NetworkKey = [32]byte{} }, false},
		{"all-zero discovery key", func(d *Device) { d.DiscoveryKey = [32]byte{} }, false},
		{"unknown access", func(d *Device) { d.Access = Access(3) }, false},
		{"negative access", func(d *Device) { d.Access = Access(-1) }, false},
		{"too many addresses", func(d *Device) { d.Addresses = many }, false},
		{"invalid address", func(d *Device) { d.Addresses = []netip.AddrPort{{}} }, false},
		{"unspecified address", func(d *Device) { d.Addresses = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:7410")} }, false},
		{"multicast address", func(d *Device) { d.Addresses = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.251:5353")} }, false},
		{"port 0", func(d *Device) { d.Addresses = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := valid
			tt.mutate(&d)
			err := d.validate()
			if tt.ok {
				if err != nil {
					t.Errorf("validate: %v", err)
				}
				return
			}
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
				t.Errorf("validate: %v, want code %s", err, CodeInvalidArgument)
			}
		})
	}
}
