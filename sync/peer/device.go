package peer

// Inputs: the fields of a Device that a caller or a device record gives, the
// network public key and device identifier for the tunnel address, and the
// Local values that a node reports about itself. Outputs: the ports of N-05,
// the Access kinds of N-25, the tunnel address of N-03, the derived value of
// P-42, and CodeInvalidArgument errors from validate. Calls: crypto/hkdf and
// crypto/sha256. Nothing here writes to a log.

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"net/netip"
)

// Ports inside the tunnel (N-05). They are fixed for all devices.
const (
	// SessionPort is the TCP port of the session service.
	SessionPort = 7410
	// JoinPort is the TCP port of the joining service.
	JoinPort = 7411
)

// maxDeviceAddresses is the largest number of addresses that one device may have.
const maxDeviceAddresses = 16

// tunnelNetwork is the prefix of every tunnel address (N-03). Nothing in it may reach the ordinary network.
var tunnelNetwork = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// Access says which ports of the tunnel a device may reach (N-05, N-25).
type Access int

const (
	// AccessMember is the access of a device of the group. It is the zero value.
	// A member reaches only SessionPort.
	AccessMember Access = iota
	// AccessJoining is the access of a device that is not yet approved. It reaches only JoinPort.
	AccessJoining
	// AccessRecovery is the access of a removed device in the one recovery session of N-25.
	// It reaches only SessionPort, and at most one connection is allowed in total.
	AccessRecovery
)

// port returns the only port that the access allows.
func (a Access) port() uint16 {
	if a == AccessJoining {
		return JoinPort
	}
	return SessionPort
}

// known reports whether a is one of the Access values of this package.
func (a Access) known() bool {
	return a == AccessMember || a == AccessJoining || a == AccessRecovery
}

// Device is a device of a group as a node knows it. The device record that
// carries it is built elsewhere; this type holds the values after the record was checked.
type Device struct {
	ID           DeviceID
	NetworkKey   [32]byte // public network key of the group (N-01)
	DiscoveryKey [32]byte
	Region       uint16
	Addresses    []netip.AddrPort
	Access       Access
}

// TunnelAddress returns the tunnel address of the device (N-03).
func (d Device) TunnelAddress() (netip.Addr, error) {
	return tunnelAddress(d.NetworkKey[:], d.ID)
}

// validate refuses a device with an all-zero identifier or key, an unknown
// Access, more than 16 addresses, or an address that is invalid, unspecified or
// multicast, or a port 0. Its errors name the field and do not print the values.
func (d Device) validate() error {
	if d.ID == (DeviceID{}) {
		return invalidDevice("device ID is all zero")
	}
	if d.NetworkKey == [32]byte{} {
		return invalidDevice("network key is all zero")
	}
	if d.DiscoveryKey == [32]byte{} {
		return invalidDevice("discovery key is all zero")
	}
	if !d.Access.known() {
		return invalidDevice(fmt.Sprintf("access %d is not known", int(d.Access)))
	}
	if len(d.Addresses) > maxDeviceAddresses {
		return invalidDevice(fmt.Sprintf("%d addresses, at most %d allowed", len(d.Addresses), maxDeviceAddresses))
	}
	for i, ap := range d.Addresses {
		a := ap.Addr()
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
			return invalidDevice(fmt.Sprintf("address %d is not a unicast address", i))
		}
		if ap.Port() == 0 {
			return invalidDevice(fmt.Sprintf("address %d has port 0", i))
		}
	}
	return nil
}

// invalidDevice returns CodeInvalidArgument with a text that names the problem.
func invalidDevice(problem string) error {
	return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("device: %s", problem)}
}

// Local is what a node reports about itself: the values from which a later
// story builds the device record (N-04).
type Local struct {
	DiscoveryKey [32]byte
	Region       uint16
	Addresses    []netip.AddrPort
}

// tunnelAddress implements N-03. networkPublic is the 32-byte public network key
// and id the device identifier. The address is the prefix fd7a:115c:a1e0::/48
// followed by the first 10 bytes of derive(networkPublic, "tunnel-address", id).
func tunnelAddress(networkPublic []byte, id DeviceID) (netip.Addr, error) {
	if len(networkPublic) != 32 {
		return netip.Addr{}, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("network public key has %d bytes, want 32", len(networkPublic))}
	}
	sum, err := derive(networkPublic, "tunnel-address", id[:])
	if err != nil {
		return netip.Addr{}, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("tunnel address: %w", err)}
	}
	raw := tunnelNetwork.Addr().As16()
	copy(raw[6:], sum[:10])
	return netip.AddrFrom16(raw), nil
}

// derive implements P-42: HKDF-SHA-256 with a salt of 32 zero bytes, the info
// "krypton/v1/" || label || 0x00 || context, and an output of 32 bytes. Labels
// hold no zero byte, which the callers guarantee because the labels are constants.
func derive(secret []byte, label string, context []byte) ([]byte, error) {
	salt := make([]byte, sha256.Size)
	info := make([]byte, 0, len("krypton/v1/")+len(label)+1+len(context))
	info = append(info, "krypton/v1/"...)
	info = append(info, label...)
	info = append(info, 0)
	info = append(info, context...)
	return hkdf.Key(sha256.New, secret, salt, string(info), 32)
}
