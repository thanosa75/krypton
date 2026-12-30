package peer

// Inputs: the fields of a Device that a caller or a device record gives, and the
// Local values that a node reports about itself. Outputs: the ports of N-05, the
// Access kinds of N-25, the tunnel address of N-03 (through tunnelAddress of
// decode.go, which uses derive of joincode.go for P-42), and CodeInvalidArgument
// errors from validate. Calls: tunnelAddress in decode.go. Nothing here writes to a log.

import (
	"fmt"
	"net/netip"
	"slices"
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

// NetAccess says which ports of the tunnel a device may reach (N-05, N-25).
type NetAccess int

const (
	// AccessMember is the access of a device of the group. It is the zero value.
	// A member reaches only SessionPort.
	AccessMember NetAccess = iota
	// AccessJoining is the access of a device that is not yet approved. It reaches only JoinPort.
	AccessJoining
	// AccessRecovery is the access of a removed device in the one recovery session of N-25.
	// It reaches only SessionPort, and at most one connection is allowed in total.
	AccessRecovery
)

// port returns the only port that the access allows.
func (a NetAccess) port() uint16 {
	if a == AccessJoining {
		return JoinPort
	}
	return SessionPort
}

// known reports whether a is one of the NetAccess values of this package.
func (a NetAccess) known() bool {
	return a == AccessMember || a == AccessJoining || a == AccessRecovery
}

// NetDevice is a device of a group as a node knows it. The device record that
// carries it is built elsewhere; this type holds the values after the record was checked.
type NetDevice struct {
	ID           DeviceID
	NetworkKey   [32]byte // public network key of the group (N-01)
	DiscoveryKey [32]byte
	// Region is the relay region that the caller gives. It is used when Regions is empty.
	Region uint16
	// Regions are the relay regions of the device record, in order (N-30). When it is
	// not empty, the node computes the region of the device from it (N-32) and ignores Region.
	Regions   []uint16
	Addresses []netip.AddrPort
	Access    NetAccess
}

// clone returns a copy of d that shares no slice with it.
func (d NetDevice) clone() NetDevice {
	d.Regions = slices.Clone(d.Regions)
	d.Addresses = slices.Clone(d.Addresses)
	return d
}

// TunnelAddress returns the tunnel address of the device (N-03).
func (d NetDevice) TunnelAddress() (netip.Addr, error) {
	return tunnelAddress(d.NetworkKey[:], d.ID)
}

// validate refuses a device with an all-zero identifier or key, an unknown
// Access, more than 16 addresses, or an address that is invalid, unspecified or
// multicast, or a port 0, or more than recordRegions regions, a region 0 or a
// region given twice. Its errors name the field and do not print the values.
func (d NetDevice) validate() error {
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
	if len(d.Regions) > recordRegions {
		return invalidDevice(fmt.Sprintf("%d regions, at most %d allowed", len(d.Regions), recordRegions))
	}
	for i, r := range d.Regions {
		if r == 0 {
			return invalidDevice(fmt.Sprintf("region %d is 0", i))
		}
		if slices.Contains(d.Regions[:i], r) {
			return invalidDevice(fmt.Sprintf("region %d is given twice", i))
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
