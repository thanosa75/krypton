package peer

// Inputs: the verified sightings of one device (salt and tag pair, key number, source address, time), and
// the confirm and failed events of Open. Outputs: the addresses of the device in dial order, and whether a
// change makes the view of Discovery differ. Calls: package net/netip, slices and time only; this file has no
// clock, no network and no log, so every rule is a plain function of its arguments. Values are never printed.

import (
	"net/netip"
	"slices"
	"time"
)

// Limits of the addresses that one device keeps (N-38). A device has at most maxLocalAddresses addresses,
// at most maxPortsPerHost on one IPv4 address, and remembers at most maxLocalPairs announcements.
const (
	maxLocalAddresses = 4
	maxPortsPerHost   = 2
	maxLocalPairs     = 256
)

// localPair is the salt and tag of one verified announcement. It is what makes a repeated announcement
// of the same device recognisable (N-38).
type localPair struct {
	salt [localSaltLength]byte
	tag  [localTagLength]byte
}

// foundAddress is one address of a device, with the time and the order of its last sighting.
type foundAddress struct {
	address   netip.AddrPort
	heard     time.Time
	order     uint64 // rises with every sighting; a larger value is more recent
	original  bool   // the address of the first sighting of the device; it is listed first and evicted last
	confirmed bool   // a session with this address opened and has not failed since; it is not evicted
}

// foundDevice holds what the local network shows about one device of the group.
type foundDevice struct {
	addresses []foundAddress
	pairs     map[localPair]netip.AddrPort // announcement -> address it came from
	pairOrder []localPair                  // pairs in the order they were first heard
	origin    netip.AddrPort               // address of the first sighting; invalid before it
	counter   uint64
	keyNumber uint32 // group key number that verified the last sighting
}

// newFoundDevice returns a device with no address.
func newFoundDevice() *foundDevice {
	return &foundDevice{pairs: map[localPair]netip.AddrPort{}}
}

// hear records a verified sighting: the pair, the group key number that verified its tag, and the address
// it came from. It reports whether the list of addresses or the key number changed.
func (f *foundDevice) hear(pair localPair, keyNumber uint32, addr netip.AddrPort, now time.Time) bool {
	before := f.list()
	oldKey := f.keyNumber
	if !f.origin.IsValid() {
		f.origin = addr
	}
	if _, known := f.pairs[pair]; !known {
		if len(f.pairOrder) == maxLocalPairs {
			delete(f.pairs, f.pairOrder[0])
			f.pairOrder = slices.Delete(f.pairOrder, 0, 1)
		}
		f.pairOrder = append(f.pairOrder, pair)
	}
	f.pairs[pair] = addr
	f.keyNumber = keyNumber
	f.addAddress(addr, now)
	return !slices.Equal(before, f.list()) || oldKey != f.keyNumber
}

// addAddress adds an address or refreshes it. Over the limit of its IPv4 address, or of the list, one
// unconfirmed address is evicted: a non-original one first, then the least recently heard. When none is
// unconfirmed, the new address is dropped.
func (f *foundDevice) addAddress(addr netip.AddrPort, now time.Time) {
	f.counter++
	for i := range f.addresses {
		if f.addresses[i].address == addr {
			f.addresses[i].heard = now
			f.addresses[i].order = f.counter
			return
		}
	}
	if f.sameHost(addr.Addr()) >= maxPortsPerHost {
		i := f.victim(func(a foundAddress) bool { return a.address.Addr() == addr.Addr() })
		if i < 0 {
			return
		}
		f.remove(i)
	} else if len(f.addresses) >= maxLocalAddresses {
		i := f.victim(func(foundAddress) bool { return true })
		if i < 0 {
			return
		}
		f.remove(i)
	}
	f.addresses = append(f.addresses, foundAddress{
		address:  addr,
		heard:    now,
		order:    f.counter,
		original: addr == f.origin,
	})
}

// sameHost counts the addresses of one IPv4 address.
func (f *foundDevice) sameHost(ip netip.Addr) int {
	n := 0
	for _, a := range f.addresses {
		if a.address.Addr() == ip {
			n++
		}
	}
	return n
}

// victim returns the index of the address to evict among the unconfirmed ones that match, or -1.
// A non-original address goes before an original one, and the least recently heard goes first.
func (f *foundDevice) victim(match func(foundAddress) bool) int {
	best := -1
	for i, a := range f.addresses {
		if a.confirmed || !match(a) {
			continue
		}
		if best < 0 {
			best = i
			continue
		}
		b := f.addresses[best]
		if a.original != b.original {
			if !a.original {
				best = i
			}
			continue
		}
		if a.order < b.order {
			best = i
		}
	}
	return best
}

// remove deletes the address at index i, keeping the order of the others.
func (f *foundDevice) remove(i int) {
	f.addresses = slices.Delete(f.addresses, i, i+1)
}

// expire removes the addresses heard before the given time. Their announcements stay known. It reports
// whether the list changed.
func (f *foundDevice) expire(before time.Time) bool {
	old := f.list()
	kept := make([]foundAddress, 0, len(f.addresses))
	for _, a := range f.addresses {
		if !a.heard.Before(before) {
			kept = append(kept, a)
		}
	}
	f.addresses = kept
	return !slices.Equal(old, f.list())
}

// confirm marks the address as used by an open session, so that eviction keeps it.
func (f *foundDevice) confirm(addr netip.AddrPort) {
	for i := range f.addresses {
		if f.addresses[i].address == addr {
			f.addresses[i].confirmed = true
		}
	}
}

// failed clears the mark of an address whose session failed.
func (f *foundDevice) failed(addr netip.AddrPort) {
	for i := range f.addresses {
		if f.addresses[i].address == addr {
			f.addresses[i].confirmed = false
		}
	}
}

// list returns the addresses in dial order: the original address first, then the others, each group with the
// most recently heard first.
func (f *foundDevice) list() []netip.AddrPort {
	sorted := slices.Clone(f.addresses)
	slices.SortFunc(sorted, func(a, b foundAddress) int {
		if a.original != b.original {
			if a.original {
				return -1
			}
			return 1
		}
		switch {
		case a.order > b.order:
			return -1
		case a.order < b.order:
			return 1
		}
		return 0
	})
	out := make([]netip.AddrPort, len(sorted))
	for i, a := range sorted {
		out[i] = a.address
	}
	return out
}
