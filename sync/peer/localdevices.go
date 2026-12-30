package peer

// Inputs: the verified sightings of one device (salt and tag pair, group key number, source address, time), and
// the confirm and failed events of Open. Outputs: the addresses of the device in dial order, and whether a
// change makes the view of Discovery differ. Calls: package net/netip, slices and time only; this file has no
// clock, no network and no log, so every rule is a plain function of its arguments. Values are never printed.
//
// A recorded announcement can be replayed by anyone on the local network, with any port and from any address,
// because the tag covers only the salt and the device identifier. So a replay must never push out a genuine
// address. The rules below make that hold:
//   - A pair remembers the address it came from first. A pair that is not remembered is "fresh".
//   - An address is "original" when it is the first address of some pair, or when a fresh pair came from it.
//     Originals are listed first and are evicted only by a fresh pair.
//   - A replay of a known pair cannot remove an original address: it can only evict non-original entries.
//   - A new announcement after an address change is fresh, so the new address is original and listed first.
//   - A device with two interfaces sends one pair from two addresses, and both are listed.
//   - Confirmed addresses, those of a session that opened, are never evicted until a session through them fails.
// Remaining limit: pairs recorded while this device was not listening count as fresh to it. One host can then
// take only 2 of the 4 places, and an address with a confirmed session stays. A false address still ends in a
// refused session (LD-1).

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
	heard     time.Time // last time a matching announcement came from it
	order     uint64    // from the counter of the device; a higher value is newer
	original  bool      // it was the first address of some pair, or a fresh pair came from it
	confirmed bool      // the last session through it opened and has not failed since
}

// foundDevice holds what the local network shows about one device of the group.
type foundDevice struct {
	addresses []foundAddress
	pairs     map[localPair]netip.AddrPort // pair -> the first address it came from
	pairOrder []localPair                  // the remembered pairs, oldest first
	counter   uint64
	keyNumber uint32 // highest group key number whose session part verified a sighting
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
	first, known := f.pairs[pair]
	fresh := !known
	if fresh {
		if len(f.pairOrder) == maxLocalPairs {
			delete(f.pairs, f.pairOrder[0])
			f.pairOrder = slices.Delete(f.pairOrder, 0, 1)
		}
		f.pairOrder = append(f.pairOrder, pair)
		f.pairs[pair] = addr
		first = addr
	}
	original := fresh || addr == first
	f.addAddress(addr, now, fresh, original)
	if keyNumber > f.keyNumber {
		f.keyNumber = keyNumber
	}
	return !slices.Equal(before, f.list()) || oldKey != f.keyNumber
}

// addAddress adds an address or refreshes it. A listed address is refreshed and nothing is evicted. A new
// address goes in when the limit of its IPv4 address and the limit of the list allow it, or when one entry
// that may go is found (see victim). Otherwise the new address is dropped.
func (f *foundDevice) addAddress(addr netip.AddrPort, now time.Time, fresh, original bool) {
	for i := range f.addresses {
		if f.addresses[i].address == addr {
			f.addresses[i].heard = now
			if original {
				f.addresses[i].original = true
			}
			if fresh {
				f.counter++
				f.addresses[i].order = f.counter
			}
			return
		}
	}
	f.counter++
	if f.sameHost(addr.Addr()) >= maxPortsPerHost {
		i := f.victim(fresh, func(a foundAddress) bool { return a.address.Addr() == addr.Addr() })
		if i < 0 {
			return
		}
		f.remove(i)
	} else if len(f.addresses) >= maxLocalAddresses {
		i := f.victim(fresh, func(foundAddress) bool { return true })
		if i < 0 {
			return
		}
		f.remove(i)
	}
	f.addresses = append(f.addresses, foundAddress{
		address:  addr,
		heard:    now,
		order:    f.counter,
		original: original,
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

// victim returns the index of the address to evict among those that match, or -1. Only an unconfirmed address
// may go, and an original one only for a fresh pair. A non-original address goes before an original one, and
// the one heard longest ago goes first.
func (f *foundDevice) victim(fresh bool, match func(foundAddress) bool) int {
	best := -1
	for i, a := range f.addresses {
		if a.confirmed || (a.original && !fresh) || !match(a) {
			continue
		}
		if best < 0 || evictsBefore(a, f.addresses[best]) {
			best = i
		}
	}
	return best
}

// evictsBefore reports whether a goes before b when one of them must be evicted.
func evictsBefore(a, b foundAddress) bool {
	if a.original != b.original {
		return !a.original
	}
	if !a.heard.Equal(b.heard) {
		return a.heard.Before(b.heard)
	}
	return a.order < b.order
}

// remove deletes the address at index i, keeping the order of the others.
func (f *foundDevice) remove(i int) {
	f.addresses = slices.Delete(f.addresses, i, i+1)
}

// listsHost reports whether one of the addresses of the device has this IPv4 address.
func (f *foundDevice) listsHost(ip netip.Addr) bool {
	return f.sameHost(ip) > 0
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

// confirm marks the address as used by an open session, and clears the mark of every other address, so that
// only the address of the last session is protected from eviction.
func (f *foundDevice) confirm(addr netip.AddrPort) {
	for i := range f.addresses {
		f.addresses[i].confirmed = f.addresses[i].address == addr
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

// list returns the addresses in dial order: the original ones first, by most recent order, then the others,
// by most recent order. It returns a copy.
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
