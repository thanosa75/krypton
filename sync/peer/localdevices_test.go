package peer

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// testPair returns a distinct announcement pair for each i.
func testPair(i int) localPair {
	// The decimal text of i differs for each i, so the salts and the tags differ too.
	var p localPair
	copy(p.salt[:], fmt.Sprintf("salt-%d", i))
	copy(p.tag[:], fmt.Sprintf("tag-%d", i))
	return p
}

// ap parses an address and port of a test.
func ap(s string) netip.AddrPort {
	return netip.MustParseAddrPort(s)
}

// hostCount counts the entries of a list that have the IPv4 address ip.
func hostCount(list []netip.AddrPort, ip string) int {
	n := 0
	for _, a := range list {
		if a.Addr() == netip.MustParseAddr(ip) {
			n++
		}
	}
	return n
}

// The genuine device of these tests sends pair 1 from 10.0.0.2:40001, and is the first address of that pair.
var genuine = ap("10.0.0.2:40001")

func TestFoundDeviceFreshPairsAreOriginal(t *testing.T) {
	// Each fresh pair is original, so the newest one is listed first.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:40001"), now)
	f.hear(testPair(2), 1, ap("10.0.0.3:40001"), now.Add(time.Second))
	f.hear(testPair(3), 1, ap("10.0.0.4:40001"), now.Add(2*time.Second))
	want := []netip.AddrPort{ap("10.0.0.4:40001"), ap("10.0.0.3:40001"), ap("10.0.0.2:40001")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
}

func TestFoundDeviceReportsChanges(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	if !f.hear(testPair(1), 1, genuine, now) {
		t.Fatal("first sighting reported no change")
	}
	if f.hear(testPair(1), 1, genuine, now.Add(time.Second)) {
		t.Fatal("repeated sighting of the same address and key reported a change")
	}
	if !f.hear(testPair(1), 2, genuine, now.Add(2*time.Second)) {
		t.Fatal("a higher key number reported no change")
	}
	if f.keyNumber != 2 {
		t.Fatalf("keyNumber = %d, want 2", f.keyNumber)
	}
	// The key number is the highest that matched, so an older one does not lower it.
	if f.hear(testPair(1), 1, genuine, now.Add(3*time.Second)) {
		t.Fatal("an older key number reported a change")
	}
	if f.keyNumber != 2 {
		t.Fatalf("keyNumber = %d after an older key, want 2", f.keyNumber)
	}
}

func TestFoundDeviceKnownPairFromSixPortsKeepsGenuine(t *testing.T) {
	// Acceptance criterion 3: a replay of a known pair from one host, on six ports, leaves the genuine address
	// first and at most two entries of the attacker.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	for port := 50001; port <= 50006; port++ {
		f.hear(testPair(1), 1, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.9"), uint16(port)), now.Add(time.Duration(port)*time.Second))
	}
	list := f.list()
	if list[0] != genuine {
		t.Fatalf("first address = %v, want the genuine %v; list %v", list[0], genuine, list)
	}
	if n := hostCount(list, "10.0.0.9"); n > maxPortsPerHost {
		t.Fatalf("%d attacker entries, want at most %d", n, maxPortsPerHost)
	}
}

func TestFoundDeviceKnownPairFromSixAddressesKeepsGenuine(t *testing.T) {
	// Acceptance criterion 3: the same pair from six addresses leaves the genuine address first, and at most
	// four entries in all.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	for i := 10; i <= 15; i++ {
		f.hear(testPair(1), 1, netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", i)), 40001), now.Add(time.Duration(i)*time.Second))
	}
	list := f.list()
	if list[0] != genuine {
		t.Fatalf("first address = %v, want the genuine %v; list %v", list[0], genuine, list)
	}
	if len(list) > maxLocalAddresses {
		t.Fatalf("%d addresses, want at most %d", len(list), maxLocalAddresses)
	}
}

func TestFoundDeviceKnownPairReplayRoundsChangeNothingOfGenuine(t *testing.T) {
	// The replay repeated for many rounds, on six ports and from six addresses, never removes the genuine address.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	for round := 1; round <= 70; round++ {
		at := now.Add(time.Duration(round) * time.Second)
		for port := 1; port <= 6; port++ {
			f.hear(testPair(1), 1, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.9"), uint16(port)), at)
			f.hear(testPair(1), 1, netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", 20+port)), 40001), at)
		}
		list := f.list()
		if list[0] != genuine {
			t.Fatalf("round %d: first address = %v, want %v; list %v", round, list[0], genuine, list)
		}
		if hostCount(list, "10.0.0.9") > maxPortsPerHost || len(list) > maxLocalAddresses {
			t.Fatalf("round %d: list %v breaks the limits", round, list)
		}
	}
}

func TestFoundDeviceFreshPairsFromOneHostLeaveAnotherHost(t *testing.T) {
	// Fresh pairs from one host, on many ports, take at most two places and leave the genuine address of
	// another host.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	for port := 1; port <= 6; port++ {
		f.hear(testPair(100+port), 1, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.9"), uint16(port)), now.Add(time.Duration(port)*time.Second))
	}
	list := f.list()
	if !slices.Contains(list, genuine) {
		t.Fatalf("genuine address was evicted; list %v", list)
	}
	if n := hostCount(list, "10.0.0.9"); n > maxPortsPerHost {
		t.Fatalf("%d attacker entries, want at most %d", n, maxPortsPerHost)
	}
}

func TestFoundDeviceAttackerFirstIsCorrected(t *testing.T) {
	// An attacker is heard first with the pair. The genuine address replays the same pair, which does not make
	// it original. Its next fresh pair is original and newest, so it comes first.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	attacker := ap("10.0.0.9:666")
	f.hear(testPair(1), 1, attacker, now)
	f.hear(testPair(1), 1, genuine, now.Add(time.Second))
	if list := f.list(); list[0] != attacker || len(list) != 2 {
		t.Fatalf("after the replay list = %v, want the attacker first and the genuine second", list)
	}
	f.hear(testPair(2), 1, genuine, now.Add(2*time.Second))
	if list := f.list(); list[0] != genuine {
		t.Fatalf("after the fresh pair list = %v, want the genuine address first", list)
	}
}

func TestFoundDeviceAddressChangeWithFullList(t *testing.T) {
	// The device has four addresses, and moves to a new one with a fresh pair. The new address is listed first,
	// and the oldest original address goes.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	for i, a := range []string{"10.0.0.2:40001", "10.0.0.3:40001", "10.0.0.4:40001", "10.0.0.5:40001"} {
		f.hear(testPair(i+1), 1, ap(a), now.Add(time.Duration(i)*time.Second))
	}
	moved := ap("10.0.0.6:40001")
	f.hear(testPair(10), 1, moved, now.Add(10*time.Second))
	list := f.list()
	if list[0] != moved {
		t.Fatalf("first address = %v, want the new address %v; list %v", list[0], moved, list)
	}
	if slices.Contains(list, ap("10.0.0.2:40001")) {
		t.Fatalf("the oldest address is still listed: %v", list)
	}
	if len(list) != maxLocalAddresses {
		t.Fatalf("%d addresses, want %d", len(list), maxLocalAddresses)
	}
}

func TestFoundDeviceLimitPerHost(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:1"), now)
	f.hear(testPair(2), 1, ap("10.0.0.2:2"), now.Add(time.Second))
	// The third port of one host evicts the least recently heard port, which is 1.
	f.hear(testPair(3), 1, ap("10.0.0.2:3"), now.Add(2*time.Second))
	want := []netip.AddrPort{ap("10.0.0.2:3"), ap("10.0.0.2:2")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// The confirmed port 2 stays; the new ports take the place of the unconfirmed one.
	f.confirm(ap("10.0.0.2:2"))
	f.hear(testPair(4), 1, ap("10.0.0.2:4"), now.Add(3*time.Second))
	f.hear(testPair(5), 1, ap("10.0.0.2:5"), now.Add(4*time.Second))
	want = []netip.AddrPort{ap("10.0.0.2:5"), ap("10.0.0.2:2")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("after confirm list = %v, want %v", got, want)
	}
}

func TestFoundDeviceLimitTotal(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	for i := 2; i <= 5; i++ {
		f.hear(testPair(i), 1, netip.MustParseAddrPort(fmt.Sprintf("10.0.0.%d:1", i)), now.Add(time.Duration(i)*time.Second))
	}
	if n := len(f.list()); n != maxLocalAddresses {
		t.Fatalf("%d addresses, want %d", n, maxLocalAddresses)
	}
	// The sixth host evicts the least recently heard address, 10.0.0.2.
	f.hear(testPair(6), 1, ap("10.0.0.6:1"), now.Add(10*time.Second))
	want := []netip.AddrPort{ap("10.0.0.6:1"), ap("10.0.0.5:1"), ap("10.0.0.4:1"), ap("10.0.0.3:1")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// The confirmed address 10.0.0.3, the one heard longest ago, stays. The unconfirmed 10.0.0.4 goes.
	f.confirm(ap("10.0.0.3:1"))
	f.hear(testPair(7), 1, ap("10.0.0.7:1"), now.Add(11*time.Second))
	want = []netip.AddrPort{ap("10.0.0.7:1"), ap("10.0.0.6:1"), ap("10.0.0.5:1"), ap("10.0.0.3:1")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("after confirm list = %v, want %v", got, want)
	}
}

func TestFoundDeviceConfirmedNotEvictedByFreshPairs(t *testing.T) {
	// A confirmed address stays through six fresh pairs from six addresses. After failed it can be evicted.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	f.confirm(genuine)
	for i := 2; i <= 7; i++ {
		f.hear(testPair(i), 1, netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", 10+i)), 40001), now.Add(time.Duration(i)*time.Second))
		if !slices.Contains(f.list(), genuine) {
			t.Fatalf("confirmed address evicted by fresh pair %d; list %v", i, f.list())
		}
	}
	f.failed(genuine)
	for i := 8; i <= 13; i++ {
		f.hear(testPair(i), 1, netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", 10+i)), 40001), now.Add(time.Duration(i)*time.Second))
	}
	if slices.Contains(f.list(), genuine) {
		t.Fatalf("address with a failed session is still listed; list %v", f.list())
	}
}

func TestFoundDeviceTwoAddressesOnePair(t *testing.T) {
	// A device with two interfaces sends one pair from two addresses: both are listed.
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, genuine, now)
	f.hear(testPair(1), 1, ap("10.0.1.2:40001"), now.Add(time.Second))
	list := f.list()
	if len(list) != 2 || !slices.Contains(list, genuine) || !slices.Contains(list, ap("10.0.1.2:40001")) {
		t.Fatalf("list = %v, want both addresses", list)
	}
}

func TestFoundDeviceExpire(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:1"), now)
	f.hear(testPair(2), 1, ap("10.0.0.3:1"), now.Add(10*time.Second))
	if !f.expire(now.Add(5 * time.Second)) {
		t.Fatal("expire removed nothing and reported no change")
	}
	if want := []netip.AddrPort{ap("10.0.0.3:1")}; !slices.Equal(f.list(), want) {
		t.Fatalf("list = %v, want %v", f.list(), want)
	}
	if f.expire(now.Add(5 * time.Second)) {
		t.Fatal("second expire reported a change")
	}
	// The pairs stay known, so the expired address comes back on its next sighting.
	if len(f.pairOrder) != 2 {
		t.Fatalf("%d pairs remembered, want 2", len(f.pairOrder))
	}
	if !f.hear(testPair(1), 1, ap("10.0.0.2:1"), now.Add(20*time.Second)) {
		t.Fatal("sighting after expiry reported no change")
	}
}

func TestFoundDevicePairLimit(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	for i := range maxLocalPairs + 1 {
		f.hear(testPair(i), 1, ap("10.0.0.2:1"), now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(f.pairOrder) != maxLocalPairs || len(f.pairs) != maxLocalPairs {
		t.Fatalf("%d/%d pairs kept, want %d", len(f.pairOrder), len(f.pairs), maxLocalPairs)
	}
	if _, ok := f.pairs[testPair(0)]; ok {
		t.Fatal("the oldest pair is still remembered")
	}
	if _, ok := f.pairs[testPair(maxLocalPairs)]; !ok {
		t.Fatal("the newest pair is not remembered")
	}
}

func TestFoundDeviceListReturnsCopy(t *testing.T) {
	f := newFoundDevice()
	f.hear(testPair(1), 1, genuine, time.Unix(1000, 0))
	list := f.list()
	list[0] = ap("10.9.9.9:9")
	if f.list()[0] != genuine {
		t.Fatal("changing the returned list changed the device")
	}
}

func TestFoundDeviceListsHost(t *testing.T) {
	f := newFoundDevice()
	f.hear(testPair(1), 1, genuine, time.Unix(1000, 0))
	if !f.listsHost(netip.MustParseAddr("10.0.0.2")) || f.listsHost(netip.MustParseAddr("10.0.0.9")) {
		t.Fatal("listsHost does not match the listed addresses")
	}
}
