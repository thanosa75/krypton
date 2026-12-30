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

func TestFoundDeviceOrderOriginalFirst(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:40001"), now)
	f.hear(testPair(2), 1, ap("10.0.0.3:40001"), now.Add(time.Second))
	f.hear(testPair(3), 1, ap("10.0.0.4:40001"), now.Add(2*time.Second))
	want := []netip.AddrPort{ap("10.0.0.2:40001"), ap("10.0.0.4:40001"), ap("10.0.0.3:40001")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// A new sighting of an old address moves it to the front of its group.
	f.hear(testPair(2), 1, ap("10.0.0.3:40001"), now.Add(3*time.Second))
	want = []netip.AddrPort{ap("10.0.0.2:40001"), ap("10.0.0.3:40001"), ap("10.0.0.4:40001")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("after refresh list = %v, want %v", got, want)
	}
}

func TestFoundDeviceReportsChanges(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	a := ap("10.0.0.2:40001")
	if !f.hear(testPair(1), 1, a, now) {
		t.Fatal("first sighting reported no change")
	}
	if f.hear(testPair(1), 1, a, now.Add(time.Second)) {
		t.Fatal("repeated sighting of the same address and key reported a change")
	}
	if !f.hear(testPair(1), 2, a, now.Add(2*time.Second)) {
		t.Fatal("a different key number reported no change")
	}
	if f.keyNumber != 2 {
		t.Fatalf("keyNumber = %d, want 2", f.keyNumber)
	}
}

func TestFoundDeviceLimitPerHost(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:1"), now)
	f.hear(testPair(2), 1, ap("10.0.0.2:2"), now.Add(time.Second))
	// The third port of one host evicts the unconfirmed, non-original port 2.
	f.hear(testPair(3), 1, ap("10.0.0.2:3"), now.Add(2*time.Second))
	want := []netip.AddrPort{ap("10.0.0.2:1"), ap("10.0.0.2:3")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// With both confirmed, nothing can be evicted, so the new port is dropped.
	f.confirm(ap("10.0.0.2:1"))
	f.confirm(ap("10.0.0.2:3"))
	f.hear(testPair(4), 1, ap("10.0.0.2:4"), now.Add(3*time.Second))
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
	// The sixth host evicts the least recently heard non-original address, 10.0.0.3.
	f.hear(testPair(6), 1, ap("10.0.0.6:1"), now.Add(10*time.Second))
	want := []netip.AddrPort{ap("10.0.0.2:1"), ap("10.0.0.6:1"), ap("10.0.0.5:1"), ap("10.0.0.4:1")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// When every address is confirmed, a new address is dropped.
	for _, a := range want {
		f.confirm(a)
	}
	f.hear(testPair(7), 1, ap("10.0.0.7:1"), now.Add(11*time.Second))
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("after confirm list = %v, want %v", got, want)
	}
}

func TestFoundDeviceConfirmAndFailed(t *testing.T) {
	f := newFoundDevice()
	now := time.Unix(1000, 0)
	f.hear(testPair(1), 1, ap("10.0.0.2:1"), now)
	f.hear(testPair(2), 1, ap("10.0.0.2:2"), now.Add(time.Second))
	f.confirm(ap("10.0.0.2:2"))
	// Port 2 is confirmed, so the original port 1 is the one evicted.
	f.hear(testPair(3), 1, ap("10.0.0.2:3"), now.Add(2*time.Second))
	want := []netip.AddrPort{ap("10.0.0.2:3"), ap("10.0.0.2:2")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// A failed session releases port 2, which is the least recently heard, so it is evicted.
	f.failed(ap("10.0.0.2:2"))
	f.hear(testPair(4), 1, ap("10.0.0.2:4"), now.Add(3*time.Second))
	want = []netip.AddrPort{ap("10.0.0.2:4"), ap("10.0.0.2:3")}
	if got := f.list(); !slices.Equal(got, want) {
		t.Fatalf("after failed list = %v, want %v", got, want)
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
	// The announcements stay known, so the expired address comes back on the next sighting.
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
