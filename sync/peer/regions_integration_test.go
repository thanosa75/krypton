//go:build integration

package peer

// Inputs: nothing from the caller but the testing.T. The test has four relays of distinct
// regions on 127.0.0.1, with fixed delays before their probe answers, and a group that uses
// three of them. Outputs: pass or fail of the test. The meeting region is read from the
// packets that the relays record. Calls: OpenRegions' internals (openRegions, with a probe
// that goes through loopbackDialer), MeasureRegions, CreateGroup and LoadGroup, startNode
// through startLoopbackNode, and the relay helpers of relay_integration_test.go.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"testing"
	"time"
)

// regionFixture is a set of four relays, one per region. The group uses 9, 3 and 6; the
// region 14 is in the list but never in the group. The delays are 300, 0, 450 and 150 ms,
// so the three fastest are 3, 6 and 9.
type regionFixture struct {
	group  []uint16
	list   []RelayRegion
	relays map[uint16]*testRelay
}

// startRegionFixture starts the four relays. They stop at the end of the test.
func startRegionFixture(t *testing.T) *regionFixture {
	t.Helper()
	f := &regionFixture{group: []uint16{9, 3, 6}, relays: map[uint16]*testRelay{}}
	for _, d := range []struct {
		id    uint16
		delay time.Duration
	}{{9, 300 * time.Millisecond}, {3, 0}, {14, 450 * time.Millisecond}, {6, 150 * time.Millisecond}} {
		r := startRegionRelay(t, d.id, d.delay)
		f.relays[d.id] = r
		f.list = append(f.list, relayRegionOf(r.region))
	}
	return f
}

// listOf returns the relay list of the regions in ids.
func (f *regionFixture) listOf(ids ...uint16) []RelayRegion {
	var out []RelayRegion
	for _, rr := range f.list {
		if slices.Contains(ids, rr.ID) {
			out = append(out, rr)
		}
	}
	return out
}

// listWithout returns the relay list without the region id.
func (f *regionFixture) listWithout(id uint16) []RelayRegion {
	var out []RelayRegion
	for _, rr := range f.list {
		if rr.ID != id {
			out = append(out, rr)
		}
	}
	return out
}

// relayRegionOf converts a test relay region to the relay list of the group. The relay
// is reached at 127.0.0.1, and the certificate is pinned by its hash.
func relayRegionOf(nr NetRelayRegion) RelayRegion {
	rr := nr.Relays[0]
	return RelayRegion{
		ID:   nr.ID,
		Code: nr.Code,
		Name: nr.Code,
		Relays: []Relay{{
			Name:     nr.Code,
			HostName: rr.Host,
			IPv4:     rr.IPv4.String(),
			CertName: rr.CertName,
			DERPPort: rr.DERPPort,
			STUNPort: rr.STUNPort,
		}},
	}
}

// regionSettings returns the default settings with the intervals of the regions shortened,
// so that a change shows within a few seconds.
func regionSettings() Settings {
	s := DefaultSettings()
	s.RegionTimeout = 2 * time.Second
	s.EarlierRegionRetry = 2 * time.Second
	s.PathLost = time.Second
	return s
}

// loopbackProbe is the probe of the regions that dials only loopback addresses.
func loopbackProbe() regionProbe {
	return newRegionProbe(loopbackDialer((&net.Dialer{}).DialContext))
}

// refusing returns a probe that refuses the region id and probes the others with base.
func refusing(base regionProbe, id uint16) regionProbe {
	return func(ctx context.Context, d NetRelayRegion) (time.Duration, error) {
		if d.ID == id {
			return 0, errors.New("test: region refused by the probe")
		}
		return base(ctx, d)
	}
}

// openTestRegions opens the regions of the identity with the group and the list. A nil
// probe is the loopback probe. The regions close at the end of the test.
func openTestRegions(t *testing.T, id *Identity, group []uint16, list []RelayRegion, probe regionProbe) *Regions {
	t.Helper()
	if probe == nil {
		probe = loopbackProbe()
	}
	logs := &syncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r, err := openRegions(t.Context(), RegionsConfig{
		Identity: id,
		Group:    group,
		List:     list,
		Logger:   logger,
		Settings: regionSettings(),
	}, probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// usableOf returns the usable regions of r, in order.
func usableOf(r *Regions) []uint16 {
	st, _ := r.Current()
	return st.Usable
}

// orderOf returns the three regions of N-30 of r, in order.
func orderOf(r *Regions) []uint16 {
	st, _ := r.Current()
	return st.Order
}

// waitUsable polls the usable regions of r until cond holds.
func waitUsable(t *testing.T, what string, r *Regions, cond func(usable []uint16) bool) {
	t.Helper()
	waitUntil(t, what, func() bool { return cond(usableOf(r)) })
}

// lacks reports a condition on usable regions: id is not among them.
func lacks(id uint16) func([]uint16) bool {
	return func(u []uint16) bool { return !slices.Contains(u, id) }
}

// isHome reports a condition on usable regions: id is the first of them.
func isHome(id uint16) func([]uint16) bool {
	return func(u []uint16) bool { return len(u) > 0 && u[0] == id }
}

// startRegionNode starts a node of the identity with the regions, and stops it at the end of the test.
func startRegionNode(t *testing.T, id *Identity, regions *Regions, logs *syncBuffer) *Node {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := startLoopbackNode(ctx, NodeConfig{
		Identity: id,
		Dir:      t.TempDir(),
		Regions:  regions,
		Logger:   logger,
		Settings: regionSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// regionDevice returns the record of the device of id that lists the usable regions. Its
// Region is 0, so the node computes the meeting region from Regions.
func regionDevice(id *Identity, l Local, usable []uint16, withAddresses bool) NetDevice {
	d := nodeDeviceOf(id, l, withAddresses)
	d.Region = 0
	d.Regions = slices.Clone(usable)
	return d
}

// relist gives the node the device d as its only other device.
func relist(t *testing.T, n *Node, d NetDevice) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	if err := n.SetDevices(ctx, []NetDevice{d}); err != nil {
		t.Fatal(err)
	}
}

// regionPair is two nodes, one per identity, that know each other through their regions.
type regionPair struct {
	a, b     *Node
	ida, idb *Identity
	la, lb   Local
	ra, rb   *Regions
}

// startRegionPair starts two nodes with their regions and lists each other with the usable
// regions that each has now. The lists hold the addresses only when withAddresses is set.
func startRegionPair(t *testing.T, ida, idb *Identity, ra, rb *Regions, withAddresses bool) regionPair {
	t.Helper()
	logs := &syncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	p := regionPair{ida: ida, idb: idb, ra: ra, rb: rb}
	p.a = startRegionNode(t, ida, ra, logs)
	p.b = startRegionNode(t, idb, rb, logs)
	p.la, p.lb = nodeLocal(t, p.a), nodeLocal(t, p.b)
	relist(t, p.a, regionDevice(idb, p.lb, usableOf(rb), withAddresses))
	relist(t, p.b, regionDevice(ida, p.la, usableOf(ra), withAddresses))
	return p
}

// servePings answers the ping of every connection on SessionPort of n.
func servePings(t *testing.T, n *Node) {
	t.Helper()
	serve(t, n, SessionPort, answerPing)
}

// pingOnce dials SessionPort of to from from, sends "ping" and expects "pong". It returns an
// error instead of failing, so that the caller can bound it.
func pingOnce(ctx context.Context, from *Node, to DeviceID) error {
	conn, err := from.Dial(ctx, to, SessionPort)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if string(reply) != "pong" {
		return fmt.Errorf("reply %q, want pong", reply)
	}
	return nil
}

// mustPing runs pingOnce, bounded by limit, and fails the test on an error.
func mustPing(t *testing.T, from *Node, to DeviceID, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	if err := pingOnce(ctx, from, to); err != nil {
		states, _ := from.RelayStates()
		t.Fatalf("ping within %v: %v; relay states of the caller %+v", limit, err, states)
	}
}

// countPackets returns the number of packets that the relay recorded from src to dst.
func countPackets(r *testRelay, src, dst [32]byte) int {
	n := 0
	for _, p := range r.packets() {
		if p.src == src && p.dst == dst {
			n++
		}
	}
	return n
}

// waitLocalRegion polls until the node reports the home region want.
func waitLocalRegion(t *testing.T, n *Node, want uint16) {
	t.Helper()
	waitUntil(t, fmt.Sprintf("the home region %d", want), func() bool {
		l, _ := n.Local()
		return l.Region == want
	})
}

// TestMeasuredRegionsAreStored checks criterion 1: the three fastest regions are measured
// once each and stored in the group, and they come back from the stored group unchanged.
func TestMeasuredRegionsAreStored(t *testing.T) {
	limitTest(t) // not parallel: it orders relays by their delays
	for _, tc := range []struct {
		name string
		ids  []uint16
	}{
		{"three relays", []uint16{9, 3, 6}},
		{"four relays", []uint16{9, 3, 14, 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startRegionFixture(t)
			logs := &syncBuffer{}
			logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
			defer cancel()

			got, err := MeasureRegions(ctx, MeasureConfig{
				List:     f.listOf(tc.ids...),
				Logger:   logger,
				Settings: regionSettings(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if want := []uint16{3, 6, 9}; !slices.Equal(got, want) {
				t.Fatalf("measured regions %v, want %v", got, want)
			}
			for _, id := range tc.ids {
				if n := f.relays[id].probeCount(); n != 1 {
					t.Fatalf("region %d was probed %d times, want once", id, n)
				}
			}

			store := newMemoryStore()
			g, err := CreateGroup(ctx, store, GroupOptions{
				GroupName:    "group",
				PersonName:   "person",
				DeviceName:   "device",
				RelayRegions: got,
			})
			if err != nil {
				t.Fatal(err)
			}
			if stored := g.Members().RelayRegions; !slices.Equal(stored, got) {
				t.Fatalf("stored regions %v, want %v", stored, got)
			}
			loaded, err := LoadGroup(ctx, store)
			if err != nil {
				t.Fatal(err)
			}
			if stored := loaded.Members().RelayRegions; !slices.Equal(stored, got) {
				t.Fatalf("regions after loading %v, want %v", stored, got)
			}
		})
	}
}

// TestMeetInSecondRegion checks criterion 2: when the home region is not reachable, two
// devices meet in the second region, and they keep meeting there when the first region
// stops while they are connected.
func TestMeetInSecondRegion(t *testing.T) {
	t.Parallel() // each case has its own limit
	t.Run("first region down before the start", func(t *testing.T) {
		parallelTest(t)
		f := startRegionFixture(t)
		ida, idb := freshIdentity(t), freshIdentity(t)
		ra := openTestRegions(t, ida, f.group, f.list, nil)
		rb := openTestRegions(t, idb, f.group, f.list, nil)
		order := orderOf(ra)
		first, second, third := order[0], order[1], order[2]

		f.relays[first].stop()
		waitUsable(t, "both sides drop the first region", ra, lacks(first))
		waitUsable(t, "the other side drops the first region", rb, lacks(first))

		p := startRegionPair(t, ida, idb, ra, rb, false)
		servePings(t, p.a)
		servePings(t, p.b)
		mustPing(t, p.a, idb.DeviceID(), time.Minute)
		mustPing(t, p.b, ida.DeviceID(), time.Minute)

		ka, kb := netKeyOf(ida), netKeyOf(idb)
		if !hasPacket(f.relays[second], ka, kb) || !hasPacket(f.relays[second], kb, ka) {
			t.Fatalf("the packets did not go through the second region %d", second)
		}
		if hasPacket(f.relays[third], ka, kb) || hasPacket(f.relays[third], kb, ka) {
			t.Fatalf("the packets went through region %d, not the meeting region %d", third, second)
		}
	})

	t.Run("first region stops while connected", func(t *testing.T) {
		parallelTest(t)
		f := startRegionFixture(t)
		ida, idb := freshIdentity(t), freshIdentity(t)
		ra := openTestRegions(t, ida, f.group, f.list, nil)
		rb := openTestRegions(t, idb, f.group, f.list, nil)
		order := orderOf(ra)
		first, second := order[0], order[1]
		p := startRegionPair(t, ida, idb, ra, rb, false)
		servePings(t, p.a)
		servePings(t, p.b)
		ka, kb := netKeyOf(ida), netKeyOf(idb)

		mustPing(t, p.a, idb.DeviceID(), time.Minute)
		if !hasPacket(f.relays[first], ka, kb) {
			t.Fatalf("the first contact did not go through the first region %d", first)
		}

		before := countPackets(f.relays[second], ka, kb)
		f.relays[first].stop()
		waitUsable(t, "the first side drops the first region", ra, lacks(first))
		waitUsable(t, "the other side drops the first region", rb, lacks(first))
		relist(t, p.a, regionDevice(idb, p.lb, usableOf(rb), false))
		relist(t, p.b, regionDevice(ida, p.la, usableOf(ra), false))

		mustPing(t, p.a, idb.DeviceID(), time.Minute)
		mustPing(t, p.b, ida.DeviceID(), time.Minute)
		if n := countPackets(f.relays[second], ka, kb); n <= before {
			t.Fatalf("no packet went through the second region %d after the change", second)
		}
		if !hasPacket(f.relays[second], kb, ka) {
			t.Fatalf("no packet went from the second device through the second region %d", second)
		}
	})
}

// TestReturnToFirstRegion checks criterion 3: a session that moved to the second region
// goes back to the first when the first region returns. A transfer runs when the first
// region stops, and another one goes through the first region after the return. Every
// byte arrives in order on the same connection.
func TestReturnToFirstRegion(t *testing.T) {
	parallelTest(t)
	f := startRegionFixture(t)
	ida, idb := freshIdentity(t), freshIdentity(t)
	ra := openTestRegions(t, ida, f.group, f.list, nil)
	rb := openTestRegions(t, idb, f.group, f.list, nil)
	first := orderOf(ra)[0]
	p := startRegionPair(t, ida, idb, ra, rb, false)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	sa, sb := relaySession(t, ctx, p.a, relayListener(t, p.b, SessionPort), p.b, ida, idb)

	ka, kb := netKeyOf(ida), netKeyOf(idb)
	data := sessionRandomBytes(t, 4<<20)
	moving := async(func() transferResult { return transfer(sa, sb, data) })
	waitUntil(t, "bytes through the first region", func() bool {
		return f.relays[first].bytesBetween(ka, kb) >= 64<<10
	})
	select {
	case <-moving:
		t.Fatal("the transfer ended before the first region stopped; use more data")
	default:
	}

	f.relays[first].stop()
	waitUsable(t, "the first side drops the first region", ra, lacks(first))
	waitUsable(t, "the other side drops the first region", rb, lacks(first))
	relist(t, p.a, regionDevice(idb, p.lb, usableOf(rb), false))
	relist(t, p.b, regionDevice(ida, p.la, usableOf(ra), false))

	f.relays[first].restart()
	waitUsable(t, "the first side has the first region at home", ra, isHome(first))
	waitUsable(t, "the other side has the first region at home", rb, isHome(first))
	relist(t, p.a, regionDevice(idb, p.lb, usableOf(rb), false))
	relist(t, p.b, regionDevice(ida, p.la, usableOf(ra), false))
	checkTransfer(t, "transfer across the return", within(t, moving, integrationTimeout), data)

	// The first transfer may end before the return, and a node may keep or take the second
	// region as home for a while: a netcheck that was under way at the return can finish
	// after it. So send on the same connection until a block takes the first region.
	sendBlock := func(size int) (atFirst bool) {
		t.Helper()
		block := sessionRandomBytes(t, size)
		before := f.relays[first].bytesBetween(ka, kb)
		sent := async(func() transferResult { return transfer(sa, sb, block) })
		checkTransfer(t, "transfer after the return", within(t, sent, integrationTimeout), block)
		return f.relays[first].bytesBetween(ka, kb)-before >= size
	}
	waitUntil(t, "a block through the first region", func() bool { return sendBlock(64 << 10) })
	waitLocalRegion(t, p.a, first)
	waitLocalRegion(t, p.b, first)
	if !sendBlock(1 << 20) {
		t.Fatalf("the data after the return did not go through the first region %d", first)
	}
}

// TestOneSideSeesFirstRegion checks criterion 4: when one side does not see the first
// region, the two sides still compute the same meeting region, and data goes both ways in
// the second region. The device that has only the later region dials first, so the
// contact of the other side must have reached it.
func TestOneSideSeesFirstRegion(t *testing.T) {
	t.Parallel() // each case has its own limit
	for _, tc := range []struct {
		name   string
		refuse bool // the probe of B refuses the first region, instead of the list lacking it
	}{
		{"list lacks first", false},
		{"probe refuses first", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parallelTest(t)
			f := startRegionFixture(t)
			ida, idb := freshIdentity(t), freshIdentity(t)
			ra := openTestRegions(t, ida, f.group, f.list, nil)
			first := orderOf(ra)[0]
			second := orderOf(ra)[1]

			var rb *Regions
			if tc.refuse {
				rb = openTestRegions(t, idb, f.group, f.list, refusing(loopbackProbe(), first))
			} else {
				rb = openTestRegions(t, idb, f.group, f.listWithout(first), nil)
			}
			if slices.Contains(usableOf(rb), first) {
				t.Fatalf("the second device still has the first region %d: %v", first, usableOf(rb))
			}

			p := startRegionPair(t, ida, idb, ra, rb, false)
			servePings(t, p.a)
			servePings(t, p.b)
			ka, kb := netKeyOf(ida), netKeyOf(idb)

			mustPing(t, p.b, ida.DeviceID(), time.Minute)
			mustPing(t, p.a, idb.DeviceID(), time.Minute)

			if !hasPacket(f.relays[second], kb, ka) || !hasPacket(f.relays[second], ka, kb) {
				t.Fatalf("the packets did not go both ways through the second region %d", second)
			}
			if hasPacket(f.relays[first], kb, ka) {
				t.Fatalf("the second device sent packets through the first region %d", first)
			}
		})
	}
}

// TestNoRelayKeepsLocalSession checks criterion 7: when every relay stops, the regions report
// no relay, and a session that is open keeps carrying data on the addresses of the devices.
// A new connection through the addresses still works.
func TestNoRelayKeepsLocalSession(t *testing.T) {
	parallelTest(t)
	f := startRegionFixture(t)
	ida, idb := freshIdentity(t), freshIdentity(t)
	ra := openTestRegions(t, ida, f.group, f.list, nil)
	rb := openTestRegions(t, idb, f.group, f.list, nil)
	p := startRegionPair(t, ida, idb, ra, rb, true)
	ctx, cancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer cancel()
	ln := relayListener(t, p.b, SessionPort)
	sa, sb := relaySession(t, ctx, p.a, ln, p.b, ida, idb)

	warmForward := sessionRandomBytes(t, 1<<20)
	warmBack := sessionRandomBytes(t, 1<<20)
	fwd := async(func() transferResult { return transfer(sa, sb, warmForward) })
	back := async(func() transferResult { return transfer(sb, sa, warmBack) })
	checkTransfer(t, "warm-up, dialler to listener", within(t, fwd, integrationTimeout), warmForward)
	checkTransfer(t, "warm-up, listener to dialler", within(t, back, integrationTimeout), warmBack)

	for _, r := range f.relays {
		r.stop()
	}
	waitUntil(t, "the first side reports no relay", func() bool {
		st, _ := ra.Current()
		return st.Err() != nil
	})
	waitUntil(t, "the second side reports no relay", func() bool {
		st, _ := rb.Current()
		return st.Err() != nil
	})
	st, _ := ra.Current()
	checkCode(t, st.Err(), CodeNoRelay)
	st, _ = rb.Current()
	checkCode(t, st.Err(), CodeNoRelay)

	checkCtx, checkCancel := context.WithTimeout(t.Context(), integrationTimeout)
	defer checkCancel()
	checkCode(t, ra.Check(checkCtx), CodeNoRelay)
	checkCode(t, rb.Check(checkCtx), CodeNoRelay)

	openForward := sessionRandomBytes(t, 1<<20)
	openBack := sessionRandomBytes(t, 1<<20)
	fwd = async(func() transferResult { return transfer(sa, sb, openForward) })
	back = async(func() transferResult { return transfer(sb, sa, openBack) })
	checkTransfer(t, "open session, dialler to listener", within(t, fwd, integrationTimeout), openForward)
	checkTransfer(t, "open session, listener to dialler", within(t, back, integrationTimeout), openBack)

	c := connectNewSession(t, ctx, p, ln)
	small := sessionRandomBytes(t, 64<<10)
	checkTransfer(t, "new session", transfer(c.dialer, c.listener, small), small)
}

// connectNewSession opens a second session from the first node to the second through the
// listener ln, through the addresses of the devices, and closes it at the end of the test.
func connectNewSession(t *testing.T, ctx context.Context, p regionPair, ln net.Listener) connection {
	t.Helper()
	dconn, lconn := relayConns(t, p.a, ln, p.b)
	c := connectConns(ctx, dconn, lconn, p.ida, p.idb, p.idb.DeviceID(), []DeviceID{p.ida.DeviceID()})
	if c.dialErr != nil || c.acceptErr != nil {
		t.Fatalf("new session: dial: %v; accept: %v", c.dialErr, c.acceptErr)
	}
	t.Cleanup(func() { closeSessions(c) })
	return c
}
