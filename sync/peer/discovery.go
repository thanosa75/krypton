package peer

// Discovery finds the other devices of the group on the local network (N-36 to N-39) and opens sessions with them.
//
// Inputs: a DiscoveryConfig (identity, group of that identity, older group key numbers, announced TCP port,
// logger, settings, clock);
// the destination policy and the opener of the local network, which NewDiscovery takes from systemLocalNetwork
// and tests replace; the member list of SetDevices; the sightings of the local network; and the addresses,
// identifiers and sessions of Open and OpenAddress. Outputs: LocalView with a channel that closes at its next
// change; sessions of Group.Dial, after the exchange of the member list; errors with codes of error.go. Calls:
// localNetwork (mdns.go, mdnssocket.go), foundDevice (localdevices.go), newDeviceAnnouncement and localDeviceTag
// (announcement.go), readItem and nameOf (store.go, identity.go), Group.Dial (listexchange.go), Group.usable and
// Group.Identity (group.go) and netPolicy (netpolicy.go). Logs: state changes only, by name.
// Nothing here logs or prints an identifier, tag, salt, address or session part.
//
// Obligations, each pinned by a test:
//   LD-1 A device is listed only after an announcement whose tag verifies with a session part of a group key
//        number that this discovery holds, for a member of SetDevices (TestDiscoveryIgnoresOthers, TestFalseAnnouncement).
//   LD-2 The own announcement, heard back on the link, is never listed (TestDiscoveryFindsAndOpensSession, which
//        expects exactly one device, and TestDiscoveryStates).
//   LD-3 Only members of the last SetDevices are listed, and a removed member disappears from the view at once (TestDiscoverySetDevicesRemoves).
//   LD-4 Open tries the listed addresses in order and returns the first session; without an address it gives
//        CodeDeviceNotFound (TestDiscoveryFindsAndOpensSession, TestDiscoveryOpenWithoutAddress, TestDialFailure).
//   LD-5 The state reports the local network: LocalNoPermission for a refused permission, LocalBlocked when no
//        own announcement comes back, LocalSearching only after one has come back (TestDiscoveryStates).
//   LD-6 An announcement holds only the fields of Table 9 (TestAnnouncementHoldsOnlySpecFields).
//   LD-7 After Close, or the end of the context, every call returns CodeNodeStopped and View still answers
//        (TestDiscoveryClose).
//   LD-8 An invalid configuration stops the start with CodeInvalidArgument (TestDiscoveryBadConfiguration).
//   LD-9 Sightings of one source address are limited to localRate a second; the excess is dropped before any
//        tag check, and a source that is listed for a device is not refused a place (TestFalseAnnouncement,
//        subtests "flood from one source" and "many sources").
//   LD-10 A new announcement, with a new instance, salt and tag, is sent when the own addresses change (TestDiscoveryAfterAddressChange).
//   LD-11 A replay of a known announcement never removes a genuine address (TestFalseAnnouncement, subtests
//        "replay with six ports" and "replay from six addresses", and TestFoundDevice...).
//   LD-12 When the own addresses cannot be read, nothing is sent, the loop keeps its pace, and old addresses
//        still expire (TestDiscoveryAddressFailure).
//   LD-13 SetDevices sends the announcement and the query again at once (TestDiscoverySetDevicesPublishes).

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Timing of local discovery (N-38, Table 13 and the working defaults of PEER_NETWORK_SPEC.md).
const (
	localPoll       = 5 * time.Second // interval of the periodic check
	localEcho       = 3 * time.Second // time within which an own announcement must come back
	localDialLimit  = 5 * time.Second // time for one TCP dial to a found address
	localRate       = 5               // sightings a second from one source address
	localSources    = 64              // source addresses that the rate limit remembers
	localQueue      = 64              // sightings waiting for the run loop; a sighting beyond this is dropped
	localFirstWake  = time.Second     // first fast wake after an announcement or an address change
	localSecondWake = 2 * time.Second // second fast wake
)

var (
	errDiscoveryStopped = errors.New("local discovery is stopped")
	errNoLocalAddress   = errors.New("no address of the device is on the local network")
	errNoEcho           = errors.New("own announcement did not come back on the local network")
)

// LocalState is the state of local discovery as the view reports it.
type LocalState int

const (
	// LocalStarting is the state before the first announcement.
	LocalStarting LocalState = iota
	// LocalSearching means that the announcement is sent and the own announcement comes back.
	LocalSearching
	// LocalNoPermission means that the system refuses the local network to the application.
	LocalNoPermission
	// LocalBlocked means that the link carries no multicast or the own announcement does not come back.
	LocalBlocked
	// LocalStopped means that discovery has ended.
	LocalStopped
)

// String returns the name of the state.
func (s LocalState) String() string {
	switch s {
	case LocalStarting:
		return "starting"
	case LocalSearching:
		return "searching"
	case LocalNoPermission:
		return "no-permission"
	case LocalBlocked:
		return "blocked"
	case LocalStopped:
		return "stopped"
	}
	return fmt.Sprintf("LocalState(%d)", int(s))
}

// LocalDevice is a device of the group that was found on the local network.
type LocalDevice struct {
	ID        DeviceID
	KeyNumber uint32           // group key number that verified the last announcement
	Addresses []netip.AddrPort // in dial order
}

// LocalView is what discovery reports: its state, the error of the state, and the devices found.
type LocalView struct {
	State   LocalState
	Err     error
	Devices []LocalDevice
}

// DiscoveryConfig holds what NewDiscovery needs. Identity holds the own group key number, which must be above 0.
// Group is the group of the same device; Open and OpenAddress open their sessions through it.
// OlderKeyNumbers are the older group keys whose session parts also verify announcements; each must be
// above 0 and below the own number. Port is the TCP port that the device accepts sessions on. A nil Logger
// discards, and a nil Clock is the clock of the computer.
type DiscoveryConfig struct {
	Identity        *Identity
	Group           *Group
	OlderKeyNumbers []uint32
	Port            uint16
	Logger          *slog.Logger
	Settings        Settings
	Clock           Clock
}

// groupKey is one group key number with its session part. The part is cleared when discovery ends.
type groupKey struct {
	number uint32
	part   []byte
}

// Discovery finds the group devices on the local network. Its run goroutine owns the found devices and
// the local network; the other calls reach it through the work channel.
type Discovery struct {
	cfg       DiscoveryConfig
	own       DeviceID
	keys      []groupKey // the own key number first
	policy    *netPolicy
	open      openLocalNetwork
	sightings chan sighting
	work      chan func(*runLoop)
	closing   chan struct{}
	closeOnce sync.Once
	done      chan struct{}

	mu      sync.Mutex
	members map[DeviceID]struct{}
	view    LocalView
	changed chan struct{} // closed at the next change of view
}

// NewDiscovery starts local discovery on the system's local network. It checks the configuration first.
// The run goroutine stops when Close is called or when ctx ends.
func NewDiscovery(ctx context.Context, cfg DiscoveryConfig) (*Discovery, error) {
	cfg = withDiscoveryDefaults(cfg)
	policy := newNetPolicy()
	return newDiscovery(ctx, cfg, policy, systemLocalNetwork(policy, cfg.Clock, cfg.Logger))
}

// withDiscoveryDefaults fills in the logger and the clock when the caller left them out.
func withDiscoveryDefaults(cfg DiscoveryConfig) DiscoveryConfig {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Clock == nil {
		cfg.Clock = systemClock{}
	}
	return cfg
}

// newDiscovery is NewDiscovery with the policy and the opener as parameters, so that tests can simulate the link.
func newDiscovery(ctx context.Context, cfg DiscoveryConfig, policy *netPolicy, open openLocalNetwork) (*Discovery, error) {
	cfg = withDiscoveryDefaults(cfg)
	if err := cfg.check(); err != nil {
		return nil, err
	}
	keys, err := loadGroupKeys(ctx, cfg)
	if err != nil {
		return nil, err
	}
	d := &Discovery{
		cfg:       cfg,
		own:       cfg.Identity.DeviceID(),
		keys:      keys,
		policy:    policy,
		open:      open,
		sightings: make(chan sighting, localQueue),
		work:      make(chan func(*runLoop), localQueue),
		closing:   make(chan struct{}),
		done:      make(chan struct{}),
		members:   map[DeviceID]struct{}{},
		view:      LocalView{State: LocalStarting},
		changed:   make(chan struct{}),
	}
	go d.run(ctx)
	return d, nil
}

// check refuses a configuration that discovery cannot use (LD-8).
func (cfg DiscoveryConfig) check() error {
	if cfg.Identity == nil || cfg.Identity.store == nil {
		return &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	own := cfg.Identity.keyNumber
	if own == 0 {
		return &Error{Code: CodeInvalidArgument, Err: errNoGroupKey}
	}
	if cfg.Group.usable() != nil || cfg.Group.Identity() == nil {
		return &Error{Code: CodeInvalidArgument, Err: errGroupNotCreated}
	}
	if cfg.Group.Identity().DeviceID() != cfg.Identity.DeviceID() {
		return &Error{Code: CodeInvalidArgument, Err: errors.New("the group belongs to another identity")}
	}
	if cfg.Port == 0 {
		return &Error{Code: CodeInvalidArgument, Err: errors.New("announced port is 0")}
	}
	if err := cfg.Settings.validate(); err != nil {
		return err
	}
	for _, n := range cfg.OlderKeyNumbers {
		if n == 0 || n >= own {
			return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("older key number %d is not above 0 and below %d", n, own)}
		}
	}
	return nil
}

// loadGroupKeys reads the session parts of the own key number and of the older ones, once each.
func loadGroupKeys(ctx context.Context, cfg DiscoveryConfig) ([]groupKey, error) {
	numbers := []uint32{cfg.Identity.keyNumber}
	for _, n := range cfg.OlderKeyNumbers {
		if !slices.Contains(numbers, n) {
			numbers = append(numbers, n)
		}
	}
	keys := make([]groupKey, 0, len(numbers))
	for _, n := range numbers {
		part, err := readItem(ctx, cfg.Identity.store, nameOf(KeySessionPart, false, n), sessionPartLength)
		if err != nil {
			for _, k := range keys {
				clear(k.part)
			}
			return nil, err
		}
		keys = append(keys, groupKey{number: n, part: part})
	}
	return keys, nil
}

// SetDevices replaces the members of the group that discovery looks for. The own identifier is ignored.
// A device that is no longer a member has left the view when SetDevices returns (LD-3). The own announcement
// is sent again at once, so that the other devices answer the query and their announcements can be matched
// with the new members. It gives CodeNodeStopped after Close.
func (d *Discovery) SetDevices(ids []DeviceID) error {
	if err := d.alive(); err != nil {
		return err
	}
	members := make(map[DeviceID]struct{}, len(ids))
	for _, id := range ids {
		if id != d.own {
			members[id] = struct{}{}
		}
	}
	d.mu.Lock()
	d.members = members
	d.mu.Unlock()
	pruned := make(chan struct{})
	select {
	case d.work <- func(r *runLoop) { r.pruneMembers(); r.publish(); close(pruned) }:
	case <-d.done:
		return stoppedDiscovery()
	}
	select {
	case <-pruned:
		return nil
	case <-d.done:
		return stoppedDiscovery()
	}
}

// View returns a copy of the view and a channel that closes at its next change (LD-5). The copy is not shared.
func (d *Discovery) View() (LocalView, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return cloneView(d.view), d.changed
}

// Open dials the listed addresses of the device in order, and returns the first session that opens (LD-4).
// Without an address it gives CodeDeviceNotFound; otherwise it returns the error of the last address.
func (d *Discovery) Open(ctx context.Context, id DeviceID) (*Session, error) {
	if err := d.alive(); err != nil {
		return nil, err
	}
	addrs := d.addressesOf(id)
	if len(addrs) == 0 {
		return nil, &Error{Code: CodeDeviceNotFound, Err: errNoLocalAddress}
	}
	var last error
	for _, addr := range addrs {
		sess, err := d.dialDevice(ctx, id, addr)
		if err == nil {
			d.report(ctx, func(r *runLoop) { r.confirmed(id, addr) })
			return sess, nil
		}
		last = err
		d.report(ctx, func(r *runLoop) { r.dialFailed(id, addr, err) })
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// OpenAddress dials one typed or last known address of the device. The address is added to the policy first.
func (d *Discovery) OpenAddress(ctx context.Context, id DeviceID, addr netip.AddrPort) (*Session, error) {
	if err := d.alive(); err != nil {
		return nil, err
	}
	if err := d.policy.addTyped(addr); err != nil {
		return nil, err
	}
	return d.dialDevice(ctx, id, addr)
}

// dialDevice opens a TCP connection to the address under the local dial policy, then opens a session through
// the group with Group.Dial, which exchanges the member lists before it returns. Group.Dial closes the
// connection on every error, so this function does not. The state is read for dialFailure.
func (d *Discovery) dialDevice(ctx context.Context, id DeviceID, addr netip.AddrPort) (*Session, error) {
	dctx, cancel := context.WithTimeout(ctx, localDialLimit)
	conn, err := d.policy.dial(dctx, purposeLocal, "tcp", addr.String())
	cancel()
	if err != nil {
		return nil, dialFailure(runtime.GOOS, err, d.localState())
	}
	sess, err := d.cfg.Group.Dial(ctx, conn, id)
	if err != nil {
		return nil, dialFailure(runtime.GOOS, err, d.localState())
	}
	return sess, nil
}

// localState returns the state of the view.
func (d *Discovery) localState() LocalState {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.view.State
}

// dialFailure gives the code of a failed unicast dial. An error that already has a code keeps it. A refused
// local network permission gives CodeLocalPermission, and anything else, a refused connection included, gives
// CodeConnectionFailed. The unicast dial is not classified like a multicast send (localFailure, mdns.go):
// on macOS EHOSTUNREACH is also the error of a device that is switched off. So it counts as a refused
// permission only when discovery already is in LocalNoPermission. Its effect on the state was not tested on
// a Mac (see the manual check of KR-048). The cause stays in the error.
func dialFailure(goos string, err error, state LocalState) error {
	if err == nil {
		return nil
	}
	var coded *Error
	if errors.As(err, &coded) {
		return err
	}
	if permissionRefused(goos, err) || (goos == "darwin" && state == LocalNoPermission && errors.Is(err, syscall.EHOSTUNREACH)) {
		return &Error{Code: CodeLocalPermission, Err: err}
	}
	return &Error{Code: CodeConnectionFailed, Err: err}
}

// Close stops discovery and returns after the run goroutine and the local network have ended. It may be called twice.
func (d *Discovery) Close() error {
	d.closeOnce.Do(func() { close(d.closing) })
	<-d.done
	return nil
}

// alive returns CodeNodeStopped once Close was called or the run goroutine has ended (LD-7).
func (d *Discovery) alive() error {
	select {
	case <-d.closing:
		return stoppedDiscovery()
	case <-d.done:
		return stoppedDiscovery()
	default:
		return nil
	}
}

func stoppedDiscovery() error {
	return &Error{Code: CodeNodeStopped, Err: errDiscoveryStopped}
}

// report hands a change to the run goroutine. It gives up when the discovery ends or ctx ends.
func (d *Discovery) report(ctx context.Context, fn func(*runLoop)) {
	select {
	case d.work <- fn:
	case <-d.done:
	case <-ctx.Done():
	}
}

// heard is the callback of the local network. It never blocks: a sighting beyond the queue is dropped.
func (d *Discovery) heard(s sighting) {
	select {
	case d.sightings <- s:
	default:
	}
}

// addressesOf returns the addresses of a listed device, in dial order.
func (d *Discovery) addressesOf(id DeviceID) []netip.AddrPort {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, dev := range d.view.Devices {
		if dev.ID == id {
			return slices.Clone(dev.Addresses)
		}
	}
	return nil
}

// memberList returns the members as a copy.
func (d *Discovery) memberList() []DeviceID {
	d.mu.Lock()
	defer d.mu.Unlock()
	ids := make([]DeviceID, 0, len(d.members))
	for id := range d.members {
		ids = append(ids, id)
	}
	return ids
}

// memberSet returns a copy of the member set.
func (d *Discovery) memberSet() map[DeviceID]struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	set := make(map[DeviceID]struct{}, len(d.members))
	for id := range d.members {
		set[id] = struct{}{}
	}
	return set
}

// setView replaces the view and closes the change channel.
func (d *Discovery) setView(v LocalView) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.view = v
	close(d.changed)
	d.changed = make(chan struct{})
}

// cloneView copies the devices and their addresses.
func cloneView(v LocalView) LocalView {
	devs := make([]LocalDevice, len(v.Devices))
	for i, dev := range v.Devices {
		dev.Addresses = slices.Clone(dev.Addresses)
		devs[i] = dev
	}
	v.Devices = devs
	return v
}

// rateWindow counts the sightings of one source address in the current second.
type rateWindow struct {
	start time.Time
	count int
}

// runLoop is the state of the run goroutine. Only that goroutine touches it.
type runLoop struct {
	d            *Discovery
	net          localNetwork
	own          []announcement // the own announcements, the last one current
	sentAt       time.Time      // time of the first successful publish of the current announcement; zero before
	echoed       bool           // the current announcement came back on the link
	nextAnnounce time.Time
	fast         []time.Duration // pending fast wakes, after an announcement or an address change
	addrs        []netip.Addr
	devices      map[DeviceID]*foundDevice
	rate         map[netip.Addr]rateWindow
	state        LocalState
	err          error
}

// run is the run goroutine. It ends when Close is called or ctx ends, and then closes the local network.
func (d *Discovery) run(ctx context.Context) {
	defer close(d.done)
	r := &runLoop{
		d:       d,
		devices: map[DeviceID]*foundDevice{},
		rate:    map[netip.Addr]rateWindow{},
		state:   LocalStarting,
	}
	defer r.shutdown()
	r.tick()
	var wake <-chan struct{}
	var stop func() bool
	for {
		if wake == nil {
			ch := make(chan struct{}, 1)
			wake = ch
			stop = d.cfg.Clock.AfterFunc(r.nextDelay(), func() {
				select {
				case ch <- struct{}{}:
				default:
				}
			})
		}
		select {
		case <-ctx.Done():
			stop()
			return
		case <-d.closing:
			stop()
			return
		case s := <-d.sightings:
			r.sighted(s)
		case fn := <-d.work:
			fn(r)
		case <-wake:
			wake = nil
			r.tick()
		}
	}
}

// nextDelay returns the time to the next wake: the first fast wake, the periodic check, or the next
// announcement when that comes first. An announcement that is already overdue does not count, because a
// wake has just failed to send it: it waits for the next wake, so that the loop never spins (LD-12).
func (r *runLoop) nextDelay() time.Duration {
	delay := localPoll
	if len(r.fast) > 0 {
		delay = r.fast[0]
	}
	if len(r.own) > 0 {
		if until := r.nextAnnounce.Sub(r.d.cfg.Clock.Now()); until > 0 && until < delay {
			delay = until
		}
	}
	return delay
}

// tick runs one wake: it opens the local network when it is not open, sends the announcement when it is due,
// checks the addresses and the echo, and expires the addresses that were not heard for two announce intervals.
func (r *runLoop) tick() {
	now := r.d.cfg.Clock.Now()
	fastWake := false
	if len(r.fast) > 0 {
		r.fast = r.fast[1:]
		fastWake = true
	}
	if r.net == nil {
		n, err := r.d.open(r.d.heard)
		if err != nil {
			r.fail(err)
			return
		}
		r.net = n
	}
	// Without the addresses nothing is sent, but the echo and the expiry are still checked.
	if changed, ok := r.checkAddresses(); ok {
		if len(r.own) == 0 || changed || !now.Before(r.nextAnnounce) {
			r.announce(now)
		} else if fastWake || r.state != LocalSearching {
			r.publish()
		}
	}
	r.checkEcho(now)
	r.expire(now)
}

// announce makes a new announcement, with a new instance name, salt and tag (N-37), and sends it. The
// announcement that it replaces stays known for the echo, so that a late echo of it still counts.
func (r *runLoop) announce(now time.Time) {
	a, err := newDeviceAnnouncement(r.d.keys[0].part, r.d.own, r.d.cfg.Port, rand.Reader)
	if err != nil {
		r.setState(LocalBlocked, err)
		return
	}
	r.own = append(r.own, a)
	if len(r.own) > 2 {
		r.own = r.own[len(r.own)-2:]
	}
	r.sentAt = time.Time{}
	r.echoed = false
	r.nextAnnounce = now.Add(r.d.cfg.Settings.AnnounceInterval)
	r.fast = []time.Duration{localFirstWake, localSecondWake}
	r.publish()
}

// publish sends the current announcement again, with the query. It is a no-op before the first announcement
// or when the local network is not open. A failure sets the state. A success does not change the state: only
// the own announcement heard back on the link sets LocalSearching (LD-5, see sighted).
func (r *runLoop) publish() {
	if r.net == nil || len(r.own) == 0 {
		return
	}
	if err := r.net.publish(r.own[len(r.own)-1]); err != nil {
		r.fail(err)
		return
	}
	if r.sentAt.IsZero() {
		r.sentAt = r.d.cfg.Clock.Now()
	}
}

// checkAddresses reports whether the own addresses changed since the last wake. The caller then announces
// again, with a new instance, salt and tag (LD-10). ok is false when the addresses cannot be read.
func (r *runLoop) checkAddresses() (changed, ok bool) {
	addrs, err := r.net.addresses()
	if err != nil {
		r.fail(err)
		return false, false
	}
	if slices.Equal(addrs, r.addrs) {
		return false, true
	}
	r.addrs = addrs
	return true, true
}

// checkEcho sets LocalBlocked when the current announcement, sent successfully, did not come back within
// localEcho of its first successful publish (LD-5). Only a state in which the link is thought to work is
// changed here; a failure of a publish keeps its own state and cause, and a later echo recovers the state.
// Multicast that an access point drops gives no error, and cannot be told from a network without other
// devices; the echo is the only check of that.
func (r *runLoop) checkEcho(now time.Time) {
	if len(r.own) == 0 || r.echoed || r.sentAt.IsZero() || now.Sub(r.sentAt) < localEcho {
		return
	}
	if r.state != LocalStarting && r.state != LocalSearching {
		return
	}
	r.setState(LocalBlocked, &Error{Code: CodeMulticastBlocked, Err: errNoEcho})
}

// expire removes the addresses that were not heard for two announce intervals (N-38).
func (r *runLoop) expire(now time.Time) {
	cut := now.Add(-2 * r.d.cfg.Settings.AnnounceInterval)
	changed := false
	for _, f := range r.devices {
		if f.expire(cut) {
			changed = true
		}
	}
	if changed {
		r.commit()
	}
}

// fail sets the state for an error of the local network.
func (r *runLoop) fail(err error) {
	state := LocalBlocked
	var coded *Error
	if errors.As(err, &coded) && coded.Code == CodeLocalPermission {
		state = LocalNoPermission
	}
	r.setState(state, err)
}

// sighted handles one sighting. An own announcement only marks the echo. Any other one must come from a
// source within the rate limit and carry a tag that verifies for a member (LD-1, LD-2, LD-9).
func (r *runLoop) sighted(s sighting) {
	a := s.announcement
	if a.kind != kindDevice {
		return
	}
	if n := len(r.own); n > 0 {
		if sameTag(a, r.own[n-1]) {
			r.echoed = true
			r.searching()
			return
		}
		if n > 1 && sameTag(a, r.own[n-2]) {
			r.searching()
			return
		}
	}
	now := r.d.cfg.Clock.Now()
	if !r.allow(s.address.Addr(), now) {
		return
	}
	id, key, ok := r.verify(a)
	if !ok {
		return
	}
	f := r.devices[id]
	if f == nil {
		f = newFoundDevice()
		r.devices[id] = f
	}
	if f.hear(localPair{salt: a.salt, tag: a.tag}, key, s.address, now) {
		r.commit()
	}
}

// sameTag reports whether two announcements have the same salt and tag. The tag is compared in constant time.
func sameTag(a, b announcement) bool {
	return a.salt == b.salt && subtle.ConstantTimeCompare(a.tag[:], b.tag[:]) == 1
}

// verify looks for the member and the group key whose session part gives the tag of the announcement.
func (r *runLoop) verify(a announcement) (DeviceID, uint32, bool) {
	for _, id := range r.d.memberList() {
		for _, k := range r.d.keys {
			tag, err := localDeviceTag(k.part, a.salt, id)
			if err != nil {
				continue
			}
			if subtle.ConstantTimeCompare(tag[:], a.tag[:]) == 1 {
				return id, k.number, true
			}
		}
	}
	return DeviceID{}, 0, false
}

// searching sets LocalSearching, which an own announcement heard back on the link proves (LD-5).
func (r *runLoop) searching() {
	if r.state != LocalSearching {
		r.setState(LocalSearching, nil)
	}
}

// listed reports whether a found device has an address with this IPv4 address.
func (r *runLoop) listed(ip netip.Addr) bool {
	for _, f := range r.devices {
		if f.listsHost(ip) {
			return true
		}
	}
	return false
}

// allow applies the rate limit of one source address (LD-9). A new source is refused when the table is full of
// sources that were seen in the current second, unless the source is already listed for a device: such a source
// needs no place among the localSources, because the number of listed addresses is limited by the device lists.
func (r *runLoop) allow(ip netip.Addr, now time.Time) bool {
	w, known := r.rate[ip]
	if !known {
		if len(r.rate) >= localSources {
			for src, old := range r.rate {
				if now.Sub(old.start) >= time.Second {
					delete(r.rate, src)
				}
			}
			if len(r.rate) >= localSources && !r.listed(ip) {
				return false
			}
		}
		r.rate[ip] = rateWindow{start: now, count: 1}
		return true
	}
	if now.Sub(w.start) >= time.Second {
		r.rate[ip] = rateWindow{start: now, count: 1}
		return true
	}
	if w.count >= localRate {
		return false
	}
	w.count++
	r.rate[ip] = w
	return true
}

// confirmed marks an address whose session opened, so that eviction keeps it.
func (r *runLoop) confirmed(id DeviceID, addr netip.AddrPort) {
	if f := r.devices[id]; f != nil {
		f.confirm(addr)
	}
}

// dialFailed clears the mark of an address whose session failed, and sets LocalNoPermission for a refused permission.
func (r *runLoop) dialFailed(id DeviceID, addr netip.AddrPort, err error) {
	if f := r.devices[id]; f != nil {
		f.failed(addr)
	}
	var coded *Error
	if errors.As(err, &coded) && coded.Code == CodeLocalPermission {
		r.setState(LocalNoPermission, err)
	}
}

// pruneMembers drops the found devices that are no longer members (LD-3).
func (r *runLoop) pruneMembers() {
	members := r.d.memberSet()
	changed := false
	for id := range r.devices {
		if _, ok := members[id]; !ok {
			delete(r.devices, id)
			changed = true
		}
	}
	if changed {
		r.commit()
	}
}

// setState changes the state and the error, and publishes the view when either changed.
func (r *runLoop) setState(state LocalState, err error) {
	if state == r.state && sameError(err, r.err) {
		return
	}
	r.state = state
	r.err = err
	r.d.cfg.Logger.Info("local discovery state", "state", state.String())
	r.commit()
}

// sameError reports whether two errors are both nil, or have the same text.
func sameError(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Error() == b.Error()
}

// commit publishes the view of the found devices and state, and sets the addresses that the policy allows.
func (r *runLoop) commit() {
	var devs []LocalDevice
	var all []netip.AddrPort
	for id, f := range r.devices {
		list := f.list()
		if len(list) == 0 {
			continue
		}
		devs = append(devs, LocalDevice{ID: id, KeyNumber: f.keyNumber, Addresses: list})
		all = append(all, list...)
	}
	slices.SortFunc(devs, func(a, b LocalDevice) int { return compareIDs(a.ID, b.ID) })
	// The policy first: a caller woken by the new view must already find its addresses allowed.
	r.d.policy.setLocal(all)
	r.d.setView(LocalView{State: r.state, Err: r.err, Devices: devs})
}

// shutdown closes the local network, clears the found devices and the session parts, and publishes LocalStopped.
func (r *runLoop) shutdown() {
	if r.net != nil {
		_ = r.net.close()
	}
	r.devices = map[DeviceID]*foundDevice{}
	r.setState(LocalStopped, nil)
	for i := range r.d.keys {
		clear(r.d.keys[i].part)
	}
}
