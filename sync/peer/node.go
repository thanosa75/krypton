package peer

// Inputs: a NodeConfig (the Identity of this device in one group, the absolute
// folder, the relay regions or the Regions that follow them, a logger, the Settings
// and an optional Clock); the device lists that the caller gives to SetDevices; the
// ports and device identifiers that Dial and Listen take; and the Local values that
// the control server reports. Outputs: a Node with its tunnel address; *Conn
// connections that know their device and its Access; listeners that accept only
// devices of the list, on the port of their Access; and the Local values with a
// channel that closes at the next change. Calls: startNode runs newControlServer,
// newNetPolicy, newRelayGate and the engine constructor (newTsnetEngine in
// production); Regions gives the relay list and its changes; Identity.networkKey
// reads the network secret; Clock starts the timers; the engine answers loaded and
// contact (N-32); the relay gate gives the regions that the control server serves
// (relaygate.go). Log lines go to the logger of the caller and hold no key. Nothing
// is written to stdout or stderr.
//
// Relays (N-45 to N-49): the engine reaches each relay through the relay gate, a
// listener on 127.0.0.1 for each relay. The policy keeps the real relays, so the
// gate dials only what the relay list allows. A change of the relay list goes to
// the policy and to the gate. RelayStates reports the state of each region. The
// engine connects the first region that the gate gives, after the start and after
// each change of that region, so that the node is not left without a relay (N-34).
//
// Meeting region (N-32): the Region of a device with Regions is the first region
// of this node that the device also has. Each device whose region is not the home
// region of the node is contacted in that region: a ping goes to its tunnel address
// after the engine loads it, at once and then every Settings.PathLost, for at most
// Settings.RegionTimeout per attempt. One attempt runs per device.
//
// Recovery (N-25): a device with AccessRecovery gets one connection in total. Its
// entry is spent when that connection closes, or when Settings.RecoveryWait passes
// without one. A spent device is removed from the node by itself, and is not
// started again while the caller's list keeps it. The entry ends when a list
// without the device arrives, or when the device becomes AccessMember.
//
// KR-028 uses Conn.Access to allow only the ALPN name krypton-recovery on a
// connection of a device with AccessRecovery.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"
)

// NodeConfig holds what StartNode needs.
type NodeConfig struct {
	Identity *Identity
	Dir      string // absolute folder; the node makes its own folder inside it
	// Relays is a fixed relay list. Its first region is the home region of the node: the
	// engine measures it and chooses it as home. Later regions are reached only for a peer
	// whose home is there. Relays and Regions must not both be given.
	Relays []NetRelayRegion
	// Regions is optional. When it is set, the node takes its relay list from it and follows
	// its changes until the node stops. The node does not close it.
	Regions  *Regions
	Logger   *slog.Logger
	Settings Settings
	Clock    Clock // nil means the system clock
}

const (
	// nodeDirPrefix starts the name of the folder of a node.
	nodeDirPrefix = "node-"
	// nodeDirKeyBytes is the number of network public key bytes in the folder name: 16 hex digits.
	nodeDirKeyBytes = 8
	// pollInterval is how often a waiting Dial or SetDevices asks the engine again.
	pollInterval = 20 * time.Millisecond
)

// recovery is the entry of one device with AccessRecovery.
type recovery struct {
	reserved  bool // a dial is in progress
	connected bool // the one connection was made
	spent     bool // the session is over; the device is no longer served
	cancel    func() bool
}

// Node is a running network node of one group. It is safe for concurrent use.
type Node struct {
	logger   *slog.Logger
	settings Settings
	clock    Clock
	dir      string
	id       DeviceID
	netKey   [32]byte
	address  netip.Addr
	eng      engine
	control  *controlServer
	policy   *netPolicy
	gate     *relayGate // set before the engine starts; never nil in a returned node

	setMu sync.Mutex // serialises SetDevices, including its wait for removals

	mu        sync.Mutex
	closed    bool
	relays    []NetRelayRegion       // the relay list in use; its first region is the home region
	usable    []uint16               // the regions that the node can reach, in order (N-32)
	served    []uint16               // the regions of the map that the control server last got (N-48)
	first     NetRelayRegion         // the region that the engine was last told to connect
	listed    map[DeviceID]NetDevice // the list that the caller gave
	effective map[DeviceID]NetDevice // the list that the node serves, with the computed Region
	recov     map[DeviceID]*recovery
	contacts  map[DeviceID]*contact // the devices that the node contacts in their region (N-32)
	conns     map[*Conn]struct{}
	local     Local
	localCh   chan struct{}  // closed at the next change of local
	changed   chan struct{}  // closed at the next change of effective
	stopping  chan struct{}  // closed when the node starts to stop
	done      chan struct{}  // closed when the node has stopped
	wg        sync.WaitGroup // the goroutines of the node: contact attempts and the region follower

	closeOnce sync.Once
	closeErr  error
	stopErr   error // written before done is closed
}

// contact is the state of the contact with one device in its region (N-32).
type contact struct {
	key     [32]byte           // network key of the device when the contact started
	running bool               // an attempt is in progress
	cancel  context.CancelFunc // ends the running attempt
	timer   func() bool        // stops the wait before the next attempt, or nil
}

// Conn is a connection of the node to or from one device.
type Conn struct {
	net.Conn
	node       *Node
	device     DeviceID
	access     NetAccess
	networkKey [32]byte
	once       sync.Once
}

// Device returns the identifier of the device at the other end.
func (c *Conn) Device() DeviceID { return c.device }

// Access returns the access of the device when the connection was made.
func (c *Conn) Access() NetAccess { return c.access }

// Close ends the connection and releases its place in the node. For a device
// with AccessRecovery the session is then over, and the node removes the device at
// once. Bytes that the side has written just before Close may then not reach the
// peer, so the side that answers a recovery session waits for the peer to close
// first. Whether the session of KR-028 needs a grace period instead is not decided.
func (c *Conn) Close() error {
	c.once.Do(func() { c.node.release(c) })
	return c.Conn.Close()
}

// StartNode starts the network node of one group.
func StartNode(ctx context.Context, cfg NodeConfig) (*Node, error) {
	return startNode(ctx, cfg, newTsnetEngine)
}

// startNode is StartNode with the constructor of the engine as a parameter, so
// that tests give a fake. The node stops when ctx ends.
func startNode(ctx context.Context, cfg NodeConfig, newEngine func(engineConfig) (engine, error)) (*Node, error) {
	switch {
	case cfg.Identity == nil:
		return nil, invalidNode("identity is nil")
	case cfg.Logger == nil:
		return nil, invalidNode("logger is nil")
	case !filepath.IsAbs(cfg.Dir):
		return nil, invalidNode("folder of the node is not an absolute path")
	}
	if err := cfg.Settings.validate(); err != nil {
		return nil, err
	}
	if cfg.Regions != nil && len(cfg.Relays) > 0 {
		return nil, invalidNode("relays and regions are both given")
	}
	relays, usable := cfg.Relays, relayIDs(cfg.Relays)
	if cfg.Regions != nil {
		state, _ := cfg.Regions.Current()
		relays = cfg.Regions.Relays()
		usable = usableOrRelays(state.Usable, relays)
	}
	if err := validateRegions(relays); err != nil {
		return nil, err
	}
	pub := cfg.Identity.PublicKey(KeyNetwork)
	if len(pub) != 32 {
		return nil, invalidNode("identity has no network public key")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = systemClock{}
	}

	n := &Node{
		logger:    cfg.Logger,
		settings:  cfg.Settings,
		clock:     clock,
		relays:    relays,
		usable:    usable,
		id:        cfg.Identity.DeviceID(),
		listed:    map[DeviceID]NetDevice{},
		effective: map[DeviceID]NetDevice{},
		recov:     map[DeviceID]*recovery{},
		contacts:  map[DeviceID]*contact{},
		conns:     map[*Conn]struct{}{},
		localCh:   make(chan struct{}),
		changed:   make(chan struct{}),
		stopping:  make(chan struct{}),
		done:      make(chan struct{}),
	}
	copy(n.netKey[:], pub)
	address, err := tunnelAddress(n.netKey[:], n.id)
	if err != nil {
		return nil, startFailed(err)
	}
	n.address = address
	n.dir = filepath.Join(cfg.Dir, nodeDirPrefix+hex.EncodeToString(n.netKey[:nodeDirKeyBytes]))

	// Order of the start (AGENTS section 6): secret, control server, first
	// update, engine, overwrite the secret, start.
	secret, err := cfg.Identity.networkKey(ctx)
	if err != nil {
		return nil, startFailed(err)
	}
	defer clear(secret)
	// A new folder gets mode 0700 here; an existing folder keeps its mode. Windows
	// ignores the mode, so there it does not protect the folder.
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		return nil, startFailed(fmt.Errorf("create folder of the node: %w", err))
	}

	control, err := newControlServer(controlConfig{
		networkKey: n.netKey,
		id:         n.id,
		address:    address,
		keepAlive:  n.settings.ControlKeepAlive,
		clock:      clock,
		logger:     cfg.Logger,
		onLocal:    n.setLocal,
	})
	if err != nil {
		return nil, startFailed(err)
	}
	// The policy keeps the real relays; the gate dials them through the policy and
	// the control server gets the regions of the gate, not the real relays (N-45, N-49).
	policy := newNetPolicy()
	if err := policy.setRelays(relays); err != nil {
		_ = control.close()
		return nil, startFailed(err)
	}
	gate, err := newRelayGate(relayGateConfig{
		regions:  relays,
		settings: cfg.Settings,
		clock:    clock,
		logger:   cfg.Logger,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return policy.dial(ctx, purposeRelay, network, address)
		},
		onChange: n.onGateChange,
	})
	if err != nil {
		_ = control.close()
		return nil, startFailed(err)
	}
	first := gate.regions()
	if err := control.update(first, nil); err != nil {
		n.closeGate(gate)
		_ = control.close()
		return nil, startFailed(err)
	}
	n.mu.Lock()
	n.control, n.policy, n.gate = control, policy, gate
	n.served = relayIDs(first)
	n.mu.Unlock()
	eng, err := newEngine(engineConfig{
		dir:           n.dir,
		networkSecret: secret,
		control:       control,
		policy:        policy,
		logger:        cfg.Logger,
	})
	if err != nil {
		n.closeGate(gate)
		_ = control.close()
		return nil, startFailed(err)
	}
	clear(secret)
	if err := eng.start(ctx); err != nil {
		_ = eng.close()
		n.closeGate(gate)
		_ = control.close()
		return nil, startFailed(err)
	}
	n.mu.Lock()
	n.eng = eng
	// The gate can have left out a region since the first map.
	n.connectFirstLocked(gate.regions())
	n.mu.Unlock()
	n.preferHome(relays)

	if cfg.Regions != nil {
		n.wg.Add(1)
		go n.followRegions(cfg.Regions)
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = n.Close()
		case <-n.done:
		}
	}()
	return n, nil
}

// followRegions applies the relay list of regions until the node stops. Each round reads the
// state first and then the relays, and compares them with the list in use, so a change that
// came before the first round is applied too. A change that comes later closes the channel
// that the round waited on.
func (n *Node) followRegions(regions *Regions) {
	defer n.wg.Done()
	for {
		state, changed := regions.Current()
		relays := regions.Relays()
		n.applyRegions(relays, state.Usable)
		select {
		case <-n.stopping:
			return
		case <-changed:
		}
	}
}

// applyRegions sets the relay list and the usable regions when they differ from the ones in use.
func (n *Node) applyRegions(relays []NetRelayRegion, usable []uint16) {
	n.mu.Lock()
	same := reflect.DeepEqual(n.relays, relays) && slices.Equal(n.usable, usableOrRelays(usable, relays))
	n.mu.Unlock()
	if same {
		return
	}
	if err := n.setRelays(relays, usable); err != nil {
		n.logger.Warn("relay regions not applied", "error", err)
	}
}

// setRelays replaces the relay list and the usable regions of the node. Without usable regions,
// the regions of the new relay list are taken as usable. Devices are recomputed with the new
// regions and the control server gets the new map. An error restores the old state. Open
// connections stay open.
func (n *Node) setRelays(relays []NetRelayRegion, usable []uint16) error {
	if err := validateRegions(relays); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return stoppedError()
	}
	oldRelays, oldUsable := n.relays, n.usable
	if err := n.policy.setRelays(relays); err != nil {
		return err
	}
	if err := n.gate.setRegions(relays); err != nil {
		_ = n.policy.setRelays(oldRelays)
		return err
	}
	n.relays = relays
	n.usable = usableOrRelays(usable, relays)
	if _, err := n.publishLocked(n.listed); err != nil {
		n.relays, n.usable = oldRelays, oldUsable
		_ = n.policy.setRelays(oldRelays)
		if gateErr := n.gate.setRegions(oldRelays); gateErr != nil {
			n.logger.Warn("relay gate not restored", "error", gateErr)
		}
		// The restored gate has new ports, so the control server needs its regions again.
		if ctlErr := n.serveLocked(sortedDevices(n.effective)); ctlErr != nil {
			n.logger.Warn("relay regions not updated", "error", ctlErr)
		}
		return err
	}
	n.preferHome(relays)
	return nil
}

// preferHome tells the engine that the first region of relays is the home region.
func (n *Node) preferHome(relays []NetRelayRegion) {
	if len(relays) > 0 {
		n.eng.preferRelay(relays[0].ID)
	}
}

// relayIDs returns the identifiers of the regions, in order.
func relayIDs(regions []NetRelayRegion) []uint16 {
	ids := make([]uint16, 0, len(regions))
	for _, r := range regions {
		ids = append(ids, r.ID)
	}
	return ids
}

// usableOrRelays returns usable, or the identifiers of relays when usable is empty.
func usableOrRelays(usable []uint16, relays []NetRelayRegion) []uint16 {
	if len(usable) == 0 {
		return relayIDs(relays)
	}
	return slices.Clone(usable)
}

// Address returns the tunnel address of the node (N-03).
func (n *Node) Address() netip.Addr {
	return n.address
}

// Done returns a channel that closes when the node has stopped.
func (n *Node) Done() <-chan struct{} {
	return n.done
}

// Local returns the values that the node reports about itself, and a channel
// that closes at the next change of them.
func (n *Node) Local() (Local, <-chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return cloneLocal(n.local), n.localCh
}

// setLocal stores the values that the control server reported.
func (n *Node) setLocal(l Local) {
	l = cloneLocal(l)
	n.mu.Lock()
	defer n.mu.Unlock()
	if reflect.DeepEqual(n.local, l) {
		return
	}
	n.local = l
	close(n.localCh)
	n.localCh = make(chan struct{})
}

// cloneLocal returns a copy of l whose addresses are not shared.
func cloneLocal(l Local) Local {
	l.Addresses = slices.Clone(l.Addresses)
	return l
}

// SetDevices replaces the whole list of devices. It refuses an invalid list and
// keeps the old one. Connections to devices that are gone, or whose Access or
// network key changed, close first. Then it waits, for at most Settings.RemovalClose,
// until the engine no longer loads the removed devices; otherwise it returns CodeTimeout.
func (n *Node) SetDevices(ctx context.Context, devices []NetDevice) error {
	listed, err := checkList(n.id, n.netKey, devices)
	if err != nil {
		return err
	}
	n.setMu.Lock()
	defer n.setMu.Unlock()

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return stoppedError()
	}
	old := n.effective
	toClose, err := n.publishLocked(listed)
	if err != nil {
		n.mu.Unlock()
		return err
	}
	keys := removedKeys(old, n.effective)
	n.mu.Unlock()

	closeAll(toClose)
	return n.waitRemoved(ctx, keys)
}

// checkList validates a list of devices: every device, the own identifier and
// key, and duplicate identifiers and keys. Its errors name the problem.
func checkList(own DeviceID, ownKey [32]byte, devices []NetDevice) (map[DeviceID]NetDevice, error) {
	listed := make(map[DeviceID]NetDevice, len(devices))
	keys := make(map[[32]byte]bool, len(devices))
	for _, d := range devices {
		if err := d.validate(); err != nil {
			return nil, err
		}
		switch {
		case d.ID == own:
			return nil, invalidNode("the list holds the own device")
		case d.NetworkKey == ownKey:
			return nil, invalidNode("a device has the network key of this node")
		case keys[d.NetworkKey]:
			return nil, invalidNode("two devices have one network key")
		}
		if _, dup := listed[d.ID]; dup {
			return nil, invalidNode("two devices have one identifier")
		}
		keys[d.NetworkKey] = true
		listed[d.ID] = d.clone()
	}
	return listed, nil
}

// removedKeys returns the network keys of the devices of old that are gone from next,
// or whose network key changed. The engine loads these keys until it has removed them.
func removedKeys(old, next map[DeviceID]NetDevice) [][32]byte {
	var keys [][32]byte
	for id, d := range old {
		if nd, ok := next[id]; ok && nd.NetworkKey == d.NetworkKey {
			continue
		}
		keys = append(keys, d.NetworkKey)
	}
	return keys
}

// waitRemoved polls the engine until none of the keys is loaded. It stops after
// Settings.RemovalClose with CodeTimeout, when ctx ends, or when the node stops.
func (n *Node) waitRemoved(ctx context.Context, keys [][32]byte) error {
	if len(keys) == 0 {
		return nil
	}
	deadline := make(chan struct{})
	stop := n.clock.AfterFunc(n.settings.RemovalClose, func() { close(deadline) })
	defer stop()
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		for _, k := range keys {
			loaded, err := n.eng.loaded(ctx, k)
			if err != nil {
				return fmt.Errorf("wait for removal: %w", err)
			}
			if loaded {
				goto wait
			}
		}
		return nil
	wait:
		select {
		case <-deadline:
			return &Error{Code: CodeTimeout, Err: errors.New("removed devices are still loaded")}
		case <-n.stopping:
			return stoppedError()
		case <-ctx.Done():
			return fmt.Errorf("wait for removal: %w", ctx.Err())
		case <-poll.C:
		}
	}
}

// syncRecoveryLocked makes the recovery entries match the list: a new entry for
// each new recovery device, with its expiry timer; no entry for a device that is
// gone or is no longer a recovery device. The caller holds n.mu.
func (n *Node) syncRecoveryLocked() {
	for id, d := range n.listed {
		if d.Access != AccessRecovery {
			continue
		}
		if _, ok := n.recov[id]; ok {
			continue
		}
		r := &recovery{}
		n.recov[id] = r
		r.cancel = n.clock.AfterFunc(n.settings.RecoveryWait, func() { n.expireRecovery(id, r) })
	}
	for id, r := range n.recov {
		if d, ok := n.listed[id]; ok && d.Access == AccessRecovery {
			continue
		}
		if r.cancel != nil {
			r.cancel()
		}
		delete(n.recov, id)
	}
}

// expireRecovery removes a recovery device that had no connection within
// Settings.RecoveryWait. It does nothing when the device already had its session.
func (n *Node) expireRecovery(id DeviceID, r *recovery) {
	n.mu.Lock()
	if n.closed || n.recov[id] != r || r.spent || r.connected {
		n.mu.Unlock()
		return
	}
	r.spent = true
	toClose, err := n.publishLocked(n.listed)
	n.mu.Unlock()
	if err != nil {
		n.logger.Warn("recovery device not removed", "error", err)
	}
	closeAll(toClose)
}

// publishLocked makes listed the list of the node. The served list is listed
// without the spent recovery devices. The policy and the control server take the
// served list first; if either refuses it, both keep the old one and the node is
// unchanged. It returns the connections that must close, because their device is
// gone or changed. The caller holds n.mu and closes them after unlocking.
func (n *Node) publishLocked(listed map[DeviceID]NetDevice) ([]*Conn, error) {
	next := make(map[DeviceID]NetDevice, len(listed))
	for id, d := range listed {
		if r := n.recov[id]; d.Access == AccessRecovery && r != nil && r.spent {
			continue
		}
		next[id] = n.regionOfLocked(d)
	}
	devices := sortedDevices(next)
	if err := n.policy.setDevices(devices); err != nil {
		return nil, err
	}
	if err := n.serveLocked(devices); err != nil {
		_ = n.policy.setDevices(sortedDevices(n.effective))
		return nil, err
	}
	var toClose []*Conn
	for c := range n.conns {
		d, ok := next[c.device]
		if !ok || d.Access != c.access || d.NetworkKey != c.networkKey {
			toClose = append(toClose, c)
		}
	}
	n.listed = listed
	n.effective = next
	n.syncRecoveryLocked()
	n.scheduleContactsLocked()
	close(n.changed)
	n.changed = make(chan struct{})
	return toClose, nil
}

// onGateChange gives the control server the regions of the gate after a change of
// a state, such as the end of a wait or a new relay (N-48). It runs without locks
// of the gate, and does nothing once the node is stopping.
func (n *Node) onGateChange() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.gate == nil {
		return
	}
	if err := n.serveLocked(sortedDevices(n.effective)); err != nil {
		n.logger.Warn("relay regions not updated", "error", err)
	}
}

// serveLocked gives the control server the regions of the gate and the devices, and tells the
// engine of each region that the map before did not list, and of a new first region. The
// caller holds n.mu.
func (n *Node) serveLocked(devices []NetDevice) error {
	regions := n.gate.regions()
	if err := n.control.update(regions, devices); err != nil {
		return err
	}
	for _, r := range regions {
		if n.eng != nil && !slices.Contains(n.served, r.ID) {
			n.eng.regionReturned(r.Code)
		}
	}
	n.served = relayIDs(regions)
	n.connectFirstLocked(regions)
	return nil
}

// connectFirstLocked tells the engine to connect the first of the served regions when it is
// not the one of the last call, or has another relay now. The caller holds n.mu.
func (n *Node) connectFirstLocked(regions []NetRelayRegion) {
	if n.eng == nil || len(regions) == 0 || reflect.DeepEqual(n.first, regions[0]) {
		return
	}
	n.first = regions[0]
	n.eng.connectRegion(n.first)
}

// closeGate stops the gate of a node that did not start, within the stop time.
func (n *Node) closeGate(gate *relayGate) {
	ctx, cancel := context.WithTimeout(context.Background(), n.settings.NodeStop)
	defer cancel()
	_ = gate.close(ctx)
}

// RelayStates returns the state of each relay region (N-46) and a channel that closes
// at the next change. A stopped node reports every region as refused.
func (n *Node) RelayStates() ([]RelayRegionState, <-chan struct{}) {
	return n.gate.states()
}

// regionOfLocked returns d with its Region computed from its Regions (N-32). The first
// region of this node that the device also has is the meeting region. When the two share
// none, the Region is 0. A device without Regions keeps the Region that the caller gave.
// The caller holds n.mu.
func (n *Node) regionOfLocked(d NetDevice) NetDevice {
	if len(d.Regions) == 0 {
		return d
	}
	r, ok := meetingRegion(n.usable, d.Regions)
	if !ok {
		n.logger.Debug("device shares no usable relay region with this node")
		d.Region = 0
		return d
	}
	d.Region = r
	return d
}

// wantsContactLocked reports whether the node contacts the device in its region: the
// device has a region and it is not the home region of this node. The caller holds n.mu.
func (n *Node) wantsContactLocked(d NetDevice) bool {
	if d.Region == 0 {
		return false
	}
	return len(n.relays) == 0 || n.relays[0].ID != d.Region
}

// scheduleContactsLocked ends the contacts that are no longer wanted, and starts one
// for each device that is wanted and has none running. The caller holds n.mu.
func (n *Node) scheduleContactsLocked() {
	for id, c := range n.contacts {
		if d, ok := n.effective[id]; ok && n.wantsContactLocked(d) && d.NetworkKey == c.key {
			continue
		}
		c.stop()
		delete(n.contacts, id)
	}
	for id, d := range n.effective {
		if !n.wantsContactLocked(d) {
			continue
		}
		c := n.contacts[id]
		if c == nil {
			c = &contact{key: d.NetworkKey}
			n.contacts[id] = c
		}
		n.startAttemptLocked(id, c, d)
	}
}

// startAttemptLocked starts a contact attempt for the device, unless one runs. It runs
// now, not at the next timer. The caller holds n.mu.
func (n *Node) startAttemptLocked(id DeviceID, c *contact, d NetDevice) {
	if c.running || n.closed {
		return
	}
	addr, err := d.TunnelAddress()
	if err != nil {
		return
	}
	if c.timer != nil {
		c.timer()
		c.timer = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.running = true
	c.cancel = cancel
	n.wg.Add(1)
	go n.contactAttempt(ctx, cancel, id, c, d.NetworkKey, addr)
}

// contactAttempt waits until the engine loads the device and then sends the contact. The
// attempt ends after Settings.RegionTimeout. A missing answer is logged at debug level only.
func (n *Node) contactAttempt(ctx context.Context, cancel context.CancelFunc, id DeviceID, c *contact, key [32]byte, addr netip.Addr) {
	defer n.wg.Done()
	defer n.endAttempt(id, c)
	defer cancel()
	stop := n.clock.AfterFunc(n.settings.RegionTimeout, cancel)
	defer stop()
	if err := n.contactOnce(ctx, key, addr); err != nil {
		n.logger.Debug("device gave no answer in its region", "error", err)
	}
}

// contactOnce waits until the engine loads the device with the key, then pings its address.
func (n *Node) contactOnce(ctx context.Context, key [32]byte, addr netip.Addr) error {
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		loaded, err := n.eng.loaded(ctx, key)
		if err != nil {
			return err
		}
		if loaded {
			return n.eng.contact(ctx, addr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

// endAttempt marks the attempt as ended and, while the device is still wanted, arms the
// timer of the next attempt after Settings.PathLost.
func (n *Node) endAttempt(id DeviceID, c *contact) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c.running = false
	c.cancel = nil
	if n.closed || n.contacts[id] != c {
		return
	}
	c.timer = n.clock.AfterFunc(n.settings.PathLost, func() { n.kickContact(id, c) })
}

// kickContact runs when the timer of a contact fires. It starts the next attempt when the
// device is still wanted.
func (n *Node) kickContact(id DeviceID, c *contact) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.contacts[id] != c {
		return
	}
	c.timer = nil
	if d, ok := n.effective[id]; ok && n.wantsContactLocked(d) {
		n.startAttemptLocked(id, c, d)
	}
}

// stop ends the running attempt and the wait before the next one. The caller holds n.mu.
func (c *contact) stop() {
	if c.timer != nil {
		c.timer()
		c.timer = nil
	}
	if c.cancel != nil {
		c.cancel()
	}
}

// sortedDevices returns the devices in the order of their identifiers.
func sortedDevices(m map[DeviceID]NetDevice) []NetDevice {
	out := make([]NetDevice, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b NetDevice) int {
		return compareIDs(a.ID, b.ID)
	})
	return out
}

// compareIDs orders two device identifiers byte by byte.
func compareIDs(a, b DeviceID) int {
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return 0
}

// closeAll closes the connections. It must run without n.mu held.
func closeAll(conns []*Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
}

// Dial opens a connection to the device on SessionPort or JoinPort. It waits until
// the device is in the list and the engine loads it, or until ctx ends or the node stops.
func (n *Node) Dial(ctx context.Context, id DeviceID, port uint16) (net.Conn, error) {
	if err := checkPort(port); err != nil {
		return nil, err
	}
	if id == n.id {
		return nil, invalidNode("the node does not dial itself")
	}
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return nil, stoppedError()
		}
		dev, listed := n.effective[id]
		changed := n.changed
		n.mu.Unlock()
		if listed {
			loaded, err := n.eng.loaded(ctx, dev.NetworkKey)
			if err != nil {
				return nil, fmt.Errorf("dial device: %w", err)
			}
			if loaded {
				return n.dialLoaded(ctx, dev, port)
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("dial device: %w", ctx.Err())
		case <-n.stopping:
			return nil, stoppedError()
		case <-changed:
		case <-poll.C:
		}
	}
}

// dialLoaded dials a device that the engine loads. A device removed during the
// dial gives CodeDeviceRemoved and its connection is closed.
func (n *Node) dialLoaded(ctx context.Context, dev NetDevice, port uint16) (net.Conn, error) {
	addr, err := dev.TunnelAddress()
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, stoppedError()
	}
	if !n.sameLocked(dev) {
		n.mu.Unlock()
		return nil, removedError()
	}
	r := n.recoveryLocked(dev)
	if dev.Access == AccessRecovery {
		if r == nil || r.reserved || r.connected || r.spent {
			n.mu.Unlock()
			return nil, removedError()
		}
		r.reserved = true
	}
	n.mu.Unlock()

	c, err := n.eng.dial(ctx, netip.AddrPortFrom(addr, port))

	n.mu.Lock()
	if err != nil || n.closed || !n.sameLocked(dev) {
		if r != nil {
			r.reserved = false
		}
		closing := n.closed
		n.mu.Unlock()
		if err != nil {
			return nil, err
		}
		_ = c.Close()
		if closing {
			return nil, stoppedError()
		}
		return nil, removedError()
	}
	conn := n.trackLocked(c, dev, r)
	n.mu.Unlock()
	return conn, nil
}

// sameLocked reports whether the device is still served with the same network key and Access.
func (n *Node) sameLocked(dev NetDevice) bool {
	cur, ok := n.effective[dev.ID]
	return ok && cur.NetworkKey == dev.NetworkKey && cur.Access == dev.Access
}

// recoveryLocked returns the entry of a recovery device, or nil for another device.
func (n *Node) recoveryLocked(dev NetDevice) *recovery {
	if dev.Access != AccessRecovery {
		return nil
	}
	return n.recov[dev.ID]
}

// trackLocked wraps a new connection and counts it until it is closed. For a
// recovery device the entry records the one connection. The caller holds n.mu.
func (n *Node) trackLocked(c net.Conn, dev NetDevice, r *recovery) *Conn {
	conn := &Conn{Conn: c, node: n, device: dev.ID, access: dev.Access, networkKey: dev.NetworkKey}
	n.conns[conn] = struct{}{}
	if r != nil {
		r.reserved = false
		r.connected = true
	}
	return conn
}

// Listen listens on SessionPort or JoinPort of the tunnel. Accept gives only the
// connections of devices with the matching Access.
func (n *Node) Listen(port uint16) (net.Listener, error) {
	if err := checkPort(port); err != nil {
		return nil, err
	}
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return nil, stoppedError()
	}
	ln, err := n.eng.listen(port)
	if err != nil {
		return nil, err
	}
	return &nodeListener{Listener: ln, node: n, port: port}, nil
}

// nodeListener is a tunnel listener that admits only the devices of the list.
type nodeListener struct {
	net.Listener
	node *Node
	port uint16
}

// Accept returns the next connection of a listed device for the port of its
// Access. Other connections are closed, and Accept continues.
func (l *nodeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if conn, ok := l.node.admit(c, l.port); ok {
			return conn, nil
		}
		_ = c.Close()
	}
}

// admit decides whether an accepted connection is served. The source address must
// be the tunnel address of a listed device with the Access of the port. A recovery
// device gets one connection in total.
func (n *Node) admit(c net.Conn, port uint16) (*Conn, bool) {
	src, ok := sourceAddr(c)
	if !ok {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, false
	}
	dev, found := n.deviceAtLocked(src)
	if !found || dev.Access.port() != port {
		return nil, false
	}
	r := n.recoveryLocked(dev)
	if dev.Access == AccessRecovery {
		if r == nil || r.reserved || r.connected || r.spent {
			return nil, false
		}
	}
	return n.trackLocked(c, dev, r), true
}

// deviceAtLocked returns the served device whose tunnel address is addr. The caller holds n.mu.
func (n *Node) deviceAtLocked(addr netip.Addr) (NetDevice, bool) {
	for _, d := range n.effective {
		if a, err := d.TunnelAddress(); err == nil && a == addr {
			return d, true
		}
	}
	return NetDevice{}, false
}

// sourceAddr returns the address of the other end of an accepted connection.
func sourceAddr(c net.Conn) (netip.Addr, bool) {
	if c.RemoteAddr() == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr(), true
}

// release forgets a closed connection. The connection of a recovery device ends
// its session, and the device is removed from the node.
func (n *Node) release(c *Conn) {
	n.mu.Lock()
	delete(n.conns, c)
	var toClose []*Conn
	if r := n.recoveryLocked(NetDevice{ID: c.device, Access: c.access}); r != nil && r.connected && !r.spent && !n.closed {
		r.spent = true
		if r.cancel != nil {
			r.cancel()
		}
		var err error
		toClose, err = n.publishLocked(n.listed)
		if err != nil {
			n.logger.Warn("recovery device not removed", "error", err)
		}
		n.logger.Debug("recovery session ended")
	}
	n.mu.Unlock()
	closeAll(toClose)
}

// Close stops the engine and then the control server. It may be called twice;
// both calls return the same result. It returns CodeTimeout when the stop takes
// longer than Settings.NodeStop.
func (n *Node) Close() error {
	n.closeOnce.Do(func() { n.closeErr = n.shutdown() })
	return n.closeErr
}

// shutdown closes the connections, stops the engine and the control server, and
// waits for them for at most Settings.NodeStop.
func (n *Node) shutdown() error {
	n.mu.Lock()
	n.closed = true
	close(n.stopping)
	conns := make([]*Conn, 0, len(n.conns))
	for c := range n.conns {
		conns = append(conns, c)
	}
	for _, r := range n.recov {
		if r.cancel != nil {
			r.cancel()
		}
	}
	for _, c := range n.contacts {
		c.stop()
	}
	n.mu.Unlock()

	closeAll(conns)
	deadline := make(chan struct{})
	stop := n.clock.AfterFunc(n.settings.NodeStop, func() { close(deadline) })
	defer stop()
	stopCtx, cancelStop := context.WithTimeout(context.Background(), n.settings.NodeStop)
	defer cancelStop()
	go func() {
		// The goroutines of the node use the engine and the control server, so they end first.
		n.wg.Wait()
		engErr := n.eng.close()
		gateErr := n.gate.close(stopCtx)
		ctlErr := n.control.close()
		n.stopErr = errors.Join(engErr, gateErr, ctlErr)
		close(n.done)
	}()
	select {
	case <-n.done:
		return n.stopErr
	case <-deadline:
		return &Error{Code: CodeTimeout, Err: errors.New("node did not stop in time")}
	}
}

// checkPort allows only the two ports of the tunnel (N-05).
func checkPort(port uint16) error {
	if port != SessionPort && port != JoinPort {
		return invalidNode(fmt.Sprintf("port %d is not a port of the tunnel", port))
	}
	return nil
}

// invalidNode returns CodeInvalidArgument with a text that names the problem.
func invalidNode(problem string) error {
	return &Error{Code: CodeInvalidArgument, Err: errors.New(problem)}
}

// startFailed returns CodeNodeFailed with the cause.
func startFailed(cause error) error {
	return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("start node: %w", cause)}
}

// stoppedError returns CodeNodeStopped.
func stoppedError() error {
	return &Error{Code: CodeNodeStopped, Err: errNodeStopped}
}

// removedError returns CodeDeviceRemoved.
func removedError() error {
	return &Error{Code: CodeDeviceRemoved, Err: errDeviceRemoved}
}

var (
	errNodeStopped   = errors.New("node is stopped")
	errDeviceRemoved = errors.New("device was removed")
)
