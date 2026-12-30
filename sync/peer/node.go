package peer

// Inputs: a NodeConfig (the Identity of this device in one group, the absolute
// folder, the relay regions, a logger, the Settings and an optional Clock); the
// device lists that the caller gives to SetDevices; the ports and device
// identifiers that Dial and Listen take; and the Local values that the control
// server reports. Outputs: a Node with its tunnel address; *Conn connections
// that know their device and its Access; listeners that accept only devices of
// the list, on the port of their Access; and the Local values with a channel that
// closes at the next change. Calls: startNode runs newControlServer, newNetPolicy,
// newRelayGate and the engine constructor (newTsnetEngine in production);
// Identity.networkKey reads the network secret; Clock starts the timers; the relay
// gate gives the regions that the control server serves (relaygate.go). Log lines
// go to the logger of the caller and hold no key. Nothing is written to stdout or stderr.
//
// Relays (N-45 to N-49): the engine reaches each relay through the relay gate, a
// listener on 127.0.0.1 for each relay. The policy keeps the real relays, so the
// gate dials only what the relay list allows. RelayStates reports the state of
// each region.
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
	Relays   []NetRelayRegion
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
	listed    map[DeviceID]NetDevice // the list that the caller gave
	effective map[DeviceID]NetDevice // the list that the node serves
	recov     map[DeviceID]*recovery
	conns     map[*Conn]struct{}
	local     Local
	localCh   chan struct{} // closed at the next change of local
	changed   chan struct{} // closed at the next change of effective
	stopping  chan struct{} // closed when the node starts to stop
	done      chan struct{} // closed when the node has stopped

	closeOnce sync.Once
	closeErr  error
	stopErr   error // written before done is closed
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
	if err := validateRegions(cfg.Relays); err != nil {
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
		id:        cfg.Identity.DeviceID(),
		listed:    map[DeviceID]NetDevice{},
		effective: map[DeviceID]NetDevice{},
		recov:     map[DeviceID]*recovery{},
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
	if err := policy.setRelays(cfg.Relays); err != nil {
		_ = control.close()
		return nil, startFailed(err)
	}
	gate, err := newRelayGate(relayGateConfig{
		regions:  cfg.Relays,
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
	if err := control.update(gate.regions(), nil); err != nil {
		n.closeGate(gate)
		_ = control.close()
		return nil, startFailed(err)
	}
	n.mu.Lock()
	n.control, n.policy, n.gate = control, policy, gate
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
	n.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
			_ = n.Close()
		case <-n.done:
		}
	}()
	return n, nil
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
		listed[d.ID] = d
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
		next[id] = d
	}
	devices := sortedDevices(next)
	if err := n.policy.setDevices(devices); err != nil {
		return nil, err
	}
	if err := n.control.update(n.gate.regions(), devices); err != nil {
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
	if err := n.control.update(n.gate.regions(), sortedDevices(n.effective)); err != nil {
		n.logger.Warn("relay regions not updated", "error", err)
	}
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
	n.mu.Unlock()

	closeAll(conns)
	deadline := make(chan struct{})
	stop := n.clock.AfterFunc(n.settings.NodeStop, func() { close(deadline) })
	defer stop()
	stopCtx, cancelStop := context.WithTimeout(context.Background(), n.settings.NodeStop)
	defer cancelStop()
	go func() {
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
