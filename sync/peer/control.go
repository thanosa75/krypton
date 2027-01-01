package peer

// Inputs: a controlConfig (network key, device identifier, own tunnel address,
// keep-alive interval, clock, logger, and a callback for the local values that a
// node reports), the machine key that the caller expects (expect), and the relay
// regions and member devices of update. Outputs: the answers of Table 11 of
// doc/PEER_NETWORK_SPEC.md, sent to the nodes of the group; the local values of
// a node, through onLocal; the URL and the in-memory dialer that the node uses
// for its control connection. Calls: tailscale.com/control/controlhttp/controlhttpserver
// for the Noise handshake, net/http over HTTP/2 without TLS for the requests inside
// it, tailscale.com/util/zstdframe for compressed frames, and Clock for the keep-alive.
// Log lines hold the method and the path of a request, never its query or body.
//
// Transport: the control connection does not use a TCP socket. Each dial of the
// node is a net.Pipe whose far end is accepted by this server. The node reaches
// it through tsnet.Server.SystemDial, the public hook for host-network dials, and
// that hook hands the control address to dialControl (see engine.go). The way
// was chosen because a loopback port would be reachable by other programs on the
// computer, and N-41 wants no network at all. The server keeps no port open, so
// only this process can reach it.
//
// Differences from Table 11: none. The node makes no other request in the tests
// of TestEnginesConnect; the test checks the paths in the log (B-03).

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"time"

	"go4.org/mem"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"
	"tailscale.com/util/zstdframe"
)

// controlAddress is the address of the control server as the node sees it. It
// is a literal address in the documentation range, so that no name lookup is
// made. The engine sends dials to this address to dialControl.
const controlAddress = "192.0.2.1:80"

// Limits of the control server (AGENTS.md section 6).
const (
	maxRequestBody          = 1 << 20  // bytes of one request body
	maxFrameBody            = 16 << 20 // bytes of one answer frame of a stream
	maxHeaderBytes          = 64 << 10
	readHeaderTimeout       = 10 * time.Second
	maxConnections          = 16
	maxStreamsPerConn       = 32
	controlHandshakeTimeout = 10 * time.Second
	ownNodeID               = tailcfg.NodeID(1)
	firstDeviceNodeID       = tailcfg.NodeID(2)
	userIDOfGroup           = tailcfg.UserID(1)
	userNameOfGroup         = "krypton"
	deviceNameSuffix        = ".krypton."
	machinePathRegister     = "/machine/register"
	machinePathMap          = "/machine/map"
)

// controlConfig holds the settings of one control server.
type controlConfig struct {
	networkKey [32]byte // public network key of the group; also the node key of every node
	id         DeviceID
	address    netip.Addr // own tunnel address, from N-03
	keepAlive  time.Duration
	clock      Clock
	logger     *slog.Logger
	onLocal    func(Local)
}

// controlServer answers the requests of the nodes of one group.
type controlServer struct {
	cfg        controlConfig
	networkPub key.NodePublic
	machine    key.MachinePrivate
	machinePub key.MachinePublic
	logger     *slog.Logger
	httpServer *http.Server
	noise      *http.Server
	listener   *pipeListener
	noiseConns *pipeListener // connections that finished the Noise handshake
	base       context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup

	mu          sync.Mutex
	closed      bool
	expected    key.MachinePublic
	hasExpected bool
	conns       map[*trackedConn]struct{}
	relays      []NetRelayRegion
	devices     []NetDevice
	nodeIDs     map[DeviceID]tailcfg.NodeID
	nextNodeID  tailcfg.NodeID
	peers       map[tailcfg.NodeID]*tailcfg.Node
	filter      map[string][]tailcfg.FilterRule
	session     *mapSession
	lastLocal   *Local
}

// newControlServer checks the configuration and starts the server. The server
// accepts no connection until expect is called.
func newControlServer(cfg controlConfig) (*controlServer, error) {
	if cfg.keepAlive <= 0 {
		return nil, invalidControl("keep-alive interval must be positive")
	}
	if cfg.clock == nil {
		cfg.clock = systemClock{}
	}
	if cfg.logger == nil {
		cfg.logger = slog.New(slog.DiscardHandler)
	}
	want, err := tunnelAddress(cfg.networkKey[:], cfg.id)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("own tunnel address: %w", err)}
	}
	if cfg.address != want {
		return nil, invalidControl("own tunnel address does not match the network key and the device identifier")
	}

	s := &controlServer{
		cfg:        cfg,
		networkPub: key.NodePublicFromRaw32(mem.B(cfg.networkKey[:])),
		machine:    key.NewMachine(),
		logger:     cfg.logger,
		conns:      map[*trackedConn]struct{}{},
		nodeIDs:    map[DeviceID]tailcfg.NodeID{},
		nextNodeID: firstDeviceNodeID,
		peers:      map[tailcfg.NodeID]*tailcfg.Node{},
		filter:     map[string][]tailcfg.FilterRule{"base": {}},
		listener:   newPipeListener(),
		noiseConns: newPipeListener(),
	}
	s.machinePub = s.machine.Public()
	s.base, s.cancel = context.WithCancel(context.Background())
	errLog := slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn)

	// The requests inside the Noise connection use HTTP/2 without TLS, which the
	// Noise handshake already protects.
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	s.noise = &http.Server{
		Handler:           s.guard(s.machineHandler()),
		ReadHeaderTimeout: readHeaderTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          errLog,
		Protocols:         protocols,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxStreamsPerConn},
		BaseContext:       func(net.Listener) context.Context { return s.base },
	}
	s.httpServer = &http.Server{
		Handler:           s.guard(s.publicHandler()),
		ReadHeaderTimeout: readHeaderTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          errLog,
	}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		if err := s.httpServer.Serve(s.listener); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("control server stopped", "error", err)
		}
	}()
	go func() {
		defer s.wg.Done()
		if err := s.noise.Serve(s.noiseConns); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("control server stopped", "error", err)
		}
	}()
	return s, nil
}

// invalidControl returns a CodeInvalidArgument error with the given text.
func invalidControl(problem string) error {
	return &Error{Code: CodeInvalidArgument, Err: errors.New(problem)}
}

// url returns the control URL that the node is given.
func (s *controlServer) url() string {
	return "http://" + controlAddress
}

// expect sets the machine key of the one node that may connect. Before this
// call every control connection is refused.
func (s *controlServer) expect(machine key.MachinePublic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expected = machine
	s.hasExpected = true
}

// dialControl returns the node's end of a new control connection. It is used by
// the host-network dialer of the node for the control address only. It refuses
// the connection when the server is closed or when maxConnections are open.
func (s *controlServer) dialControl(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if len(s.conns) >= maxConnections {
		s.mu.Unlock()
		return nil, &Error{Code: CodeDestinationRefused, Err: errors.New("too many control connections")}
	}
	nodeEnd, serverEnd := net.Pipe()
	tracked := &trackedConn{Conn: serverEnd, srv: s}
	s.conns[tracked] = struct{}{}
	s.mu.Unlock()

	select {
	case s.listener.conns <- tracked:
		return nodeEnd, nil
	case <-ctx.Done():
	case <-s.listener.done:
	}
	_ = nodeEnd.Close()
	_ = tracked.Close()
	return nil, ctx.Err()
}

// trackedConn is a connection of the control server that is counted until it is closed.
type trackedConn struct {
	net.Conn
	srv  *controlServer
	once sync.Once
}

// Close forgets the connection and closes it.
func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.srv.mu.Lock()
		delete(c.srv.conns, c)
		c.srv.mu.Unlock()
	})
	return c.Conn.Close()
}

// pipeListener hands the server ends of the in-memory connections to net/http.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Accept waits for the next connection of a node.
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept.
func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr returns the address of the in-memory listener.
func (l *pipeListener) Addr() net.Addr {
	return pipeAddr{}
}

// pipeAddr is the address of an in-memory connection.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return controlAddress }

// guard logs each request by method and path, and turns a panic into a 500
// answer and one log line that does not hold the value of the panic.
func (s *controlServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			http.Error(w, "server closed", http.StatusServiceUnavailable)
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		defer s.wg.Done()
		s.logger.Debug("control request", "method", r.Method, "path", r.URL.Path)
		defer func() {
			if p := recover(); p != nil {
				s.logger.Error("control handler panicked", "method", r.Method, "path", r.URL.Path)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// publicHandler answers the requests that come before the Noise handshake.
func (s *controlServer) publicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/key":
			s.serveKey(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/ts2021":
			s.serveNoise(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// serveKey answers GET /key with the public machine key of the server.
func (s *controlServer) serveKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.OverTLSPublicKeyResponse{PublicKey: s.machinePub})
}

// serveNoise performs the Noise handshake and serves the requests of the node
// inside it. A node whose machine key is not the expected one is refused.
func (s *controlServer) serveNoise(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	expected, ok := s.expected, s.hasExpected
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not accepting connections", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), controlHandshakeTimeout)
	conn, err := controlhttpserver.AcceptHTTP(ctx, w, r, s.machine, nil)
	cancel()
	if err != nil {
		s.logger.Debug("control handshake failed", "error", err)
		return
	}
	if conn.Peer() != expected {
		s.logger.Warn("control connection from an unexpected machine")
		_ = conn.Close()
		return
	}
	// The noise server serves the connection until it ends or the server closes.
	select {
	case s.noiseConns.conns <- conn:
	case <-s.base.Done():
		_ = conn.Close()
	}
}

// machineHandler answers the requests inside the Noise connection. Any other
// request gets 404.
func (s *controlServer) machineHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == machinePathRegister:
			s.serveRegister(w, r)
		case r.Method == http.MethodPost && r.URL.Path == machinePathMap:
			s.serveMap(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// readBody reads the body of a request up to maxRequestBody. A longer body
// gets 413 and the function returns false.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "bad request body", http.StatusBadRequest)
		}
		return nil, false
	}
	return body, true
}

// serveRegister authorises the node with a fixed synthetic user and no key
// expiry. A node key other than the network key is refused.
func (s *controlServer) serveRegister(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req tailcfg.RegisterRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.NodeKey != s.networkPub {
		http.Error(w, "node key refused", http.StatusForbidden)
		return
	}
	user := tailcfg.User{ID: userIDOfGroup, DisplayName: userNameOfGroup}
	resp := tailcfg.RegisterResponse{
		User:              user,
		Login:             tailcfg.Login{ID: 1, Provider: userNameOfGroup, LoginName: userNameOfGroup, DisplayName: userNameOfGroup},
		MachineAuthorized: true,
	}
	s.writeJSON(w, resp)
}

// writeJSON writes v as the answer of a request that has no frames.
func (s *controlServer) writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// mapSession is one long-running map request. Updates queue encoded frames for it.
// done is closed when a newer stream replaces this one.
type mapSession struct {
	compress bool
	wake     chan struct{}
	queue    [][]byte
	done     chan struct{}
}

// serveMap answers POST /machine/map. Every map request reports its local values.
// A request without Stream gets an empty answer. A request with Stream gets the
// whole view, then the changes and a keep-alive every keepAlive. A new stream
// replaces the old one, which ends.
func (s *controlServer) serveMap(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req tailcfg.MapRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.NodeKey != s.networkPub {
		http.Error(w, "node key refused", http.StatusForbidden)
		return
	}
	s.reportLocal(req)
	compress := req.Compress != ""
	if !req.Stream {
		s.writeMapBody(w, tailcfg.MapResponse{}, compress)
		return
	}
	s.serveStream(w, r, compress)
}

// writeMapBody writes a single MapResponse as JSON, compressed when the request asked for it.
func (s *controlServer) writeMapBody(w http.ResponseWriter, resp tailcfg.MapResponse, compress bool) {
	b, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if compress {
		b = zstdframe.AppendEncode(nil, b, zstdframe.FastestCompression)
	}
	_, _ = w.Write(b)
}

// discoRaw returns the 32 bytes of a discovery public key.
func discoRaw(k key.DiscoPublic) [32]byte {
	var raw [32]byte
	copy(raw[:], k.AppendTo(make([]byte, 0, len(raw))))
	return raw
}

// reportLocal passes the discovery key, the endpoints and the home region of a
// node to onLocal, when they changed since the last report.
func (s *controlServer) reportLocal(req tailcfg.MapRequest) {
	if s.cfg.onLocal == nil {
		return
	}
	local := Local{DiscoveryKey: discoRaw(req.DiscoKey), Addresses: req.Endpoints}
	if req.Hostinfo != nil && req.Hostinfo.NetInfo != nil {
		// A value outside the range of a region number leaves the region unknown.
		if p := req.Hostinfo.NetInfo.PreferredDERP; p >= 0 && p <= math.MaxUint16 {
			local.Region = uint16(p)
		}
	}
	s.mu.Lock()
	changed := s.lastLocal == nil || !reflect.DeepEqual(*s.lastLocal, local)
	if changed {
		copyLocal := local
		s.lastLocal = &copyLocal
	}
	s.mu.Unlock()
	if changed {
		s.cfg.onLocal(local)
	}
}

// serveStream writes the long-running map answer until the request ends.
func (s *controlServer) serveStream(w http.ResponseWriter, r *http.Request, compress bool) {
	sess := &mapSession{compress: compress, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.mu.Lock()
	first := s.fullResponseLocked()
	if s.session != nil {
		// s.session is live until it is replaced, so it is closed only once.
		close(s.session.done)
	}
	s.session = sess
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.session == sess {
			s.session = nil
		}
		s.mu.Unlock()
	}()

	frame, err := encodeMapFrame(first, compress, len(first.Peers) == 0)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	rc := http.NewResponseController(w)
	if _, err := w.Write(frame); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	tick := make(chan struct{}, 1)
	var stop func() bool
	arm := func() {
		stop = s.cfg.clock.AfterFunc(s.cfg.keepAlive, func() {
			select {
			case tick <- struct{}{}:
			default:
			}
		})
	}
	arm()
	defer func() {
		if stop != nil {
			stop()
		}
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.base.Done():
			return
		case <-sess.done:
			return
		case <-sess.wake:
			s.mu.Lock()
			pending := sess.queue
			sess.queue = nil
			s.mu.Unlock()
			for _, f := range pending {
				if _, err := w.Write(f); err != nil {
					return
				}
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-tick:
			keep, err := encodeMapFrame(tailcfg.MapResponse{KeepAlive: true}, compress, false)
			if err != nil {
				return
			}
			if _, err := w.Write(keep); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
			arm()
		}
	}
}

// encodeMapFrame returns one length-prefixed frame of a MapResponse. When emptyPeers
// is set, the Peers field is written as an empty list, so that the node
// reads it as the whole list and not as unchanged.
func encodeMapFrame(resp tailcfg.MapResponse, compress, emptyPeers bool) ([]byte, error) {
	body, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	if emptyPeers {
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal(body, &fields); err != nil {
			return nil, err
		}
		fields["Peers"] = json.RawMessage("[]")
		if body, err = json.Marshal(fields); err != nil {
			return nil, err
		}
	}
	if compress {
		body = zstdframe.AppendEncode(nil, body, zstdframe.FastestCompression)
	}
	size := len(body)
	if size > maxFrameBody {
		return nil, errors.New("frame longer than the frame limit")
	}
	frame := make([]byte, 4, 4+size)
	binary.LittleEndian.PutUint32(frame, uint32(size))
	return append(frame, body...), nil
}

// fullResponseLocked builds the first answer of a stream. The caller holds s.mu.
func (s *controlServer) fullResponseLocked() tailcfg.MapResponse {
	ids := make([]tailcfg.NodeID, 0, len(s.peers))
	for id := range s.peers {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	peers := make([]*tailcfg.Node, 0, len(ids))
	for _, id := range ids {
		peers = append(peers, s.peers[id])
	}
	return tailcfg.MapResponse{
		Node:          s.ownNode(),
		DERPMap:       derpMap(s.relays),
		PacketFilters: s.filter,
		Peers:         peers,
	}
}

// update replaces the relay regions and the member devices of the group. Every
// open stream gets the changes. Devices with the own network key, a duplicate
// network key or a duplicate identifier are refused. The first of relays is the
// home region (see derpMap); a new order of the regions is sent to every stream.
func (s *controlServer) update(relays []NetRelayRegion, devices []NetDevice) error {
	if err := validateRegions(relays); err != nil {
		return err
	}
	seenKeys := map[[32]byte]bool{}
	seenIDs := map[DeviceID]bool{}
	for _, d := range devices {
		if err := d.validate(); err != nil {
			return err
		}
		if d.NetworkKey == s.cfg.networkKey {
			return invalidControl("a device has the network key of this node")
		}
		if seenKeys[d.NetworkKey] {
			return invalidControl("two devices have the same network key")
		}
		if seenIDs[d.ID] {
			return invalidControl("two devices have the same identifier")
		}
		seenKeys[d.NetworkKey] = true
		seenIDs[d.ID] = true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	oldPeers := s.peers
	oldFilter := s.filter
	oldRelays := s.relays
	for _, d := range devices {
		if _, ok := s.nodeIDs[d.ID]; !ok {
			s.nodeIDs[d.ID] = s.nextNodeID
			s.nextNodeID++
		}
	}
	newPeers := map[tailcfg.NodeID]*tailcfg.Node{}
	for _, d := range devices {
		newPeers[s.nodeIDs[d.ID]] = s.peerNode(d)
	}
	newFilter := s.filterFor(devices)

	var changed []*tailcfg.Node
	var removed []tailcfg.NodeID
	for id, node := range newPeers {
		if old, ok := oldPeers[id]; !ok || !reflect.DeepEqual(old, node) {
			changed = append(changed, node)
		}
	}
	for id := range oldPeers {
		if _, ok := newPeers[id]; !ok {
			removed = append(removed, id)
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].ID < changed[j].ID })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })

	relaysChanged := !reflect.DeepEqual(oldRelays, relays)
	filterChanged := !reflect.DeepEqual(oldFilter, newFilter)
	s.relays = relays
	s.devices = devices
	s.peers = newPeers
	s.filter = newFilter

	if s.session == nil || (len(changed) == 0 && len(removed) == 0 && !relaysChanged && !filterChanged) {
		return nil
	}
	resp := tailcfg.MapResponse{PeersChanged: changed, PeersRemoved: removed}
	if filterChanged {
		resp.PacketFilters = newFilter
	}
	if relaysChanged {
		resp.DERPMap = derpMap(relays)
	}
	frame, err := encodeMapFrame(resp, s.session.compress, false)
	if err != nil {
		return fmt.Errorf("encode update: %w", err)
	}
	s.session.queue = append(s.session.queue, frame)
	select {
	case s.session.wake <- struct{}{}:
	default:
	}
	return nil
}

// ownNode is the node of this server: one IPv6 tunnel address and no other
// service (N-03, N-05, Table 13 of the network document).
func (s *controlServer) ownNode() *tailcfg.Node {
	own := netip.PrefixFrom(s.cfg.address, 128)
	return &tailcfg.Node{
		ID:                ownNodeID,
		StableID:          tailcfg.StableNodeID("krypton-own"),
		Name:              "krypton-own" + deviceNameSuffix,
		Key:               s.networkPub,
		Addresses:         []netip.Prefix{own},
		AllowedIPs:        []netip.Prefix{own},
		MachineAuthorized: true,
		Cap:               tailcfg.CurrentCapabilityVersion,
		CapMap: tailcfg.NodeCapMap{
			// Captive portal detection contacts a fixed host of Tailscale (N-42).
			nodecap.DisableCaptivePortalDetection: []tailcfg.RawMessage{},
		},
	}
}

// peerNode is the node of a member device. Its only allowed address is its tunnel address.
func (s *controlServer) peerNode(d NetDevice) *tailcfg.Node {
	addr, _ := d.TunnelAddress()
	prefix := netip.PrefixFrom(addr, 128)
	return &tailcfg.Node{
		ID:                s.nodeIDs[d.ID],
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("krypton-%x", d.ID[:8])),
		Name:              fmt.Sprintf("device-%x%s", d.ID[:4], deviceNameSuffix),
		Key:               key.NodePublicFromRaw32(mem.B(d.NetworkKey[:])),
		DiscoKey:          key.DiscoPublicFromRaw32(mem.B(d.DiscoveryKey[:])),
		Addresses:         []netip.Prefix{prefix},
		AllowedIPs:        []netip.Prefix{prefix},
		Endpoints:         d.Addresses,
		HomeDERP:          tailcfg.DERPRegionID(d.Region),
		MachineAuthorized: true,
		Cap:               tailcfg.CurrentCapabilityVersion,
	}
}

// filterFor returns the packet filter of the own node: one TCP rule per member
// device, from its tunnel address to the own tunnel address on the port of its
// Access. An empty list blocks everything.
func (s *controlServer) filterFor(devices []NetDevice) map[string][]tailcfg.FilterRule {
	own := netip.PrefixFrom(s.cfg.address, 128).String()
	rules := []tailcfg.FilterRule{}
	for _, d := range devices {
		addr, err := d.TunnelAddress()
		if err != nil {
			continue
		}
		port := d.Access.port()
		rules = append(rules, tailcfg.FilterRule{
			SrcIPs:   []string{netip.PrefixFrom(addr, 128).String()},
			DstPorts: []tailcfg.NetPortRange{{IP: own, Ports: tailcfg.PortRange{First: port, Last: port}}},
			IPProto:  []int{6},
		})
	}
	return map[string][]tailcfg.FilterRule{"base": rules}
}

// derpMap returns the relay list as a DERP map with no default regions (N-42, Table 12).
// The first region is the home region of this node: the engine measures it and
// chooses it as home. Every later region gets NoMeasureNoHome, so the engine does
// not measure it or choose it as home, but still connects to it for a peer whose
// home is that region. A region that the relay gate marks as later keeps NoMeasureNoHome
// also when the gate has left out the regions before it (N-48), so that its definition
// does not change and the engine does not close its connection.
//
// A map in which no measured region has STUN gets one more region, udpCheckRegion.
func derpMap(regions []NetRelayRegion) *tailcfg.DERPMap {
	m := &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
	for i, region := range regions {
		id := tailcfg.DERPRegionID(region.ID)
		r := &tailcfg.DERPRegion{RegionID: id, RegionCode: region.Code, RegionName: region.Code, NoMeasureNoHome: i > 0 || region.later}
		for j, relay := range region.Relays {
			node := &tailcfg.DERPNode{
				Name:     fmt.Sprintf("%d%s", region.ID, relay.Host),
				RegionID: id,
				HostName: relay.Host,
				CertName: relay.CertName,
				DERPPort: relay.derpPort(),
				STUNPort: relay.stunPort(),
				STUNOnly: relay.stunOnly,
			}
			if relay.stunOnly {
				node.Name = fmt.Sprintf("%s-stun-%d", node.Name, j)
			}
			if relay.gated {
				// The gate answers on 127.0.0.1 only: no IPv6 address and no STUN (relaygate.go).
				node.Name += "-gate"
				node.IPv6 = "none"
			}
			if relay.IPv4.IsValid() {
				node.IPv4 = relay.IPv4.String()
			}
			if relay.IPv6.IsValid() {
				node.IPv6 = relay.IPv6.String()
			}
			r.Nodes = append(r.Nodes, node)
		}
		m.Regions[id] = r
	}
	if check := udpCheck(m, regions); check != nil {
		m.Regions[udpCheckRegion] = check
	}
	return m
}

// udpCheckRegion is the number of the region of udpCheck. It is above the range of a region
// of the relay list, so the control server never reports it as the region of a device.
const udpCheckRegion tailcfg.DERPRegionID = math.MaxUint16 + 1

// udpCheck returns a STUN-only region for a map in which no measured region has STUN, and nil
// for any other map. The engine takes a netcheck that sent no UDP packet as a broken socket.
// At the next change of the map it opens the socket again and closes each relay connection
// whose local address is not on the default interface, as all those to the relay gate are
// (magicsock, updateEndpoints and maybeCloseDERPsOnRebind, v1.106.8). The gate counts that as
// a refusal when the connection is young, so a returned home region would be lost again.
// The region has the STUN entries of the first region that has any, or else an address of this
// computer that does not answer. It has no relay, so the engine connects nothing in it.
func udpCheck(m *tailcfg.DERPMap, regions []NetRelayRegion) *tailcfg.DERPRegion {
	r := &tailcfg.DERPRegion{RegionID: udpCheckRegion, RegionCode: "udp-check", RegionName: "udp-check"}
	for _, region := range regions {
		from := m.Regions[tailcfg.DERPRegionID(region.ID)]
		for _, n := range from.Nodes {
			if n.STUNPort < 0 {
				continue
			}
			if !from.NoMeasureNoHome {
				return nil
			}
			node := *n
			node.Name, node.RegionID, node.STUNOnly = "udp-check-"+n.Name, udpCheckRegion, true
			r.Nodes = append(r.Nodes, &node)
		}
		if len(r.Nodes) > 0 {
			return r
		}
	}
	const discardPort = 9
	r.Nodes = []*tailcfg.DERPNode{{
		Name: "udp-check", RegionID: udpCheckRegion, HostName: gateHost, IPv4: gateHost, IPv6: "none",
		STUNPort: discardPort, STUNOnly: true,
	}}
	return r
}

// close stops the server, closes its connections and waits until every request
// and stream has returned. It does not close the node.
func (s *controlServer) close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]*trackedConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	s.cancel()
	_ = s.listener.Close()
	_ = s.noiseConns.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	err := s.httpServer.Close()
	_ = s.noise.Close()
	s.wg.Wait()
	if err != nil {
		return fmt.Errorf("close control server: %w", err)
	}
	return nil
}
