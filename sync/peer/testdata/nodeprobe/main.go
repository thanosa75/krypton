// Command nodeprobe runs two network nodes of one group through the relay regions
// that it reads from a file, exchanges data, dials a device that is never loaded,
// stops both nodes and writes the result as JSON to a second file.
//
// Inputs: the path of a JSON file with the relay regions (argument 1) and the path
// of the result file (argument 2). Outputs: the result file; the exit status 1 when
// the probe fails. It writes nothing to stdout or stderr itself, and its slog logger
// keeps only the listener addresses of the relay gates (gate_addresses). The standard
// log package is left as it is, so that a line that a dependency writes there reaches
// stderr. Calls: peer.Create, peer.StartNode and the
// node methods, and the in-memory store below, which obeys S-1 to S-7 of peer.Store.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/thanosa75/krypton/sync/peer"
)

// probeTimeout bounds the whole probe.
const probeTimeout = 3 * time.Minute

// unloadedDialTimeout is how long the dial to a device that is never loaded may take.
const unloadedDialTimeout = 3 * time.Second

// result is what the probe writes to its result file.
type result struct {
	OK                bool     `json:"ok"`
	Exchanged         bool     `json:"exchanged"`
	Stopped           bool     `json:"stopped"`
	UnloadedDialError string   `json:"unloaded_dial_error"`
	Error             string   `json:"error,omitempty"`
	TunnelAddresses   []string `json:"tunnel_addresses"`
	ReportedAddresses []string `json:"reported_addresses"`
	// GateAddresses are the listeners of the relay gates of the nodes, on 127.0.0.1.
	GateAddresses []string `json:"gate_addresses"`
}

// gateListenMsg is the message of the debug line of peer/relaygate.go for each listener
// of a relay gate. The text is repeated here because this program is not in package peer.
const gateListenMsg = "relay gate listens"

// gateLog is a slog handler that keeps the addresses of the relay gates and drops every
// other record. It is safe for concurrent use.
type gateLog struct {
	mu    sync.Mutex
	addrs []string
}

// Enabled reports true for every level, so the debug line of a gate is handled.
func (g *gateLog) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps the address attribute of a gate line and drops the rest.
func (g *gateLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message != gateListenMsg {
		return nil
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "address" {
			g.mu.Lock()
			g.addrs = append(g.addrs, a.Value.String())
			g.mu.Unlock()
		}
		return true
	})
	return nil
}

// WithAttrs returns the handler itself, since its attributes are not kept.
func (g *gateLog) WithAttrs([]slog.Attr) slog.Handler { return g }

// WithGroup returns the handler itself, since its groups are not kept.
func (g *gateLog) WithGroup(string) slog.Handler { return g }

// list returns a copy of the addresses that were kept.
func (g *gateLog) list() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.addrs...)
}

// memStore is a peer.Store in memory. It keeps the items of one group, stores all
// items of a Put or none, never replaces an item, copies the values in and out,
// and is safe for concurrent use.
type memStore struct {
	mu    sync.Mutex
	items map[peer.Name][]byte
}

func newMemStore() *memStore {
	return &memStore{items: map[peer.Name][]byte{}}
}

func (s *memStore) Put(_ context.Context, items []peer.Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		if _, ok := s.items[it.Name]; ok {
			return fmt.Errorf("%s: %w", it.Name.String(), peer.ErrExists)
		}
	}
	for _, it := range items {
		s.items[it.Name] = bytes.Clone(it.Bytes())
	}
	return nil
}

func (s *memStore) Get(_ context.Context, name peer.Name) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.items[name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", name.String(), peer.ErrNotFound)
	}
	return bytes.Clone(v), nil
}

// Replace stores all items or none, and accepts only public items.
func (s *memStore) Replace(_ context.Context, items []peer.Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		if !it.Name.Public {
			return fmt.Errorf("%s: only public items can be replaced", it.Name.String())
		}
	}
	for _, it := range items {
		s.items[it.Name] = bytes.Clone(it.Bytes())
	}
	return nil
}

// Delete removes the item; an absent item is not an error.
func (s *memStore) Delete(_ context.Context, name peer.Name) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, name)
	return nil
}

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	res := run(os.Args[1])
	data, err := json.Marshal(res)
	if err != nil {
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], data, 0o600); err != nil {
		os.Exit(1)
	}
	if !res.OK || !res.Stopped {
		os.Exit(1)
	}
}

// run performs the probe and returns its result. Errors go into the result, not to a stream.
func run(regionsPath string) (res result) {
	fail := func(err error) result {
		res.Error = err.Error()
		return res
	}
	data, err := os.ReadFile(regionsPath)
	if err != nil {
		return fail(err)
	}
	var regions []peer.NetRelayRegion
	if err := json.Unmarshal(data, &regions); err != nil {
		return fail(err)
	}
	dir, err := os.MkdirTemp("", "nodeprobe-")
	if err != nil {
		return fail(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	gates := &gateLog{}
	logger := slog.New(gates)
	defer func() { res.GateAddresses = gates.list() }()

	idA, err := peer.Create(ctx, newMemStore(), 1)
	if err != nil {
		return fail(err)
	}
	idB, err := peer.Create(ctx, newMemStore(), 1)
	if err != nil {
		return fail(err)
	}
	cfg := func(id *peer.Identity) peer.NodeConfig {
		return peer.NodeConfig{Identity: id, Dir: dir, Relays: regions, Logger: logger, Settings: peer.DefaultSettings()}
	}
	nodeA, err := peer.StartNode(ctx, cfg(idA))
	if err != nil {
		return fail(err)
	}
	nodeB, err := peer.StartNode(ctx, cfg(idB))
	if err != nil {
		_ = nodeA.Close()
		return fail(err)
	}
	defer func() {
		// Both nodes are closed even when the first close fails.
		closedA := nodeA.Close() == nil
		closedB := nodeB.Close() == nil
		res.Stopped = closedA && closedB && res.Stopped
	}()
	res.Stopped = true

	// A node may report its addresses after its discovery key and region, and may
	// change them later. The result holds every address of every report.
	reports := watchReports(ctx, nodeA, nodeB)
	// A failed probe reports the addresses too, so that the test can tell them apart
	// from destinations that are not allowed.
	defer func() { res.ReportedAddresses = reports.stop() }()

	localA, err := waitLocal(ctx, nodeA)
	if err != nil {
		return fail(err)
	}
	localB, err := waitLocal(ctx, nodeB)
	if err != nil {
		return fail(err)
	}
	devA := deviceOf(idA, localA)
	devB := deviceOf(idB, localB)
	if err := nodeA.SetDevices(ctx, []peer.NetDevice{devB}); err != nil {
		return fail(err)
	}
	if err := nodeB.SetDevices(ctx, []peer.NetDevice{devA}); err != nil {
		return fail(err)
	}

	res.Exchanged = exchange(ctx, nodeA, nodeB, idB.DeviceID())
	if !res.Exchanged {
		return fail(fmt.Errorf("the nodes did not exchange data"))
	}

	// A device that no node has loaded: the dial must end with an error at its own deadline.
	var unknown peer.DeviceID
	if _, err := rand.Read(unknown[:]); err != nil {
		return fail(err)
	}
	short, stop := context.WithTimeout(ctx, unloadedDialTimeout)
	_, err = nodeA.Dial(short, unknown, peer.SessionPort)
	stop()
	if err == nil {
		return fail(fmt.Errorf("dial to a device that is never loaded returned no error"))
	}
	res.UnloadedDialError = err.Error()

	res.TunnelAddresses = []string{nodeA.Address().String(), nodeB.Address().String()}
	res.OK = true
	return res
}

// reportLog collects the addresses that the nodes report while it runs.
type reportLog struct {
	nodes  []*peer.Node
	cancel context.CancelFunc
	done   sync.WaitGroup
	mu     sync.Mutex
	seen   map[string]bool
}

// watchReports starts to collect the reported addresses of the nodes.
func watchReports(ctx context.Context, nodes ...*peer.Node) *reportLog {
	ctx, cancel := context.WithCancel(ctx)
	r := &reportLog{nodes: nodes, cancel: cancel, seen: map[string]bool{}}
	for _, n := range nodes {
		r.done.Go(func() {
			for {
				changed := r.add(n)
				select {
				case <-changed:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	return r
}

// add records the current report of the node and returns its change channel.
func (r *reportLog) add(n *peer.Node) <-chan struct{} {
	l, changed := n.Local()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ap := range l.Addresses {
		r.seen[ap.String()] = true
	}
	return changed
}

// stop ends the collection, adds the current reports and returns all addresses.
// It may be called twice.
func (r *reportLog) stop() []string {
	r.cancel()
	r.done.Wait()
	for _, n := range r.nodes {
		r.add(n)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for a := range r.seen {
		out = append(out, a)
	}
	return out
}

// waitLocal waits until the node reports its discovery key, its home region and
// its addresses.
func waitLocal(ctx context.Context, n *peer.Node) (peer.Local, error) {
	for {
		l, changed := n.Local()
		if l.DiscoveryKey != ([32]byte{}) && l.Region != 0 && len(l.Addresses) > 0 {
			return l, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return peer.Local{}, ctx.Err()
		}
	}
}

// deviceOf returns the record of the device as the other node needs it.
func deviceOf(id *peer.Identity, l peer.Local) peer.NetDevice {
	var netKey [32]byte
	copy(netKey[:], id.PublicKey(peer.KeyNetwork))
	return peer.NetDevice{
		ID:           id.DeviceID(),
		NetworkKey:   netKey,
		DiscoveryKey: l.DiscoveryKey,
		Region:       l.Region,
		Addresses:    l.Addresses,
		Access:       peer.AccessMember,
	}
}

// exchange sends "ping" from a to b on the session port, and reports whether "pong" came back.
func exchange(ctx context.Context, a, b *peer.Node, bID peer.DeviceID) bool {
	ln, err := b.Listen(peer.SessionPort)
	if err != nil {
		return false
	}
	defer func() { _ = ln.Close() }()
	go serveOnce(ln)

	conn, err := a.Dial(ctx, bID, peer.SessionPort)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return false
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return false
	}
	return string(reply) == "pong"
}

// serveOnce answers one "ping" with "pong" and closes the connection.
func serveOnce(ln net.Listener) {
	c, err := ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		return
	}
	_, _ = c.Write([]byte("pong"))
}
