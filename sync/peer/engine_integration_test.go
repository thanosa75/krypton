//go:build integration

package peer

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"testing"
	"time"
)

// integrationTimeout bounds each wait of the integration test.
const integrationTimeout = 90 * time.Second

// side is one device of the integration test: a control server and an engine.
type side struct {
	id      DeviceID
	pub     [32]byte
	address netip.Addr
	control *controlServer
	policy  *netPolicy
	eng     engine
	locals  chan Local
	last    Local
}

// newSide starts the control server and prepares the engine of one device.
func newSide(t *testing.T, relays []NetRelayRegion, seed byte, logs *syncBuffer) *side {
	t.Helper()
	if err := checkLoopbackRelays(relays); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, networkSecretLength)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	nodeKey, err := nodeKeyOf(secret)
	if err != nil {
		t.Fatal(err)
	}
	pub := rawNode(nodeKey.Public())
	id := DeviceID{seed}
	addr, err := tunnelAddress(pub[:], id)
	if err != nil {
		t.Fatal(err)
	}
	s := &side{id: id, pub: pub, address: addr, locals: make(chan Local, 32)}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	control, err := newControlServer(controlConfig{
		networkKey: pub,
		id:         id,
		address:    addr,
		keepAlive:  testKeepAlive,
		clock:      systemClock{},
		logger:     logger,
		onLocal: func(l Local) {
			select {
			case s.locals <- l:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.control = control
	t.Cleanup(func() { _ = control.close() })
	// The node needs a home relay before it can run, so the relays are set before it starts.
	if err := control.update(relays, nil); err != nil {
		t.Fatal(err)
	}

	s.policy = newNetPolicy()
	if err := s.policy.setRelays(relays); err != nil {
		t.Fatal(err)
	}
	s.policy.dialer = loopbackDialer(s.policy.dialer)
	eng, err := newTsnetEngine(engineConfig{
		dir:           t.TempDir(),
		networkSecret: secret,
		control:       control,
		policy:        s.policy,
		logger:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.eng = eng
	t.Cleanup(func() { _ = eng.close() })
	return s
}

// device is the record of this side as the other side knows it. It needs the
// discovery key and the region that the node has reported.
func (s *side) device() NetDevice {
	return NetDevice{
		ID:           s.id,
		NetworkKey:   s.pub,
		DiscoveryKey: s.last.DiscoveryKey,
		Region:       s.last.Region,
		Addresses:    s.last.Addresses,
		Access:       AccessMember,
	}
}

// waitLocal waits until the node has reported its discovery key and its home region.
func (s *side) waitLocal(t *testing.T) {
	t.Helper()
	deadline := time.NewTimer(integrationTimeout)
	defer deadline.Stop()
	for s.last.DiscoveryKey == ([32]byte{}) || s.last.Region == 0 {
		select {
		case l := <-s.locals:
			s.last = l
		case <-deadline.C:
			t.Fatalf("node did not report its discovery key and region; last report %+v", s.last)
		}
	}
}

// pollUntil polls cond until it holds or the integration timeout passes.
func pollUntil(t *testing.T, what string, cond func() (bool, error)) {
	t.Helper()
	deadline := time.NewTimer(integrationTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		ok, err := cond()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if ok {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// dialUntil dials the address until it succeeds, because the packet filter of
// the other side may arrive after the node is running.
func dialUntil(t *testing.T, eng engine, to netip.AddrPort) net.Conn {
	t.Helper()
	var conn net.Conn
	pollUntil(t, fmt.Sprintf("a connection to %s", to), func() (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := eng.dial(ctx, to)
		if err != nil {
			return false, nil
		}
		conn = c
		return true, nil
	})
	return conn
}

// exchange sends "ping" from one side to the other on the session port and expects "pong".
func exchange(t *testing.T, from, to *side) {
	t.Helper()
	ln, err := to.eng.listen(SessionPort)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(integrationTimeout))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			served <- err
			return
		}
		if !bytes.Equal(buf, []byte("ping")) {
			served <- fmt.Errorf("received %q, want ping", buf)
			return
		}
		_, err = c.Write([]byte("pong"))
		served <- err
	}()

	conn := dialUntil(t, from.eng, netip.AddrPortFrom(to.address, SessionPort))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(integrationTimeout))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("reply %q, want pong", reply)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serving side: %v", err)
		}
	case <-time.After(integrationTimeout):
		t.Fatal("serving side did not finish")
	}
}

// TestEnginesConnect runs two nodes, each with its own control server, through
// the test relay. Each node loads the other, and data goes both ways on the session port.
func TestEnginesConnect(t *testing.T) {
	relays := []NetRelayRegion{startTestRelay(t)}
	logs := &syncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("node logs:\n%s", logs.String())
		}
	})
	a := newSide(t, relays, 0x0a, logs)
	b := newSide(t, relays, 0x0b, logs)

	for _, s := range []*side{a, b} {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		if err := s.eng.start(ctx); err != nil {
			cancel()
			t.Fatalf("start: %v", err)
		}
		cancel()
	}
	a.waitLocal(t)
	b.waitLocal(t)

	if err := a.control.update(relays, []NetDevice{b.device()}); err != nil {
		t.Fatal(err)
	}
	if err := b.control.update(relays, []NetDevice{a.device()}); err != nil {
		t.Fatal(err)
	}
	if err := a.policy.setDevices([]NetDevice{b.device()}); err != nil {
		t.Fatal(err)
	}
	if err := b.policy.setDevices([]NetDevice{a.device()}); err != nil {
		t.Fatal(err)
	}

	for _, pair := range [][2]*side{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		pollUntil(t, "the peer to be loaded", func() (bool, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return from.eng.loaded(ctx, to.pub)
		})
	}

	exchange(t, a, b)
	exchange(t, b, a)
	checkControlPaths(t, logs.String())
}

// tableElevenPaths are the paths of Table 11 of PEER_NETWORK_SPEC.md.
var tableElevenPaths = map[string]bool{
	"/key":              true,
	"/ts2021":           true,
	"/machine/register": true,
	"/machine/map":      true,
}

// pathOfLog reads the path of a "control request" log line of slog's text handler.
var pathOfLog = regexp.MustCompile(`msg="control request" method=\S+ path=(\S+)`)

// checkControlPaths checks that the nodes asked the control servers only for the
// requests of Table 11, and that they asked for each of them at least once.
// Requests that are not in the table are answered with 404 and are logged here too.
func checkControlPaths(t *testing.T, logs string) {
	t.Helper()
	seen := map[string]bool{}
	for _, m := range pathOfLog.FindAllStringSubmatch(logs, -1) {
		if !tableElevenPaths[m[1]] {
			t.Errorf("a node asked the control server for %s, which is not in Table 11", m[1])
		}
		seen[m[1]] = true
	}
	for path := range tableElevenPaths {
		if !seen[path] {
			t.Errorf("no node asked the control server for %s", path)
		}
	}
}
