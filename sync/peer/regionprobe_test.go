package peer

// Inputs: fake probes for measureRegions, and httptest TLS servers on 127.0.0.1 for the
// real probe, which dials through loopbackDialer. Outputs: test failures. Calls: the
// standard library, net/http/httptest, and the helpers of control_test.go and loopback_test.go.
// No test contacts anything but loopback, and no test sleeps: timeouts are contexts, and
// the tests wait with waitFor.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeProbe answers with the given times. A region that is not in took is unreachable.
type fakeProbe struct {
	mu    sync.Mutex
	took  map[uint16]time.Duration
	calls map[uint16]int
}

func (p *fakeProbe) probe(ctx context.Context, region NetRelayRegion) (time.Duration, error) {
	p.mu.Lock()
	p.calls[region.ID]++
	took, ok := p.took[region.ID]
	p.mu.Unlock()
	if !ok {
		return 0, fmt.Errorf("region %d does not answer", region.ID)
	}
	return took, ctx.Err()
}

// regionsOfIDs returns one region per ID, each with a relay that has the same ID as a host.
func regionsOfIDs(ids ...uint16) []NetRelayRegion {
	out := make([]NetRelayRegion, 0, len(ids))
	for _, id := range ids {
		out = append(out, NetRelayRegion{ID: id, Relays: []NetRelay{{Host: "127.0.0.1", IPv4: netip.MustParseAddr("127.0.0.1"), DERPPort: 1}}})
	}
	return out
}

func TestMeasureRegionsOrder(t *testing.T) {
	p := &fakeProbe{
		took:  map[uint16]time.Duration{1: 300 * time.Millisecond, 2: 100 * time.Millisecond, 3: 200 * time.Millisecond, 4: 50 * time.Millisecond},
		calls: map[uint16]int{},
	}
	got, err := measureRegions(t.Context(), regionsOfIDs(1, 2, 3, 4), time.Minute, p.probe)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{4, 2, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("regions = %v, want %v: the three fastest, fastest first", got, want)
	}
}

func TestMeasureRegionsTieGoesToTheLowerNumber(t *testing.T) {
	p := &fakeProbe{
		took:  map[uint16]time.Duration{9: time.Second, 5: time.Second, 2: time.Second, 7: 2 * time.Second},
		calls: map[uint16]int{},
	}
	got, err := measureRegions(t.Context(), regionsOfIDs(9, 5, 2, 7), time.Minute, p.probe)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{2, 5, 9}; !reflect.DeepEqual(got, want) {
		t.Fatalf("regions = %v, want %v", got, want)
	}
}

func TestMeasureRegionsLeavesOutUnreachable(t *testing.T) {
	p := &fakeProbe{
		took:  map[uint16]time.Duration{1: time.Millisecond, 3: 2 * time.Millisecond},
		calls: map[uint16]int{},
	}
	got, err := measureRegions(t.Context(), regionsOfIDs(1, 2, 3), time.Minute, p.probe)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{1, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("regions = %v, want %v: fewer than three give what there is", got, want)
	}
}

func TestMeasureRegionsNoneIsNoRelay(t *testing.T) {
	p := &fakeProbe{took: map[uint16]time.Duration{}, calls: map[uint16]int{}}
	_, err := measureRegions(t.Context(), regionsOfIDs(1, 2), time.Minute, p.probe)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeNoRelay {
		t.Fatalf("error %v, want code %s", err, CodeNoRelay)
	}
	if pe.Err == nil || pe.Err.Error() == "" {
		t.Fatal("the error does not wrap the causes")
	}
}

func TestMeasureRegionsCancelIsNotNoRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &fakeProbe{took: map[uint16]time.Duration{1: time.Millisecond}, calls: map[uint16]int{}}
	_, err := measureRegions(ctx, regionsOfIDs(1), time.Minute, p.probe)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeCanceled {
		t.Fatalf("error %v, want code %s", err, CodeCanceled)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v does not wrap context.Canceled", err)
	}
}

func TestMeasureRegionsTimeoutLeavesRegionOut(t *testing.T) {
	// A probe that waits for its context: the timeout of each region ends it.
	hang := func(ctx context.Context, _ NetRelayRegion) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	_, err := measureRegions(t.Context(), regionsOfIDs(1, 2), time.Nanosecond, hang)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeNoRelay {
		t.Fatalf("error %v, want %s after the timeouts", err, CodeNoRelay)
	}
}

func TestMeasureRegionsCallsEachRegionOnce(t *testing.T) {
	p := &fakeProbe{
		took:  map[uint16]time.Duration{1: 1, 2: 2, 3: 3, 4: 4, 5: 5},
		calls: map[uint16]int{},
	}
	if _, err := measureRegions(t.Context(), regionsOfIDs(1, 2, 3, 4, 5), time.Minute, p.probe); err != nil {
		t.Fatal(err)
	}
	for id := uint16(1); id <= 5; id++ {
		if p.calls[id] != 1 {
			t.Errorf("region %d probed %d times, want 1", id, p.calls[id])
		}
	}
}

func TestMeasureRegionsAtMostEightAtOnce(t *testing.T) {
	var (
		mu       sync.Mutex
		inflight int
		highest  int
	)
	gate := make(chan struct{})
	probe := func(ctx context.Context, _ NetRelayRegion) (time.Duration, error) {
		mu.Lock()
		inflight++
		highest = max(highest, inflight)
		mu.Unlock()
		defer func() {
			mu.Lock()
			inflight--
			mu.Unlock()
		}()
		select {
		case <-gate:
			return time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	ids := make([]uint16, 0, 12)
	for id := uint16(1); id <= 12; id++ {
		ids = append(ids, id)
	}
	done := make(chan error, 1)
	go func() {
		_, err := measureRegions(t.Context(), regionsOfIDs(ids...), time.Minute, probe)
		done <- err
	}()
	waitFor(t, "eight probes running", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return inflight == probeParallel
	})
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if highest != probeParallel {
		t.Fatalf("at most %d at once: highest %d, want %d", probeParallel, highest, probeParallel)
	}
}

func TestMeasureRegionsEndsAllProbes(t *testing.T) {
	// When measureRegions returns, no probe may still run: the counter is 0 at once.
	var mu sync.Mutex
	running := 0
	probe := func(ctx context.Context, _ NetRelayRegion) (time.Duration, error) {
		mu.Lock()
		running++
		mu.Unlock()
		defer func() {
			mu.Lock()
			running--
			mu.Unlock()
		}()
		<-ctx.Done()
		return 0, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, _ = measureRegions(ctx, regionsOfIDs(1, 2, 3), time.Minute, probe)
	mu.Lock()
	defer mu.Unlock()
	if running != 0 {
		t.Fatalf("%d probes still run after the return", running)
	}
}

func TestMeasureRegionsValidatesConfig(t *testing.T) {
	list := []RelayRegion{{ID: 1, Relays: []Relay{{HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: 1}}}}
	logger := slog.New(slog.DiscardHandler)
	bad := map[string]MeasureConfig{
		"no logger":     {List: list, Settings: DefaultSettings()},
		"empty list":    {Logger: logger, Settings: DefaultSettings()},
		"zero settings": {List: list, Logger: logger},
	}
	for name, cfg := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := MeasureRegions(t.Context(), cfg)
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
				t.Fatalf("error %v, want %s", err, CodeInvalidArgument)
			}
		})
	}
}

// probeServer is a TLS server on 127.0.0.1 for the real probe. Its handler gives the answer.
type probeServer struct {
	srv  *httptest.Server
	port int
	pin  string
	seen chan string
}

// startProbeServer starts a TLS server whose answer is the status and the handler of the test.
func startProbeServer(t *testing.T, status int) *probeServer {
	t.Helper()
	ps := &probeServer{seen: make(chan string, 16)}
	ps.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ps.seen <- r.Method + " " + r.URL.Path
		w.WriteHeader(status)
		_, _ = w.Write(make([]byte, 64<<10)) // more than the probe reads
	}))
	t.Cleanup(ps.srv.Close)
	ps.port = ps.srv.Listener.Addr().(*net.TCPAddr).Port
	sum := sha256.Sum256(ps.srv.Certificate().Raw)
	ps.pin = "sha256-raw:" + hex.EncodeToString(sum[:])
	return ps
}

// loopbackRelay returns a relay of 127.0.0.1 on the port, with the certificate name.
func loopbackRelay(port int, certName string) NetRelay {
	return NetRelay{
		Host:     "127.0.0.1",
		IPv4:     netip.MustParseAddr("127.0.0.1"),
		DERPPort: port,
		CertName: certName,
	}
}

// deadPort returns a loopback port on which nothing listens.
func deadPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// realProbe is the probe of the package with loopback as the only destination.
func realProbe() regionProbe {
	return newRegionProbe(loopbackDialer((&net.Dialer{}).DialContext))
}

func TestProbePinnedCertificateAccepted(t *testing.T) {
	ps := startProbeServer(t, http.StatusOK)
	region := NetRelayRegion{ID: 4, Relays: []NetRelay{loopbackRelay(ps.port, ps.pin)}}
	took, err := realProbe()(t.Context(), region)
	if err != nil {
		t.Fatal(err)
	}
	if took <= 0 {
		t.Fatalf("time %v, want a positive value", took)
	}
	select {
	case got := <-ps.seen:
		if got != "GET /derp/probe" {
			t.Fatalf("request %q, want GET /derp/probe", got)
		}
	default:
		t.Fatal("the server saw no request")
	}
}

func TestProbeWrongPinRefused(t *testing.T) {
	ps := startProbeServer(t, http.StatusOK)
	wrong := "sha256-raw:" + hex.EncodeToString(make([]byte, sha256.Size))
	region := NetRelayRegion{ID: 4, Relays: []NetRelay{loopbackRelay(ps.port, wrong)}}
	if _, err := realProbe()(t.Context(), region); err == nil {
		t.Fatal("a wrong pin was accepted")
	}
}

func TestProbeUnpinnedSelfSignedRefused(t *testing.T) {
	// Verification is never skipped: a self-signed certificate without a pin is refused.
	ps := startProbeServer(t, http.StatusOK)
	region := NetRelayRegion{ID: 4, Relays: []NetRelay{loopbackRelay(ps.port, "")}}
	if _, err := realProbe()(t.Context(), region); err == nil {
		t.Fatal("a self-signed certificate without a pin was accepted")
	}
}

func TestProbeStatusOtherThan200Refused(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			ps := startProbeServer(t, status)
			region := NetRelayRegion{ID: 4, Relays: []NetRelay{loopbackRelay(ps.port, ps.pin)}}
			if _, err := realProbe()(t.Context(), region); err == nil {
				t.Fatalf("status %d was accepted", status)
			}
		})
	}
}

func TestProbeSecondRelayUsedWhenFirstIsDead(t *testing.T) {
	ps := startProbeServer(t, http.StatusOK)
	region := NetRelayRegion{ID: 4, Relays: []NetRelay{
		loopbackRelay(deadPort(t), ps.pin),
		loopbackRelay(ps.port, ps.pin),
	}}
	if _, err := realProbe()(t.Context(), region); err != nil {
		t.Fatalf("the second relay was not used: %v", err)
	}
}

func TestProbeSilentServerEndedByContext(t *testing.T) {
	// The server accepts the connection and never answers the TLS handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	region := NetRelayRegion{ID: 4, Relays: []NetRelay{loopbackRelay(port, "")}}
	if _, err := realProbe()(ctx, region); err == nil {
		t.Fatal("a silent server gave an answer")
	}
}

func TestMeasureRegionsWithLoopbackRelays(t *testing.T) {
	fast := startProbeServer(t, http.StatusOK)
	slow := startProbeServer(t, http.StatusOK)
	list := []RelayRegion{
		{ID: 12, Code: "slow", Relays: []Relay{{HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: slow.port, CertName: slow.pin}}},
		{ID: 3, Code: "fast", Relays: []Relay{{HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: fast.port, CertName: fast.pin}}},
		{ID: 8, Code: "dead", Relays: []Relay{{HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: deadPort(t), CertName: fast.pin}}},
	}
	got, err := MeasureRegions(t.Context(), MeasureConfig{List: list, Logger: slog.New(slog.DiscardHandler), Settings: DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !slices.Contains(got, 3) || !slices.Contains(got, 12) {
		t.Fatalf("regions = %v, want the two reachable regions 3 and 12", got)
	}
}

// TestAnsweredAfterIsPositive pins the rule that a received answer never measures as zero, even
// on a clock with coarse steps.
func TestAnsweredAfterIsPositive(t *testing.T) {
	if got := answeredAfter(0); got != time.Nanosecond {
		t.Fatalf("zero step gave %v, want 1ns", got)
	}
	if got := answeredAfter(-time.Millisecond); got != time.Nanosecond {
		t.Fatalf("negative step gave %v, want 1ns", got)
	}
	if got := answeredAfter(3 * time.Millisecond); got != 3*time.Millisecond {
		t.Fatalf("3ms gave %v", got)
	}
}
