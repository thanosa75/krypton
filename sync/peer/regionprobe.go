package peer

// Inputs: the relay regions of a list (RelayRegion), the settings of the caller, its
// logger, and the function that opens connections (nil for the default of
// newNetPolicy; tests pass a loopback dialer). Outputs: the time that one probe of a
// region takes, the three fastest reachable regions of a measurement (N-53), and the
// errors CodeInvalidArgument, CodeCanceled, CodeTimeout and CodeNoRelay. Calls:
// netpolicy.go for the connection, tailscale.com/net/tlsdial for the certificate
// check, net/http for the request, and the standard library. A probe sends one
// request, GET /derp/probe over HTTP/1.1, reads at most 4 KiB of the body and follows
// no redirect. Nothing is logged and no value of the session part is used.

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/net/tlsdial"
)

// probePath is the path of the request that measures a relay (N-53).
const probePath = "/derp/probe"

// probeBodyLimit is the most bytes of a probe answer that are read, 4 KiB.
const probeBodyLimit = 4 << 10

// probeParallel is the most regions that are measured at the same time (N-53).
const probeParallel = 8

// Errors of the measurement that do not come from a relay.
var (
	errNoRegionLogger  = errors.New("the logger is missing")
	errNoRegionList    = errors.New("the relay list is empty")
	errNoRelayInRegion = errors.New("the region has no relay")
)

// regionProbe measures one relay region. It returns the time of the answer, or an error.
type regionProbe func(ctx context.Context, region NetRelayRegion) (time.Duration, error)

// newRegionProbe returns the probe of a region. It tries the relays of the region in
// order until one answers. A nil dial uses the default dialer of newNetPolicy.
func newRegionProbe(dial dialFunc) regionProbe {
	return func(ctx context.Context, region NetRelayRegion) (time.Duration, error) {
		var errs []error
		for _, r := range region.Relays {
			took, err := probeRelay(ctx, dial, region.ID, r)
			if err == nil {
				return took, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		if len(errs) == 0 {
			return 0, errNoRelayInRegion
		}
		return 0, errors.Join(errs...)
	}
}

// probeRelay measures one relay. Its policy allows that relay and nothing else. The
// time runs from just before the request is written on the ready TLS connection until
// the header of the answer is read, so the name lookup and the TLS handshake are not counted.
// answeredAfter returns the measured time of an answer that was received. Some clocks (Windows,
// for example) step in coarse units, so a fast loopback answer can measure as 0; it counts as one
// nanosecond, so that a successful probe never reports zero.
func answeredAfter(took time.Duration) time.Duration {
	if took <= 0 {
		return time.Nanosecond
	}
	return took
}

func probeRelay(ctx context.Context, dial dialFunc, id uint16, r NetRelay) (time.Duration, error) {
	policy := newNetPolicy()
	if dial != nil {
		policy.dialer = dial
	}
	if err := policy.setRelays([]NetRelayRegion{{ID: id, Relays: []NetRelay{r}}}); err != nil {
		return 0, err
	}
	hostPort := net.JoinHostPort(r.Host, strconv.Itoa(r.derpPort()))
	conn, err := policy.dial(ctx, purposeRelay, "tcp", hostPort)
	if err != nil {
		return 0, probeError(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return 0, probeError(ctx, err)
		}
	}

	tlsConn := tls.Client(conn, probeTLSConfig(r))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, probeError(ctx, err)
	}

	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Scheme: "https", Host: hostPort, Path: probePath},
		Host:       hostPort,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Close:      true,
	}
	start := time.Now()
	if err := req.Write(tlsConn); err != nil {
		return 0, probeError(ctx, err)
	}
	reader := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(reader, req)
	took := answeredAfter(time.Since(start))
	if err != nil {
		return 0, probeError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.CopyN(io.Discard, resp.Body, probeBodyLimit); err != nil && !errors.Is(err, io.EOF) {
		return 0, probeError(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("relay %d answered with status %d", id, resp.StatusCode)
	}
	return took, nil
}

// probeTLSConfig returns the TLS settings of a relay. The name is the host of the relay. With
// CertName sha256-raw:<hex> the certificate must have that hash; with any other name the
// certificate must be valid for that name. Otherwise the certificate is checked against the
// roots of the system. Verification is never skipped, and TLS 1.2 is the least version.
func probeTLSConfig(r NetRelay) *tls.Config {
	conf := tlsdial.Config(nil, &tls.Config{ServerName: r.Host, MinVersion: tls.VersionTLS12})
	if r.CertName == "" {
		return conf
	}
	if hash, ok := strings.CutPrefix(r.CertName, "sha256-raw:"); ok {
		tlsdial.SetConfigExpectedCertHash(conf, hash)
	} else {
		tlsdial.SetConfigExpectedCert(conf, r.CertName)
	}
	return conf
}

// probeError gives the cause of a failed probe: a cancelled or expired context is named as such.
func probeError(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &Error{Code: CodeTimeout, Err: err}
	case ctx.Err() != nil:
		return &Error{Code: CodeCanceled, Err: err}
	default:
		return fmt.Errorf("probe: %w", err)
	}
}

// MeasureConfig is what MeasureRegions needs: the relay list in use, a logger, and the settings.
type MeasureConfig struct {
	List     []RelayRegion
	Logger   *slog.Logger
	Settings Settings
}

// MeasureRegions measures each region of the list once and returns the three fastest
// reachable regions, fastest first (N-53). It returns CodeNoRelay when no region answers,
// and CodeInvalidArgument for a configuration that is incomplete or wrong.
func MeasureRegions(ctx context.Context, cfg MeasureConfig) ([]uint16, error) {
	if cfg.Logger == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNoRegionLogger}
	}
	if err := cfg.Settings.validate(); err != nil {
		return nil, err
	}
	if len(cfg.List) == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNoRegionList}
	}
	got, err := measureRegions(ctx, netRegions(cfg.List), cfg.Settings.RegionTimeout, newRegionProbe(nil))
	if err != nil {
		return nil, err
	}
	cfg.Logger.Info("relay regions measured", "count", len(got))
	return got, nil
}

// measureRegions probes each region once, at most probeParallel at the same time, each
// limited by timeout. Regions that fail are left out. The rest are sorted by time, and by
// the lower number for equal times, and the first recordRegions of them are returned. When
// no region answers, the result is CodeNoRelay; a cancelled ctx gives its own error. All
// probes have ended when it returns.
func measureRegions(ctx context.Context, regions []NetRelayRegion, timeout time.Duration, probe regionProbe) ([]uint16, error) {
	type result struct {
		took time.Duration
		err  error
	}
	results := make([]result, len(regions))
	slots := make(chan struct{}, probeParallel)
	var wg sync.WaitGroup
	for i, reg := range regions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				results[i] = result{err: ctx.Err()}
				return
			}
			defer func() { <-slots }()
			probeCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			took, err := probe(probeCtx, reg)
			results[i] = result{took: took, err: err}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, &Error{Code: CodeCanceled, Err: err}
	}

	type answer struct {
		region uint16
		took   time.Duration
	}
	var answers []answer
	var errs []error
	for i, res := range results {
		if res.err != nil {
			errs = append(errs, fmt.Errorf("region %d: %w", regions[i].ID, res.err))
			continue
		}
		answers = append(answers, answer{region: regions[i].ID, took: res.took})
	}
	if len(answers) == 0 {
		return nil, &Error{Code: CodeNoRelay, Err: errors.Join(errs...)}
	}
	slices.SortFunc(answers, func(a, b answer) int {
		if c := cmp.Compare(a.took, b.took); c != 0 {
			return c
		}
		return cmp.Compare(a.region, b.region)
	})
	out := make([]uint16, 0, recordRegions)
	for _, a := range answers[:min(recordRegions, len(answers))] {
		out = append(out, a.region)
	}
	return out, nil
}
