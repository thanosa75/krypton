package peer

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// testStart is the simulated time at the first attempt of every test.
var testStart = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

const (
	exampleAddress = "https://example.com/list.json" // the httptest certificate covers example.com
	defaultHost    = "controlplane.tailscale.com:443"
	day            = 24 * time.Hour
)

var errStoreFailed = errors.New("store failed")

// relayClock is a simulated clock that moves only when a test sets it. Its name differs from
// fakeClock in invitation_test.go, which is in the same package.
type relayClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *relayClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *relayClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *relayClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// memStore is an in-memory RelayStore. It fails the save with the number failAt, counted from the first save.
type memStore struct {
	mu      sync.Mutex
	state   RelayState
	saves   int
	failAt  int
	loadErr error
}

func (s *memStore) Load() (RelayState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return RelayState{}, s.loadErr
	}
	return cloneState(s.state), nil
}

func (s *memStore) Save(state RelayState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.saves == s.failAt {
		return errStoreFailed
	}
	s.state = cloneState(state)
	return nil
}

// failSaveAfter makes the n-th save from now fail.
func (s *memStore) failSaveAfter(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failAt = s.saves + n
}

func (s *memStore) snapshot() RelayState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneState(s.state)
}

// harness holds the local HTTPS server that answers for the list, and the dial function that reaches only it.
type harness struct {
	srv   *httptest.Server
	clock *relayClock
	roots *x509.CertPool

	mu       sync.Mutex
	handler  http.HandlerFunc
	requests int
	dialed   []string
	offline  bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{clock: &relayClock{now: testStart}, handler: respond(validList(1))}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(h.serve))
	t.Cleanup(h.srv.Close)
	h.roots = x509.NewCertPool()
	h.roots.AddCert(h.srv.Certificate())
	return h
}

func (h *harness) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.requests++
	handler := h.handler
	h.mu.Unlock()
	handler(w, r)
}

// dial records the address that was asked for, and connects to the local server whatever it is.
func (h *harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dialed = append(h.dialed, address)
	offline := h.offline
	h.mu.Unlock()
	if offline {
		return nil, errors.New("no network in this test")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, h.srv.Listener.Addr().String())
}

func (h *harness) setHandler(f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.handler = f
}

func (h *harness) setOffline(offline bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.offline = offline
}

func (h *harness) requestCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.requests
}

func (h *harness) dialedAddresses() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.dialed)
}

func (h *harness) config(store RelayStore) RelayListsConfig {
	return RelayListsConfig{
		Store:    store,
		Settings: DefaultSettings(),
		Now:      h.clock.Now,
		Dial:     h.dial,
		RootCAs:  h.roots,
	}
}

// open is the only way the tests make a RelayLists. Its dial function reaches the local server only.
func (h *harness) open(t *testing.T, store RelayStore) *RelayLists {
	t.Helper()
	r, err := OpenRelayLists(h.config(store))
	if err != nil {
		t.Fatalf("OpenRelayLists: %v", err)
	}
	return r
}

// refresh simulates a restart: it opens the store again and calls Refresh once.
func (h *harness) refresh(t *testing.T, store RelayStore) (bool, error) {
	t.Helper()
	return h.open(t, store).Refresh(t.Context())
}

func respond(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}
}

func failStatus(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
	}
}

func redirectTo(location string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusFound)
	}
}

func closeConnection(w http.ResponseWriter, _ *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.Close()
}

// shortBody promises 1000 bytes and sends 1.
func shortBody(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Length", "1000")
	_, _ = w.Write([]byte("{"))
}

// validList returns a valid list with one region, whose ID is id.
func validList(id int) []byte {
	return []byte(fmt.Sprintf(`{"Regions":{"%d":{"RegionID":%d,"RegionCode":"r%d","RegionName":"Region %d",`+
		`"Nodes":[{"Name":"n%d","HostName":"relay%d.example.com","DERPPort":443}]}}}`, id, id, id, id, id, id))
}

// padTo appends spaces to body until it has n bytes. JSON allows trailing spaces.
func padTo(body []byte, n int) []byte {
	return append(body, bytes.Repeat([]byte(" "), n-len(body))...)
}

func wantRelayErr(t *testing.T, err error, want Code) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v, want *Error with code %s", err, want)
	}
	if e.Code != want {
		t.Fatalf("code = %s, want %s (error: %v)", e.Code, want, err)
	}
}

func wantRequests(t *testing.T, h *harness, want int) {
	t.Helper()
	if got := h.requestCount(); got != want {
		t.Fatalf("requests to the list server = %d, want %d", got, want)
	}
}

func wantRegionIDs(t *testing.T, got RelayList, want ...uint16) {
	t.Helper()
	var have []uint16
	for _, region := range got.Regions {
		have = append(have, region.ID)
	}
	if !slices.Equal(have, want) {
		t.Fatalf("regions = %v, want %v", have, want)
	}
}

// wantDownloaded checks a list that was read from a download at date.
func wantDownloaded(t *testing.T, got RelayList, date time.Time, want ...uint16) {
	t.Helper()
	if got.BuiltIn {
		t.Fatalf("BuiltIn = true, want false for a downloaded list")
	}
	if !got.Date.Equal(date) {
		t.Fatalf("Date = %v, want %v", got.Date, date)
	}
	wantRegionIDs(t, got, want...)
}

// failure is one bad answer, or a bad condition, for the list. Each one leaves the earlier list in use.
type failure struct {
	name      string
	handler   http.HandlerFunc
	offline   bool
	untrusted bool
	cancelled bool
	code      Code
	is        error // cause that errors.Is must find, or nil
	reached   bool  // the request reaches the server
}

var failures = []failure{
	{name: "closed connection", handler: closeConnection, code: CodeRelayListDownload, reached: true},
	{name: "dial error", offline: true, code: CodeRelayListDownload},
	{name: "status 500", handler: failStatus(http.StatusInternalServerError), code: CodeRelayListStatus, reached: true},
	{name: "status 404", handler: failStatus(http.StatusNotFound), code: CodeRelayListStatus, reached: true},
	{name: "redirect to https", handler: redirectTo("https://example.com/other.json"), code: CodeRelayListStatus,
		reached: true},
	{name: "redirect to http", handler: redirectTo("http://example.com/list.json"), code: CodeRelayListStatus,
		reached: true},
	{name: "broken JSON", handler: respond([]byte(`{"Regions":`)), code: CodeRelayListInvalid, reached: true},
	{name: "empty list", handler: respond([]byte(`{"Regions":{}}`)), code: CodeRelayListEmpty, reached: true},
	{name: "1 MiB plus one byte", handler: respond(padTo(validList(1), MaxRelayListBytes+1)),
		code: CodeRelayListTooLarge, reached: true},
	{name: "shorter than its Content-Length", handler: shortBody, code: CodeRelayListDownload, reached: true},
	{name: "untrusted certificate", untrusted: true, code: CodeRelayListDownload},
	{name: "cancelled context", cancelled: true, code: CodeRelayListDownload, is: context.Canceled},
}

// apply sets the server and the trust of the harness for f. It returns the context of the call.
func (f failure) apply(t *testing.T, h *harness) context.Context {
	t.Helper()
	if f.handler != nil {
		h.setHandler(f.handler)
	}
	h.setOffline(f.offline)
	if f.untrusted {
		h.roots = x509.NewCertPool()
	}
	ctx, cancel := context.WithCancel(t.Context())
	if f.cancelled {
		cancel()
	} else {
		t.Cleanup(cancel)
	}
	return ctx
}

func TestBuiltInCopyWithoutNetwork(t *testing.T) {
	h := newHarness(t)
	h.setOffline(true)
	store := &memStore{}
	r := h.open(t, store)

	want, err := BuiltInRelayList()
	if err != nil {
		t.Fatalf("BuiltInRelayList: %v", err)
	}
	before := r.Current()
	if !before.BuiltIn || len(before.Regions) == 0 || !before.Date.Equal(want.Date) {
		t.Fatalf("Current before refresh = built-in %v, %d regions, date %v; want the built-in copy",
			before.BuiltIn, len(before.Regions), before.Date)
	}
	if r.Address() != DefaultRelayListAddress {
		t.Fatalf("Address = %q, want %q", r.Address(), DefaultRelayListAddress)
	}

	ok, err := r.Refresh(t.Context())
	wantRelayErr(t, err, CodeRelayListDownload)
	if ok {
		t.Fatal("Refresh = true without a network")
	}
	after := r.Current()
	if !after.BuiltIn || !after.Date.Equal(want.Date) || len(after.Regions) != len(want.Regions) {
		t.Fatalf("Current after failed refresh changed: built-in %v, %d regions", after.BuiltIn, len(after.Regions))
	}
	if got := h.dialedAddresses(); !slices.Equal(got, []string{defaultHost}) {
		t.Fatalf("dialed %q, want [%q]", got, defaultHost)
	}
}

func TestRefreshAtMostOncePerDay(t *testing.T) {
	h := newHarness(t)
	store := &memStore{state: RelayState{Address: exampleAddress}}
	start := h.clock.Now()

	for i := range 5 {
		ok, err := h.refresh(t, store)
		if err != nil {
			t.Fatalf("restart %d: Refresh: %v", i, err)
		}
		if ok != (i == 0) {
			t.Fatalf("restart %d: Refresh = %v, want %v", i, ok, i == 0)
		}
	}
	wantRequests(t, h, 1)

	h.clock.Set(start.Add(day - time.Nanosecond))
	if ok, err := h.refresh(t, store); err != nil || ok {
		t.Fatalf("at 24 h minus 1 ns: Refresh = %v, %v; want false, nil", ok, err)
	}
	wantRequests(t, h, 1)

	h.clock.Set(start.Add(day))
	if ok, err := h.refresh(t, store); err != nil || !ok {
		t.Fatalf("at 24 h: Refresh = %v, %v; want true, nil", ok, err)
	}
	wantRequests(t, h, 2)

	// A clock set back by more than a day makes the refresh due again.
	h.clock.Set(start.Add(-25 * time.Hour))
	if ok, err := h.refresh(t, store); err != nil || !ok {
		t.Fatalf("clock set back: Refresh = %v, %v; want true, nil", ok, err)
	}
	wantRequests(t, h, 3)
}

func TestFailedAttemptCountsTowardsDay(t *testing.T) {
	h := newHarness(t)
	h.setHandler(failStatus(http.StatusInternalServerError))
	store := &memStore{state: RelayState{Address: exampleAddress}}
	start := h.clock.Now()

	ok, err := h.refresh(t, store)
	wantRelayErr(t, err, CodeRelayListStatus)
	if ok {
		t.Fatal("Refresh = true on status 500")
	}
	for i := range 3 {
		if ok, err := h.refresh(t, store); err != nil || ok {
			t.Fatalf("restart %d: Refresh = %v, %v; want false, nil", i, ok, err)
		}
	}
	wantRequests(t, h, 1)

	h.clock.Set(start.Add(day - time.Nanosecond))
	if ok, err := h.refresh(t, store); err != nil || ok {
		t.Fatalf("at 24 h minus 1 ns: Refresh = %v, %v; want false, nil", ok, err)
	}
	wantRequests(t, h, 1)

	h.clock.Set(start.Add(day))
	_, err = h.refresh(t, store)
	wantRelayErr(t, err, CodeRelayListStatus)
	wantRequests(t, h, 2)
}

// gateStore is a memStore whose first save waits until release is closed. Every later save is reported on later.
type gateStore struct {
	memStore
	gmu     sync.Mutex
	saves   int
	entered chan struct{} // closed when the first save starts waiting
	release chan struct{}
	later   chan struct{} // receives a value for each save after the first
}

func (g *gateStore) Save(state RelayState) error {
	g.gmu.Lock()
	g.saves++
	first := g.saves == 1
	g.gmu.Unlock()
	if first {
		close(g.entered)
		<-g.release
	} else {
		select {
		case g.later <- struct{}{}:
		default:
		}
	}
	return g.memStore.Save(state)
}

func TestConcurrentRefreshDownloadsOnce(t *testing.T) {
	h := newHarness(t)
	store := &gateStore{
		memStore: memStore{state: RelayState{Address: exampleAddress}},
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		later:    make(chan struct{}, 8),
	}
	r := h.open(t, store)
	releaseOnce := sync.OnceFunc(func() { close(store.release) })
	t.Cleanup(releaseOnce)

	type result struct {
		ok  bool
		err error
	}
	first := make(chan result, 1)
	go func() {
		ok, err := r.Refresh(t.Context())
		first <- result{ok, err}
	}()

	// The first call stops inside its first save, so its attempt is not yet in memory. A second call can only wait
	// at the lock until its deadline. Without the lock it would get past and save an attempt of its own.
	<-store.entered
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	ok, err := r.Refresh(ctx)
	if ok {
		t.Fatal("second Refresh = true while the first one runs, want false")
	}
	wantRelayErr(t, err, CodeRelayListDownload)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second Refresh: %v, want context.DeadlineExceeded", err)
	}
	if n := len(store.later); n != 0 {
		t.Fatalf("saves by the second call = %d, want 0", n)
	}

	releaseOnce()
	if res := <-first; res.err != nil || !res.ok {
		t.Fatalf("first Refresh = %v, %v; want true, nil", res.ok, res.err)
	}
	// The first call makes one save after its first, the list it stored.
	if n := len(store.later); n != 1 {
		t.Fatalf("saves after the first = %d, want 1", n)
	}
	wantRequests(t, h, 1)
}

func TestCancelledCallDoesNotWaitForDownload(t *testing.T) {
	h := newHarness(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce) // ends the blocked handler even when the test fails
	h.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write(validList(1))
	})
	r := h.open(t, &memStore{state: RelayState{Address: exampleAddress}})

	first := make(chan error, 1)
	go func() {
		_, err := r.Refresh(t.Context())
		first <- err
	}()
	<-entered

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	refreshed := make(chan error, 1)
	go func() {
		_, err := r.Refresh(cancelled)
		refreshed <- err
	}()
	setAddressed := make(chan error, 1)
	go func() {
		setAddressed <- r.SetAddress(cancelled, "https://example.com/new.json")
	}()

	// Both calls must return while the download is still blocked.
	for name, ch := range map[string]chan error{"Refresh": refreshed, "SetAddress": setAddressed} {
		select {
		case err := <-ch:
			wantRelayErr(t, err, CodeRelayListDownload)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s: error %v does not wrap context.Canceled", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s with a cancelled context still waits for the running download", name)
		}
	}

	releaseOnce()
	if err := <-first; err != nil {
		t.Fatalf("the running Refresh: %v", err)
	}
	wantRequests(t, h, 1)
	wantDownloaded(t, r.Current(), testStart, 1)
}

// TestDocumentsNameTheLimits checks that the specification and the decisions state the limits that the code uses.
func TestDocumentsNameTheLimits(t *testing.T) {
	n29 := docLine(t, "PEER_NETWORK_SPEC.md", "**N-29** ")
	if want := fmt.Sprintf("0 to %d bytes", maxRelayListAddressBytes); !strings.Contains(n29, want) {
		t.Fatalf("N-29 does not contain %q", want)
	}
	vd52 := docLine(t, "DECISIONS.md", "| VD-52 |")
	if want := fmt.Sprintf("%d s", int(relayListTimeout/time.Second)); !strings.Contains(vd52, want) {
		t.Fatalf("VD-52 does not contain %q", want)
	}
}

// docLine returns the first line of a file in ../../doc that starts with prefix.
func docLine(t *testing.T, name, prefix string) string {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(filepath.Join("..", "..", "doc")), name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	t.Fatalf("%s has no line that starts with %q", name, prefix)
	return ""
}

func TestFailedRefreshKeepsEarlierList(t *testing.T) {
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			h := newHarness(t)
			store := &memStore{state: RelayState{Address: exampleAddress}}
			if ok, err := h.open(t, store).Refresh(t.Context()); err != nil || !ok {
				t.Fatalf("earlier download: Refresh = %v, %v", ok, err)
			}
			h.clock.Advance(day)

			ctx := f.apply(t, h)
			before := h.requestCount()
			r := h.open(t, store)
			ok, err := r.Refresh(ctx)
			wantRelayErr(t, err, f.code)
			if f.is != nil && !errors.Is(err, f.is) {
				t.Fatalf("error %v does not wrap %v", err, f.is)
			}
			if ok {
				t.Fatal("Refresh = true on a failed download")
			}
			wantReached := 0
			if f.reached {
				wantReached = 1
			}
			if got := h.requestCount() - before; got != wantReached {
				t.Fatalf("requests = %d, want %d", got, wantReached)
			}

			wantDownloaded(t, r.Current(), testStart, 1)
			snap := store.snapshot()
			if snap.Address != exampleAddress || !bytes.Equal(snap.List, validList(1)) || !snap.Fetched.Equal(testStart) {
				t.Fatalf("stored state changed: address %q, fetched %v", snap.Address, snap.Fetched)
			}
			wantDownloaded(t, h.open(t, store).Current(), testStart, 1)
		})
	}
}

func TestExactLimitIsAccepted(t *testing.T) {
	h := newHarness(t)
	body := padTo(validList(3), MaxRelayListBytes)
	if len(body) != MaxRelayListBytes {
		t.Fatalf("body has %d bytes, want %d", len(body), MaxRelayListBytes)
	}
	h.setHandler(respond(body))
	ok, err := h.refresh(t, &memStore{state: RelayState{Address: exampleAddress}})
	if err != nil || !ok {
		t.Fatalf("Refresh = %v, %v; want true, nil", ok, err)
	}
}

func TestTwoGroupsHaveSeparateAddresses(t *testing.T) {
	h := newHarness(t)
	storeA, storeB := &memStore{}, &memStore{}
	a := h.open(t, storeA)
	b := h.open(t, storeB)

	h.setHandler(respond(validList(2)))
	if err := a.SetAddress(t.Context(), exampleAddress); err != nil {
		t.Fatalf("SetAddress on group A: %v", err)
	}
	if a.Address() != exampleAddress {
		t.Fatalf("group A address = %q, want %q", a.Address(), exampleAddress)
	}
	wantRegionIDs(t, a.Current(), 2)

	if b.Address() != DefaultRelayListAddress {
		t.Fatalf("group B address = %q, want the default", b.Address())
	}
	if !b.Current().BuiltIn {
		t.Fatal("group B lost its built-in copy")
	}
	if snap := storeB.snapshot(); snap.Address != "" || snap.List != nil {
		t.Fatalf("group B store changed: %+v", snap)
	}
	wantRequests(t, h, 1)
}

func TestRefusedAddressesCauseNoConnection(t *testing.T) {
	cases := []struct {
		name    string
		address string
	}{
		{"http scheme", "http://example.com/list.json"},
		{"upper case scheme", "HTTPS://example.com/list.json"},
		{"ftp scheme", "ftp://example.com/list.json"},
		{"no scheme", "example.com/list.json"},
		{"no host", "https:///list.json"},
		{"user information", "https://user:secret@example.com/list.json"},
		{"fragment", "https://example.com/list.json#part"},
		{"one byte over the limit", "https://example.com/" +
			strings.Repeat("a", maxRelayListAddressBytes+1-len("https://example.com/"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			store := &memStore{}
			r := h.open(t, store)
			err := r.SetAddress(t.Context(), c.address)
			wantRelayErr(t, err, CodeRelayListAddress)
			if msg := err.Error(); strings.Contains(msg, c.address) || strings.Contains(msg, "example.com") ||
				strings.Contains(msg, "secret") {
				t.Fatalf("error text %q shows the address", msg)
			}
			wantRequests(t, h, 0)
			if got := h.dialedAddresses(); len(got) != 0 {
				t.Fatalf("dialed %q, want no connection", got)
			}
			if snap := store.snapshot(); snap.Address != "" || snap.List != nil {
				t.Fatalf("store changed: %+v", snap)
			}
		})
	}
}

func TestAddressOf200BytesIsAccepted(t *testing.T) {
	h := newHarness(t)
	address := "https://example.com/" + strings.Repeat("a", maxRelayListAddressBytes-len("https://example.com/"))
	if len(address) != maxRelayListAddressBytes {
		t.Fatalf("address has %d bytes, want %d", len(address), maxRelayListAddressBytes)
	}
	r := h.open(t, &memStore{})
	if err := r.SetAddress(t.Context(), address); err != nil {
		t.Fatalf("SetAddress with 200 bytes: %v", err)
	}
	if r.Address() != address {
		t.Fatal("the 200-byte address is not in use")
	}
}

func TestSetAddressStoresValidList(t *testing.T) {
	h := newHarness(t)
	store := &memStore{}
	r := h.open(t, store)
	h.setHandler(respond(validList(2)))

	if err := r.SetAddress(t.Context(), exampleAddress); err != nil {
		t.Fatalf("SetAddress: %v", err)
	}
	snap := store.snapshot()
	if snap.Address != exampleAddress || !bytes.Equal(snap.List, validList(2)) ||
		!snap.Fetched.Equal(testStart) || !snap.Attempted.Equal(testStart) {
		t.Fatalf("stored state = %+v", snap)
	}
	wantDownloaded(t, r.Current(), testStart, 2)

	reopened := h.open(t, store)
	if reopened.Address() != exampleAddress {
		t.Fatalf("reopened address = %q", reopened.Address())
	}
	wantDownloaded(t, reopened.Current(), testStart, 2)
}

func TestSetAddressFailureChangesNothing(t *testing.T) {
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			h := newHarness(t)
			store := &memStore{}
			h.setHandler(respond(validList(1)))
			if err := h.open(t, store).SetAddress(t.Context(), exampleAddress); err != nil {
				t.Fatalf("earlier SetAddress: %v", err)
			}

			ctx := f.apply(t, h)
			r := h.open(t, store)
			err := r.SetAddress(ctx, "https://example.com/new.json")
			wantRelayErr(t, err, f.code)
			if f.is != nil && !errors.Is(err, f.is) {
				t.Fatalf("error %v does not wrap %v", err, f.is)
			}

			if r.Address() != exampleAddress {
				t.Fatalf("address changed to %q", r.Address())
			}
			wantDownloaded(t, r.Current(), testStart, 1)
			snap := store.snapshot()
			if snap.Address != exampleAddress || !bytes.Equal(snap.List, validList(1)) || !snap.Fetched.Equal(testStart) {
				t.Fatalf("stored state changed: %+v", snap)
			}
		})
	}
}

func TestSetAddressToSameAddressCausesNoRequest(t *testing.T) {
	h := newHarness(t)
	r := h.open(t, &memStore{})
	if err := r.SetAddress(t.Context(), exampleAddress); err != nil {
		t.Fatalf("first SetAddress: %v", err)
	}
	wantRequests(t, h, 1)
	if err := r.SetAddress(t.Context(), exampleAddress); err != nil {
		t.Fatalf("second SetAddress: %v", err)
	}
	wantRequests(t, h, 1)
}

func TestSetAddressBackToDefaultAsksForDefaultHost(t *testing.T) {
	h := newHarness(t)
	store := &memStore{}
	r := h.open(t, store)
	h.setHandler(respond(validList(1)))
	if err := r.SetAddress(t.Context(), exampleAddress); err != nil {
		t.Fatalf("SetAddress: %v", err)
	}
	before := store.snapshot()

	// The certificate of the local server does not fit the default host, so the download fails.
	err := r.SetAddress(t.Context(), DefaultRelayListAddress)
	wantRelayErr(t, err, CodeRelayListDownload)
	if got := h.dialedAddresses(); len(got) != 2 || got[1] != defaultHost {
		t.Fatalf("dialed %q, want the default host second", got)
	}
	if r.Address() != exampleAddress {
		t.Fatalf("address changed to %q", r.Address())
	}
	wantDownloaded(t, r.Current(), testStart, 1)
	if after := store.snapshot(); after.Address != before.Address || !bytes.Equal(after.List, before.List) {
		t.Fatal("stored state changed")
	}
}

func TestDefaultTextWhileDefaultIsInUseCausesNoRequest(t *testing.T) {
	h := newHarness(t)
	r := h.open(t, &memStore{})
	if err := r.SetAddress(t.Context(), DefaultRelayListAddress); err != nil {
		t.Fatalf("SetAddress(default): %v", err)
	}
	wantRequests(t, h, 0)
	if len(h.dialedAddresses()) != 0 {
		t.Fatal("the default address was dialed")
	}
	if r.Address() != DefaultRelayListAddress || !r.Current().BuiltIn {
		t.Fatal("the built-in copy is no longer in use")
	}
}

func TestLoadFailureRefusesToOpen(t *testing.T) {
	h := newHarness(t)
	r, err := OpenRelayLists(h.config(&memStore{loadErr: errStoreFailed}))
	if r != nil {
		t.Fatal("OpenRelayLists returned a value after a load failure")
	}
	wantRelayErr(t, err, CodeRelayListStore)
	if !errors.Is(err, errStoreFailed) {
		t.Fatalf("error %v does not wrap the load failure", err)
	}
}

func TestFirstSaveFailureMeansNoRequest(t *testing.T) {
	h := newHarness(t)
	store := &memStore{state: RelayState{Address: exampleAddress}}
	store.failSaveAfter(1)
	r := h.open(t, store)

	ok, err := r.Refresh(t.Context())
	wantRelayErr(t, err, CodeRelayListStore)
	if ok {
		t.Fatal("Refresh = true after a failed save")
	}
	wantRequests(t, h, 0)
	if r.Current().Regions != nil {
		t.Fatal("a list appeared without a download")
	}
}

func TestSecondSaveFailureKeepsEarlierList(t *testing.T) {
	h := newHarness(t)
	store := &memStore{state: RelayState{Address: exampleAddress}}
	r := h.open(t, store)
	if ok, err := r.Refresh(t.Context()); err != nil || !ok {
		t.Fatalf("earlier download: Refresh = %v, %v", ok, err)
	}
	h.clock.Advance(day)
	h.setHandler(respond(validList(2)))

	// The attempt is saved first; the second save, of the new list, fails.
	store.failSaveAfter(2)
	ok, err := r.Refresh(t.Context())
	wantRelayErr(t, err, CodeRelayListStore)
	if ok {
		t.Fatal("Refresh = true after a failed save")
	}
	wantRequests(t, h, 2)
	wantDownloaded(t, r.Current(), testStart, 1)

	snap := store.snapshot()
	if !bytes.Equal(snap.List, validList(1)) || !snap.Fetched.Equal(testStart) ||
		!snap.Attempted.Equal(testStart.Add(day)) {
		t.Fatalf("stored state = %+v", snap)
	}
	// The attempt stays in memory, so the list is not due again at once.
	if ok, err := r.Refresh(t.Context()); err != nil || ok {
		t.Fatalf("Refresh right after: %v, %v; want false, nil", ok, err)
	}
	wantRequests(t, h, 2)
}

func TestFailedSetAddressSaveChangesNothing(t *testing.T) {
	h := newHarness(t)
	store := &memStore{}
	store.failSaveAfter(1)
	r := h.open(t, store)
	err := r.SetAddress(t.Context(), exampleAddress)
	wantRelayErr(t, err, CodeRelayListStore)
	if r.Address() != DefaultRelayListAddress || !r.Current().BuiltIn {
		t.Fatal("the built-in copy changed after a failed save")
	}
	if snap := store.snapshot(); snap.Address != "" || snap.List != nil {
		t.Fatalf("store changed: %+v", snap)
	}
}

func TestDamagedStoredListWithDefaultAddressGivesBuiltInCopy(t *testing.T) {
	h := newHarness(t)
	r := h.open(t, &memStore{state: RelayState{List: []byte("{")}})
	if !r.Current().BuiltIn {
		t.Fatal("a damaged list with the default address did not give the built-in copy")
	}
}

func TestDamagedStoredListWithOtherAddressHasNoRegionsUntilRefresh(t *testing.T) {
	h := newHarness(t)
	store := &memStore{state: RelayState{Address: exampleAddress, List: []byte("{")}}
	r := h.open(t, store)
	if got := r.Current(); len(got.Regions) != 0 || got.BuiltIn {
		t.Fatalf("Current = %d regions, built-in %v; want no regions", len(got.Regions), got.BuiltIn)
	}
	if r.Address() != exampleAddress {
		t.Fatalf("address = %q", r.Address())
	}

	h.setHandler(respond(validList(2)))
	ok, err := r.Refresh(t.Context())
	if err != nil || !ok {
		t.Fatalf("Refresh = %v, %v; want true, nil", ok, err)
	}
	wantDownloaded(t, r.Current(), testStart, 2)
}

func TestConfigurationIsChecked(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name   string
		mutate func(*RelayListsConfig)
	}{
		{"missing store", func(c *RelayListsConfig) { c.Store = nil }},
		{"zero interval", func(c *RelayListsConfig) { c.Settings.ListRefresh = 0 }},
		{"negative interval", func(c *RelayListsConfig) { c.Settings.ListRefresh = -time.Second }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := h.config(&memStore{})
			c.mutate(&cfg)
			r, err := OpenRelayLists(cfg)
			if r != nil {
				t.Fatal("OpenRelayLists returned a value for a wrong configuration")
			}
			wantRelayErr(t, err, CodeRelayListConfig)
		})
	}
}

func TestCurrentDoesNotWaitForDownload(t *testing.T) {
	h := newHarness(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	h.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write(validList(2))
	})
	r := h.open(t, &memStore{state: RelayState{Address: exampleAddress}})

	done := make(chan error, 1)
	go func() {
		_, err := r.Refresh(t.Context())
		done <- err
	}()
	<-entered

	// The download is still blocked here; Current must return anyway.
	if got := r.Current(); len(got.Regions) != 0 {
		t.Fatalf("Current during download has %d regions, want none", len(got.Regions))
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	got := r.Current()
	wantRegionIDs(t, got, 2)
	got.Regions[0].Relays[0].HostName = "changed.example.com"
	got.Regions = nil
	again := r.Current()
	wantRegionIDs(t, again, 2)
	if host := again.Regions[0].Relays[0].HostName; host != "relay2.example.com" {
		t.Fatalf("changing a returned list changed the next one: host %q", host)
	}
}
