package peer

// This file loads, refreshes and changes the relay list of one group (N-28, N-29).
//
// Inputs: from RelayListsConfig, the RelayStore of the group, Settings.ListRefresh, a clock, a dial function and
// the root certificates. From the caller of Refresh and SetAddress, a context and, for SetAddress, the address.
// Outputs: the list in use (Current), its address (Address), and the result or an *Error of each call.
// Calls: the HTTPS server of the list at the address in use, through the dial function; RelayStore.Load and
// RelayStore.Save; BuiltInRelayList and parseRelayList from relaylist.go.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// maxRelayListAddressBytes is the length limit of a list address (N-29).
const maxRelayListAddressBytes = 200

// relayListTimeout ends a download that takes longer (VD-52).
const relayListTimeout = 30 * time.Second

// RelayState is what the store of one group keeps about its relay list.
type RelayState struct {
	Address   string    // empty means the default list
	List      []byte    // raw last valid download, empty when there is none
	Fetched   time.Time // when List was read
	Attempted time.Time // when the last download started
}

// RelayStore is the storage of one group, supplied by the caller. Load returns the zero RelayState and nil when
// nothing was saved. Save replaces the state as a whole.
type RelayStore interface {
	Load() (RelayState, error)
	Save(RelayState) error
}

// RelayListsConfig holds what OpenRelayLists needs.
type RelayListsConfig struct {
	// Store holds the state of one group. It is required.
	Store RelayStore
	// Settings holds ListRefresh, which must be more than 0.
	Settings Settings
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Dial opens every connection of the list. Nil means (&net.Dialer{}).DialContext. The one function for the
	// ordinary network of N-42 is to be passed here (KR-143).
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// RootCAs holds the certificates that are trusted. Nil means those of the system.
	RootCAs *x509.CertPool
}

// RelayLists is the relay list of one group. It is safe for concurrent use.
type RelayLists struct {
	// op holds one token while Refresh or SetAddress runs. It serialises them for their whole duration, and a
	// caller that waits for it can give up when its context is done.
	op      chan struct{}
	stateMu sync.Mutex // guards state and current, only for short reads and writes

	store   RelayStore
	refresh time.Duration
	now     func() time.Time
	client  *http.Client

	state   RelayState
	current RelayList
}

// OpenRelayLists reads the state of a group and opens its relay list. It opens no connection.
func OpenRelayLists(c RelayListsConfig) (*RelayLists, error) {
	if c.Store == nil {
		return nil, &Error{Code: CodeRelayListConfig, Err: errors.New("store is nil")}
	}
	if c.Settings.ListRefresh <= 0 {
		return nil, &Error{Code: CodeRelayListConfig,
			Err: fmt.Errorf("settings.ListRefresh is %v, must be more than 0", c.Settings.ListRefresh)}
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	state, err := c.Store.Load()
	if err != nil {
		return nil, &Error{Code: CodeRelayListStore, Err: err}
	}
	state = cloneState(state)
	if err := checkRelayListAddress(state.Address); err != nil {
		return nil, err
	}

	r := &RelayLists{
		store:   c.Store,
		refresh: c.Settings.ListRefresh,
		now:     now,
		client:  newRelayListClient(dial, c.RootCAs),
		op:      make(chan struct{}, 1),
		state:   state,
	}
	regions, err := parseRelayList(state.List)
	switch {
	case err == nil:
		r.current = RelayList{Regions: regions, Date: state.Fetched}
	case isDefaultRelayListAddress(state.Address):
		builtIn, err := BuiltInRelayList()
		if err != nil {
			return nil, err
		}
		r.current = builtIn
	default:
		// Another address has no built-in copy. The app never switches to another list by itself (N-50).
	}
	return r, nil
}

// Current returns a copy of the list in use. It does not wait for a running download.
func (r *RelayLists) Current() RelayList {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.current.clone()
}

// Address returns the address in use. It is DefaultRelayListAddress when no other address is stored.
func (r *RelayLists) Address() string {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return effectiveRelayListAddress(r.state.Address)
}

// Refresh downloads the list again when the last attempt started ListRefresh or more ago, in either direction of the
// clock. It reports true when a new list was stored. A failed attempt counts towards the interval, and then the list
// in use stays.
func (r *RelayLists) Refresh(ctx context.Context) (bool, error) {
	done, err := r.begin(ctx)
	if err != nil {
		return false, err
	}
	defer done()

	now := r.now()
	r.stateMu.Lock()
	state := cloneState(r.state)
	r.stateMu.Unlock()
	if !relayListDue(now, state.Attempted, r.refresh) {
		return false, nil
	}

	// The attempt is stored before the download, so that a restart does not download again.
	attempt := cloneState(state)
	attempt.Attempted = now
	if err := r.store.Save(attempt); err != nil {
		return false, &Error{Code: CodeRelayListStore, Err: err}
	}
	r.stateMu.Lock()
	r.state.Attempted = now
	r.stateMu.Unlock()

	raw, regions, err := r.fetch(ctx, effectiveRelayListAddress(state.Address))
	if err != nil {
		return false, err
	}
	next := RelayState{Address: state.Address, List: raw, Fetched: now, Attempted: now}
	if err := r.store.Save(cloneState(next)); err != nil {
		return false, &Error{Code: CodeRelayListStore, Err: err}
	}
	r.stateMu.Lock()
	r.state = next
	r.current = RelayList{Regions: regions, Date: now}
	r.stateMu.Unlock()
	return true, nil
}

// SetAddress changes the address of the list of this group. The default address is stored as an empty address.
// The new list is downloaded at once. Nothing changes unless a valid list was read and stored.
func (r *RelayLists) SetAddress(ctx context.Context, address string) error {
	if address == DefaultRelayListAddress {
		address = ""
	}
	if err := checkRelayListAddress(address); err != nil {
		return err
	}

	done, err := r.begin(ctx)
	if err != nil {
		return err
	}
	defer done()

	r.stateMu.Lock()
	sameAddress := effectiveRelayListAddress(r.state.Address) == effectiveRelayListAddress(address)
	hasRegions := len(r.current.Regions) > 0
	r.stateMu.Unlock()
	if sameAddress && hasRegions {
		return nil
	}

	raw, regions, err := r.fetch(ctx, effectiveRelayListAddress(address))
	if err != nil {
		return err
	}
	now := r.now()
	next := RelayState{Address: address, List: raw, Fetched: now, Attempted: now}
	if err := r.store.Save(cloneState(next)); err != nil {
		return &Error{Code: CodeRelayListStore, Err: err}
	}
	r.stateMu.Lock()
	r.state = next
	r.current = RelayList{Regions: regions, Date: now}
	r.stateMu.Unlock()
	return nil
}

// begin waits until no other Refresh or SetAddress runs, and returns the function that lets the next one run. When
// ctx is done first, it returns an *Error that wraps the context error, and nothing has been changed.
func (r *RelayLists) begin(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, &Error{Code: CodeRelayListDownload, Err: err}
	}
	select {
	case r.op <- struct{}{}:
		return func() { <-r.op }, nil
	case <-ctx.Done():
		return nil, &Error{Code: CodeRelayListDownload, Err: ctx.Err()}
	}
}

// fetch downloads the list at address and checks it. It returns the raw bytes and the regions. Every failure is an
// *Error. The address does not appear in any error text.
func (r *RelayLists) fetch(ctx context.Context, address string) ([]byte, []RelayRegion, error) {
	ctx, cancel := context.WithTimeout(ctx, relayListTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, nil, &Error{Code: CodeRelayListDownload, Err: urlCause(err)}
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, nil, &Error{Code: CodeRelayListDownload, Err: urlCause(err)}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, &Error{Code: CodeRelayListStatus, Err: fmt.Errorf("status %d", resp.StatusCode)}
	}
	// One byte more than the limit is read, so that a larger list is seen and refused by parseRelayList.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxRelayListBytes+1))
	if err != nil {
		return nil, nil, &Error{Code: CodeRelayListDownload, Err: err}
	}
	regions, err := parseRelayList(raw)
	if err != nil {
		return nil, nil, err
	}
	return raw, regions, nil
}

// newRelayListClient returns the client of the list. Its connections use dial and the given certificates only.
func newRelayListClient(dial func(ctx context.Context, network, address string) (net.Conn, error),
	roots *x509.CertPool) *http.Client {
	transport := &http.Transport{
		DialContext: dial,
		// Proxy stays nil: a proxy is not an allowed destination of N-42.
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: transport,
		// A redirect is not followed. It arrives as a status other than 200 and is refused.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// checkRelayListAddress accepts an empty address and an https address of at most 200 bytes with a host name, and
// without user information or fragment. Its error text never contains the address.
func checkRelayListAddress(address string) error {
	if address == "" {
		return nil
	}
	if len(address) > maxRelayListAddressBytes {
		return &Error{Code: CodeRelayListAddress, Err: fmt.Errorf("longer than %d bytes", maxRelayListAddressBytes)}
	}
	if !strings.HasPrefix(address, "https://") {
		return &Error{Code: CodeRelayListAddress, Err: errors.New("not an https address")}
	}
	if strings.Contains(address, "#") {
		return &Error{Code: CodeRelayListAddress, Err: errors.New("has a fragment")}
	}
	u, err := url.Parse(address)
	if err != nil {
		return &Error{Code: CodeRelayListAddress, Err: errors.New("cannot be parsed")}
	}
	if u.Hostname() == "" {
		return &Error{Code: CodeRelayListAddress, Err: errors.New("has no host name")}
	}
	if u.User != nil {
		return &Error{Code: CodeRelayListAddress, Err: errors.New("has user information")}
	}
	return nil
}

// urlCause returns the cause of a request error. url.Error repeats the address, so it is left out.
func urlCause(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}

// relayListDue reports whether the last attempt is every or more away from now, in either direction.
func relayListDue(now, attempted time.Time, every time.Duration) bool {
	return now.Sub(attempted).Abs() >= every
}

// isDefaultRelayListAddress reports whether a stored address means the default list.
func isDefaultRelayListAddress(address string) bool {
	return address == "" || address == DefaultRelayListAddress
}

// effectiveRelayListAddress returns the address in use for a stored address.
func effectiveRelayListAddress(address string) string {
	if address == "" {
		return DefaultRelayListAddress
	}
	return address
}

// cloneState copies the slice of a state, so that a store and the memory share no bytes.
func cloneState(s RelayState) RelayState {
	s.List = slices.Clone(s.List)
	return s
}
