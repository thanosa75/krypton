package peer

import (
	"cmp"
	_ "embed" // for the built-in copy of the relay list
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
)

// DefaultRelayListAddress is the default relay list, Tailscale's list of VD-25 (N-28).
const DefaultRelayListAddress = "https://controlplane.tailscale.com/derpmap/default"

// MaxRelayListBytes is the size limit of a downloaded list, 1 MiB (N-28).
const MaxRelayListBytes = 1 << 20

// builtInRelayListDate is the UTC day on which relaylist_default.json was downloaded, as YYYY-MM-DD.
// To renew the built-in copy, download the file again and change this date in the same commit.
const builtInRelayListDate = "2026-12-29"

// builtInRelayListJSON is Tailscale's default list, copied byte for byte from DefaultRelayListAddress.
//
//go:embed relaylist_default.json
var builtInRelayListJSON []byte

// Error codes of the relay list. Callers find them with errors.As and decide by Code.
const (
	CodeRelayListConfig   Code = "RELAY_LIST_CONFIG"    // the caller's configuration is incomplete or wrong
	CodeRelayListAddress  Code = "RELAY_LIST_ADDRESS"   // the list address is not an allowed https address
	CodeRelayListDownload Code = "RELAY_LIST_DOWNLOAD"  // the list could not be fetched or read
	CodeRelayListStatus   Code = "RELAY_LIST_STATUS"    // the server answered with a status other than 200
	CodeRelayListInvalid  Code = "RELAY_LIST_INVALID"   // the list is not valid JSON of the expected form
	CodeRelayListEmpty    Code = "RELAY_LIST_EMPTY"     // the list has no region that can carry traffic
	CodeRelayListTooLarge Code = "RELAY_LIST_TOO_LARGE" // the list is larger than MaxRelayListBytes
	CodeRelayListStore    Code = "RELAY_LIST_STORE"     // the caller's store failed to load or save
)

// RelayList is the list of relay regions in use, with the day it was read.
type RelayList struct {
	Regions []RelayRegion // ascending by ID
	Date    time.Time     // day of the built-in copy (UTC midnight), or the time of the download
	BuiltIn bool          // true when the list is the built-in copy
}

// RelayRegion is one region of the relay list.
type RelayRegion struct {
	ID     uint16
	Code   string
	Name   string
	Relays []Relay
}

// Relay is one relay server of a region.
//
// The JSON field InsecureForTests is not read on purpose: it would switch the check of certificates off.
type Relay struct {
	Name      string
	HostName  string
	CertName  string
	IPv4      string
	IPv6      string
	DERPPort  int
	STUNPort  int
	STUNOnly  bool
	CanPort80 bool
}

// BuiltInRelayList returns the built-in copy of the default relay list. It reads no network.
func BuiltInRelayList() (RelayList, error) {
	regions, err := parseRelayList(builtInRelayListJSON)
	if err != nil {
		return RelayList{}, err
	}
	date, err := time.Parse(time.DateOnly, builtInRelayListDate)
	if err != nil {
		return RelayList{}, &Error{Code: CodeRelayListInvalid, Err: fmt.Errorf("built-in date: %w", err)}
	}
	return RelayList{Regions: regions, Date: date, BuiltIn: true}, nil
}

// The types below read Tailscale's JSON format. Their field names are the JSON names.
// Regions are values, not pointers, so that a null region reads as RegionID 0 and is refused.
type relayListDoc struct {
	Regions map[string]relayRegionDoc
}

type relayRegionDoc struct {
	RegionID   int
	RegionCode string
	RegionName string
	Nodes      []relayNodeDoc
}

type relayNodeDoc struct {
	Name      string
	HostName  string
	CertName  string
	IPv4      string
	IPv6      string
	DERPPort  int
	STUNPort  int
	STUNOnly  bool
	CanPort80 bool
}

// parseRelayList checks a list and returns its regions in ascending order of ID. Every failure is an *Error.
// A region without a relay that is not STUN only is left out. Unknown JSON fields are ignored.
func parseRelayList(raw []byte) ([]RelayRegion, error) {
	if len(raw) > MaxRelayListBytes {
		return nil, &Error{Code: CodeRelayListTooLarge, Err: fmt.Errorf("%d bytes, limit %d", len(raw), MaxRelayListBytes)}
	}
	var doc relayListDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, &Error{Code: CodeRelayListInvalid, Err: err}
	}
	if len(doc.Regions) == 0 {
		return nil, &Error{Code: CodeRelayListEmpty}
	}

	keys := make([]string, 0, len(doc.Regions))
	for key := range doc.Regions {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	var regions []RelayRegion
	for _, key := range keys {
		in := doc.Regions[key]
		id := in.RegionID
		if id < 1 || id > math.MaxUint16 {
			return nil, &Error{Code: CodeRelayListInvalid, Err: fmt.Errorf("region %q: RegionID %d is not in 1 to 65535", key, id)}
		}
		if key != strconv.Itoa(id) {
			return nil, &Error{Code: CodeRelayListInvalid, Err: fmt.Errorf("region key %q differs from RegionID %d", key, id)}
		}
		region := RelayRegion{ID: uint16(id), Code: in.RegionCode, Name: in.RegionName}
		usable := false
		for _, n := range in.Nodes {
			if n.HostName == "" {
				return nil, &Error{Code: CodeRelayListInvalid, Err: fmt.Errorf("region %d: a relay has no HostName", id)}
			}
			if !n.STUNOnly {
				usable = true
			}
			region.Relays = append(region.Relays, Relay(n))
		}
		if usable {
			regions = append(regions, region)
		}
	}
	if len(regions) == 0 {
		return nil, &Error{Code: CodeRelayListEmpty}
	}
	slices.SortFunc(regions, func(a, b RelayRegion) int { return cmp.Compare(a.ID, b.ID) })
	return regions, nil
}

// clone returns a copy of the list that shares no slice with l, so that a caller cannot change shared state.
func (l RelayList) clone() RelayList {
	out := l
	out.Regions = slices.Clone(l.Regions)
	for i := range out.Regions {
		out.Regions[i].Relays = slices.Clone(out.Regions[i].Relays)
	}
	return out
}
