package peer

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// checkRelayCode checks that err is an *Error with the given code, or that err is nil when code is empty.
func checkRelayCode(t *testing.T, err error, code Code) {
	t.Helper()
	if code == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	var pe *Error
	if !errors.As(err, &pe) {
		t.Fatalf("error = %v, want *Error with code %s", err, code)
	}
	if pe.Code != code {
		t.Fatalf("Code = %s, want %s (error: %v)", pe.Code, code, err)
	}
}

func TestBuiltInRelayList(t *testing.T) {
	list, err := BuiltInRelayList()
	if err != nil {
		t.Fatalf("BuiltInRelayList: %v", err)
	}
	if !list.BuiltIn {
		t.Error("BuiltIn = false, want true")
	}
	if len(list.Regions) == 0 {
		t.Fatal("built-in copy has no regions")
	}
	for i, r := range list.Regions {
		if i > 0 && r.ID <= list.Regions[i-1].ID {
			t.Errorf("region IDs not ascending at index %d: %d after %d", i, r.ID, list.Regions[i-1].ID)
		}
		usable := false
		for _, relay := range r.Relays {
			if !relay.STUNOnly {
				usable = true
			}
		}
		if !usable {
			t.Errorf("region %d has no relay that is not STUN only", r.ID)
		}
	}
	want, err := time.Parse(time.DateOnly, builtInRelayListDate)
	if err != nil {
		t.Fatalf("builtInRelayListDate: %v", err)
	}
	if list.Date.IsZero() || !list.Date.Equal(want) {
		t.Errorf("Date = %v, want %v", list.Date, want)
	}
	if len(builtInRelayListJSON) > MaxRelayListBytes {
		t.Errorf("built-in file has %d bytes, limit %d", len(builtInRelayListJSON), MaxRelayListBytes)
	}
}

// TestRelayLimitMatchesSpecification compares the address and the size limit with N-28 and N-29.
func TestRelayLimitMatchesSpecification(t *testing.T) {
	raw, err := os.ReadFile("../../doc/PEER_NETWORK_SPEC.md")
	if err != nil {
		t.Fatalf("read specification: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, DefaultRelayListAddress) {
		t.Errorf("specification does not contain %q", DefaultRelayListAddress)
	}
	var n28 string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "**N-28**") {
			n28 = line
			break
		}
	}
	if n28 == "" {
		t.Fatal("no paragraph N-28 in the specification")
	}
	if !strings.Contains(n28, "1,048,576 bytes") {
		t.Errorf("N-28 does not state 1,048,576 bytes")
	}
	if MaxRelayListBytes != 1048576 {
		t.Errorf("MaxRelayListBytes = %d, want 1,048,576 as in N-28", MaxRelayListBytes)
	}
}

func TestParseRelayList(t *testing.T) {
	const node = `{"Name":"n","HostName":"%s.example.com","DERPPort":443,"STUNPort":3478}`
	const stunOnly = `{"Name":"s","HostName":"stun.example.com","STUNOnly":true,"STUNPort":3478}`
	goodRegion := func(id int) string {
		n := strconv.Itoa(id)
		return `"` + n + `":{"RegionID":` + n + `,"RegionCode":"r` + n + `","RegionName":"Region","Nodes":[` +
			strings.Replace(node, "%s", "h"+n, 1) + `]}`
	}
	padded := func(size int) string {
		base := `{"Regions":{` + goodRegion(1) + `}}`
		return base + strings.Repeat(" ", size-len(base))
	}

	tests := []struct {
		name    string
		raw     string
		code    Code
		wantIDs []uint16
	}{
		{
			name:    "valid two regions out of order",
			raw:     `{"Regions":{"7":{"RegionID":7,"RegionCode":"b","RegionName":"B","Nodes":[{"Name":"b1","HostName":"b.example.com","DERPPort":443}]},"2":{"RegionID":2,"RegionCode":"a","RegionName":"A","Nodes":[{"Name":"a1","HostName":"a.example.com","STUNPort":3478}]}}}`,
			wantIDs: []uint16{2, 7},
		},
		{
			name:    "unknown fields are ignored",
			raw:     `{"Extra":1,"Regions":{"1":{"RegionID":1,"RegionCode":"a","Latitude":1.5,"Nodes":[{"Name":"a1","HostName":"a.example.com","Unknown":true,"InsecureForTests":true}]}}}`,
			wantIDs: []uint16{1},
		},
		{name: "broken JSON", raw: `{"Regions":`, code: CodeRelayListInvalid},
		{name: "trailing data", raw: `{"Regions":{` + goodRegion(1) + `}} {}`, code: CodeRelayListInvalid},
		{name: "null", raw: `null`, code: CodeRelayListEmpty},
		{name: "empty object", raw: `{}`, code: CodeRelayListEmpty},
		{name: "empty regions", raw: `{"Regions":{}}`, code: CodeRelayListEmpty},
		{name: "null region", raw: `{"Regions":{"1":null}}`, code: CodeRelayListInvalid},
		{name: "region 0", raw: `{"Regions":{"0":{"RegionID":0,"Nodes":[{"HostName":"h.example.com"}]}}}`, code: CodeRelayListInvalid},
		{name: "region 65536", raw: `{"Regions":{"65536":{"RegionID":65536,"Nodes":[{"HostName":"h.example.com"}]}}}`, code: CodeRelayListInvalid},
		{
			name:    "region 65535 is accepted",
			raw:     `{"Regions":{"65535":{"RegionID":65535,"Nodes":[{"HostName":"h.example.com"}]}}}`,
			wantIDs: []uint16{65535},
		},
		{
			name: "key differs from RegionID",
			raw:  `{"Regions":{"2":{"RegionID":1,"Nodes":[{"HostName":"h.example.com"}]}}}`,
			code: CodeRelayListInvalid,
		},
		{
			name: "relay without HostName",
			raw:  `{"Regions":{"1":{"RegionID":1,"Nodes":[{"Name":"x"}]}}}`,
			code: CodeRelayListInvalid,
		},
		{
			name:    "region with only STUN-only relays is left out beside a good one",
			raw:     `{"Regions":{"1":{"RegionID":1,"Nodes":[` + stunOnly + `]},"2":{"RegionID":2,"Nodes":[{"HostName":"h.example.com"}]}}}`,
			wantIDs: []uint16{2},
		},
		{
			name: "only STUN-only regions gives empty",
			raw:  `{"Regions":{"1":{"RegionID":1,"Nodes":[` + stunOnly + `]}}}`,
			code: CodeRelayListEmpty,
		},
		{
			name:    "exactly the limit is accepted",
			raw:     padded(MaxRelayListBytes),
			wantIDs: []uint16{1},
		},
		{
			name: "limit plus one is refused",
			raw:  padded(MaxRelayListBytes + 1),
			code: CodeRelayListTooLarge,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			regions, err := parseRelayList([]byte(tt.raw))
			checkRelayCode(t, err, tt.code)
			if tt.code != "" {
				return
			}
			var ids []uint16
			for _, r := range regions {
				ids = append(ids, r.ID)
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("region IDs = %v, want %v", ids, tt.wantIDs)
			}
		})
	}
}

func TestCloneDoesNotShareSlices(t *testing.T) {
	original := RelayList{Regions: []RelayRegion{{ID: 1, Relays: []Relay{{Name: "a", HostName: "a.example.com"}}}}}
	c := original.clone()
	if &c.Regions[0] == &original.Regions[0] {
		t.Fatal("clone shares the Regions array")
	}
	if &c.Regions[0].Relays[0] == &original.Regions[0].Relays[0] {
		t.Fatal("clone shares a Relays array")
	}
	c.Regions[0].ID = 9
	c.Regions[0].Relays[0].Name = "changed"
	if original.Regions[0].ID != 1 || original.Regions[0].Relays[0].Name != "a" {
		t.Errorf("change of the clone reached the original: %+v", original)
	}
}
