package peer

// Inputs: the vectors region-rank, relay-order and replacement-order of
// doc/vectors/network.json, and the worked examples of Table 8 of
// PEER_NETWORK_SPEC.md. Outputs: test failures. Calls: encoding/binary, encoding/hex,
// encoding/json and os, which read the vector file; nothing else is contacted.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"testing"
)

// regionVectorInputs returns the named inputs and the output of a vector of network.json.
func regionVectorInputs(t *testing.T, name string) (map[string][]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../doc/vectors/network.json")
	if err != nil {
		t.Fatal(err)
	}
	var file netVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		if v.Name != name {
			continue
		}
		inputs := make(map[string][]byte, len(v.Inputs))
		for _, in := range v.Inputs {
			b, err := hex.DecodeString(in.Hex)
			if err != nil {
				t.Fatal(err)
			}
			inputs[in.Name] = b
		}
		out, err := hex.DecodeString(v.Output)
		if err != nil {
			t.Fatal(err)
		}
		return inputs, out
	}
	t.Fatalf("vector %q not found", name)
	return nil, nil
}

// regionsFromBytes reads a list of 2-byte big-endian regions.
func regionsFromBytes(t *testing.T, b []byte) []uint16 {
	t.Helper()
	if len(b)%2 != 0 {
		t.Fatalf("%d bytes is not a list of regions", len(b))
	}
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

// testSession is the session part of the vectors.
func testSession(t *testing.T) []byte {
	t.Helper()
	inputs, _ := regionVectorInputs(t, "region-rank")
	return inputs["session_part"]
}

func TestRegionRankVector(t *testing.T) {
	inputs, want := regionVectorInputs(t, "region-rank")
	region := binary.BigEndian.Uint16(inputs["region"])
	got, err := regionRank(inputs["session_part"], region)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("rank of region %d = %x, want %x", region, got, want)
	}
}

func TestRegionRankRefusesRegionZeroAndBadSession(t *testing.T) {
	session := testSession(t)
	if _, err := regionRank(session, 0); codeOf(err) != CodeInvalidArgument {
		t.Errorf("region 0: error %v, want %s", err, CodeInvalidArgument)
	}
	if _, err := regionRank(session[:31], 4); codeOf(err) != CodeInvalidArgument {
		t.Errorf("short session: error %v, want %s", err, CodeInvalidArgument)
	}
}

func TestRelayOrderVector(t *testing.T) {
	inputs, want := regionVectorInputs(t, "relay-order")
	got, err := regionOrder(inputs["session_part"], regionsFromBytes(t, inputs["group_regions"]), regionsFromBytes(t, inputs["list_regions"]))
	if err != nil {
		t.Fatal(err)
	}
	if wantRegions := regionsFromBytes(t, want); !reflect.DeepEqual(got, wantRegions) {
		t.Fatalf("order = %v, want %v", got, wantRegions)
	}
}

func TestReplacementOrderVector(t *testing.T) {
	inputs, want := regionVectorInputs(t, "replacement-order")
	list := regionsFromBytes(t, inputs["list_regions"])
	got, err := regionOrder(inputs["session_part"], nil, list)
	if err != nil {
		t.Fatal(err)
	}
	if wantRegions := regionsFromBytes(t, want); !reflect.DeepEqual(got, wantRegions) {
		t.Fatalf("replacement order = %v, want %v", got, wantRegions)
	}
}

// TestTable8Example1 checks example 1 of Table 8: device A and device B meet in region 4.
func TestTable8Example1(t *testing.T) {
	session := testSession(t)
	list := []uint16{1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25}
	group := []uint16{10, 4, 25}

	orderA, err := regionOrder(session, group, list)
	if err != nil {
		t.Fatal(err)
	}
	wantA := []uint16{10, 4, 25, 21, 18, 15, 7, 2, 5, 12, 1}
	if !reflect.DeepEqual(orderA, wantA) {
		t.Fatalf("order of A = %v, want %v", orderA, wantA)
	}
	if got := regionSlots(orderA); !reflect.DeepEqual(got, []uint16{10, 4, 25}) {
		t.Fatalf("first three of A = %v, want 10, 4, 25", got)
	}

	listB := []uint16{1, 2, 4, 5, 7, 12, 15, 18, 21, 25}
	orderB, err := regionOrder(session, group, listB)
	if err != nil {
		t.Fatal(err)
	}
	wantB := []uint16{4, 25, 21, 18, 15, 7, 2, 5, 12, 1}
	if !reflect.DeepEqual(orderB, wantB) {
		t.Fatalf("order of B = %v, want %v", orderB, wantB)
	}
	slotsB := regionSlots(orderB)
	if !reflect.DeepEqual(slotsB, []uint16{4, 25, 21}) {
		t.Fatalf("first three of B = %v, want 4, 25, 21", slotsB)
	}

	// The records of the devices hold the regions of the group.
	for name, pair := range map[string][2][]uint16{
		"A from B": {group, slotsB},
		"B from A": {slotsB, group},
	} {
		if got, ok := meetingRegion(pair[0], pair[1]); !ok || got != 4 {
			t.Errorf("%s: meeting region %d, %v; want 4, true", name, got, ok)
		}
	}
}

// TestTable8Example3 checks that devices whose group regions are all gone use the same replacement.
func TestReplacementRegions(t *testing.T) {
	session := testSession(t)
	group := []uint16{10, 4, 21}
	list := []uint16{1, 2, 5, 7, 12, 15, 18, 25}
	reversed := []uint16{25, 18, 15, 12, 7, 5, 2, 1}

	want := []uint16{18, 25, 15}
	for name, l := range map[string][]uint16{"list": list, "reversed list": reversed} {
		order, err := regionOrder(session, group, l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := regionSlots(order); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: first three = %v, want %v", name, got, want)
		}
		if len(order) != len(list) {
			t.Errorf("%s: order has %d regions, want %d", name, len(order), len(list))
		}
	}
}

func TestRegionOrderSkipsMissingGroupRegion(t *testing.T) {
	session := testSession(t)
	// Region 4 has left the list; 10 and 25 keep their places in the group's order.
	list := []uint16{1, 2, 5, 7, 10, 12, 15, 18, 21, 25}
	order, err := regionOrder(session, []uint16{10, 4, 25}, list)
	if err != nil {
		t.Fatal(err)
	}
	if got := regionSlots(order); got[0] != 10 || got[1] != 25 {
		t.Fatalf("first two = %v, want 10 and 25 first", got)
	}
	if slices.Contains(order, 4) {
		t.Fatalf("order %v holds region 4, which the list lacks", order)
	}
}

func TestRegionOrderListDuplicatesCountOnce(t *testing.T) {
	session := testSession(t)
	order, err := regionOrder(session, []uint16{4}, []uint16{4, 25, 25, 4})
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{4, 25}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

func TestRegionOrderRefuses(t *testing.T) {
	session := testSession(t)
	tests := []struct {
		name  string
		group []uint16
		list  []uint16
	}{
		{"region 0 in the group", []uint16{0}, []uint16{1}},
		{"region 0 in the list", nil, []uint16{1, 0}},
		{"group repeats a region", []uint16{4, 4}, []uint16{4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := regionOrder(session, tt.group, tt.list); codeOf(err) != CodeInvalidArgument {
				t.Fatalf("error %v, want %s", err, CodeInvalidArgument)
			}
		})
	}
	if _, err := regionOrder(session[:5], nil, []uint16{1}); err == nil {
		t.Fatal("a short session part gave no error")
	}
}

func TestRegionOrderGroupKeepsItsOrder(t *testing.T) {
	session := testSession(t)
	order, err := regionOrder(session, []uint16{25, 4, 10}, []uint16{4, 10, 25})
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{25, 4, 10}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %v, want the order of the group %v", order, want)
	}
}

func TestRegionSlotsIsACopy(t *testing.T) {
	order := []uint16{10, 4, 25, 21}
	slots := regionSlots(order)
	if !reflect.DeepEqual(slots, []uint16{10, 4, 25}) {
		t.Fatalf("slots = %v", slots)
	}
	slots[0] = 99
	if order[0] != 10 {
		t.Fatal("a change of the slots changed the order")
	}
	if got := regionSlots([]uint16{7}); !reflect.DeepEqual(got, []uint16{7}) {
		t.Fatalf("one region gives %v", got)
	}
}

func TestMeetingRegion(t *testing.T) {
	if got, ok := meetingRegion([]uint16{1, 2}, []uint16{3, 4}); ok || got != 0 {
		t.Errorf("no shared region: %d, %v; want 0, false", got, ok)
	}
	if got, ok := meetingRegion([]uint16{9, 2, 1}, []uint16{1, 2}); !ok || got != 2 {
		t.Errorf("first shared region of own: %d, %v; want 2, true", got, ok)
	}
}

func TestNetRegions(t *testing.T) {
	list := []RelayRegion{
		{ID: 1, Code: "a", Name: "A", Relays: []Relay{
			{Name: "stun", HostName: "stun.example", STUNOnly: true, DERPPort: 443},
			{Name: "one", HostName: "one.example", IPv4: "192.0.2.1", IPv6: "2001:db8::1", DERPPort: 8443, STUNPort: 3480, CertName: "one.example"},
		}},
		{ID: 2, Code: "b", Name: "B", Relays: []Relay{
			{Name: "stun only", HostName: "x.example", STUNOnly: true},
		}},
		{ID: 3, Code: "c", Name: "C", Relays: []Relay{
			{Name: "none", HostName: "c.example", IPv4: "none", IPv6: "not an address"},
			{Name: "v6 in v4", HostName: "d.example", IPv4: "2001:db8::2"},
		}},
	}
	got := netRegions(list)
	if len(got) != 2 {
		t.Fatalf("got %d regions, want 2 (region 2 has no relay left)", len(got))
	}
	first := got[0]
	if first.ID != 1 || first.Code != "a" || len(first.Relays) != 1 {
		t.Fatalf("first region = %+v", first)
	}
	want := NetRelay{
		Host:     "one.example",
		IPv4:     netip.MustParseAddr("192.0.2.1"),
		IPv6:     netip.MustParseAddr("2001:db8::1"),
		DERPPort: 8443,
		STUNPort: 3480,
		CertName: "one.example",
	}
	if !reflect.DeepEqual(first.Relays[0], want) {
		t.Fatalf("relay = %+v, want %+v", first.Relays[0], want)
	}
	third := got[1]
	if third.ID != 3 || len(third.Relays) != 2 {
		t.Fatalf("third region = %+v", third)
	}
	if third.Relays[0].IPv4.IsValid() || third.Relays[0].IPv6.IsValid() {
		t.Errorf("text that is not an address gave an address: %+v", third.Relays[0])
	}
	if third.Relays[1].IPv4.IsValid() {
		t.Errorf("IPv6 text in the IPv4 field gave an address: %v", third.Relays[1].IPv4)
	}
}

func TestNetRegionsEmpty(t *testing.T) {
	if got := netRegions(nil); len(got) != 0 {
		t.Fatalf("netRegions(nil) = %v", got)
	}
}
