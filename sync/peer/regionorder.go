package peer

// Inputs: the session part of a group (32 bytes), the relay regions of the signed
// member list, the regions of a relay list, and the relays of a list region.
// Outputs: the rank of a region, the order of N-30 with its first three regions,
// the meeting region of two devices (N-32), and the NetRelayRegion values that the
// node uses. Errors carry codes of error.go and never hold the session part.
// Calls: encoding/binary, bytes, net/netip, slices, and deriveSecret of derive.go.
// Nothing here reads the store, the network or a log.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// labelRegionRank is the label of the rank of a relay region (N-30, vector region-rank).
const labelRegionRank = "region-rank"

// regionRank returns the 32-byte rank of a relay region under a session part (N-30).
// Region 0 has no rank and gives CodeInvalidArgument.
func regionRank(session []byte, region uint16) ([]byte, error) {
	if region == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("region 0 has no rank")}
	}
	return deriveSecret(session, labelRegionRank, binary.BigEndian.AppendUint16(nil, region))
}

// regionOrder returns the order of relay regions of a device (N-30). First come the
// regions of group that are in list, in the order of group; the group contributes at
// most its first recordRegions regions. Then come the other regions of list, in
// ascending order of their rank. A region that is listed twice counts once. Region 0
// in group or list, and a repeated region in group, give CodeInvalidArgument.
func regionOrder(session []byte, group, list []uint16) ([]uint16, error) {
	if err := checkOrderRegions("group", group); err != nil {
		return nil, err
	}
	if slices.Contains(list, 0) {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("list holds region 0")}
	}
	head := group
	if len(head) > recordRegions {
		head = head[:recordRegions]
	}
	order := make([]uint16, 0, len(list))
	for _, g := range head {
		if slices.Contains(list, g) {
			order = append(order, g)
		}
	}
	type ranked struct {
		region uint16
		rank   []byte
	}
	var rest []ranked
	seen := make(map[uint16]bool, len(list))
	for _, r := range list {
		if slices.Contains(head, r) || seen[r] {
			continue
		}
		seen[r] = true
		rank, err := regionRank(session, r)
		if err != nil {
			return nil, err
		}
		rest = append(rest, ranked{region: r, rank: rank})
	}
	slices.SortFunc(rest, func(a, b ranked) int {
		if c := bytes.Compare(a.rank, b.rank); c != 0 {
			return c
		}
		return int(a.region) - int(b.region)
	})
	for _, r := range rest {
		order = append(order, r.region)
	}
	return order, nil
}

// checkOrderRegions refuses region 0 and a region that is given twice. The text names the list.
func checkOrderRegions(name string, regions []uint16) error {
	for i, r := range regions {
		if r == 0 {
			return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("%s holds region 0", name)}
		}
		if slices.Contains(regions[:i], r) {
			return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("%s holds region %d twice", name, r)}
		}
	}
	return nil
}

// regionSlots returns the first recordRegions regions of an order, as a copy (N-30, step 3).
func regionSlots(order []uint16) []uint16 {
	return slices.Clone(order[:min(recordRegions, len(order))])
}

// meetingRegion returns the first region of own that is also in other (N-32). It
// reports false when the two records share no region.
func meetingRegion(own, other []uint16) (uint16, bool) {
	for _, r := range own {
		if slices.Contains(other, r) {
			return r, true
		}
	}
	return 0, false
}

// netRegions converts the regions of a relay list to the form of the node. A relay that is
// STUN only is left out, and a region without a relay left is dropped. An address text that
// is empty, "none" or not an address of its family gives the zero value.
func netRegions(list []RelayRegion) []NetRelayRegion {
	var out []NetRelayRegion
	for _, reg := range list {
		var relays []NetRelay
		for _, r := range reg.Relays {
			if r.STUNOnly {
				continue
			}
			relays = append(relays, NetRelay{
				Host:     r.HostName,
				IPv4:     parseFamilyAddr(r.IPv4, true),
				IPv6:     parseFamilyAddr(r.IPv6, false),
				DERPPort: r.DERPPort,
				STUNPort: r.STUNPort,
				CertName: r.CertName,
			})
		}
		if len(relays) == 0 {
			continue
		}
		out = append(out, NetRelayRegion{ID: reg.ID, Code: reg.Code, Relays: relays})
	}
	return out
}

// parseFamilyAddr reads an address of the IPv4 family (v4 true) or the IPv6 family. The zero
// value is returned for any other text.
func parseFamilyAddr(text string, v4 bool) netip.Addr {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}
	}
	if v4 && !addr.Is4() || !v4 && !addr.Is6() {
		return netip.Addr{}
	}
	return addr
}
