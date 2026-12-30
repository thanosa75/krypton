package peer

// Inputs: the Group and its store, the SignedObject values that the caller passes to
// Apply (bases, additions, device updates and device records, as another device sends
// them; the exchange itself is KR-032), and the stored items base and changes. Outputs:
// the refusals of Apply as Refusal values, the errors of Apply and of the decoder with
// codes of error.go, and the MemberList of Members as a copy. Calls: parseObject and
// listState.merge (decode.go, memberlist.go), replaceItems (store.go), the Group fields
// of group.go, and bytes, encoding/binary, fmt and sync. Nothing here writes to a log,
// and the stored changes hold public data only.
//
// Obligations of Apply and Members, each pinned by a test in grouplist_test.go (named in the test text):
//   L-1  Every object is parsed before anything is compared or written; a parse error is returned at once.
//   L-2  A call that merge refuses as a whole returns its error and changes neither the list in memory
//        nor the store (M-8).
//   L-3  A base with another group key number or key check gives KEYS_MISSING (G-23) and changes nothing.
//   L-4  A call that changes neither the base nor the kept changes writes nothing. It returns the
//        refusals, and the state in memory takes the new refusal codes only.
//   L-5  Otherwise the base and the changes are written in one Replace (S-9). The list in memory is
//        replaced only after that Replace succeeded. A store that reports a failure after it wrote
//        may hold the new items while the list in memory is old; a later LoadGroup takes what is stored.
//   L-6  Members returns a deep copy of the list in force, and nil for a nil or zero Group.
//   L-7  Apply and Members are safe for concurrent use: they hold the mutex of groupList.
//   L-8  decodeChanges refuses a stored changes item before it reserves memory for it, never panics,
//        and accepts exactly the bytes that encodeChanges writes.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
)

// changesFormat is the format byte of the stored item changes. It belongs to this device only.
const changesFormat = 1

// changeHeadLength is the kind (1 byte) and the length (4 bytes) in front of each stored change.
const changeHeadLength = 5

// maxStoredChanges is the largest stored changes item: the format byte, then for each of at
// most maxDevices+2*maxKeptAside additions, maxDevices+maxKeptAside updates and maxDevices+maxKeptAside
// records its head and its largest signed size (the bounds of M-9 and of section 21).
const maxStoredChanges = 1 +
	(maxDevices+2*maxKeptAside)*(changeHeadLength+maxAdditionSigned) +
	(maxDevices+maxKeptAside)*(changeHeadLength+maxUpdateSigned) +
	(maxDevices+maxKeptAside)*(changeHeadLength+maxRecordSigned)

// errNewBaseKeys is the cause of KEYS_MISSING: a base with another key number or key check cannot be opened yet.
var errNewBaseKeys = errors.New("base has another group key number or key check; its keys are not delivered yet")

// SignedObject is one signed object of the member list as another device sends it. For a
// device record, Bytes is the record followed by its signature.
type SignedObject struct {
	Kind  ObjectKind
	Bytes []byte
}

// groupList holds the member list of a Group: the state in force. It is a pointer in
// Group, because a Group is copied by value and a mutex must not be copied.
type groupList struct {
	mu    sync.Mutex
	state *listState
}

// Members returns a deep copy of the member list in force, or nil while the group has no
// base, and nil for a nil or zero Group (L-6). The caller may change the copy.
func (g *Group) Members() *MemberList {
	if g == nil || g.list == nil {
		return nil
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	return g.list.state.list.clone()
}

// Apply takes the signed objects of another device into the member list of the group (L-1 to L-5).
// It returns the refusals of the objects that have one, and an error when the call is refused as a
// whole. An error means that the list in memory and the store are unchanged (L-2). The call writes
// the base and the changes only when one of them differs from the held ones (L-4, L-5).
func (g *Group) Apply(ctx context.Context, objects []SignedObject) ([]Refusal, error) {
	if err := g.usable(); err != nil {
		return nil, err
	}
	parsed := make([]*signedObject, 0, len(objects))
	for _, o := range objects {
		so, err := parseObject(o.Kind, o.Bytes)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, so)
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	return g.applyLocked(ctx, parsed, nil)
}

// applyLocked is the merge and the store write of Apply, with the mutex of the list held. When
// must is not nil, the call is refused as a whole, with the code of its refusal, unless must is
// the base in force after the merge (N-29 of SetRelayRegions).
func (g *Group) applyLocked(ctx context.Context, parsed []*signedObject, must *signedObject) ([]Refusal, error) {
	cur := g.list.state
	next, refusals, err := cur.merge(parsed)
	if err != nil {
		return nil, err
	}
	if must != nil && (next.base == nil || next.base.digest != must.digest) {
		return nil, refusedBase(refusals, must)
	}
	if next.base == nil {
		return nil, mismatchError(baseName, errBaseNotInForce)
	}
	if cur.base != nil {
		curHead, nextHead := cur.base.base.head, next.base.base.head
		if nextHead.keyNumber != curHead.keyNumber || !bytes.Equal(nextHead.keyCheck, curHead.keyCheck) {
			return nil, &Error{Code: KeysMissing, Err: errNewBaseKeys}
		}
	}
	if sameState(cur, next) {
		g.list.state = next
		return refusals, nil
	}
	changes, err := encodeChanges(next.changes)
	if err != nil {
		return nil, err
	}

	items := []Item{
		{Name: baseName, Availability: Public, value: bytes.Clone(next.base.raw)},
		{Name: changesName, Availability: Public, value: changes},
	}
	if err := replaceItems(ctx, g.store, items); err != nil {
		return nil, err
	}
	g.list.state = next
	return refusals, nil
}

// refusedBase returns the error for a base that the merge did not put in force: the code of its refusal.
func refusedBase(refusals []Refusal, base *signedObject) error {
	for _, r := range refusals {
		if r.Digest == base.digest && r.Kind == base.kind {
			return &Error{Code: r.Code, Err: fmt.Errorf("the new base is refused: %s", r.Code)}
		}
	}
	return mismatchError(baseName, errBaseNotInForce)
}

// sameState reports whether two states hold the same base and the same kept changes, by their bytes.
func sameState(a, b *listState) bool {
	sameBase := (a.base == nil && b.base == nil) || (a.base != nil && b.base != nil && bytes.Equal(a.base.raw, b.base.raw))
	if !sameBase || len(a.changes) != len(b.changes) {
		return false
	}
	for i := range a.changes {
		if a.changes[i].kind != b.changes[i].kind || !bytes.Equal(a.changes[i].raw, b.changes[i].raw) {
			return false
		}
	}
	return true
}

// encodeChanges returns the stored item changes: the format byte, then for each object its
// kind (1 byte), its length (4 bytes, big-endian) and its bytes, in the order given. A change
// too long for its 4-byte length gives CodeInvalidArgument; merge never keeps one that long.
func encodeChanges(changes []*signedObject) ([]byte, error) {
	out := []byte{changesFormat}
	for _, o := range changes {
		n := len(o.raw)
		if uint64(n) > math.MaxUint32 {
			return nil, invalid("a change has %d bytes", n)
		}
		out = append(out, byte(o.kind))
		out = binary.BigEndian.AppendUint32(out, uint32(n))
		out = append(out, o.raw...)
	}
	return out, nil
}

// decodeChanges reads the stored item changes (L-8). A wrong format byte gives UNKNOWN_FORMAT.
// A cut head or a length beyond the remaining bytes gives MALFORMED_OBJECT, and so does a kind that
// is not an addition, an update or a record. Each object is then parsed by parseObject. The lengths
// are checked before use, and the result grows only as objects are read.
func decodeChanges(b []byte) ([]*signedObject, error) {
	if len(b) == 0 {
		return nil, malformed("changes are empty")
	}
	if b[0] != changesFormat {
		return nil, &Error{Code: UnknownFormat, Err: fmt.Errorf("changes have format %d, want %d", b[0], changesFormat)}
	}
	var out []*signedObject
	rest := b[1:]
	for len(rest) > 0 {
		if len(rest) < changeHeadLength {
			return nil, malformed("a change head is cut: %d bytes remain", len(rest))
		}
		kind := ObjectKind(rest[0])
		switch kind {
		case ObjectAddition, ObjectUpdate, ObjectDeviceRecord:
		default:
			return nil, malformed("changes hold kind %d, which is not stored", rest[0])
		}
		n := uint64(binary.BigEndian.Uint32(rest[1:changeHeadLength]))
		rest = rest[changeHeadLength:]
		if n > uint64(len(rest)) {
			return nil, malformed("a change has %d bytes, %d remain", n, len(rest))
		}
		o, err := parseObject(kind, rest[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, o)
		rest = rest[n:]
	}
	return out, nil
}
