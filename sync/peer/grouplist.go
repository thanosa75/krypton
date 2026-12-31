package peer

// Inputs: the Group and its store, the SignedObject values that the caller passes to
// Apply (bases, additions, device updates, confirmations, removal notices and device
// records, as another device sends them; the exchange itself is KR-032), and the stored items base and changes. Outputs:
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
//   L-9  applyAndConfirm takes the objects and makes this device's confirmation of the base in force
//        in one write (L-5). It reuses a held confirmation of the same base, so a repeat writes nothing.
//        With KEYS_MISSING it confirms the base that is still in force and returns the error with the confirmation.
//   L-10 listState.digest gives the list digest of the state in force (G-48); it covers the link, the base,
//        additions, updates, confirmations and removal notices, and not the device records.
//   L-11 Apply and applyAndConfirm refuse a link with CodeInvalidArgument, after the parse, and change nothing.
//        The links and the waiting objects of a listState are memory only: they are not written by commit,
//        are not in digest(), and are lost when the Group is loaded again.
//   L-12 After a commit that writes a new base and changes, each registered watcher is called once with the
//        new state before commit returns, under g.list.mu. A commit that writes nothing and a failed commit
//        call none. A watcher must not block and must not take g.list.mu or watchMu; it starts any network work in its own goroutine.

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
// most maxDevices+2*maxKeptAside additions, maxDevices+maxKeptAside updates, maxDevices+maxKeptAside
// confirmations, maxRemoved+maxKeptAside removal notices and maxDevices+maxKeptAside records its head
// and its largest signed size (the bounds of M-9, M-22 and of section 21).
const maxStoredChanges = 1 +
	(maxDevices+2*maxKeptAside)*(changeHeadLength+maxAdditionSigned) +
	(maxDevices+maxKeptAside)*(changeHeadLength+maxUpdateSigned) +
	(maxDevices+maxKeptAside)*(changeHeadLength+signedConfirmationLength) +
	(maxRemoved+maxKeptAside)*(changeHeadLength+signedRemovalLength) +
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
	// watchMu guards watchers. The lock order is mu, then watchMu (L-12). The map is nil
	// until the first watcher is added.
	watchMu  sync.Mutex
	watchers map[*Session]func(*listState)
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
	parsed, err := parseAll(objects)
	if err != nil {
		return nil, err
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	next, refusals, err := g.mergeLocked(parsed)
	if err != nil {
		return nil, err
	}
	if err := g.commit(ctx, cur, next); err != nil {
		return nil, err
	}
	return refusals, nil
}

// applyAndConfirm takes the objects into the member list as Apply does, and then makes this
// device's confirmation of the base in force (G-16). Both are written in one call of
// replaceItems (L-9). It returns the signed confirmation, the member list after the call (the
// zero MemberList while the group has no base), the refusals, and an error. With KEYS_MISSING
// nothing of the objects is taken: the confirmation names the base that is still in force, and
// the error is returned together with it. An error other than that leaves the list and the store unchanged.
func (g *Group) applyAndConfirm(ctx context.Context, objects []SignedObject) (signed []byte, list MemberList, refused []Refusal, err error) {
	if err := g.usable(); err != nil {
		return nil, MemberList{}, nil, err
	}
	if g.identity == nil {
		return nil, MemberList{}, nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	parsed, err := parseAll(objects)
	if err != nil {
		return nil, MemberList{}, nil, err
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	next, refusals, err := g.mergeLocked(parsed)
	var keysErr error
	switch {
	case err == nil:
	case codeOf(err) == KeysMissing:
		keysErr = err
		next, refusals = cur, nil
	default:
		return nil, MemberList{}, nil, err
	}
	if next.base == nil {
		return nil, MemberList{}, nil, mismatchError(baseName, errBaseNotInForce)
	}

	signed, err = g.ownConfirmation(ctx, next)
	if err != nil {
		return nil, MemberList{}, nil, err
	}
	own, err := parseObject(ObjectConfirmation, signed)
	if err != nil {
		return nil, MemberList{}, nil, err
	}
	withConfirmation, more, err := next.merge([]*signedObject{own})
	if err != nil {
		return nil, MemberList{}, nil, err
	}
	if err := g.commit(ctx, cur, withConfirmation); err != nil {
		return nil, MemberList{}, nil, err
	}
	return signed, memberListOf(withConfirmation), append(refusals, more...), keysErr
}

// parseAll parses each object of a call (L-1). The first parse error is returned at once. A link is
// refused with CodeInvalidArgument (L-11): links are not applied to a group yet, because storing and sending a
// chain is not built (KR-039, KR-040, KR-042); only merge takes links.
func parseAll(objects []SignedObject) ([]*signedObject, error) {
	parsed := make([]*signedObject, 0, len(objects))
	for _, o := range objects {
		so, err := parseObject(o.Kind, o.Bytes)
		if err != nil {
			return nil, err
		}
		if so.kind == ObjectLink {
			return nil, invalid("a link is not applied with the member list objects")
		}
		parsed = append(parsed, so)
	}
	return parsed, nil
}

// mergeLocked merges the parsed objects into the state in force and checks that a new base
// has the keys that the group holds (L-3). The caller holds g.list.mu. The state in force is not changed.
func (g *Group) mergeLocked(parsed []*signedObject) (*listState, []Refusal, error) {
	cur := g.list.state
	next, refusals, err := cur.merge(parsed)
	if err != nil {
		return nil, nil, err
	}
	if next.base == nil {
		return nil, nil, mismatchError(baseName, errBaseNotInForce)
	}
	if cur.base != nil {
		curHead, nextHead := cur.base.base.head, next.base.base.head
		if nextHead.keyNumber != curHead.keyNumber || !bytes.Equal(nextHead.keyCheck, curHead.keyCheck) {
			return nil, nil, &Error{Code: KeysMissing, Err: errNewBaseKeys}
		}
	}
	return next, refusals, nil
}

// commit makes next the state in force, and writes the base and the changes first when they
// differ from cur (L-4, L-5). The extra public items, if any, are written in the same call of
// replaceItems, so that a join writes the key messages with the base (J-6). The caller holds
// g.list.mu. A failed write leaves the state in force unchanged.
func (g *Group) commit(ctx context.Context, cur, next *listState, extra ...Item) error {
	if sameState(cur, next) && len(extra) == 0 {
		g.list.state = next
		return nil
	}
	changes, err := encodeChanges(next.changes)
	if err != nil {
		return err
	}
	items := []Item{
		{Name: baseName, Availability: Public, value: bytes.Clone(next.base.raw)},
		{Name: changesName, Availability: Public, value: changes},
	}
	items = append(items, extra...)
	if err := replaceItems(ctx, g.store, items); err != nil {
		return err
	}
	g.list.state = next
	g.notifyWatchers(next)
	return nil
}

// notifyWatchers calls each watcher once with the state that was written (L-12). The caller
// holds g.list.mu, so the watchers see the same state that the list in memory now holds.
func (g *Group) notifyWatchers(next *listState) {
	g.list.watchMu.Lock()
	defer g.list.watchMu.Unlock()
	for _, f := range g.list.watchers {
		f(next)
	}
}

// ownConfirmation returns the signed confirmation of this device for the base in force of s.
// A confirmation of the same base that s holds is returned as it is, so that a repeat of the
// call gives the same bytes. Otherwise a new one is signed with the transport key (section 3.5).
// The caller holds g.list.mu.
func (g *Group) ownConfirmation(ctx context.Context, s *listState) ([]byte, error) {
	own := g.identity.DeviceID()
	head := s.base.base.head
	c := confirmationBody{
		group:       s.group,
		device:      own,
		link:        s.linkDigest,
		baseVersion: head.version,
		baseDigest:  s.base.digest,
		keyNumber:   head.keyNumber,
	}
	for _, o := range s.changes {
		k := o.confirmation
		if o.kind == ObjectConfirmation && k.device == own && k.link == c.link && k.baseVersion == c.baseVersion &&
			k.baseDigest == c.baseDigest && k.keyNumber == c.keyNumber {
			return bytes.Clone(o.raw), nil
		}
	}
	key, err := g.identity.signingKey(ctx, KeyTransport)
	if err != nil {
		return nil, err
	}
	return signObject(key, labelSignConfirmation, encodeConfirmation(c))
}

// memberListOf returns a copy of the member list of s, or the zero MemberList while s has no base.
func memberListOf(s *listState) MemberList {
	if s.list == nil {
		return MemberList{}
	}
	return *s.list.clone()
}

// listCopy is the part of the list in force that LIST_STATE names (G-48), as a copy.
type listCopy struct {
	linkDigest  [identifierLength]byte
	baseVersion uint64
	baseDigest  [identifierLength]byte
	keyNumber   uint32
	digest      [identifierLength]byte
}

// digest returns the list digest of s (G-48): the digests of the current link, of the base,
// and of the additions, updates, confirmations and removal notices kept, in listDigest's order.
func (s *listState) digest() [identifierLength]byte {
	ds := [][identifierLength]byte{s.linkDigest}
	if s.base != nil {
		ds = append(ds, s.base.digest)
	}
	for _, o := range s.changes {
		switch o.kind {
		case ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice:
			ds = append(ds, o.digest)
		}
	}
	return listDigest(ds)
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
// is not an addition, an update, a confirmation, a removal notice or a record. Each object is then parsed by parseObject.
// The lengths are checked before use, and the result grows only as objects are read.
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
		case ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice, ObjectDeviceRecord:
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
