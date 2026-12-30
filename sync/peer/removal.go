package peer

// Inputs: the Group with its identity and its member list in force, the group signing seed in the
// store (OnlyOpen), the device or person to remove, the last record number of each removed device,
// and for checkRemoval the payload of a REMOVAL_NOTICE frame as another device sends it. Outputs:
// nil or an error with a code of error.go; the new base and one removal notice per removed device,
// written in one Replace; the identifiers that have not confirmed a removal; the payload that a
// removed device is sent (removalOf); and the refusal of a payload (checkRemoval). Calls:
// readItem and nameOf (store.go, identity.go), publicHalf and Identity.DeviceID (identity.go),
// parseObject (decode.go), baseBody.encode, signObject, encodeRemoval, labelSignBase and
// labelSignRemoval (object.go), mergeLocked and commit (grouplist.go), and bytes, crypto/mldsa,
// fmt, maps, math, slices. Nothing here writes to a log.
//
// Obligations, each pinned by a test in removal_test.go (named in the test text):
//   R-1  Only the admin of the link removes. Another device gets NOT_ADMIN, and nothing changes.
//   R-2  The admin does not remove its own device or its own person. The refusal is
//        ADMIN_CANNOT_REMOVE_ITSELF, and its text names a handover and a recovery.
//   R-3  A device that the list does not hold, a device already removed, and a person that the
//        list does not hold give INVALID_ARGUMENT, and nothing changes.
//   R-4  RemovePerson takes exactly one last record number for each device of the person. A
//        missing device and an extra device give INVALID_ARGUMENT.
//   R-5  The new base has the version of the base in force plus one, and the same group, link,
//        key number, key check, group name, relay regions, relay list address and cut-offs. Its
//        devices and people are those of the list in force without the removed ones. Its removed
//        list keeps the earlier entries and adds the new ones, in ascending order of identifier.
//        A removed person leaves the people and the vault access of the base.
//   R-6  Each removed device gets one removal notice, signed by the group signing key. It names
//        the new base version, the link and the last record number of the device.
//   R-7  The base and the notices go through mergeLocked and are written by commit (L-5). A
//        locked store, a refused base or notice, and a failed write leave the list in memory and
//        the store unchanged.
//   R-8  The group signing seed in the store must give the public key of the link. Otherwise the
//        removal fails before anything is written, with KEY_MISMATCH.
//   R-9  RemovalUnconfirmed gives, in ascending order, the devices of the list other than this
//        device whose confirmed base version is below the version of the removal notice. A device
//        that is not removed gives INVALID_ARGUMENT.
//   R-10 removalOf gives the payload of a REMOVAL_NOTICE frame (G-19): the signed notice, the count
//        byte 1 and the signed create link. It gives nil while no notice is held. For a device that is
//        not removed it gives removed false.
//   R-11 checkRemoval accepts a payload only in the layout of R-10, with 0 to 7 signed links. It
//        refuses a payload of another length or count, and an attached link that does not parse,
//        with MALFORMED_MESSAGE. It refuses a notice of another group with WRONG_GROUP and a
//        notice that names another link with STALE_LINK; only the link digest of the notice is
//        compared with the link in force, the attached links are not. The notice and the attached
//        links must carry the group signature, else BAD_SIGNATURE. A notice that names another
//        device than this one gives MALFORMED_MESSAGE.
//   R-12 A nil or zero Group, or one without identity or list, gives INVALID_ARGUMENT in every call.
//   R-13 Without a base the removal gives KEY_MISMATCH (the error of the other calls), and more than
//        256 removed entries or a base version of the maximum value give INVALID_ARGUMENT. Both are
//        checked before the group signing seed is read.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
)

// maxRemovalLinks is the largest number of signed links that a REMOVAL_NOTICE payload carries (G-19).
const maxRemovalLinks = 7

// Causes of the refusals of a removal, which name the rule that is broken.
var (
	errRemoveSelf      = errors.New("the admin cannot remove its own device or its own person: make a handover to another device, or a recovery, first")
	errNoRemovalNotice = errors.New("the list did not take the removal notice of a device")
	errBaseRefused     = errors.New("the list did not take the new base of the removal")
)

// ready returns an error unless g was made by CreateGroup or LoadGroup and holds its identity and its list.
// A nil or zero Group, or one without identity or list, gives INVALID_ARGUMENT and no panic (R-12).
func (g *Group) ready() error {
	if err := g.usable(); err != nil {
		return err
	}
	if g.identity == nil || g.list == nil {
		return &Error{Code: CodeInvalidArgument, Err: errGroupNotCreated}
	}
	return nil
}

// malformedMessage returns the MALFORMED_MESSAGE error of a REMOVAL_NOTICE payload (R-11). Its text names the
// rule, and it never carries the content of the payload.
func malformedMessage(format string, args ...any) error {
	return &Error{Code: CodeMalformedMessage, Err: fmt.Errorf(format, args...)}
}

// target is a device that a removal takes off the list, with the last record number that it cuts off.
type target struct {
	device     Device
	lastRecord uint64
}

// RemoveDevice removes a device from the group (R-1 to R-3, R-6, R-7). The device must be listed and must not be
// this device. lastRecord is the number of the last record of the device, which its notice carries.
func (g *Group) RemoveDevice(ctx context.Context, id DeviceID, lastRecord uint64) error {
	if err := g.ready(); err != nil {
		return err
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if err := g.checkAdmin(cur); err != nil {
		return err
	}
	d, err := g.listedDevice(cur, id)
	if err != nil {
		return err
	}
	return g.removeLocked(ctx, cur, []target{{device: d, lastRecord: lastRecord}}, nil)
}

// RemovePerson removes a person of the group and each device of the person (R-1 to R-7). lastRecords holds
// the last record number of every device of the person, and of no other device (R-4). The person must
// not be the person of this device.
func (g *Group) RemovePerson(ctx context.Context, person PersonID, lastRecords map[DeviceID]uint64) error {
	if err := g.ready(); err != nil {
		return err
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if err := g.checkAdmin(cur); err != nil {
		return err
	}
	own := g.identity.DeviceID()
	var ownPerson PersonID
	for _, d := range cur.list.Devices {
		if d.ID == own {
			ownPerson = d.Person
		}
	}
	if person == ownPerson {
		return &Error{Code: CodeRemoveSelf, Err: errRemoveSelf}
	}
	if !slices.ContainsFunc(cur.list.People, func(p Person) bool { return p.ID == person }) {
		return invalid("person %s is not in the list", person)
	}
	var targets []target
	for _, d := range cur.list.Devices {
		if d.Person != person {
			continue
		}
		last, ok := lastRecords[d.ID]
		if !ok {
			return invalid("no last record is given for device %s of the person", d.ID)
		}
		targets = append(targets, target{device: d, lastRecord: last})
	}
	ids := slices.SortedFunc(maps.Keys(lastRecords), func(a, b DeviceID) int { return bytes.Compare(a[:], b[:]) })
	for _, id := range ids {
		if !slices.ContainsFunc(targets, func(t target) bool { return t.device.ID == id }) {
			return invalid("device %s is not a device of the person", id)
		}
	}
	return g.removeLocked(ctx, cur, targets, &person)
}

// checkAdmin returns an error unless the state has a base and this device is its admin (R-1).
func (g *Group) checkAdmin(cur *listState) error {
	if cur == nil || cur.base == nil || cur.list == nil {
		return mismatchError(baseName, errBaseNotInForce)
	}
	if g.identity.DeviceID() != cur.link.admin {
		return &Error{Code: NotAdmin, Err: errNotAdmin}
	}
	return nil
}

// listedDevice returns the device of the list with the identifier (R-2, R-3). The caller holds g.list.mu.
func (g *Group) listedDevice(cur *listState, id DeviceID) (Device, error) {
	if id == g.identity.DeviceID() {
		return Device{}, &Error{Code: CodeRemoveSelf, Err: errRemoveSelf}
	}
	for _, d := range cur.list.Devices {
		if d.ID == id {
			return d, nil
		}
	}
	return Device{}, invalid("device %s is not in the list", id)
}

// removeLocked writes the removal of the targets: a new base without them, and one notice for each (R-5 to R-7).
// person, when set, is the person whose entries leave the base too. The caller holds g.list.mu.
func (g *Group) removeLocked(ctx context.Context, cur *listState, targets []target, person *PersonID) error {
	old := cur.base.base
	if old.head.version == math.MaxUint64 {
		return invalid("base version %d cannot be raised", old.head.version)
	}
	if len(old.removed)+len(targets) > maxRemoved {
		return invalid("%d removed devices, the limit is %d", len(old.removed)+len(targets), maxRemoved)
	}
	key, err := g.groupSigningKey(ctx, cur)
	if err != nil {
		return err
	}
	body, err := nextBase(cur, targets, person).encode()
	if err != nil {
		return err
	}
	signedBase, err := signObject(key, labelSignBase, body)
	if err != nil {
		return err
	}
	baseObj, err := parseObject(ObjectBase, signedBase)
	if err != nil {
		return err
	}
	objects := []*signedObject{baseObj}
	version := old.head.version + 1
	for _, t := range targets {
		n := removalBody{group: cur.group, link: cur.linkDigest, baseVersion: version, device: t.device.ID, lastRecord: t.lastRecord}
		signed, err := signObject(key, labelSignRemoval, encodeRemoval(n))
		if err != nil {
			return err
		}
		o, err := parseObject(ObjectRemovalNotice, signed)
		if err != nil {
			return err
		}
		objects = append(objects, o)
	}
	next, _, err := g.mergeLocked(objects)
	if err != nil {
		return err
	}
	if !bytes.Equal(next.base.raw, signedBase) {
		return &Error{Code: CodeInvalidArgument, Err: errBaseRefused}
	}
	for _, t := range targets {
		if !holdsNotice(next, t.device.ID, version) {
			return &Error{Code: CodeInvalidArgument, Err: errNoRemovalNotice}
		}
	}
	return g.commit(ctx, cur, next)
}

// groupSigningKey reads the group signing seed and returns its private key (R-8). A locked store gives CodeLocked.
func (g *Group) groupSigningKey(ctx context.Context, cur *listState) (*mldsa.PrivateKey, error) {
	name := nameOf(KeyGroupSigning, false, 0)
	seed, err := readItem(ctx, g.store, name, seedLength)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	public, err := publicHalf(KeyGroupSigning, seed)
	if err != nil {
		return nil, mismatchError(name, err)
	}
	if !bytes.Equal(public, cur.link.groupSigning) {
		return nil, mismatchError(name, errGroupSigningKey)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("group signing key: %w", err)}
	}
	return key, nil
}

// nextBase returns the body of the base that follows the base in force, without the targets and, when
// person is set, without that person (R-5). Every slice of the result is a copy.
func nextBase(cur *listState, targets []target, person *PersonID) baseBody {
	old := cur.base.base
	b := baseBody{
		head: baseHead{
			group:     cur.group,
			link:      cur.linkDigest,
			version:   old.head.version + 1,
			keyNumber: old.head.keyNumber,
			keyCheck:  cloneBytes(old.head.keyCheck),
		},
		groupName:        old.groupName,
		relayRegions:     cloneRegions(old.relayRegions),
		relayListAddress: old.relayListAddress,
	}
	gone := func(id DeviceID) bool {
		return slices.ContainsFunc(targets, func(t target) bool { return t.device.ID == id })
	}
	for _, p := range old.people {
		if person != nil && bytes.Equal(p.id, person[:]) {
			continue
		}
		b.people = append(b.people, personEntry{id: cloneBytes(p.id), name: p.name})
	}
	for _, d := range cur.list.Devices {
		if gone(d.ID) {
			continue
		}
		b.devices = append(b.devices, deviceEntry{
			id:            d.ID,
			person:        cloneBytes(d.Person[:]),
			name:          d.Name,
			transport:     cloneBytes(d.TransportKey),
			recordSigning: cloneBytes(d.RecordSigningKey),
			receiving1:    cloneBytes(d.ReceivingKey1),
			receiving2:    cloneBytes(d.ReceivingKey2),
		})
	}
	for _, v := range old.vaults {
		sv := sharedVault{id: cloneBytes(v.id), keyNumber: v.keyNumber, keyPending: v.keyPending}
		for _, a := range v.access {
			if person != nil && bytes.Equal(a.person, person[:]) {
				continue
			}
			sv.access = append(sv.access, vaultAccess{person: cloneBytes(a.person), role: a.role})
		}
		b.vaults = append(b.vaults, sv)
	}
	b.removed = make([]removedDevice, 0, len(old.removed)+len(targets))
	for _, r := range old.removed {
		b.removed = append(b.removed, removedDevice{id: r.id, person: cloneBytes(r.person), recordSigning: cloneBytes(r.recordSigning), lastRecord: r.lastRecord})
	}
	for _, t := range targets {
		b.removed = append(b.removed, removedDevice{
			id:            t.device.ID,
			person:        cloneBytes(t.device.Person[:]),
			recordSigning: cloneBytes(t.device.RecordSigningKey),
			lastRecord:    t.lastRecord,
		})
	}
	slices.SortFunc(b.removed, func(x, y removedDevice) int { return bytes.Compare(x.id[:], y.id[:]) })
	for _, c := range old.cutoffs {
		b.cutoffs = append(b.cutoffs, vaultCutoff{vault: cloneBytes(c.vault), device: c.device, lastRecord: c.lastRecord, resume: c.resume})
	}
	return b
}

// holdsNotice reports whether the state holds the removal notice of the device for the base version.
func holdsNotice(s *listState, id DeviceID, version uint64) bool {
	for _, o := range s.changes {
		if o.kind == ObjectRemovalNotice && o.removal.device == id && o.removal.baseVersion == version {
			return true
		}
	}
	return false
}

// RemovalUnconfirmed returns, in ascending order, the devices of the list other than this device that have
// not confirmed the removal of the device (R-9). The base version of the notice of the device is the threshold.
// It gives nil when all have confirmed. A device that is not removed gives INVALID_ARGUMENT.
func (g *Group) RemovalUnconfirmed(id DeviceID) ([]DeviceID, error) {
	if err := g.ready(); err != nil {
		return nil, err
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if cur == nil || cur.base == nil || cur.list == nil {
		return nil, mismatchError(baseName, errBaseNotInForce)
	}
	if !isRemoved(cur.base.base.removed, id) {
		return nil, invalid("device %s is not removed", id)
	}
	threshold := cur.base.base.head.version
	for _, o := range cur.changes {
		if o.kind == ObjectRemovalNotice && o.removal.device == id {
			threshold = o.removal.baseVersion
		}
	}
	var own DeviceID
	if g.identity != nil {
		own = g.identity.DeviceID()
	}
	var out []DeviceID
	for _, d := range cur.list.Devices {
		if d.ID != own && d.ConfirmedVersion < threshold {
			out = append(out, d.ID)
		}
	}
	return out, nil
}

// removalOf returns the payload of a REMOVAL_NOTICE frame for a removed device (R-10): the signed notice held for it,
// the count byte 1 and the signed create link. The payload is nil while no notice is held. removed is false for a
// device that is not removed.
func (g *Group) removalOf(id DeviceID) (payload []byte, removed bool) {
	if g == nil || g.list == nil {
		return nil, false
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if cur == nil || cur.base == nil || !isRemoved(cur.base.base.removed, id) {
		return nil, false
	}
	for _, o := range cur.changes {
		if o.kind == ObjectRemovalNotice && o.removal.device == id {
			return slices.Concat(o.raw, []byte{1}, g.signedLink), true
		}
	}
	return nil, true
}

// checkRemoval checks a payload of a REMOVAL_NOTICE frame that another device sent to this device (R-11). It
// returns nil when the payload is a notice of this group, for the link in force and signed by the group key,
// and it names this device. Otherwise it returns an error with the code of the refusal.
func (g *Group) checkRemoval(payload []byte) error {
	if err := g.ready(); err != nil {
		return err
	}
	if len(payload) < signedRemovalLength+1 {
		return malformedMessage("removal payload has %d bytes, want at least %d", len(payload), signedRemovalLength+1)
	}
	count := int(payload[signedRemovalLength])
	if count > maxRemovalLinks {
		return malformedMessage("removal payload has %d links, the limit is %d", count, maxRemovalLinks)
	}
	if want := signedRemovalLength + 1 + count*linkSignedLength; len(payload) != want {
		return malformedMessage("removal payload has %d bytes, want %d for %d links", len(payload), want, count)
	}
	notice, err := parseObject(ObjectRemovalNotice, payload[:signedRemovalLength])
	if err != nil {
		return malformedMessage("%w", err)
	}
	links := make([]*signedObject, 0, count)
	for i := range count {
		off := signedRemovalLength + 1 + i*linkSignedLength
		l, err := parseObject(ObjectLink, payload[off:off+linkSignedLength])
		if err != nil {
			return malformedMessage("%w", err)
		}
		links = append(links, l)
	}

	g.list.mu.Lock()
	cur := g.list.state
	g.list.mu.Unlock()
	if cur == nil || cur.base == nil {
		return mismatchError(baseName, errBaseNotInForce)
	}
	if notice.removal.group != [identifierLength]byte(g.id) {
		return &Error{Code: WrongGroup, Err: errors.New("removal notice names another group")}
	}
	if notice.removal.link != cur.linkDigest {
		return &Error{Code: StaleLink, Err: errors.New("removal notice names another link")}
	}
	if err := notice.verify(cur.link.groupSigning); err != nil {
		return err
	}
	for _, l := range links {
		if err := l.verify(cur.link.groupSigning); err != nil {
			return err
		}
	}
	if notice.removal.device != g.identity.DeviceID() {
		return malformedMessage("removal notice names another device")
	}
	return nil
}
