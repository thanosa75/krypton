package peer

// Inputs: the group identifier and the digest of the link of the group, the parsed
// link (groupLink, from parseLink), the state held from earlier calls, and the signed
// objects that arrived in this call: bases, additions, device updates, confirmations,
// removal notices and device records (signedObject, from parseObject). Outputs: a new listState, the refusals of
// the objects that have one, as Refusal values in ascending (kind, digest) order, and
// an error when the call is refused as a whole; an error means that nothing was
// applied. The member list is a MemberList of deep copies. Calls: signedObject.verify
// and the decoded bodies of decode.go, tunnelAddress, the codes of error.go and
// codeOf of identity.go; crypto/sha256, bytes, cmp, encoding/hex, net/netip and slices.
// Nothing here writes to a log or to stdout, and nothing here holds a secret.
//
// Obligations, each pinned by a test in memberlist_test.go (named in the test text):
//   M-1  A base is in force only if it names the group and the last link and is
//        signed with the group signing key of the link (WrongGroup, StaleLink, BadSignature).
//   M-2  The admin is listed in the base, no device is listed and removed, and every
//        key number is within the ceiling and not below the lowest allowed (AdminMissing,
//        DeviceRemoved, LimitExceeded, KeyNumberTooLow).
//   M-3  The highest version of the passing bases wins, and at one version the lower
//        digest wins; each loser is refused (OlderVersion, SameVersionLost).
//   M-4  An addition is judged in ascending digest order against the base in force, in the
//        order of section 5 of PEER_GROUPS_SPEC.md (removed, signer removed, unknown signer,
//        signature, person).
//   M-5  The first addition for a device identifier takes it; another with other content is
//        AdditionConflict; one with the same content has no effect; at most 64 devices (LimitExceeded).
//   M-6  An update names a device of the list and is signed with its transport key; per device
//        the highest counter wins, then the lower digest; losers are OldCounter.
//   M-7  A record names a device of the list and is signed with its transport key; per device
//        and key number the highest sequence wins, then the lower digest; losers are OldCounter;
//        a winner whose key number is not the key number of the base is WrongKeyNumber.
//   M-8  A bad signature on a new object is an error that leaves the state unchanged, unless a
//        copy with the same digest is kept; on a held object it is a refusal.
//   M-9  Objects without effect are kept aside, at most maxKeptAside lowest by digest per class.
//   M-10 The result depends on the set of objects, not on their order or on the number of calls.
//   M-11 merge never changes its receiver.
//   M-12 A link is not merged: CodeInvalidArgument.
//   M-13 The member list holds every field of section 7; the relay data and network key of a
//        device come from its record of the current key number, or else from its update (N-17),
//        and its tunnel address comes from tunnelAddress; the list is nil while no base is held.
//   M-14 Per device of the list, under the current link, the highest base version of its
//        confirmations wins, then the lower digest; the losers are OlderVersion or SameVersionLost.
//        A confirmation of another link is StaleLink, one of a removed device is DeviceRemoved,
//        one of a device not in the list is kept aside as UnknownSigner, and a bad signature is
//        BadSignature. The winner's base version is Device.ConfirmedVersion, 0 when there is none.
//        A confirmation never changes the base or the chain.
//   M-15 A removal notice is signed with the group signing key of its link and names a device
//        that the base in force removes; one of another link is StaleLink, a bad signature is
//        BadSignature, and one that names a device the base does not remove is kept aside without
//        a code. Per removed device the highest base version wins, then the lower digest; the losers
//        are OlderVersion or SameVersionLost. A notice is kept in the changes and never changes the list.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
)

// maxKeptAside is the number of objects without effect that are kept per class (M-9).
const maxKeptAside = 256

// PersonID is the identifier of a person (section 3.2).
type PersonID [personLength]byte

// String returns the identifier in lowercase hex.
func (p PersonID) String() string { return hex.EncodeToString(p[:]) }

// VaultID is the identifier of a shared vault (section 3.3).
type VaultID [vaultLength]byte

// String returns the identifier in lowercase hex.
func (v VaultID) String() string { return hex.EncodeToString(v[:]) }

// MemberList is the member list of a group as the base in force and the changes that
// apply to it give it (section 7).
type MemberList struct {
	Group                GroupID
	Version              uint64
	KeyNumber            uint32
	RecoveryNumber       uint32
	GroupName            string
	Admin                DeviceID
	GroupSigningKey      []byte
	RecoverySigningKey   []byte
	RecoveryReceivingKey []byte
	RelayRegions         []uint16
	RelayListAddress     string
	People               []Person
	Devices              []Device
	Vaults               []Vault
}

// Person is a person of the group and the name the group gives to it.
type Person struct {
	ID   PersonID
	Name string
}

// Device is a device of the group (section 3.2), with the network data that its record
// or its update gives (N-17).
type Device struct {
	ID               DeviceID
	Person           PersonID
	Name             string
	TransportKey     []byte
	RecordSigningKey []byte
	ReceivingKey1    []byte
	ReceivingKey2    []byte
	NetworkKey       []byte
	TunnelAddress    netip.Addr
	RelayRegions     []uint16
	Addresses        []netip.AddrPort
	// ConfirmedVersion is the base version of the winning confirmation of the device under
	// the current link (M-14), or 0 when the device has not confirmed.
	ConfirmedVersion uint64
}

// Vault is a shared vault of the group and the people that may use it (section 3.3).
type Vault struct {
	ID         VaultID
	KeyNumber  uint32
	KeyPending bool
	Access     []Access
}

// Access is the role of one person in one vault.
type Access struct {
	Person PersonID
	Role   Role
}

// Refusal is an object that the list does not take, with the code that refuses it (section 14).
type Refusal struct {
	Code   Code
	Kind   ObjectKind
	Digest [identifierLength]byte
}

// listState is the state of the member list of a group. Every call of merge builds a new state from it.
type listState struct {
	group, linkDigest [identifierLength]byte
	link              groupLink
	base              *signedObject
	changes           []*signedObject
	codes             map[*signedObject]Code
	list              *MemberList
}

// newListState returns the state of a group that holds no base yet.
func newListState(group, linkDigest [identifierLength]byte, link groupLink) *listState {
	return &listState{group: group, linkDigest: linkDigest, link: link, codes: map[*signedObject]Code{}}
}

// mergeRun holds the working data of one call of merge. The state it was made from is only read.
type mergeRun struct {
	s        *listState
	held     map[*signedObject]bool
	codes    map[*signedObject]Code
	pending  []pendingRefusal
	unknown  []*signedObject // additions whose signer is not in the base, kept aside
	noEffect []*signedObject // additions without effect, kept aside
}

// pendingRefusal is a new object with a bad signature. The call is an error unless a copy survives (M-8).
type pendingRefusal struct {
	obj *signedObject
	err error
}

// merge applies objects to the state and returns the new state, the refusals of the
// objects that have one, and an error when the call is refused as a whole. The
// receiver is not changed (M-11), and an error leaves nothing applied (M-8).
func (s *listState) merge(objects []*signedObject) (*listState, []Refusal, error) {
	m := &mergeRun{s: s, held: map[*signedObject]bool{}, codes: map[*signedObject]Code{}}
	pool, err := m.collect(objects)
	if err != nil {
		return nil, nil, err
	}
	base, err := m.chooseBase(pool)
	if err != nil {
		return nil, nil, err
	}
	var baseDevices []deviceEntry
	var removed []removedDevice
	var keyNumber uint32
	if base != nil {
		baseDevices, removed, keyNumber = base.base.devices, base.base.removed, base.base.head.keyNumber
	}
	additions, devices := m.judgeAdditions(pool, baseDevices, removed)
	updates, asideUpdates := m.judgeUpdates(pool, devices)
	records, asideRecords := m.judgeRecords(pool, devices, keyNumber)
	confirmations, asideConfirmations := m.judgeConfirmations(pool, devices, removed)
	removals, asideRemovals := m.judgeRemovals(pool, removed)

	var kept []*signedObject
	kept = append(kept, additions...)
	for _, o := range updates {
		kept = append(kept, o)
	}
	for _, o := range records {
		kept = append(kept, o)
	}
	for _, o := range confirmations {
		kept = append(kept, o)
	}
	kept = append(kept, removals...)
	kept = append(kept, keepLowest(m.unknown)...)
	kept = append(kept, keepLowest(m.noEffect)...)
	kept = append(kept, keepLowest(asideUpdates)...)
	kept = append(kept, keepLowest(asideRecords)...)
	kept = append(kept, keepLowest(asideConfirmations)...)
	kept = append(kept, keepLowest(asideRemovals)...)
	slices.SortFunc(kept, byKindDigest)

	survivors := kept
	if base != nil {
		survivors = append(slices.Clone(kept), base)
	}
	for _, p := range m.pending {
		if !hasCopy(survivors, p.obj) {
			return nil, nil, p.err
		}
	}

	list, err := s.memberList(base, devices, updates, records, confirmations)
	if err != nil {
		return nil, nil, err
	}
	next := &listState{group: s.group, linkDigest: s.linkDigest, link: s.link, base: base, changes: kept, codes: map[*signedObject]Code{}, list: list}
	for _, o := range survivors {
		if c := m.codes[o]; c != "" {
			next.codes[o] = c
		}
	}
	return next, m.refusals(), nil
}

// collect returns the objects of the call: the held ones, then the new ones that are
// not copies of them (M-10). A copy is one with the same kind and bytes (step 0), so a
// copy with the same digest and another signature is judged as well: a bad one must
// not hide a good one (M-8). A link is refused (M-12), and an addition or update of
// another group is an error (M-1).
func (m *mergeRun) collect(objects []*signedObject) ([]*signedObject, error) {
	s := m.s
	var pool []*signedObject
	seen := map[string]bool{}
	held := slices.Clone(s.changes)
	if s.base != nil {
		held = append([]*signedObject{s.base}, held...)
	}
	for _, o := range held {
		m.held[o] = true
		seen[identityKey(o)] = true
		pool = append(pool, o)
	}
	for _, o := range objects {
		if o == nil {
			return nil, invalid("object is nil")
		}
		switch o.kind {
		case ObjectBase, ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice, ObjectDeviceRecord:
		case ObjectLink:
			return nil, invalid("a link is not merged into the member list")
		default:
			return nil, invalid("object kind %d is not known", o.kind)
		}
		if seen[identityKey(o)] {
			continue
		}
		seen[identityKey(o)] = true
		if o.kind == ObjectAddition && o.addition.group != s.group {
			return nil, &Error{Code: WrongGroup, Err: errors.New("addition of another group")}
		}
		if o.kind == ObjectUpdate && o.update.group != s.group {
			return nil, &Error{Code: WrongGroup, Err: errors.New("update of another group")}
		}
		if o.kind == ObjectConfirmation && o.confirmation.group != s.group {
			return nil, &Error{Code: WrongGroup, Err: errors.New("confirmation of another group")}
		}
		if o.kind == ObjectRemovalNotice && o.removal.group != s.group {
			return nil, &Error{Code: WrongGroup, Err: errors.New("removal notice of another group")}
		}
		pool = append(pool, o)
	}
	return pool, nil
}

// chooseBase checks every base of the call (M-1, M-2) and returns the base in force (M-3).
func (m *mergeRun) chooseBase(pool []*signedObject) (*signedObject, error) {
	var passing []*signedObject
	for _, o := range pool {
		if o.kind != ObjectBase {
			continue
		}
		err := m.s.checkBase(o)
		if err == nil {
			passing = append(passing, o)
			continue
		}
		code := codeOf(err)
		switch {
		case code == StaleLink || (m.held[o] && code != ""):
			m.codes[o] = code
		case code == BadSignature:
			m.badSignature(o, err)
		default:
			return nil, err
		}
	}
	slices.SortFunc(passing, func(a, b *signedObject) int {
		if c := cmp.Compare(b.base.head.version, a.base.head.version); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
	if len(passing) == 0 {
		return nil, nil
	}
	winner := passing[0]
	for _, o := range passing[1:] {
		switch {
		case o.digest == winner.digest:
			// The same base with another signature: dropped without a code.
		case o.base.head.version < winner.base.head.version:
			m.codes[o] = OlderVersion
		default:
			m.codes[o] = SameVersionLost
		}
	}
	return winner, nil
}

// checkBase decides whether a base is in force under the state (M-1, M-2).
func (s *listState) checkBase(o *signedObject) error {
	b := o.base
	if b.head.group != s.group {
		return &Error{Code: WrongGroup, Err: errors.New("base of another group")}
	}
	if b.head.link != s.linkDigest {
		return &Error{Code: StaleLink, Err: errors.New("base names a link that is not the last one")}
	}
	if err := o.verify(s.link.groupSigning); err != nil {
		return err
	}
	if findEntry(b.devices, DeviceID(s.link.admin)) == nil {
		return &Error{Code: AdminMissing, Err: errors.New("the admin device is not in the base")}
	}
	for _, r := range b.removed {
		if findEntry(b.devices, r.id) != nil {
			return &Error{Code: DeviceRemoved, Err: errors.New("a device is listed and removed")}
		}
	}
	ceiling := keyNumberCeiling(s.link.recoveryNumber)
	if uint64(b.head.keyNumber) > ceiling {
		return &Error{Code: LimitExceeded, Err: errors.New("group key number is over the ceiling")}
	}
	for _, v := range b.vaults {
		if uint64(v.keyNumber) > ceiling {
			return &Error{Code: LimitExceeded, Err: errors.New("shared vault key number is over the ceiling")}
		}
	}
	if uint64(b.head.keyNumber) < s.lowestKeyNumber() {
		return &Error{Code: KeyNumberTooLow, Err: errors.New("key number is below the lowest allowed")}
	}
	return nil
}

// keyNumberCeiling is the highest key number that a base of a link may name (section 3.1).
func keyNumberCeiling(recoveryNumber uint32) uint64 {
	return 1<<31 + uint64(recoveryNumber)<<25
}

// lowestKeyNumber is the lowest key number that a base under the link may name (G-21).
// After a recovery it is the last key number plus one plus the first three bytes of the link digest.
func (s *listState) lowestKeyNumber() uint64 {
	if s.link.kind == linkKindRecovery {
		prefix := uint64(s.linkDigest[0])<<16 | uint64(s.linkDigest[1])<<8 | uint64(s.linkDigest[2])
		return uint64(s.link.lastKeyNumber) + 1 + prefix
	}
	return max(uint64(s.link.lastKeyNumber), 1)
}

// badSignature records a bad signature. A new object is kept pending (M-8); a held one is only refused.
func (m *mergeRun) badSignature(o *signedObject, err error) {
	m.codes[o] = BadSignature
	if !m.held[o] {
		m.pending = append(m.pending, pendingRefusal{obj: o, err: err})
	}
}

// park records the code of an object without effect and keeps it in the class, so that a
// later base can judge it again (M-10). The class is capped by keepLowest (M-9).
func (m *mergeRun) park(o *signedObject, code Code, class *[]*signedObject) {
	m.codes[o] = code
	*class = append(*class, o)
}

// judgeAdditions judges the additions in ascending digest order (M-4, M-5). It returns
// the additions in effect and the devices of the list: those of the base and the accepted additions.
func (m *mergeRun) judgeAdditions(pool []*signedObject, baseDevices []deviceEntry, removed []removedDevice) ([]*signedObject, []deviceEntry) {
	var adds []*signedObject
	for _, o := range pool {
		if o.kind == ObjectAddition {
			adds = append(adds, o)
		}
	}
	slices.SortFunc(adds, byDigest)
	devices := slices.Clone(baseDevices)
	acceptedDigest := map[[identifierLength]byte]bool{}
	taken := map[DeviceID]deviceEntry{}
	var effective []*signedObject
	for _, a := range adds {
		ad := a.addition
		switch {
		case acceptedDigest[a.digest]:
			// The same content as an accepted addition: dropped without a code.
			continue
		case findEntry(baseDevices, ad.entry.id) != nil:
			m.noEffect = append(m.noEffect, a)
			continue
		case isRemoved(removed, ad.entry.id):
			m.park(a, DeviceRemoved, &m.noEffect)
			continue
		case isRemoved(removed, ad.signer):
			m.park(a, AdditionByRemovedDevice, &m.noEffect)
			continue
		}
		signer := findEntry(baseDevices, ad.signer)
		if signer == nil {
			m.park(a, UnknownSigner, &m.unknown)
			continue
		}
		if err := a.verify(signer.recordSigning); err != nil {
			m.badSignature(a, err)
			continue
		}
		if !bytes.Equal(ad.entry.person, signer.person) {
			m.park(a, OtherPerson, &m.noEffect)
			continue
		}
		if prev, ok := taken[ad.entry.id]; ok {
			if sameEntry(prev, ad.entry) {
				m.noEffect = append(m.noEffect, a)
			} else {
				m.park(a, AdditionConflict, &m.noEffect)
			}
			continue
		}
		if len(devices) >= maxDevices {
			m.park(a, LimitExceeded, &m.noEffect)
			continue
		}
		devices = append(devices, ad.entry)
		taken[ad.entry.id] = ad.entry
		acceptedDigest[a.digest] = true
		effective = append(effective, a)
	}
	return effective, devices
}

// judgeUpdates keeps the winning update of each device (M-6). An update of a device
// that is not in the list is kept aside with UnknownSigner.
func (m *mergeRun) judgeUpdates(pool []*signedObject, devices []deviceEntry) (map[DeviceID]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectUpdate {
			continue
		}
		dev := findEntry(devices, o.update.device)
		if dev == nil {
			m.codes[o] = UnknownSigner
			aside = append(aside, o)
			continue
		}
		if err := o.verify(dev.transport); err != nil {
			m.badSignature(o, err)
			continue
		}
		verified = append(verified, o)
	}
	slices.SortFunc(verified, func(a, b *signedObject) int {
		if c := cmp.Compare(b.update.counter, a.update.counter); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
	winners := map[DeviceID]*signedObject{}
	for _, o := range verified {
		w, ok := winners[o.update.device]
		switch {
		case !ok:
			winners[o.update.device] = o
		case w.digest == o.digest:
			// The same update with another signature: dropped without a code.
		default:
			m.codes[o] = OldCounter
		}
	}
	return winners, aside
}

// recordKey names the records of one device under one key number.
type recordKey struct {
	device DeviceID
	key    uint32
}

// judgeRecords keeps the winning record of each device and key number (M-7). The
// winner of the key number of the base is returned per device; the others are kept aside.
func (m *mergeRun) judgeRecords(pool []*signedObject, devices []deviceEntry, keyNumber uint32) (map[DeviceID]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectDeviceRecord {
			continue
		}
		dev := findEntry(devices, o.record.device)
		if dev == nil {
			m.codes[o] = UnknownSigner
			aside = append(aside, o)
			continue
		}
		if err := o.verify(dev.transport); err != nil {
			m.badSignature(o, err)
			continue
		}
		verified = append(verified, o)
	}
	slices.SortFunc(verified, func(a, b *signedObject) int {
		if c := bytes.Compare(a.record.device[:], b.record.device[:]); c != 0 {
			return c
		}
		if c := cmp.Compare(a.record.keyNumber, b.record.keyNumber); c != 0 {
			return c
		}
		if c := cmp.Compare(b.record.sequence, a.record.sequence); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
	winners := map[recordKey]*signedObject{}
	for _, o := range verified {
		k := recordKey{device: o.record.device, key: o.record.keyNumber}
		w, ok := winners[k]
		switch {
		case !ok:
			winners[k] = o
		case w.digest == o.digest:
			// The same record with another signature: dropped without a code.
		default:
			m.codes[o] = OldCounter
		}
	}
	current := map[DeviceID]*signedObject{}
	for k, o := range winners {
		if k.key == keyNumber {
			current[k.device] = o
			continue
		}
		m.codes[o] = WrongKeyNumber
		aside = append(aside, o)
	}
	return current, aside
}

// judgeConfirmations keeps the winning confirmation of each device under the current
// link (M-14): the highest base version, then the lower digest. A confirmation of
// another link is StaleLink, one of a removed device is DeviceRemoved, and one of a
// device that is not in the list is kept aside as UnknownSigner. The result decides
// neither the base nor the chain (G-16).
func (m *mergeRun) judgeConfirmations(pool []*signedObject, devices []deviceEntry, removed []removedDevice) (map[DeviceID]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectConfirmation {
			continue
		}
		c := o.confirmation
		if c.link != m.s.linkDigest {
			m.codes[o] = StaleLink
			continue
		}
		if isRemoved(removed, c.device) {
			m.codes[o] = DeviceRemoved
			continue
		}
		dev := findEntry(devices, c.device)
		if dev == nil {
			m.codes[o] = UnknownSigner
			aside = append(aside, o)
			continue
		}
		if err := o.verify(dev.transport); err != nil {
			m.badSignature(o, err)
			continue
		}
		verified = append(verified, o)
	}
	slices.SortFunc(verified, func(a, b *signedObject) int {
		if c := bytes.Compare(a.confirmation.device[:], b.confirmation.device[:]); c != 0 {
			return c
		}
		if c := cmp.Compare(b.confirmation.baseVersion, a.confirmation.baseVersion); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
	winners := map[DeviceID]*signedObject{}
	for _, o := range verified {
		w, ok := winners[o.confirmation.device]
		switch {
		case !ok:
			winners[o.confirmation.device] = o
		case w.digest == o.digest:
			// The same confirmation with another signature: dropped without a code.
		case w.confirmation.baseVersion == o.confirmation.baseVersion:
			m.codes[o] = SameVersionLost
		default:
			m.codes[o] = OlderVersion
		}
	}
	return winners, aside
}

// judgeRemovals keeps the winning removal notice of each removed device (M-15): the highest
// base version, then the lower digest. A notice of another link is StaleLink, and a bad
// signature is BadSignature. A notice that names a device the base does not remove is kept
// aside without a code. The result changes neither the list nor the base.
func (m *mergeRun) judgeRemovals(pool []*signedObject, removed []removedDevice) ([]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectRemovalNotice {
			continue
		}
		if o.removal.link != m.s.linkDigest {
			m.codes[o] = StaleLink
			continue
		}
		if err := o.verify(m.s.link.groupSigning); err != nil {
			m.badSignature(o, err)
			continue
		}
		if !isRemoved(removed, o.removal.device) {
			aside = append(aside, o)
			continue
		}
		verified = append(verified, o)
	}
	slices.SortFunc(verified, func(a, b *signedObject) int {
		if c := bytes.Compare(a.removal.device[:], b.removal.device[:]); c != 0 {
			return c
		}
		if c := cmp.Compare(b.removal.baseVersion, a.removal.baseVersion); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
	winners := map[DeviceID]*signedObject{}
	for _, o := range verified {
		w, ok := winners[o.removal.device]
		switch {
		case !ok:
			winners[o.removal.device] = o
		case w.digest == o.digest:
			// The same notice with another signature: dropped without a code.
		case w.removal.baseVersion == o.removal.baseVersion:
			m.codes[o] = SameVersionLost
		default:
			m.codes[o] = OlderVersion
		}
	}
	out := make([]*signedObject, 0, len(winners))
	for _, o := range winners {
		out = append(out, o)
	}
	return out, aside
}

// keepLowest returns at most maxKeptAside objects, the lowest by digest (M-9).
func keepLowest(objs []*signedObject) []*signedObject {
	slices.SortFunc(objs, byDigest)
	if len(objs) > maxKeptAside {
		return objs[:maxKeptAside]
	}
	return objs
}

// refusals returns the refusals of this call, in ascending (kind, digest) order. An
// object whose code is the code it had before is not repeated.
func (m *mergeRun) refusals() []Refusal {
	var out []Refusal
	for o, c := range m.codes {
		if c == "" || c == m.s.codes[o] {
			continue
		}
		out = append(out, Refusal{Code: c, Kind: o.kind, Digest: o.digest})
	}
	slices.SortFunc(out, func(a, b Refusal) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return bytes.Compare(a.Digest[:], b.Digest[:])
	})
	return out
}

// memberList builds the member list from the base in force, the devices of the list
// and the records and updates in effect (M-13). The base is nil for a state without one.
func (s *listState) memberList(base *signedObject, devices []deviceEntry, updates, records, confirmations map[DeviceID]*signedObject) (*MemberList, error) {
	if base == nil {
		return nil, nil
	}
	b := base.base
	l := &MemberList{
		Group:                GroupID(s.group),
		Version:              b.head.version,
		KeyNumber:            b.head.keyNumber,
		RecoveryNumber:       s.link.recoveryNumber,
		GroupName:            b.groupName,
		Admin:                DeviceID(s.link.admin),
		GroupSigningKey:      cloneBytes(s.link.groupSigning),
		RecoverySigningKey:   cloneBytes(s.link.recoverySigning),
		RecoveryReceivingKey: cloneBytes(s.link.recoveryReceiving),
		RelayRegions:         cloneRegions(b.relayRegions),
		RelayListAddress:     b.relayListAddress,
	}
	for _, p := range b.people {
		l.People = append(l.People, Person{ID: personID(p.id), Name: p.name})
	}
	sorted := slices.Clone(devices)
	slices.SortFunc(sorted, func(x, y deviceEntry) int { return bytes.Compare(x.id[:], y.id[:]) })
	for _, d := range sorted {
		dev, err := deviceOf(d, updates, records, confirmations)
		if err != nil {
			return nil, err
		}
		l.Devices = append(l.Devices, dev)
	}
	for _, v := range b.vaults {
		out := Vault{ID: vaultID(v.id), KeyNumber: v.keyNumber, KeyPending: v.keyPending}
		for _, a := range v.access {
			out.Access = append(out.Access, Access{Person: personID(a.person), Role: a.role})
		}
		l.Vaults = append(l.Vaults, out)
	}
	return l, nil
}

// deviceOf builds the device of the list. The network key, the relay regions and the
// addresses come from the record of the current key number when one is held, and
// otherwise the network key and the region come from the update (N-17). The confirmed
// version comes from the winning confirmation (M-14).
func deviceOf(d deviceEntry, updates, records, confirmations map[DeviceID]*signedObject) (Device, error) {
	dev := Device{
		ID:               d.id,
		Person:           personID(d.person),
		Name:             d.name,
		TransportKey:     cloneBytes(d.transport),
		RecordSigningKey: cloneBytes(d.recordSigning),
		ReceivingKey1:    cloneBytes(d.receiving1),
		ReceivingKey2:    cloneBytes(d.receiving2),
	}
	if c, ok := confirmations[d.id]; ok {
		dev.ConfirmedVersion = c.confirmation.baseVersion
	}
	if r, ok := records[d.id]; ok {
		dev.NetworkKey = cloneBytes(r.record.networkKey)
		dev.RelayRegions = cloneRegions(r.record.regions)
		if len(r.record.addresses) > 0 {
			dev.Addresses = slices.Clone(r.record.addresses)
		}
	} else if u, ok := updates[d.id]; ok {
		dev.NetworkKey = cloneBytes(u.update.networkKey)
		if u.update.region != 0 {
			dev.RelayRegions = []uint16{u.update.region}
		}
	}
	if dev.NetworkKey != nil {
		addr, err := tunnelAddress(dev.NetworkKey, d.id)
		if err != nil {
			return Device{}, err
		}
		dev.TunnelAddress = addr
	}
	return dev, nil
}

// clone returns a deep copy of the member list. A nil list gives nil (M-11).
func (l *MemberList) clone() *MemberList {
	if l == nil {
		return nil
	}
	c := *l
	c.GroupSigningKey = cloneBytes(l.GroupSigningKey)
	c.RecoverySigningKey = cloneBytes(l.RecoverySigningKey)
	c.RecoveryReceivingKey = cloneBytes(l.RecoveryReceivingKey)
	c.RelayRegions = cloneRegions(l.RelayRegions)
	c.People = slices.Clone(l.People)
	c.Devices = nil
	for _, d := range l.Devices {
		d.TransportKey = cloneBytes(d.TransportKey)
		d.RecordSigningKey = cloneBytes(d.RecordSigningKey)
		d.ReceivingKey1 = cloneBytes(d.ReceivingKey1)
		d.ReceivingKey2 = cloneBytes(d.ReceivingKey2)
		d.NetworkKey = cloneBytes(d.NetworkKey)
		d.RelayRegions = cloneRegions(d.RelayRegions)
		d.Addresses = slices.Clone(d.Addresses)
		c.Devices = append(c.Devices, d)
	}
	c.Vaults = nil
	for _, v := range l.Vaults {
		v.Access = slices.Clone(v.Access)
		c.Vaults = append(c.Vaults, v)
	}
	return &c
}

// hasCopy reports whether a survivor has the kind and digest of o.
func hasCopy(survivors []*signedObject, o *signedObject) bool {
	for _, s := range survivors {
		if s != o && s.kind == o.kind && s.digest == o.digest {
			return true
		}
	}
	return false
}

// identityKey names an object by its kind and the digest of its whole bytes (step 0).
func identityKey(o *signedObject) string {
	sum := sha256.Sum256(o.raw)
	return string(append([]byte{byte(o.kind)}, sum[:]...))
}

// byDigest orders objects by digest, then by their bytes.
func byDigest(a, b *signedObject) int {
	if c := bytes.Compare(a.digest[:], b.digest[:]); c != 0 {
		return c
	}
	return bytes.Compare(a.raw, b.raw)
}

// byKindDigest orders objects by kind, then by digest and bytes.
func byKindDigest(a, b *signedObject) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	return byDigest(a, b)
}

// findEntry returns the device entry with the identifier, or nil.
func findEntry(devices []deviceEntry, id DeviceID) *deviceEntry {
	for i := range devices {
		if devices[i].id == id {
			return &devices[i]
		}
	}
	return nil
}

// isRemoved reports whether the identifier is one of the removed devices of a base.
func isRemoved(removed []removedDevice, id DeviceID) bool {
	return slices.ContainsFunc(removed, func(r removedDevice) bool { return r.id == id })
}

// sameEntry reports whether two device entries have the same content.
func sameEntry(a, b deviceEntry) bool {
	return a.id == b.id && bytes.Equal(a.person, b.person) && a.name == b.name &&
		bytes.Equal(a.transport, b.transport) && bytes.Equal(a.recordSigning, b.recordSigning) &&
		bytes.Equal(a.receiving1, b.receiving1) && bytes.Equal(a.receiving2, b.receiving2)
}

// personID copies a person identifier.
func personID(b []byte) PersonID {
	var p PersonID
	copy(p[:], b)
	return p
}

// vaultID copies a vault identifier.
func vaultID(b []byte) VaultID {
	var v VaultID
	copy(v[:], b)
	return v
}

// cloneBytes copies a byte slice; an empty one gives nil.
func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return slices.Clone(b)
}

// cloneRegions copies a list of relay regions; an empty one gives nil.
func cloneRegions(r []uint16) []uint16 {
	if len(r) == 0 {
		return nil
	}
	return slices.Clone(r)
}
