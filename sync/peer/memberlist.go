package peer

// Inputs: the group identifier and the digest of the link of the group, the parsed
// link (groupLink, from parseLink), the state held from earlier calls, and the signed
// objects that arrived in this call: links, bases, additions, device updates, confirmations,
// removal notices and device records (signedObject, from parseObject). Outputs: a new listState, the refusals of
// the objects that have one, as Refusal values in ascending (kind, digest) order, and
// an error when the call is refused as a whole; an error means that nothing was
// applied. The member list is a MemberList of deep copies. Calls: signedObject.verify
// and the decoded bodies of decode.go, chain.follow and chooseChain of chain.go, tunnelAddress, the codes
// of error.go and codeOf of identity.go; crypto/sha256, bytes, cmp, encoding/hex, maps, net/netip and slices.
// Nothing here writes to a log or to stdout, and nothing here holds a secret.
//
// The state holds one chain in force: the links from the anchor (the link the state was made with) to
// the last link. Links are held in memory only, with the bases and confirmations that wait for them,
// so that a later call resolves them again from the anchor. A link that is not in the chain in force
// is not stored and is not in the list, only in links or waiting (G-09, G-10). Limits of the state are in
// the constants below, and each is the limit of one class of object (section 14).
//
// Obligations, each pinned by a test in memberlist_test.go (named in the test text):
//   M-1  A base is in force only if it names the group and the last link of the chain in force, and is
//        signed with the group signing key of that link (WrongGroup, StaleLink, BadSignature).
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
//   M-10 The result depends on the set of objects, not on their order or on the number of calls (G-09).
//        Links are resolved from the anchor in ascending digest order, repeated until no link is added,
//        and the chains are ranked by chooseChain, so the same set always gives the same chain in force.
//   M-11 merge never changes its receiver.
//   M-12 A link is resolved only when it follows a link that is known (C-1 to C-9 of chain.go). A create
//        link of the group is skipped without a code; any other create link, and a link of another group,
//        is WrongGroup. A link whose previous link is unknown is BrokenChain and is kept in waiting. A
//        link that fails its checks is refused with its code, and a new one that is not a replaced
//        recovery key closes the call. A link is never in the list itself; it gives the chain in force.
//   M-13 The member list holds every field of section 7; the relay data and network key of a
//        device come from its record of the current key number, or else from its update (N-17),
//        and its tunnel address comes from tunnelAddress; the list is nil while no base is held.
//   M-14 Per device of the list, under the chain in force, the highest base version of its
//        confirmations wins, then the lower digest; the losers are OlderVersion or SameVersionLost.
//        A confirmation of a removed device is DeviceRemoved, one of a device not in the list is kept
//        aside as UnknownSigner, and a bad signature is BadSignature. A confirmation of another link
//        is StaleLink; it is kept in waiting when its link is unknown or better than the chain in
//        force (M-21), and dropped otherwise. The winner's base version is Device.ConfirmedVersion,
//        0 when there is none. A confirmation never changes the base or the chain.
//   M-15 The chain in force is the best resolved chain with a base that passes under its last link
//        (G-10: "a chain is applied only together with a base signed under its last link"). When no
//        chain has one, the anchor is in force without a base. A better chain without a base does not
//        apply: the older chain and its base stay in force, and the better link is held with no code.
//   M-16 A recovery wins whatever the version of the bases under the older chain: those bases are
//        StaleLink and are dropped without their signature being checked (G-12). A link alone, without
//        a base, leaves the old list in force.
//   M-17 A chain that loses to the chain in force, and whose loss is reported by chooseChain, refuses its
//        last link with LostFork. A prefix of the chain in force is not refused (G-10).
//   M-18 A recovery signed with the recovery key of an earlier link is refused ReplacedRecoveryKey, and
//        the link is not held (G-11).
//   M-19 A recovery whose number is not one more than the last, or a handover whose number is raised, is
//        refused by chain.follow, and a recovery signed with the group signing key is BadSignature; the
//        state is unchanged (G-04, G-10).
//   M-20 The state holds at most maxHeldChains chains (the links of the best ones, and the chain in force),
//        maxWaitingLinks links, maxWaitingBases bases and maxWaitingConfirmations confirmations, and the
//        lowest digests win in each class. A dropped object may come again in a later session, and the
//        bound does not change what the chain in force is, as long as at most maxHeldChains chains are held.
//   M-21 A base naming a link that is unknown is StaleLink and waits (kept in waiting); it passes when its
//        link arrives later, and then it is judged as any other base, so the order of arrival has no effect.
//   M-22 A removal notice is signed with the group signing key of the chain in force and names a device that
//        the base in force removes; one of another link is StaleLink and is dropped, a bad signature is
//        BadSignature, and one that names a device the base does not remove is kept aside without a code.
//        Per removed device the highest base version wins, then the lower digest; the losers are OlderVersion
//        or SameVersionLost. A notice is kept in the changes and never changes the list or the base.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"slices"
)

// maxKeptAside is the number of objects without effect that are kept per class (M-9).
const maxKeptAside = 256

// maxHeldChains is the number of best chains whose links the state holds (M-20). The links of
// a chain are held even when it loses, so that a later base can make it the chain in force.
const maxHeldChains = 16

// maxWaitingLinks is the number of links with an unknown previous link that the state holds (M-20).
const maxWaitingLinks = 64

// maxWaitingBases is the number of bases that wait for their link (M-20, M-21). A base can be up to
// 2 MB, so this bounds the memory that waiting bases take.
const maxWaitingBases = 8

// maxWaitingConfirmations is the number of confirmations that wait for their link (M-20).
const maxWaitingConfirmations = 64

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
// chain holds the anchor at index 0 and the chain in force after it; linkDigest and link are its last link.
// links and waiting are held in memory only: they are not stored and not in digest().
type listState struct {
	group, linkDigest [identifierLength]byte
	link              groupLink
	base              *signedObject
	changes           []*signedObject
	codes             map[*signedObject]Code
	list              *MemberList
	chain             chain
	links             []*signedObject // held valid links of the best chains, without the anchor (M-20)
	waiting           []*signedObject // links with an unknown previous link, and bases and confirmations that wait (M-21)
}

// newListState returns the state of a group that holds no base yet. The link is the anchor, and
// the chain in force is the anchor alone.
func newListState(group, linkDigest [identifierLength]byte, link groupLink) *listState {
	anchor := chainLink{digest: linkDigest, link: link}
	return &listState{group: group, linkDigest: linkDigest, link: link, chain: chain{anchor}, codes: map[*signedObject]Code{}}
}

// under returns the state that the chain c gives: the same group, codes and anchor, with c as the chain in
// force, its last link as the current link, and no base. A base is added by merge (M-15).
func (s *listState) under(c chain) *listState {
	last := c.last()
	return &listState{group: s.group, linkDigest: last.digest, link: last.link, chain: c, codes: s.codes}
}

// mergeRun holds the working data of one call of merge. The state it was made from is only read.
type mergeRun struct {
	s        *listState // the state the call was made from
	cur      *listState // the state under the chain in force, set once it is chosen
	ranked   []chain    // the resolved chains, the best first; the anchor alone is the last one
	force    int        // the index in ranked of the chain in force
	held     map[*signedObject]bool
	codes    map[*signedObject]Code
	pending  []pendingRefusal
	unknown  []*signedObject // additions whose signer is not in the base, kept aside
	noEffect []*signedObject // additions without effect, kept aside
	waiting  []*signedObject // objects that wait for a link (M-21)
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
	m := &mergeRun{s: s, cur: s, held: map[*signedObject]bool{}, codes: map[*signedObject]Code{}}
	pool, links, err := m.collect(objects)
	if err != nil {
		return nil, nil, err
	}
	if err := m.resolve(links); err != nil {
		return nil, nil, err
	}
	m.force = m.chooseForce(pool)
	m.cur = s.under(m.ranked[m.force])
	base, err := m.judgeBases(pool)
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
	m.judgeForks()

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

	held := m.keptLinks()
	waiting := m.boundWaiting()
	survivors := append(slices.Clone(kept), held...)
	survivors = append(survivors, waiting...)
	if base != nil {
		survivors = append(survivors, base)
	}
	for _, p := range m.pending {
		if !hasCopy(survivors, p.obj) {
			return nil, nil, p.err
		}
	}

	list, err := m.cur.memberList(base, devices, updates, records, confirmations)
	if err != nil {
		return nil, nil, err
	}
	forced := m.ranked[m.force]
	next := &listState{
		group: s.group, linkDigest: forced.last().digest, link: forced.last().link, chain: forced,
		base: base, changes: kept, codes: map[*signedObject]Code{}, list: list, links: held, waiting: waiting,
	}
	for _, o := range survivors {
		if c := m.codes[o]; c != "" {
			next.codes[o] = c
		}
	}
	return next, m.refusals(), nil
}

// collect returns the objects that are not links, and the links, of the call: the held ones, then the
// new ones that are not copies of them (M-10). A copy is one with the same kind and bytes (step 0), so a
// copy with the same digest and another signature is judged as well: a bad one must not hide a good
// one (M-8). A create link of the group is skipped (M-12). An addition, update, confirmation or removal
// notice of another group, and a link of another group, is an error (M-1, M-12).
func (m *mergeRun) collect(objects []*signedObject) (pool, links []*signedObject, err error) {
	s := m.s
	seen := map[string]bool{}
	add := func(o *signedObject) {
		if o.kind == ObjectLink {
			links = append(links, o)
			return
		}
		pool = append(pool, o)
	}
	held := slices.Clone(s.changes)
	if s.base != nil {
		held = append([]*signedObject{s.base}, held...)
	}
	held = append(held, s.waiting...)
	held = append(held, s.links...)
	for _, o := range held {
		m.held[o] = true
		if seen[identityKey(o)] {
			continue
		}
		seen[identityKey(o)] = true
		add(o)
	}
	for _, o := range objects {
		if o == nil {
			return nil, nil, invalid("object is nil")
		}
		if seen[identityKey(o)] {
			continue
		}
		seen[identityKey(o)] = true
		switch o.kind {
		case ObjectBase, ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice, ObjectDeviceRecord:
		case ObjectLink:
			if o.link.kind == linkKindCreate {
				if o.digest == s.group {
					continue
				}
				return nil, nil, &Error{Code: WrongGroup, Err: errors.New("create link of another group")}
			}
			if o.link.group != s.group {
				return nil, nil, &Error{Code: WrongGroup, Err: errors.New("link of another group")}
			}
		default:
			return nil, nil, invalid("object kind %d is not known", o.kind)
		}
		if o.kind == ObjectAddition && o.addition.group != s.group {
			return nil, nil, &Error{Code: WrongGroup, Err: errors.New("addition of another group")}
		}
		if o.kind == ObjectUpdate && o.update.group != s.group {
			return nil, nil, &Error{Code: WrongGroup, Err: errors.New("update of another group")}
		}
		if o.kind == ObjectConfirmation && o.confirmation.group != s.group {
			return nil, nil, &Error{Code: WrongGroup, Err: errors.New("confirmation of another group")}
		}
		if o.kind == ObjectRemovalNotice && o.removal.group != s.group {
			return nil, nil, &Error{Code: WrongGroup, Err: errors.New("removal notice of another group")}
		}
		add(o)
	}
	return pool, links, nil
}

// resolve follows the links of the call from the anchor (M-10, M-12). It sets ranked to the resolved chains,
// the best first. The links are taken in ascending digest order, and the pass is repeated while a link is
// added, so that a link whose previous link comes later in the order is still resolved. A link that is
// already resolved is dropped without a code. A link with an unknown previous link is waiting.
func (m *mergeRun) resolve(links []*signedObject) error {
	anchor := chain{m.s.chain[0]}
	resolved := map[[identifierLength]byte]chain{anchor.last().digest: anchor}
	pending := slices.Clone(links)
	slices.SortFunc(pending, byDigest)
	for changed := true; changed; {
		changed = false
		var rest []*signedObject
		for _, o := range pending {
			if _, done := resolved[o.digest]; done {
				changed = true
				continue
			}
			prev, ok := resolved[o.link.prev]
			if !ok {
				rest = append(rest, o)
				continue
			}
			changed = true
			next, err := prev.follow(o)
			if err != nil {
				if err := m.judged(o, err); err != nil {
					return err
				}
				continue
			}
			resolved[o.digest] = next
		}
		pending = rest
	}
	for _, o := range pending {
		m.codes[o] = BrokenChain
		m.waiting = append(m.waiting, o)
	}
	m.ranked = slices.Collect(maps.Values(resolved))
	slices.SortFunc(m.ranked, compareChains)
	return nil
}

// compareChains orders two chains, the best first, by chooseChain (C-10). Two chains with the same last
// link are equal; distinct chains are never equal, so the order is total and does not depend on input order.
func compareChains(a, b chain) int {
	if a.last().digest == b.last().digest {
		return 0
	}
	if w, _ := chooseChain(a, b); w.last().digest == a.last().digest {
		return -1
	}
	return 1
}

// chooseForce returns the index in ranked of the chain in force: the first chain, best first, that has a
// base passing under its last link (M-15). With none, the anchor, which is the last one of ranked, is in
// force, with no base.
func (m *mergeRun) chooseForce(pool []*signedObject) int {
	for i, c := range m.ranked {
		s := m.s.under(c)
		for _, o := range pool {
			if o.kind == ObjectBase && o.base.head.link == c.last().digest && s.checkBase(o) == nil {
				return i
			}
		}
	}
	return len(m.ranked) - 1
}

// position returns the index in ranked of the chain whose last link has the digest.
func (m *mergeRun) position(digest [identifierLength]byte) (int, bool) {
	for i, c := range m.ranked {
		if c.last().digest == digest {
			return i, true
		}
	}
	return 0, false
}

// judgeBases judges the bases of the call (M-1, M-2, M-16, M-21). It returns the base in force, the winner
// among the passing bases under the chain in force (M-3), and an error when a new base closes the call.
func (m *mergeRun) judgeBases(pool []*signedObject) (*signedObject, error) {
	var passing []*signedObject
	for _, o := range pool {
		if o.kind != ObjectBase {
			continue
		}
		ok, err := m.judgeBase(o)
		if err != nil {
			return nil, err
		}
		if ok {
			passing = append(passing, o)
		}
	}
	if len(passing) == 0 {
		return nil, nil
	}
	slices.SortFunc(passing, func(a, b *signedObject) int {
		if c := cmp.Compare(b.base.head.version, a.base.head.version); c != 0 {
			return c
		}
		return byDigest(a, b)
	})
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

// judgeBase judges one base against the chain that it names. It reports whether the base passes under the
// chain in force. A base of another group is WrongGroup; a base naming an unknown link waits (M-21); a base
// naming a chain worse than the chain in force is StaleLink, dropped without a signature check (M-16).
func (m *mergeRun) judgeBase(o *signedObject) (bool, error) {
	if o.base.head.group != m.s.group {
		return false, m.judged(o, &Error{Code: WrongGroup, Err: errors.New("base of another group")})
	}
	i, known := m.position(o.base.head.link)
	switch {
	case !known:
		m.park(o, StaleLink, &m.waiting)
		return false, nil
	case i > m.force:
		m.codes[o] = StaleLink
		return false, nil
	case i == m.force:
		err := m.cur.checkBase(o)
		if err == nil {
			return true, nil
		}
		return false, m.judged(o, err)
	default:
		return false, m.judged(o, m.s.under(m.ranked[i]).checkBase(o))
	}
}

// judged records the refusal of an object by a check (M-8). StaleLink, ReplacedRecoveryKey and the refusal
// of a held object are codes. A bad signature is a code, and for a new object it is pending. Any other error
// of a new object is returned, and the call fails.
func (m *mergeRun) judged(o *signedObject, err error) error {
	code := codeOf(err)
	switch {
	case code == StaleLink || code == ReplacedRecoveryKey || (m.held[o] && code != ""):
		m.codes[o] = code
		return nil
	case code == BadSignature:
		m.badSignature(o, err)
		return nil
	default:
		return err
	}
}

// judgeForks refuses the last link of each chain that loses to the chain in force, when chooseChain reports
// the loss (M-17). A prefix of the chain in force, and a chain that wins, are not refused.
func (m *mergeRun) judgeForks() {
	forced := m.ranked[m.force]
	for i, c := range m.ranked {
		if i == m.force || len(c) == 1 {
			continue
		}
		if w, reported := chooseChain(c, forced); reported && w.last().digest == forced.last().digest {
			m.codes[c.last().object] = LostFork
		}
	}
}

// keptLinks returns the links that the state holds, sorted by digest (M-20): the links of the best maxHeldChains
// chains, and the links of the chain in force, whichever rank it has.
func (m *mergeRun) keptLinks() []*signedObject {
	seen := map[[identifierLength]byte]bool{}
	var out []*signedObject
	add := func(c chain) {
		for _, l := range c[1:] {
			if !seen[l.digest] {
				seen[l.digest] = true
				out = append(out, l.object)
			}
		}
	}
	for _, c := range m.ranked[:min(maxHeldChains, len(m.ranked))] {
		add(c)
	}
	add(m.ranked[m.force])
	slices.SortFunc(out, byDigest)
	return out
}

// boundWaiting returns the waiting objects within their bounds (M-20): the lowest digests of each class.
func (m *mergeRun) boundWaiting() []*signedObject {
	var links, bases, confirmations []*signedObject
	for _, o := range m.waiting {
		switch o.kind {
		case ObjectLink:
			links = append(links, o)
		case ObjectBase:
			bases = append(bases, o)
		default:
			confirmations = append(confirmations, o)
		}
	}
	out := keepLowestN(links, maxWaitingLinks)
	out = append(out, keepLowestN(bases, maxWaitingBases)...)
	return append(out, keepLowestN(confirmations, maxWaitingConfirmations)...)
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

// judgeConfirmations keeps the winning confirmation of each device under the chain in force
// (M-14): the highest base version, then the lower digest. A confirmation of another link is
// StaleLink (M-14), one of a removed device is DeviceRemoved, and one of a device that is not in the
// list is kept aside as UnknownSigner. The result decides neither the base nor the chain (G-16).
func (m *mergeRun) judgeConfirmations(pool []*signedObject, devices []deviceEntry, removed []removedDevice) (map[DeviceID]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectConfirmation {
			continue
		}
		c := o.confirmation
		if c.link != m.cur.linkDigest {
			m.elsewhere(o)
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

// judgeRemovals keeps the winning removal notice of each removed device (M-22): the highest
// base version, then the lower digest. A notice of another link is StaleLink, and a bad
// signature is BadSignature. A notice that names a device the base does not remove is kept
// aside without a code. The result changes neither the list nor the base.
func (m *mergeRun) judgeRemovals(pool []*signedObject, removed []removedDevice) ([]*signedObject, []*signedObject) {
	var aside, verified []*signedObject
	for _, o := range pool {
		if o.kind != ObjectRemovalNotice {
			continue
		}
		if o.removal.link != m.cur.linkDigest {
			m.codes[o] = StaleLink
			continue
		}
		if err := o.verify(m.cur.link.groupSigning); err != nil {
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

// elsewhere judges a confirmation of a link other than the chain in force (M-14). It is StaleLink. It waits
// (M-21) when its link is unknown or a chain better than the chain in force, so that it counts once that chain
// is in force; a confirmation of an earlier or losing link is dropped.
func (m *mergeRun) elsewhere(o *signedObject) {
	m.codes[o] = StaleLink
	if i, known := m.position(o.confirmation.link); !known || i < m.force {
		m.waiting = append(m.waiting, o)
	}
}

// keepLowest returns at most maxKeptAside objects, the lowest by digest (M-9).
func keepLowest(objs []*signedObject) []*signedObject {
	return keepLowestN(objs, maxKeptAside)
}

// keepLowestN returns at most n objects, the lowest by digest (M-9, M-20).
func keepLowestN(objs []*signedObject, n int) []*signedObject {
	slices.SortFunc(objs, byDigest)
	if len(objs) > n {
		return objs[:n]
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
