package peer

// Inputs: the Store of one group, the GroupOptions of the caller (names, device
// name and relay regions), the random source (crypto/rand.Reader in CreateGroup),
// and the typed text of the recovery kit. Outputs: the GroupID, the signed create
// link and the signed first base, as copies; the Identity of this device; the
// KitText of the recovery secret, and the KitChecked state; errors with codes of
// error.go. Calls: the store through readItem, readItemMax, putItems and deleteItem
// in store.go; identity.go (newIdentityKeys, identityItems, Load, publicHalf);
// derive.go (sessionPart, keyCheck, recoveryPublicKeys); object.go (createLink,
// baseBody, signObject, openObject, objectDigest); decode.go (parseLink, parseObject);
// memberlist.go (newListState, merge); grouplist.go (decodeChanges, Apply through the
// list of the Group); kit.go (encodeKitText, decodeKitText). Nothing here writes to a log.
//
// GAP-17: the seeds, the group key and the recovery secret are overwritten after
// use. Copies inside crypto/mldsa, copies made by the garbage collector, and
// copies that the Go runtime makes when it grows a slice cannot be overwritten
// by this package.
//
// A group is complete or absent: CreateGroup stores its 16 items in one Put (S-2).
// LoadGroup accepts a group that this device created or joined, with one create link, the
// base in force and the stored changes of its member list. The exchange of the member list
// between devices is in listexchange.go. A device that joined a group (joingroup.go, storeJoined)
// is loaded the same way: it holds no group signing key and no recovery secret, and it must be
// listed in the member list in force. Handover and recovery links come with KR-040 to KR-042;
// they are not built.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
)

// firstKeyNumber is the group key number of the first group key (N-01).
const firstKeyNumber = 1

// linkSignedLength is the length of a signed create link.
const linkSignedLength = linkBodyLength + signatureLength

// Causes of the CodeKeyMismatch errors of LoadGroup and KitText, which name the item.
var (
	errGroupNotCreated = errors.New("group was not created or loaded")
	errNotAdmin        = errors.New("this device is not the admin of the group")
	errNotListed       = errors.New("this device is not listed in the member list in force")
	errBaseOtherGroup  = errors.New("base names another group")
	errKeyCheck        = errors.New("key check of the base differs from the session part")
	errSessionPart     = errors.New("group key does not give the stored session part")
	errGroupSigningKey = errors.New("group signing seed does not give the public key of the link")
	errRecoveryKeys    = errors.New("recovery secret does not give the public keys of the link")
	errBaseNotInForce  = errors.New("no base is in force")
)

// GroupID identifies a group: the digest of its create link (G-04). It is shown as 64 lowercase hexadecimal digits.
type GroupID [identifierLength]byte

// String returns the identifier as 64 lowercase hexadecimal digits.
func (id GroupID) String() string {
	return hex.EncodeToString(id[:])
}

// GroupOptions are the names and regions that CreateGroup puts in the first base.
type GroupOptions struct {
	GroupName    string   // at most 200 bytes of UTF-8
	PersonName   string   // at most 200 bytes of UTF-8
	DeviceName   string   // at most 100 bytes of UTF-8
	RelayRegions []uint16 // at most 16, no duplicates, no 0, in the order of the group, the nearest first (MeasureRegions gives the three fastest)
}

// Group is one group as this device knows it: its identifier, the identity of
// this device, the signed create link and the member list in force. A Group holds
// no secret. The member list changes only through Apply, RemoveDevice and RemovePerson,
// and the methods are safe for concurrent use. The methods read the store again, so that locking takes effect at once.
//
// The group key, the group signing seed and the entry part are never returned.
// The recovery text (KitText) is the only printable secret, and only until the kit is checked.
type Group struct {
	store      Store
	id         GroupID
	identity   *Identity
	link       createLink
	signedLink []byte
	list       *groupList
}

// recoveryName names the recovery secret, which is OnlyOpen and is absent once the kit is checked.
var (
	recoveryName = Name{Key: KeyRecovery}
	linkName     = Name{Key: KeyLink, Public: true}
	baseName     = Name{Key: KeyBase, Public: true}
	changesName  = Name{Key: KeyChanges, Public: true}
)

// CreateGroup makes a new group with this device as its only member and its admin.
// It makes the device identity, the group key, the group signing key, the recovery
// secret, the create link and the first base, and stores them in one Put. A store
// that holds any item gives CodeKeyExists. The random source of crypto/rand is used.
func CreateGroup(ctx context.Context, store Store, options GroupOptions) (*Group, error) {
	return createGroup(ctx, store, options, rand.Reader)
}

// createGroup is CreateGroup with the random source as a parameter, so that tests can make it fail.
// The reads of random are, in this order: the five identity seeds, the group key,
// the group signing seed, the recovery secret and the person identifier.
func createGroup(ctx context.Context, store Store, options GroupOptions, random io.Reader) (*Group, error) {
	if store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNilStore}
	}
	regions, err := checkOptions(options)
	if err != nil {
		return nil, err
	}

	seeds, public, err := newIdentityKeys(random)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, s := range seeds {
			clear(s)
		}
	}()
	identity := newIdentity(store, firstKeyNumber, public)

	groupKey, err := randomBytes(random, secretLength)
	if err != nil {
		return nil, err
	}
	defer clear(groupKey)
	groupSeed, err := randomBytes(random, seedLength)
	if err != nil {
		return nil, err
	}
	defer clear(groupSeed)
	recoverySecret, err := randomBytes(random, secretLength)
	if err != nil {
		return nil, err
	}
	defer clear(recoverySecret)
	personID, err := randomBytes(random, personLength)
	if err != nil {
		return nil, err
	}

	sessionKey, err := sessionPart(groupKey)
	if err != nil {
		return nil, err
	}
	defer clear(sessionKey)
	check, err := keyCheck(sessionKey)
	if err != nil {
		return nil, err
	}
	signingKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), groupSeed)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("group signing key: %w", err)}
	}
	recoverySigning, recoveryReceiving, err := recoveryPublicKeys(recoverySecret)
	if err != nil {
		return nil, err
	}

	link := createLink{
		admin:             identity.DeviceID(),
		groupSigning:      signingKey.PublicKey().Bytes(),
		recoverySigning:   recoverySigning,
		recoveryReceiving: recoveryReceiving,
	}
	linkBody, err := link.encode()
	if err != nil {
		return nil, err
	}
	groupID := GroupID(objectDigest(labelSignLink, linkBody))
	signedLink, err := signObject(signingKey, labelSignLink, linkBody)
	if err != nil {
		return nil, err
	}

	first := baseBody{
		head: baseHead{
			group:     groupID,
			link:      groupID,
			version:   1,
			keyNumber: firstKeyNumber,
			keyCheck:  check,
		},
		groupName:    options.GroupName,
		relayRegions: regions,
		people:       []personEntry{{id: personID, name: options.PersonName}},
		devices: []deviceEntry{{
			id:            identity.DeviceID(),
			person:        personID,
			name:          options.DeviceName,
			transport:     public[KeyTransport],
			recordSigning: public[KeyRecordSigning],
			receiving1:    public[KeyReceiving1],
			receiving2:    public[KeyReceiving2],
		}},
	}
	baseEncoded, err := first.encode()
	if err != nil {
		return nil, err
	}
	signedBase, err := signObject(signingKey, labelSignBase, baseEncoded)
	if err != nil {
		return nil, err
	}

	list, err := firstList(groupID, linkBody, signedBase)
	if err != nil {
		return nil, err
	}

	items := identityItems(firstKeyNumber, seeds, public)
	items = append(items,
		Item{Name: nameOf(KeyGroup, false, firstKeyNumber), Availability: OnlyOpen, value: groupKey},
		Item{Name: nameOf(KeySessionPart, false, firstKeyNumber), Availability: WhileLocked, value: sessionKey},
		Item{Name: nameOf(KeyGroupSigning, false, 0), Availability: OnlyOpen, value: groupSeed},
		Item{Name: recoveryName, Availability: OnlyOpen, value: recoverySecret},
		Item{Name: linkName, Availability: Public, value: bytes.Clone(signedLink)},
		Item{Name: baseName, Availability: Public, value: bytes.Clone(signedBase)},
	)
	if err := putItems(ctx, store, items); err != nil {
		return nil, err
	}
	return &Group{
		store:      store,
		id:         groupID,
		identity:   identity,
		link:       link,
		signedLink: signedLink,
		list:       &groupList{state: list},
	}, nil
}

// firstList returns the member list of a new group: the create link and its first base, which
// must both be accepted (M-1 to M-13). The changes item is not written for a new group.
func firstList(groupID GroupID, linkBody, signedBase []byte) (*listState, error) {
	link, err := parseLink(linkBody)
	if err != nil {
		return nil, err
	}
	first, err := parseObject(ObjectBase, signedBase)
	if err != nil {
		return nil, err
	}
	id := [identifierLength]byte(groupID)
	state, _, err := newListState(id, id, *link).merge([]*signedObject{first})
	if err != nil {
		return nil, err
	}
	return state, nil
}

// checkOptions checks the options of CreateGroup before any random byte is read.
// It returns a copy of the relay regions in the given order, so that the caller's slice is not changed.
func checkOptions(options GroupOptions) ([]uint16, error) {
	if err := checkText("group name", options.GroupName, maxGroupName); err != nil {
		return nil, err
	}
	if err := checkText("person name", options.PersonName, maxPersonName); err != nil {
		return nil, err
	}
	if err := checkText("device name", options.DeviceName, maxDeviceName); err != nil {
		return nil, err
	}
	return checkRelayRegions(options.RelayRegions)
}

// checkRelayRegions checks relay regions of a group: at most maxRelayRegions, none of them 0, and none
// given twice. It returns a copy in the order given, which is the order of the group (N-29).
func checkRelayRegions(regions []uint16) ([]uint16, error) {
	if len(regions) > maxRelayRegions {
		return nil, invalid("relay regions have %d entries, the limit is %d", len(regions), maxRelayRegions)
	}
	for i, r := range regions {
		if r == 0 {
			return nil, invalid("relay region 0 is not a region")
		}
		if slices.Contains(regions[:i], r) {
			return nil, invalid("relay region %d is given twice", r)
		}
	}
	return slices.Clone(regions), nil
}

// checkText returns an error unless the text is valid UTF-8 and at most limit bytes long.
func checkText(field, text string, limit int) error {
	_, err := appendText(nil, field, text, limit)
	return err
}

// randomBytes reads n bytes from random. A failure gives CodeKeyGeneration, and the partial bytes are overwritten.
func randomBytes(random io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(random, b); err != nil {
		clear(b)
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("random %d bytes: %w", n, err)}
	}
	return b, nil
}

// LoadGroup reads the group of the store and checks that its parts agree (criteria 6 and 7).
// It never calls Put or Delete. A store without a group gives CodeKeyMissing; any
// inconsistency gives CodeKeyMismatch. The group key, the group signing seed and the
// recovery secret are checked only while the group is open, and the recovery secret
// is skipped when it is absent, because the kit was checked (S-6).
func LoadGroup(ctx context.Context, store Store) (*Group, error) {
	if store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNilStore}
	}
	linkSigned, err := readItem(ctx, store, linkName, linkSignedLength)
	if err != nil {
		return nil, err
	}
	link, err := parseCreateLink(linkSigned[:linkBodyLength])
	if err != nil {
		return nil, mismatchError(linkName, err)
	}
	linkBody, err := openObject(link.groupSigning, labelSignLink, linkSigned)
	if err != nil {
		return nil, mismatchError(linkName, err)
	}
	groupID := GroupID(objectDigest(labelSignLink, linkBody))
	groupLink, err := parseLink(linkBody)
	if err != nil {
		return nil, mismatchError(linkName, err)
	}

	baseSigned, err := readItemMax(ctx, store, baseName, maxBaseSigned)
	if err != nil {
		return nil, err
	}
	base, err := parseObject(ObjectBase, baseSigned)
	if err != nil {
		return nil, mismatchError(baseName, err)
	}
	head := base.base.head
	if [identifierLength]byte(groupID) != head.group || [identifierLength]byte(groupID) != head.link {
		return nil, mismatchError(baseName, errBaseOtherGroup)
	}
	if err := base.verify(link.groupSigning); err != nil {
		return nil, mismatchError(baseName, err)
	}

	// The identity is checked by Load. The admin of the link holds the group signing seed;
	// a device that joined holds none, but it must be listed in the member list in force (JG-8).
	identity, err := Load(ctx, store, head.keyNumber)
	if err != nil {
		return nil, err
	}
	isAdmin := identity.DeviceID() == link.admin

	list, err := loadList(ctx, store, groupID, *groupLink, base)
	if err != nil {
		return nil, err
	}
	if _, listed := findDevice(list.list, identity.DeviceID()); !isAdmin && !listed {
		return nil, mismatchError(baseName, errNotListed)
	}

	session, err := readItem(ctx, store, nameOf(KeySessionPart, false, head.keyNumber), sessionPartLength)
	if err != nil {
		return nil, err
	}
	defer clear(session)
	check, err := keyCheck(session)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(check, head.keyCheck) {
		return nil, mismatchError(nameOf(KeySessionPart, false, head.keyNumber), errKeyCheck)
	}

	if err := loadOpenSecrets(ctx, store, head.keyNumber, link, session, isAdmin); err != nil {
		return nil, err
	}
	return &Group{
		store:      store,
		id:         groupID,
		identity:   identity,
		link:       link,
		signedLink: linkSigned,
		list:       &groupList{state: list},
	}, nil
}

// loadList returns the member list in force: the base, merged with the stored changes in
// one call. A missing changes item means that no change was applied since the base (L-5).
// A merge error is blamed on the changes item when the base alone merges, and on the base otherwise.
func loadList(ctx context.Context, store Store, groupID GroupID, link groupLink, base *signedObject) (*listState, error) {
	id := [identifierLength]byte(groupID)
	raw, err := readItemMax(ctx, store, changesName, maxStoredChanges)
	switch codeOf(err) {
	case "":
	case CodeKeyMissing:
		raw = nil
	default:
		return nil, err
	}
	objects := []*signedObject{base}
	if raw != nil {
		changes, err := decodeChanges(raw)
		if err != nil {
			return nil, mismatchError(changesName, err)
		}
		objects = append(objects, changes...)
	}
	state, _, err := newListState(id, id, link).merge(objects)
	if err != nil {
		if _, _, baseErr := newListState(id, id, link).merge([]*signedObject{base}); baseErr != nil {
			return nil, mismatchError(baseName, baseErr)
		}
		return nil, mismatchError(changesName, err)
	}
	if state.base == nil {
		return nil, mismatchError(baseName, errBaseNotInForce)
	}
	return state, nil
}

// loadOpenSecrets checks the group key, the group signing seed and the recovery
// secret against the session part and the link. A secret that is locked is skipped.
// A recovery secret that is absent is skipped too, because the kit was checked.
// The group signing seed is absent on a device that joined the group, so it is
// skipped there; the admin must hold it, and its absence is an error (JG-9).
func loadOpenSecrets(ctx context.Context, store Store, keyNumber uint32, link createLink, session []byte, isAdmin bool) error {
	groupKeyName := nameOf(KeyGroup, false, keyNumber)
	groupKey, err := readItem(ctx, store, groupKeyName, secretLength)
	if err != nil && codeOf(err) != CodeLocked {
		return err
	}
	if err == nil {
		defer clear(groupKey)
		part, err := sessionPart(groupKey)
		if err != nil {
			return err
		}
		defer clear(part)
		if !bytes.Equal(part, session) {
			return mismatchError(groupKeyName, errSessionPart)
		}
	}

	signingName := nameOf(KeyGroupSigning, false, 0)
	seed, err := readItem(ctx, store, signingName, seedLength)
	if err != nil && codeOf(err) != CodeLocked && (isAdmin || codeOf(err) != CodeKeyMissing) {
		return err
	}
	if err == nil {
		defer clear(seed)
		public, err := publicHalf(KeyGroupSigning, seed)
		if err != nil {
			return mismatchError(signingName, err)
		}
		if !bytes.Equal(public, link.groupSigning) {
			return mismatchError(signingName, errGroupSigningKey)
		}
	}

	secret, err := readItem(ctx, store, recoveryName, secretLength)
	switch codeOf(err) {
	case "":
		defer clear(secret)
		matches, err := link.recoveryMatches(secret)
		if err != nil {
			return mismatchError(recoveryName, err)
		}
		if !matches {
			return mismatchError(recoveryName, errRecoveryKeys)
		}
	case CodeLocked, CodeKeyMissing:
		// Locked: nothing to check now. Missing: the kit was checked.
	default:
		return err
	}
	return nil
}

// recoveryMatches reports whether the public keys of a recovery secret are the ones of the link (G-06).
func (l createLink) recoveryMatches(secret []byte) (bool, error) {
	signing, receiving, err := recoveryPublicKeys(secret)
	if err != nil {
		return false, err
	}
	return bytes.Equal(signing, l.recoverySigning) && bytes.Equal(receiving, l.recoveryReceiving), nil
}

// ID returns the identifier of the group (G-04). A nil or zero Group gives the zero identifier.
func (g *Group) ID() GroupID {
	if g == nil {
		return GroupID{}
	}
	return g.id
}

// Identity returns the identity of this device in the group, or nil for a nil or zero Group.
func (g *Group) Identity() *Identity {
	if g == nil {
		return nil
	}
	return g.identity
}

// SignedLink returns a copy of the signed create link of the group, or nil for a nil or zero Group.
func (g *Group) SignedLink() []byte {
	if g == nil {
		return nil
	}
	return bytes.Clone(g.signedLink)
}

// SignedBase returns a copy of the signed base in force, the base of the member list, or nil
// for a nil or zero Group. The base in force changes when Apply accepts a newer base.
func (g *Group) SignedBase() []byte {
	if g == nil || g.list == nil {
		return nil
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	if g.list.state == nil || g.list.state.base == nil {
		return nil
	}
	return bytes.Clone(g.list.state.base.raw)
}

// usable reports whether the Group was made by CreateGroup or LoadGroup.
func (g *Group) usable() error {
	if g == nil || g.store == nil {
		return &Error{Code: CodeInvalidArgument, Err: errGroupNotCreated}
	}
	return nil
}

// KitText returns the recovery kit as text, for printing on paper. It reads the
// recovery secret, which is available only while the group is open, and checks
// that its public keys are those of the link: a wrong kit would make the printed
// paper useless, so a mismatch gives CodeKeyMismatch. KitText may be called again
// until the kit is checked (Q-32). Once the kit is checked the secret is absent
// and KitText gives CodeKeyMissing. The caller erases the returned KitText.
func (g *Group) KitText(ctx context.Context) (*KitText, error) {
	if err := g.usable(); err != nil {
		return nil, err
	}
	secret, err := readItem(ctx, g.store, recoveryName, secretLength)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	matches, err := g.link.recoveryMatches(secret)
	if err != nil {
		return nil, mismatchError(recoveryName, err)
	}
	if !matches {
		return nil, mismatchError(recoveryName, errRecoveryKeys)
	}
	return encodeKitText(secret)
}

// CheckKit checks the kit that a person has typed. The text is decoded (WRONG_KIT
// on any error), its recovery public keys must be those of the link (WRONG_KIT
// otherwise), and only then the recovery secret is deleted from the store (S-8).
// While the group is locked the deletion gives CodeLocked and nothing is erased.
// If the deletion fails, the error is returned and the check can be repeated; a
// repeat after success is no error, because an absent item is no error.
// The caller overwrites typed. CheckKit does not change it.
func (g *Group) CheckKit(ctx context.Context, typed []byte) error {
	if err := g.usable(); err != nil {
		return err
	}
	secret, err := decodeKitText(typed)
	if err != nil {
		return err
	}
	defer clear(secret)
	matches, err := g.link.recoveryMatches(secret)
	if err != nil {
		return err
	}
	if !matches {
		return wrongKit()
	}
	return deleteItem(ctx, g.store, recoveryName)
}

// KitChecked reports whether the kit is checked, that is, whether the store has no
// recovery secret. A group whose secret is kept but locked is not checked, and no
// error is given for it (S-6). A joined device holds no recovery secret and gets true.
func (g *Group) KitChecked(ctx context.Context) (bool, error) {
	if err := g.usable(); err != nil {
		return false, err
	}
	secret, err := readItem(ctx, g.store, recoveryName, secretLength)
	switch codeOf(err) {
	case "":
		clear(secret)
		return false, nil
	case CodeKeyMissing:
		return true, nil
	case CodeLocked:
		return false, nil
	default:
		return false, err
	}
}

// Format writes the identifier of the group for every verb, so that the store and the keys are never printed by reflection.
func (g Group) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "peer.Group(%s)", g.id.String())
}
