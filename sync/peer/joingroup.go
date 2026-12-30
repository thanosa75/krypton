package peer

// Joining a group: the admin lets a new device in, and the new device stores the group.
//
// Inputs: on the admin, the Group with its store, the join opening of the new device (joinOpening, from
// parseJoinOpening) and the Approval of the admin; on the new device, the Identity with its store, the
// GroupID and the DeviceID of the admin that the join code names, and the joinPackage that the admin
// sent. The removal of a device that has not completed takes the DeviceID of that device. Outputs: a
// joinPackage (the signed link, base and changes, and the signed key messages), the Group of the new
// device with the signed confirmation of its base, the list of devices that have not completed
// (NotCompleted), and errors as *Error with codes from error.go. Calls: the member list (listState.merge,
// Group.mergeLocked, Group.commit, Group.Members, verifyConfirmation of listexchange.go, Group.Apply),
// sealKeyMessage, checkKeyMessage and openKeyMessage (keymessage.go), the identity (receivingSeed,
// networkKey, signingKey, PublicKey, newIdentity), readItem, readItemMax, putItems and encodeChanges
// (store.go, grouplist.go), signObject, parseObject, parseCreateLink and openObject (object.go, decode.go),
// and the standard library: bytes, context, crypto/mldsa, crypto/rand, crypto/sha256, errors and slices.
// Nothing here writes to a log. Every secret that a function reads is overwritten before it returns.
//
// Obligations, each pinned by a test in joingroup_test.go (named in the test text):
//   J-1  Only the admin of the link adds a person, completes a join or removes a device that has not
//        completed. The check comes first, and nothing is read or written before it (NotAdmin).
//   J-2  A new person is added only when the approval says NumberConfirmed (CodeInvalidArgument).
//   J-3  An approval names a new person with a name of 1 to 200 bytes of UTF-8, gives each vault of the
//        base in force at most once and only as reader or editor, and names a device that is neither
//        listed nor removed. A group at its limit of devices, people or vault access is refused (LimitExceeded).
//   J-4  The new base has the next version and the new person and device; every other entry of the list
//        in force is kept. It is signed with the group signing key and must be the base in force after merge.
//   J-5  Each key message is sealed to the receiving key of the new device for its kind, signed by the admin
//        with the group signing key. The session part goes with receiving pair 1, the group key and each
//        granted vault key with receiving pair 2; a vault key is sent only for a vault the person may use.
//   J-6  The base, the changes and the key messages are written in one Replace (commit, L-5). A failed
//        write leaves the list in memory as it was.
//   J-7  The key messages that remain are those of devices that have not completed the join. The messages
//        of a device that has completed, or was removed, are dropped from the store.
//   J-8  LoadGroup takes a device that holds no group signing seed only when the device is listed in the
//        base in force (group.go, findDevice). This is what lets a joined device load its group.
//   J-9  LoadGroup takes an absent group signing seed only on a device that is not the admin (group.go).
//   J-10 storeJoined checks the package before anything is written: the create link and the group, the
//        admin, the objects and the base, the identity keys of this device, each key message (recipient,
//        key number, opening, session part, key check, vault keys and their access), and then the own
//        confirmation. Each failure is an error and nothing is written.
//   J-11 storeJoined writes all new items in one Put, so that a failed Put leaves none of them.
//   J-12 completeJoin takes a confirmation only from a device that is listed, and records it through Apply.
//   J-13 NotCompleted lists the devices, except the admin, that have no confirmation of the base in force.
//   J-14 RemoveNotCompleted removes only a device that NotCompleted lists. The removed device is then
//        refused by every session through the standing check of listexchange.go.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
)

// VaultGrant is the role that a new person gets in one shared vault.
type VaultGrant struct {
	Vault VaultID
	Role  Role
}

// Approval is the admin's decision about a new device: the name of the new person, the vaults and
// roles that the person gets, and whether the admin has checked that both devices show the same
// number (NumberConfirmed). The number itself is shown by KR-036.
type Approval struct {
	NumberConfirmed bool
	PersonName      string
	Vaults          []VaultGrant
}

// joinPackage is what the admin sends to a new device: the signed link, the signed base and the
// signed changes that the base depends on, and the signed key messages that carry the keys (J-5).
type joinPackage struct {
	objects []SignedObject
	keys    [][]byte
}

// storedKeyMessage is a signed key message that the admin keeps until the device of its recipient
// has completed the join. The recipient is kept beside the message, so that it can be found.
type storedKeyMessage struct {
	recipient DeviceID
	signed    []byte
}

const (
	// keyMessagesFormat is the format byte of the stored key messages. It belongs to this device only.
	keyMessagesFormat = 1
	// storedKeyMessageLength is the recipient and the signed key message of one stored entry.
	storedKeyMessageLength = DeviceIDLength + keyMessageSigned
	// maxKeyMessagesStored is the largest stored key messages item: two messages for each device of
	// the group, the session part and the group key, and one for each shared vault that the device may use.
	maxKeyMessagesStored = 1 + maxDevices*(2+maxSharedVaults)*storedKeyMessageLength
)

// keyMessagesName names the stored key messages. It is one public item, not numbered.
var keyMessagesName = Name{Key: KeyMessages, Public: true}

var (
	errNumberNotConfirmed  = errors.New("the admin has not confirmed that both devices show the same number")
	errEmptyName           = errors.New("person name is empty")
	errGrantDuplicate      = errors.New("a vault is granted twice")
	errVaultNotInBase      = errors.New("a vault of the approval is not in the base in force")
	errDeviceListed        = errors.New("the device is already listed in the member list in force")
	errJoinRemoved         = errors.New("the device was removed from the group")
	errGroupFull           = errors.New("the group has the most devices, people or vault access that it allows")
	errNewBaseNotAccepted  = errors.New("the new base is not the base in force after merge")
	errNotPending          = errors.New("the device has completed the join, or is not listed")
	errJoinOwnDevice       = errors.New("the admin cannot join or remove its own device")
	errConfirmationRefused = errors.New("the confirmation of the device is refused")
	errPackageRefused      = errors.New("the join package holds an object that the member list refuses")
	errWrongJoinGroup      = errors.New("the create link of the join package names another group")
	errIdentityKeys        = errors.New("the keys of this device differ from the keys that the admin listed")
	errNoVaultKey          = errors.New("the join package lacks a key of a vault that this device may use")
	errVaultNoAccess       = errors.New("the join package holds a key of a vault that this device may not use")
	errDuplicateKey        = errors.New("the join package holds a key twice")
	errKeyMessagesFormat   = errors.New("the stored key messages have an unknown format")
	errKeyMessagesFull     = errors.New("the stored key messages are more than the group allows")
)

// checkAdmin returns nil when this device is the admin of the group (J-1). It runs before any read or write.
func (g *Group) checkAdmin() error {
	if err := g.usable(); err != nil {
		return err
	}
	if g.identity == nil {
		return &Error{Code: CodeInvalidArgument, Err: errGroupNotCreated}
	}
	if g.identity.DeviceID() != g.link.admin {
		return &Error{Code: NotAdmin, Err: errNotAdmin}
	}
	return nil
}

// findDevice returns the device of the list with the identifier, and whether there is one.
func findDevice(list *MemberList, id DeviceID) (Device, bool) {
	if list == nil {
		return Device{}, false
	}
	for _, d := range list.Devices {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

// entryOf returns the entry of a device of the list in force, as a base lists it. The bytes are copies.
func entryOf(d Device) deviceEntry {
	return deviceEntry{
		id:            d.ID,
		person:        bytes.Clone(d.Person[:]),
		name:          d.Name,
		transport:     bytes.Clone(d.TransportKey),
		recordSigning: bytes.Clone(d.RecordSigningKey),
		receiving1:    bytes.Clone(d.ReceivingKey1),
		receiving2:    bytes.Clone(d.ReceivingKey2),
	}
}

// compareDeviceEntries orders the devices of a base by identifier, as encode requires.
func compareDeviceEntries(x, y deviceEntry) int {
	return bytes.Compare(x.id[:], y.id[:])
}

// copyVaults returns the vaults of a base with the access of the people that keep accepts. When person is
// not nil, it also gives person the role of each grant that names the vault. The access stays sorted by person.
func copyVaults(old []sharedVault, keep func(person []byte) bool, grants []VaultGrant, person []byte) []sharedVault {
	out := make([]sharedVault, 0, len(old))
	for _, v := range old {
		nv := sharedVault{id: bytes.Clone(v.id), keyNumber: v.keyNumber, keyPending: v.keyPending}
		for _, a := range v.access {
			if keep(a.person) {
				nv.access = append(nv.access, vaultAccess{person: bytes.Clone(a.person), role: a.role})
			}
		}
		if person != nil {
			for _, gr := range grants {
				if bytes.Equal(v.id, gr.Vault[:]) {
					nv.access = append(nv.access, vaultAccess{person: bytes.Clone(person), role: gr.Role})
				}
			}
		}
		slices.SortFunc(nv.access, func(x, y vaultAccess) int { return bytes.Compare(x.person, y.person) })
		out = append(out, nv)
	}
	return out
}

// baseHasVault reports whether the base holds the vault.
func baseHasVault(base *baseBody, vault VaultID) bool {
	for _, v := range base.vaults {
		if bytes.Equal(v.id, vault[:]) {
			return true
		}
	}
	return false
}

// checkApprovalLocked checks an approval for the device before anything is read (J-2, J-3). The caller
// holds g.list.mu and passes the state in force.
func checkApprovalLocked(cur *listState, dev DeviceID, a Approval) error {
	if !a.NumberConfirmed {
		return &Error{Code: CodeInvalidArgument, Err: errNumberNotConfirmed}
	}
	if err := checkText("person name", a.PersonName, maxPersonName); err != nil {
		return err
	}
	if a.PersonName == "" {
		return &Error{Code: CodeInvalidArgument, Err: errEmptyName}
	}
	if cur == nil || cur.base == nil || cur.list == nil {
		return &Error{Code: CodeInvalidArgument, Err: errBaseNotInForce}
	}
	base := cur.base.base
	granted := make(map[VaultID]bool, len(a.Vaults))
	for _, gr := range a.Vaults {
		if gr.Role != RoleReader && gr.Role != RoleEditor {
			return invalid("vault grant role %d is not reader or editor", gr.Role)
		}
		if granted[gr.Vault] {
			return &Error{Code: CodeInvalidArgument, Err: errGrantDuplicate}
		}
		granted[gr.Vault] = true
		if !baseHasVault(base, gr.Vault) {
			return &Error{Code: CodeInvalidArgument, Err: errVaultNotInBase}
		}
	}
	if _, listed := findDevice(cur.list, dev); listed {
		return &Error{Code: CodeInvalidArgument, Err: errDeviceListed}
	}
	for _, r := range base.removed {
		if r.id == dev {
			return &Error{Code: CodeInvalidArgument, Err: errJoinRemoved}
		}
	}
	if len(cur.list.Devices) >= maxDevices || len(base.people) >= maxPeople {
		return &Error{Code: LimitExceeded, Err: errGroupFull}
	}
	for _, gr := range a.Vaults {
		for _, v := range base.vaults {
			if bytes.Equal(v.id, gr.Vault[:]) && len(v.access) >= maxAccess {
				return &Error{Code: LimitExceeded, Err: errGroupFull}
			}
		}
	}
	return nil
}

// groupSigningKey returns the group signing key of the seed, which the caller clears after use.
func groupSigningKey(seed []byte) (*mldsa.PrivateKey, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, mismatchError(nameOf(KeyGroupSigning, false, 0), err)
	}
	return key, nil
}

// groupSigningSeed reads the group signing seed and checks it against the link (G-06). The caller clears it.
func (g *Group) groupSigningSeed(ctx context.Context) ([]byte, error) {
	name := nameOf(KeyGroupSigning, false, 0)
	seed, err := readItem(ctx, g.store, name, seedLength)
	if err != nil {
		return nil, err
	}
	public, err := publicHalf(KeyGroupSigning, seed)
	if err != nil {
		clear(seed)
		return nil, mismatchError(name, err)
	}
	if !bytes.Equal(public, g.link.groupSigning) {
		clear(seed)
		return nil, mismatchError(name, errGroupSigningKey)
	}
	return seed, nil
}

// signBase encodes a base, signs it with the group signing key and parses it (J-4).
func signBase(key *mldsa.PrivateKey, b baseBody) (*signedObject, error) {
	encoded, err := b.encode()
	if err != nil {
		return nil, err
	}
	signed, err := signObject(key, labelSignBase, encoded)
	if err != nil {
		return nil, err
	}
	return parseObject(ObjectBase, signed)
}

// nextState merges one new base into the state in force (J-4). The base must be the one in force
// afterwards; otherwise the refusal of the merge is returned. The caller holds g.list.mu.
func (g *Group) nextState(obj *signedObject) (*listState, error) {
	next, refusals, err := g.mergeLocked([]*signedObject{obj})
	if err != nil {
		return nil, err
	}
	if next.base == nil || next.base.digest != obj.digest {
		code := CodeInvalidArgument
		if len(refusals) > 0 {
			code = refusals[0].Code
		}
		return nil, &Error{Code: code, Err: errNewBaseNotAccepted}
	}
	return next, nil
}

// keptKeyMessages returns the stored key messages after the change: the messages already stored
// and the ones in add, kept only for the devices of list that have not completed the join (J-7).
// The encoded item is returned for the caller to write. The caller holds g.list.mu.
func (g *Group) keptKeyMessages(ctx context.Context, list *MemberList, add []storedKeyMessage) ([]byte, error) {
	raw, err := readItemMax(ctx, g.store, keyMessagesName, maxKeyMessagesStored)
	switch codeOf(err) {
	case "":
	case CodeKeyMissing:
		raw = nil
	default:
		return nil, err
	}
	held, err := decodeKeyMessages(raw)
	if err != nil {
		return nil, err
	}
	var keep []storedKeyMessage
	for _, m := range append(held, add...) {
		if d, ok := findDevice(list, m.recipient); ok && d.ConfirmedVersion == 0 {
			keep = append(keep, m)
		}
	}
	return encodeKeyMessages(keep)
}

// encodeKeyMessages returns the stored key messages: the format byte, then for each entry its
// recipient and its signed key message. An item with more entries than the group allows gives LimitExceeded.
func encodeKeyMessages(msgs []storedKeyMessage) ([]byte, error) {
	if len(msgs)*storedKeyMessageLength+1 > maxKeyMessagesStored {
		return nil, &Error{Code: LimitExceeded, Err: errKeyMessagesFull}
	}
	out := make([]byte, 0, 1+len(msgs)*storedKeyMessageLength)
	out = append(out, keyMessagesFormat)
	for _, m := range msgs {
		if len(m.signed) != keyMessageSigned {
			return nil, malformed("stored key message has %d bytes, want %d", len(m.signed), keyMessageSigned)
		}
		out = append(out, m.recipient[:]...)
		out = append(out, m.signed...)
	}
	return out, nil
}

// decodeKeyMessages reads the stored key messages. An empty input is an absent item and gives no entries.
// Each entry is parsed, and its recipient must be the recipient that its entry names.
func decodeKeyMessages(b []byte) ([]storedKeyMessage, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if b[0] != keyMessagesFormat {
		return nil, &Error{Code: UnknownFormat, Err: errKeyMessagesFormat}
	}
	body := b[1:]
	if len(body)%storedKeyMessageLength != 0 {
		return nil, malformed("stored key messages have %d bytes after the format byte", len(body))
	}
	n := len(body) / storedKeyMessageLength
	if n > maxDevices*(2+maxSharedVaults) {
		return nil, &Error{Code: LimitExceeded, Err: errKeyMessagesFull}
	}
	out := make([]storedKeyMessage, 0, n)
	for i := range n {
		rec := body[i*storedKeyMessageLength : (i+1)*storedKeyMessageLength]
		var m storedKeyMessage
		copy(m.recipient[:], rec[:DeviceIDLength])
		m.signed = bytes.Clone(rec[DeviceIDLength:])
		parsed, err := parseKeyMessage(m.signed[:keyMessageBodyLength])
		if err != nil {
			return nil, err
		}
		if parsed.recipient != m.recipient {
			return nil, malformed("stored key message names another recipient than its entry")
		}
		out = append(out, m)
	}
	return out, nil
}

// addNewPerson makes the approval of a new device: a new person with the device, the vault access of
// the approval, the next base, and the key messages that carry the group keys to the device (J-1 to J-7).
// The base, the changes and the key messages are written in one Replace. It returns the package that the
// admin sends to the device.
func (g *Group) addNewPerson(ctx context.Context, opening *joinOpening, a Approval) (*joinPackage, error) {
	if err := g.checkAdmin(); err != nil {
		return nil, err
	}
	if opening == nil {
		return nil, invalid("join opening is nil")
	}
	dev := DeviceID(sha256.Sum256(opening.transport))

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if err := checkApprovalLocked(cur, dev, a); err != nil {
		return nil, err
	}

	seed, err := g.groupSigningSeed(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	key, err := groupSigningKey(seed)
	if err != nil {
		return nil, err
	}

	kn := cur.base.base.head.keyNumber
	groupKey, err := readItem(ctx, g.store, nameOf(KeyGroup, false, kn), secretLength)
	if err != nil {
		return nil, err
	}
	defer clear(groupKey)
	session, err := readItem(ctx, g.store, nameOf(KeySessionPart, false, kn), sessionPartLength)
	if err != nil {
		return nil, err
	}
	defer clear(session)
	vaultKeys := make([][]byte, 0, len(a.Vaults))
	defer func() {
		for _, k := range vaultKeys {
			clear(k)
		}
	}()
	for _, gr := range a.Vaults {
		k, err := readItem(ctx, g.store, Name{Key: KeyVault, Vault: gr.Vault, KeyNumber: kn}, secretLength)
		if err != nil {
			return nil, err
		}
		vaultKeys = append(vaultKeys, k)
	}

	personID, err := randomBytes(rand.Reader, personLength)
	if err != nil {
		return nil, err
	}

	old := cur.base.base
	head := old.head
	head.version++
	head.keyCheck = bytes.Clone(old.head.keyCheck)
	devices := make([]deviceEntry, 0, len(cur.list.Devices)+1)
	for _, d := range cur.list.Devices {
		devices = append(devices, entryOf(d))
	}
	devices = append(devices, deviceEntry{
		id:            dev,
		person:        personID,
		name:          opening.name,
		transport:     bytes.Clone(opening.transport),
		recordSigning: bytes.Clone(opening.recordSigning),
		receiving1:    bytes.Clone(opening.receiving1),
		receiving2:    bytes.Clone(opening.receiving2),
	})
	slices.SortFunc(devices, compareDeviceEntries)
	people := slices.Clone(old.people)
	people = append(people, personEntry{id: personID, name: a.PersonName})
	slices.SortFunc(people, func(x, y personEntry) int { return bytes.Compare(x.id, y.id) })
	nb := baseBody{
		head:             head,
		groupName:        old.groupName,
		relayRegions:     slices.Clone(old.relayRegions),
		relayListAddress: old.relayListAddress,
		people:           people,
		devices:          devices,
		vaults:           copyVaults(old.vaults, func([]byte) bool { return true }, a.Vaults, personID),
		removed:          slices.Clone(old.removed),
		cutoffs:          slices.Clone(old.cutoffs),
	}
	obj, err := signBase(key, nb)
	if err != nil {
		return nil, err
	}
	next, err := g.nextState(obj)
	if err != nil {
		return nil, err
	}

	// The key messages (J-5): the session part and the group key, then one for each granted vault.
	id := [identifierLength]byte(g.id)
	admin := g.identity.DeviceID()
	msg := keyMessage{group: id, link: id, kind: keyKindSessionPart, keyNumber: kn, recipient: dev, signerKind: signerKindGroup, signer: admin}
	sessionMsg, err := sealKeyMessage(key, msg, opening.receiving1, session)
	if err != nil {
		return nil, err
	}
	msg.kind = keyKindGroup
	groupMsg, err := sealKeyMessage(key, msg, opening.receiving2, groupKey)
	if err != nil {
		return nil, err
	}
	signed := [][]byte{sessionMsg, groupMsg}
	for i, gr := range a.Vaults {
		msg.kind = keyKindVault
		msg.vault = gr.Vault
		vaultMsg, err := sealKeyMessage(key, msg, opening.receiving2, vaultKeys[i])
		if err != nil {
			return nil, err
		}
		signed = append(signed, vaultMsg)
	}
	add := make([]storedKeyMessage, 0, len(signed))
	for _, s := range signed {
		add = append(add, storedKeyMessage{recipient: dev, signed: s})
	}
	encoded, err := g.keptKeyMessages(ctx, next.list, add)
	if err != nil {
		return nil, err
	}
	if err := g.commit(ctx, cur, next, Item{Name: keyMessagesName, Availability: Public, value: encoded}); err != nil {
		return nil, err
	}

	pkg := &joinPackage{
		objects: []SignedObject{
			{Kind: ObjectLink, Bytes: bytes.Clone(g.signedLink)},
			{Kind: ObjectBase, Bytes: bytes.Clone(obj.raw)},
		},
		keys: signed,
	}
	for _, o := range next.changes {
		switch o.kind {
		case ObjectAddition, ObjectUpdate, ObjectConfirmation:
			pkg.objects = append(pkg.objects, SignedObject{Kind: o.kind, Bytes: bytes.Clone(o.raw)})
		}
	}
	return pkg, nil
}

// completeJoin records the confirmation of the base that a new device sent back (J-12). The device must
// be listed, and the confirmation must be its own, signed with its transport key and naming this group.
func (g *Group) completeJoin(ctx context.Context, dev DeviceID, confirmation []byte) error {
	if err := g.checkAdmin(); err != nil {
		return err
	}
	if dev == g.identity.DeviceID() {
		return &Error{Code: CodeInvalidArgument, Err: errJoinOwnDevice}
	}
	list := g.Members()
	if _, ok := findDevice(list, dev); !ok {
		return &Error{Code: CodeInvalidArgument, Err: errNotListed}
	}
	if _, err := verifyConfirmation(g, dev, *list, confirmation); err != nil {
		return err
	}
	if err := g.usable(); err != nil {
		return err
	}
	parsed, err := parseAll([]SignedObject{{Kind: ObjectConfirmation, Bytes: bytes.Clone(confirmation)}})
	if err != nil {
		return err
	}
	// The confirmation and the pruning of the key messages are written in one commit (J-7).
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	next, refusals, err := g.mergeLocked(parsed)
	if err != nil {
		return err
	}
	if len(refusals) > 0 {
		return &Error{Code: refusals[0].Code, Err: errConfirmationRefused}
	}
	encoded, err := g.keptKeyMessages(ctx, next.list, nil)
	if err != nil {
		return err
	}
	return g.commit(ctx, cur, next, Item{Name: keyMessagesName, Availability: Public, value: encoded})
}

// NotCompleted returns the devices, other than the admin, that have no confirmation of the base in
// force (J-13). It returns nil for a device that is not the admin, and for a group without a base.
func (g *Group) NotCompleted() []Device {
	if g.checkAdmin() != nil {
		return nil
	}
	list := g.Members()
	if list == nil {
		return nil
	}
	var out []Device
	for _, d := range list.Devices {
		if d.ID != g.identity.DeviceID() && d.ConfirmedVersion == 0 {
			out = append(out, d)
		}
	}
	return out
}

// RemoveNotCompleted removes a device that NotCompleted lists (J-14). The new base lists the device as
// removed, with its person when no other device has that person, and the key messages of the device
// are dropped. The group key stays the same: a device that received the key package still holds it, and
// every session refuses the removed device through the standing check. The removal is not announced
// here (KR-038 and KR-039).
func (g *Group) RemoveNotCompleted(ctx context.Context, dev DeviceID) error {
	if err := g.checkAdmin(); err != nil {
		return err
	}
	if dev == g.identity.DeviceID() {
		return &Error{Code: CodeInvalidArgument, Err: errJoinOwnDevice}
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if cur == nil || cur.base == nil || cur.list == nil {
		return &Error{Code: CodeInvalidArgument, Err: errBaseNotInForce}
	}
	gone, ok := findDevice(cur.list, dev)
	if !ok || gone.ConfirmedVersion != 0 {
		return &Error{Code: CodeInvalidArgument, Err: errNotPending}
	}
	old := cur.base.base
	if len(old.removed) >= maxRemoved {
		return &Error{Code: LimitExceeded, Err: errGroupFull}
	}

	personLeft := false
	devices := make([]deviceEntry, 0, len(cur.list.Devices))
	for _, d := range cur.list.Devices {
		if d.ID == dev {
			continue
		}
		devices = append(devices, entryOf(d))
		if d.Person == gone.Person {
			personLeft = true
		}
	}
	people := make([]personEntry, 0, len(old.people))
	for _, p := range old.people {
		if personLeft || !bytes.Equal(p.id, gone.Person[:]) {
			people = append(people, p)
		}
	}
	removed := slices.Clone(old.removed)
	removed = append(removed, removedDevice{
		id:            dev,
		person:        bytes.Clone(gone.Person[:]),
		recordSigning: bytes.Clone(gone.RecordSigningKey),
		lastRecord:    0,
	})
	slices.SortFunc(removed, func(x, y removedDevice) int { return bytes.Compare(x.id[:], y.id[:]) })

	head := old.head
	head.version++
	head.keyCheck = bytes.Clone(old.head.keyCheck)
	nb := baseBody{
		head:             head,
		groupName:        old.groupName,
		relayRegions:     slices.Clone(old.relayRegions),
		relayListAddress: old.relayListAddress,
		people:           people,
		devices:          devices,
		vaults: copyVaults(old.vaults, func(p []byte) bool {
			return personLeft || !bytes.Equal(p, gone.Person[:])
		}, nil, nil),
		removed: removed,
		cutoffs: slices.Clone(old.cutoffs),
	}

	seed, err := g.groupSigningSeed(ctx)
	if err != nil {
		return err
	}
	defer clear(seed)
	key, err := groupSigningKey(seed)
	if err != nil {
		return err
	}
	obj, err := signBase(key, nb)
	if err != nil {
		return err
	}
	next, err := g.nextState(obj)
	if err != nil {
		return err
	}
	encoded, err := g.keptKeyMessages(ctx, next.list, nil)
	if err != nil {
		return err
	}
	return g.commit(ctx, cur, next, Item{Name: keyMessagesName, Availability: Public, value: encoded})
}

// storeJoined checks the join package of the admin and, when all of it holds, stores the group of this
// device in one Put (J-10, J-11). group and inviter are the identifiers that the join code names. It
// returns the group, and the signed confirmation of the base in force, which completeJoin takes on the
// admin. A failed check writes nothing.
func storeJoined(ctx context.Context, id *Identity, group GroupID, inviter DeviceID, pkg *joinPackage) (*Group, []byte, error) {
	if id == nil || id.store == nil {
		return nil, nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if pkg == nil || len(pkg.objects) < 2 {
		return nil, nil, malformed("join package must hold at least a link and a base")
	}
	first := pkg.objects[0]
	if first.Kind != ObjectLink || len(first.Bytes) != linkSignedLength {
		return nil, nil, malformed("join package does not start with the create link")
	}
	signedLink := first.Bytes
	cl, err := parseCreateLink(signedLink[:linkBodyLength])
	if err != nil {
		return nil, nil, err
	}
	linkBody, err := openObject(cl.groupSigning, labelSignLink, signedLink)
	if err != nil {
		return nil, nil, err
	}
	groupID := GroupID(objectDigest(labelSignLink, linkBody))
	if groupID != group {
		return nil, nil, &Error{Code: WrongGroup, Err: errWrongJoinGroup}
	}
	gl, err := parseLink(linkBody)
	if err != nil {
		return nil, nil, err
	}
	if gl.kind != linkKindCreate {
		return nil, nil, malformed("the link of a join is not a create link")
	}
	if cl.admin != inviter {
		return nil, nil, &Error{Code: NotAdmin, Err: errNotAdmin}
	}

	// The objects after the link: one base first, then the changes the base depends on (J-10).
	if pkg.objects[1].Kind != ObjectBase {
		return nil, nil, malformed("the join package does not hold the base after the link")
	}
	objs := make([]*signedObject, 0, len(pkg.objects)-1)
	for i, o := range pkg.objects[1:] {
		if i > 0 && o.Kind == ObjectBase {
			return nil, nil, malformed("the join package holds a second base")
		}
		switch o.Kind {
		case ObjectBase, ObjectAddition, ObjectUpdate, ObjectConfirmation:
		default:
			return nil, nil, malformed("the join package holds an object of kind %v", o.Kind)
		}
		so, err := parseObject(o.Kind, o.Bytes)
		if err != nil {
			return nil, nil, err
		}
		objs = append(objs, so)
	}
	digest := [identifierLength]byte(groupID)
	st, refusals, err := newListState(digest, digest, *gl).merge(objs)
	if err != nil {
		return nil, nil, err
	}
	if len(refusals) > 0 {
		return nil, nil, &Error{Code: refusals[0].Code, Err: errPackageRefused}
	}
	if st.base == nil || st.list == nil {
		return nil, nil, mismatchError(baseName, errBaseNotInForce)
	}
	head := st.base.base.head

	// This device must be listed with the keys that it holds (J-10).
	own := id.DeviceID()
	mine, ok := findDevice(st.list, own)
	if !ok || !bytes.Equal(mine.TransportKey, id.PublicKey(KeyTransport)) ||
		!bytes.Equal(mine.RecordSigningKey, id.PublicKey(KeyRecordSigning)) ||
		!bytes.Equal(mine.ReceivingKey1, id.PublicKey(KeyReceiving1)) ||
		!bytes.Equal(mine.ReceivingKey2, id.PublicKey(KeyReceiving2)) {
		return nil, nil, &Error{Code: IdentityMismatch, Err: errIdentityKeys}
	}

	// The key messages (J-10): each is checked and opened with the receiving key of its kind.
	seed1, err := id.receivingSeed(ctx, KeyReceiving1)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed1)
	seed2, err := id.receivingSeed(ctx, KeyReceiving2)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed2)
	var session, groupKey []byte
	vaults := make(map[VaultID][]byte)
	defer func() {
		clear(session)
		clear(groupKey)
		for _, k := range vaults {
			clear(k)
		}
	}()
	for _, raw := range pkg.keys {
		m, err := checkKeyMessage(raw, digest, digest, cl.groupSigning, own, cl.admin, head.keyNumber)
		if err != nil {
			return nil, nil, err
		}
		switch m.kind {
		case keyKindSessionPart:
			if session != nil {
				return nil, nil, malformed("the join package holds two session parts")
			}
			key, err := openKeyMessage(seed1, m)
			if err != nil {
				return nil, nil, err
			}
			if err := checkLength("session part", key, sessionPartLength); err != nil {
				clear(key)
				return nil, nil, err
			}
			session = key
		case keyKindGroup:
			if groupKey != nil {
				return nil, nil, malformed("the join package holds two group keys")
			}
			key, err := openKeyMessage(seed2, m)
			if err != nil {
				return nil, nil, err
			}
			if err := checkLength("group key", key, secretLength); err != nil {
				clear(key)
				return nil, nil, err
			}
			groupKey = key
		case keyKindVault:
			if m.keyNumber != head.keyNumber {
				return nil, nil, malformed("a vault key has key number %d, want %d", m.keyNumber, head.keyNumber)
			}
			vid := VaultID(m.vault)
			if _, dup := vaults[vid]; dup {
				return nil, nil, &Error{Code: CodeKeyMismatch, Err: errDuplicateKey}
			}
			key, err := openKeyMessage(seed2, m)
			if err != nil {
				return nil, nil, err
			}
			if err := checkLength("vault key", key, secretLength); err != nil {
				clear(key)
				return nil, nil, err
			}
			vaults[vid] = key
		}
	}
	if session == nil || groupKey == nil {
		return nil, nil, malformed("the join package lacks the session part or the group key")
	}
	part, err := sessionPart(groupKey)
	if err != nil {
		return nil, nil, err
	}
	defer clear(part)
	if !bytes.Equal(part, session) {
		return nil, nil, &Error{Code: KeyCheckFailed, Err: errSessionPart}
	}
	check, err := keyCheck(session)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(check, head.keyCheck) {
		return nil, nil, &Error{Code: KeyCheckFailed, Err: errKeyCheck}
	}

	// A vault key is needed for each vault that this device's person may use, and for no other (J-10).
	matched := 0
	for _, v := range st.base.base.vaults {
		vid := VaultID(v.id)
		want := false
		for _, a := range v.access {
			if bytes.Equal(a.person, mine.Person[:]) {
				want = true
			}
		}
		_, has := vaults[vid]
		switch {
		case want && !has:
			return nil, nil, &Error{Code: KeyCheckFailed, Err: errNoVaultKey}
		case !want && has:
			return nil, nil, &Error{Code: NoAccess, Err: errVaultNoAccess}
		case want:
			matched++
		}
	}
	if matched != len(vaults) {
		return nil, nil, &Error{Code: NoAccess, Err: errVaultNoAccess}
	}

	// The network key of the group number is new; the other identity keys are the ones of this device.
	netSeed, err := randomBytes(rand.Reader, seedLength)
	if err != nil {
		return nil, nil, err
	}
	defer clear(netSeed)
	netPub, err := publicHalf(KeyNetwork, netSeed)
	if err != nil {
		return nil, nil, &Error{Code: CodeKeyGeneration, Err: err}
	}

	// This device's confirmation of the base in force (J-10).
	c := confirmationBody{
		group:       digest,
		device:      own,
		link:        digest,
		baseVersion: head.version,
		baseDigest:  st.base.digest,
		keyNumber:   head.keyNumber,
	}
	transportKey, err := id.signingKey(ctx, KeyTransport)
	if err != nil {
		return nil, nil, err
	}
	signed, err := signObject(transportKey, labelSignConfirmation, encodeConfirmation(c))
	if err != nil {
		return nil, nil, err
	}
	conf, err := parseObject(ObjectConfirmation, signed)
	if err != nil {
		return nil, nil, err
	}
	withConf, more, err := st.merge([]*signedObject{conf})
	if err != nil {
		return nil, nil, err
	}
	if len(more) > 0 {
		return nil, nil, &Error{Code: more[0].Code, Err: errConfirmationRefused}
	}
	changes, err := encodeChanges(withConf.changes)
	if err != nil {
		return nil, nil, err
	}

	// One Put: the group items of the key number, the network key of the number, and the list (J-11).
	kn := head.keyNumber
	items := []Item{
		{Name: nameOf(KeyNetwork, false, kn), Availability: secretAvailability(KeyNetwork), value: bytes.Clone(netSeed)},
		{Name: nameOf(KeyNetwork, true, kn), Availability: Public, value: bytes.Clone(netPub)},
		{Name: nameOf(KeyGroup, false, kn), Availability: OnlyOpen, value: bytes.Clone(groupKey)},
		{Name: nameOf(KeySessionPart, false, kn), Availability: WhileLocked, value: bytes.Clone(session)},
		{Name: linkName, Availability: Public, value: bytes.Clone(signedLink)},
		{Name: baseName, Availability: Public, value: bytes.Clone(st.base.raw)},
		{Name: changesName, Availability: Public, value: changes},
	}
	for vid, key := range vaults {
		items = append(items, Item{Name: Name{Key: KeyVault, Vault: vid, KeyNumber: kn}, Availability: OnlyOpen, value: bytes.Clone(key)})
	}
	if err := putItems(ctx, id.store, items); err != nil {
		return nil, nil, err
	}

	public := map[Key][]byte{
		KeyTransport:     id.PublicKey(KeyTransport),
		KeyRecordSigning: id.PublicKey(KeyRecordSigning),
		KeyReceiving1:    id.PublicKey(KeyReceiving1),
		KeyReceiving2:    id.PublicKey(KeyReceiving2),
		KeyNetwork:       netPub,
	}
	g := &Group{
		store:      id.store,
		id:         groupID,
		identity:   newIdentity(id.store, kn, public),
		link:       cl,
		signedLink: bytes.Clone(signedLink),
		list:       &groupList{state: withConf},
	}
	return g, signed, nil
}
