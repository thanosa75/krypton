package peer

// Joining a group: the admin lets a new device in, and the new device stores the group.
//
// Inputs: on the admin, the Group with its store, the join opening of the new device (joinOpening, from
// parseJoinOpening) and the Approval of the admin; on a member, the same with an Approval that sets
// OwnDevice (owndevice.go); on the new device, the Identity with its store, the DeviceID and the joinOpening
// of the inviter (the admin or the member that added the device, whose keys the join commitment binds), and
// the joinPackage that the inviter sent; on the inviter again, the DeviceID and the signed confirmation of a
// device that has completed. The removal of a device that has not completed takes the DeviceID of that
// device. Outputs: a joinPackage (the signed link, base and changes, and the signed key messages), the
// Group of the new device with the signed confirmation of its base, the list of devices that have not
// completed (NotCompleted), and errors as *Error with codes from error.go. Calls: the member list
// (listState.merge, Group.mergeLocked, Group.commit, Group.Members, Group.ownConfirmation, verifyConfirmation
// of listexchange.go), sealKeyMessage, checkKeyMessage, openKeyMessage and parseKeyMessage (keymessage.go),
// the identity (receivingSeed, signingKey, PublicKey, newIdentity), readItem, readItemMax, putItems,
// replaceItems and encodeChanges (store.go, grouplist.go), signObject, parseObject, parseCreateLink,
// parseLink and openObject (object.go, decode.go), checkInviter, checkInviterLocked and isAdmin (owndevice.go),
// and the standard library: bytes, context, crypto/mldsa,
// crypto/rand, crypto/sha256, errors and slices. Nothing here writes to a log. Every secret that a function
// reads is overwritten before it returns.
//
// Obligations, each pinned by a test in joingroup_test.go, or for OD-n in owndevice_test.go (named in the test text):
//   JG-1  Only the admin of the link adds a person and removes a device that has not completed. A member
//         adds a further device of its own person only through an Approval with OwnDevice (owndevice.go), and
//         completes that device's join (checkInviter). The check comes first, and nothing is read or written
//         before it (NotAdmin).
//   JG-2  A new person is added only when the approval says NumberConfirmed (CodeInvalidArgument). An approval
//         with OwnDevice adds no person and grants no vault; a name or a grant with it is refused (CodeInvalidArgument).
//   JG-3  An approval names a new person with a name of 1 to 200 bytes of UTF-8, gives each vault of the
//         base in force at most once and only as reader or editor, and names a device that is neither
//         listed nor removed. A group at its limit of devices (and, for a new person, of people or vault access)
//         is refused (LimitExceeded). An approval with OwnDevice takes the key of each vault that the person
//         of the approving device has in the base. The group key, the session part, the group signing seed (only
//         for the admin) and the key of each vault named by the approval must be readable (CodeLocked while the
//         group is locked, CodeKeyMissing for an absent key). checkApproval does these checks and writes and
//         sends nothing.
//   JG-4  The new base has the next version and the new person and device; every other entry of the list
//         in force is kept, and every addition valid in the list in force is taken in. It is signed with the
//         group signing key and must be the base in force after the merge.
//   JG-5  Each key message is sealed to the receiving key of the new device for its kind and signed with the key
//         that its signer kind names: the admin signs with the group signing key (signer kind 1), and a member
//         that adds a device signs with its record-signing key (signer kind 2, G-31). The session part goes with
//         receiving key 1, the group key and each vault key with receiving key 2. A vault key is sent only for a
//         vault the person may use, and it carries the key number of that vault in the base, which may differ from
//         the group key number.
//   JG-6  The base, the changes and the key messages are written in one Replace (commit, L-5). A failed
//         write leaves the list in memory as it was.
//   JG-7  The key messages that the inviter keeps are those of devices that have not completed the join, as
//         plain signed messages of keyMessageSigned bytes, sorted by recipient in one public item with a
//         format byte. A message of a device that has completed, or was removed, is dropped.
//   JG-8  LoadGroup takes a device that holds no group signing seed only when the device is listed in the
//         member list in force (group.go). This is what lets a joined device load its group, open or locked.
//   JG-9  LoadGroup takes an absent group signing seed only on a device that is not the admin (group.go).
//   JG-10 storeJoined checks the package before anything is written: the create link and its group, the
//         inviter keys (IdentityMismatch), the objects and the base, the identity keys of this device, the
//         inviter itself (joinSigner: the admin, or a member that added this device in the package, NotAdmin),
//         each key message (signer, recipient, key number, opening, session part, key check, vault keys with
//         the key number of their vault and the access of the person), and the own confirmation, which is made
//         as ownConfirmation makes it. Each failure is an error and nothing is written.
//   JG-11 storeJoined writes all new items in one Put, so that a failed Put leaves none of them.
//   JG-12 completeJoin is called by the admin or by a member (checkInviter). It takes a confirmation only from a
//         device that is listed and signed with that device's transport key (verifyConfirmation). It merges the
//         confirmation (mergeLocked) and writes it with the pruned key messages in one commit (commit).
//   JG-13 NotCompleted lists the devices, other than the admin, whose ConfirmedVersion is 0, that is, which have
//         no confirmation under the current link (M-14). A confirmation of an older base keeps the device complete.
//   JG-14 RemoveNotCompleted removes only a device that NotCompleted lists. The removed device is then refused by
//         every session through the standing check of listexchange.go.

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

// Approval is the decision about a new device: the name of the new person, the vaults and roles that the
// person gets, and NumberConfirmed, which states that the person confirmed that both devices show the same
// number (G-53). The number is JoinRequest.Number on this side and JoinOptions.Number on the new device.
// OwnDevice makes the device a further device of the person of the approving device (KR-037): it names no
// person and grants no vault, so PersonName must be empty and Vaults must be empty. A member may only
// approve with OwnDevice; the admin may approve either kind.
type Approval struct {
	NumberConfirmed bool
	PersonName      string
	Vaults          []VaultGrant
	OwnDevice       bool
}

// joinPackage is what the inviter (the admin, or a member for its own person) sends to a new device: the signed link,
// the signed base and the signed changes that the base depends on, and the signed key messages that carry the keys (JG-5).
type joinPackage struct {
	objects []SignedObject
	keys    [][]byte
}

// storedKeyMessage is a signed key message that the inviter keeps until the device of its recipient
// has completed the join. The recipient is kept beside the message, so that it can be found.
type storedKeyMessage struct {
	recipient DeviceID
	signed    []byte
}

// joinedVaultKey is the key of one vault that a join delivers, with the key number of the vault in the base.
type joinedVaultKey struct {
	number uint32
	key    []byte
}

const (
	// keyMessagesFormat is the format byte of the stored key messages. It belongs to this device only.
	keyMessagesFormat = 1
	// maxKeyMessagesStored is the largest stored key messages item: the format byte, and for each device of the
	// group its session part and group key, and one key for each shared vault that a device may use (JG-7).
	maxKeyMessagesStored = 1 + maxDevices*(2+maxSharedVaults)*keyMessageSigned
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
	errInviterKeys         = errors.New("the keys of the inviter differ from the opening that the commitment covers")
	errIdentityKeys        = errors.New("the keys of this device differ from the keys that the admin listed")
	errNoVaultKey          = errors.New("the join package lacks a key of a vault that this device may use")
	errVaultNoAccess       = errors.New("the join package holds a key of a vault that this device may not use")
	errVaultKeyNumber      = errors.New("a vault key of the join package has another key number than its vault in the base")
	errDuplicateKey        = errors.New("the join package holds a key twice")
	errKeyMessagesFormat   = errors.New("the stored key messages have an unknown format")
	errKeyMessagesFull     = errors.New("the stored key messages are more than the group allows")
	errOwnDeviceGrants     = errors.New("an approval of an own device names no person and grants no vault")
)

// checkJoinAdmin returns nil when this device is the admin of the group (JG-1). It runs before any read or write.
func (g *Group) checkJoinAdmin() error {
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

// findVault returns the shared vault of the base with the identifier, and whether there is one.
func findVault(base *baseBody, vault VaultID) (sharedVault, bool) {
	for _, v := range base.vaults {
		if bytes.Equal(v.id, vault[:]) {
			return v, true
		}
	}
	return sharedVault{}, false
}

// personHasAccess reports whether the person has access to the vault in the base.
func personHasAccess(v sharedVault, person []byte) bool {
	for _, a := range v.access {
		if bytes.Equal(a.person, person) {
			return true
		}
	}
	return false
}

// checkApprovalLocked checks an approval for the device before anything is read (JG-2, JG-3). The caller
// holds g.list.mu and passes the state in force.
func checkApprovalLocked(cur *listState, dev DeviceID, a Approval) error {
	if !a.NumberConfirmed {
		return &Error{Code: CodeInvalidArgument, Err: errNumberNotConfirmed}
	}
	if a.OwnDevice {
		if a.PersonName != "" || len(a.Vaults) > 0 {
			return &Error{Code: CodeInvalidArgument, Err: errOwnDeviceGrants}
		}
	} else {
		if err := checkText("person name", a.PersonName, maxPersonName); err != nil {
			return err
		}
		if a.PersonName == "" {
			return &Error{Code: CodeInvalidArgument, Err: errEmptyName}
		}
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
		if _, ok := findVault(base, gr.Vault); !ok {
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
	if len(cur.list.Devices) >= maxDevices || (!a.OwnDevice && len(base.people) >= maxPeople) {
		return &Error{Code: LimitExceeded, Err: errGroupFull}
	}
	for _, gr := range a.Vaults {
		if v, ok := findVault(base, gr.Vault); ok && len(v.access) >= maxAccess {
			return &Error{Code: LimitExceeded, Err: errGroupFull}
		}
	}
	return nil
}

// grantNames returns, for each grant, the name of the key of its vault as the base numbers it. The key number
// is the number of the vault, which may differ from the group key number (JG-5). The grants are checked first.
func grantNames(base *baseBody, grants []VaultGrant) ([]Name, error) {
	names := make([]Name, 0, len(grants))
	for _, gr := range grants {
		v, ok := findVault(base, gr.Vault)
		if !ok {
			return nil, &Error{Code: CodeInvalidArgument, Err: errVaultNotInBase}
		}
		names = append(names, Name{Key: KeyVault, Vault: gr.Vault, KeyNumber: v.keyNumber})
	}
	return names, nil
}

// approvalNamesLocked checks an approval and returns the group key number of the base in force and the name
// of the key of each vault that the approval gives. For a new person these are the granted vaults, in the order
// of the grants. For an own device they are the vaults of the base in which the person of this device has access,
// in the order of the base (KR-037). The caller holds g.list.mu.
func (g *Group) approvalNamesLocked(cur *listState, dev DeviceID, a Approval) (uint32, []Name, error) {
	if err := checkApprovalLocked(cur, dev, a); err != nil {
		return 0, nil, err
	}
	if !a.OwnDevice {
		names, err := grantNames(cur.base.base, a.Vaults)
		if err != nil {
			return 0, nil, err
		}
		return cur.base.base.head.keyNumber, names, nil
	}
	person, err := g.ownPersonLocked(cur)
	if err != nil {
		return 0, nil, err
	}
	var names []Name
	for _, v := range cur.base.base.vaults {
		if personHasAccess(v, person) {
			names = append(names, Name{Key: KeyVault, Vault: VaultID(v.id), KeyNumber: v.keyNumber})
		}
	}
	return cur.base.base.head.keyNumber, names, nil
}

// approvalKeys holds the secrets that an approval reads: the group signing seed, the group key, the session
// part, and the key of each granted vault in the order of the grants. The caller clears them with clear.
type approvalKeys struct {
	seed, groupKey, session []byte
	vaults                  [][]byte
}

// clear overwrites every secret of the approval.
func (k *approvalKeys) clear() {
	clear(k.seed)
	clear(k.groupKey)
	clear(k.session)
	for _, v := range k.vaults {
		clear(v)
	}
}

// readApprovalKeys reads the secrets that an approval needs (JG-3, JG-5). The group signing seed is read only when
// withSeed is set, which is the case on the admin only. On an error nothing is kept.
func (g *Group) readApprovalKeys(ctx context.Context, kn uint32, names []Name, withSeed bool) (*approvalKeys, error) {
	k := &approvalKeys{}
	fail := func(err error) (*approvalKeys, error) {
		k.clear()
		return nil, err
	}
	if withSeed {
		seed, err := g.groupSigningSeed(ctx)
		if err != nil {
			return fail(err)
		}
		k.seed = seed
	}
	groupKey, err := readItem(ctx, g.store, nameOf(KeyGroup, false, kn), secretLength)
	if err != nil {
		return fail(err)
	}
	k.groupKey = groupKey
	session, err := readItem(ctx, g.store, nameOf(KeySessionPart, false, kn), sessionPartLength)
	if err != nil {
		return fail(err)
	}
	k.session = session
	for _, n := range names {
		key, err := readItem(ctx, g.store, n, secretLength)
		if err != nil {
			return fail(err)
		}
		k.vaults = append(k.vaults, key)
	}
	return k, nil
}

// groupSigningKey returns the group signing key of the seed. The caller clears the seed; the key is not clearable.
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

// checkApproval checks an approval for the device the way addNewPerson or addOwnDevice does, and writes and sends
// nothing: the check of the inviter (the admin, or a member for OwnDevice), the approval itself, and the readability
// of every key that the approval needs (JG-1 to JG-3).
func (g *Group) checkApproval(ctx context.Context, dev DeviceID, a Approval) error {
	if a.OwnDevice {
		if err := g.checkInviter(); err != nil {
			return err
		}
	} else if err := g.checkJoinAdmin(); err != nil {
		return err
	}
	g.list.mu.Lock()
	kn, names, err := g.approvalNamesLocked(g.list.state, dev, a)
	g.list.mu.Unlock()
	if err != nil {
		return err
	}
	keys, err := g.readApprovalKeys(ctx, kn, names, g.isAdmin())
	if err != nil {
		return err
	}
	keys.clear()
	return nil
}

// signBase encodes a base, signs it with the group signing key and parses it (JG-4).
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

// nextState merges one new base into the state in force (JG-4). The base must be the one in force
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

// keptKeyMessages returns the stored key messages after the change: the messages already stored and the ones
// in add, kept only for the devices of list that have not completed the join (JG-7). The encoded item is
// returned for the caller to write. The caller holds g.list.mu.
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

// encodeKeyMessages returns the stored key messages: the format byte, then the signed key messages of
// keyMessageSigned bytes each, sorted by recipient and, for one recipient, in the order given (JG-7). The
// recipient is part of each message, so it is not stored beside it. More entries than the group allows give LimitExceeded.
func encodeKeyMessages(msgs []storedKeyMessage) ([]byte, error) {
	if len(msgs)*keyMessageSigned+1 > maxKeyMessagesStored {
		return nil, &Error{Code: LimitExceeded, Err: errKeyMessagesFull}
	}
	sorted := slices.Clone(msgs)
	slices.SortStableFunc(sorted, func(x, y storedKeyMessage) int {
		return bytes.Compare(x.recipient[:], y.recipient[:])
	})
	out := make([]byte, 0, 1+len(sorted)*keyMessageSigned)
	out = append(out, keyMessagesFormat)
	for _, m := range sorted {
		if len(m.signed) != keyMessageSigned {
			return nil, malformed("stored key message has %d bytes, want %d", len(m.signed), keyMessageSigned)
		}
		out = append(out, m.signed...)
	}
	return out, nil
}

// decodeKeyMessages reads the stored key messages. An empty input is an absent item and gives no entries.
// Each entry is a signed key message of keyMessageSigned bytes; its recipient is read from its body.
func decodeKeyMessages(b []byte) ([]storedKeyMessage, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if b[0] != keyMessagesFormat {
		return nil, &Error{Code: UnknownFormat, Err: errKeyMessagesFormat}
	}
	body := b[1:]
	if len(body)%keyMessageSigned != 0 {
		return nil, malformed("stored key messages have %d bytes after the format byte", len(body))
	}
	n := len(body) / keyMessageSigned
	if n > maxDevices*(2+maxSharedVaults) {
		return nil, &Error{Code: LimitExceeded, Err: errKeyMessagesFull}
	}
	out := make([]storedKeyMessage, 0, n)
	for i := range n {
		signed := bytes.Clone(body[i*keyMessageSigned : (i+1)*keyMessageSigned])
		parsed, err := parseKeyMessage(signed[:keyMessageBodyLength])
		if err != nil {
			return nil, err
		}
		out = append(out, storedKeyMessage{recipient: parsed.recipient, signed: signed})
	}
	return out, nil
}

// addNewPerson is the admin's approval of a new device: a new person with the device, the vault access of the
// approval, the next base, and the key messages that carry the group keys to the device (JG-1 to JG-7).
// With OwnDevice the device joins the admin's own person instead: no person is added, the people and the vault
// access stay as they are, no random person identifier is made, and the base still gets the next version.
// The base, the changes and the key messages are written in one Replace. It returns the package that the
// admin sends to the device. On an error nothing is written and the list in memory is unchanged.
func (g *Group) addNewPerson(ctx context.Context, opening *joinOpening, a Approval) (*joinPackage, error) {
	if err := g.checkJoinAdmin(); err != nil {
		return nil, err
	}
	if opening == nil {
		return nil, invalid("join opening is nil")
	}
	dev := DeviceID(sha256.Sum256(opening.transport))
	if err := g.checkApproval(ctx, dev, a); err != nil {
		return nil, err
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	kn, names, err := g.approvalNamesLocked(cur, dev, a)
	if err != nil {
		return nil, err
	}
	keys, err := g.readApprovalKeys(ctx, kn, names, true)
	if err != nil {
		return nil, err
	}
	defer keys.clear()
	key, err := groupSigningKey(keys.seed)
	if err != nil {
		return nil, err
	}

	// An own device joins the person of this admin, which is listed already; a new person gets a random identifier (KR-037).
	person, err := g.ownPersonOrNew(cur, a)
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
		person:        person,
		name:          opening.name,
		transport:     bytes.Clone(opening.transport),
		recordSigning: bytes.Clone(opening.recordSigning),
		receiving1:    bytes.Clone(opening.receiving1),
		receiving2:    bytes.Clone(opening.receiving2),
	})
	slices.SortFunc(devices, compareDeviceEntries)
	people := slices.Clone(old.people)
	if !a.OwnDevice {
		people = append(people, personEntry{id: person, name: a.PersonName})
	}
	slices.SortFunc(people, func(x, y personEntry) int { return bytes.Compare(x.id, y.id) })
	nb := baseBody{
		head:             head,
		groupName:        old.groupName,
		relayRegions:     slices.Clone(old.relayRegions),
		relayListAddress: old.relayListAddress,
		people:           people,
		devices:          devices,
		vaults:           copyVaults(old.vaults, func([]byte) bool { return true }, a.Vaults, person),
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

	signed, err := g.sealJoinMessages(key, signerKindGroup, g.identity.DeviceID(), dev, opening, kn, names, keys)
	if err != nil {
		return nil, err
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
	return g.joinPackageOf(next, signed), nil
}

// ownPersonOrNew returns the person of the device: for an approval of an own device, the person of this device in
// the member list (KR-037); for a new person, a random identifier. The caller holds g.list.mu.
func (g *Group) ownPersonOrNew(cur *listState, a Approval) ([]byte, error) {
	if a.OwnDevice {
		return g.ownPersonLocked(cur)
	}
	return randomBytes(rand.Reader, personLength)
}

// sealJoinMessages seals the key messages of a join to the new device: the session part with receiving key 1,
// then the group key and one key for each name with receiving key 2 (JG-5). Each message is signed with key, and
// names the signer kind and signer that the joining device expects: the admin with its group signing key, or a
// member with its record-signing key. The keys are those of keys, in the order of names. The caller holds g.list.mu.
func (g *Group) sealJoinMessages(key *mldsa.PrivateKey, kind signerKind, signer, recipient DeviceID, opening *joinOpening, kn uint32, names []Name, keys *approvalKeys) ([][]byte, error) {
	id := [identifierLength]byte(g.id)
	msg := keyMessage{group: id, link: id, kind: keyKindSessionPart, keyNumber: kn, recipient: recipient, signerKind: kind, signer: signer}
	sessionMsg, err := sealKeyMessage(key, msg, opening.receiving1, keys.session)
	if err != nil {
		return nil, err
	}
	msg.kind = keyKindGroup
	groupMsg, err := sealKeyMessage(key, msg, opening.receiving2, keys.groupKey)
	if err != nil {
		return nil, err
	}
	out := [][]byte{sessionMsg, groupMsg}
	for i, n := range names {
		msg.kind = keyKindVault
		msg.vault = n.Vault
		msg.keyNumber = n.KeyNumber
		vaultMsg, err := sealKeyMessage(key, msg, opening.receiving2, keys.vaults[i])
		if err != nil {
			return nil, err
		}
		out = append(out, vaultMsg)
	}
	return out, nil
}

// joinPackageOf returns the package that the inviter sends for the state next: the signed link of the group, the
// base in force, the additions, updates and confirmations of the state that the list did not refuse, and the keys (JG-5).
// A refused object that the list keeps aside is left out. The caller holds g.list.mu.
func (g *Group) joinPackageOf(next *listState, keys [][]byte) *joinPackage {
	pkg := &joinPackage{
		objects: []SignedObject{
			{Kind: ObjectLink, Bytes: bytes.Clone(g.signedLink)},
			{Kind: ObjectBase, Bytes: bytes.Clone(next.base.raw)},
		},
		keys: keys,
	}
	for _, o := range next.changes {
		if _, refused := next.codes[o]; refused {
			continue
		}
		switch o.kind {
		case ObjectAddition, ObjectUpdate, ObjectConfirmation:
			pkg.objects = append(pkg.objects, SignedObject{Kind: o.kind, Bytes: bytes.Clone(o.raw)})
		}
	}
	return pkg
}

// completeJoin records the confirmation of the base that a new device sent back (JG-12). The caller is the admin or
// a member (checkInviter). The device must be listed, and the confirmation must be its own: signed with its
// transport key and naming this group. The confirmation and the pruned key messages are written in one commit.
func (g *Group) completeJoin(ctx context.Context, dev DeviceID, confirmation []byte) error {
	if err := g.checkInviter(); err != nil {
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
	parsed, err := parseAll([]SignedObject{{Kind: ObjectConfirmation, Bytes: bytes.Clone(confirmation)}})
	if err != nil {
		return err
	}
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

// NotCompleted returns the devices, other than the admin, whose ConfirmedVersion is 0: they have no
// confirmation under the current link, so they have not completed the join (JG-13). It returns nil for a
// device that is not the admin, and for a group without a base.
func (g *Group) NotCompleted() []Device {
	if g.checkJoinAdmin() != nil {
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

// RemoveNotCompleted removes a device that NotCompleted lists (JG-14). The new base lists the device as removed,
// with its person when no other device has that person, and the key messages of the device are dropped. The
// group key stays the same: a device that received the key package still holds it, and every session refuses
// the removed device through the standing check. The removal is not announced here (KR-038 and KR-039), so
// no key changes and no removal notice are made.
func (g *Group) RemoveNotCompleted(ctx context.Context, dev DeviceID) error {
	if err := g.checkJoinAdmin(); err != nil {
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

	personStays := false
	devices := make([]deviceEntry, 0, len(cur.list.Devices))
	for _, d := range cur.list.Devices {
		if d.ID == dev {
			continue
		}
		devices = append(devices, entryOf(d))
		if d.Person == gone.Person {
			personStays = true
		}
	}
	people := make([]personEntry, 0, len(old.people))
	for _, p := range old.people {
		if personStays || !bytes.Equal(p.id, gone.Person[:]) {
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
			return personStays || !bytes.Equal(p, gone.Person[:])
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

// joinSigner returns the signer that the key messages of a join must have (K-3). When the inviter is the admin, the
// signer is the group signing key of the admin. Otherwise the inviter is a member, and the package must hold an
// addition by that member that adds this device, with this device not yet in the base (G-13, G-56); the signer is then
// the record-signing key of the member (G-31). Any other package is refused with NotAdmin.
func joinSigner(st *listState, admin, inviter, own DeviceID, inviterRecord, groupSigning []byte) (keySigner, error) {
	if inviter == admin {
		return keySigner{kind: signerKindGroup, device: admin, public: groupSigning}, nil
	}
	if findEntry(st.base.base.devices, own) == nil {
		for _, o := range st.changes {
			if o.kind != ObjectAddition || o.addition == nil {
				continue
			}
			if _, refused := st.codes[o]; refused {
				continue
			}
			if o.addition.entry.id == own && o.addition.signer == inviter {
				return keySigner{kind: signerKindRecord, device: inviter, public: inviterRecord}, nil
			}
		}
	}
	return keySigner{}, &Error{Code: NotAdmin, Err: errNotAdmin}
}

// storeJoined checks the join package of the inviter and, when all of it holds, stores the group of this device
// in one Put (JG-10, JG-11). The group comes from the create link of the package. The inviter is the admin, or a
// member that added this device in the package (joinSigner), and the keys of the inviter must be those of
// inviterOpening, the opening that the commitment covers. It returns the group and the signed confirmation of the base in force, which completeJoin
// takes on the inviter. A failed check writes nothing.
func storeJoined(ctx context.Context, id *Identity, inviter DeviceID, inviterOpening *joinOpening, pkg *joinPackage) (*Group, []byte, error) {
	if id == nil || id.store == nil {
		return nil, nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if inviterOpening == nil {
		return nil, nil, invalid("inviter opening is nil")
	}
	if DeviceID(sha256.Sum256(inviterOpening.transport)) != inviter {
		return nil, nil, &Error{Code: IdentityMismatch, Err: errInviterKeys}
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
	gl, err := parseLink(linkBody)
	if err != nil {
		return nil, nil, err
	}
	if gl.kind != linkKindCreate {
		return nil, nil, malformed("the link of a join is not a create link")
	}
	// The objects after the link: one base first, then the changes the base depends on (JG-10).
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

	// The inviter and this device must be listed with the keys that the commitment and this device hold (JG-10).
	own := id.DeviceID()
	mine, ok := findDevice(st.list, own)
	if !ok || !bytes.Equal(mine.TransportKey, id.PublicKey(KeyTransport)) ||
		!bytes.Equal(mine.RecordSigningKey, id.PublicKey(KeyRecordSigning)) ||
		!bytes.Equal(mine.ReceivingKey1, id.PublicKey(KeyReceiving1)) ||
		!bytes.Equal(mine.ReceivingKey2, id.PublicKey(KeyReceiving2)) {
		return nil, nil, &Error{Code: IdentityMismatch, Err: errIdentityKeys}
	}
	theirs, ok := findDevice(st.list, inviter)
	if !ok || !bytes.Equal(theirs.TransportKey, inviterOpening.transport) ||
		!bytes.Equal(theirs.RecordSigningKey, inviterOpening.recordSigning) ||
		!bytes.Equal(theirs.ReceivingKey1, inviterOpening.receiving1) ||
		!bytes.Equal(theirs.ReceivingKey2, inviterOpening.receiving2) {
		return nil, nil, &Error{Code: IdentityMismatch, Err: errInviterKeys}
	}
	signer, err := joinSigner(st, cl.admin, inviter, own, theirs.RecordSigningKey, cl.groupSigning)
	if err != nil {
		return nil, nil, err
	}

	// The key messages (JG-10): each is checked and opened with the receiving key of its kind.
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
	vaults := make(map[VaultID]joinedVaultKey)
	defer func() {
		clear(session)
		clear(groupKey)
		for _, k := range vaults {
			clear(k.key)
		}
	}()
	for _, raw := range pkg.keys {
		m, err := checkKeyMessage(raw, digest, digest, signer, own, head.keyNumber)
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
			vid := VaultID(m.vault)
			if _, dup := vaults[vid]; dup {
				return nil, nil, &Error{Code: CodeKeyMismatch, Err: errDuplicateKey}
			}
			vault, ok := findVault(st.base.base, vid)
			if !ok {
				return nil, nil, &Error{Code: NoAccess, Err: errVaultNoAccess}
			}
			if m.keyNumber != vault.keyNumber {
				return nil, nil, &Error{Code: WrongKeyNumber, Err: errVaultKeyNumber}
			}
			key, err := openKeyMessage(seed2, m)
			if err != nil {
				return nil, nil, err
			}
			if err := checkLength("vault key", key, secretLength); err != nil {
				clear(key)
				return nil, nil, err
			}
			vaults[vid] = joinedVaultKey{number: vault.keyNumber, key: key}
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

	// A vault key is needed for each vault that this device's person may use, and for no other (JG-10).
	for _, v := range st.base.base.vaults {
		vid := VaultID(v.id)
		_, has := vaults[vid]
		switch want := personHasAccess(v, mine.Person[:]); {
		case want && !has:
			return nil, nil, &Error{Code: KeyCheckFailed, Err: errNoVaultKey}
		case !want && has:
			return nil, nil, &Error{Code: NoAccess, Err: errVaultNoAccess}
		}
	}

	// The network key of the group number is the network key that this device made with its identity, under
	// the group key number of the base (JG-10).
	kn := head.keyNumber
	netSeed, err := readItem(ctx, id.store, nameOf(KeyNetwork, false, 0), seedLength)
	if err != nil {
		return nil, nil, err
	}
	defer clear(netSeed)
	netPub := id.PublicKey(KeyNetwork)
	derived, err := publicHalf(KeyNetwork, netSeed)
	if err != nil {
		return nil, nil, mismatchError(nameOf(KeyNetwork, false, 0), err)
	}
	if !bytes.Equal(derived, netPub) {
		return nil, nil, mismatchError(nameOf(KeyNetwork, false, 0), nil)
	}

	// The group of this device, and its confirmation of the base in force, made as ownConfirmation makes it (JG-10).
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
		list:       &groupList{state: st},
	}
	signed, err := g.ownConfirmation(ctx, st)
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
	g.list.state = withConf

	// One Put: the items of the key number of the base, and the list (JG-11). Each vault key has its own number.
	items := []Item{
		{Name: nameOf(KeyNetwork, false, kn), Availability: secretAvailability(KeyNetwork), value: bytes.Clone(netSeed)},
		{Name: nameOf(KeyNetwork, true, kn), Availability: Public, value: bytes.Clone(netPub)},
		{Name: nameOf(KeyGroup, false, kn), Availability: OnlyOpen, value: bytes.Clone(groupKey)},
		{Name: nameOf(KeySessionPart, false, kn), Availability: WhileLocked, value: bytes.Clone(session)},
		{Name: linkName, Availability: Public, value: bytes.Clone(signedLink)},
		{Name: baseName, Availability: Public, value: bytes.Clone(withConf.base.raw)},
		{Name: changesName, Availability: Public, value: changes},
	}
	for _, v := range withConf.base.base.vaults {
		vid := VaultID(v.id)
		k, ok := vaults[vid]
		if !ok {
			continue
		}
		items = append(items, Item{Name: Name{Key: KeyVault, Vault: vid, KeyNumber: k.number}, Availability: OnlyOpen, value: bytes.Clone(k.key)})
	}
	if err := putItems(ctx, id.store, items); err != nil {
		return nil, nil, err
	}
	return g, signed, nil
}
