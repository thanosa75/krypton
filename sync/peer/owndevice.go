package peer

// Adding a further device of one's own person (KR-037). A member that is listed in the base in force adds a device
// of its own person: it signs a stored addition of the device with its record-signing key (G-13, G-56), seals the
// group keys to the device with signer kind 2 (G-31), and sends the join package that the device stores. The admin
// makes the same approval through addNewPerson, with OwnDevice set.
//
// Inputs: the Group of the inviter (the admin or a member), with its store and identity; the joinOpening of the new
// device (from parseJoinOpening) and the Approval, which sets OwnDevice; from the store, the group key, the session
// part and the key of each vault that the person of this device may use, and the record-signing key of this device
// (Identity.signingKey). Outputs: a joinPackage (the signed link, base, additions and key messages, as joinPackageOf
// makes it), and *Error values with codes from error.go. Nothing is written to a log.
// Calls: checkApproval, checkInviterLocked, approvalNamesLocked, readApprovalKeys, sealJoinMessages, keptKeyMessages,
// mergeLocked, commit, joinPackageOf and addNewPerson (joingroup.go), ready and usable (removal.go, group.go),
// signingKey (identity.go), appendDevice, signObject, parseObject and invalid (object.go, decode.go), findDevice and
// findEntry (joingroup.go, memberlist.go), isRemoved (memberlist.go), and the standard library: bytes, context,
// crypto/sha256 and errors.
//
// Obligations, each pinned by a test in owndevice_test.go (named in the test text):
//   OD-1 A member adds a device only when it is listed in the base in force and was not removed. The check comes
//        before any read or write: no base gives CodeInvalidArgument, a removed member gives AdditionByRemovedDevice,
//        and a member that is not listed in the base gives UnknownSigner (checkInviter, checkInviterLocked).
//   OD-2 The addition is signed with the record-signing key of the member and names the person of the member. The
//        base in force does not change, and the list is written with one Replace and no Put (addOwnDevice, commit).
//   OD-3 A refused addition, or an own-device approval that fails any check, writes nothing, and the list in memory
//        keeps its state (addOwnDevice, JG-6).
//   OD-4 The key messages to the new device are signed with signer kind 2 by the member, and the new device accepts
//        them only from that member (sealJoinMessages, joinSigner).
//   OD-5 The admin's own-device approval makes a base with the next version and the same people and access, and
//        the new device gets the vault keys of the person of the admin (addNewPerson).
//   OD-6 The new device's package from a member is refused unless it holds the member's addition of the device, and
//        a package from a member that is not the admin is otherwise refused with NotAdmin (joinSigner).
//   OD-7 A change that the list refused, and that it keeps aside, is not put in the join package, so the new device
//        accepts the package (joinPackageOf).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
)

var (
	errInviterNotInBase   = errors.New("the device is not listed in the base in force, so it cannot add a device")
	errAdditionRefused    = errors.New("the member list refuses the addition of the device")
	errAdditionNotApplied = errors.New("the member list does not list the device with the person of the inviter after the addition")
)

// isAdmin reports whether this device is the admin of the link. It is false for a Group without an identity.
func (g *Group) isAdmin() bool {
	return g.identity != nil && g.identity.DeviceID() == g.link.admin
}

// checkInviter returns nil when this device may invite a device: it is the admin, or a member that the base in force
// lists and that was not removed (OD-1). It takes the lock only for a member.
func (g *Group) checkInviter() error {
	if err := g.ready(); err != nil {
		return err
	}
	if g.isAdmin() {
		return nil
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	return g.checkInviterLocked(g.list.state)
}

// checkInviterLocked checks that this device, which is not the admin, may invite a device under the state in force:
// the base must be in force, the device must not be removed by it, and it must be listed in the base (OD-1). The
// caller holds g.list.mu.
func (g *Group) checkInviterLocked(cur *listState) error {
	if cur == nil || cur.base == nil || cur.list == nil {
		return &Error{Code: CodeInvalidArgument, Err: errBaseNotInForce}
	}
	own := g.identity.DeviceID()
	base := cur.base.base
	if isRemoved(base.removed, own) {
		return &Error{Code: AdditionByRemovedDevice, Err: errJoinRemoved}
	}
	if findEntry(base.devices, own) == nil {
		return &Error{Code: UnknownSigner, Err: errInviterNotInBase}
	}
	return nil
}

// ownPersonLocked returns a copy of the person of this device in the member list in force. A device that is not
// listed gives CodeInvalidArgument. The caller holds g.list.mu.
func (g *Group) ownPersonLocked(cur *listState) ([]byte, error) {
	if g.identity == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errGroupNotCreated}
	}
	d, ok := findDevice(cur.list, g.identity.DeviceID())
	if !ok {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotListed}
	}
	return bytes.Clone(d.Person[:]), nil
}

// admit makes the approval of a new device. The admin, and any approval that is not an own-device approval, goes to
// addNewPerson, which refuses an approval that a member makes for a new person (NotAdmin). A member's own-device
// approval goes to addOwnDevice.
func (g *Group) admit(ctx context.Context, opening *joinOpening, a Approval) (*joinPackage, error) {
	if err := g.ready(); err != nil {
		return nil, err
	}
	if !a.OwnDevice || g.isAdmin() {
		return g.addNewPerson(ctx, opening, a)
	}
	return g.addOwnDevice(ctx, opening, a)
}

// addOwnDevice makes a member's approval of a further device of its own person (OD-2, OD-3, OD-4). It stores the
// signed addition of the device, seals the group keys to it with signer kind 2, and writes the list and the key
// messages in one commit. It returns the package for the device. On an error nothing is written.
func (g *Group) addOwnDevice(ctx context.Context, opening *joinOpening, a Approval) (*joinPackage, error) {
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
	if err := g.checkInviterLocked(cur); err != nil {
		return nil, err
	}
	kn, names, err := g.approvalNamesLocked(cur, dev, a)
	if err != nil {
		return nil, err
	}
	keys, err := g.readApprovalKeys(ctx, kn, names, false)
	if err != nil {
		return nil, err
	}
	defer keys.clear()
	recordKey, err := g.identity.signingKey(ctx, KeyRecordSigning)
	if err != nil {
		return nil, err
	}
	own := g.identity.DeviceID()
	person, err := g.ownPersonLocked(cur)
	if err != nil {
		return nil, err
	}

	body := additionBody{
		group:  [identifierLength]byte(g.id),
		signer: own,
		entry: deviceEntry{
			id:            dev,
			person:        person,
			name:          opening.name,
			transport:     bytes.Clone(opening.transport),
			recordSigning: bytes.Clone(opening.recordSigning),
			receiving1:    bytes.Clone(opening.receiving1),
			receiving2:    bytes.Clone(opening.receiving2),
		},
	}
	encoded, err := body.encode()
	if err != nil {
		return nil, err
	}
	signed, err := signObject(recordKey, labelSignAddition, encoded)
	if err != nil {
		return nil, err
	}
	obj, err := parseObject(ObjectAddition, signed)
	if err != nil {
		return nil, err
	}
	next, _, err := g.mergeLocked([]*signedObject{obj})
	if err != nil {
		return nil, err
	}
	if code, refused := next.codes[obj]; refused {
		return nil, &Error{Code: code, Err: errAdditionRefused}
	}
	if d, ok := findDevice(next.list, dev); !ok || !bytes.Equal(d.Person[:], person) {
		return nil, &Error{Code: CodeInvalidArgument, Err: errAdditionNotApplied}
	}

	keyMessages, err := g.sealJoinMessages(recordKey, signerKindRecord, own, dev, opening, kn, names, keys)
	if err != nil {
		return nil, err
	}
	add := make([]storedKeyMessage, 0, len(keyMessages))
	for _, s := range keyMessages {
		add = append(add, storedKeyMessage{recipient: dev, signed: s})
	}
	kept, err := g.keptKeyMessages(ctx, next.list, add)
	if err != nil {
		return nil, err
	}
	if err := g.commit(ctx, cur, next, Item{Name: keyMessagesName, Availability: Public, value: kept}); err != nil {
		return nil, err
	}
	return g.joinPackageOf(next, keyMessages), nil
}

// encode returns the body of an addition: the format byte, the group identifier, the signer device and the device
// entry, in the layout that parseAddition reads.
func (a additionBody) encode() ([]byte, error) {
	body := []byte{objectFormat}
	body = append(body, a.group[:]...)
	body = append(body, a.signer[:]...)
	return appendDevice(body, a.entry)
}
