package peer

// Inputs: the Group of this device, with its member list in force and its Identity; the
// net.Conn and the context of the caller; the frames of the other device after the proof
// of the group key (LIST_STATE, LIST_PART, LIST_DONE and CONFIRM, frame.go). Outputs: a
// Session whose two devices have exchanged their member lists and then their clocks (Dial and
// Accept), or an
// error with a code of error.go; the objects that are taken are stored by applyAndConfirm
// and Apply. Calls: session.go (open, arrived, receiveFailed,
// answerRefusal, sendRefusal, record, release, transportError), frame.go (encodeFrame,
// readFrame), grouplist.go (applyAndConfirm, Apply), decode.go (parseObject, parseConfirmation),
// object.go (openObject, labelSignConfirmation), memberlist.go (findEntry, isRemoved), and
// bytes, context, encoding/binary, errors, fmt, slices, sync, time and net. Nothing here
// writes to a log.
//
// Obligations of the exchange. The tests in listexchange_test.go name the X-n they pin in their comment:
//   X-1  Dial and Accept close conn on every error, including a nil or zero Group and a nil ctx.
//        A nil conn has nothing to close.
//   X-2  Dial refuses with CODE_INVALID_ARGUMENT, before the handshake, an expected device that is this
//        device or is neither in the member list in force nor removed by it. A removed device is
//        dialled so that it learns of its removal (P-38).
//   X-3  Accept accepts the devices of the member list and the removed devices, except this device.
//   X-4  The frames of stage 2 come in the order LIST_STATE, then LIST_PART or LIST_DONE, then CONFIRM after
//        LIST_DONE. A REMOVAL_NOTICE may come in any of these places, and it is handled as removalsession.go
//        says. Any other frame, and a second LIST_STATE, is CODE_MESSAGE_OUT_OF_ORDER.
//   X-5  A part is checked before memory is reserved for it: a new object starts at offset 0, its total is 1 to
//        the limit of its kind, the kind and total stay fixed within it, the offset is the bytes received, and
//        the session announces at most maxListBytes bytes. A violation is CODE_MALFORMED_MESSAGE, and the
//        peer receives REFUSE 7.
//   X-6  A received link with the digest of the own link is ignored. The create link of this group (its digest
//        is the group identifier) is not stored and ends the exchange with CODE_LIST_DIFFERS, as does a handover
//        or recovery link with another digest. Another create link, or a link of another group, is CODE_WRONG_GROUP
//        and closes.
//   X-7  Nothing received is stored before LIST_DONE of the other device has arrived.
//   X-8  When the link digests are equal and the other device is the administrator, this device sends its own
//        LIST_DONE only after the LIST_DONE of the other device has arrived (G-50).
//   X-9  The objects are taken, and the own CONFIRM is made, in one applyAndConfirm call. The own CONFIRM is
//        written after the own LIST_DONE.
//   X-10 The CONFIRM of the other device must name this group and the other device, and it is verified with the
//        transport key of that device. Its link digest, base digest and key number must equal the own
//        confirmation, else CODE_LIST_DIFFERS without REFUSE (G-49).
//   X-11 After the merge, a device that the list removes gets its REMOVAL_NOTICE, when one is held, and REFUSE 10
//        (DEVICE_REMOVED) instead of CONFIRM, and the writer of the own CONFIRM is stopped (removalsession.go).
//        A device that the list neither lists nor removes gets no REFUSE and CODE_WRONG_DEVICE_KEY.
//   X-12 Each frame received restarts a silence limit of listSilence, and a writer that has not finished
//        listSilence after the last frame counts as silence too. At the end of the limit the session sends
//        REFUSE 8 (TIMED_OUT), closes and gives CODE_TIMED_OUT. The own merge does not count against it.
//   X-13 A failure of the store or of the signing key is a local error: the connection closes and no REFUSE is sent.
//   X-14 The clock stage starts only after both CONFIRM frames, and DATA only after the clock stage (P-29).

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"time"
)

// maxListBytes is the most bytes that one session may announce for its member list (X-5).
const maxListBytes = 33554432

// Signed sizes of the kinds that are sent but not stored yet (KR-039). Their sizes are checked on LIST_PART.
const (
	leaveNoticeSigned = 3382
	keyMessageSigned  = 4628
)

// Wire kinds of the parts that are checked and dropped. They are not ObjectKind values of this package yet.
const (
	kindLeaveNotice = ObjectKind(7)
	kindKeyMessage  = ObjectKind(8)
)

var (
	errListSilent     = errors.New("no complete frame from the other device within the time limit")
	errListStopped    = errors.New("the list exchange has ended")
	errOwnDevice      = errors.New("the expected device is this device")
	errNotInList      = errors.New("the expected device is not in the member list")
	errNoListToSend   = errors.New("the group has no member list yet")
	errPeerRemoved    = errors.New("the other device is removed from the group")
	errPeerUnlisted   = errors.New("the other device is neither listed nor removed")
	errConfirmGroup   = errors.New("the confirmation names another group")
	errConfirmDevice  = errors.New("the confirmation names another device")
	errListDiffers    = errors.New("the member lists differ at the end of the exchange")
	errLinkNotCreate  = errors.New("a create link of another digest is not this group's link")
	errLinkNotInGroup = errors.New("the link names another group")
)

// listRun holds the data of one exchange. The writer goroutine reads view and sends the
// frames, the own LIST_DONE and then the own CONFIRM; the reading goroutine fills the
// channels. The reader never writes, so a peer that writes at the same time cannot block it (X-9).
type listRun struct {
	view       listView
	silence    *silenceTimer
	peerStates chan peerState // the LIST_STATE of the other device, once
	peerDone   chan struct{}  // closed when the LIST_DONE of the other device has arrived
	confirm    chan []byte    // the own CONFIRM, once, after the merge
	writerDone chan struct{}  // closed when the writer has ended
	stop       chan struct{}  // closed when the exchange ends before the own CONFIRM is due
	stopOnce   sync.Once      // closes stop once, from stopWriter
}

// stopWriter closes stop, once. The writer then ends without the own CONFIRM.
func (x *listRun) stopWriter() {
	x.stopOnce.Do(func() { close(x.stop) })
}

// stopped reports whether stop is closed, without waiting.
func (x *listRun) stopped() bool {
	select {
	case <-x.stop:
		return true
	default:
		return false
	}
}

// listView is the part of the list in force that the exchange needs, copied under the lock of the Group.
type listView struct {
	group    [identifierLength]byte
	list     listCopy
	recovery uint32
	serial   uint32
	admin    DeviceID
	link     []byte
	base     []byte
	held     []SignedObject // additions, updates and confirmations, kept aside ones included
	devices  []DeviceID
	removed  []DeviceID
}

// peerState is the LIST_STATE of the other device: the link digest, the base digest and the list digest.
type peerState struct {
	linkDigest, baseDigest, listDigest [identifierLength]byte
}

// Dial opens a session with the device that expected names, and exchanges the member lists
// with it (stage 1 and stage 2), then the clocks (stage 3, X-14). It closes conn on every error
// (X-1). It refuses an expected device that is this device or is not in the member list (X-2).
// The session is open after it returns, and the caller must Close it or cancel ctx. opts change
// the session, for example ShowsOneTimeCodes.
func (g *Group) Dial(ctx context.Context, conn net.Conn, expected DeviceID, opts ...SessionOption) (*Session, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if ctx == nil {
		return nil, invalidArgument(conn, errNilContext)
	}
	v, err := g.exchangeReady()
	if err != nil {
		return nil, invalidArgument(conn, err)
	}
	if expected == g.identity.DeviceID() {
		return nil, invalidArgument(conn, errOwnDevice)
	}
	if !slices.Contains(v.devices, expected) && !slices.Contains(v.removed, expected) {
		return nil, invalidArgument(conn, errNotInList)
	}
	return open(ctx, conn, g.identity, true, map[DeviceID]bool{expected: true}, groupOpts(g, opts), func(s *Session) error {
		return s.exchangeList(ctx, g)
	})
}

// groupOpts returns the options of a session of g: withGroup first, then the options of the caller.
func groupOpts(g *Group, opts []SessionOption) []SessionOption {
	return append([]SessionOption{withGroup(g)}, opts...)
}

// withGroup sets the Group of a session. A session of a group accepts REMOVAL_NOTICE (P-35) and
// checks the removal of the other device against the list of g.
func withGroup(g *Group) SessionOption {
	return func(s *Session) { s.group = g }
}

// Accept opens a session over conn with a device of the group, and exchanges the member lists
// with it (stage 1 and stage 2), then the clocks (stage 3, X-14). It accepts the devices of the member list and the removed
// devices, except this device (X-3). It closes conn on every error (X-1). The removed devices are
// accepted so that the other side learns it is removed (REFUSE 10, X-11). opts are as for Dial.
func (g *Group) Accept(ctx context.Context, conn net.Conn, opts ...SessionOption) (*Session, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if ctx == nil {
		return nil, invalidArgument(conn, errNilContext)
	}
	v, err := g.exchangeReady()
	if err != nil {
		return nil, invalidArgument(conn, err)
	}
	own := g.identity.DeviceID()
	accepted := make(map[DeviceID]bool, len(v.devices)+len(v.removed))
	for _, id := range append(slices.Clone(v.devices), v.removed...) {
		if id != own {
			accepted[id] = true
		}
	}
	return open(ctx, conn, g.identity, false, accepted, groupOpts(g, opts), func(s *Session) error {
		return s.exchangeList(ctx, g)
	})
}

// exchangeReady checks that g can take part in an exchange and returns its view.
func (g *Group) exchangeReady() (listView, error) {
	if err := g.usable(); err != nil {
		return listView{}, err
	}
	if g.identity == nil || g.list == nil {
		return listView{}, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	v, ok := g.viewOfList()
	if !ok {
		return listView{}, &Error{Code: CodeInvalidArgument, Err: errNoListToSend}
	}
	return v, nil
}

// viewOfList copies the list in force under the lock. It returns false while the group has no base.
func (g *Group) viewOfList() (listView, bool) {
	if g == nil || g.list == nil {
		return listView{}, false
	}
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	s := g.list.state
	if s.base == nil {
		return listView{}, false
	}
	head := s.base.base.head
	v := listView{
		group:    s.group,
		list:     listCopy{linkDigest: s.linkDigest, baseVersion: head.version, baseDigest: s.base.digest, keyNumber: head.keyNumber, digest: s.digest()},
		recovery: s.link.recoveryNumber,
		serial:   s.link.serial,
		admin:    s.link.admin,
		link:     bytes.Clone(g.signedLink),
		base:     bytes.Clone(s.base.raw),
	}
	for _, o := range s.changes {
		switch o.kind {
		case ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice:
			v.held = append(v.held, SignedObject{Kind: o.kind, Bytes: bytes.Clone(o.raw)})
		}
	}
	for _, d := range s.list.Devices {
		v.devices = append(v.devices, d.ID)
	}
	for _, r := range s.base.base.removed {
		v.removed = append(v.removed, r.id)
	}
	return v, true
}

// standing reports whether the list in force lists id, and whether it removes id.
func (g *Group) standing(id DeviceID) (listed, removed bool) {
	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	s := g.list.state
	if s.base == nil || s.list == nil {
		return false, false
	}
	listed = slices.ContainsFunc(s.list.Devices, func(d Device) bool { return d.ID == id })
	return listed, isRemoved(s.base.base.removed, id)
}

// exchangeList runs stage 2 on an open session: it sends this device's list, receives the list of the
// other device, takes the objects in one call, and checks the confirmations (X-4 to X-13). On an error
// it ends the session, and on success the session stays open. The clock stage follows in open.
func (s *Session) exchangeList(ctx context.Context, g *Group) error {
	v, err := g.exchangeReady()
	if err != nil {
		return s.failWith(err)
	}
	x := &listRun{
		view:       v,
		peerStates: make(chan peerState, 1),
		peerDone:   make(chan struct{}),
		confirm:    make(chan []byte, 1),
		writerDone: make(chan struct{}),
		stop:       make(chan struct{}),
	}
	x.silence = newSilenceTimer(s.listWait, s.silenced)
	defer x.silence.finish()
	go s.runWriter(x)
	// ok is set only when the own CONFIRM is due. Otherwise the writer is stopped, and a
	// writer that is waiting for the CONFIRM does not send it.
	ok := false
	defer func() {
		if !ok {
			x.stopWriter()
		}
		<-x.writerDone
	}()

	// LIST_STATE of the other device comes first (X-4).
	f, err := s.listFrame(x, onlyListState)
	if err != nil {
		return err
	}
	x.peerStates <- parsePeerState(f.payload)

	// The parts and LIST_DONE. Nothing is stored yet (X-7).
	asm := &listAssembler{group: v.group, linkDigest: v.list.linkDigest}
	for {
		f, err := s.listFrame(x, partOrDone)
		if err != nil {
			return err
		}
		if f.kind == frameListDone {
			if asm.open {
				return s.malformedWith(listMalformed("LIST_DONE inside an object of kind %d", asm.kind))
			}
			break
		}
		if err := asm.part(f.payload); err != nil {
			return s.classify(err)
		}
	}
	close(x.peerDone)

	// The merge is one call. The silence limit is paused during it, so that a slow store
	// write does not count against the other device (X-9, X-12).
	x.silence.disarm()
	signed, list, _, err := g.applyAndConfirm(ctx, asm.objects)
	keysErr := codeOf(err) == KeysMissing
	if err != nil && !keysErr {
		return s.classify(err)
	}
	if err := s.checkStanding(g, x); err != nil {
		return err
	}
	// The writer sends the own CONFIRM after the own LIST_DONE (X-9).
	x.confirm <- signed
	if keysErr {
		// The CONFIRM of the base in force is sent first, then the session ends.
		x.awaitWriter()
		return s.failWith(err)
	}

	// The CONFIRM of the other device (X-10). The silence limit covers the wait for it.
	f, err = s.listFrame(x, onlyConfirm)
	if err != nil {
		return err
	}
	// The limit does not run while this device checks and stores (X-12).
	x.silence.disarm()
	theirs, err := verifyConfirmation(g, s.peer, list, f.payload)
	if err != nil {
		return s.classify(err)
	}
	if _, err := g.Apply(ctx, []SignedObject{{Kind: ObjectConfirmation, Bytes: bytes.Clone(f.payload)}}); err != nil {
		return s.classify(err)
	}
	own, err := parseObject(ObjectConfirmation, signed)
	if err != nil {
		return s.failWith(err)
	}
	if asm.linkDiffers || theirs.link != own.confirmation.link || theirs.baseDigest != own.confirmation.baseDigest ||
		theirs.keyNumber != own.confirmation.keyNumber {
		x.awaitWriter()
		return s.failWith(&Error{Code: CodeListDiffers, Err: errListDiffers})
	}
	// The own CONFIRM has been written unless the writer failed, and then the session has ended.
	ok = true
	x.awaitWriter()
	if err := s.ended(); err != nil {
		s.release()
		return err
	}
	return nil
}

// awaitWriter waits until the writer has ended, within the silence limit (X-12). A peer that does
// not read holds a write for as long as it likes, so the limit must run here: at its end the session
// records TIMED_OUT, sends REFUSE 8 and closes the connection, which ends the write. The limit is
// stopped for good when the writer has ended.
func (x *listRun) awaitWriter() {
	x.silence.arm()
	<-x.writerDone
	x.silence.finish()
}

// checkStanding ends the session when the other device is removed (REFUSE 10, with its notice when one is
// held) or is neither listed nor removed (no REFUSE), as X-11 says. For a removal it first stops the writer
// of stage 2, so that no own CONFIRM follows the refusal, and it returns the error of the removal. It returns
// nil when the other device is listed.
func (s *Session) checkStanding(g *Group, x *listRun) error {
	listed, removed := g.standing(s.peer)
	switch {
	case removed:
		x.stopWriter()
		x.awaitWriter()
		if err := s.ended(); err != nil {
			s.release()
			return err
		}
		payload, _ := g.removalOf(s.peer)
		return s.endRemoved(nil, payload)
	case !listed:
		return s.failWith(&Error{Code: CodeWrongDeviceKey, Err: errPeerUnlisted})
	}
	return nil
}

// verifyConfirmation checks the CONFIRM of the other device: its signature under the transport key of
// that device, its group and its device (X-10). It returns the body of the confirmation.
func verifyConfirmation(g *Group, peer DeviceID, list MemberList, signed []byte) (*confirmationBody, error) {
	var key []byte
	for _, d := range list.Devices {
		if d.ID == peer {
			key = d.TransportKey
		}
	}
	body, err := openObject(key, labelSignConfirmation, signed)
	if err != nil {
		return nil, err
	}
	c, err := parseConfirmation(body)
	if err != nil {
		return nil, err
	}
	if c.group != [identifierLength]byte(g.id) {
		return nil, &Error{Code: WrongGroup, Err: errConfirmGroup}
	}
	if c.device != peer {
		return nil, &Error{Code: CodeWrongDeviceKey, Err: errConfirmDevice}
	}
	return c, nil
}

// listFrame reads one frame of stage 2 and restarts the silence limit (X-12). A failed read or a REFUSE
// ends the session, as in arrived.
func (s *Session) listFrame(x *listRun, allowed func(frameType) bool) (frame, error) {
	x.silence.arm()
	f, err := readFrame(s.tls, s.accepts(allowed))
	if rerr := s.arrived(f, err); rerr != nil {
		return f, rerr
	}
	return f, nil
}

// onlyListState allows LIST_STATE, the first frame of stage 2 (X-4).
func onlyListState(t frameType) bool { return t == frameListState }

// partOrDone allows LIST_PART and LIST_DONE, the frames between LIST_STATE and LIST_DONE (X-4).
func partOrDone(t frameType) bool { return t == frameListPart || t == frameListDone }

// onlyConfirm allows CONFIRM after LIST_DONE (X-4).
func onlyConfirm(t frameType) bool { return t == frameConfirm }

// runWriter is the writer goroutine of stage 2. A failed write ends the session with the write error
// as the cause, unless the session has already ended for another reason.
func (s *Session) runWriter(x *listRun) {
	defer close(x.writerDone)
	err := s.writeList(x)
	if err == nil || errors.Is(err, errListStopped) {
		return
	}
	_ = s.record(s.transportError(err))
	s.release()
}

// writeList sends this device's LIST_STATE, then the objects that the other device lacks, then LIST_DONE,
// and last the own CONFIRM, when the reader has merged (X-9). A non-administrator holds back LIST_DONE
// until the LIST_DONE of the administrator has arrived (X-8).
func (s *Session) writeList(x *listRun) error {
	own := x.view
	if _, err := s.tls.Write(encodeFrame(frameListState, encodeListState(own))); err != nil {
		return err
	}
	var peer peerState
	select {
	case peer = <-x.peerStates:
	case <-x.stop:
		return errListStopped
	}
	if peer.listDigest != own.list.digest {
		if peer.linkDigest != own.list.linkDigest {
			if err := writeObject(frameListPart, ObjectLink, own.link, s.writeFrame); err != nil {
				return err
			}
		}
		if peer.baseDigest != own.list.baseDigest {
			if err := writeObject(frameListPart, ObjectBase, own.base, s.writeFrame); err != nil {
				return err
			}
		}
		for _, o := range own.held {
			// A stopped writer sends no further object: the exchange has ended (X-11).
			if x.stopped() {
				return errListStopped
			}
			if err := writeObject(frameListPart, o.Kind, o.Bytes, s.writeFrame); err != nil {
				return err
			}
		}
	}
	if peer.linkDigest == own.list.linkDigest && s.peer == own.admin {
		select {
		case <-x.peerDone:
		case <-x.stop:
			return errListStopped
		}
	}
	if x.stopped() {
		return errListStopped
	}
	if _, err := s.tls.Write(encodeFrame(frameListDone, nil)); err != nil {
		return err
	}
	select {
	case signed := <-x.confirm:
		_, err := s.tls.Write(encodeFrame(frameConfirm, signed))
		return err
	case <-x.stop:
		return errListStopped
	}
}

// u32Length returns n as the 4-byte length of the wire format. A length that does not fit gives
// CodeInvalidArgument. Callers pass len(...) as uint64, so a negative value cannot arrive.
func u32Length(n uint64) (uint32, error) {
	if n > math.MaxUint32 {
		return 0, invalid("a length of %d bytes does not fit in 4 bytes", n)
	}
	return uint32(n), nil
}

// writeFrame sends one frame of the session in one Write.
func (s *Session) writeFrame(kind frameType, payload []byte) error {
	_, err := s.tls.Write(encodeFrame(kind, payload))
	return err
}

// writeObject splits one object into payloads of the type frame (LIST_PART, or JOIN_PACKAGE in a join) with at
// most 65,000 bytes each, and gives each to write, which sends one frame. Both frame types carry the same
// payload layout.
func writeObject(frame frameType, kind ObjectKind, raw []byte, write func(frameType, []byte) error) error {
	total, err := u32Length(uint64(len(raw)))
	if err != nil {
		return err
	}
	chunk := listPartMaxLength - listPartHeadLength
	for off := 0; off < len(raw); {
		n := min(len(raw)-off, chunk)
		payload := make([]byte, listPartHeadLength+n)
		payload[0] = byte(kind)
		binary.BigEndian.PutUint32(payload[1:5], total)
		binary.BigEndian.PutUint32(payload[5:9], uint32(off))
		copy(payload[listPartHeadLength:], raw[off:off+n])
		if err := write(frame, payload); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// encodeListState returns the 112 bytes of LIST_STATE (G-48).
func encodeListState(v listView) []byte {
	out := make([]byte, listStateLength)
	binary.BigEndian.PutUint32(out[0:4], v.recovery)
	binary.BigEndian.PutUint32(out[4:8], v.serial)
	copy(out[8:40], v.list.linkDigest[:])
	binary.BigEndian.PutUint64(out[40:48], v.list.baseVersion)
	copy(out[48:80], v.list.baseDigest[:])
	copy(out[80:112], v.list.digest[:])
	return out
}

// parsePeerState reads the digests of a LIST_STATE payload. readFrame has checked its length.
func parsePeerState(p []byte) peerState {
	var ps peerState
	copy(ps.linkDigest[:], p[8:40])
	copy(ps.baseDigest[:], p[48:80])
	copy(ps.listDigest[:], p[80:112])
	return ps
}

// listKindLimit returns the largest signed size of an object kind on LIST_PART (X-5), and false for a
// kind that the list does not carry (0 and 9 and above). Kinds 7 and 8 are leave notices and key messages:
// their sizes are checked and they are dropped, because KR-039 is not built.
func listKindLimit(kind ObjectKind) (uint32, bool) {
	switch kind {
	case ObjectLink:
		return linkSignedLength, true
	case ObjectBase:
		return maxBaseSigned, true
	case ObjectAddition:
		return maxAdditionSigned, true
	case ObjectUpdate:
		return maxUpdateSigned, true
	case ObjectConfirmation:
		return signedConfirmationLength, true
	case ObjectRemovalNotice:
		return signedRemovalLength, true
	case kindLeaveNotice:
		return leaveNoticeSigned, true
	case kindKeyMessage:
		return keyMessageSigned, true
	}
	return 0, false
}

// kindSealedKeys is the kind of the sealed key messages of a JOIN_PACKAGE (joinmessage.go). It is
// not a kind of LIST_PART: a normal session refuses it.
const kindSealedKeys = ObjectKind(9)

// joinKindLimit returns the largest size of an object kind in a JOIN_PACKAGE, and false for a kind
// that a join does not carry. A join carries the link, the base and the changes (kinds 1 to 5) and
// one sealed key message of at most joinPackageMaxLength bytes (kind 9).
func joinKindLimit(kind ObjectKind) (uint32, bool) {
	if kind == kindSealedKeys {
		return joinPackageMaxLength, true
	}
	// Kinds 1 to 7 are the list kinds that a join carries (section 12); kind 8 is not in a join package.
	if kind < ObjectLink || kind > kindLeaveNotice || kind == kindKeyMessage {
		return 0, false
	}
	return listKindLimit(kind)
}

// listAssembler collects the LIST_PART frames of the other device into objects (X-5, X-6, X-7). In a
// join (join is set) it collects the JOIN_PACKAGE frames instead, under joinKindLimit.
type listAssembler struct {
	group, linkDigest [identifierLength]byte
	join              bool
	open              bool
	kind              ObjectKind
	total             uint32
	data              []byte
	announced         uint64
	objects           []SignedObject // the objects to take, in arrival order; links are not among them
	linkDiffers       bool           // a handover or recovery link of another digest came; it is not stored
	sealed            []byte         // the sealed key messages of a join, taken once (kind 9)
	sealedSeen        bool
}

// part takes one LIST_PART payload, or one JOIN_PACKAGE payload in a join. The payload is at least
// listPartMinLength bytes long (frame.go).
func (a *listAssembler) part(p []byte) error {
	kind := ObjectKind(p[0])
	total := binary.BigEndian.Uint32(p[1:5])
	offset := binary.BigEndian.Uint32(p[5:9])
	chunk := p[listPartHeadLength:]
	limit, known := listKindLimit(kind)
	if a.join {
		limit, known = joinKindLimit(kind)
	}
	if !known {
		return listMalformed("list part has kind %d", kind)
	}
	if !a.open {
		if offset != 0 {
			return listMalformed("a new object starts at offset %d", offset)
		}
		if total == 0 || total > limit {
			return listMalformed("kind %d has total %d, the limit is %d", kind, total, limit)
		}
		if a.announced+uint64(total) > maxListBytes {
			return listMalformed("the list has more than %d bytes", maxListBytes)
		}
		a.open, a.kind, a.total = true, kind, total
		a.announced += uint64(total)
	} else if kind != a.kind || total != a.total {
		return listMalformed("kind %d with total %d continues kind %d with total %d", kind, total, a.kind, a.total)
	}
	if uint64(offset) != uint64(len(a.data)) {
		return listMalformed("offset %d, but %d bytes were received", offset, len(a.data))
	}
	if uint64(len(a.data))+uint64(len(chunk)) > uint64(a.total) {
		return listMalformed("object of kind %d has more than %d bytes", kind, a.total)
	}
	a.data = append(a.data, chunk...)
	if uint64(len(a.data)) < uint64(a.total) {
		return nil
	}
	raw := a.data
	a.open, a.data = false, nil
	return a.finish(kind, raw)
}

// finish checks a complete object (X-6). An object that does not parse closes the exchange.
func (a *listAssembler) finish(kind ObjectKind, raw []byte) error {
	if kind == kindSealedKeys {
		if a.sealedSeen {
			return listMalformed("join package has more than one sealed key message")
		}
		a.sealedSeen, a.sealed = true, raw
		return nil
	}
	switch kind {
	case ObjectLink:
		so, err := parseObject(ObjectLink, raw)
		if err != nil {
			return err
		}
		if a.join {
			// The create link of a join names the group that is joined (joingroup.go, storeJoined).
			a.objects = append(a.objects, SignedObject{Kind: ObjectLink, Bytes: raw})
			return nil
		}
		if so.digest == a.linkDigest {
			return nil
		}
		// The create link of this group is an earlier link that this device may not hold yet: it is not
		// stored, and the lists differ (X-6).
		if so.digest == a.group {
			a.linkDiffers = true
			return nil
		}
		// A create link has no group field: its digest is the group identifier (decode.go).
		if so.link.kind == linkKindCreate {
			return &Error{Code: WrongGroup, Err: errLinkNotCreate}
		}
		if so.link.group != a.group {
			return &Error{Code: WrongGroup, Err: errLinkNotInGroup}
		}
		a.linkDiffers = true
		return nil
	case ObjectRemovalNotice:
		// A join takes no removal notice: it is size-checked and dropped, and the first normal session
		// of the new device brings it (JS-8).
		if a.join {
			return nil
		}
		fallthrough
	case ObjectBase, ObjectAddition, ObjectUpdate, ObjectConfirmation:
		if _, err := parseObject(kind, raw); err != nil {
			return err
		}
		a.objects = append(a.objects, SignedObject{Kind: kind, Bytes: raw})
		return nil
	}
	// Leave notices and key messages: size-checked above and dropped.
	return nil
}

// listMalformed returns CODE_MALFORMED_MESSAGE for a violation of LIST_PART or of the order of stage 2.
func listMalformed(format string, args ...any) error {
	return &Error{Code: CodeMalformedMessage, Err: fmt.Errorf(format, args...)}
}

// classify ends the session for an error of the exchange. A store or signing failure is a local error
// and sends nothing. Any other error closes the exchange with REFUSE 7 (X-13, G-49).
func (s *Session) classify(err error) error {
	if deviceFailure(err) {
		return s.failWith(err)
	}
	return s.malformedWith(err)
}

// deviceFailure reports whether err is a failure of this device: the store, the key, the node or a canceled
// context. An error that is not a coded one is taken as a failure of this device too.
func deviceFailure(err error) bool {
	var pe *Error
	if !errors.As(err, &pe) {
		return true
	}
	switch pe.Code {
	case CodeStoreFailed, CodeKeyMissing, CodeKeyMismatch, CodeKeyGeneration, CodeLocked, CodeNodeFailed, CodeCanceled:
		return true
	}
	return false
}

// malformedWith ends the session after an error of the other device or of its frames. The local error is the
// final one, and the other device receives REFUSE 7 (MALFORMED_MESSAGE).
func (s *Session) malformedWith(local error) error {
	final := s.record(local)
	s.answerRefusal(CodeMalformedMessage)
	s.release()
	return final
}

// failWith ends the session with a local error and sends nothing.
func (s *Session) failWith(local error) error {
	final := s.record(local)
	s.release()
	return final
}

// silenced is the callback of the silence limit: the session records TIMED_OUT and sends REFUSE 8 from its
// own goroutine, because a write that is blocked may hold the connection for a long time (X-12).
func (s *Session) silenced() {
	_ = s.record(&Error{Code: CodeTimedOut, Err: errListSilent})
	go func() { _ = s.sendRefusal(CodeTimedOut) }()
}

// silenceTimer runs the silence limit of stage 2. arm restarts it, disarm pauses it, and finish stops it for good.
type silenceTimer struct {
	mu    sync.Mutex
	wait  time.Duration
	fire  func()
	timer *time.Timer
	gen   uint64
	done  bool
}

// newSilenceTimer returns a stopped timer that calls fire after wait without an arm.
func newSilenceTimer(wait time.Duration, fire func()) *silenceTimer {
	return &silenceTimer{wait: wait, fire: fire}
}

// arm starts the limit again. An earlier run of the limit does not fire.
func (k *silenceTimer) arm() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.done {
		return
	}
	k.gen++
	gen := k.gen
	if k.timer != nil {
		k.timer.Stop()
	}
	k.timer = time.AfterFunc(k.wait, func() {
		// fire runs under the lock, so that no limit takes effect after disarm or finish has returned.
		k.mu.Lock()
		defer k.mu.Unlock()
		if !k.done && k.gen == gen {
			k.fire()
		}
	})
}

// disarm pauses the limit until the next arm.
func (k *silenceTimer) disarm() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gen++
	if k.timer != nil {
		k.timer.Stop()
	}
}

// finish stops the limit for good.
func (k *silenceTimer) finish() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.done = true
	k.gen++
	if k.timer != nil {
		k.timer.Stop()
	}
}
