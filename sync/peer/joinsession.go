package peer

// The join session of a new device (PEER_GROUPS_SPEC section 12, G-51 to G-56). It runs over its own
// listener, with ALPN krypton-join, and it takes no part in a session of a group.
//
// Inputs: the Group of the inviting device with its Identity, and the Invitation that holds the code (the
// inviter); the net.Conn and the context of the caller; the JoinOptions of the new device: its Identity, the
// joining code, the device identifier of the inviter, the name, and two hooks of the person at the new device
// (Ready and Confirm). The administrator's answer is an Approval, given to JoinRequest.Approve. Outputs: a
// *JoinRequest on the inviting side once both openings have been exchanged, whose Approve, NumbersDiffer and
// Reject end the join; the *Group of the new device after its package is stored; or an *Error of error.go
// with a code. Calls: negotiateWith and joinExporterValue (session.go, proof.go) with joinProfile, the frames
// of frame.go (encodeFrame, readFrame, limits), the messages of joinmessage.go (openings, commitments,
// decisions, sealed keys), the code of joincode.go (NewcomerProof, InviterProof, Code), the invitation of
// invitation.go (Prove, Open, Err, OnEnd, deadline), writeObject and listAssembler of listexchange.go,
// checkApproval, addNewPerson and completeJoin of joingroup.go, storeJoined, and the clock and timers of
// settings.go. Nothing here writes to a log. The code, the keys and the openings are not in any error text or
// in Format.
//
// Obligations. The tests in joinsession_test.go name the JS-n they pin in their comment.
//   JS-1  The join runs only over a connection with ALPN krypton-join and any device certificate. A session
//         connection does not carry a join, and a join connection does not carry a session (joinProfile).
//   JS-2  The messages come in the order of section 12: JOIN_PROOF of the newcomer, JOIN_PROOF of the
//         inviter, JOIN_COMMIT of both, the JOIN_OPEN of the newcomer after the inviter's commitment and the
//         JOIN_OPEN of the inviter after the newcomer's commitment, then JOIN_DECISION, JOIN_READY,
//         JOIN_PACKAGE and JOIN_DONE. Any other frame at a point is CODE_MESSAGE_OUT_OF_ORDER, and
//         REFUSE 6 is sent for it.
//   JS-3  Before the approval the inviting side sends nothing of the group. Its JOIN_OPEN carries only its
//         opening, which has no device name and no key of the group.
//   JS-4  The inviter takes the code before the invitation is used, and calls Join.Open before it sends its
//         JOIN_OPEN, so that the code is used up once the opening has gone out (G-55).
//   JS-5  A commitment must equal SHA-256 of the label and the exporter and the opening that arrives; a
//         different one is CODE_COMMITMENT_MISMATCH.
//   JS-6  The transport key of an opening must be the key of the certificate of the other device, whose
//         identifier is the hash of that key; otherwise CODE_IDENTITY_MISMATCH. The inviter's opening has no
//         device name.
//   JS-7  The approval is checked (checkApproval) before JOIN_DECISION 1 is sent. Without a confirmed number, or
//         with a check that fails, no decision is sent and the request stays open.
//   JS-8  The package is sent as JOIN_PACKAGE frames: the signed objects in the order of addNewPerson, then the
//         sealed key messages of kind 9 last. The sealed keys are opened only with the joining code and the
//         exporter of this connection. The inviter stores the new device only after JOIN_READY (G-56).
//   JS-9  The newcomer sends JOIN_DECISION 2 or 3 only, and it stores nothing when it does; the inviter ends
//         with NUMBERS_DIFFER or JOIN_REJECTED when it receives one.
//   JS-10 A failure of this device (the store, a cancel, the app's close) is a local error: the connection
//         closes and no REFUSE is sent. A protocol error with a number is sent as REFUSE (P-73).
//   JS-11 A join that does not send JOIN_OPEN ends with the invitation (G-55): the answer time of the request is
//         the later of the end of the invitation and joinTimeAfterProof after the proof. When it passes, the
//         inviter sends JOIN_DECISION 4 and ends with TIMED_OUT.
//   JS-12 A failed connection, or a cut at any message, ends the join. Before JOIN_DONE it stores nothing on either
//         side. A cut at JOIN_DONE leaves the new device with its group, while the inviting side has not confirmed
//         it, so it lists the device as not completed (JG-13 in joingroup.go).
//   JS-13 Format and LogValue of JoinOptions, JoinRequest and the code show no key, code, opening or name.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	// joinBuffer is the number of frames that the reader of a join holds for its owner. An honest
	// other side sends one frame at a time, so a small buffer never fills.
	joinBuffer = 8
	// joinOptionsHidden and joinRequestHidden are the text that Format and LogValue give, so that no verb shows a secret.
	joinOptionsHidden = "join options (hidden)"
	joinRequestHidden = "join request (hidden)"
)

var (
	// errNilInvitation is the cause of CodeInvalidArgument when the inviter gives no invitation.
	errNilInvitation = errors.New("invitation is nil")
	// errJoinLimit is the cause of CodeTimedOut when the other device does not send its next message in time.
	errJoinLimit = errors.New("the other device did not answer within the time limit")
	// errJoinEnded is returned by a call to a request that has ended.
	errJoinEnded = errors.New("the join request has ended")
	// errAnswered is returned when the request has been answered already.
	errAnswered = errors.New("the join request is answered already")
	// errRejected is the cause of JOIN_REJECTED when the person at the inviting device rejects the newcomer.
	errRejected = errors.New("the person at the inviting device rejected the newcomer")
	// errNumbersDiffer is the cause of NUMBERS_DIFFER.
	errNumbersDiffer = errors.New("the numbers of the two devices differ")
	// errNewcomerRejected is the cause of JOIN_REJECTED when the newcomer's JOIN_DECISION says so.
	errNewcomerRejected = errors.New("the person at the new device rejected the join")
	// errInviterProof is the cause of WRONG_CODE when the inviter's proof is not the one of the code.
	errInviterProof = errors.New("the inviter's proof of the joining code is wrong")
	// errCommitment is the cause of COMMITMENT_MISMATCH.
	errCommitment = errors.New("the commitment does not match the opening")
	// errOpeningKey is the cause of IDENTITY_MISMATCH when an opening holds a key of another device.
	errOpeningKey = errors.New("the transport key of the opening is not the key of the other device")
	// errOpeningName is the cause of MALFORMED_MESSAGE when the inviter's opening has a device name.
	errOpeningName = errors.New("the inviter's opening has a device name")
	// errJoinOutOfOrder is the cause of MESSAGE_OUT_OF_ORDER for a message that the stage does not allow.
	errJoinOutOfOrder = errors.New("the message is not allowed at this point of the join")
)

// JoinOptions are the settings of a join on the new device. Identity is the identity of the new device, whose
// keys exist before the join. Code is the joining code that the person has typed. Inviter is the identifier of
// the device that shows the code, and the join is refused with WRONG_DEVICE_KEY when another device answers.
// DeviceName is the name that the new device gets (0 to 100 bytes of UTF-8). Ready is called after the own keys
// are stored and before JOIN_READY is sent (section 12); an error ends the join. Confirm is called after both
// openings have been checked, when the person compares the two numbers (G-53): nil means that they match. An
// error ends the join: a NUMBERS_DIFFER error sends JOIN_DECISION 2, and any other error sends JOIN_DECISION 3.
// Nil Ready and Confirm do nothing.
type JoinOptions struct {
	Identity   *Identity
	Code       JoinCode
	Inviter    DeviceID
	DeviceName string
	Ready      func() error
	Confirm    func() error
}

// Format writes a fixed text for every verb, so that no verb shows the code or the name (JS-13).
func (o JoinOptions) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, joinOptionsHidden)
}

// LogValue gives the same fixed text to slog.
func (o JoinOptions) LogValue() slog.Value {
	return slog.StringValue(joinOptionsHidden)
}

// joinHook is called for each join frame that is sent (sent is true) or received, before it is used. A
// non-nil error ends the join at that point. The tests use it to cut a join at each message (JS-12).
type joinHook func(sent bool, kind frameType, payload []byte) error

// readResult is one read of the reader goroutine of a join: a frame or the error that ended the reading.
type readResult struct {
	f   frame
	err error
}

// joinConn is one connection of a join: the session that holds the TLS connection, the exporter of the
// connection, and the reader goroutine. The reader reads every join frame into frames, so that a write of
// either side is never held up by a read of the other side, and the owner of the join takes the frames in
// order. A call to end or finish stops the reader and waits until it has returned.
type joinConn struct {
	s        *Session
	exporter [joinIdentifierLen]byte
	frames   chan readResult
	quit     chan struct{}
	exited   chan struct{}
	haltOnce sync.Once
	hook     joinHook
}

// joinWire is the set of frame types of a join: JOIN_PROOF to JOIN_DONE (section 12). REFUSE is accepted by
// readFrame at any time. Every other type gives CODE_MESSAGE_OUT_OF_ORDER here (JS-2).
func joinWire(t frameType) bool {
	return t >= frameJoinProof && t <= frameJoinDone
}

// startJoinConn runs the TLS handshake of a join with joinProfile, and starts the reader. A dialler is the
// newcomer. The caller must call finish or end, which close the connection. On an error the connection is closed.
func startJoinConn(ctx context.Context, conn net.Conn, id *Identity, dialler bool, clock Clock, hook joinHook) (*joinConn, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if ctx == nil {
		return nil, invalidArgument(conn, errNilContext)
	}
	if id == nil || id.store == nil {
		return nil, invalidArgument(conn, errNotCreated)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	hctx, cancel := context.WithTimeout(ctx, handshakeLimit)
	defer cancel()
	tc, peer, err := negotiateWith(hctx, conn, id, dialler, joinProfile())
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, handshakeError(ctx, hctx, err)
	}
	raw, err := joinExporterValue(tc.ConnectionState())
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, handshakeError(ctx, hctx, err)
	}
	defer clear(raw)
	s := &Session{
		tls: tc, raw: conn, ctx: ctx, stop: stop, peer: peer, dialler: dialler,
		proofWait: proofLimit, closeWait: closeLimit, listWait: listSilence, clockWait: clockLimit, clock: clock,
	}
	j := &joinConn{
		s: s, frames: make(chan readResult, joinBuffer), quit: make(chan struct{}), exited: make(chan struct{}), hook: hook,
	}
	copy(j.exporter[:], raw)
	go j.read()
	return j, nil
}

// read is the reader goroutine. It stops after the first error, which it sends too, or when the join halts.
func (j *joinConn) read() {
	defer close(j.exited)
	for {
		f, err := readFrame(j.s.tls, joinWire)
		select {
		case j.frames <- readResult{f: f, err: err}:
		case <-j.quit:
			return
		}
		if err != nil {
			return
		}
	}
}

// halt stops the reader from delivering more frames. It is safe to call more than once.
func (j *joinConn) halt() {
	j.haltOnce.Do(func() { close(j.quit) })
}

// incoming takes one read of the reader. An error, or a REFUSE of the other side, ends the session as
// receiveFailed and arrived say. Otherwise the hook sees the frame.
func (j *joinConn) incoming(res readResult) (frame, error) {
	if err := j.s.arrived(res.f, res.err); err != nil {
		return frame{}, err
	}
	if j.hook != nil {
		if err := j.hook(false, res.f.kind, res.f.payload); err != nil {
			return frame{}, err
		}
	}
	return res.f, nil
}

// send writes one join frame. The hook may stop it first. A failed write is mapped by transportError.
func (j *joinConn) send(kind frameType, payload []byte) error {
	if j.hook != nil {
		if err := j.hook(true, kind, payload); err != nil {
			return err
		}
	}
	if err := j.s.ended(); err != nil {
		return err
	}
	if _, err := j.s.tls.Write(encodeFrame(kind, payload)); err != nil {
		return j.s.transportError(err)
	}
	return nil
}

// want waits for the next frame, which must have the kind given. limit is closed when the time for the
// message has passed; a nil limit never passes. A frame of another kind is CODE_MESSAGE_OUT_OF_ORDER.
func (j *joinConn) want(limit <-chan struct{}, kind frameType) (frame, error) {
	select {
	case res := <-j.frames:
		f, err := j.incoming(res)
		if err != nil {
			return frame{}, err
		}
		if f.kind != kind {
			return frame{}, &Error{Code: CodeMessageOutOfOrder, Err: fmt.Errorf("type %d where type %d is expected", f.kind, kind)}
		}
		return f, nil
	case <-j.s.ctx.Done():
		return frame{}, &Error{Code: CodeCanceled, Err: j.s.ctx.Err()}
	case <-limit:
		return frame{}, &Error{Code: CodeTimedOut, Err: errJoinLimit}
	}
}

// end ends the join with err, and returns the error that ends it (JS-10). The first error is the final one.
// A protocol error with a number is sent as REFUSE, and the connection then closes once the other side has
// closed or closeLimit has passed. Any other error closes at once. The reader has stopped when end returns.
func (j *joinConn) end(err error) error {
	j.halt()
	s := j.s
	s.mu.Lock()
	prior := s.final
	s.mu.Unlock()
	if prior != nil {
		s.release()
		<-j.exited
		return prior
	}
	final := s.record(err)
	var pe *Error
	if errors.As(err, &pe) && !deviceFailure(err) {
		if _, ok := wireCode(pe.Code); ok {
			timer := s.sendRefusal(pe.Code)
			<-j.exited
			timer.Stop()
			return final
		}
	}
	s.release()
	<-j.exited
	return final
}

// finish ends a join that completed (JOIN_DONE, or the JOIN_OPEN exchange of a join that is not needed
// any more). It closes the connection without an error and waits for the reader.
func (j *joinConn) finish() {
	j.halt()
	j.s.release()
	<-j.exited
}

// want_ is the name used by the stage checks of this file for a frame that must have the kind given.
// It is want without a limit.
func expectKind(f frame, kind frameType) error {
	if f.kind != kind {
		return &Error{Code: CodeMessageOutOfOrder, Err: errJoinOutOfOrder}
	}
	return nil
}

// timeLimit returns a channel that is closed when d has passed on clock, and the stop function of the timer.
func timeLimit(clock Clock, d time.Duration) (<-chan struct{}, func() bool) {
	ch := make(chan struct{})
	stop := clock.AfterFunc(d, func() { close(ch) })
	return ch, stop
}

// ownOpening returns the opening of an identity, with a new random nonce (G-52).
func ownOpening(id *Identity, name string) (*joinOpening, error) {
	o := &joinOpening{
		name:          name,
		transport:     id.PublicKey(KeyTransport),
		recordSigning: id.PublicKey(KeyRecordSigning),
		receiving1:    id.PublicKey(KeyReceiving1),
		receiving2:    id.PublicKey(KeyReceiving2),
	}
	if _, err := io.ReadFull(rand.Reader, o.nonce[:]); err != nil {
		return nil, fmt.Errorf("opening nonce: %w", err)
	}
	return o, nil
}

// checkOpeningKey checks that the transport key of an opening is the key of the other device (JS-6).
func checkOpeningKey(o *joinOpening, peer DeviceID) error {
	if DeviceID(sha256.Sum256(o.transport)) != peer {
		return &Error{Code: IdentityMismatch, Err: errOpeningKey}
	}
	return nil
}

// JoinGroup joins the group of the inviting device over conn as the new device, and returns the group once
// the package is stored. It runs the whole join of section 12 with the options given. It closes conn on every
// error. A JOIN_DECISION of the inviting side that is not 1 ends it with the error of its code.
func JoinGroup(ctx context.Context, conn net.Conn, o JoinOptions) (*Group, error) {
	return joinGroup(ctx, conn, o, systemClock{}, nil)
}

// joinGroup is JoinGroup with the clock of its timers and a hook for the frames (tests). See JS-2 and JS-12.
func joinGroup(ctx context.Context, conn net.Conn, o JoinOptions, clock Clock, hook joinHook) (*Group, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if ctx == nil {
		return nil, invalidArgument(conn, errNilContext)
	}
	if o.Identity == nil {
		return nil, invalidArgument(conn, errNotCreated)
	}
	own, err := ownOpening(o.Identity, o.DeviceName)
	if err != nil {
		return nil, invalidArgument(conn, err)
	}
	ownBytes, err := own.encode()
	if err != nil {
		return nil, invalidArgument(conn, err)
	}
	j, err := startJoinConn(ctx, conn, o.Identity, true, clock, hook)
	if err != nil {
		return nil, err
	}
	// JS-1 and G-51: the certificate must be the one of the inviter. Nothing is sent before this check.
	if j.s.peer != o.Inviter {
		return nil, j.end(&Error{Code: CodeWrongDeviceKey, Err: errUnexpectedDevice})
	}
	exporter := j.exporter
	binding := JoinBinding{Exporter: exporter, Newcomer: [joinIdentifierLen]byte(o.Identity.DeviceID()), Inviter: [joinIdentifierLen]byte(o.Inviter)}
	mac, err := o.Code.NewcomerProof(binding)
	if err != nil {
		return nil, j.end(err)
	}
	limit, stop := timeLimit(clock, proofLimit)
	defer func() { stop() }()

	// JS-2: proof, proof, commitment, commitment, opening, opening.
	if err := j.send(frameJoinProof, mac); err != nil {
		return nil, j.end(err)
	}
	f, err := j.want(limit, frameJoinProof)
	if err != nil {
		return nil, j.end(err)
	}
	inviterMAC, err := o.Code.InviterProof(binding)
	if err != nil {
		return nil, j.end(err)
	}
	if !hmac.Equal(f.payload, inviterMAC) {
		return nil, j.end(&Error{Code: WrongCode, Err: errInviterProof})
	}
	commitOwn := joinCommitment(labelJoinCommitNewcomer, exporter, ownBytes)
	if err := j.send(frameJoinCommit, commitOwn[:]); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(limit, frameJoinCommit)
	if err != nil {
		return nil, j.end(err)
	}
	commitInviter := f.payload
	if err := j.send(frameJoinOpen, ownBytes); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(limit, frameJoinOpen)
	if err != nil {
		return nil, j.end(err)
	}
	if want := joinCommitment(labelJoinCommitInviter, exporter, f.payload); !hmac.Equal(want[:], commitInviter) {
		return nil, j.end(&Error{Code: CommitmentMismatch, Err: errCommitment})
	}
	inviterOpening, err := parseJoinOpening(f.payload)
	if err != nil {
		return nil, j.end(err)
	}
	if inviterOpening.name != "" {
		return nil, j.end(&Error{Code: CodeMalformedMessage, Err: errOpeningName})
	}
	if err := checkOpeningKey(inviterOpening, j.s.peer); err != nil {
		return nil, j.end(err)
	}

	// The person compares the numbers (G-53). A failed check gives JOIN_DECISION 2 or 3 (JS-9).
	if o.Confirm != nil {
		if err := o.Confirm(); err != nil {
			d, cause := joinRejected, &Error{Code: JoinRejected, Err: errNewcomerRejected}
			var pe *Error
			if errors.As(err, &pe) && pe.Code == NumbersDiffer {
				d, cause = joinNumbersDiffer, &Error{Code: NumbersDiffer, Err: errNumbersDiffer}
			}
			if serr := j.send(frameJoinDecision, []byte{d}); serr != nil {
				return nil, j.end(serr)
			}
			return nil, j.end(cause)
		}
	}
	// The inviter's answer. A JOIN_DECISION of 2 or 3 from the inviter is the same error as the newcomer's own.
	f, err = j.want(nil, frameJoinDecision)
	if err != nil {
		return nil, j.end(err)
	}
	d, err := parseJoinDecision(f.payload, false)
	if err != nil {
		return nil, j.end(err)
	}
	switch uint8(d) {
	case joinNumbersDiffer:
		return nil, j.end(&Error{Code: NumbersDiffer, Err: errNumbersDiffer})
	case joinRejected:
		return nil, j.end(&Error{Code: JoinRejected, Err: errRejected})
	case joinInvitationEnded:
		return nil, j.end(&Error{Code: InvitationEnded, Err: errJoinEnded})
	}

	// JOIN_READY follows the own keys (section 12): the person sets the master password in Ready.
	if o.Ready != nil {
		if err := o.Ready(); err != nil {
			return nil, j.end(err)
		}
	}
	if err := j.send(frameJoinReady, nil); err != nil {
		return nil, j.end(err)
	}
	// JS-8: the package is the objects, then the sealed keys, which come last and are taken once.
	asm := &listAssembler{join: true}
	for !asm.sealedSeen {
		f, err := j.want(nil, frameJoinPackage)
		if err != nil {
			return nil, j.end(err)
		}
		if err := asm.part(f.payload); err != nil {
			return nil, j.end(err)
		}
	}
	keys, err := openJoinKeys(o.Code, exporter, asm.sealed)
	if err != nil {
		return nil, j.end(err)
	}
	pkg := &joinPackage{objects: asm.objects, keys: keys}
	g, conf, err := storeJoined(ctx, o.Identity, o.Inviter, inviterOpening, pkg)
	if err != nil {
		return nil, j.end(err)
	}
	if err := j.send(frameJoinDone, conf); err != nil {
		return nil, j.end(err)
	}
	j.finish()
	return g, nil
}

// JoinRequest is a join of a new device on the inviting side, after both openings have been exchanged. The
// person at this device answers it once with Approve, NumbersDiffer or Reject. The request is over when the
// answer has been sent and the join completed, or when the join ends in another way (Done, Err).
type JoinRequest struct {
	g       *Group
	inv     *Invitation
	join    *Join
	j       *joinConn
	code    JoinCode
	device  DeviceID
	name    string
	opening *joinOpening

	// wake is signalled when the invitation ends. limit is closed when the answer time has passed; it is nil
	// once the approval is sent. stopLimit stops its timer.
	wake      chan struct{}
	limit     <-chan struct{}
	stopLimit func() bool
	answers   chan *joinAnswer

	// The fields below are used by the loop only, except that Done and Err read done and err.
	stage   joinStage
	pending *joinAnswer
	mu      sync.Mutex
	err     error
	done    chan struct{}
}

// joinStage is the stage of a request in the loop.
type joinStage int

const (
	stageWaiting joinStage = iota // the openings are done; the person has not answered
	stageReady                    // the approval is sent; JOIN_READY is awaited
	stageDone                     // the package is sent; JOIN_DONE is awaited
)

// joinAnswerKind is the kind of the person's answer.
type joinAnswerKind int

const (
	answerApprove joinAnswerKind = iota
	answerReject
	answerNumbersDiffer
)

// joinAnswer is one answer of the person, with the channel of its result.
type joinAnswer struct {
	ctx      context.Context
	kind     joinAnswerKind
	approval Approval
	reply    chan error
}

// AcceptJoin runs the join of section 12 over conn with a new device that has the code of inv, and returns
// the request once both openings have been exchanged and checked. It closes conn on every error. The code is
// used up when the inviter's opening is sent (JS-4). g must be a group of this device, normally the one of the
// administrator; the check of the administrator is made when the person approves (JS-7).
func (g *Group) AcceptJoin(ctx context.Context, conn net.Conn, inv *Invitation) (*JoinRequest, error) {
	return acceptJoin(ctx, conn, g, inv, nil)
}

// acceptJoin is AcceptJoin with a hook for the frames (tests).
func acceptJoin(ctx context.Context, conn net.Conn, g *Group, inv *Invitation, hook joinHook) (*JoinRequest, error) {
	if inv == nil {
		return nil, invalidArgument(conn, errNilInvitation)
	}
	if err := g.usable(); err != nil {
		return nil, invalidArgument(conn, err)
	}
	j, err := startJoinConn(ctx, conn, g.identity, false, inv.clock, hook)
	if err != nil {
		return nil, err
	}
	own := g.identity.DeviceID()
	exporter := j.exporter
	code, err := inv.Code()
	if err != nil {
		return nil, j.end(err)
	}
	limit, stopPre := timeLimit(inv.clock, proofLimit)
	defer func() { stopPre() }()

	// JS-2: the newcomer's proof first. The invitation checks it (G-55), and a wrong one counts as a failure.
	f, err := j.want(limit, frameJoinProof)
	if err != nil {
		return nil, j.end(err)
	}
	binding := JoinBinding{Exporter: exporter, Newcomer: [joinIdentifierLen]byte(j.s.peer), Inviter: [joinIdentifierLen]byte(own)}
	join, err := inv.Prove(binding, f.payload)
	if err != nil {
		return nil, j.end(err)
	}
	wake := make(chan struct{}, 1)
	inv.OnEnd(func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	inviterMAC, err := code.InviterProof(binding)
	if err != nil {
		return nil, j.end(err)
	}
	ownOp, err := ownOpening(g.identity, "")
	if err != nil {
		return nil, j.end(err)
	}
	ownBytes, err := ownOp.encode()
	if err != nil {
		return nil, j.end(err)
	}
	if err := j.send(frameJoinProof, inviterMAC); err != nil {
		return nil, j.end(err)
	}
	commitOwn := joinCommitment(labelJoinCommitInviter, exporter, ownBytes)
	if err := j.send(frameJoinCommit, commitOwn[:]); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(limit, frameJoinCommit)
	if err != nil {
		return nil, j.end(err)
	}
	commitNew := f.payload
	// JS-4: the code is used up here, before JOIN_OPEN is sent (G-55).
	if err := join.Open(); err != nil {
		return nil, j.end(err)
	}
	if err := j.send(frameJoinOpen, ownBytes); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(limit, frameJoinOpen)
	if err != nil {
		return nil, j.end(err)
	}
	// JS-5: the commitment of the newcomer covers the opening that has now arrived.
	if want := joinCommitment(labelJoinCommitNewcomer, exporter, f.payload); !hmac.Equal(want[:], commitNew) {
		return nil, j.end(&Error{Code: CommitmentMismatch, Err: errCommitment})
	}
	newOp, err := parseJoinOpening(f.payload)
	if err != nil {
		return nil, j.end(err)
	}
	// JS-6: the newcomer's key is the key of its certificate.
	if err := checkOpeningKey(newOp, j.s.peer); err != nil {
		return nil, j.end(err)
	}

	d := join.deadline().Sub(inv.clock.Now())
	limitAnswer, stopLimit := timeLimit(inv.clock, d)
	r := &JoinRequest{
		g: g, inv: inv, join: join, j: j, code: code, device: j.s.peer, name: newOp.name, opening: newOp,
		wake: wake, limit: limitAnswer, stopLimit: stopLimit, answers: make(chan *joinAnswer), done: make(chan struct{}),
	}
	go r.run()
	return r, nil
}

// Device returns the identifier of the new device, which the handshake has checked.
func (r *JoinRequest) Device() DeviceID {
	return r.device
}

// DeviceName returns the name that the new device has given itself. It is checked as UTF-8 text.
func (r *JoinRequest) DeviceName() string {
	return r.name
}

// Done returns a channel that is closed when the request has ended.
func (r *JoinRequest) Done() <-chan struct{} {
	return r.done
}

// Err returns the error that ended the request: nil while it is open and after an approval that completed.
func (r *JoinRequest) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// Format writes a fixed text for every verb, so that no verb shows the device or the name (JS-13).
func (r *JoinRequest) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, joinRequestHidden)
}

// LogValue gives the same fixed text to slog.
func (r *JoinRequest) LogValue() slog.Value {
	return slog.StringValue(joinRequestHidden)
}

// Approve approves the new device with the administrator's approval a. The checks of the approval come
// first (JS-7): a failed check returns its error, sends nothing, and leaves the request open. Then
// JOIN_DECISION 1 is sent, the new device is stored once its JOIN_READY has come (G-56), the package is
// sent, and the JOIN_DONE of the new device completes the join (JS-8). The result is nil when it completes.
func (r *JoinRequest) Approve(ctx context.Context, a Approval) error {
	return r.ask(&joinAnswer{ctx: ctx, kind: answerApprove, approval: a})
}

// Reject ends the request with JOIN_DECISION 3. The new device learns JOIN_REJECTED.
func (r *JoinRequest) Reject(ctx context.Context) error {
	return r.ask(&joinAnswer{ctx: ctx, kind: answerReject})
}

// NumbersDiffer ends the request with JOIN_DECISION 2, because the person found that the numbers of the two
// devices differ (G-53). The invitation ends with it, and the member list stays unchanged.
func (r *JoinRequest) NumbersDiffer(ctx context.Context) error {
	return r.ask(&joinAnswer{ctx: ctx, kind: answerNumbersDiffer})
}

// ask hands an answer to the loop and waits for its result.
func (r *JoinRequest) ask(a *joinAnswer) error {
	a.reply = make(chan error, 1)
	select {
	case r.answers <- a:
	case <-r.done:
		return r.ended()
	case <-a.ctx.Done():
		return &Error{Code: CodeCanceled, Err: a.ctx.Err()}
	}
	return <-a.reply
}

// ended returns the error of an ended request, or a fixed error when the request completed.
func (r *JoinRequest) ended() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	return &Error{Code: InvitationEnded, Err: errJoinEnded}
}

// run is the loop of the request. It owns the connection until it ends, and then records the result.
func (r *JoinRequest) run() {
	err := r.loop()
	r.stopLimit()
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
	close(r.done)
}

// loop waits for the person's answer and for the frames of the newcomer, and it ends the join at the first
// event that ends it: a frame out of order, a decision of the newcomer, the end of the invitation, the answer
// time, the context, or the completion.
func (r *JoinRequest) loop() error {
	for {
		select {
		case res := <-r.j.frames:
			f, err := r.j.incoming(res)
			if err != nil {
				return r.finish(r.j.end(err))
			}
			if done, err := r.frame(f); done {
				return r.finish(err)
			}
		case <-r.wake:
			if err := r.join.Err(); err != nil {
				return r.finish(r.close(err))
			}
		case <-r.limit:
			return r.finish(r.close(&Error{Code: TimedOut, Err: errJoinLimit}))
		case <-r.j.s.ctx.Done():
			return r.finish(r.j.end(&Error{Code: CodeCanceled, Err: r.j.s.ctx.Err()}))
		case a := <-r.answers:
			if done, err := r.answer(a); done {
				return r.finish(err)
			}
		}
	}
}

// finish gives the result to the answer that is waiting, if there is one, and returns the result.
func (r *JoinRequest) finish(err error) error {
	if r.pending != nil {
		r.pending.reply <- err
		r.pending = nil
	}
	return err
}

// close ends the join when the invitation ends or the answer time passes. Before the approval it sends
// JOIN_DECISION 4 (JS-11), and after it the connection just closes.
func (r *JoinRequest) close(cause error) error {
	if r.stage != stageWaiting {
		return r.j.end(cause)
	}
	_, final := r.refuseWith(joinInvitationEnded, cause)
	return final
}

// refuseWith sends JOIN_DECISION d and ends the request with cause. It returns the reply for the caller of
// an answer, which is nil when the decision was sent, and the error that ended the request. A failed send
// ends the request with the send error, and that error is the reply too.
func (r *JoinRequest) refuseWith(d uint8, cause error) (reply, final error) {
	if err := r.j.send(frameJoinDecision, []byte{d}); err != nil {
		final = r.j.end(err)
		return final, final
	}
	return nil, r.j.end(cause)
}

// answer handles one answer of the person. It reports done when the request has ended. A check that fails
// is returned to the caller, and the request stays open (JS-7).
func (r *JoinRequest) answer(a *joinAnswer) (bool, error) {
	if r.stage != stageWaiting {
		a.reply <- &Error{Code: InvitationEnded, Err: errAnswered}
		return false, nil
	}
	switch a.kind {
	case answerReject:
		reply, final := r.refuseWith(joinRejected, &Error{Code: JoinRejected, Err: errRejected})
		a.reply <- reply
		return true, final
	case answerNumbersDiffer:
		reply, final := r.refuseWith(joinNumbersDiffer, &Error{Code: NumbersDiffer, Err: errNumbersDiffer})
		a.reply <- reply
		return true, final
	}
	if err := r.join.Err(); err != nil {
		_, final := r.refuseWith(joinInvitationEnded, err)
		a.reply <- final
		return true, final
	}
	if err := r.g.checkApproval(a.ctx, r.device, a.approval); err != nil {
		a.reply <- err
		return false, nil
	}
	if err := r.j.send(frameJoinDecision, []byte{joinApproved}); err != nil {
		err = r.j.end(err)
		a.reply <- err
		return true, err
	}
	r.stage = stageReady
	r.limit = nil
	r.stopLimit()
	r.pending = a
	return false, nil
}

// frame handles one frame of the newcomer, by the stage of the request. It reports done when the request
// has ended, with the error of the end (nil on completion).
func (r *JoinRequest) frame(f frame) (bool, error) {
	switch r.stage {
	case stageWaiting:
		// Before the approval the newcomer may only refuse with JOIN_DECISION 2 or 3 (JS-9).
		if f.kind != frameJoinDecision {
			return true, r.j.end(&Error{Code: CodeMessageOutOfOrder, Err: errJoinOutOfOrder})
		}
		d, err := parseJoinDecision(f.payload, true)
		if err != nil {
			return true, r.j.end(err)
		}
		if uint8(d) == joinNumbersDiffer {
			return true, r.j.end(&Error{Code: NumbersDiffer, Err: errNumbersDiffer})
		}
		return true, r.j.end(&Error{Code: JoinRejected, Err: errNewcomerRejected})
	case stageReady:
		if err := expectKind(f, frameJoinReady); err != nil {
			return true, r.j.end(err)
		}
		// G-56: the new device is stored after its JOIN_READY, and then the package is sent (JS-8).
		pkg, err := r.g.addNewPerson(r.pending.ctx, r.opening, r.pending.approval)
		if err != nil {
			return true, r.j.end(err)
		}
		if err := r.sendPackage(pkg); err != nil {
			return true, r.j.end(err)
		}
		r.stage = stageDone
		return false, nil
	default:
		if err := expectKind(f, frameJoinDone); err != nil {
			return true, r.j.end(err)
		}
		if err := r.g.completeJoin(r.pending.ctx, r.device, f.payload); err != nil {
			return true, r.j.end(err)
		}
		r.j.finish()
		return true, nil
	}
}

// sendPackage sends the objects of the package, then the sealed keys (JS-8). The code seals the keys with the
// exporter of this connection.
func (r *JoinRequest) sendPackage(pkg *joinPackage) error {
	for _, obj := range pkg.objects {
		if r.j.hook != nil {
			if err := r.j.hook(true, frameJoinPackage, obj.Bytes); err != nil {
				return err
			}
		}
		if err := writeObject(r.j.s, frameJoinPackage, obj.Kind, obj.Bytes); err != nil {
			return r.j.s.transportError(err)
		}
	}
	sealed, err := sealJoinKeys(r.code, r.j.exporter, pkg.keys)
	if err != nil {
		return err
	}
	if r.j.hook != nil {
		if err := r.j.hook(true, frameJoinPackage, sealed); err != nil {
			return err
		}
	}
	if err := writeObject(r.j.s, frameJoinPackage, kindSealedKeys, sealed); err != nil {
		return r.j.s.transportError(err)
	}
	return nil
}
