package peer

// The join session of a new device (PEER_GROUPS_SPEC section 12, G-51 to G-56). It runs over its own
// listener, with ALPN krypton-join, and it takes no part in a session of a group.
//
// Inputs: the Group of the inviting device with its Identity, and the Invitation that holds the code (the
// inviter); the net.Conn and the context of the caller; the JoinOptions of the new device: its Identity, the
// joining code, the device identifier of the inviter, the name, the hook Number and the hook Ready. The inviter
// is the administering device, or a member that adds a further device of its own person (G-56). The answer of
// the inviter is an Approval, given to JoinRequest.Approve. Outputs: a *JoinRequest on the inviting side once
// both openings have been exchanged, whose Approve, Reject and NumbersDiffer end the join, and whose Number
// gives the number to compare; the *Group of the new device after its package is stored; or an *Error of
// error.go with a code. The hook Number receives the JoinNumber of the join, which both sides compute from the
// same openings. Calls: negotiateWith and joinExporterValue (session.go, proof.go) with joinProfile, the frames
// of frame.go (encodeFrame, readFrame, limits), the messages of joinmessage.go (openings, commitments,
// decisions, sealed keys), NewcomerProof and InviterProof of joincode.go, the number of joinnumber.go
// (newJoinNumber), the invitation of invitation.go (Code, Err, Prove, Open, Release, deadline, its clock and
// context), writeObject and listAssembler of listexchange.go, checkInviter and admit of owndevice.go,
// checkApproval, completeJoin and storeJoined of joingroup.go, and the Clock of clock.go. Nothing here writes
// to a log. The code, the keys, the openings and the number are not in any error text or in Format.
//
// Obligations. The tests in joinsession_test.go name the JS-n they pin in their comment.
//   JS-1  The join runs only over a connection with ALPN krypton-join and any device certificate. A session
//         connection does not carry a join, and a join connection does not carry a session (joinProfile).
//   JS-2  The messages come in the order of section 12: JOIN_PROOF of the newcomer, JOIN_PROOF of the
//         inviter, JOIN_COMMIT of the newcomer, JOIN_COMMIT of the inviter, JOIN_OPEN of the newcomer,
//         JOIN_OPEN of the inviter, then JOIN_DECISION, JOIN_READY, JOIN_PACKAGE and JOIN_DONE. Any other frame
//         at a point is CODE_MESSAGE_OUT_OF_ORDER, and REFUSE 6 is sent for it. The newcomer also takes
//         JOIN_DECISION 3 or 4 at each step before the approval.
//   JS-3  Before the approval the inviting side sends nothing of the group. Its JOIN_OPEN carries only its
//         opening, which has no device name and no key of the group.
//   JS-4  The inviter calls Join.Open as soon as the newcomer's JOIN_OPEN has arrived, so that the code is used
//         up then (G-55). A join that ends before that releases the invitation, so that the code works again.
//   JS-5  A commitment must equal SHA-256 of the label and the exporter and the opening that arrives; a
//         different one is COMMITMENT_MISMATCH.
//   JS-6  The transport key of an opening must be the key of the certificate of the other device, whose
//         identifier is the hash of that key; otherwise IDENTITY_MISMATCH. The inviter's opening has no
//         device name.
//   JS-7  AcceptJoin runs checkInviter before a byte is sent: a device that is neither the administrator nor a
//         member that is listed in the base in force and not removed gets its error, and nothing is sent. A member
//         approves only with OwnDevice; an approval without it gets NOT_ADMIN from checkApproval. The approval is
//         checked before JOIN_DECISION 1 is sent. Without a confirmed number, or with a check that fails, no
//         decision is sent and the request stays open. A second answer is CODE_INVALID_ARGUMENT.
//   JS-8  The package is sent as JOIN_PACKAGE frames: the signed objects in the order of addNewPerson or
//         addOwnDevice, then the sealed key messages of kind 9 last. The sealed keys are opened only with the
//         joining code and the exporter of this connection. The inviter stores the new device only after
//         JOIN_READY (G-56).
//   JS-9  A JOIN_DECISION 2 or 3 of the newcomer ends the request with NUMBERS_DIFFER or JOIN_REJECTED. A
//         decision of the inviter other than 1 ends the join of the newcomer with NUMBERS_DIFFER, JOIN_REJECTED
//         or INVITATION_ENDED. Either person may answer that the numbers differ: the answer sends JOIN_DECISION
//         2, the invitation is used up (JS-4), and nothing is stored on either side.
//   JS-15 Both sides have the number once the openings are checked. The inviter's request has it before the
//         person answers, and Approve needs NumberConfirmed (JG-2). The new device calls its hook
//         JoinOptions.Number once, in its own goroutine, after both openings are checked. The hook's context
//         ends when the inviter's decision has come or the join has ended. A nil result is no objection, and
//         the join waits for the decision. ErrNumbersDiffer, also wrapped, sends JOIN_DECISION 2 and ends the
//         join with NUMBERS_DIFFER, also after an approval and before JOIN_READY. A context.Canceled after the
//         decision is ignored, and any other error ends the join as a local error. JOIN_READY and the hook Ready
//         come after the hook has returned with nil, and the join waits for the hook to return on every ending
//         path. joinnumber_test.go pins JS-15.
//   JS-10 A failure of this device (the store, a cancel, the app's close) is a local error: the connection
//         closes and no REFUSE is sent. A protocol error with a number is sent as REFUSE (P-73).
//   JS-11 Without an answer the request ends at the later of the end of the invitation and joinTimeAfterProof
//         after the proof (VD-64) with INVITATION_EXPIRED, and with INVITATION_CANCELLED when the context of the
//         invitation or of AcceptJoin ends. Before the approval JOIN_DECISION 4 is sent. JOIN_READY is awaited
//         until the same time.
//   JS-12 A failed connection, or a cut at any message, ends the join. Until the inviter has stored the new
//         device, neither side stores anything, and the error names the cause. After that the inviter reports
//         JOIN_NOT_COMPLETED for every failure, and lists the device as not completed (JG-13 in joingroup.go).
//         The newcomer returns its group once it is stored, also when JOIN_DONE cannot be sent. Before the
//         inviter's proof has come, a lost connection is WRONG_CODE.
//   JS-13 Format and LogValue of JoinOptions, JoinRequest and the code show no key, code, opening or name.
//   JS-14 No wait is without an end: each step up to the openings has proofLimit; the newcomer waits for the
//         decision at most CodeLifetime plus joinTimeAfterProof; each JOIN_PACKAGE frame and JOIN_DONE has
//         listSilence (TIMED_OUT). Each write has a limit too.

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
	"sync/atomic"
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
	// errJoinLimit is the cause of CodeTimedOut when the other device does not send or take a message in time.
	errJoinLimit = errors.New("the other device did not answer within the time limit")
	// errJoinEnded is the cause of INVITATION_ENDED and of an ended invitation or context.
	errJoinEnded = errors.New("the join has ended")
	// errAnswered is returned when the request has been answered already.
	errAnswered = errors.New("the join request is answered already")
	// errRejected is the cause of JOIN_REJECTED when the person at the inviting device rejects the newcomer.
	errRejected = errors.New("the person at the inviting device rejected the newcomer")
	// ErrNumbersDiffer is the cause of NUMBERS_DIFFER. The hook JoinOptions.Number returns it, or wraps it, when
	// the person at the new device finds that the numbers differ (JS-15).
	ErrNumbersDiffer = errors.New("the numbers of the two devices differ")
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
	// errNoCode, errNoInviter, errNoNumber and errUsedIdentity are causes of CodeInvalidArgument for JoinOptions.
	errNoCode       = errors.New("the options have no joining code")
	errNoInviter    = errors.New("the options name no inviting device")
	errNoNumber     = errors.New("the options have no function that shows the number")
	errUsedIdentity = errors.New("the identity of a new device has key number 0")
)

// JoinOptions are the settings of a join on the new device. Identity is the identity of the new device, made by
// Create with key number 0 before the join. Code is the joining code that the person has typed. Inviter is the
// identifier of the device that shows the code, and the join is refused with WRONG_DEVICE_KEY when another
// device answers: the administering device, or a member that adds a further device of its own person (G-56).
// DeviceName is the name that the new device gets (0 to 100 bytes of UTF-8).
//
// Number is required (JS-15). It is called once, in its own goroutine, after both openings are checked, with the
// number of the join, which the person compares with the number of the inviting device. Its context ends when the
// inviter's decision has come or the join has ended, and it must return then. A nil result means no objection.
// ErrNumbersDiffer, also wrapped, sends JOIN_DECISION 2 and ends the join with NUMBERS_DIFFER. Any other error
// ends the join as a local error. A context.Canceled after the decision is ignored.
//
// Ready is called after the approval and before JOIN_READY is sent (section 12: the app sets the master password
// there); an error ends the join, and nil means that there is nothing to do.
type JoinOptions struct {
	Identity   *Identity
	Code       JoinCode
	Inviter    DeviceID
	DeviceName string
	Number     func(ctx context.Context, n JoinNumber) error
	Ready      func(context.Context) error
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
	clock    Clock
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
		s: s, frames: make(chan readResult, joinBuffer), quit: make(chan struct{}), exited: make(chan struct{}),
		clock: clock, hook: hook,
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

// send writes one join frame within wait. The hook may stop it first. A write that does not return in time
// closes the connection and gives TIMED_OUT (JS-14). Another failed write is mapped by transportError.
func (j *joinConn) send(wait time.Duration, kind frameType, payload []byte) error {
	if j.hook != nil {
		if err := j.hook(true, kind, payload); err != nil {
			return err
		}
	}
	if err := j.s.ended(); err != nil {
		return err
	}
	var late atomic.Bool
	stop := j.clock.AfterFunc(wait, func() {
		late.Store(true)
		_ = j.s.raw.Close()
	})
	defer stop()
	if err := j.s.writeFrame(kind, payload); err != nil {
		if late.Load() {
			return &Error{Code: CodeTimedOut, Err: errJoinLimit}
		}
		return j.s.transportError(err)
	}
	return nil
}

// receive waits at most wait for the next frame of any kind (JS-14).
func (j *joinConn) receive(wait time.Duration) (frame, error) {
	limit, stop := timeLimit(j.clock, wait)
	defer stop()
	select {
	case res := <-j.frames:
		return j.incoming(res)
	case <-j.s.ctx.Done():
		return frame{}, &Error{Code: CodeCanceled, Err: j.s.ctx.Err()}
	case <-limit:
		return frame{}, &Error{Code: CodeTimedOut, Err: errJoinLimit}
	}
}

// want is receive for a frame that must have the kind given (JS-2).
func (j *joinConn) want(wait time.Duration, kind frameType) (frame, error) {
	f, err := j.receive(wait)
	if err == nil {
		err = expectKind(f, kind)
	}
	if err != nil {
		return frame{}, err
	}
	return f, nil
}

// expectKind returns CODE_MESSAGE_OUT_OF_ORDER for a frame of another kind.
func expectKind(f frame, kind frameType) error {
	if f.kind != kind {
		return &Error{Code: CodeMessageOutOfOrder, Err: errJoinOutOfOrder}
	}
	return nil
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
			s.release()
			return final
		}
	}
	s.release()
	<-j.exited
	return final
}

// finish closes the connection of a join that completed, without an error, and waits for the reader.
func (j *joinConn) finish() {
	j.halt()
	j.s.release()
	<-j.exited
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
// the package is stored. It runs the whole join of section 12 with the options given. It takes over conn and
// closes it before it returns. A JOIN_DECISION of the inviting side that is not 1 ends it with the error of its
// code. Before the package is stored, nothing of the group is in the store.
func JoinGroup(ctx context.Context, conn net.Conn, o JoinOptions) (*Group, error) {
	return joinGroup(ctx, conn, o, systemClock{}, nil)
}

// checkJoinOptions checks the options of a join before anything is sent.
func checkJoinOptions(o JoinOptions) error {
	switch {
	case o.Identity == nil:
		return errNotCreated
	case o.Identity.keyNumber != 0:
		return errUsedIdentity
	case o.Code.secret == nil:
		return errNoCode
	case o.Inviter == DeviceID{}:
		return errNoInviter
	case o.Number == nil:
		return errNoNumber
	}
	return nil
}

// joinGroup is JoinGroup with the clock of its timers and a hook for the frames (tests). See JS-2 and JS-12.
func joinGroup(ctx context.Context, conn net.Conn, o JoinOptions, clock Clock, hook joinHook) (*Group, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if ctx == nil {
		return nil, invalidArgument(conn, errNilContext)
	}
	if err := checkJoinOptions(o); err != nil {
		return nil, invalidArgument(conn, err)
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
	inviterOpening, number, err := j.introduce(o, ownBytes)
	if err != nil {
		return nil, err
	}
	// JS-15: the person compares the number before the inviter's decision takes effect.
	if err := j.awaitDecision(ctx, o.Number, number); err != nil {
		return nil, err
	}

	// JOIN_READY follows the own keys (section 12): the person sets the master password in Ready.
	if o.Ready != nil {
		if err := o.Ready(ctx); err != nil {
			return nil, j.end(fmt.Errorf("ready: %w", err))
		}
	}
	if err := j.send(listSilence, frameJoinReady, nil); err != nil {
		return nil, j.end(err)
	}
	// JS-8: the package is the objects, then the sealed keys, which come last and are taken once.
	asm := &listAssembler{join: true}
	for !asm.sealedSeen {
		f, err := j.want(listSilence, frameJoinPackage)
		if err != nil {
			return nil, j.end(err)
		}
		if err := asm.part(f.payload); err != nil {
			return nil, j.end(err)
		}
	}
	keys, err := openJoinKeys(o.Code, j.exporter, asm.sealed)
	if err != nil {
		return nil, j.end(err)
	}
	g, conf, err := storeJoined(ctx, o.Identity, o.Inviter, inviterOpening, &joinPackage{objects: asm.objects, keys: keys})
	if err != nil {
		return nil, j.end(err)
	}
	// JS-12: the group is stored, so this device is a member whether or not JOIN_DONE arrives.
	if err := j.send(listSilence, frameJoinDone, conf); err != nil {
		_ = j.end(err)
		return g, nil
	}
	j.finish()
	return g, nil
}

// introduce runs the proofs, the commitments and the openings of the newcomer, and returns the checked opening
// of the inviter and the number of the join (JS-15). On an error the join has ended, and the error is the final one.
func (j *joinConn) introduce(o JoinOptions, ownBytes []byte) (*joinOpening, JoinNumber, error) {
	exporter := j.exporter
	binding := JoinBinding{Exporter: exporter, Newcomer: [joinIdentifierLen]byte(o.Identity.DeviceID()), Inviter: [joinIdentifierLen]byte(o.Inviter)}
	mac, err := o.Code.NewcomerProof(binding)
	if err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	// JS-2: proof, proof, commitment, commitment, opening, opening.
	if err := j.send(proofLimit, frameJoinProof, mac); err != nil {
		return nil, JoinNumber{}, wrongCodeIfLost(j.end(err))
	}
	f, err := j.awaitBeforeApproval(frameJoinProof)
	if err != nil {
		return nil, JoinNumber{}, wrongCodeIfLost(j.end(err))
	}
	inviterMAC, err := o.Code.InviterProof(binding)
	if err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	if !hmac.Equal(f.payload, inviterMAC) {
		return nil, JoinNumber{}, j.end(&Error{Code: WrongCode, Err: errInviterProof})
	}
	commitOwn := joinCommitment(labelJoinCommitNewcomer, exporter, ownBytes)
	if err := j.send(proofLimit, frameJoinCommit, commitOwn[:]); err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	f, err = j.awaitBeforeApproval(frameJoinCommit)
	if err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	commitInviter := f.payload
	if err := j.send(proofLimit, frameJoinOpen, ownBytes); err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	f, err = j.awaitBeforeApproval(frameJoinOpen)
	if err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	if want := joinCommitment(labelJoinCommitInviter, exporter, f.payload); !hmac.Equal(want[:], commitInviter) {
		return nil, JoinNumber{}, j.end(&Error{Code: CommitmentMismatch, Err: errCommitment})
	}
	inviterOpening, err := parseJoinOpening(f.payload)
	if err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	if inviterOpening.name != "" {
		return nil, JoinNumber{}, j.end(&Error{Code: CodeMalformedMessage, Err: errOpeningName})
	}
	if err := checkOpeningKey(inviterOpening, j.s.peer); err != nil {
		return nil, JoinNumber{}, j.end(err)
	}
	// JS-15: the number is made from the two openings in the order of the newcomer, then the inviter.
	return inviterOpening, newJoinNumber(ownBytes, f.payload), nil
}

// awaitDecision runs the hook show with the number n in its own goroutine, and waits for the JOIN_DECISION of the
// inviter (JS-15). It returns nil when the decision is 1 and the hook has not objected, and otherwise the final
// error of the join, which has ended. One time limit covers the whole wait: a nil result of the hook does not
// restart it. The hook's context ends when the decision has come or the join has ended, and the hook is waited for
// on every ending path, after the join has ended and its context is cancelled.
func (j *joinConn) awaitDecision(ctx context.Context, show func(context.Context, JoinNumber) error, n JoinNumber) error {
	hctx, cancel := context.WithCancel(ctx)
	answer := make(chan error, 1)
	done := make(chan struct{}) // closed once the hook has returned
	go func() {
		answer <- show(hctx, n)
		close(done)
	}()
	limit, stop := timeLimit(j.clock, DefaultSettings().CodeLifetime+joinTimeAfterProof)
	defer stop()

	var pending <-chan error = answer // nil once the answer has been read
	var final error                   // the error that ends the join before the decision
	refuse := false                   // the number differs: JOIN_DECISION 2 is sent before the join ends
	approved := false
	for !approved && final == nil {
		select {
		case err := <-pending:
			pending = nil
			refuse, final = numberAnswer(err, false)
		case res := <-j.frames:
			d, err := j.decision(res)
			switch {
			case err != nil:
				final = err
			case d != joinApproved:
				final = decisionError(d)
			default:
				approved = true
			}
		case <-j.s.ctx.Done():
			final = &Error{Code: CodeCanceled, Err: j.s.ctx.Err()}
		case <-limit:
			final = &Error{Code: CodeTimedOut, Err: errJoinLimit}
		}
	}
	if !approved {
		var err error
		if refuse {
			err = j.refuseNumbers()
		} else {
			err = j.end(final)
		}
		cancel()
		if pending != nil {
			// The join has ended, so the answer of the hook changes nothing; the wait is for the hook to return.
			<-done
		}
		return err
	}
	// The decision has come: the hook's context ends, and a hook that has not returned is waited for.
	cancel()
	if pending == nil {
		return nil
	}
	refuse, final = numberAnswer(<-pending, true)
	switch {
	case final == nil:
		return nil
	case refuse:
		return j.refuseNumbers()
	default:
		return j.end(final)
	}
}

// decision reads one frame of the inviter, which must be a JOIN_DECISION, and returns its value.
func (j *joinConn) decision(res readResult) (uint8, error) {
	f, err := j.incoming(res)
	if err != nil {
		return 0, err
	}
	if err := expectKind(f, frameJoinDecision); err != nil {
		return 0, err
	}
	d, err := parseJoinDecision(f.payload, false)
	if err != nil {
		return 0, err
	}
	return uint8(d), nil
}

// numberAnswer reads the result of the hook JoinOptions.Number (JS-15). It reports refuse for ErrNumbersDiffer,
// which sends JOIN_DECISION 2 before the join ends. A context.Canceled after the approval is ignored. Any other
// error ends the join as a local error. A nil error gives no final error.
func numberAnswer(err error, approved bool) (bool, error) {
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, ErrNumbersDiffer):
		return true, &Error{Code: NumbersDiffer, Err: ErrNumbersDiffer}
	case approved && errors.Is(err, context.Canceled):
		return false, nil
	default:
		return false, fmt.Errorf("number: %w", err)
	}
}

// refuseNumbers sends JOIN_DECISION 2 after the numbers have differed, and reads what the inviter sends until it
// closes, or closeLimit has passed, so that the decision is not cut short (JS-9). It ends the join with
// NUMBERS_DIFFER. A failed send changes nothing: the reason is the same.
func (j *joinConn) refuseNumbers() error {
	if err := j.send(proofLimit, frameJoinDecision, []byte{joinNumbersDiffer}); err == nil {
		limit, stop := timeLimit(j.clock, closeLimit)
		defer stop()
	drain:
		for {
			select {
			case res := <-j.frames:
				if res.err != nil {
					break drain
				}
			case <-j.s.ctx.Done():
				break drain
			case <-limit:
				break drain
			}
		}
	}
	return j.end(&Error{Code: NumbersDiffer, Err: ErrNumbersDiffer})
}

// awaitBeforeApproval is want for the newcomer before the approval, where the inviter may also end the join
// with JOIN_DECISION 3 or 4 instead of the message that is due (JS-2).
func (j *joinConn) awaitBeforeApproval(kind frameType) (frame, error) {
	f, err := j.receive(proofLimit)
	if err != nil {
		return frame{}, err
	}
	if f.kind == frameJoinDecision {
		d, err := parseJoinDecision(f.payload, false)
		if err != nil {
			return frame{}, err
		}
		if v := uint8(d); v == joinRejected || v == joinInvitationEnded {
			return frame{}, decisionError(v)
		}
	}
	if err := expectKind(f, kind); err != nil {
		return frame{}, err
	}
	return f, nil
}

// decisionError is the error of a JOIN_DECISION of the inviter that is not 1 (JS-9).
func decisionError(d uint8) error {
	switch d {
	case joinNumbersDiffer:
		return &Error{Code: NumbersDiffer, Err: ErrNumbersDiffer}
	case joinRejected:
		return &Error{Code: JoinRejected, Err: errRejected}
	default:
		return &Error{Code: InvitationEnded, Err: errJoinEnded}
	}
}

// wrongCodeIfLost turns a lost connection, while the inviter's proof is awaited, into WRONG_CODE: the inviter
// closes without a message when the proof of the newcomer is wrong (JS-12).
func wrongCodeIfLost(err error) error {
	var pe *Error
	if errors.As(err, &pe) {
		switch pe.Code {
		case CodeConnectionFailed, CodeHandshakeFailed, CodeSessionClosed:
			return &Error{Code: WrongCode, Err: err}
		}
	}
	return err
}

// JoinRequest is a join of a new device on the inviting side, after both openings have been exchanged. The
// person at this device answers it once with Approve or Reject. The request is over when the answer has been
// sent and the join completed, or when the join ends in another way (Done, Err).
type JoinRequest struct {
	g       *Group
	inv     *Invitation
	join    *Join
	j       *joinConn
	ctx     context.Context // the context of AcceptJoin
	code    JoinCode
	device  DeviceID
	name    string
	opening *joinOpening
	number  JoinNumber
	answers chan *joinAnswer

	// The fields below belong to the loop. Err reads err under mu, and ended reads answered after done is closed.
	// limit is closed when the time of the stage has passed, and stopLimit stops its timer. stored is set once
	// the new device is in the member list.
	limit     <-chan struct{}
	stopLimit func() bool
	stage     joinStage
	pending   *joinAnswer
	answered  bool
	stored    bool
	mu        sync.Mutex
	err       error
	done      chan struct{}
}

// joinStage is the stage of a request in the loop.
type joinStage int

const (
	stageWaiting joinStage = iota // the openings are done; the person has not answered
	stageReady                    // the approval is sent; JOIN_READY is awaited
	stageDone                     // the package is sent; JOIN_DONE is awaited
)

// joinAnswer is one answer of the person, with the channel of its result. The decision is JOIN_DECISION 1, 2 or 3.
type joinAnswer struct {
	ctx      context.Context
	decision uint8
	approval Approval
	reply    chan error
}

// AcceptJoin runs the join of section 12 over conn with a new device that has the code of inv, and returns
// the request once both openings have been exchanged and checked. It takes over conn and closes it on every
// error. The inviter is the administrator, or a member that is listed in the base in force and not removed (OD-1);
// any other device gets its error before a byte is sent (JS-7). The code is used up when the newcomer's opening
// has arrived (JS-4). ctx governs the whole request.
func (g *Group) AcceptJoin(ctx context.Context, conn net.Conn, inv *Invitation) (*JoinRequest, error) {
	return acceptJoin(ctx, conn, g, inv, nil)
}

// acceptJoin is AcceptJoin with a hook for the frames (tests).
func acceptJoin(ctx context.Context, conn net.Conn, g *Group, inv *Invitation, hook joinHook) (*JoinRequest, error) {
	if conn == nil {
		return nil, invalidArgument(nil, errNilConn)
	}
	if inv == nil {
		return nil, invalidArgument(conn, errNilInvitation)
	}
	err := g.checkInviter()
	if err == nil {
		err = inv.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	j, err := startJoinConn(ctx, conn, g.identity, false, inv.clock, hook)
	if err != nil {
		return nil, err
	}
	own := g.identity.DeviceID()
	exporter := j.exporter

	// JS-2: the newcomer's proof first. The invitation checks it (G-55), and a wrong one counts as a failure.
	f, err := j.want(proofLimit, frameJoinProof)
	if err != nil {
		return nil, j.end(err)
	}
	binding := JoinBinding{Exporter: exporter, Newcomer: [joinIdentifierLen]byte(j.s.peer), Inviter: [joinIdentifierLen]byte(own)}
	join, err := inv.Prove(binding, f.payload)
	if err != nil {
		if codeIs(err, WrongCode) {
			return nil, j.end(err)
		}
		return nil, j.invitationOver(err)
	}
	// JS-4: until Open the invitation is held by this join, and every way out frees it.
	opened := false
	defer func() {
		if !opened {
			join.Release()
		}
	}()
	code, err := inv.Code()
	if err != nil {
		return nil, j.invitationOver(err)
	}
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
	if err := j.send(proofLimit, frameJoinProof, inviterMAC); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(proofLimit, frameJoinCommit)
	if err != nil {
		return nil, j.end(err)
	}
	commitNew := f.payload
	commitOwn := joinCommitment(labelJoinCommitInviter, exporter, ownBytes)
	if err := j.send(proofLimit, frameJoinCommit, commitOwn[:]); err != nil {
		return nil, j.end(err)
	}
	f, err = j.want(proofLimit, frameJoinOpen)
	if err != nil {
		return nil, j.end(err)
	}
	// JS-4: the code is used up here, as soon as the newcomer's opening has arrived (G-55).
	if err := join.Open(); err != nil {
		return nil, j.invitationOver(err)
	}
	opened = true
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
	// JS-15: both openings are known, so the number is made before the own opening is sent.
	number := newJoinNumber(f.payload, ownBytes)
	if err := j.send(proofLimit, frameJoinOpen, ownBytes); err != nil {
		return nil, j.end(err)
	}

	// From here the loop watches ctx itself, so that it can still send JOIN_DECISION 4 when ctx ends (JS-11).
	if !j.s.stop() {
		return nil, j.end(&Error{Code: CodeCanceled, Err: ctx.Err()})
	}
	j.s.ctx, j.s.stop = context.WithoutCancel(ctx), func() bool { return true }
	limit, stopLimit := timeLimit(inv.clock, join.deadline().Sub(inv.clock.Now()))
	r := &JoinRequest{
		g: g, inv: inv, join: join, j: j, ctx: ctx, code: code, device: j.s.peer, name: newOp.name, opening: newOp,
		number: number, limit: limit, stopLimit: stopLimit, answers: make(chan *joinAnswer), done: make(chan struct{}),
	}
	go r.run()
	return r, nil
}

// codeIs reports whether err is an *Error with the code.
func codeIs(err error, code Code) bool {
	var pe *Error
	return errors.As(err, &pe) && pe.Code == code
}

// invitationOver sends JOIN_DECISION 4 for an invitation that cannot be used, and ends the join with its reason.
// A failed send changes nothing: the reason is the same.
func (j *joinConn) invitationOver(reason error) error {
	_ = j.send(proofLimit, frameJoinDecision, []byte{joinInvitationEnded})
	return j.end(reason)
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

// Approve approves the new device with the approval a of the person at this device. The administrator approves
// a new person, or a further device of its own person with OwnDevice. A member approves only with OwnDevice; any
// other approval gets NOT_ADMIN. The checks of the approval come first (JS-7): a failed check returns its error,
// sends nothing, and leaves the request open. Then
// JOIN_DECISION 1 is sent, the new device is stored once its JOIN_READY has come (G-56), the package is
// sent, and the JOIN_DONE of the new device completes the join (JS-8). The result is nil when it completes.
// The end of ctx ends the join. After the device is stored, every failure is JOIN_NOT_COMPLETED (JS-12).
func (r *JoinRequest) Approve(ctx context.Context, a Approval) error {
	return r.ask(&joinAnswer{ctx: ctx, decision: joinApproved, approval: a})
}

// Reject ends the request with JOIN_DECISION 3. The new device learns JOIN_REJECTED, and Err gives it too.
func (r *JoinRequest) Reject(ctx context.Context) error {
	return r.ask(&joinAnswer{ctx: ctx, decision: joinRejected})
}

// Number returns the number of the join, which the person compares with the number of the new device (JS-15).
// Its digits are given by Digits only, and Format and LogValue show no digit.
func (r *JoinRequest) Number() JoinNumber {
	return r.number
}

// NumbersDiffer ends the request because the person found that the numbers differ. It sends JOIN_DECISION 2, so
// the new device learns NUMBERS_DIFFER. The invitation is used up, and nothing is stored on either side (JS-9).
// The result is nil when the decision has been sent; Err gives NUMBERS_DIFFER.
func (r *JoinRequest) NumbersDiffer(ctx context.Context) error {
	return r.ask(&joinAnswer{ctx: ctx, decision: joinNumbersDiffer})
}

// ask hands an answer to the loop and waits for its result.
func (r *JoinRequest) ask(a *joinAnswer) error {
	if a.ctx == nil {
		return &Error{Code: CodeInvalidArgument, Err: errNilContext}
	}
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

// ended returns the result of a call to an ended request: the error that ended it, or CODE_INVALID_ARGUMENT
// when it has been answered already.
func (r *JoinRequest) ended() error {
	if r.answered {
		return &Error{Code: CodeInvalidArgument, Err: errAnswered}
	}
	return r.Err()
}

// run is the loop of the request. It owns the connection until it ends, and then records the result.
func (r *JoinRequest) run() {
	err := r.loop()
	r.stopLimit()
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
	close(r.done)
	if r.pending != nil {
		r.pending.reply <- err
	}
}

// loop waits for the person's answer and for the frames of the newcomer, and it ends the join at the first
// event that ends it: a frame out of order, a decision of the newcomer, the end of the invitation's context,
// the time limit, a context, or the completion.
func (r *JoinRequest) loop() error {
	for {
		var approving <-chan struct{}
		if r.pending != nil {
			approving = r.pending.ctx.Done()
		}
		select {
		case res := <-r.j.frames:
			f, err := r.j.incoming(res)
			if err != nil {
				return r.fail(err)
			}
			if done, err := r.frame(f); done {
				return err
			}
		case <-r.limit:
			return r.expire()
		case <-r.ctx.Done():
			return r.abandon(InvitationCancelled)
		case <-r.inv.ctx.Done():
			return r.abandon(InvitationCancelled)
		case <-approving:
			return r.fail(&Error{Code: CodeCanceled, Err: r.pending.ctx.Err()})
		case a := <-r.answers:
			if done, err := r.answer(a); done {
				return err
			}
		}
	}
}

// fail ends the join with err (JS-10). Once the new device is stored, the result is JOIN_NOT_COMPLETED (JS-12).
func (r *JoinRequest) fail(err error) error {
	final := r.j.end(err)
	if r.stored {
		return &Error{Code: JoinNotCompleted, Err: final}
	}
	return final
}

// abandon ends a join for a reason of the invitation. Before the approval it sends JOIN_DECISION 4 (JS-11),
// and after it the connection just closes. A failed send changes nothing: the reason is the same.
func (r *JoinRequest) abandon(reason Code) error {
	if r.stage == stageWaiting {
		_ = r.j.send(proofLimit, frameJoinDecision, []byte{joinInvitationEnded})
	}
	return r.fail(&Error{Code: reason, Err: errJoinEnded})
}

// expire ends the join because the time of its stage has passed: the answer time until JOIN_READY has come,
// and the limit of JOIN_DONE after the package.
func (r *JoinRequest) expire() error {
	if r.stage == stageDone {
		return r.fail(&Error{Code: CodeTimedOut, Err: errJoinLimit})
	}
	return r.abandon(InvitationExpired)
}

// answer handles one answer of the person. It reports done when the request has ended. A check that fails
// is returned to the caller, and the request stays open (JS-7).
func (r *JoinRequest) answer(a *joinAnswer) (bool, error) {
	if r.answered {
		a.reply <- &Error{Code: CodeInvalidArgument, Err: errAnswered}
		return false, nil
	}
	// The end of a context or of the time counts before an answer that arrives with it.
	var over error
	switch {
	case r.ctx.Err() != nil || r.inv.ctx.Err() != nil:
		over = r.abandon(InvitationCancelled)
	case !r.inv.clock.Now().Before(r.join.deadline()):
		over = r.expire()
	}
	if over != nil {
		a.reply <- over
		return true, over
	}
	if err := a.ctx.Err(); err != nil {
		a.reply <- &Error{Code: CodeCanceled, Err: err}
		return false, nil
	}
	if a.decision == joinApproved {
		if err := r.g.checkApproval(a.ctx, r.device, a.approval); err != nil {
			a.reply <- err
			return false, nil
		}
	}
	r.answered = true
	if err := r.j.send(proofLimit, frameJoinDecision, []byte{a.decision}); err != nil {
		final := r.fail(err)
		a.reply <- final
		return true, final
	}
	if a.decision != joinApproved {
		final := r.fail(decisionError(a.decision))
		a.reply <- nil
		return true, final
	}
	r.stage = stageReady
	r.pending = a
	return false, nil
}

// frame handles one frame of the newcomer, by the stage of the request. It reports done when the request
// has ended, with the error of the end (nil on completion).
func (r *JoinRequest) frame(f frame) (bool, error) {
	// Until its JOIN_READY the newcomer may refuse with JOIN_DECISION 2 or 3 (JS-9).
	if f.kind == frameJoinDecision && r.stage != stageDone {
		d, err := parseJoinDecision(f.payload, true)
		if err != nil {
			return true, r.fail(err)
		}
		if uint8(d) == joinNumbersDiffer {
			return true, r.fail(&Error{Code: NumbersDiffer, Err: ErrNumbersDiffer})
		}
		return true, r.fail(&Error{Code: JoinRejected, Err: errNewcomerRejected})
	}
	switch r.stage {
	case stageReady:
		if err := expectKind(f, frameJoinReady); err != nil {
			return true, r.fail(err)
		}
		// G-56: the new device is stored after its JOIN_READY, and then the package is sent (JS-8).
		pkg, err := r.g.admit(r.pending.ctx, r.opening, r.pending.approval)
		if err != nil {
			return true, r.fail(err)
		}
		r.stored = true
		if err := r.sendPackage(pkg); err != nil {
			return true, r.fail(err)
		}
		r.stopLimit()
		r.limit, r.stopLimit = timeLimit(r.inv.clock, listSilence)
		r.stage = stageDone
		return false, nil
	case stageDone:
		if err := expectKind(f, frameJoinDone); err != nil {
			return true, r.fail(err)
		}
		if err := r.g.completeJoin(r.pending.ctx, r.device, f.payload); err != nil {
			return true, r.fail(err)
		}
		r.j.finish()
		return true, nil
	default:
		return true, r.fail(&Error{Code: CodeMessageOutOfOrder, Err: errJoinOutOfOrder})
	}
}

// sendPackage sends the objects of the package, then the sealed keys (JS-8). The code seals the keys with the
// exporter of this connection. Each frame has the limit listSilence, and the end of a context closes the
// connection, so that a write does not outlast it.
func (r *JoinRequest) sendPackage(pkg *joinPackage) error {
	for _, ctx := range []context.Context{r.ctx, r.inv.ctx, r.pending.ctx} {
		stop := context.AfterFunc(ctx, func() { _ = r.j.s.raw.Close() })
		defer stop()
	}
	write := func(kind frameType, payload []byte) error {
		return r.j.send(listSilence, kind, payload)
	}
	for _, obj := range pkg.objects {
		if err := writeObject(frameJoinPackage, obj.Kind, obj.Bytes, write); err != nil {
			return err
		}
	}
	sealed, err := sealJoinKeys(r.code, r.j.exporter, pkg.keys)
	if err != nil {
		return err
	}
	return writeObject(frameJoinPackage, kindSealedKeys, sealed, write)
}
