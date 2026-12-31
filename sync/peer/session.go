package peer

// Inputs: a net.Conn of the caller, which this package takes over; the Identity of
// this device, with its group key number and the session part in its store; the
// identifier that a dialler expects, or the identifiers that a listener accepts; the
// SessionOption values of the caller, such as ShowsOneTimeCodes, and the clock that
// they may replace (clock.go); the bytes that the other device sends, as TLS records
// that carry frames (frame.go). Outputs: a Session with Send, Receive, Close, Peer and
// Clock, where Clock returns the ClockComparison of the clock stage; the payload of each
// DATA frame; the errors of error.go with their codes. Calls: crypto/tls, crypto/rand,
// context, net, time and slices; identity.go (signingKey, DeviceID); certificate.go
// (certificateDER, checkCertificate); proof.go (sessionProofKey, exporterValue,
// groupProof with payload and check); frame.go (encodeFrame, readFrame, encodeRefuse,
// wireCode, refusalError); clock.go (compareClocks, ClockComparison, SessionOption);
// removalsession.go (markRemoved, endRemoved, finishRemoval, noticeArrived, Group.watch). The
// caller owns the accept loop: it limits how many connections it opens at once and
// recovers from a panic there (AGENTS.md section 6). Nothing here writes to a log.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	// handshakeLimit is the time that a connection may take to complete its handshake (P-12).
	handshakeLimit = 10 * time.Second
	// proofLimit is the time that the proof of the group key may take after the handshake (P-31, Table 4).
	proofLimit = 10 * time.Second
	// closeLimit is how long a side that has sent REFUSE waits for the other side to close (P-41).
	closeLimit = 2 * time.Second
	// listSilence is the time that stages 2 and 3 may wait without a complete frame from the other side (P-30).
	listSilence = 60 * time.Second
	// alpn is the application protocol of a session (P-12).
	alpn = "krypton-peer"
	// joinALPN is the application protocol of a join (PEER_GROUPS_SPEC section 12).
	joinALPN = "krypton-join"
)

var (
	// errNilConn is the cause of CodeInvalidArgument when the caller gives no connection.
	errNilConn = errors.New("connection is nil")
	// errNilContext is the cause of CodeInvalidArgument when the caller gives no context.
	errNilContext = errors.New("context is nil")
	// errUnexpectedDevice is the cause of CodeWrongDeviceKey when the identifier is neither expected nor accepted.
	errUnexpectedDevice = errors.New("device is neither the expected one nor an accepted one")
	// errNoALPN is the cause of CodeHandshakeFailed when the other side did not select krypton-peer.
	errNoALPN = errors.New("the other side did not select krypton-peer")
	// errClassical is the cause of CodePeerClassicalOnly when the session is not TLS 1.3 with X25519MLKEM768.
	errClassical = errors.New("the session needs TLS 1.3 with X25519MLKEM768")
	// errCut is the read error of a byte stream that ends at a record boundary without close_notify.
	errCut = errors.New("connection ended without close_notify")
	// errNoProof is the cause of CodeTimedOut when the other side does not prove the group key in time.
	errNoProof = errors.New("no proof of the group key within the time limit")
)

// cutConn reports an end of the connection without close_notify as an error. crypto/tls
// takes io.EOF at a record boundary for a clean end, so a cut stream would look complete.
// Behind this wrapper, io.EOF from a tls.Conn means close_notify only.
type cutConn struct {
	net.Conn
}

// Read passes on the bytes of the connection. An io.EOF that comes with data is
// passed on with that data, and the next read gives the end. An io.EOF without
// data is errCut.
func (c *cutConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		if n > 0 {
			return n, nil
		}
		return 0, errCut
	}
	return n, err
}

// Session is an open encrypted session with one device of the group. Send and
// Receive may run at the same time, and each may be called by several goroutines.
// Outside the opening calls (Group.Dial and Group.Accept) the session has no goroutine of its
// own: the writers of the proof, of the member list and of the clock stage and the limit timers
// exist only during them, and all have ended when they return. The one exception is the
// goroutine that ends a session for a removal (removalsession.go), which runs after the
// session is open. The ctx of the opening call governs the whole life of the session. A session
// of a group carries DATA only after both sides have proved the group key (stage 1, P-27 to P-31),
// exchanged their member lists (stage 2, listexchange.go) and exchanged their clocks (stage 3,
// P-29, clock.go).
type Session struct {
	tls     *tls.Conn
	raw     net.Conn
	ctx     context.Context
	stop    func() bool
	peer    DeviceID
	dialler bool
	// group is the Group of Dial or Accept, set by withGroup. Only a session of a group accepts
	// REMOVAL_NOTICE (P-35). It is nil for dialSession and acceptSession.
	group *Group
	// sendMu serialises the writes of Send, of the removal and of a REFUSE, so that frames of
	// several callers do not mix.
	sendMu sync.Mutex

	// proofWait, closeWait and clockWait are proofLimit, closeLimit and clockLimit. open
	// sets them, and they do not change. A test sets shorter ones for a limit that needs real time.
	proofWait time.Duration
	closeWait time.Duration
	// listWait is listSilence. open sets it, and it does not change. A test sets a shorter
	// one only through a synctest bubble, where the time is simulated.
	listWait  time.Duration
	clockWait time.Duration

	// clock gives the own time of the clock stage. open sets the system clock unless an option gives another.
	clock Clock
	// showsCodes is set by ShowsOneTimeCodes and changes the clock warning (P-69).
	showsCodes bool
	// comparison is the result of the clock stage. It is set once, before open returns.
	comparison ClockComparison

	// readMu serialises Receive.
	readMu sync.Mutex

	// mu guards the fields below. It is never held during a network call.
	mu       sync.Mutex
	final    error // the error that ends the session; nil while it is open
	closed   bool  // Close was called
	valid    bool  // a valid frame has arrived from the other device
	removing bool  // the session ends because the other device is removed; set by markRemoved
	// unwatch removes the session from the watchers of its group. It is set by Group.watch
	// and called once by closeConns.
	unwatch func()
}

// dialSession opens a session over conn with the device that expected names, as the TLS
// client (P-11), without stage 2: it runs the proof of the group key (stage 1) and then
// the clock exchange (stage 3). Group.Dial runs the same stages with the exchange of the
// member list between them, and is what callers outside this package use. dialSession
// takes over conn and closes it on every error. The caller must call Close or cancel ctx.
// ctx governs the whole life of the session, not only the handshake: when it ends, conn is
// closed at once. A listener that refuses this device in the handshake makes it fail with
// HANDSHAKE_FAILED (P-17); a listener that holds another group key gives WRONG_GROUP_KEY;
// a silent listener gives TIMED_OUT. opts change the session, for example ShowsOneTimeCodes.
func dialSession(ctx context.Context, conn net.Conn, id *Identity, expected DeviceID, opts ...SessionOption) (*Session, error) {
	return open(ctx, conn, id, true, map[DeviceID]bool{expected: true}, opts, nil)
}

// acceptSession opens a session over conn as the TLS server (P-11), without stage 2. It
// accepts a dialler whose identifier is in accepted, which holds the members and the
// removed devices (P-15, P-16). An empty list accepts nobody. The list is copied. The
// rest is as for dialSession.
func acceptSession(ctx context.Context, conn net.Conn, id *Identity, accepted []DeviceID, opts ...SessionOption) (*Session, error) {
	allowed := make(map[DeviceID]bool, len(accepted))
	for _, d := range accepted {
		allowed[d] = true
	}
	return open(ctx, conn, id, false, allowed, opts, nil)
}

// Peer returns the identifier of the other device, which the handshake has checked (P-08).
func (s *Session) Peer() DeviceID {
	return s.peer
}

// Send sends data as one DATA frame (P-19). A length of 0 or above MaxDataLength gives
// CodeInvalidArgument and leaves the session open. A failed write is returned, but it
// does not end the session, because a REFUSE with its reason may still wait to be read.
func (s *Session) Send(data []byte) error {
	if len(data) == 0 || len(data) > MaxDataLength {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("message has %d bytes, want 1 to %d", len(data), MaxDataLength)}
	}
	// A Send after a removal returns at once, without waiting for sendMu, which a removal that writes to a
	// peer that does not read may hold (Y-2).
	if err := s.ended(); err != nil {
		return err
	}
	// The check of the end comes under sendMu, so that a removal that marks the session first is seen
	// here, and no DATA follows its REMOVAL_NOTICE (Y-8). One Write for the whole frame keeps frames of
	// several callers apart.
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if err := s.ended(); err != nil {
		return err
	}
	if _, err := s.tls.Write(encodeFrame(frameData, data)); err != nil {
		return s.transportError(err)
	}
	return nil
}

// Receive returns the payload of the next DATA frame. When the session ends, it
// returns the error that ends it, and the same error to every later call. A REFUSE
// of the other side ends the session with its reason (ErrRefused), and this side
// sends nothing back (P-74).
//
// Receive is called only after open has completed the stages, the last of which is the
// clock exchange (P-29). From then on DATA is the only type that is accepted here.
func (s *Session) Receive() ([]byte, error) {
	// The first check returns at once when a removal has ended the session, without waiting for the
	// reading lock, which the removal drain may hold (Y-2).
	if err := s.ended(); err != nil {
		return nil, err
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if err := s.ended(); err != nil {
		return nil, err
	}
	f, err := readFrame(s.tls, s.accepts(dataOnly))
	if rerr := s.arrived(f, err); rerr != nil {
		return nil, rerr
	}
	// A frame that arrived after the removal was marked is not delivered (Y-8).
	if s.isRemoving() {
		return nil, s.ended()
	}
	return f.payload, nil
}

// Close ends the session: it sends close_notify and closes the connection. It is
// idempotent and returns nil. A Send or Receive that is blocked returns at once. While the
// session ends for a removal, Close returns at once too, and the removal finishes the close.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	s.release()
	return nil
}

// open is the opening of both roles. It runs the handshake within handshakeLimit, then
// stage 1, the proof of the group key, within proofLimit, then stage 2, which is exchange,
// then stage 3, the clock exchange (clock.go), and returns the session. A nil exchange
// skips stage 2 (dialSession and acceptSession). exchange ends the session itself when it
// fails. On an error open closes conn and returns an error with a code.
func open(ctx context.Context, conn net.Conn, id *Identity, dialler bool, allowed map[DeviceID]bool, opts []SessionOption, exchange func(*Session) error) (*Session, error) {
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
	key, err := id.sessionProofKey(hctx)
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, handshakeError(ctx, hctx, err)
	}
	defer clear(key)
	tc, peer, err := negotiate(hctx, conn, id, dialler, allowed)
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, handshakeError(ctx, hctx, err)
	}
	exporter, err := exporterValue(tc.ConnectionState())
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, handshakeError(ctx, hctx, err)
	}
	defer clear(exporter)
	s := &Session{tls: tc, raw: conn, ctx: ctx, stop: stop, peer: peer, dialler: dialler, proofWait: proofLimit, closeWait: closeLimit, listWait: listSilence, clockWait: clockLimit, clock: systemClock{}}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	proof := &groupProof{key: key, keyNumber: id.keyNumber, exporter: exporter}
	if dialler {
		proof.dialler, proof.listener = id.DeviceID(), peer
	} else {
		proof.dialler, proof.listener = peer, id.DeviceID()
	}
	// A device that the group has removed is refused after its PROOF, with its notice when one
	// is held (P-38, P-37, table row 6). Its PROOF comes first, because the notice comes after the
	// first PROOF of the informed side (P-35).
	if s.group != nil {
		if payload, removed := s.group.removalOf(peer); removed {
			return nil, s.endRemoved(s.proofFrame(proof), payload)
		}
	}
	if err := s.prove(proof); err != nil {
		return nil, err
	}
	if exchange != nil {
		if err := exchange(s); err != nil {
			return nil, err
		}
	}
	if err := s.compareClocks(); err != nil {
		return nil, err
	}
	// The watch starts after the clock stage. A removal that was committed before it is found by
	// the check that watch makes (removalsession.go).
	if s.group != nil {
		if err := s.group.watch(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// prove runs the proof of the group key of stage 1 (P-27 to P-31). Both sides send
// their PROOF at once. The first message that arrives must be the PROOF of the other
// side (P-27), and it is checked (P-57, P-58). If no valid PROOF arrives within
// proofLimit, the session sends REFUSE with TIMED_OUT and ends (P-31).
//
// One helper goroutine writes the own PROOF while this goroutine reads, because a
// connection may hold a write until the other side reads (P-23). This goroutine waits
// for that write before it looks at what it has read or at any error. So the own PROOF
// is always the first message on the wire, also before a REFUSE that this side sends
// from the reading path. The limit timer closes the connection, and so it also ends a
// write that does not return. A failed write is reported last, after the reason of
// the other side.
func (s *Session) prove(p *groupProof) error {
	other := labelProofDialler
	if s.dialler {
		other = labelProofListener
	}
	out := s.proofFrame(p)

	limit := s.startLimit(s.proofWait, errNoProof)
	sent := make(chan error, 1)
	go func() {
		_, err := s.tls.Write(out)
		sent <- err
	}()

	f, err := readFrame(s.tls, proofOnly)
	// Wait for the own PROOF before anything else. This wait is bounded: a write that
	// does not return ends when the limit closes the connection.
	sendErr := <-sent
	if !limit.stop() {
		return limit.finish()
	}
	if rerr := s.arrived(f, err); rerr != nil {
		return rerr
	}
	if cerr := p.check(other, f.payload); cerr != nil {
		return s.receiveFailed(f, cerr)
	}
	if sendErr != nil {
		return s.receiveFailed(f, sendErr)
	}
	return nil
}

// proofFrame returns the PROOF frame of this side for p (P-27). The payload it builds is cleared.
func (s *Session) proofFrame(p *groupProof) []byte {
	own := labelProofListener
	if s.dialler {
		own = labelProofDialler
	}
	payload := p.payload(own)
	out := encodeFrame(frameProof, payload)
	clear(payload)
	return out
}

// arrived handles the result of one read on an open session. A failed read ends the
// session as receiveFailed says. A valid frame marks the session as valid. A REFUSE
// ends it with its reason, and this side sends nothing back (P-74). A REMOVAL_NOTICE
// ends it as noticeArrived says. For any other valid frame it returns nil, and the
// caller handles the frame.
func (s *Session) arrived(f frame, err error) error {
	if err != nil {
		return s.receiveFailed(f, err)
	}
	s.setValid()
	switch f.kind {
	case frameRefuse:
		final := s.record(refusalError(f))
		s.release()
		return final
	case frameRemovalNotice:
		return s.noticeArrived(f)
	}
	return nil
}

// accepts returns the frame types that a read accepts: those of allowed, and REMOVAL_NOTICE when the
// session belongs to a group (P-35). Stage 1 uses proofOnly directly, so the notice is refused there.
func (s *Session) accepts(allowed func(frameType) bool) func(frameType) bool {
	return func(t frameType) bool {
		return allowed(t) || (s.group != nil && t == frameRemovalNotice)
	}
}

// negotiate runs the TLS handshake of the role over conn (P-11, P-12), with the
// certificate of the transport key (P-06). It returns the connection and the
// identifier of the other device (P-08).
func negotiate(ctx context.Context, conn net.Conn, id *Identity, dialler bool, allowed map[DeviceID]bool) (*tls.Conn, DeviceID, error) {
	return negotiateWith(ctx, conn, id, dialler, sessionProfile(allowed))
}

// tlsProfile is what one kind of connection accepts in its handshake: the protocol name
// (ALPN), and the devices whose certificate it takes. A join accepts any device, because the
// newcomer does not know the key of the inviter before the handshake (PEER_GROUPS_SPEC
// section 12); the join proof then binds the two sides instead. A session accepts only the
// devices in allowed.
type tlsProfile struct {
	alpn      string
	allowed   map[DeviceID]bool
	anyDevice bool
}

// sessionProfile is the profile of a session between devices of one group.
func sessionProfile(allowed map[DeviceID]bool) tlsProfile {
	return tlsProfile{alpn: alpn, allowed: allowed}
}

// joinProfile is the profile of a join (ALPN krypton-join). Its connections never carry a
// session, and a session never carries a join, because the ALPN differs (checkProfile).
func joinProfile() tlsProfile {
	return tlsProfile{alpn: joinALPN, anyDevice: true}
}

// negotiateWith is negotiate for a given profile.
func negotiateWith(ctx context.Context, conn net.Conn, id *Identity, dialler bool, prof tlsProfile) (*tls.Conn, DeviceID, error) {
	key, err := id.signingKey(ctx, KeyTransport)
	if err != nil {
		return nil, DeviceID{}, err
	}
	der, err := certificateDER(rand.Reader, key)
	if err != nil {
		return nil, DeviceID{}, err
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{prof.alpn},
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkProfile(cs, prof)
		},
	}
	wrapped := &cutConn{Conn: conn}
	var tc *tls.Conn
	if dialler {
		cfg.InsecureSkipVerify = true // #nosec G402 -- the certificate is pinned by its key in checkPeer; P-08 forbids names, dates and authorities
		tc = tls.Client(wrapped, cfg)
	} else {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.GetConfigForClient = refuseClassical
		tc = tls.Server(wrapped, cfg)
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, DeviceID{}, err
	}
	peer, err := checkCertificate(tc.ConnectionState().PeerCertificates)
	if err != nil {
		return nil, DeviceID{}, err
	}
	return tc, peer, nil
}

// checkPeer is VerifyConnection of both roles. It refuses an identifier that is not
// allowed, a protocol other than alpn, and a version or group other than the profile.
// It runs before the other side proves possession of its key (CertificateVerify), so
// it only refuses and does not accept.
func checkPeer(cs tls.ConnectionState, allowed map[DeviceID]bool) error {
	return checkProfile(cs, sessionProfile(allowed))
}

// checkProfile is checkPeer for a given profile. A profile with anyDevice takes the
// certificate of any device, and the proof of the join checks the device later.
func checkProfile(cs tls.ConnectionState, prof tlsProfile) error {
	peer, err := checkCertificate(cs.PeerCertificates)
	if err != nil {
		return err
	}
	if !prof.anyDevice && !prof.allowed[peer] {
		return &Error{Code: CodeWrongDeviceKey, Err: errUnexpectedDevice}
	}
	if cs.NegotiatedProtocol != prof.alpn {
		return &Error{Code: CodeHandshakeFailed, Err: errNoALPN}
	}
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		return &Error{Code: CodePeerClassicalOnly, Err: errClassical}
	}
	return nil
}

// refuseClassical is GetConfigForClient of the listener. It refuses a client that does
// not offer TLS 1.3 or X25519MLKEM768, before the server selects anything. A nil
// configuration with a nil error keeps the configuration of the listener.
func refuseClassical(chi *tls.ClientHelloInfo) (*tls.Config, error) {
	if !slices.Contains(chi.SupportedVersions, tls.VersionTLS13) || !slices.Contains(chi.SupportedCurves, tls.X25519MLKEM768) {
		return nil, &Error{Code: CodePeerClassicalOnly, Err: errClassical}
	}
	return nil, nil
}

// handshakeError maps a failed handshake. A context that ended gives CodeCanceled.
// An *Error in the chain keeps its code. Any other failure gives CodeHandshakeFailed,
// and an expired handshake limit keeps context.DeadlineExceeded in the chain. The Go
// TLS client gives no typed error for a listener that selects a classical group or an
// older version, so a dialler reports CodeHandshakeFailed there.
func handshakeError(ctx, hctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return &Error{Code: CodeCanceled, Err: cerr}
	}
	var pe *Error
	if errors.As(err, &pe) {
		return pe
	}
	if errors.Is(hctx.Err(), context.DeadlineExceeded) {
		return &Error{Code: CodeHandshakeFailed, Err: fmt.Errorf("%w: %w", context.DeadlineExceeded, err)}
	}
	return &Error{Code: CodeHandshakeFailed, Err: err}
}

// invalidArgument closes conn, when there is one, and returns CodeInvalidArgument.
func invalidArgument(conn net.Conn, cause error) error {
	if conn != nil {
		_ = conn.Close()
	}
	return &Error{Code: CodeInvalidArgument, Err: cause}
}

// proofOnly allows PROOF in stage 1, which comes first (P-27). REMOVAL_NOTICE is
// refused here as out of order: the notice comes only after the first PROOF (P-35).
func proofOnly(t frameType) bool {
	return t == frameProof
}

// dataOnly allows DATA once the session is open. A second PROOF, a list message, a clock message,
// or any other type, is out of order here (P-61). DATA is possible only after the clock response
// has arrived and the request of the other side has been answered (P-29), so the clock stage,
// which ends in open, comes before it.
func dataOnly(t frameType) bool {
	return t == frameData
}

// stageLimit is a time limit of a stage (P-30, P-31). When it passes, it records CodeTimedOut,
// sends REFUSE and closes the connection after closeWait (P-41). A limit that is stopped before
// it passes does nothing. The caller that sees stop or restart return false ends with finish.
type stageLimit struct {
	s       *Session
	timer   *time.Timer
	closer  *time.Timer   // closes the connection after closeWait; set before expired is closed
	expired chan struct{} // closed when the limit has passed and REFUSE has been sent
}

// startLimit starts a limit of wait for a stage. When it passes, the session ends with
// CodeTimedOut and cause.
func (s *Session) startLimit(wait time.Duration, cause error) *stageLimit {
	l := &stageLimit{s: s, expired: make(chan struct{})}
	l.timer = time.AfterFunc(wait, func() {
		defer close(l.expired)
		_ = s.record(&Error{Code: CodeTimedOut, Err: cause})
		l.closer = s.sendRefusal(CodeTimedOut)
	})
	return l
}

// stop stops the limit. It reports true when the limit was stopped before it passed. When it
// reports false, the limit has passed, and the caller ends the session with finish.
func (l *stageLimit) stop() bool {
	return l.timer.Stop()
}

// restart starts the limit again with a full wait, after a message of the other side has arrived in
// time. It reports false when the limit has passed, and the caller ends the session with finish. The
// timer is stopped when Reset runs, so it does not fire twice.
func (l *stageLimit) restart(wait time.Duration) bool {
	if !l.timer.Stop() {
		return false
	}
	l.timer.Reset(wait)
	return true
}

// finish ends the session after the limit has passed. REFUSE is on its way, so this waits for
// the other side to close, as for every REFUSE (P-41). It is called only after stop or restart
// has returned false, because it waits for the REFUSE of the limit.
func (l *stageLimit) finish() error {
	<-l.expired
	_, _ = io.Copy(io.Discard, l.s.tls)
	l.closer.Stop()
	l.s.release()
	return l.s.ended()
}

// ended returns the error that ends the session, or nil while it is open.
func (s *Session) ended() error {
	s.mu.Lock()
	final, closed := s.final, s.closed
	s.mu.Unlock()
	switch {
	case final != nil:
		return final
	case s.ctx.Err() != nil:
		return &Error{Code: CodeCanceled, Err: s.ctx.Err()}
	case closed:
		return &Error{Code: CodeSessionClosed, Err: net.ErrClosed}
	}
	return nil
}

// record stores err as the final error, unless one is stored already, and returns the stored one.
func (s *Session) record(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.final == nil {
		s.final = err
	}
	return s.final
}

// setValid notes that a valid frame has arrived from the other device.
func (s *Session) setValid() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.valid = true
}

// transportError maps a failed read or write that is not a protocol error. The final
// error of the session comes first, so that every later call reports the same reason,
// also a Send that was inside a write when a REFUSE ended the session. Then a context
// that ended gives CodeCanceled, and a local Close gives CodeSessionClosed. A dialler
// that has not yet had a valid frame gives CodeHandshakeFailed, because the listener
// may have refused this device (P-17). Anything else gives CodeConnectionFailed.
func (s *Session) transportError(err error) error {
	s.mu.Lock()
	final, closed, valid := s.final, s.closed, s.valid
	s.mu.Unlock()
	switch {
	case final != nil:
		return final
	case s.ctx.Err() != nil:
		return &Error{Code: CodeCanceled, Err: s.ctx.Err()}
	case closed:
		return &Error{Code: CodeSessionClosed, Err: net.ErrClosed}
	case s.dialler && !valid:
		return &Error{Code: CodeHandshakeFailed, Err: err}
	default:
		return &Error{Code: CodeConnectionFailed, Err: err}
	}
}

// receiveFailed ends the session after a failed read and returns the final error. A
// clean end is CodeSessionClosed. A protocol error is answered with a REFUSE, unless
// the broken frame was a REFUSE itself (P-74). Any other error is mapped by transportError.
func (s *Session) receiveFailed(f frame, err error) error {
	var pe *Error
	switch {
	case errors.As(err, &pe):
		final := s.record(pe)
		if f.kind != frameRefuse {
			s.answerRefusal(pe.Code)
		}
		s.release()
		return final
	case errors.Is(err, io.EOF):
		final := s.record(&Error{Code: CodeSessionClosed, Err: io.EOF})
		s.release()
		return final
	default:
		final := s.record(s.transportError(err))
		s.release()
		return final
	}
}

// answerRefusal sends REFUSE with the number of code, ends the sending direction with
// close_notify, and reads and discards data until the other side closes (P-41). A timer
// of closeLimit closes the connection if the other side does not close first. A
// cancelled context closes it earlier. While the session ends for a removal, the removal
// sends the REFUSE and drains, so this does nothing.
func (s *Session) answerRefusal(code Code) {
	if s.isRemoving() {
		return
	}
	timer := s.sendRefusal(code)
	_, _ = io.Copy(io.Discard, s.tls)
	timer.Stop()
}

// sendRefusal sends REFUSE with the number of code and ends the sending direction with
// close_notify. It starts the timer of closeLimit that closes the connection, and
// returns the timer: the caller stops it once the other side has closed (P-41). It writes
// nothing when a removal ends the session, which sends its own REFUSE.
func (s *Session) sendRefusal(code Code) *time.Timer {
	timer := time.AfterFunc(s.closeWait, func() { _ = s.raw.Close() })
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.isRemoving() {
		return timer
	}
	if number, ok := wireCode(code); ok {
		_, _ = s.tls.Write(encodeRefuse(number))
	}
	_ = s.tls.CloseWrite()
	return timer
}

// release closes the session. tls.Close sends close_notify first. The context
// watcher (stop) stays active until then, so that a cancelled context cuts the wait short.
// While the session ends for a removal, endRemoved closes it, so release does nothing.
func (s *Session) release() {
	if s.isRemoving() {
		return
	}
	s.closeConns()
}

// closeConns closes the TLS connection, the connection and the context watcher, and removes the
// session from the watchers of its group. It is called once the session has ended.
func (s *Session) closeConns() {
	_ = s.tls.Close()
	_ = s.raw.Close()
	s.stop()
	s.mu.Lock()
	unwatch := s.unwatch
	s.unwatch = nil
	s.mu.Unlock()
	if unwatch != nil {
		unwatch()
	}
}

// isRemoving reports whether a removal ends the session (removalsession.go).
func (s *Session) isRemoving() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removing
}
