package peer

// Record exchange of the join (N-19 to N-23 of PEER_NETWORK_SPEC.md): the JOIN_REQUEST that a new device sends
// with its device record, and the JOIN_ANSWER with which the inviting device returns its own.
//
// Inputs: the dial function of the new device (a connection to the relay of the code or to the local network),
// the listener of the inviting device, the joining code (from Invitation.Code), the Identity of the device that
// sends, the Local values of the device (discovery key, region, addresses), the admit function that records a
// new device in the node, and random bytes for the nonce of each message (crypto/rand).
// Outputs: NetDevice of the other side (RequestJoin), or the error of the listener (ServeJoin). Errors are *Error
// values with the codes TIMED_OUT (no valid answer before the context ends), CANCELED (the context ended),
// MALFORMED_MESSAGE (a message that is damaged or does not open), LIMIT_EXCEEDED (a message above exchangeLimit),
// NODE_FAILED (a connection or write that fails) and the code of admit. Nothing is written to a log.
// Calls to other components: Invitation.Code, Invitation.OnEnd and Invitation.Done (invitation.go), Identity.DeviceID
// and Identity.PublicKey (identity.go), JoinCode.exchangeKey (joincode.go), recordBody.encode (object.go),
// parseJoinRecord (decode.go), NetDevice.validate (device.go), Clock (settings.go), and crypto/aes, crypto/cipher,
// crypto/rand, context, encoding/binary, io, net, net/netip, slices, sync and time. The clock only times the waits
// and the limits; the tests give a simulated one.
//
// Obligations:
//   - X-1 An exchange message is version (1 byte, value 1), kind (1 byte), nonce (12 bytes), then the ciphertext
//     and its tag (16 bytes) of AES-256-GCM. The additional data is the version and the kind. The overhead is
//     30 bytes, the message has at most 65,536 bytes, and its payload is never empty (N-19).
//   - X-2 A JOIN_REQUEST (kind 0x01) is sealed with join-request-key, and a JOIN_ANSWER (kind 0x02) with
//     join-answer-key. Both payloads are device records of key number 0 (N-19, Table 6).
//   - X-3 On the connection, a message is preceded by its length in 4 bytes. The length is checked against zero
//     and the limit before any byte of the message is allocated or read (N-20).
//   - X-4 One message goes in each direction. A new device repeats its request every exchangeWait (N-23) and
//     takes the first valid answer. The inviting device closes a connection that has no complete request within
//     exchangeOpen of its opening (N-20). Each connection is closed when its exchange ends.
//   - X-5 A message that is damaged, of an unknown version or kind, or does not open is dropped without an answer.
//     The inviting device answers only a valid request, and only on the connection that carried it (N-21, N-23).
//   - X-6 The inviting device handles one new device at a time. The first valid device is held for exchangeHold
//     after its last valid request. Another device is dropped while it is held. The same device, with the same
//     network key, is answered again without a second admit (N-23 step 3).
//   - X-7 At most exchangeRate connections (each carries one message) are accepted for each remote address in one
//     second, and at most exchangeMaxConns connections are open at once. The others are closed at once (N-21).
//   - X-8 The admit function is called before the answer is sent. Its error drops the request and releases the hold.
//     A panic in a handler closes its connection and does not stop the listener.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// exchangeVersion is the version byte of an exchange message (N-19).
	exchangeVersion = 1
	// exchangeKindJoinRequest and exchangeKindJoinAnswer are the kind bytes of Table 6.
	exchangeKindJoinRequest = 0x01
	exchangeKindJoinAnswer  = 0x02

	// labelJoinRequestKey and labelJoinAnswerKey are the labels of the keys of the two messages (N-19).
	labelJoinRequestKey = "join-request-key"
	labelJoinAnswerKey  = "join-answer-key"

	// exchangeNonceLength is the length of the nonce of an exchange message (N-19).
	exchangeNonceLength = 12
	// exchangeTagLength is the length of the tag of an exchange message (N-19).
	exchangeTagLength = 16
	// exchangeOverhead is the length of an exchange message without its payload: version, kind, nonce and tag.
	exchangeOverhead = 2 + exchangeNonceLength + exchangeTagLength
	// exchangeLimit is the largest exchange message (N-19), and the largest length that a carrier may announce (N-20).
	exchangeLimit = 65536
	// exchangeCarrierLength is the length of the 4-byte length in front of a message on the local network (N-20).
	exchangeCarrierLength = 4

	// exchangeWait is the interval of the repeated JOIN_REQUEST and the wait for an answer (ExchangeWait, Table 13).
	exchangeWait = 5 * time.Second
	// exchangeOpen is the time after which the inviting device closes a connection with no complete request (N-20).
	exchangeOpen = 10 * time.Second
	// exchangeHold is the time for which the inviting device holds one new device after its last valid request
	// (X-6). It is a value of this package, not a row of Table 13.
	exchangeHold = 30 * time.Second
	// exchangeRate is the number of messages processed for each remote address in one second (ExchangeRate, N-21).
	exchangeRate = 20
	// exchangeMaxConns is the number of connections that the inviting device serves at once (X-7).
	exchangeMaxConns = 8
)

// badMessage returns MALFORMED_MESSAGE, the refusal of an exchange message that is damaged or does not open (X-5).
func badMessage(format string, args ...any) error {
	return &Error{Code: CodeMalformedMessage, Err: fmt.Errorf(format, args...)}
}

// exchangeAEAD returns AES-256-GCM for an exchange key (N-19).
func exchangeAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != symmetricKeyLength {
		return nil, invalid("exchange key has %d bytes, want %d", len(key), symmetricKeyLength)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalid("exchange key: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, invalid("exchange key: %v", err)
	}
	return gcm, nil
}

// checkExchangeKind refuses a kind other than the two of the join (X-2).
func checkExchangeKind(kind uint8) error {
	if kind != exchangeKindJoinRequest && kind != exchangeKindJoinAnswer {
		return badMessage("exchange kind %d is not used by the join", kind)
	}
	return nil
}

// sealExchange returns an exchange message of the kind with the payload, with a random nonce (X-1, X-2).
func sealExchange(key []byte, kind uint8, payload []byte) ([]byte, error) {
	nonce := make([]byte, exchangeNonceLength)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("exchange nonce: %w", err)}
	}
	return sealExchangeWithNonce(key, kind, payload, nonce)
}

// sealExchangeWithNonce returns the exchange message with the given nonce. The tests use it to compare the
// bytes of a vector. A nonce of the wrong length is refused.
func sealExchangeWithNonce(key []byte, kind uint8, payload, nonce []byte) ([]byte, error) {
	if err := checkExchangeKind(kind); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, badMessage("exchange payload is empty")
	}
	if len(payload)+exchangeOverhead > exchangeLimit {
		return nil, &Error{Code: LimitExceeded, Err: fmt.Errorf("exchange payload has %d bytes, the limit is %d", len(payload), exchangeLimit-exchangeOverhead)}
	}
	if err := checkLength("exchange nonce", nonce, exchangeNonceLength); err != nil {
		return nil, err
	}
	gcm, err := exchangeAEAD(key)
	if err != nil {
		return nil, err
	}
	head := []byte{exchangeVersion, kind}
	out := slices.Concat(head, nonce)
	return gcm.Seal(out, nonce, payload, head), nil
}

// openExchange returns the payload of an exchange message of the kind (X-1, X-5). A message of another version
// or kind, or one whose tag does not verify, is MALFORMED_MESSAGE, and nothing is returned.
func openExchange(key []byte, kind uint8, msg []byte) ([]byte, error) {
	if err := checkExchangeKind(kind); err != nil {
		return nil, err
	}
	if len(msg) <= exchangeOverhead {
		return nil, badMessage("exchange message has %d bytes, want more than %d", len(msg), exchangeOverhead)
	}
	if len(msg) > exchangeLimit {
		return nil, &Error{Code: LimitExceeded, Err: fmt.Errorf("exchange message has %d bytes, the limit is %d", len(msg), exchangeLimit)}
	}
	if msg[0] != exchangeVersion {
		return nil, badMessage("exchange version is %d, want %d", msg[0], exchangeVersion)
	}
	if msg[1] != kind {
		return nil, badMessage("exchange kind is %d, want %d", msg[1], kind)
	}
	gcm, err := exchangeAEAD(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, msg[2:2+exchangeNonceLength], msg[2+exchangeNonceLength:], msg[:2])
	if err != nil {
		return nil, badMessage("exchange message does not open")
	}
	return plain, nil
}

// writeCarrier writes a message with its 4-byte length (X-3). A message of zero bytes or above the limit
// is refused before anything is written.
func writeCarrier(w io.Writer, msg []byte) error {
	if len(msg) == 0 || len(msg) > exchangeLimit {
		return &Error{Code: LimitExceeded, Err: fmt.Errorf("exchange message has %d bytes, the limit is %d", len(msg), exchangeLimit)}
	}
	length, err := uint32Count("exchange message", len(msg))
	if err != nil {
		return err
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, exchangeCarrierLength+len(msg)), length)
	out = append(out, msg...)
	if _, err := w.Write(out); err != nil {
		return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("write exchange message: %w", err)}
	}
	return nil
}

// readCarrier reads one message with its length (X-3). The length is checked before the message is
// allocated or read: zero, or above exchangeLimit, is refused. A message that ends early is MALFORMED_MESSAGE.
func readCarrier(r io.Reader) ([]byte, error) {
	var head [exchangeCarrierLength]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, badMessage("exchange message has no length: %v", err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 {
		return nil, badMessage("exchange message announces no bytes")
	}
	if n > exchangeLimit {
		return nil, &Error{Code: LimitExceeded, Err: fmt.Errorf("exchange message announces %d bytes, the limit is %d", n, exchangeLimit)}
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, badMessage("exchange message ends early: %v", err)
	}
	return msg, nil
}

// ownRecord returns the device record that the device sends in the join: key number 0, sequence number 1, its
// network key, the discovery key and region of Local, and its addresses (N-13, N-15).
func ownRecord(id *Identity, local Local) (recordBody, error) {
	if len(local.Addresses) > maxRecordAddresses {
		return recordBody{}, invalid("%d addresses, at most %d allowed", len(local.Addresses), maxRecordAddresses)
	}
	var regions []uint16
	if local.Region != 0 {
		regions = []uint16{local.Region}
	}
	discovery := slices.Clone(local.DiscoveryKey[:])
	return recordBody{
		device:       id.DeviceID(),
		keyNumber:    0,
		sequence:     1,
		networkKey:   id.PublicKey(KeyNetwork),
		discoveryKey: discovery,
		regions:      regions,
		addresses:    slices.Clone(local.Addresses),
	}, nil
}

// netDeviceOf turns a checked device record of the join into the NetDevice of a node (N-13). Its first relay
// region is the region of the device, and it has the given access. A record that does not validate is refused.
func netDeviceOf(rec *recordBody, access NetAccess) (NetDevice, error) {
	dev := NetDevice{ID: rec.device, Access: access, Addresses: slices.Clone(rec.addresses)}
	copy(dev.NetworkKey[:], rec.networkKey)
	copy(dev.DiscoveryKey[:], rec.discoveryKey)
	if len(rec.regions) > 0 {
		dev.Region = rec.regions[0]
	}
	if err := dev.validate(); err != nil {
		return NetDevice{}, err
	}
	return dev, nil
}

// contextError maps the end of the context of the caller: a deadline is TIMED_OUT, a cancel is CANCELED.
func contextError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: CodeTimedOut, Err: err}
	}
	return &Error{Code: CodeCanceled, Err: err}
}

// RequestJoin sends the device record of the new device as a JOIN_REQUEST, and returns the device of the
// inviting device from its JOIN_ANSWER (N-23 step 2). A new attempt starts every exchangeWait, each on its own
// connection from dial, and the first valid answer wins. The call ends when the context ends (X-4).
func RequestJoin(ctx context.Context, dial func(context.Context) (net.Conn, error), code JoinCode, id *Identity, local Local) (NetDevice, error) {
	return requestJoin(ctx, dial, code, id, local, systemClock{})
}

// requestJoin is RequestJoin with the clock of the waits given by the caller (N-23 step 2, X-4).
func requestJoin(ctx context.Context, dial func(context.Context) (net.Conn, error), code JoinCode, id *Identity, local Local, clock Clock) (NetDevice, error) {
	own, err := ownRecord(id, local)
	if err != nil {
		return NetDevice{}, err
	}
	ownBytes, err := own.encode()
	if err != nil {
		return NetDevice{}, err
	}
	requestKey, err := code.exchangeKey(labelJoinRequestKey)
	if err != nil {
		return NetDevice{}, err
	}
	answerKey, err := code.exchangeKey(labelJoinAnswerKey)
	if err != nil {
		return NetDevice{}, err
	}
	msg, err := sealExchange(requestKey, exchangeKindJoinRequest, ownBytes)
	if err != nil {
		return NetDevice{}, err
	}

	attempts, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	found := make(chan NetDevice, 1)
	for {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dev, err := requestOnce(attempts, dial, msg, answerKey, clock)
			if err != nil {
				return
			}
			select {
			case found <- dev:
			default:
			}
		}()
		wake := make(chan struct{}, 1)
		stopWait := clock.AfterFunc(exchangeWait, func() {
			select {
			case wake <- struct{}{}:
			default:
			}
		})
		select {
		case dev := <-found:
			stopWait()
			return dev, nil
		case <-wake:
		case <-ctx.Done():
			stopWait()
			return NetDevice{}, contextError(ctx.Err())
		}
	}
}

// requestOnce makes one attempt: it dials, sends the request, and reads and checks the answer. The connection is
// closed at the end, when the context ends, and exchangeOpen after the dial (X-4).
func requestOnce(ctx context.Context, dial func(context.Context) (net.Conn, error), msg, answerKey []byte, clock Clock) (NetDevice, error) {
	conn, err := dial(ctx)
	if err != nil {
		return NetDevice{}, &Error{Code: CodeNodeFailed, Err: fmt.Errorf("dial: %w", err)}
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	limit := clock.AfterFunc(exchangeOpen, func() { _ = conn.Close() })
	defer limit()
	if err := writeCarrier(conn, msg); err != nil {
		return NetDevice{}, err
	}
	answer, err := readCarrier(conn)
	if err != nil {
		return NetDevice{}, err
	}
	payload, err := openExchange(answerKey, exchangeKindJoinAnswer, answer)
	if err != nil {
		return NetDevice{}, err
	}
	rec, err := parseJoinRecord(payload)
	if err != nil {
		return NetDevice{}, err
	}
	return netDeviceOf(rec, AccessJoining)
}

// joinServer is the state of ServeJoin: the keys, the answer, the connections in use, the rate of each address
// and the device that is held (X-6, X-7).
type joinServer struct {
	admit      func(NetDevice) error
	requestKey []byte
	answerKey  []byte
	ownBytes   []byte
	clock      Clock

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	windows map[string]*exchangeWindow
	held    bool
	heldDev NetDevice
	heldAt  time.Time
}

// exchangeWindow counts the messages of one remote address in the second that began at start.
type exchangeWindow struct {
	start time.Time
	n     int
}

// remoteKey returns the address part of the remote end of conn, which is the key of its rate window.
func remoteKey(conn net.Conn) string {
	s := conn.RemoteAddr().String()
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String()
	}
	return s
}

// accept registers conn when the connection limit and the rate of its address allow it (X-7).
func (s *joinServer) accept(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) >= exchangeMaxConns {
		return false
	}
	if !s.allow(remoteKey(conn), s.clock.Now()) {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

// allow counts one message of the address at now, and reports whether it is within exchangeRate. The caller holds mu.
func (s *joinServer) allow(key string, now time.Time) bool {
	w := s.windows[key]
	if w == nil || now.Sub(w.start) >= time.Second {
		if len(s.windows) >= 4096 {
			for k, old := range s.windows {
				if now.Sub(old.start) >= time.Second {
					delete(s.windows, k)
				}
			}
		}
		w = &exchangeWindow{start: now}
		s.windows[key] = w
	}
	if w.n >= exchangeRate {
		return false
	}
	w.n++
	return true
}

// release removes conn from the connections in use.
func (s *joinServer) release(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, conn)
}

// closeAll closes every connection in use, so that their handlers end.
func (s *joinServer) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
}

// decide applies the hold of X-6 to a valid device and returns the sealed answer, or false when the request is
// dropped. The admit function runs under mu, so that the hold and the admission cannot interleave.
func (s *joinServer) decide(dev NetDevice) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	switch {
	case s.held && dev.ID == s.heldDev.ID && dev.NetworkKey == s.heldDev.NetworkKey:
		s.heldAt = now
	case s.held && now.Sub(s.heldAt) < exchangeHold:
		return nil, false
	default:
		if err := s.admit(dev); err != nil {
			s.held = false
			return nil, false
		}
		s.held = true
		s.heldDev = dev
		s.heldAt = now
	}
	answer, err := sealExchange(s.answerKey, exchangeKindJoinAnswer, s.ownBytes)
	if err != nil {
		return nil, false
	}
	return answer, true
}

// handle serves one connection: it reads the request, checks it, decides and writes the answer (X-4, X-5, X-8).
// The caller bounds the connection by exchangeOpen. A panic closes the connection without stopping the listener.
func (s *joinServer) handle(conn net.Conn) {
	defer func() { _ = recover() }()
	msg, err := readCarrier(conn)
	if err != nil {
		return
	}
	payload, err := openExchange(s.requestKey, exchangeKindJoinRequest, msg)
	if err != nil {
		return
	}
	rec, err := parseJoinRecord(payload)
	if err != nil {
		return
	}
	dev, err := netDeviceOf(rec, AccessJoining)
	if err != nil {
		return
	}
	answer, ok := s.decide(dev)
	if !ok {
		return
	}
	_ = writeCarrier(conn, answer)
}

// ServeJoin accepts connections on ln and answers the JOIN_REQUEST of each valid device with the device record of
// the inviting device (N-23 step 3). Each new device is passed to admit before its answer is sent. ServeJoin returns
// nil when the context ends or the invitation ends; both close ln, and the connections in use are closed too.
func ServeJoin(ctx context.Context, ln net.Listener, inv *Invitation, id *Identity, local Local, admit func(NetDevice) error) error {
	return serveJoin(ctx, ln, inv, id, local, admit, systemClock{})
}

// serveJoin is ServeJoin with the clock of the limits given by the caller (X-4, X-6, X-7).
func serveJoin(ctx context.Context, ln net.Listener, inv *Invitation, id *Identity, local Local, admit func(NetDevice) error, clock Clock) error {
	var closeOnce sync.Once
	closeListener := func() { closeOnce.Do(func() { _ = ln.Close() }) }
	// The listener is closed on every return, so that a refused start does not leave it open (X-8, N-23).
	defer closeListener()

	code, err := inv.Code()
	if err != nil {
		// The invitation has ended before the start: there is nothing to serve.
		return nil
	}
	own, err := ownRecord(id, local)
	if err != nil {
		return err
	}
	ownBytes, err := own.encode()
	if err != nil {
		return err
	}
	requestKey, err := code.exchangeKey(labelJoinRequestKey)
	if err != nil {
		return err
	}
	answerKey, err := code.exchangeKey(labelJoinAnswerKey)
	if err != nil {
		return err
	}
	s := &joinServer{
		admit:      admit,
		requestKey: requestKey,
		answerKey:  answerKey,
		ownBytes:   ownBytes,
		clock:      clock,
		conns:      make(map[net.Conn]struct{}),
		windows:    make(map[string]*exchangeWindow),
	}

	inv.OnEnd(closeListener)
	stop := context.AfterFunc(ctx, closeListener)
	defer stop()

	var wg sync.WaitGroup
	defer func() {
		s.closeAll()
		wg.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || invitationEnded(inv) {
				return nil
			}
			return &Error{Code: CodeNodeFailed, Err: fmt.Errorf("accept: %w", err)}
		}
		if !s.accept(conn) {
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.release(conn)
			defer func() { _ = conn.Close() }()
			// The connection closes exchangeOpen after its opening, whatever it is doing (N-20).
			limit := clock.AfterFunc(exchangeOpen, func() { _ = conn.Close() })
			defer limit()
			s.handle(conn)
		}()
	}
}

// invitationEnded reports whether the invitation has ended, without waiting.
func invitationEnded(inv *Invitation) bool {
	select {
	case <-inv.Done():
		return true
	default:
		return false
	}
}
