package peer

// Tests of recordexchange.go: the sealed exchange of the join request and the join answer (X-1, X-2), the carrier
// of one message on a connection (X-3), the new device (RequestJoin, requestJoin; X-4) and the inviting device
// (ServeJoin, serveJoin, joinServer; X-4 to X-8). The obligation that each test pins is named in its comment.
//
// Inputs: the vectors message-join-request, message-join-answer and device-record-join of doc/vectors/network.json;
// Table 13, N-19, N-20 and Table 6 of doc/PEER_NETWORK_SPEC.md; loopback listeners of this computer; and the simulated
// clock fakeClock of invitation_test.go. No test sleeps: a wait is a poll with a deadline, and time moves by Advance.
// Outputs: test results only.
// Calls: recordexchange.go (sealExchange, sealExchangeWithNonce, openExchange, writeCarrier, readCarrier, ownRecord,
// netDeviceOf, requestJoin, RequestJoin, serveJoin, ServeJoin, joinServer), invitation.go (through newTestInvitation),
// joincode.go (newJoinCode, exchangeKey), decode.go (parseJoinRecord), object.go (recordBody.encode), settings.go
// (DefaultSettings, parseSpecDefault) and the helpers of the other tests of this package.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// exchangeReplyDeadline bounds each wait of these tests for a reply or a close. A server that does neither
// fails the test. It is a deadline, not a sleep.
const exchangeReplyDeadline = 5 * time.Second

// TestExchangeVectors checks the sealed messages of the join request and the join answer against the vectors
// (N-19, Table 6): each message seals with its key, nonce and payload to the vector output, and opens back to the
// payload with the kind of its message.
func TestExchangeVectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		vector string
		kind   byte
	}{
		{"message-join-request", exchangeKindJoinRequest},
		{"message-join-answer", exchangeKindJoinAnswer},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			v := vectorOf(t, networkDocument, c.vector)
			key := v.input(t, "key")
			nonce := v.input(t, "nonce")
			payload := v.input(t, "payload")
			want := v.output(t)
			got, err := sealExchangeWithNonce(key, c.kind, payload, nonce)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("sealed message differs from the vector")
			}
			back, err := openExchange(key, c.kind, got)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(back, payload) {
				t.Fatal("opened payload differs from the sealed payload")
			}
		})
	}
}

// TestExchangeVectorPayloads checks that the payloads of both vectors are device records of key number 0 (X-2).
func TestExchangeVectorPayloads(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"message-join-request", "message-join-answer"} {
		t.Run(name, func(t *testing.T) {
			v := vectorOf(t, networkDocument, name)
			rec, err := parseJoinRecord(v.input(t, "payload"))
			check(t, err)
			if rec.keyNumber != 0 {
				t.Fatalf("key number is %d, want 0", rec.keyNumber)
			}
		})
	}
}

// TestExchangeKeysAreSeparate checks that a message sealed for one exchange key does not open with the other
// (X-2): a JOIN_REQUEST sealed with join-request-key is refused under join-answer-key, and the reverse.
func TestExchangeKeysAreSeparate(t *testing.T) {
	t.Parallel()
	v := vectorOf(t, networkDocument, "message-join-request")
	requestKey := v.input(t, "key")
	payload := v.input(t, "payload")
	answerKey := pattern(0x77, symmetricKeyLength)
	msg, err := sealExchange(requestKey, exchangeKindJoinRequest, payload)
	check(t, err)
	if _, err := openExchange(answerKey, exchangeKindJoinRequest, msg); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("request opened under the answer key: %v", err)
	}
	reply, err := sealExchange(answerKey, exchangeKindJoinAnswer, payload)
	check(t, err)
	if _, err := openExchange(requestKey, exchangeKindJoinAnswer, reply); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("answer opened under the request key: %v", err)
	}
}

// TestExchangeMessageLayout checks the layout of an exchange message (X-1): version, kind, nonce, then the
// ciphertext and its tag, an overhead of 30 bytes, and the refusal of an empty payload, of a payload above the
// limit, and of a message above the limit or too short to hold a payload.
func TestExchangeMessageLayout(t *testing.T) {
	t.Parallel()
	key := pattern(0x42, symmetricKeyLength)
	nonce := pattern(0x07, exchangeNonceLength)
	payload := pattern(0x10, 100)
	msg, err := sealExchangeWithNonce(key, exchangeKindJoinRequest, payload, nonce)
	check(t, err)
	if exchangeOverhead != 30 {
		t.Fatalf("overhead is %d, want 30", exchangeOverhead)
	}
	if len(msg) != len(payload)+exchangeOverhead {
		t.Fatalf("message has %d bytes, want %d", len(msg), len(payload)+exchangeOverhead)
	}
	if msg[0] != exchangeVersion || msg[1] != exchangeKindJoinRequest {
		t.Fatalf("version and kind are %d and %d", msg[0], msg[1])
	}
	if !bytes.Equal(msg[2:2+exchangeNonceLength], nonce) {
		t.Fatal("the nonce does not follow the kind")
	}
	if _, err := sealExchangeWithNonce(key, exchangeKindJoinRequest, nil, nonce); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("empty payload: %v", err)
	}
	big := make([]byte, exchangeLimit-exchangeOverhead+1)
	if _, err := sealExchangeWithNonce(key, exchangeKindJoinRequest, big, nonce); codeOf(err) != LimitExceeded {
		t.Fatalf("payload above the limit: %v", err)
	}
	if _, err := openExchange(key, exchangeKindJoinRequest, make([]byte, exchangeLimit+1)); codeOf(err) != LimitExceeded {
		t.Fatalf("message above the limit: %v", err)
	}
	if _, err := openExchange(key, exchangeKindJoinRequest, msg[:exchangeOverhead]); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("message without payload: %v", err)
	}
}

// TestExchangeRefusals checks that openExchange drops each damaged message (X-5): a changed byte, a wrong
// kind, a short message and a message under another key.
func TestExchangeRefusals(t *testing.T) {
	t.Parallel()
	v := vectorOf(t, networkDocument, "message-join-request")
	key := v.input(t, "key")
	nonce := v.input(t, "nonce")
	payload := v.input(t, "payload")
	sealed, err := sealExchangeWithNonce(key, exchangeKindJoinRequest, payload, nonce)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	damaged := bytes.Clone(sealed)
	damaged[len(damaged)-1] ^= 0x01
	otherKey := bytes.Clone(key)
	otherKey[0] ^= 0x01
	cases := []struct {
		name string
		key  []byte
		kind byte
		msg  []byte
	}{
		{"changed byte", key, exchangeKindJoinRequest, damaged},
		{"wrong kind", key, exchangeKindJoinAnswer, sealed},
		{"short", key, exchangeKindJoinRequest, sealed[:exchangeOverhead-1]},
		{"other key", otherKey, exchangeKindJoinRequest, sealed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := openExchange(c.key, c.kind, c.msg); err == nil {
				t.Fatal("damaged message opened")
			}
		})
	}
}

// TestExchangeRoundTrip checks that a sealed message with a random nonce opens to its payload, and that the
// random nonce differs between two seals of the same payload (X-1).
func TestExchangeRoundTrip(t *testing.T) {
	t.Parallel()
	key := pattern(0x42, 32)
	payload := []byte("record")
	a, err := sealExchange(key, exchangeKindJoinRequest, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	b, err := sealExchange(key, exchangeKindJoinRequest, payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two seals of one payload are equal")
	}
	back, err := openExchange(key, exchangeKindJoinRequest, a)
	if err != nil || !bytes.Equal(back, payload) {
		t.Fatalf("open: %v", err)
	}
}

// TestExchangeConstants checks the timing and limit constants against PEER_NETWORK_SPEC.md: ExchangeWait and
// ExchangeRate against the rows of Table 13, the limit and the close time against the text of N-19 and N-20, and
// the kinds against Table 6 (N-19 to N-23).
func TestExchangeConstants(t *testing.T) {
	t.Parallel()
	spec := readSpec(t, "PEER_NETWORK_SPEC.md")

	waitText, err := specRowDefault(spec, "ExchangeWait")
	check(t, err)
	wait, err := parseSpecDefault(waitText)
	check(t, err)
	if exchangeWait != wait {
		t.Fatalf("exchangeWait is %v, Table 13 says %v", exchangeWait, wait)
	}

	rateText, err := specRowDefault(spec, "ExchangeRate")
	check(t, err)
	rate, err := strconv.Atoi(strings.Fields(rateText)[0])
	check(t, err)
	if exchangeRate != rate || !strings.HasSuffix(rateText, "per second") {
		t.Fatalf("exchangeRate is %d, Table 13 says %q", exchangeRate, rateText)
	}

	if exchangeOpen != 10*time.Second || !strings.Contains(spec, "closes after 10 s at the latest") {
		t.Fatalf("exchangeOpen is %v; N-20 gives 10 s", exchangeOpen)
	}
	if exchangeLimit != 65536 || !strings.Contains(spec, "A message has at most 65,536 bytes") {
		t.Fatalf("exchangeLimit is %d; N-19 gives 65,536 bytes", exchangeLimit)
	}
	if exchangeVersion != 1 || !strings.Contains(spec, "version (1 byte, value 1)") {
		t.Fatalf("exchangeVersion is %d; N-19 gives 1", exchangeVersion)
	}
	if exchangeKindJoinRequest != 0x01 || !strings.Contains(spec, "| `0x01` | `JOIN_REQUEST`") {
		t.Fatal("JOIN_REQUEST kind differs from Table 6")
	}
	if exchangeKindJoinAnswer != 0x02 || !strings.Contains(spec, "| `0x02` | `JOIN_ANSWER`") {
		t.Fatal("JOIN_ANSWER kind differs from Table 6")
	}
	if exchangeMaxConns != 8 {
		t.Fatalf("connections are %d, want 8", exchangeMaxConns)
	}
	if exchangeHold != 30*time.Second {
		t.Fatalf("hold is %v, want 30 s (X-6)", exchangeHold)
	}
}

// TestCarrierRoundTrip checks that a message written with its length is read back (X-3).
func TestCarrierRoundTrip(t *testing.T) {
	t.Parallel()
	msg := pattern(0x33, 40)
	var wire bytes.Buffer
	check(t, writeCarrier(&wire, msg))
	if got := binary.BigEndian.Uint32(wire.Bytes()); int(got) != len(msg) {
		t.Fatalf("length prefix is %d, want %d", got, len(msg))
	}
	back, err := readCarrier(&wire)
	check(t, err)
	if !bytes.Equal(back, msg) {
		t.Fatal("message read differs from the message written")
	}
}

// TestCarrierRefusals checks the length of a carrier message (X-3): zero and a length above the limit are
// refused, and the length is refused before any body is read, so a header without body gives LIMIT_EXCEEDED.
// A message that ends early is MALFORMED_MESSAGE, and a writer that fails gives NODE_FAILED.
func TestCarrierRefusals(t *testing.T) {
	t.Parallel()
	if err := writeCarrier(io.Discard, nil); codeOf(err) != LimitExceeded {
		t.Fatalf("empty message written: %v", err)
	}
	if err := writeCarrier(io.Discard, make([]byte, exchangeLimit+1)); codeOf(err) != LimitExceeded {
		t.Fatalf("message above the limit written: %v", err)
	}
	if err := writeCarrier(brokenWriter{}, []byte("x")); codeOf(err) != CodeNodeFailed {
		t.Fatalf("failing writer: %v", err)
	}
	zero := binary.BigEndian.AppendUint32(nil, 0)
	if _, err := readCarrier(bytes.NewReader(zero)); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("zero length read: %v", err)
	}
	over := binary.BigEndian.AppendUint32(nil, exchangeLimit+1)
	if _, err := readCarrier(bytes.NewReader(over)); codeOf(err) != LimitExceeded {
		t.Fatalf("length above the limit read: %v", err)
	}
	early := binary.BigEndian.AppendUint32(nil, 100)
	if _, err := readCarrier(bytes.NewReader(append(early, 1, 2, 3))); codeOf(err) != CodeMalformedMessage {
		t.Fatalf("message that ends early read: %v", err)
	}
}

// brokenWriter is a writer whose every write fails.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken writer")
}

// TestOwnRecordOfTheJoin checks the device record that a new device or an inviting device sends in the join (X-2):
// key number 0, sequence number 1, its network key, and the discovery key, region and addresses of Local. A region
// of 0 is not written, and more than 16 addresses are refused.
func TestOwnRecordOfTheJoin(t *testing.T) {
	t.Parallel()
	id := memberIdentity(t, 4)
	local := exchangeLocal(0x41)
	rec, err := ownRecord(id, local)
	check(t, err)
	if rec.keyNumber != 0 || rec.sequence != 1 || rec.device != id.DeviceID() {
		t.Fatalf("key number %d, sequence %d", rec.keyNumber, rec.sequence)
	}
	if !slices.Equal(rec.regions, []uint16{local.Region}) {
		t.Fatalf("regions are %v, want %d", rec.regions, local.Region)
	}
	local.Region = 0
	rec, err = ownRecord(id, local)
	check(t, err)
	if len(rec.regions) != 0 {
		t.Fatalf("region 0 is written as %v", rec.regions)
	}
	local.Addresses = make([]netip.AddrPort, maxRecordAddresses+1)
	if _, err := ownRecord(id, local); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("%d addresses: %v", len(local.Addresses), err)
	}
}

// TestNetDeviceOfChecksTheRecord checks that a record of the join becomes a NetDevice with the given access, and
// that a record without a device identifier is refused (X-5).
func TestNetDeviceOfChecksTheRecord(t *testing.T) {
	t.Parallel()
	id := memberIdentity(t, 5)
	local := exchangeLocal(0x51)
	own, err := ownRecord(id, local)
	check(t, err)
	dev, err := netDeviceOf(&own, AccessJoining)
	check(t, err)
	if dev.ID != id.DeviceID() || dev.Access != AccessJoining || dev.Region != local.Region {
		t.Fatalf("device %+v does not match the record", dev)
	}
	if dev.NetworkKey != exchangeNetKey(id) || dev.DiscoveryKey != local.DiscoveryKey {
		t.Fatal("keys of the device differ from the record")
	}
	if !slices.Equal(dev.Addresses, local.Addresses) {
		t.Fatalf("addresses %v, want %v", dev.Addresses, local.Addresses)
	}
	own.device = DeviceID{}
	if _, err := netDeviceOf(&own, AccessJoining); codeOf(err) != CodeInvalidArgument {
		t.Fatalf("record without device: %v", err)
	}
}

// TestJoinServerAllowRate checks the rate of X-7 on its own: exchangeRate connections are accepted for one
// address in one second, the next one is refused, another address is not affected, and the window ends after one
// second.
func TestJoinServerAllowRate(t *testing.T) {
	t.Parallel()
	clock := newFakeClock(invitationStart)
	s := &joinServer{clock: clock, windows: map[string]*exchangeWindow{}}
	for i := range exchangeRate {
		if !s.allow("192.0.2.1", clock.Now()) {
			t.Fatalf("connection %d of one second refused", i+1)
		}
	}
	if s.allow("192.0.2.1", clock.Now()) {
		t.Fatalf("connection %d of one second accepted", exchangeRate+1)
	}
	if !s.allow("198.51.100.1", clock.Now()) {
		t.Fatal("another address was refused")
	}
	clock.Advance(time.Second)
	if !s.allow("192.0.2.1", clock.Now()) {
		t.Fatal("the window did not end after one second")
	}
}

// TestJoinServerDecideHold checks the hold of X-6 and the admission of X-8 on its own: the first valid device is
// admitted and answered; another device is dropped before admit while it is held; the same device is answered
// again without a second admit; another device is taken after exchangeHold; and an admit that fails drops the
// request and releases the hold.
func TestJoinServerDecideHold(t *testing.T) {
	t.Parallel()
	clock := newFakeClock(invitationStart)
	var admitted []DeviceID
	var fail atomic.Bool
	own := []byte("own record")
	key := pattern(0x55, symmetricKeyLength)
	s := &joinServer{
		clock:     clock,
		answerKey: key,
		ownBytes:  own,
		conns:     map[net.Conn]struct{}{},
		windows:   map[string]*exchangeWindow{},
		admit: func(dev NetDevice) error {
			if fail.Load() {
				return errors.New("admit refused")
			}
			admitted = append(admitted, dev.ID)
			return nil
		},
	}
	a := NetDevice{ID: DeviceID{1}, NetworkKey: [32]byte{0x11}, DiscoveryKey: [32]byte{0x22}, Access: AccessJoining}
	b := NetDevice{ID: DeviceID{2}, NetworkKey: [32]byte{0x12}, DiscoveryKey: [32]byte{0x22}, Access: AccessJoining}
	aOtherKey := a
	aOtherKey.NetworkKey = [32]byte{0x13}

	answered := func(dev NetDevice) bool {
		t.Helper()
		reply, ok := s.decide(dev)
		if ok {
			back, err := openExchange(key, exchangeKindJoinAnswer, reply)
			if err != nil || !bytes.Equal(back, own) {
				t.Fatalf("answer does not open to the own record: %v", err)
			}
		}
		return ok
	}
	if !answered(a) || len(admitted) != 1 {
		t.Fatal("first device not admitted and answered")
	}
	if answered(b) || len(admitted) != 1 {
		t.Fatal("second device taken while the first is held")
	}
	if answered(aOtherKey) || len(admitted) != 1 {
		t.Fatal("same identifier with another network key taken while the first is held")
	}
	if !answered(a) || len(admitted) != 1 {
		t.Fatal("same device not answered again without a second admit")
	}
	clock.Advance(exchangeHold - time.Second)
	if answered(b) {
		t.Fatal("second device taken before the hold ended")
	}
	clock.Advance(time.Second)
	if !answered(b) || len(admitted) != 2 || admitted[1] != b.ID {
		t.Fatal("second device not taken after the hold")
	}
	clock.Advance(exchangeHold)
	fail.Store(true)
	if answered(a) {
		t.Fatal("a device whose admit fails was answered")
	}
	fail.Store(false)
	if !answered(a) || len(admitted) != 3 {
		t.Fatal("a failed admit kept the hold")
	}
}

// exchangeServer is an inviting device of one test: an invitation on a simulated clock, the listener of the test and
// ServeJoin running on it until the test ends.
type exchangeServer struct {
	t          *testing.T
	clock      *fakeClock
	invitation *Invitation
	code       JoinCode
	addr       string
	id         *Identity
	local      Local
	cancel     context.CancelFunc
	done       chan error
	once       sync.Once
	served     error

	mu     sync.Mutex
	admits []NetDevice
}

// loopbackListener returns a listener on an address of this computer.
func loopbackListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// startExchangeServer runs ServeJoin on ln with a new invitation. admit is the admit function of the test; nil admits
// every device. Every device that reaches admit is recorded, whatever admit returns.
func startExchangeServer(t *testing.T, ln net.Listener, admit func(NetDevice) error) *exchangeServer {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	clock := newFakeClock(invitationStart)
	inv := newTestInvitation(t, ctx, clock, DefaultSettings())
	s := &exchangeServer{
		t:          t,
		clock:      clock,
		invitation: inv,
		code:       openCode(t, inv),
		addr:       ln.Addr().String(),
		id:         memberIdentity(t, 1),
		local:      exchangeLocal(0x21),
		cancel:     cancel,
		done:       make(chan error, 1),
	}
	record := func(dev NetDevice) error {
		s.mu.Lock()
		s.admits = append(s.admits, dev)
		s.mu.Unlock()
		if admit == nil {
			return nil
		}
		return admit(dev)
	}
	go func() { s.done <- serveJoin(ctx, ln, inv, s.id, s.local, record, clock) }()
	t.Cleanup(s.stop)
	return s
}

// wait returns the result of ServeJoin, waiting at most exchangeReplyDeadline. It may be called more than once.
func (s *exchangeServer) wait() error {
	s.once.Do(func() {
		select {
		case s.served = <-s.done:
		case <-time.After(exchangeReplyDeadline):
			s.t.Error("ServeJoin did not return")
		}
	})
	return s.served
}

// stop ends ServeJoin through its context and checks that it returned nil.
func (s *exchangeServer) stop() {
	s.cancel()
	if err := s.wait(); err != nil {
		s.t.Errorf("ServeJoin: %v", err)
	}
}

// dial connects a new device to the server; it is the dial function of RequestJoin.
func (s *exchangeServer) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", s.addr)
}

// connect opens a raw connection that the test drives itself, and closes it at the end of the test.
func (s *exchangeServer) connect(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", s.addr)
	check(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// admitted returns the devices that reached admit, in order.
func (s *exchangeServer) admitted() []NetDevice {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.admits)
}

// waitArmed waits until the clock has the timers that the server arms for the connections it has accepted.
func (s *exchangeServer) waitArmed(n int) {
	s.t.Helper()
	waitTrue(s.t, "the server to hold "+strconv.Itoa(n)+" timers", func() bool { return s.clock.armed() >= n })
}

// waitTrue polls cond until it holds, and fails the test at exchangeReplyDeadline. Tests use it where a goroutine
// must reach a point before the test moves the simulated clock.
func waitTrue(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(exchangeReplyDeadline)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
		runtime.Gosched()
	}
}

// armed returns the number of timers of the clock that have neither run nor been stopped.
func (c *fakeClock) armed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return n
}

// exchangeNetKey returns the public network key of an identity as the array of a NetDevice.
func exchangeNetKey(id *Identity) [32]byte {
	var k [32]byte
	copy(k[:], id.PublicKey(KeyNetwork))
	return k
}

// exchangeLocal returns the local values of a device for the tests: a discovery key, a region and one IPv6 address.
func exchangeLocal(seed byte) Local {
	var dk [32]byte
	copy(dk[:], pattern(seed, 32))
	return Local{
		DiscoveryKey: dk,
		Region:       3,
		Addresses:    []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::10]:7000")},
	}
}

// ownRecordBytes returns the plaintext device record of a device, as the join sends it.
func ownRecordBytes(t *testing.T, id *Identity, local Local) []byte {
	t.Helper()
	rec, err := ownRecord(id, local)
	check(t, err)
	b, err := rec.encode()
	check(t, err)
	return b
}

// requestMessage returns the sealed JOIN_REQUEST of a device, carried with its length, under the key given.
func requestMessage(t *testing.T, key []byte, kind uint8, payload []byte) []byte {
	t.Helper()
	msg, err := sealExchange(key, kind, payload)
	check(t, err)
	return msg
}

// validRequest returns the sealed JOIN_REQUEST of a device for the code of the server.
func validRequest(t *testing.T, code JoinCode, id *Identity, local Local) []byte {
	t.Helper()
	key, err := code.exchangeKey(labelJoinRequestKey)
	check(t, err)
	return requestMessage(t, key, exchangeKindJoinRequest, ownRecordBytes(t, id, local))
}

// exchangeReply connects to addr, sends msg with its length, and returns the message that the server answers with,
// or nil when the server closes the connection with no answer. A server that neither answers nor closes fails the test.
func exchangeReply(t *testing.T, addr string, msg []byte) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	check(t, err)
	defer func() { _ = conn.Close() }()
	check(t, conn.SetDeadline(time.Now().Add(exchangeReplyDeadline)))
	// The server may close before it has read everything, so a write error is no failure: the reply decides.
	_ = writeCarrier(conn, msg)
	raw, err := io.ReadAll(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the server neither answered nor closed the connection")
	}
	if len(raw) == 0 {
		return nil
	}
	if len(raw) < exchangeCarrierLength || int(binary.BigEndian.Uint32(raw)) != len(raw)-exchangeCarrierLength {
		t.Fatalf("answer of %d bytes is not one carrier message", len(raw))
	}
	return raw[exchangeCarrierLength:]
}

// wantAnswer checks that reply is the JOIN_ANSWER of the server: it opens under join-answer-key and holds the device
// record of the server (N-23 step 3).
func wantAnswer(t *testing.T, code JoinCode, reply []byte, server DeviceID) {
	t.Helper()
	if reply == nil {
		t.Fatal("the device was not answered")
	}
	key, err := code.exchangeKey(labelJoinAnswerKey)
	check(t, err)
	payload, err := openExchange(key, exchangeKindJoinAnswer, reply)
	check(t, err)
	rec, err := parseJoinRecord(payload)
	check(t, err)
	if rec.device != server {
		t.Fatal("the answer names another device")
	}
}

// wantSilence checks that the server did not answer.
func wantSilence(t *testing.T, reply []byte) {
	t.Helper()
	if reply != nil {
		t.Fatal("the server answered a message that it must drop")
	}
}

// expectOpen checks that the server has not closed conn yet: a read has no data and waits until its deadline.
func expectOpen(t *testing.T, conn net.Conn) {
	t.Helper()
	check(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err := conn.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection closed before its limit: %v", err)
	}
}

// expectEOF checks that the server has closed conn: a read ends with no data and no error other than the end.
func expectEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	check(t, conn.SetReadDeadline(time.Now().Add(exchangeReplyDeadline)))
	n, err := conn.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("connection is not closed: %d bytes, %v", n, err)
	}
}

// TestRequestJoinReceivesTheInviterRecord checks a complete exchange (criterion 1 of KR-035 on the wire): the new
// device sends its record, gets the record of the inviter with the access AccessJoining, and the inviter admits the
// new device before it answers (X-2, X-8).
func TestRequestJoinReceivesTheInviterRecord(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	dev, err := RequestJoin(t.Context(), s.dial, s.code, newcomer, local)
	check(t, err)
	if dev.ID != s.id.DeviceID() || dev.NetworkKey != exchangeNetKey(s.id) || dev.DiscoveryKey != s.local.DiscoveryKey {
		t.Fatal("the device returned is not the inviter")
	}
	if dev.Region != s.local.Region || dev.Access != AccessJoining || !slices.Equal(dev.Addresses, s.local.Addresses) {
		t.Fatalf("region %d, access %v or addresses %v differ from the inviter's", dev.Region, dev.Access, dev.Addresses)
	}
	got := s.admitted()
	if len(got) != 1 || got[0].ID != newcomer.DeviceID() || got[0].NetworkKey != exchangeNetKey(newcomer) {
		t.Fatalf("admitted %v, want the newcomer once", got)
	}
	if got[0].Access != AccessJoining || got[0].Region != local.Region {
		t.Fatalf("admitted device has access %v and region %d", got[0].Access, got[0].Region)
	}
}

// TestServeJoinDropsBadMessages checks that each damaged or refused request is dropped with no answer, and that
// none reaches admit (X-2, X-5): a wrong code, a changed byte, a wrong version, the kind of an answer, a key number
// other than 0, a truncated record, a request sealed under join-answer-key, and a record with a zero network key.
func TestServeJoinDropsBadMessages(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	requestKey, err := s.code.exchangeKey(labelJoinRequestKey)
	check(t, err)
	answerKey, err := s.code.exchangeKey(labelJoinAnswerKey)
	check(t, err)
	otherCode, err := newJoinCode(0)
	check(t, err)
	otherKey, err := otherCode.exchangeKey(labelJoinRequestKey)
	check(t, err)
	payload := ownRecordBytes(t, newcomer, local)
	valid := validRequest(t, s.code, newcomer, local)

	changed := bytes.Clone(valid)
	changed[len(changed)-1] ^= 0x01
	wrongVersion := bytes.Clone(valid)
	wrongVersion[0] = exchangeVersion + 1
	keyNumberOne, err := ownRecord(newcomer, local)
	check(t, err)
	keyNumberOne.keyNumber = 1
	keyNumberOneBytes, err := keyNumberOne.encode()
	check(t, err)
	zeroKey, err := ownRecord(newcomer, local)
	check(t, err)
	zeroKey.networkKey = make([]byte, networkKeyLength)
	zeroKeyBytes, err := zeroKey.encode()
	check(t, err)

	cases := []struct {
		name string
		msg  []byte
	}{
		{"wrong code", requestMessage(t, otherKey, exchangeKindJoinRequest, payload)},
		{"changed byte", changed},
		{"wrong version", wrongVersion},
		{"kind of an answer", requestMessage(t, requestKey, exchangeKindJoinAnswer, payload)},
		{"key number not 0", requestMessage(t, requestKey, exchangeKindJoinRequest, keyNumberOneBytes)},
		{"truncated record", requestMessage(t, requestKey, exchangeKindJoinRequest, payload[:10])},
		{"sealed under the answer key", requestMessage(t, answerKey, exchangeKindJoinRequest, payload)},
		{"zero network key", requestMessage(t, requestKey, exchangeKindJoinRequest, zeroKeyBytes)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantSilence(t, exchangeReply(t, s.addr, c.msg))
		})
	}
	if n := len(s.admitted()); n != 0 {
		t.Fatalf("%d damaged requests reached admit", n)
	}
	wantAnswer(t, s.code, exchangeReply(t, s.addr, valid), s.id.DeviceID())
}

// TestServeJoinLengthCheckedBeforeBody checks X-3 on the wire: a zero length, and a length above the limit with no
// body after it, close the connection at once. A server that waited for the body would hold the connection until
// the deadline of the test.
func TestServeJoinLengthCheckedBeforeBody(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	for _, n := range []uint32{0, exchangeLimit + 1} {
		conn := s.connect(t)
		check(t, conn.SetDeadline(time.Now().Add(exchangeReplyDeadline)))
		check(t, writeAll(conn, binary.BigEndian.AppendUint32(nil, n)))
		expectEOF(t, conn)
	}
	if n := len(s.admitted()); n != 0 {
		t.Fatalf("%d requests reached admit", n)
	}
}

// writeAll writes b to conn in full.
func writeAll(conn net.Conn, b []byte) error {
	_, err := conn.Write(b)
	return err
}

// TestServeJoinConnectionLimit checks the limit of X-7 on connections: with exchangeMaxConns connections open, the
// next one is closed at once, with no answer and without waiting for the time limit of the connections.
func TestServeJoinConnectionLimit(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	base := s.clock.armed()
	for range exchangeMaxConns {
		s.connect(t)
	}
	s.waitArmed(base + exchangeMaxConns)
	wantSilence(t, exchangeReply(t, s.addr, validRequest(t, s.code, memberIdentity(t, 2), exchangeLocal(0x31))))
	if n := len(s.admitted()); n != 0 {
		t.Fatalf("%d requests reached admit", n)
	}
}

// TestServeJoinRateLimit checks the rate of X-7 on the wire: exchangeRate connections from one address in one
// second are served, and the next valid request of the same second gets no answer. After one second the same
// request is answered.
func TestServeJoinRateLimit(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	otherCode, err := newJoinCode(0)
	check(t, err)
	bad := validRequest(t, otherCode, memberIdentity(t, 3), exchangeLocal(0x32))
	for range exchangeRate {
		wantSilence(t, exchangeReply(t, s.addr, bad))
	}
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	valid := validRequest(t, s.code, newcomer, local)
	wantSilence(t, exchangeReply(t, s.addr, valid))
	s.clock.Advance(time.Second)
	wantAnswer(t, s.code, exchangeReply(t, s.addr, valid), s.id.DeviceID())
}

// TestServeJoinSilentConnectionCloses checks the time limit of X-4 (N-20): a connection that sends nothing is still
// open after 9 s and is closed at 10 s.
func TestServeJoinSilentConnectionCloses(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	base := s.clock.armed()
	conn := s.connect(t)
	s.waitArmed(base + 1)
	s.clock.Advance(exchangeOpen - time.Second)
	expectOpen(t, conn)
	s.clock.Advance(time.Second)
	expectEOF(t, conn)
}

// TestServeJoinSecondDeviceAfterHold checks the hold of X-6 end to end, with a simulated clock: the first device is
// held from 0 s; the second is dropped at 10 s; the first, at 20 s, is answered again without a second admit; the
// second is dropped at 40 s, since the hold runs from the last request of the first, and taken at 50 s.
func TestServeJoinSecondDeviceAfterHold(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	a := memberIdentity(t, 2)
	b := memberIdentity(t, 3)
	local := exchangeLocal(0x31)
	step := func(id *Identity, answered bool, admits int) {
		t.Helper()
		reply := exchangeReply(t, s.addr, validRequest(t, s.code, id, local))
		if answered {
			wantAnswer(t, s.code, reply, s.id.DeviceID())
		} else {
			wantSilence(t, reply)
		}
		if n := len(s.admitted()); n != admits {
			t.Fatalf("%d devices admitted, want %d", n, admits)
		}
	}
	step(a, true, 1)
	s.clock.Advance(10 * time.Second)
	step(b, false, 1)
	s.clock.Advance(10 * time.Second)
	step(a, true, 1)
	s.clock.Advance(20 * time.Second)
	step(b, false, 1)
	s.clock.Advance(10 * time.Second)
	step(b, true, 2)
	if got := s.admitted(); got[1].ID != b.DeviceID() {
		t.Fatal("the device admitted second is not the second device")
	}
}

// TestServeJoinPanicIsRecovered checks X-8: a panic in admit closes the connection with no answer, and the listener
// goes on serving the next device.
func TestServeJoinPanicIsRecovered(t *testing.T) {
	t.Parallel()
	var panicked atomic.Bool
	s := startExchangeServer(t, loopbackListener(t), func(NetDevice) error {
		if panicked.CompareAndSwap(false, true) {
			panic("test panic")
		}
		return nil
	})
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	wantSilence(t, exchangeReply(t, s.addr, validRequest(t, s.code, newcomer, local)))
	wantAnswer(t, s.code, exchangeReply(t, s.addr, validRequest(t, s.code, newcomer, local)), s.id.DeviceID())
}

// TestServeJoinAdmitErrorDropsRequest checks X-8: when admit refuses a device, the request gets no answer, and the
// next device is admitted at once, so the refused device did not keep the hold.
func TestServeJoinAdmitErrorDropsRequest(t *testing.T) {
	t.Parallel()
	var refused atomic.Bool
	s := startExchangeServer(t, loopbackListener(t), func(NetDevice) error {
		if refused.CompareAndSwap(false, true) {
			return errors.New("refused by the test")
		}
		return nil
	})
	local := exchangeLocal(0x31)
	wantSilence(t, exchangeReply(t, s.addr, validRequest(t, s.code, memberIdentity(t, 2), local)))
	wantAnswer(t, s.code, exchangeReply(t, s.addr, validRequest(t, s.code, memberIdentity(t, 3), local)), s.id.DeviceID())
	if n := len(s.admitted()); n != 2 {
		t.Fatalf("%d devices reached admit, want 2", n)
	}
}

// TestServeJoinEndsWithTheInvitation checks that the end of the invitation closes the listener and returns nil (N-23
// step 4): no new connection is accepted afterwards.
func TestServeJoinEndsWithTheInvitation(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	s.inv().Cancel()
	check(t, s.wait())
	if conn, err := net.Dial("tcp", s.addr); err == nil {
		_ = conn.Close()
		t.Fatal("the listener still accepts connections")
	}
}

// TestServeJoinEndsWithTheContext checks that the end of the context returns nil, closes the listener and ends the
// connections in use, so that a silent connection is closed too.
func TestServeJoinEndsWithTheContext(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	base := s.clock.armed()
	conn := s.connect(t)
	s.waitArmed(base + 1)
	s.cancel()
	check(t, s.wait())
	expectEOF(t, conn)
	if c, err := net.Dial("tcp", s.addr); err == nil {
		_ = c.Close()
		t.Fatal("the listener still accepts connections")
	}
}

// inv returns the invitation of the server.
func (s *exchangeServer) inv() *Invitation {
	return s.invitation
}

// tape records every byte that crosses a connection in either direction (N-19: the plaintext record stays inside
// the exchange message).
type tape struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// add appends b to the tape.
func (p *tape) add(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf.Write(b)
}

// bytes returns a copy of everything recorded.
func (p *tape) bytes() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.buf.Bytes())
}

// tapeConn is a connection whose reads and writes are recorded.
type tapeConn struct {
	net.Conn
	tape *tape
}

// Read reads from the connection and records the bytes read.
func (c tapeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.tape.add(b[:n])
	return n, err
}

// Write writes to the connection and records the bytes written.
func (c tapeConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.tape.add(b[:n])
	return n, err
}

// tapeListener is a listener whose accepted connections are recorded.
type tapeListener struct {
	net.Listener
	tape *tape
}

// Accept accepts a connection and wraps it in a tapeConn.
func (l tapeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return tapeConn{Conn: conn, tape: l.tape}, nil
}

// TestServeJoinNoPlaintextOnTheWire checks N-19 and N-23 on a complete exchange: neither the record of the new device
// nor the record of the inviter, nor their device identifiers, nor the discovery keys, nor the secret of the code
// appears on the connection in either direction.
func TestServeJoinNoPlaintextOnTheWire(t *testing.T) {
	t.Parallel()
	tp := &tape{}
	s := startExchangeServer(t, tapeListener{Listener: loopbackListener(t), tape: tp}, nil)
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	dial := func(ctx context.Context) (net.Conn, error) {
		conn, err := s.dial(ctx)
		if err != nil {
			return nil, err
		}
		return tapeConn{Conn: conn, tape: tp}, nil
	}
	_, err := RequestJoin(t.Context(), dial, s.code, newcomer, local)
	check(t, err)
	wire := tp.bytes()
	if len(wire) == 0 {
		t.Fatal("nothing crossed the connection")
	}
	secrets := map[string][]byte{
		"newcomer record":     ownRecordBytes(t, newcomer, local),
		"inviter record":      ownRecordBytes(t, s.id, s.local),
		"newcomer identifier": newcomer.DeviceID().bytes(),
		"inviter identifier":  s.id.DeviceID().bytes(),
		"newcomer discovery":  local.DiscoveryKey[:],
		"inviter discovery":   s.local.DiscoveryKey[:],
		"secret of the code":  s.code.secret[:],
	}
	for name, secret := range secrets {
		if bytes.Contains(wire, secret) {
			t.Fatalf("the %s is on the wire in plain", name)
		}
	}
}

// bytes returns the identifier as a slice, for the search on the wire.
func (d DeviceID) bytes() []byte {
	return d[:]
}

// TestRequestJoinRetriesEveryExchangeWait checks X-4: when the first attempt cannot dial, the next one starts
// exchangeWait after the first, and no earlier; the second attempt is answered.
func TestRequestJoinRetriesEveryExchangeWait(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)
	var dials atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return nil, errors.New("no route")
		}
		return s.dial(ctx)
	}
	type result struct {
		dev NetDevice
		err error
	}
	out := make(chan result, 1)
	base := s.clock.armed()
	go func() {
		dev, err := requestJoin(t.Context(), dial, s.code, newcomer, local, s.clock)
		out <- result{dev, err}
	}()
	waitTrue(t, "the first attempt", func() bool { return dials.Load() == 1 && s.clock.armed() > base })
	s.clock.Advance(exchangeWait - time.Nanosecond)
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d attempts before exchangeWait, want 1", n)
	}
	s.clock.Advance(time.Nanosecond)
	select {
	case r := <-out:
		check(t, r.err)
		if r.dev.ID != s.id.DeviceID() || r.dev.Access != AccessJoining {
			t.Fatal("the device returned is not the inviter")
		}
	case <-time.After(exchangeReplyDeadline):
		t.Fatal("RequestJoin did not return")
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d attempts, want 2", n)
	}
}

// TestRequestJoinEndsWithTheContext checks the end of the new device's exchange: a deadline gives TIMED_OUT, and a
// cancel gives CANCELED, when no answer comes (X-4).
func TestRequestJoinEndsWithTheContext(t *testing.T) {
	t.Parallel()
	s := startExchangeServer(t, loopbackListener(t), nil)
	otherCode, err := newJoinCode(0)
	check(t, err)
	newcomer := memberIdentity(t, 2)
	local := exchangeLocal(0x31)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, err = RequestJoin(ctx, s.dial, otherCode, newcomer, local)
	if codeOf(err) != CodeTimedOut {
		t.Fatalf("deadline: %v, want TIMED_OUT", err)
	}

	cctx, ccancel := context.WithCancel(t.Context())
	ccancel()
	_, err = RequestJoin(cctx, s.dial, s.code, newcomer, local)
	if codeOf(err) != CodeCanceled {
		t.Fatalf("cancel: %v, want CANCELED", err)
	}
}
