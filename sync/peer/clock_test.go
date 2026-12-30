package peer

// The tests of this file pin the clock stage of a session (section 6 of PEER_SPEC.md, P-64 to P-71)
// and SYN-13 with its acceptance criteria. They run the stage over memory pipes against a raw peer,
// with simulated clocks. Tests that need a valid time in a synctest bubble use bubbleClock, because the
// clock of a bubble starts on 2000-01-01, which P-70 refuses.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// skewedClock is the system clock moved by skew. Its times keep the monotonic reading of
// time.Now, so the round trip is measured as it is with the system clock.
type skewedClock struct {
	skew time.Duration
}

// Now returns the system time moved by skew.
func (c skewedClock) Now() time.Time {
	return time.Now().Add(c.skew)
}

// AfterFunc starts a timer of package time.
func (c skewedClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// bubbleClock is the clock of a synctest bubble moved to 2027-01-01 and then by skew. The clock
// of a bubble starts on 2000-01-01, which P-70 refuses.
func bubbleClock(skew time.Duration) Clock {
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Sub(time.Now())
	return skewedClock{skew: base + skew}
}

// withClock is a SessionOption that gives the session the clock c.
func withClock(c Clock) SessionOption {
	return func(s *Session) { s.clock = c }
}

// rawClockPeer plays the raw device of a session over conn with the local side: it runs the TLS
// handshake with the certificate cert, sends its own PROOF, and then runs clock on the connection.
// localDialler tells whether the local side dials. It must not use t, because it may run in a goroutine.
func rawClockPeer(ctx context.Context, conn net.Conn, cert tls.Certificate, raw, local *Identity, localDialler bool, clock func(*tls.Conn) error) error {
	tc, err := rawConn(ctx, conn, cert, localDialler)
	if err != nil {
		return err
	}
	ours, err := rawProof(ctx, raw, tc.ConnectionState(), !localDialler, local.DeviceID())
	if err != nil {
		return err
	}
	if _, err := tc.Write(ours); err != nil {
		return err
	}
	return clock(tc)
}

// readClockRequest reads the messages of the local side up to its CLOCK_REQUEST. It skips the
// PROOF of the local side, which the raw peer does not need. A REFUSE of the local side is
// returned as an error.
func readClockRequest(tc *tls.Conn) (frame, error) {
	req, err := readFrame(tc, func(t frameType) bool { return t == frameProof || t == frameClockRequest })
	if err != nil {
		return req, err
	}
	if req.kind == frameProof {
		req, err = readFrame(tc, func(t frameType) bool { return t == frameClockRequest })
		if err != nil {
			return req, err
		}
	}
	if req.kind != frameClockRequest {
		return req, refusalError(req)
	}
	return req, nil
}

// writeClockResponse writes a CLOCK_RESPONSE with the echo and the time ms in milliseconds.
func writeClockResponse(tc *tls.Conn, echo []byte, ms int64) error {
	payload := make([]byte, clockResponseLength)
	copy(payload, echo)
	binary.BigEndian.PutUint64(payload[clockRequestLength:], uint64(ms)) // #nosec G115 -- test times are not negative
	_, err := tc.Write(encodeFrame(frameClockResponse, payload))
	return err
}

// answerClockAt plays the clock stage of a raw peer whose time is ms. It answers the CLOCK_REQUEST
// of the local side after delay, which stands for the way back, so the round trip of the local side is
// at least delay. Then it sends its own CLOCK_REQUEST and reads the CLOCK_RESPONSE that answers it.
func answerClockAt(tc *tls.Conn, ms int64, delay time.Duration) error {
	req, err := readClockRequest(tc)
	if err != nil {
		return err
	}
	time.Sleep(delay)
	if err := writeClockResponse(tc, req.payload, ms); err != nil {
		return err
	}
	echo := []byte("rawecho!")
	if _, err := tc.Write(encodeFrame(frameClockRequest, echo)); err != nil {
		return err
	}
	ans, err := readFrame(tc, func(t frameType) bool { return t == frameClockResponse })
	if err != nil {
		return err
	}
	if ans.kind != frameClockResponse {
		return refusalError(ans)
	}
	if !bytes.Equal(ans.payload[:clockRequestLength], echo) {
		return errClockEcho
	}
	return nil
}

// answerClock is answerClockAt with the system time and no delay.
func answerClock(tc *tls.Conn) error {
	return answerClockAt(tc, time.Now().UnixMilli(), 0)
}

// TestClockDifference pins P-67 with the vector clock-difference of doc/vectors/peer.json, and the
// rounding of the round trip, which rounds down (P-67).
func TestClockDifference(t *testing.T) {
	own := vectorBytes(t, "peer.json", "clock-difference", "own_time_ms")
	rt := vectorBytes(t, "peer.json", "clock-difference", "round_trip_ms")
	peer := vectorBytes(t, "peer.json", "clock-difference", "peer_time_ms")
	want := vectorBytes(t, "peer.json", "clock-difference", "")
	got := clockDifference(int64(binary.BigEndian.Uint64(own)), int64(binary.BigEndian.Uint64(peer)), int64(binary.BigEndian.Uint32(rt))) // #nosec G115 -- vector values are small
	if got != 120300 {
		t.Errorf("clockDifference = %d, want 120300", got)
	}
	gotBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(gotBytes, uint64(got)) // #nosec G115 -- the vector difference is two's complement by definition
	if !bytes.Equal(gotBytes, want) {
		t.Errorf("clockDifference is % x, the vector is % x", gotBytes, want)
	}
	tests := []struct {
		name               string
		own, peer, roundMs int64
		want               int64
	}{
		{name: "round trip of 1 ms rounds down to no shift", peer: 0, own: 0, roundMs: 1, want: 0},
		{name: "round trip of 3 ms is rounded down to a shift of 1 ms", peer: 0, own: 0, roundMs: 3, want: -1},
		{name: "peer ahead", own: 0, peer: 1000, roundMs: 0, want: 1000},
		{name: "peer behind", own: 1000, peer: 0, roundMs: 0, want: -1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clockDifference(tt.own, tt.peer, tt.roundMs); got != tt.want {
				t.Errorf("clockDifference = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestClockWarning pins P-69 and the examples of Table 9: a warning above 120 s on a normal device,
// and above 30 s on a device that shows one-time codes. The limit itself gives no warning.
func TestClockWarning(t *testing.T) {
	tests := []struct {
		name       string
		differMs   int64
		showsCodes bool
		want       bool
	}{
		{name: "119 s, normal device", differMs: 119000, want: false},
		{name: "121 s, normal device", differMs: 121000, want: true},
		{name: "-121 s, normal device", differMs: -121000, want: true},
		{name: "120 s, normal device", differMs: 120000, want: false},
		{name: "120.001 s, normal device", differMs: 120001, want: true},
		{name: "31 s, normal device", differMs: 31000, want: false},
		{name: "29 s, one-time codes", differMs: 29000, showsCodes: true, want: false},
		{name: "31 s, one-time codes", differMs: 31000, showsCodes: true, want: true},
		{name: "-31 s, one-time codes", differMs: -31000, showsCodes: true, want: true},
		{name: "30 s, one-time codes", differMs: 30000, showsCodes: true, want: false},
		{name: "30.001 s, one-time codes", differMs: 30001, showsCodes: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clockWarns(tt.differMs, tt.showsCodes); got != tt.want {
				t.Errorf("clockWarns(%d, %t) = %t, want %t", tt.differMs, tt.showsCodes, got, tt.want)
			}
		})
	}
}

// TestClockRange pins P-70: the valid times are from 2020-01-01T00:00:00Z up to and including
// 2100-01-01T00:00:00Z.
func TestClockRange(t *testing.T) {
	for _, tt := range []struct {
		ms   int64
		want bool
	}{
		{ms: minClockMs - 1, want: false},
		{ms: minClockMs, want: true},
		{ms: maxClockMs, want: true},
		{ms: maxClockMs + 1, want: false},
		{ms: 0, want: false},
	} {
		if got := validClock(tt.ms); got != tt.want {
			t.Errorf("validClock(%d) = %t, want %t", tt.ms, got, tt.want)
		}
	}
}

// TestClocksCompared pins criteria 2 and 3 and criterion 4 of SYN-13 with two real devices: each
// side gets the difference and the warning, both sides report the same warning, and the session goes
// on after it. The listener's clock is moved by skew.
func TestClocksCompared(t *testing.T) {
	tests := []struct {
		name  string
		skew  time.Duration
		codes bool
		warn  bool
	}{
		{name: "119 s, normal device", skew: 119 * time.Second, warn: false},
		{name: "121 s, normal device", skew: 121 * time.Second, warn: true},
		{name: "-121 s, normal device", skew: -121 * time.Second, warn: true},
		{name: "29 s, one-time codes", skew: 29 * time.Second, codes: true, warn: false},
		{name: "31 s, one-time codes", skew: 31 * time.Second, codes: true, warn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := freshIdentity(t)
			b := freshIdentity(t)
			ctx := t.Context()
			var opts []SessionOption
			if tt.codes {
				opts = append(opts, ShowsOneTimeCodes())
			}
			dconn, lconn := pipeConns()
			d := startSide(ctx, dconn, a, true, b.DeviceID(), opts...)
			l := startSide(ctx, lconn, b, false, a.DeviceID(), slices.Concat(opts, []SessionOption{withClock(skewedClock{skew: tt.skew})})...)
			dr := within(t, d, networkLimit)
			lr := within(t, l, networkLimit)
			if dr.err != nil || lr.err != nil {
				t.Fatalf("dial: %v; accept: %v", dr.err, lr.err)
			}
			t.Cleanup(func() {
				_ = dr.s.Close()
				_ = lr.s.Close()
			})
			for _, side := range []struct {
				name string
				c    ClockComparison
				want time.Duration
			}{
				{name: "dialler", c: dr.s.Clock(), want: tt.skew},
				{name: "listener", c: lr.s.Clock(), want: -tt.skew},
			} {
				if !side.c.Measured {
					t.Errorf("the %s did not measure the round trip (%v)", side.name, side.c.RoundTrip)
				}
				if diff := side.c.Difference - side.want; diff < -time.Second || diff > time.Second {
					t.Errorf("the %s has difference %v, want about %v", side.name, side.c.Difference, side.want)
				}
				if side.c.Warning != tt.warn {
					t.Errorf("the %s has warning %t, want %t", side.name, side.c.Warning, tt.warn)
				}
			}
			// The session goes on after a warning (P-71).
			if err := dr.s.Send([]byte("after the clocks")); err != nil {
				t.Fatalf("Send after the clock stage: %v", err)
			}
			if got, err := lr.s.Receive(); err != nil || string(got) != "after the clocks" {
				t.Errorf("Receive = %q, %v; want the message that was sent", got, err)
			}
		})
	}
}

// TestClockRoundTrip pins P-66 and P-68: a round trip above 10 s gives the result "not measured", and
// no warning, even though the other device is 10 minutes ahead. The session still opens.
func TestClockRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := freshIdentity(t)
		raw := freshIdentity(t)
		cert := transportCertificate(t, raw)
		ctx := t.Context()
		lconn, rconn := pipeConns()
		rawMs := bubbleClock(10 * time.Minute).Now().UnixMilli()
		done := startSide(ctx, lconn, local, true, raw.DeviceID(), withClock(bubbleClock(0)))
		rawDone := async(func() error {
			return rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
				return answerClockAt(tc, rawMs, 11*time.Second)
			})
		})
		r := within(t, done, 2*networkLimit)
		if r.err != nil {
			t.Fatalf("Dial: %v", r.err)
		}
		t.Cleanup(func() { _ = r.s.Close() })
		if err := within(t, rawDone, 2*networkLimit); err != nil {
			t.Fatalf("the raw peer: %v", err)
		}
		c := r.s.Clock()
		if c.Measured {
			t.Error("a round trip above 10 s is measured")
		}
		if c.RoundTrip <= maxRoundTrip {
			t.Errorf("the round trip is %v, want above %v", c.RoundTrip, maxRoundTrip)
		}
		if c.Warning {
			t.Error("a warning for a round trip that is not measured")
		}
	})
}

// TestClockRefusedByPeer pins P-27 and Table 4: REFUSE is accepted in stage 3, and the local side ends
// with the reason of the other side.
func TestClockRefusedByPeer(t *testing.T) {
	local := freshIdentity(t)
	raw := freshIdentity(t)
	cert := transportCertificate(t, raw)
	ctx := t.Context()
	lconn, rconn := pipeConns()
	done := startSide(ctx, lconn, local, true, raw.DeviceID())
	rawDone := async(func() error {
		return rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
			defer func() { _ = tc.Close() }()
			if _, err := readClockRequest(tc); err != nil {
				return err
			}
			if _, err := tc.Write(encodeRefuse(10)); err != nil { // DEVICE_REMOVED
				return err
			}
			_, _ = io.ReadAll(tc)
			return nil
		})
	})
	r := within(t, done, networkLimit)
	checkCode(t, r.err, CodeDeviceRemoved)
	if !errors.Is(r.err, ErrRefused) {
		t.Errorf("error %v does not wrap ErrRefused", r.err)
	}
	if r.s != nil {
		_ = r.s.Close()
		t.Error("a session with a refused clock stage")
	}
	if err := within(t, rawDone, networkLimit); err != nil {
		t.Errorf("the raw peer: %v", err)
	}
}

// TestClockBadResponse pins P-65 and P-70: a CLOCK_RESPONSE whose echo does not match, or whose time is
// outside 2020 to 2100, ends the session with MALFORMED_MESSAGE, and the local side sends REFUSE with 7.
func TestClockBadResponse(t *testing.T) {
	now := time.Now().UnixMilli()
	tests := []struct {
		name string
		echo []byte // nil copies the echo of the request
		ms   int64
		want error
	}{
		{name: "echo that does not match", echo: []byte("otherone"), ms: now, want: errClockEcho},
		{name: "peer time before 2020", ms: minClockMs - 1, want: errClockRange},
		{name: "peer time after 2100", ms: maxClockMs + 1, want: errClockRange},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local := freshIdentity(t)
			raw := freshIdentity(t)
			cert := transportCertificate(t, raw)
			ctx := t.Context()
			lconn, rconn := pipeConns()
			done := startSide(ctx, lconn, local, true, raw.DeviceID())
			rawGot := async(func() []byte {
				var got []byte
				_ = rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
					req, err := readClockRequest(tc)
					if err != nil {
						return err
					}
					echo := tt.echo
					if echo == nil {
						echo = req.payload
					}
					if err := writeClockResponse(tc, echo, tt.ms); err != nil {
						return err
					}
					got, _ = io.ReadAll(tc)
					_ = tc.Close()
					return nil
				})
				return got
			})
			r := within(t, done, networkLimit)
			checkCode(t, r.err, CodeMalformedMessage)
			if !errors.Is(r.err, tt.want) {
				t.Errorf("error %v does not wrap %v", r.err, tt.want)
			}
			if r.s != nil {
				_ = r.s.Close()
				t.Error("a session with a bad clock response")
			}
			got := within(t, rawGot, networkLimit)
			if want := refuseBytes(t, CodeMalformedMessage); !bytes.HasSuffix(got, want) {
				t.Errorf("the raw peer read % x at the end, want REFUSE % x", got, want)
			}
		})
	}
}

// TestClockOwnTimeImpossible pins P-70 for the own clock: a device whose clock shows 1969 ends the
// session with MALFORMED_MESSAGE before it sends CLOCK_REQUEST, and REFUSE tells the other side.
func TestClockOwnTimeImpossible(t *testing.T) {
	local := freshIdentity(t)
	raw := freshIdentity(t)
	cert := transportCertificate(t, raw)
	ctx := t.Context()
	lconn, rconn := pipeConns()
	skew := time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC).Sub(time.Now())
	done := startSide(ctx, lconn, local, true, raw.DeviceID(), withClock(skewedClock{skew: skew}))
	rawGot := async(func() []byte {
		var got []byte
		_ = rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
			got, _ = io.ReadAll(tc)
			_ = tc.Close()
			return nil
		})
		return got
	})
	r := within(t, done, networkLimit)
	checkCode(t, r.err, CodeMalformedMessage)
	if !errors.Is(r.err, errClockRange) {
		t.Errorf("error %v does not wrap errClockRange", r.err)
	}
	if r.s != nil {
		_ = r.s.Close()
		t.Error("a session with an impossible own time")
	}
	got := within(t, rawGot, networkLimit)
	if want := refuseBytes(t, CodeMalformedMessage); !bytes.HasSuffix(got, want) {
		t.Errorf("the raw peer read % x at the end, want REFUSE % x", got, want)
	}
}

// TestClockStageOrder pins P-27 and P-29 for stage 3: a second CLOCK_REQUEST, or DATA before the clock
// stage has ended, is MESSAGE_OUT_OF_ORDER (6).
func TestClockStageOrder(t *testing.T) {
	tests := []struct {
		name   string
		frames [][]byte
	}{
		{name: "second CLOCK_REQUEST", frames: [][]byte{encodeFrame(frameClockRequest, make([]byte, clockRequestLength)), encodeFrame(frameClockRequest, make([]byte, clockRequestLength))}},
		{name: "DATA before the clock stage", frames: [][]byte{encodeFrame(frameData, []byte("early"))}},
		{name: "second PROOF", frames: [][]byte{encodeFrame(frameProof, make([]byte, proofLength))}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local := freshIdentity(t)
			raw := freshIdentity(t)
			cert := transportCertificate(t, raw)
			ctx := t.Context()
			lconn, rconn := pipeConns()
			done := startSide(ctx, lconn, local, true, raw.DeviceID())
			rawDone := async(func() error {
				return rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
					defer func() { _ = tc.Close() }()
					for _, f := range tt.frames {
						if _, err := tc.Write(f); err != nil {
							return err
						}
					}
					_, _ = io.ReadAll(tc)
					return nil
				})
			})
			r := within(t, done, networkLimit)
			checkCode(t, r.err, CodeMessageOutOfOrder)
			if r.s != nil {
				_ = r.s.Close()
				t.Error("a session with a message out of order")
			}
			_ = within(t, rawDone, networkLimit)
		})
	}
}

// TestClockStageSilence pins P-30 for stage 3: when the other side sends nothing for clockLimit, the
// session sends REFUSE with TIMED_OUT (8) and ends. It runs in a synctest bubble, so the 60 s pass at once.
func TestClockStageSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := freshIdentity(t)
		raw := freshIdentity(t)
		cert := transportCertificate(t, raw)
		ctx := t.Context()
		lconn, rconn := pipeConns()
		start := time.Now()
		done := startSide(ctx, lconn, local, true, raw.DeviceID(), withClock(bubbleClock(0)))
		rawGot := async(func() []byte {
			var got []byte
			_ = rawClockPeer(ctx, rconn, cert, raw, local, true, func(tc *tls.Conn) error {
				got, _ = io.ReadAll(tc)
				_ = tc.Close()
				return nil
			})
			return got
		})
		r := within(t, done, 2*clockLimit)
		took := time.Since(start)
		checkCode(t, r.err, CodeTimedOut)
		if !errors.Is(r.err, errNoClock) {
			t.Errorf("error %v does not wrap errNoClock", r.err)
		}
		if took != clockLimit {
			t.Errorf("the session ended after %v, want %v", took, clockLimit)
		}
		if r.s != nil {
			_ = r.s.Close()
		}
		got := within(t, rawGot, networkLimit)
		if want := refuseBytes(t, CodeTimedOut); !bytes.HasSuffix(got, want) {
			t.Errorf("the raw peer read % x at the end, want REFUSE % x", got, want)
		}
	})
}

// TestBlockedClockWrite pins P-30 and P-31 for a write of stage 3 that does not return: the first
// write, the CLOCK_REQUEST, is held by the connection, and the peer never reads. The call ends within
// the clock limit and the close limit, with TIMED_OUT. It runs in real time, for the reason that
// TestBlockedProofWrite gives, so its limits are short.
func TestBlockedClockWrite(t *testing.T) {
	const clockWait, closeWait = 200 * time.Millisecond, 100 * time.Millisecond
	local := freshIdentity(t)
	raw := freshIdentity(t)
	ctx := t.Context()
	lconn, rconn := pipeConns()
	t.Cleanup(func() { _ = rconn.Close() })
	bc := newBlockConn(lconn)
	cert := transportCertificate(t, raw)
	rawDone := async(func() error {
		_, err := rawConn(ctx, rconn, cert, false)
		return err
	})
	tc, peer, err := negotiate(ctx, bc, local, false, map[DeviceID]bool{raw.DeviceID(): true})
	if err != nil {
		t.Fatal(err)
	}
	if err := within(t, rawDone, networkLimit); err != nil {
		t.Fatal(err)
	}
	// The handshake of both sides is complete, so the next write of the connection is the CLOCK_REQUEST.
	bc.armed.Store(true)
	s := &Session{tls: tc, raw: bc, ctx: ctx, stop: context.AfterFunc(ctx, func() { _ = bc.Close() }), peer: peer, clockWait: clockWait, closeWait: closeWait, clock: systemClock{}}
	start := time.Now()
	err = s.compareClocks()
	took := time.Since(start)
	checkCode(t, err, CodeTimedOut)
	if took < clockWait+closeWait || took > clockWait+closeWait+5*time.Second {
		t.Errorf("the listener returned after %v, want about %v", took, clockWait+closeWait)
	}
	select {
	case <-bc.done:
	default:
		t.Error("the connection was not closed")
	}
}

// TestClockMatchesSpec pins the limits of the clock stage to PEER_SPEC.md (P-30, P-68, P-69, P-70), so
// that a change of one of them shows in both places.
func TestClockMatchesSpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "PEER_SPEC.md")) // #nosec G304 -- fixed path of a committed document
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, row := range []string{
		"sends nothing for 60 s",
		"above 10,000 ms",
		"greater than 120,000 ms",
		"limit is 30,000 ms",
		"from `1577836800000`",
		"up to and including `4102444800000`",
	} {
		if !strings.Contains(text, row) {
			t.Errorf("PEER_SPEC.md has no text %q", row)
		}
	}
	if clockLimit != 60*time.Second {
		t.Errorf("clockLimit = %v, want 60s", clockLimit)
	}
	if maxRoundTrip != 10*time.Second {
		t.Errorf("maxRoundTrip = %v, want 10s", maxRoundTrip)
	}
	if clockWarning != 120*time.Second || clockWarningCodes != 30*time.Second {
		t.Errorf("clock warnings are %v and %v, want 120s and 30s", clockWarning, clockWarningCodes)
	}
	if minClockMs != 1577836800000 || maxClockMs != 4102444800000 {
		t.Errorf("valid clock times are %d to %d, want 1577836800000 to 4102444800000", minClockMs, maxClockMs)
	}
}
