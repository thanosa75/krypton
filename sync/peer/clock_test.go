package peer

// The tests of this file pin the clock stage of a session (section 6 of PEER_SPEC.md, P-64 to P-71)
// and SYN-13 with its acceptance criteria. They run the stage over memory pipes, against a raw peer
// or against a second real session, with simulated clocks. The clock of a synctest bubble starts on
// 2000-01-01, which P-70 refuses, so the tests that need a valid time in a bubble use bubbleClock.
// Where a test has both roles, it runs once with the local side dialling and once with it listening.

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
	base := time.Until(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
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

// writeClockResponse writes a CLOCK_RESPONSE with the echo and the time ms in milliseconds. A negative
// ms is sent as the two's complement of the 64-bit value, which the local side reads as a time beyond 2100.
func writeClockResponse(tc *tls.Conn, echo []byte, ms int64) error {
	payload := make([]byte, clockResponseLength)
	copy(payload, echo)
	binary.BigEndian.PutUint64(payload[clockRequestLength:], uint64(ms)) // #nosec G115 -- the test sends times as they are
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

// exchangeData sends one DATA frame from the raw peer after the clock stage, and reads the DATA of
// the local side. It shows that the session goes on after the clock stage (P-71).
func exchangeData(tc *tls.Conn) error {
	if _, err := readFrame(tc, func(t frameType) bool { return t == frameData }); err != nil {
		return err
	}
	_, err := tc.Write(encodeFrame(frameData, []byte("from the raw peer")))
	return err
}

// TestClockDifference pins P-66, P-67 and P-68 with the vector clock-difference of doc/vectors/peer.json,
// and the rounding and the limits of the round trip.
func TestClockDifference(t *testing.T) {
	own := vectorBytes(t, "peer.json", "clock-difference", "own_time_ms")
	rt := vectorBytes(t, "peer.json", "clock-difference", "round_trip_ms")
	peer := vectorBytes(t, "peer.json", "clock-difference", "peer_time_ms")
	want := vectorBytes(t, "peer.json", "clock-difference", "")
	ownMs := int64(binary.BigEndian.Uint64(own))   // #nosec G115 -- vector values are small
	peerMs := int64(binary.BigEndian.Uint64(peer)) // #nosec G115 -- vector values are small
	rtMs := int64(binary.BigEndian.Uint32(rt))
	sent := time.UnixMilli(ownMs)
	got, ok := clockDifference(peerMs, sent, sent.Add(time.Duration(rtMs)*time.Millisecond))
	if !ok || got != 120300*time.Millisecond {
		t.Errorf("clockDifference = %v, %t; want 120.3 s, true", got, ok)
	}
	gotBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(gotBytes, uint64(got.Milliseconds())) // #nosec G115 -- the vector difference is two's complement by definition
	if !bytes.Equal(gotBytes, want) {
		t.Errorf("clockDifference is % x, the vector is % x", gotBytes, want)
	}
	base := time.UnixMilli(1000000)
	tests := []struct {
		name     string
		peer     time.Time // the peer time; the own time is base
		roundTrp time.Duration
		want     time.Duration
		wantOK   bool
	}{
		{name: "round trip of 0 and equal times", peer: base, roundTrp: 0, want: 0, wantOK: true},
		{name: "round trip of 1 ms rounds down to no shift", peer: base, roundTrp: time.Millisecond, want: 0, wantOK: true},
		{name: "round trip of 3 ms is rounded down to a shift of 1 ms", peer: base, roundTrp: 3 * time.Millisecond, want: -time.Millisecond, wantOK: true},
		{name: "peer ahead by 1 s", peer: base.Add(time.Second), roundTrp: 0, want: time.Second, wantOK: true},
		{name: "peer behind by 1 s", peer: base.Add(-time.Second), roundTrp: 0, want: -time.Second, wantOK: true},
		{name: "round trip of 4 s deducts 2 s", peer: base, roundTrp: 4 * time.Second, want: -2 * time.Second, wantOK: true},
		{name: "round trip of exactly 10 s is measured", peer: base, roundTrp: maxRoundTrip, want: -5 * time.Second, wantOK: true},
		{name: "round trip of 10 s and 1 ns is not measured", peer: base, roundTrp: maxRoundTrip + 1, want: 0, wantOK: false},
		{name: "round trip of 10.001 s is not measured", peer: base, roundTrp: 10*time.Second + time.Millisecond, want: 0, wantOK: false},
		{name: "negative round trip is not measured", peer: base, roundTrp: -time.Millisecond, want: 0, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := clockDifference(tt.peer.UnixMilli(), base, base.Add(tt.roundTrp))
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("clockDifference = %v, %t; want %v, %t", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// TestClockWarning pins P-69 and the examples of Table 9: a warning above 120 s on a normal device,
// and above 30 s on a device that shows one-time codes. The limit itself gives no warning.
func TestClockWarning(t *testing.T) {
	tests := []struct {
		name       string
		diff       time.Duration
		showsCodes bool
		want       bool
	}{
		{name: "119 s, normal device", diff: 119 * time.Second, want: false},
		{name: "120 s, normal device", diff: 120 * time.Second, want: false},
		{name: "120.001 s, normal device", diff: 120*time.Second + time.Millisecond, want: true},
		{name: "121 s, normal device", diff: 121 * time.Second, want: true},
		{name: "-121 s, normal device", diff: -121 * time.Second, want: true},
		{name: "31 s, normal device", diff: 31 * time.Second, want: false},
		{name: "29 s, one-time codes", diff: 29 * time.Second, showsCodes: true, want: false},
		{name: "30 s, one-time codes", diff: 30 * time.Second, showsCodes: true, want: false},
		{name: "30.001 s, one-time codes", diff: 30*time.Second + time.Millisecond, showsCodes: true, want: true},
		{name: "31 s, one-time codes", diff: 31 * time.Second, showsCodes: true, want: true},
		{name: "-31 s, one-time codes", diff: -31 * time.Second, showsCodes: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clockWarns(tt.diff, tt.showsCodes); got != tt.want {
				t.Errorf("clockWarns(%v, %t) = %t, want %t", tt.diff, tt.showsCodes, got, tt.want)
			}
		})
	}
}

// TestClocksCompared pins criteria 2 and 3 and criterion 4 of SYN-13 with two sessions: each side
// gets the difference and the warning of its own limit, the differences are equal and opposite, the
// peer identifier is set on both sides, and the session goes on after a warning in both directions
// (P-71). The clock of the listener is moved by skew; the round trip is zero on the simulated clock,
// so the differences are exact.
func TestClocksCompared(t *testing.T) {
	tests := []struct {
		name        string
		skew        time.Duration // the listener's clock minus the dialler's clock
		dialCodes   bool
		listenCodes bool
		dialWarn    bool
		listenWarn  bool
	}{
		{name: "119 s, normal devices", skew: 119 * time.Second},
		{name: "121 s, normal devices", skew: 121 * time.Second, dialWarn: true, listenWarn: true},
		{name: "-121 s, normal devices", skew: -121 * time.Second, dialWarn: true, listenWarn: true},
		{name: "29 s, both show one-time codes", skew: 29 * time.Second, dialCodes: true, listenCodes: true},
		{name: "31 s, both show one-time codes", skew: 31 * time.Second, dialCodes: true, listenCodes: true, dialWarn: true, listenWarn: true},
		{name: "31 s, only the dialler shows one-time codes", skew: 31 * time.Second, dialCodes: true, dialWarn: true},
		{name: "31 s, only the listener shows one-time codes", skew: 31 * time.Second, listenCodes: true, listenWarn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := freshIdentity(t) // dialler
				b := freshIdentity(t) // listener
				ctx := t.Context()
				dOpts := []SessionOption{withClock(bubbleClock(0))}
				lOpts := []SessionOption{withClock(bubbleClock(tt.skew))}
				if tt.dialCodes {
					dOpts = append(dOpts, ShowsOneTimeCodes())
				}
				if tt.listenCodes {
					lOpts = append(lOpts, ShowsOneTimeCodes())
				}
				dconn, lconn := pipeConns()
				d := startSide(ctx, dconn, a, true, b.DeviceID(), dOpts...)
				l := startSide(ctx, lconn, b, false, a.DeviceID(), lOpts...)
				dr := within(t, d, networkLimit)
				lr := within(t, l, networkLimit)
				if dr.err != nil || lr.err != nil {
					t.Fatalf("dial: %v; accept: %v", dr.err, lr.err)
				}
				defer func() {
					_ = dr.s.Close()
					_ = lr.s.Close()
				}()
				dc := dr.s.Clock()
				lc := lr.s.Clock()
				if dc.Peer != b.DeviceID() || lc.Peer != a.DeviceID() {
					t.Errorf("peers are %v and %v, want %v and %v", dc.Peer, lc.Peer, b.DeviceID(), a.DeviceID())
				}
				if !dc.Measured || !lc.Measured {
					t.Errorf("measured: dialler %t, listener %t; want both", dc.Measured, lc.Measured)
				}
				if dc.Difference != tt.skew {
					t.Errorf("the dialler has difference %v, want %v", dc.Difference, tt.skew)
				}
				if lc.Difference != -tt.skew {
					t.Errorf("the listener has difference %v, want %v", lc.Difference, -tt.skew)
				}
				if dc.Warning != tt.dialWarn {
					t.Errorf("the dialler has warning %t, want %t", dc.Warning, tt.dialWarn)
				}
				if lc.Warning != tt.listenWarn {
					t.Errorf("the listener has warning %t, want %t", lc.Warning, tt.listenWarn)
				}
				// The session goes on after the clock stage, in both directions (P-71).
				if err := dr.s.Send([]byte("from the dialler")); err != nil {
					t.Fatalf("Send of the dialler: %v", err)
				}
				if got, err := lr.s.Receive(); err != nil || string(got) != "from the dialler" {
					t.Errorf("Receive of the listener = %q, %v; want the message of the dialler", got, err)
				}
				if err := lr.s.Send([]byte("from the listener")); err != nil {
					t.Fatalf("Send of the listener: %v", err)
				}
				if got, err := dr.s.Receive(); err != nil || string(got) != "from the listener" {
					t.Errorf("Receive of the dialler = %q, %v; want the message of the listener", got, err)
				}
			})
		})
	}
}

// TestClockRoundTrip pins P-66 and P-68 with the round trip of the local side set by the raw peer,
// which answers after delay. A round trip of 4 s deducts half of it; a round trip above 10 s, which
// is 10 s and 1 ms here, gives the result "not measured", no warning, and the peer identifier, and the
// session still opens and carries data. The times are simulated, so the results are exact.
func TestClockRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		delay    time.Duration // the way back: the time between the request and the answer
		offset   time.Duration // the peer clock minus the local clock at the start
		measured bool
		want     time.Duration // the difference when it is measured
	}{
		{name: "round trip of 4 s deducts 2 s", delay: 4 * time.Second, measured: true, want: -2 * time.Second},
		{name: "round trip of exactly 10 s is measured", delay: 10 * time.Second, measured: true, want: -5 * time.Second},
		{name: "round trip of 10 s and 1 ms is not measured", delay: 10*time.Second + time.Millisecond, offset: 10 * time.Minute, measured: false},
	}
	for _, tt := range tests {
		for _, dialler := range []bool{true, false} {
			t.Run(tt.name+clockRole(dialler), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					local := freshIdentity(t)
					raw := freshIdentity(t)
					cert := transportCertificate(t, raw)
					ctx := t.Context()
					lconn, rconn := pipeConns()
					rawMs := bubbleClock(tt.offset).Now().UnixMilli()
					done := startSide(ctx, lconn, local, dialler, raw.DeviceID(), withClock(bubbleClock(0)))
					rawDone := async(func() error {
						return rawClockPeer(ctx, rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
							if err := answerClockAt(tc, rawMs, tt.delay); err != nil {
								return err
							}
							return exchangeData(tc)
						})
					})
					r := within(t, done, 2*networkLimit)
					if r.err != nil {
						t.Fatalf("the local side: %v", r.err)
					}
					defer func() { _ = r.s.Close() }()
					c := r.s.Clock()
					if c.Peer != raw.DeviceID() {
						t.Errorf("Peer = %v, want %v", c.Peer, raw.DeviceID())
					}
					if c.Measured != tt.measured {
						t.Errorf("Measured = %t, want %t", c.Measured, tt.measured)
					}
					if c.Difference != tt.want {
						t.Errorf("Difference = %v, want %v", c.Difference, tt.want)
					}
					if c.Warning {
						t.Error("a warning for a difference that is not beyond the limit")
					}
					if err := r.s.Send([]byte("data")); err != nil {
						t.Fatalf("Send: %v", err)
					}
					if got, err := r.s.Receive(); err != nil || string(got) != "from the raw peer" {
						t.Errorf("Receive = %q, %v; want the data of the raw peer", got, err)
					}
					if err := within(t, rawDone, 2*networkLimit); err != nil {
						t.Fatalf("the raw peer: %v", err)
					}
				})
			})
		}
	}
}

// clockRole names the role of the local side in a subtest name.
func clockRole(dialler bool) string {
	if dialler {
		return " dialling"
	}
	return " listening"
}

// TestClockTimeLimits pins P-70 at its two ends: 1577836800000 and 4102444800000 are valid times, and
// the stage accepts them in both roles.
func TestClockTimeLimits(t *testing.T) {
	for _, ms := range []int64{minClockTime, maxClockTime} {
		for _, dialler := range []bool{true, false} {
			t.Run(clockRole(dialler)[1:]+" "+time.UnixMilli(ms).UTC().Format(time.DateOnly), func(t *testing.T) {
				local := freshIdentity(t)
				raw := freshIdentity(t)
				cert := transportCertificate(t, raw)
				ctx := t.Context()
				lconn, rconn := pipeConns()
				done := startSide(ctx, lconn, local, dialler, raw.DeviceID())
				rawDone := async(func() error {
					return rawClockPeer(ctx, rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
						return answerClockAt(tc, ms, 0)
					})
				})
				r := within(t, done, networkLimit)
				if r.err != nil {
					t.Fatalf("a valid time was refused: %v", r.err)
				}
				defer func() { _ = r.s.Close() }()
				if err := within(t, rawDone, networkLimit); err != nil {
					t.Errorf("the raw peer: %v", err)
				}
			})
		}
	}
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

// TestClockResponseRefused pins P-65 and P-70 in both roles: a CLOCK_RESPONSE whose echo does not match,
// including one sent before the request it answers, or whose time is outside 2020 to 2100, ends the
// session with MALFORMED_MESSAGE, and the local side sends REFUSE with 7.
func TestClockResponseRefused(t *testing.T) {
	now := time.Now().UnixMilli()
	tests := []struct {
		name  string
		early bool   // the raw peer sends its response before it reads the request
		echo  []byte // nil copies the echo of the request
		ms    int64
		want  error
	}{
		{name: "echo that does not match", echo: []byte("otherone"), ms: now, want: errClockEcho},
		{name: "response before the request, with a guessed echo", early: true, echo: []byte("guessed!"), ms: now, want: errClockEcho},
		{name: "peer time before 2020", ms: minClockTime - 1, want: errClockRange},
		{name: "peer time after 2100", ms: maxClockTime + 1, want: errClockRange},
		{name: "peer time 0", ms: 0, want: errClockRange},
		{name: "peer time with all bits set", ms: -1, want: errClockRange},
	}
	for _, tt := range tests {
		for _, dialler := range []bool{true, false} {
			t.Run(tt.name+clockRole(dialler), func(t *testing.T) {
				local := freshIdentity(t)
				raw := freshIdentity(t)
				cert := transportCertificate(t, raw)
				ctx := t.Context()
				lconn, rconn := pipeConns()
				done := startSide(ctx, lconn, local, dialler, raw.DeviceID())
				rawGot := async(func() []byte {
					var got []byte
					_ = rawClockPeer(ctx, rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
						defer func() { _ = tc.Close() }()
						if tt.early {
							if err := writeClockResponse(tc, tt.echo, tt.ms); err != nil {
								return err
							}
						} else {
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
						}
						got, _ = io.ReadAll(tc)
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
				// The REFUSE is written and then CloseWrite, as two calls, so the clock writer of this
				// side may put its CLOCK_REQUEST between them. The test therefore checks that the REFUSE
				// was sent, not that it is the last frame.
				if want := refuseBytes(t, CodeMalformedMessage); !bytes.Contains(got, want) {
					t.Errorf("the raw peer read % x, which has no REFUSE % x", got, want)
				}
			})
		}
	}
}

// TestClockOwnTimeImpossible pins P-70 for a device whose own clock shows 1969. Its time is sent in its
// CLOCK_RESPONSE, so the other device refuses it with MALFORMED_MESSAGE and sends REFUSE with 7. The test
// uses two real sessions, with the impossible clock on either side. The side with the clock has its
// session, and its first Receive returns the REFUSE of the other side.
func TestClockOwnTimeImpossible(t *testing.T) {
	impossible := withClock(skewedClock{skew: time.Until(time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC))})
	for _, wrongDialler := range []bool{true, false} {
		name := "impossible clock of the listener"
		if wrongDialler {
			name = "impossible clock of the dialler"
		}
		t.Run(name, func(t *testing.T) {
			a := freshIdentity(t)
			b := freshIdentity(t)
			ctx := t.Context()
			var dOpts, lOpts []SessionOption
			if wrongDialler {
				dOpts = append(dOpts, impossible)
			} else {
				lOpts = append(lOpts, impossible)
			}
			dconn, lconn := pipeConns()
			d := startSide(ctx, dconn, a, true, b.DeviceID(), dOpts...)
			l := startSide(ctx, lconn, b, false, a.DeviceID(), lOpts...)
			dr := within(t, d, networkLimit)
			lr := within(t, l, networkLimit)
			wrong, other := dr, lr
			if !wrongDialler {
				wrong, other = lr, dr
			}
			checkCode(t, other.err, CodeMalformedMessage)
			if !errors.Is(other.err, errClockRange) {
				t.Errorf("error %v does not wrap errClockRange", other.err)
			}
			if other.s != nil {
				_ = other.s.Close()
				t.Error("a session with a peer whose time is impossible")
			}
			// The other side refuses as soon as it reads the impossible time, so its REFUSE may reach the
			// side with the impossible clock during Dial or Accept, or during its first Receive. Both are
			// the same refusal.
			err := wrong.err
			if wrong.s != nil {
				defer func() { _ = wrong.s.Close() }()
				if err == nil {
					_, err = wrong.s.Receive()
				}
			}
			if err == nil {
				t.Fatal("the side with the impossible clock neither failed nor received the REFUSE")
			}
			checkCode(t, err, CodeMalformedMessage)
			if !errors.Is(err, ErrRefused) {
				t.Errorf("error %v does not wrap ErrRefused", err)
			}
		})
	}
}

// TestClockStageOrder pins P-27 and P-29 for stage 3 in both roles: a second CLOCK_REQUEST, a second
// PROOF, a REMOVAL_NOTICE, or DATA before the clock stage has ended is MESSAGE_OUT_OF_ORDER (6).
func TestClockStageOrder(t *testing.T) {
	tests := []struct {
		name   string
		frames [][]byte
	}{
		{name: "second CLOCK_REQUEST", frames: [][]byte{encodeFrame(frameClockRequest, make([]byte, clockRequestLength)), encodeFrame(frameClockRequest, make([]byte, clockRequestLength))}},
		{name: "second PROOF", frames: [][]byte{encodeFrame(frameProof, make([]byte, proofLength))}},
		{name: "DATA before the clock stage", frames: [][]byte{encodeFrame(frameData, []byte("early"))}},
		{name: "REMOVAL_NOTICE before the clock stage", frames: [][]byte{encodeFrame(frameRemovalNotice, nil)}},
	}
	for _, tt := range tests {
		for _, dialler := range []bool{true, false} {
			t.Run(tt.name+clockRole(dialler), func(t *testing.T) {
				local := freshIdentity(t)
				raw := freshIdentity(t)
				cert := transportCertificate(t, raw)
				ctx := t.Context()
				lconn, rconn := pipeConns()
				done := startSide(ctx, lconn, local, dialler, raw.DeviceID())
				rawDone := async(func() error {
					return rawClockPeer(ctx, rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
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
				if err := within(t, rawDone, networkLimit); err != nil {
					t.Errorf("the raw peer: %v", err)
				}
			})
		}
	}
}

// TestClockStageSilence pins P-30 for stage 3 in both roles: when the other side sends nothing for
// clockLimit, the session sends REFUSE with TIMED_OUT (8) and ends. A message of the other side starts
// the limit again. The tests run in a synctest bubble, so the 60 s pass at once and the times are exact.
func TestClockStageSilence(t *testing.T) {
	tests := []struct {
		name      string
		messageAt time.Duration // when the raw peer sends a CLOCK_REQUEST; zero sends nothing
		want      time.Duration // when the session ends
	}{
		{name: "no message for 60 s", want: clockLimit},
		{name: "a message at 50 s starts the limit again", messageAt: 50 * time.Second, want: 50*time.Second + clockLimit},
	}
	for _, tt := range tests {
		for _, dialler := range []bool{true, false} {
			t.Run(tt.name+clockRole(dialler), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					local := freshIdentity(t)
					raw := freshIdentity(t)
					cert := transportCertificate(t, raw)
					ctx := t.Context()
					lconn, rconn := pipeConns()
					start := time.Now()
					done := startSide(ctx, lconn, local, dialler, raw.DeviceID(), withClock(bubbleClock(0)))
					rawGot := async(func() []byte {
						var got []byte
						_ = rawClockPeer(ctx, rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
							if tt.messageAt > 0 {
								time.Sleep(tt.messageAt)
								if _, err := tc.Write(encodeFrame(frameClockRequest, make([]byte, clockRequestLength))); err != nil {
									return err
								}
							}
							got, _ = io.ReadAll(tc)
							_ = tc.Close()
							return nil
						})
						return got
					})
					r := within(t, done, 2*clockLimit+time.Minute)
					took := time.Since(start)
					checkCode(t, r.err, CodeTimedOut)
					if !errors.Is(r.err, errNoClock) {
						t.Errorf("error %v does not wrap errNoClock", r.err)
					}
					if took != tt.want {
						t.Errorf("the session ended after %v, want %v", took, tt.want)
					}
					if r.s != nil {
						_ = r.s.Close()
						t.Error("a session that timed out")
					}
					got := within(t, rawGot, networkLimit)
					if want := refuseBytes(t, CodeTimedOut); !bytes.HasSuffix(got, want) {
						t.Errorf("the raw peer read % x at the end, want REFUSE % x", got, want)
					}
				})
			})
		}
	}
}

// TestClockCancelWait pins the cancel of the context during stage 3 in both roles: the session ends at
// once with CANCELED, and the cancel is not reported as a timeout. The raw peer stays silent.
func TestClockCancelWait(t *testing.T) {
	for _, dialler := range []bool{true, false} {
		t.Run("cancel while waiting"+clockRole(dialler), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local := freshIdentity(t)
				raw := freshIdentity(t)
				cert := transportCertificate(t, raw)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(time.Second, cancel)
				lconn, rconn := pipeConns()
				start := time.Now()
				done := startSide(ctx, lconn, local, dialler, raw.DeviceID(), withClock(bubbleClock(0)))
				rawDone := async(func() error {
					return rawClockPeer(t.Context(), rconn, cert, raw, local, dialler, func(tc *tls.Conn) error {
						_, _ = io.ReadAll(tc)
						return nil
					})
				})
				r := within(t, done, networkLimit)
				took := time.Since(start)
				checkCanceled(t, r.err)
				if took != time.Second {
					t.Errorf("the session ended after %v, want at once after the cancel at 1 s", took)
				}
				if r.s != nil {
					_ = r.s.Close()
				}
				if err := within(t, rawDone, networkLimit); err != nil {
					t.Errorf("the raw peer: %v", err)
				}
			})
		})
	}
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
		"10,000 ms",
		"120,000 ms",
		"30,000 ms",
		"1577836800000",
		"4102444800000",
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
	if minClockTime != 1577836800000 || maxClockTime != 4102444800000 {
		t.Errorf("valid clock times are %d to %d, want 1577836800000 to 4102444800000", minClockTime, maxClockTime)
	}
}
