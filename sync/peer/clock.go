package peer

// Inputs: the Session after the proof of the group key (session.go), its Clock (the system
// clock, unless Dial or Accept gave another), whether the device shows one-time codes
// (ShowsOneTimeCodes), and the bytes of CLOCK_REQUEST and CLOCK_RESPONSE frames of the other
// device, which readFrame checks (frame.go). Outputs: the ClockComparison of a session
// (Session.Clock) and the errors of error.go with their codes. Calls: crypto/rand, bytes,
// encoding/binary, errors and time; session.go (startLimit, stageLimit, limitPassed,
// receiveFailed, arrived, release); frame.go (encodeFrame, readFrame). Nothing here writes to a log.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

const (
	// clockLimit is the time that the other side may stay silent in stage 3 (P-30).
	clockLimit = 60 * time.Second
	// maxRoundTrip is the largest round trip that gives a measured difference (P-68).
	maxRoundTrip = 10 * time.Second
	// clockWarning is the largest difference that gives no warning (P-69).
	clockWarning = 120 * time.Second
	// clockWarningCodes is the largest difference that gives no warning on a device that shows one-time codes (P-69, SYN-13).
	clockWarningCodes = 30 * time.Second
	// minClockMs is 2020-01-01T00:00:00Z in milliseconds since the Unix epoch. Times before it are not valid (P-70).
	minClockMs = 1577836800000
	// maxClockMs is 2100-01-01T00:00:00Z in milliseconds since the Unix epoch, included in the valid times (P-70).
	maxClockMs = 4102444800000
	// clockTimeLength is the length of the own time in a CLOCK_RESPONSE, in milliseconds, big-endian (P-67).
	clockTimeLength = 8
)

var (
	// errNoClock is the cause of CodeTimedOut when the other side sends no clock message in time (P-30).
	errNoClock = errors.New("no clock message within the time limit")
	// errClockRange is the cause of CodeMalformedMessage when a time is outside 2020 to 2100 (P-70).
	errClockRange = errors.New("time is outside 2020-01-01 to 2100-01-01")
	// errClockEcho is the cause of CodeMalformedMessage when a CLOCK_RESPONSE does not echo the request (P-65).
	errClockEcho = errors.New("the echo does not match the CLOCK_REQUEST")
)

// SessionOption changes how Dial or Accept opens a session.
type SessionOption func(*Session)

// ShowsOneTimeCodes tells the session that this device shows one-time codes, so that a clock
// difference above 30 s gives a warning instead of 120 s (P-69, SYN-13).
func ShowsOneTimeCodes() SessionOption {
	return func(s *Session) { s.showsCodes = true }
}

// ClockComparison is the result of the clock exchange of a session (section 6).
type ClockComparison struct {
	// Measured is false when the round trip was above maxRoundTrip. The result is then
	// "not measured": Difference is zero and no warning is given (P-68).
	Measured bool
	// Difference is the peer time minus the own time at sending plus half the round trip (P-67).
	// A positive difference means that the peer is ahead.
	Difference time.Duration
	// RoundTrip is the time from sending CLOCK_REQUEST to receiving its CLOCK_RESPONSE (P-66).
	RoundTrip time.Duration
	// Warning is true when the difference is beyond the limit of this device (P-69). Both
	// devices compute it, and the session goes on after it (P-71).
	Warning bool
}

// Clock returns the result of the clock exchange of the session. Dial and Accept run the
// exchange before they return, so the result is complete when the session is returned.
func (s *Session) Clock() ClockComparison {
	return s.comparison
}

// clockDifference returns the difference of P-67 in milliseconds. The division of the round
// trip rounds down.
func clockDifference(ownMs, peerMs, roundTripMs int64) int64 {
	return peerMs - (ownMs + roundTripMs/2)
}

// clockWarns tells whether a difference in milliseconds is beyond the limit (P-69). The limit
// is 30 s on a device that shows one-time codes, and 120 s otherwise. The limit itself gives no warning.
func clockWarns(differenceMs int64, showsCodes bool) bool {
	limit := clockWarning
	if showsCodes {
		limit = clockWarningCodes
	}
	bound := int64(limit / time.Millisecond)
	return differenceMs > bound || differenceMs < -bound
}

// validClock tells whether a time in milliseconds is inside 2020 to 2100 (P-70).
func validClock(ms int64) bool {
	return ms >= minClockMs && ms <= maxClockMs
}

// compareClocks runs the clock stage after the proof (P-64 to P-71). Both sides send a
// CLOCK_REQUEST at once, and each answers the request of the other side with a CLOCK_RESPONSE
// that copies the echo and carries its own time (P-64, P-65). The round trip is measured on the
// monotonic clock (P-66). The other side must send both messages within clockLimit (P-30).
// An echo that does not match, or a time outside the valid range, ends the session with
// MALFORMED_MESSAGE (P-65, P-70). The result is stored for Clock, and the session goes on (P-71).
//
// One helper goroutine writes the own CLOCK_REQUEST and then the answer, while this goroutine
// reads, because a connection may hold a write until the other side reads (P-23). The answer
// is passed on a channel, so reading never waits for a write. The limit stays armed until the
// helper has ended, so that no write can block without a limit.
func (s *Session) compareClocks() (err error) {
	echo := make([]byte, clockRequestLength)
	if _, rerr := rand.Read(echo); rerr != nil {
		return s.receiveFailed(frame{}, rerr)
	}
	sent := s.clock.Now()
	if !validClock(sent.UnixMilli()) {
		return s.receiveFailed(frame{}, &Error{Code: CodeMalformedMessage, Err: errClockRange})
	}
	request := encodeFrame(frameClockRequest, echo)
	lim := s.startLimit(s.clockWait, errNoClock)
	answer := make(chan []byte, 1)
	wrote := make(chan error, 1)
	go func() {
		if _, werr := s.tls.Write(request); werr != nil {
			wrote <- werr
			return
		}
		payload, ok := <-answer
		if !ok {
			wrote <- nil
			return
		}
		_, werr := s.tls.Write(encodeFrame(frameClockResponse, payload))
		wrote <- werr
	}()
	// The helper ends in every case: a closed answer channel ends a helper that waits for
	// an answer, and a write ends when the connection is released or the limit closes it.
	defer func() {
		close(answer)
		werr := <-wrote
		if err != nil {
			_ = lim.stop()
			return
		}
		switch {
		case !lim.stop():
			err = s.limitPassed(lim)
		case werr != nil:
			err = s.receiveFailed(frame{}, werr)
		}
	}()

	var gotRequest, gotResponse bool
	var peerMs int64
	var received time.Time
	allowed := func(t frameType) bool {
		switch t {
		case frameClockRequest:
			return !gotRequest
		case frameClockResponse:
			return !gotResponse
		}
		return false
	}
	for !gotRequest || !gotResponse {
		f, rerr := readFrame(s.tls, allowed)
		if lim.hasPassed() {
			return s.limitPassed(lim)
		}
		if rerr != nil || f.kind == frameRefuse {
			if !lim.stop() {
				return s.limitPassed(lim)
			}
			return s.arrived(f, rerr)
		}
		switch f.kind {
		case frameClockRequest:
			gotRequest = true
			ms := s.clock.Now().UnixMilli()
			if !validClock(ms) {
				return s.failClock(lim, f, errClockRange)
			}
			payload := make([]byte, clockResponseLength)
			copy(payload, f.payload)
			binary.BigEndian.PutUint64(payload[clockRequestLength:], uint64(ms)) // #nosec G115 -- validClock keeps ms positive
			answer <- payload
		case frameClockResponse:
			gotResponse = true
			if !bytes.Equal(f.payload[:clockRequestLength], echo) {
				return s.failClock(lim, f, errClockEcho)
			}
			peerMs = int64(binary.BigEndian.Uint64(f.payload[clockRequestLength:])) // #nosec G115 -- validClock checks the range below
			if !validClock(peerMs) {
				return s.failClock(lim, f, errClockRange)
			}
			received = s.clock.Now()
		}
	}

	rtt := received.Sub(sent)
	c := ClockComparison{RoundTrip: rtt}
	if rtt <= maxRoundTrip {
		diff := clockDifference(sent.UnixMilli(), peerMs, rtt.Milliseconds())
		c.Measured = true
		c.Difference = time.Duration(diff) * time.Millisecond
		c.Warning = clockWarns(diff, s.showsCodes)
	}
	s.comparison = c
	return nil
}

// failClock ends the session on a clock message that is not valid, with MALFORMED_MESSAGE.
// If the limit has passed already, its end comes first.
func (s *Session) failClock(lim *stageLimit, f frame, cause error) error {
	if !lim.stop() {
		return s.limitPassed(lim)
	}
	return s.receiveFailed(f, &Error{Code: CodeMalformedMessage, Err: cause})
}
