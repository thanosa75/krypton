package peer

// Inputs: the Session after the proof of the group key (session.go), its clock (the system
// clock, unless Dial or Accept gave another), whether the device shows one-time codes
// (ShowsOneTimeCodes), and the bytes of CLOCK_REQUEST and CLOCK_RESPONSE frames of the other
// device, which readFrame checks (frame.go). Outputs: the ClockComparison of a session
// (Session.Clock) and the errors of error.go with their codes. Calls: crypto/rand, bytes,
// encoding/binary, errors and time; session.go (startLimit, stageLimit stop, restart and finish,
// receiveFailed, arrived, setValid); frame.go (encodeFrame, readFrame). Nothing here writes to a log.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

const (
	// clockLimit is the time that the other side may stay silent in stage 3 (P-30). Each message
	// of the other side starts it again.
	clockLimit = 60 * time.Second
	// maxRoundTrip is the largest round trip that gives a measured difference (P-68).
	maxRoundTrip = 10 * time.Second
	// clockWarning is the largest difference that gives no warning (P-69).
	clockWarning = 120 * time.Second
	// clockWarningCodes is the largest difference that gives no warning on a device that shows one-time codes (P-69, SYN-13).
	clockWarningCodes = 30 * time.Second
	// minClockTime is 2020-01-01T00:00:00Z in milliseconds since the Unix epoch, included in the valid times (P-70).
	minClockTime = 1577836800000
	// maxClockTime is 2100-01-01T00:00:00Z in milliseconds since the Unix epoch, included in the valid times (P-70).
	maxClockTime = 4102444800000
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
// difference above 30 s gives a warning instead of 120 s (P-69, SYN-13). The setting is not sent
// to the other device, so each device warns by its own limit.
func ShowsOneTimeCodes() SessionOption {
	return func(s *Session) { s.showsCodes = true }
}

// ClockComparison is the result of the clock exchange of a session (section 6).
type ClockComparison struct {
	// Peer is the identifier of the other device.
	Peer DeviceID
	// Measured is false when the round trip was below zero or above maxRoundTrip. The result is then
	// "not measured": Difference is zero and no warning is given (P-68). It is a result, not an error.
	Measured bool
	// Difference is the peer time minus the own time at sending plus half the round trip, in whole
	// milliseconds (P-67). A positive difference means that the peer is ahead.
	Difference time.Duration
	// Warning is true when the difference is beyond the limit of this device (P-69). Both
	// devices compute it, and the session goes on after it (P-71).
	Warning bool
}

// Clock returns the result of the clock exchange of the session. Dial and Accept run the exchange
// before they return, so the result is complete when the session is returned, and the getter
// needs no lock. The exchange reads the clock of the device and changes neither the system clock
// nor the time of any record (P-71). The warning uses the limit of this device only, so with a
// difference between 30 s and 120 s, only a device that shows one-time codes warns.
func (s *Session) Clock() ClockComparison {
	return s.comparison
}

// clockDifference returns the difference of P-67 and whether it is measured (P-68). The round trip
// is measured on the monotonic clock when both times have a reading (P-66), and the division of
// the round trip by 2 rounds down. A round trip below zero or above maxRoundTrip is not measured.
// Time.Sub saturates, so an extreme own time cannot overflow the difference.
func clockDifference(peerMs int64, sentAt, receivedAt time.Time) (time.Duration, bool) {
	roundTrip := receivedAt.Sub(sentAt)
	if roundTrip < 0 || roundTrip > maxRoundTrip {
		return 0, false
	}
	own := time.UnixMilli(sentAt.UnixMilli() + roundTrip.Milliseconds()/2)
	return time.UnixMilli(peerMs).Sub(own), true
}

// clockWarns tells whether a difference is beyond the limit of this device (P-69): 30 s on a device
// that shows one-time codes, and 120 s otherwise. The limit itself gives no warning.
func clockWarns(difference time.Duration, showsCodes bool) bool {
	limit := clockWarning
	if showsCodes {
		limit = clockWarningCodes
	}
	return difference > limit || difference < -limit
}

// clockSent is what the writer of the clock stage returns: the time before its CLOCK_REQUEST, and the
// first write error, if any.
type clockSent struct {
	at  time.Time
	err error
}

// clockWriter writes the CLOCK_REQUEST, then waits for the echo of the request of the other side on
// answer, and writes the CLOCK_RESPONSE with that echo and the own time. A closed answer without a
// value ends it without a response. It sends exactly one clockSent on sent before it ends, and after
// a failed first write it ends at once.
func (s *Session) clockWriter(request []byte, answer <-chan []byte, sent chan<- clockSent) {
	at := s.clock.Now()
	if _, err := s.tls.Write(request); err != nil {
		sent <- clockSent{at: at, err: err}
		return
	}
	echo, ok := <-answer
	if !ok {
		sent <- clockSent{at: at}
		return
	}
	ms := s.clock.Now().UnixMilli()
	payload := make([]byte, clockResponseLength)
	copy(payload, echo)
	binary.BigEndian.PutUint64(payload[clockRequestLength:], uint64(ms)) // #nosec G115 -- a time before 1970 becomes a value above the valid range, which the other side refuses (P-70)
	_, err := s.tls.Write(encodeFrame(frameClockResponse, payload))
	sent <- clockSent{at: at, err: err}
}

// compareClocks runs the clock stage after the proof (P-64 to P-71). Both sides send a CLOCK_REQUEST
// at once, and each answers the request of the other side with a CLOCK_RESPONSE that copies the echo
// and carries its own time (P-64, P-65). The round trip is measured on the monotonic clock (P-66).
// Each message of the other side starts the silence limit of clockLimit again (P-30). An echo that
// does not match, or a peer time outside the valid range, ends the session with MALFORMED_MESSAGE
// (P-65, P-70). The own time is not checked here: a device whose clock is outside the range is
// refused by the other side. The result is stored for Clock, and the session goes on after a warning
// or a round trip that is not measured (P-71).
//
// One helper goroutine writes the own CLOCK_REQUEST and then the answer, while this goroutine reads,
// because a connection may hold a write until the other side reads (P-23). The helper always ends
// before this function returns.
func (s *Session) compareClocks() error {
	request := make([]byte, clockRequestLength)
	if _, err := rand.Read(request); err != nil {
		return s.receiveFailed(frame{}, err)
	}
	lim := s.startLimit(s.clockWait, errNoClock)
	answer := make(chan []byte, 1)
	sent := make(chan clockSent, 1)
	go s.clockWriter(encodeFrame(frameClockRequest, request), answer, sent)
	peerMs, received, err := s.readClocks(lim, request, answer)
	// A closed answer ends a helper that waits for the request of the other side. On an error
	// path, readClocks has already closed the connection, which frees a write that is held.
	close(answer)
	w := <-sent
	if err != nil {
		return err
	}
	if !lim.stop() {
		return lim.finish()
	}
	if w.err != nil {
		return s.receiveFailed(frame{}, w.err)
	}
	c := ClockComparison{Peer: s.peer}
	if diff, ok := clockDifference(peerMs, w.at, received); ok {
		c.Measured = true
		c.Difference = diff
		c.Warning = clockWarns(diff, s.showsCodes)
	}
	s.comparison = c
	return nil
}

// readClocks reads the messages of the other side until it has sent both its CLOCK_REQUEST and its
// CLOCK_RESPONSE. It passes the echo of the request on answer, and returns the peer time and the time
// at which the response arrived. Each good message restarts the limit. A message that is not valid
// ends the session as clockFailed says, and so does a read that fails, a REFUSE or a REMOVAL_NOTICE,
// which arrived does as removalsession.go says. When it returns without an error, the limit is running
// and the caller stops it.
func (s *Session) readClocks(lim *stageLimit, echo []byte, answer chan<- []byte) (int64, time.Time, error) {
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
		f, rerr := readFrame(s.tls, s.accepts(allowed))
		at := s.clock.Now()
		if rerr != nil || f.kind == frameRefuse || f.kind == frameRemovalNotice {
			if !lim.stop() {
				return 0, time.Time{}, lim.finish()
			}
			return 0, time.Time{}, s.arrived(f, rerr)
		}
		if !lim.restart(s.clockWait) {
			return 0, time.Time{}, lim.finish()
		}
		s.setValid()
		switch f.kind {
		case frameClockRequest:
			gotRequest = true
			answer <- f.payload
		case frameClockResponse:
			if !bytes.Equal(f.payload[:clockRequestLength], echo) {
				return 0, time.Time{}, s.clockFailed(lim, f, errClockEcho)
			}
			t := binary.BigEndian.Uint64(f.payload[clockRequestLength:])
			if t < minClockTime || t > maxClockTime {
				return 0, time.Time{}, s.clockFailed(lim, f, errClockRange)
			}
			peerMs = int64(t) // #nosec G115 -- t is at most maxClockTime, which fits in int64
			gotResponse = true
			received = at
		}
	}
	return peerMs, received, nil
}

// clockFailed ends the session on a clock message that is not valid, with MALFORMED_MESSAGE (P-65,
// P-70), and REFUSE tells the other side. When the limit has passed already, its end comes first.
func (s *Session) clockFailed(lim *stageLimit, f frame, cause error) error {
	if !lim.stop() {
		return lim.finish()
	}
	return s.receiveFailed(f, &Error{Code: CodeMalformedMessage, Err: cause})
}
