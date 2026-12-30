package peer

// Inputs: the bytes of one frame from the other device (readFrame), and the type
// and payload of a frame of this device (encodeFrame, encodeRefuse). The bytes of
// the other device are not trusted: every length is checked before memory is
// reserved for it. Outputs: frames, the bytes of REFUSE and DATA frames, the error
// that a received REFUSE stands for (refusalError), and errors with codes of
// error.go. Calls: encoding/binary, errors, fmt and io. Nothing here writes to a log.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// frameVersion is the version of the frame header that this device writes and accepts (P-19, P-21).
	frameVersion uint8 = 1
	// frameHeaderLength is the length of the header: version, type and payload length (P-19).
	frameHeaderLength = 6
	// MaxDataLength is the largest payload of a DATA frame and of the other types of up to that length (Table 2).
	MaxDataLength = 65536
	// proofLength is the exact payload of a PROOF: the key number (4 bytes) and the MAC (32 bytes) (Table 2).
	proofLength = 36
	// clockRequestLength is the exact payload of a CLOCK_REQUEST: the echo (8 bytes) (Table 2, P-65).
	clockRequestLength = 8
	// clockResponseLength is the exact payload of a CLOCK_RESPONSE: the echo (8 bytes) and the own
	// time in milliseconds (8 bytes, big-endian) (Table 2, P-65, P-67).
	clockResponseLength = 16
)

// frameType is the type byte of a frame (Table 2).
type frameType uint8

const (
	// frameProof is PROOF. Its payload is exactly 36 bytes.
	frameProof frameType = 0x01
	// frameClockRequest is CLOCK_REQUEST. Its payload is exactly 8 bytes.
	frameClockRequest frameType = 0x02
	// frameClockResponse is CLOCK_RESPONSE. Its payload is exactly 16 bytes.
	frameClockResponse frameType = 0x03
	// frameRefuse is REFUSE. Its payload is exactly 2 bytes, the error code.
	frameRefuse frameType = 0x04
	// frameData is DATA. Its payload is 1 to MaxDataLength bytes.
	frameData frameType = 0x05
	// frameRemovalNotice is REMOVAL_NOTICE. Its payload is 1 to MaxDataLength bytes.
	frameRemovalNotice frameType = 0x10
	// frameListFirst and frameListLast bound the types 0x11 to 0x16 of PEER_GROUPS_SPEC.md (G-48).
	// Their exact limits come with KR-031; here they accept 0 to MaxDataLength bytes.
	frameListFirst frameType = 0x11
	frameListLast  frameType = 0x16
)

// limits returns the minimum and the maximum payload length of a type, and whether
// the type is known (Table 2). Types 0x17 to 0x1f are reserved, so they are unknown.
// It is the only place with the limits of the types.
func limits(t frameType) (minimum, maximum uint32, known bool) {
	switch {
	case t == frameProof:
		return proofLength, proofLength, true
	case t == frameClockRequest:
		return clockRequestLength, clockRequestLength, true
	case t == frameClockResponse:
		return clockResponseLength, clockResponseLength, true
	case t == frameRefuse:
		return 2, 2, true
	case t == frameData, t == frameRemovalNotice:
		return 1, MaxDataLength, true
	case t >= frameListFirst && t <= frameListLast:
		return 0, MaxDataLength, true
	}
	return 0, 0, false
}

// refusable lists the codes that a REFUSE frame may carry, with their numbers (P-73, Table 10).
// wireCode and refusalError both read this one table.
var refusable = []struct {
	code   Code
	number uint16
}{
	{code: CodeUnknownVersion, number: 2},
	{code: CodeWrongGroupKey, number: 4},
	{code: CodeMessageTooLong, number: 5},
	{code: CodeMessageOutOfOrder, number: 6},
	{code: CodeMalformedMessage, number: 7},
	{code: CodeTimedOut, number: 8},
	{code: CodeDeviceRemoved, number: 10},
}

// frame is one message: the header and the payload. readFrame returns version and
// kind even with an error, so that the caller can tell a broken REFUSE (P-74).
type frame struct {
	version uint8
	kind    frameType
	payload []byte
}

// encodeFrame returns the bytes of a frame in one new slice. The caller keeps the
// payload within the limit of its type.
func encodeFrame(kind frameType, payload []byte) []byte {
	out := make([]byte, frameHeaderLength+len(payload))
	out[0] = frameVersion
	out[1] = byte(kind)
	binary.BigEndian.PutUint32(out[2:frameHeaderLength], lengthField(len(payload)))
	copy(out[frameHeaderLength:], payload)
	return out
}

// lengthField returns n as the four-byte payload length of the header. Callers
// keep n within MaxDataLength. A larger n is not a valid payload, so the header
// gives MaxDataLength for it, and the value stays in range on every platform.
func lengthField(n int) uint32 {
	if n < 0 || n > MaxDataLength {
		return MaxDataLength
	}
	return uint32(n)
}

// readFrame reads one frame from r and checks it in the order of P-24. The
// allowed function tells whether the current stage and session kind accept a
// type. A REFUSE is not checked against it, and it is accepted with any version.
// A clean end before the first header byte is io.EOF, unchanged. A stream that
// ends inside a frame is CodeMalformedMessage. Other read errors are returned unchanged.
func readFrame(r io.Reader, allowed func(frameType) bool) (frame, error) {
	var header [frameHeaderLength]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return frame{}, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return frame{}, &Error{Code: CodeMalformedMessage, Err: errors.New("header cut")}
		}
		return frame{}, err
	}
	f := frame{version: header[0], kind: frameType(header[1])}
	length := binary.BigEndian.Uint32(header[2:])

	// (1) The version. A REFUSE is accepted with any version (P-21).
	if f.version != frameVersion && f.kind != frameRefuse {
		return f, &Error{Code: CodeUnknownVersion, Err: &VersionError{Own: frameVersion, Other: f.version}}
	}
	// (2) The type.
	minimum, maximum, known := limits(f.kind)
	if !known {
		return f, &Error{Code: CodeMalformedMessage, Err: fmt.Errorf("unknown type %d", f.kind)}
	}
	// (3) The length against the maximum. This runs before any memory is reserved (P-20).
	if length > maximum {
		return f, &Error{Code: CodeMessageTooLong, Err: fmt.Errorf("type %d has %d bytes, the limit is %d", f.kind, length, maximum)}
	}
	// (4) The stage and the session kind. A REFUSE is accepted at any time (P-27).
	if f.kind != frameRefuse && !allowed(f.kind) {
		return f, &Error{Code: CodeMessageOutOfOrder, Err: fmt.Errorf("type %d is not allowed here", f.kind)}
	}
	// (5) The length against the minimum.
	if length < minimum {
		return f, &Error{Code: CodeMalformedMessage, Err: fmt.Errorf("type %d has %d bytes, the minimum is %d", f.kind, length, minimum)}
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return f, &Error{Code: CodeMalformedMessage, Err: errors.New("payload cut")}
		}
		return f, err
	}
	f.payload = payload
	return f, nil
}

// wireCode returns the number of a code in a REFUSE frame. It reports false for a
// code that REFUSE may not carry (P-73).
func wireCode(c Code) (uint16, bool) {
	for _, r := range refusable {
		if r.code == c {
			return r.number, true
		}
	}
	return 0, false
}

// encodeRefuse returns the complete REFUSE frame with the given code number.
func encodeRefuse(code uint16) []byte {
	var payload [2]byte
	binary.BigEndian.PutUint16(payload[:], code)
	return encodeFrame(frameRefuse, payload[:])
}

// refusalError turns a received REFUSE into an error. A known number gives its
// code, and the cause wraps ErrRefused. Number 2 also names both versions (P-21).
// Any other number gives CodeRefused, with the number in the cause (P-73).
func refusalError(f frame) *Error {
	if len(f.payload) != 2 {
		return &Error{Code: CodeMalformedMessage, Err: errors.New("REFUSE without a 2-byte code")}
	}
	number := binary.BigEndian.Uint16(f.payload)
	for _, r := range refusable {
		if r.number != number {
			continue
		}
		if r.code == CodeUnknownVersion {
			return &Error{Code: r.code, Err: fmt.Errorf("%w: %w", ErrRefused, &VersionError{Own: frameVersion, Other: f.version})}
		}
		return &Error{Code: r.code, Err: fmt.Errorf("%w (code %d)", ErrRefused, number)}
	}
	return &Error{Code: CodeRefused, Err: fmt.Errorf("%w (code %d)", ErrRefused, number)}
}
