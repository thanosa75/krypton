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
	// frameListState is LIST_STATE (G-48). Its payload is exactly 112 bytes.
	frameListState frameType = 0x11
	// frameListPart is LIST_PART (G-48). Its payload is 10 to 65,009 bytes: 9 bytes of header and
	// 1 to 65,000 bytes of the object.
	frameListPart frameType = 0x12
	// frameListDone is LIST_DONE (G-48). Its payload is empty.
	frameListDone frameType = 0x13
	// frameConfirm is CONFIRM (G-48). Its payload is exactly 3,450 bytes, the signed confirmation.
	frameConfirm frameType = 0x14
	// frameHandoverOffer is HANDOVER_OFFER (G-48). Its payload is exactly 64 bytes.
	frameHandoverOffer frameType = 0x15
	// frameHandoverAccept is HANDOVER_ACCEPT (G-48). Its payload is exactly 5,358 bytes.
	frameHandoverAccept frameType = 0x16
	// frameJoinProof is JOIN_PROOF (section 12). Its payload is exactly 32 bytes, the MAC of G-51.
	frameJoinProof frameType = 0x20
	// frameJoinCommit is JOIN_COMMIT (section 12). Its payload is exactly 32 bytes, the commitment of G-52.
	frameJoinCommit frameType = 0x21
	// frameJoinOpen is JOIN_OPEN (section 12). Its payload is 6,370 to 6,470 bytes, the opening of G-52.
	frameJoinOpen frameType = 0x22
	// frameJoinDecision is JOIN_DECISION (section 12). Its payload is exactly 1 byte.
	frameJoinDecision frameType = 0x23
	// frameJoinReady is JOIN_READY (section 12). Its payload is empty.
	frameJoinReady frameType = 0x24
	// frameJoinPackage is JOIN_PACKAGE (section 12). Its payload has the layout of LIST_PART, 10 to 65,009 bytes.
	frameJoinPackage frameType = 0x25
	// frameJoinDone is JOIN_DONE (section 12). Its payload is exactly 3,450 bytes, the signed confirmation.
	frameJoinDone frameType = 0x26
)

const (
	// listStateLength is the exact payload of LIST_STATE: recovery number, serial, link digest,
	// base version, base digest and list digest (G-48).
	listStateLength = 112
	// listPartHeadLength is the part header of LIST_PART: kind (1 byte), total (4 bytes) and offset (4 bytes).
	listPartHeadLength = 9
	// listPartMinLength and listPartMaxLength bound the payload of LIST_PART: the header and 1 to 65,000 bytes.
	listPartMinLength = listPartHeadLength + 1
	listPartMaxLength = listPartHeadLength + 65000
	// handoverOfferLength is the exact payload of HANDOVER_OFFER.
	handoverOfferLength = 64
	// handoverAcceptLength is the exact payload of HANDOVER_ACCEPT.
	handoverAcceptLength = 5358
	// joinMACLength is the exact payload of JOIN_PROOF and of JOIN_COMMIT: a SHA-256 or HMAC-SHA-256 value.
	joinMACLength = 32
	// joinOpenMinLength and joinOpenMaxLength bound the payload of JOIN_OPEN (G-52).
	joinOpenMinLength = 6370
	joinOpenMaxLength = 6470
	// joinDecisionLength is the exact payload of JOIN_DECISION.
	joinDecisionLength = 1
	// joinDoneLength is the exact payload of JOIN_DONE, which is the signed confirmation.
	joinDoneLength = signedConfirmationLength
)

// limits returns the minimum and the maximum payload length of a type, and whether
// the type is known (Table 2). Types 0x17 to 0x1f are reserved, so they are unknown.
// It is the only place with the limits of the types.
func limits(t frameType) (minimum, maximum uint32, known bool) {
	switch t {
	case frameProof:
		return proofLength, proofLength, true
	case frameClockRequest:
		return clockRequestLength, clockRequestLength, true
	case frameClockResponse:
		return clockResponseLength, clockResponseLength, true
	case frameRefuse:
		return 2, 2, true
	case frameData, frameRemovalNotice:
		return 1, MaxDataLength, true
	// The list types of G-48. Each has its own exact length, except LIST_PART, which has a range.
	case frameListState:
		return listStateLength, listStateLength, true
	case frameListPart:
		return listPartMinLength, listPartMaxLength, true
	case frameListDone:
		return 0, 0, true
	case frameConfirm:
		return signedConfirmationLength, signedConfirmationLength, true
	case frameHandoverOffer:
		return handoverOfferLength, handoverOfferLength, true
	case frameHandoverAccept:
		return handoverAcceptLength, handoverAcceptLength, true
	// The join types of section 12. JOIN_PACKAGE has the range of LIST_PART, and JOIN_READY is empty.
	case frameJoinProof, frameJoinCommit:
		return joinMACLength, joinMACLength, true
	case frameJoinOpen:
		return joinOpenMinLength, joinOpenMaxLength, true
	case frameJoinDecision:
		return joinDecisionLength, joinDecisionLength, true
	case frameJoinReady:
		return 0, 0, true
	case frameJoinPackage:
		return listPartMinLength, listPartMaxLength, true
	case frameJoinDone:
		return joinDoneLength, joinDoneLength, true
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
