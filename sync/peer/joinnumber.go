package peer

// The number that both devices of a join show, so that the two people can compare it (PEER_GROUPS_SPEC G-53,
// section 12). The number is a six-digit value that the openings of the join determine. Both sides compute it
// from the same two openings, so an interceptor that changes an opening gives two different numbers.
//
// Inputs: the newcomer's opening and the inviter's opening, as the bytes that were sent and received in the
// join (JOIN_OPEN frames). Outputs: a JoinNumber, whose Digits give the six digits. Calls: info of joincode.go
// for the derivation and SHA-256 of crypto/sha256. The callers are the inviting side (acceptJoin, JoinRequest)
// and the new device (joinGroup, joinConn.introduce) in joinsession.go. Nothing here writes to a log, and the
// digits are in no error text: Format and LogValue give a fixed text (JS-13, JS-15).
//
// Obligations. The tests in joinnumber_test.go name the JN-n they pin in their comment.
//   JN-1  The number is the first eight bytes of SHA-256(info(labelJoinNumber, newcomer opening || inviter
//         opening)), read as a big-endian integer, modulo 1 000 000, written with six digits and leading zeros.
//         The order of the two openings is fixed: the newcomer's first.
//   JN-2  No verb, no log attribute and no error text shows the digits. Only Digits gives them, and the zero
//         JoinNumber has no digits.

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"slices"
)

const (
	// labelJoinNumber is the label of the derivation of the number (G-53).
	labelJoinNumber = "join-number"
	// joinNumberModulus is the count of values of the number: six digits.
	joinNumberModulus = 1_000_000
	// joinNumberDigits is the count of digits that the number is written with.
	joinNumberDigits = 6
	// joinNumberHidden is the text that Format and LogValue give for the number (JN-2).
	joinNumberHidden = "join number (hidden)"
)

// JoinNumber is the number that both devices of a join show for the two people to compare (JS-15). It has no
// digits until it is made by newJoinNumber. Only Digits gives them.
//
// The digits sit behind a func, not in an array or behind a pointer to one. fmt prints a func field of another
// struct only as an address, under every verb. A pointer to an array is printed with its bytes by %s and %q, so
// a struct that held the number in an unexported field would show the digits (JN-2).
type JoinNumber struct {
	digits func() string
}

// newJoinNumber computes the number of a join from the newcomer's opening and the inviter's opening (JN-1).
func newJoinNumber(newcomerOpening, inviterOpening []byte) JoinNumber {
	sum := sha256.Sum256(info(labelJoinNumber, slices.Concat(newcomerOpening, inviterOpening)))
	value := binary.BigEndian.Uint64(sum[:8]) % joinNumberModulus
	text := fmt.Sprintf("%0*d", joinNumberDigits, value)
	return JoinNumber{digits: func() string { return text }}
}

// Digits returns the six digits of the number, or the empty string for the zero JoinNumber. The person compares
// them with the number of the other device. Digits must not go into a log or an error text (JN-2).
func (n JoinNumber) Digits() string {
	if n.digits == nil {
		return ""
	}
	return n.digits()
}

// Format writes a fixed text for every verb, so that no verb shows the digits (JN-2).
func (n JoinNumber) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, joinNumberHidden)
}

// LogValue gives the same fixed text to slog (JN-2).
func (n JoinNumber) LogValue() slog.Value {
	return slog.StringValue(joinNumberHidden)
}
