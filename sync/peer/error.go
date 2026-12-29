// Package peer will identify devices, join them and open encrypted sessions
// between them. It is the only package of this module that may import
// tailscale.com. Today it holds the error type, the joining code and the invitation.
package peer

// Code identifies a kind of failure. The value of a code does not change between versions.
type Code string

// Codes of the joining code (N-09), of the proof and of the invitation (G-51, G-55).
// The values are those of the specifications, except InvalidSettings, which is local.
const (
	JoinCodeMalformed      Code = "CODE_MALFORMED"
	JoinCodeUnknownVersion Code = "CODE_UNKNOWN_VERSION"
	JoinCodeChecksum       Code = "CODE_CHECKSUM"
	RegionNotInList        Code = "REGION_NOT_IN_LIST"
	WrongCode              Code = "WRONG_CODE"
	InvitationUsed         Code = "INVITATION_USED"
	InvitationExpired      Code = "INVITATION_EXPIRED"
	TooManyAttempts        Code = "TOO_MANY_ATTEMPTS"
	InvitationCancelled    Code = "INVITATION_CANCELLED"
	TimedOut               Code = "TIMED_OUT"
	InvalidSettings        Code = "INVALID_SETTINGS"
)

// Error is a failure reported by this package. Callers find it with errors.As and decide by Code.
// Neither field may hold a secret, because error texts reach logs.
type Error struct {
	Code Code
	Err  error // cause, may be nil
}

// Error returns the code and, when there is one, the text of the cause.
func (e *Error) Error() string {
	if e.Err == nil {
		return "peer: " + string(e.Code)
	}
	return "peer: " + string(e.Code) + ": " + e.Err.Error()
}

// Unwrap returns the cause, so that errors.Is and errors.As reach it.
func (e *Error) Unwrap() error {
	return e.Err
}
