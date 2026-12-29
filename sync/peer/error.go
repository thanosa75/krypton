// Package peer will identify devices, join them and open encrypted sessions
// between them. It is the only package of this module that may import
// tailscale.com. Today it creates, stores and loads the keys of a device in a
// group, creates a group with its shared secrets, holds the error type, the
// settings, the relay list, the joining code and the invitation, and decodes and
// checks the signed objects of the member list. It also keeps the signed list of
// members and devices. It creates and loads the keys and runs a network node for
// each group. It has no sessions yet.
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

// The refusals of section 14 of PEER_GROUPS_SPEC.md for the signed objects of the member list.
// Each value is the name of the refusal in that table.
const (
	UnknownFormat           Code = "UNKNOWN_FORMAT"
	MalformedObject         Code = "MALFORMED_OBJECT"
	LimitExceeded           Code = "LIMIT_EXCEEDED"
	WrongGroup              Code = "WRONG_GROUP"
	BadSignature            Code = "BAD_SIGNATURE"
	StaleLink               Code = "STALE_LINK"
	OlderVersion            Code = "OLDER_VERSION"
	SameVersionLost         Code = "SAME_VERSION_LOST"
	KeyNumberTooLow         Code = "KEY_NUMBER_TOO_LOW"
	AdminMissing            Code = "ADMIN_MISSING"
	DeviceRemoved           Code = "REMOVED_DEVICE"
	UnknownSigner           Code = "UNKNOWN_SIGNER"
	AdditionByRemovedDevice Code = "ADDITION_BY_REMOVED_DEVICE"
	OtherPerson             Code = "OTHER_PERSON"
	AdditionConflict        Code = "ADDITION_CONFLICT"
	OldCounter              Code = "OLD_COUNTER"
	WrongKeyNumber          Code = "WRONG_KEY_NUMBER"
	KeysMissing             Code = "KEYS_MISSING"
)

// The codes below are local to this implementation. They are never sent to
// another device, and they are not the numeric refusal codes of
// PEER_SPEC.md, Table 10.
const (
	// CodeLocked: the group is locked and the key is usable only while open.
	CodeLocked Code = "LOCKED"
	// CodeKeyMissing: the store lacks an item.
	CodeKeyMissing Code = "KEY_MISSING"
	// CodeKeyExists: the store already holds an item, nothing was replaced.
	CodeKeyExists Code = "KEY_EXISTS"
	// CodeStoreFailed: any other store error.
	CodeStoreFailed Code = "STORE_FAILED"
	// CodeKeyMismatch: stored halves do not match, or a stored value has the wrong length or form.
	CodeKeyMismatch Code = "KEY_MISMATCH"
	// CodeInvalidArgument: a caller gave a value that this package does not accept.
	CodeInvalidArgument Code = "INVALID_ARGUMENT"
	// CodeKeyGeneration: the random source failed.
	CodeKeyGeneration Code = "KEY_GENERATION_FAILED"
	// CodeDestinationRefused: the destination policy of N-42 refuses a connection to the ordinary network.
	CodeDestinationRefused Code = "DESTINATION_REFUSED"
	// CodeNodeStopped: the node has stopped, so the call cannot be served.
	CodeNodeStopped Code = "NODE_STOPPED"
	// CodeNodeFailed: the node could not start.
	CodeNodeFailed Code = "NODE_FAILED"
	// CodeTimeout: an operation did not finish within its time limit (Table 13).
	CodeTimeout Code = "TIMEOUT"
	// CodeDeviceRemoved: the device was taken off the list while the call was in progress.
	CodeDeviceRemoved Code = "DEVICE_REMOVED"
	// CodeWrongKit: the typed kit text is malformed, its check value is wrong, or it is the kit of
	// another group or of an older kit. The code is local and is never sent.
	CodeWrongKit Code = "WRONG_KIT"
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
