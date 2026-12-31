// Package peer will identify devices, join them and open encrypted sessions
// between them. It is the only package of this module that may import
// tailscale.com. Today it creates, stores and loads the keys of a device in a
// group, creates a group with its shared secrets, holds the error type, the
// settings, the relay list, the joining code and the invitation, decodes and
// checks the signed objects of the member list, and keeps the signed list of
// members and devices, and it removes devices and people from a group with a signed
// removal notice. It runs a network node for each group. It also opens
// sessions over a connection of the caller, and a session proves the group key
// before it carries data. It finds the devices of a group on the local network and opens a session to the
// address found. The joining protocol is split over joinmessage.go (the proofs,
// the opening and its commitment, the decision and the sealed keys), keymessage.go
// (the signed key messages sealed to a newcomer), recordexchange.go (the encrypted
// exchange of device records), joingroup.go (the steps that add a person and store
// a joined group) and joinsession.go (the join session, with the frames of
// frame.go).
package peer

import (
	"errors"
	"fmt"
)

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
	BrokenChain             Code = "BROKEN_CHAIN"
	RecoveryKeyChanged      Code = "RECOVERY_KEY_CHANGED"
	RecoveryKeyReused       Code = "RECOVERY_KEY_REUSED"
	ReplacedRecoveryKey     Code = "REPLACED_RECOVERY_KEY"
	LostFork                Code = "LOST_FORK"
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

// The refusals of section 14 of PEER_GROUPS_SPEC.md for the joining protocol and the key messages.
// Each value is the name of the refusal in that table.
const (
	NotAdmin           Code = "NOT_ADMIN"
	CommitmentMismatch Code = "COMMITMENT_MISMATCH"
	IdentityMismatch   Code = "IDENTITY_MISMATCH"
	NumbersDiffer      Code = "NUMBERS_DIFFER"
	WrongRecipient     Code = "WRONG_RECIPIENT"
	NoAccess           Code = "NO_ACCESS"
	KeyNotOpened       Code = "KEY_NOT_OPENED"
	KeyCheckFailed     Code = "KEY_CHECK_FAILED"
)

// CodeListDiffers is the end of the list exchange with differing confirmations (G-49). The
// session closes, the objects already stored stay, and no REFUSE is sent with it.
const CodeListDiffers Code = "LIST_DIFFERS"

// The codes below are local to the store and the keys of this package. They are
// never sent to another device, and they are not the numeric refusal codes of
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
	// CodeNoRelay: none of the three relay regions of the group can be reached. Local sessions
	// continue (N-31). The code is never sent to another device.
	CodeNoRelay Code = "NO_RELAY"
	// CodeTimeout: an operation did not finish within its time limit (Table 13).
	CodeTimeout Code = "TIMEOUT"
	// CodeWrongKit: the typed kit text is malformed, its check value is wrong, or it is the kit of
	// another group or of an older kit. The code is local and is never sent.
	CodeWrongKit Code = "WRONG_KIT"
	// CodeLocalPermission: the system refuses this app the use of the local network.
	CodeLocalPermission Code = "LOCAL_NETWORK_PERMISSION"
	// CodeMulticastBlocked: multicast does not work on this device, so local discovery cannot find devices.
	CodeMulticastBlocked Code = "MULTICAST_BLOCKED"
	// CodeDeviceNotFound: local discovery holds no address of the device.
	CodeDeviceNotFound Code = "DEVICE_NOT_FOUND"
	// CodeRemoveSelf: the administering device was asked to remove itself or its own person. The
	// text names the two ways out, a handover to another device and a recovery.
	CodeRemoveSelf Code = "ADMIN_CANNOT_REMOVE_ITSELF"
)

// The codes below are the names of PEER_SPEC.md, Table 10. A code that a REFUSE
// frame may carry has its number in wireCode (frame.go).
const (
	// CodePeerClassicalOnly: the other side does not offer or select X25519MLKEM768 and TLS 1.3.
	CodePeerClassicalOnly Code = "PEER_CLASSICAL_ONLY"
	// CodeUnknownVersion: the frame version is not the one of this device.
	CodeUnknownVersion Code = "UNKNOWN_VERSION"
	// CodeWrongDeviceKey: the certificate is not one of the accepted device keys.
	CodeWrongDeviceKey Code = "WRONG_DEVICE_KEY"
	// CodeWrongGroupKey: a proof does not match the group key.
	CodeWrongGroupKey Code = "WRONG_GROUP_KEY"
	// CodeMessageTooLong: a payload or a certificate is above its limit.
	CodeMessageTooLong Code = "MESSAGE_TOO_LONG"
	// CodeMessageOutOfOrder: a known frame type is not allowed in the current stage.
	CodeMessageOutOfOrder Code = "MESSAGE_OUT_OF_ORDER"
	// CodeMalformedMessage: a frame has an unknown type, a wrong length or an invalid value.
	CodeMalformedMessage Code = "MALFORMED_MESSAGE"
	// CodeTimedOut: the other side did not answer in time.
	CodeTimedOut Code = "TIMED_OUT"
	// CodeHandshakeFailed: any other TLS failure.
	CodeHandshakeFailed Code = "HANDSHAKE_FAILED"
	// CodeDeviceRemoved: the other device is in the removed set of this group, or it was taken
	// off the list while a call of a node was in progress (KR-143). One name serves both.
	CodeDeviceRemoved Code = "DEVICE_REMOVED"
)

// The codes below are local to a session. They are never sent to another device.
const (
	// CodeCanceled: the context of the caller ended.
	CodeCanceled Code = "CANCELED"
	// CodeSessionClosed: either side closed the session in the normal way.
	CodeSessionClosed Code = "SESSION_CLOSED"
	// CodeConnectionFailed: the byte stream was changed, cut or failed.
	CodeConnectionFailed Code = "CONNECTION_FAILED"
	// CodeRefused: the other device refused with a reason that this package does not know (P-73).
	CodeRefused Code = "REFUSED"
)

// The codes below end a join on this device. They are local to this package and are never sent as REFUSE;
// they are not in section 14 of PEER_GROUPS_SPEC.md.
const (
	// JoinRejected: the person at the inviting device rejected the newcomer (JOIN_DECISION 3).
	JoinRejected Code = "JOIN_REJECTED"
	// InvitationEnded: the invitation ended before the approval (JOIN_DECISION 4).
	InvitationEnded Code = "INVITATION_ENDED"
	// JoinNotCompleted: the administrator's Approve stored the new device, but the join did not end with JOIN_DONE.
	// The new device may or may not be a complete member: it is complete when it has the package and its first
	// normal session brings the confirmation. Until then the administrator lists it as not completed (G-56).
	JoinNotCompleted Code = "JOIN_NOT_COMPLETED"
)

// ErrRefused is in the chain of an error that the other device reported with REFUSE.
var ErrRefused = errors.New("refused by the other device")

// ErrRemoved is in the chain of CodeDeviceRemoved when the other device sent a signed removal notice
// that this device checked. It is set only after a signed removal notice was checked; a bare REFUSE 10
// does not set it (P-37).
var ErrRemoved = errors.New("this device was removed from the group")

// VersionError is the cause of CodeUnknownVersion and names both versions (P-21).
type VersionError struct {
	Own, Other uint8
}

// Error returns the text with both versions.
func (e *VersionError) Error() string {
	return fmt.Sprintf("the other device uses version %d, this device uses version %d", e.Other, e.Own)
}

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
