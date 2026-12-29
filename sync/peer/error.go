// Package peer creates and loads keys and runs a network node for each group.
// It is the only package of this module that may import tailscale.com. It has
// no sessions yet.
package peer

// Code identifies a kind of failure. The value of a code does not change between versions.
type Code string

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
