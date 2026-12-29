// Package peer will identify devices, join them and open encrypted sessions
// between them. It is the only package of this module that may import
// tailscale.com. Today it holds the error type, the settings and the relay list.
package peer

// Code identifies a kind of failure. The value of a code does not change between versions.
type Code string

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
