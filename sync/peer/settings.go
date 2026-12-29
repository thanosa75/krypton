package peer

// Inputs: the Settings that the caller gives to a constructor, and the Clock that
// the caller gives or that systemClock replaces. Outputs: the default Settings,
// the Clock interface, and CodeInvalidArgument errors from validate. Calls:
// time.AfterFunc. Nothing here writes to a log.

import (
	"fmt"
	"time"
)

// Settings holds the time limits that this package uses. DefaultSettings gives
// the proposed values. Later stories add the other rows of Table 13 of
// PEER_NETWORK_SPEC.md when they use them. The app does not offer these values to users.
type Settings struct {
	// ControlKeepAlive is the interval of the keep-alive of the long-running control request (N-41).
	ControlKeepAlive time.Duration
	// RemovalClose is the time within which open connections to a removed device end (KR-143 criterion 3).
	RemovalClose time.Duration
	// NodeStop is the time within which the sockets and goroutines of a node close after a cancel (KR-143 criterion 6).
	NodeStop time.Duration
	// RecoveryWait is the time after which a recovery device without a connection is removed again (N-25).
	RecoveryWait time.Duration
}

// DefaultSettings returns the proposed values of Table 13. It is the only definition of these values.
func DefaultSettings() Settings {
	return Settings{
		ControlKeepAlive: 50 * time.Second,
		RemovalClose:     10 * time.Second,
		NodeStop:         5 * time.Second,
		RecoveryWait:     60 * time.Second,
	}
}

// validate refuses a value that is not above 0. Its error names the field.
func (s Settings) validate() error {
	fields := []struct {
		name  string
		value time.Duration
	}{
		{"ControlKeepAlive", s.ControlKeepAlive},
		{"RemovalClose", s.RemovalClose},
		{"NodeStop", s.NodeStop},
		{"RecoveryWait", s.RecoveryWait},
	}
	for _, f := range fields {
		if f.value <= 0 {
			return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("setting %s must be above 0", f.name)}
		}
	}
	return nil
}

// Clock starts timers. A test gives a fake, so that no test has to wait for real time.
type Clock interface {
	// AfterFunc calls f after d. stop cancels the call and reports whether it did so before f started.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// systemClock is the Clock of the operating system.
type systemClock struct{}

// AfterFunc starts a timer with time.AfterFunc.
func (systemClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}
