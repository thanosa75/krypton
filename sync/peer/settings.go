// Settings and clock of package peer (N-43, Table 13).
//
// Inputs: the defaults of Table 13 in PEER_NETWORK_SPEC.md, which DefaultSettings
// holds, the values that a caller sets in a Settings value, and the time of the
// computer (systemClock). Outputs: Settings, DefaultSettings, the validation error
// CodeInvalidArgument, the Clock interface and its system implementation. Calls to
// other components: package fmt and package time only. No network, no storage, no log.
package peer

import (
	"fmt"
	"time"
)

// Settings holds the time limits of this package (N-43, Table 13). Each field is
// one row of Table 13; later stories add the rows that they use.
type Settings struct {
	// CodeLifetime is the validity of a joining code (N-10). The default is the working default Q-08.
	CodeLifetime time.Duration
	// ListRefresh is the interval for refreshing the relay list (N-28).
	ListRefresh time.Duration
	// ControlKeepAlive is the interval of the keep-alive of the long-running control request (N-41).
	ControlKeepAlive time.Duration
	// RemovalClose is the time within which open connections to a removed device end (KR-143 criterion 3).
	RemovalClose time.Duration
	// NodeStop is the time within which the sockets and goroutines of a node close after a cancel (KR-143 criterion 6).
	NodeStop time.Duration
	// RecoveryWait is the time after which a recovery device without a connection is removed again (N-25).
	RecoveryWait time.Duration
	// RegionTimeout is the time after which a relay region that cannot be reached is skipped (N-31).
	// It also limits one measurement of a region (N-53).
	RegionTimeout time.Duration
	// EarlierRegionRetry is the interval for trying the earlier regions of a group again (N-34).
	EarlierRegionRetry time.Duration
	// PathLost is the interval at which the home region is checked and other regions are contacted
	// (Table 13). A region that gives no answer for RegionTimeout counts as lost.
	PathLost time.Duration
	// RetryFirst is the first wait after a refusal of a relay (N-46).
	RetryFirst time.Duration
	// RetryMax is the largest base of the wait after a refusal of a relay (N-46).
	RetryMax time.Duration
	// RetryVariation is the random addition to each wait, in percent of its base, upwards only (N-46).
	RetryVariation int
	// RetryReset is the connection time that resets the count of refusals of a relay (N-46).
	RetryReset time.Duration
	// RetryNodeEnd is the connection time from which an end by the node is not a refusal of a relay (N-46).
	RetryNodeEnd time.Duration
	// RelayRate is the traffic of one group through its relays, in bytes per second (N-47).
	RelayRate int64
	// RelayWindow is the window over which RelayRate is measured (N-47).
	RelayWindow time.Duration
	// AnnounceInterval is the interval of the local announcement (N-37).
	AnnounceInterval time.Duration
}

// DefaultSettings returns the proposed defaults of Table 13. It is the only definition of these values.
func DefaultSettings() Settings {
	return Settings{
		CodeLifetime:       10 * time.Minute,
		ListRefresh:        24 * time.Hour,
		ControlKeepAlive:   50 * time.Second,
		RemovalClose:       10 * time.Second,
		NodeStop:           5 * time.Second,
		RecoveryWait:       60 * time.Second,
		RegionTimeout:      10 * time.Second,
		EarlierRegionRetry: 10 * time.Minute,
		PathLost:           30 * time.Second,
		RetryFirst:         1 * time.Second,
		RetryMax:           5 * time.Minute,
		RetryVariation:     20,
		RetryReset:         1 * time.Minute,
		RetryNodeEnd:       10 * time.Second,
		RelayRate:          256 * 1024,
		RelayWindow:        10 * time.Second,
		AnnounceInterval:   60 * time.Second,
	}
}

// validate refuses a value that is not above 0, then a RetryMax below RetryFirst and
// a RetryVariation above 100 percent. Its error names the field.
func (s Settings) validate() error {
	durations := []struct {
		name  string
		value time.Duration
	}{
		{"CodeLifetime", s.CodeLifetime},
		{"ListRefresh", s.ListRefresh},
		{"ControlKeepAlive", s.ControlKeepAlive},
		{"RemovalClose", s.RemovalClose},
		{"NodeStop", s.NodeStop},
		{"RecoveryWait", s.RecoveryWait},
		{"RegionTimeout", s.RegionTimeout},
		{"EarlierRegionRetry", s.EarlierRegionRetry},
		{"PathLost", s.PathLost},
		{"RetryFirst", s.RetryFirst},
		{"RetryMax", s.RetryMax},
		{"RetryReset", s.RetryReset},
		{"RetryNodeEnd", s.RetryNodeEnd},
		{"RelayWindow", s.RelayWindow},
		{"AnnounceInterval", s.AnnounceInterval},
	}
	for _, f := range durations {
		if f.value <= 0 {
			return notAboveZero(f.name)
		}
	}
	if s.RelayRate <= 0 {
		return notAboveZero("RelayRate")
	}
	if s.RetryVariation <= 0 {
		return notAboveZero("RetryVariation")
	}
	if s.RetryMax < s.RetryFirst {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("setting RetryMax (%v) is below RetryFirst (%v)", s.RetryMax, s.RetryFirst)}
	}
	if s.RetryVariation > 100 {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("setting RetryVariation is %d, must be at most 100 percent", s.RetryVariation)}
	}
	return nil
}

// notAboveZero is the error for a setting that is not above 0. Its text names the field.
func notAboveZero(name string) error {
	return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("setting %s must be above 0", name)}
}

// Clock gives the time and starts timers. Tests use a simulated one.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine after d, unless stop is called first.
	// stop reports whether it prevented f from running.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// systemClock is the clock of the computer.
type systemClock struct{}

// Now returns the current time, with a monotonic reading.
func (systemClock) Now() time.Time {
	return time.Now()
}

// AfterFunc starts a timer of package time.
func (systemClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}
