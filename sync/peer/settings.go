// Settings and clock of package peer (N-43, Table 13).
//
// Inputs: the defaults of Table 13 in PEER_NETWORK_SPEC.md, which DefaultSettings
// holds, and the time of the computer (systemClock).
// Outputs: Settings, the Clock interface and its system implementation.
// Calls to other components: package time only. No network, no storage, no log.
package peer

import "time"

// Settings holds the settings of this package (N-43, Table 13). It has a field for each setting that code uses so far.
type Settings struct {
	CodeLifetime time.Duration // validity of a joining code (N-10)
	ListRefresh  time.Duration // interval for refreshing the relay list (N-28)
}

// DefaultSettings returns the proposed defaults of Table 13. The code lifetime is the working default Q-08.
func DefaultSettings() Settings {
	return Settings{
		CodeLifetime: 10 * time.Minute,
		ListRefresh:  24 * time.Hour,
	}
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
