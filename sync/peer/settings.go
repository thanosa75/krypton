package peer

import "time"

// Settings holds the settings of N-43 (Table 13 of doc/PEER_NETWORK_SPEC.md), defined once here.
// The other rows of Table 13 are added by the stories that use them.
type Settings struct {
	ListRefresh time.Duration // interval for refreshing the relay list (N-28)
}

// DefaultSettings returns the defaults of Table 13.
func DefaultSettings() Settings {
	return Settings{
		ListRefresh: 24 * time.Hour,
	}
}
