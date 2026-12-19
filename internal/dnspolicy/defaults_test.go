package dnspolicy

import "time"

// DefaultConfig returns the production timings.
func DefaultConfig() Config {
	return Config{
		FailAfter:     10 * time.Second,
		RecoverAfter:  10 * time.Second,
		RescueAfter:   30 * time.Second,
		Dwell:         60 * time.Second,
		RescueAllowed: true,
	}
}
