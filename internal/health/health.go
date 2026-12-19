// Package health holds the per-path health model of the wrt-priority v2
// controller: observations, failure classes, generations, the evidence ledger
// and the per-(net, path) state machine with back-off (ADR section 4, plan
// sections 2.3 and 2.4).
//
// Everything here is pure: callers pass "now" explicitly and the package never
// reads a clock, sleeps or does I/O. Types are NOT safe for concurrent use;
// the controller's single owner goroutine serialises access.
package health

import (
	"net/netip"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
)

// Class is the failure class of one probe result.
type Class uint8

const (
	// ClassOK is a passing probe.
	ClassOK Class = iota
	// ClassPath counts against the path (connect/TLS timeout or reset beyond Xray).
	ClassPath
	// ClassTarget means the transport works but the target answered wrongly.
	ClassTarget
	// ClassLocal is a local or probe-infrastructure failure; holds selection.
	ClassLocal
	// ClassUnknown is not enough evidence.
	ClassUnknown

	numClasses
)

var classNames = [numClasses]string{"ok", "path", "target", "local", "unknown"}

// String returns the lowercase class name.
func (c Class) String() string {
	if c < numClasses {
		return classNames[c]
	}
	return "invalid"
}

// CountsAsDown reports whether an observation is evidence against its path:
// a path-class failure, or an unknown TCP result. A TCP probe that ended
// without any verdict (killed by its budget, no output) means the path did
// not answer in time, which is what a silent drop looks like; the router-level
// checks (local Xray, probe inbound, direct WAN) tell a local fault apart at
// decision time. UDP unknown is the udp-timeout, which the planner counts on
// its own (consecutive timeouts) and never as path failure.
func CountsAsDown(o Observation) bool {
	return o.Class == ClassPath || (o.Class == ClassUnknown && o.Net == NetTCP)
}

// NetTCP is the Observation.Net of TCP probes.
const NetTCP = "tcp"

// Gen identifies the generation an observation was taken in.
//
// Xray ("pid:starttime") and Endpoint (bumped on endpoint push or
// SIGHUP) decide staleness. Boot and Instance are identity only (boot id and
// controller instance id, used for monitoring cursors) and are deliberately
// NOT compared by Same.
type Gen struct {
	Boot     string
	Instance string
	Xray     string // "pid:starttime": xray pid + /proc/<pid>/stat starttime ticks
	Endpoint uint64
}

// Same reports whether o is the same staleness generation as g.
func (g Gen) Same(o Gen) bool { return g.Xray == o.Xray && g.Endpoint == o.Endpoint }

// Observation is the result of one real probe.
type Observation struct {
	Path, Net string
	Class     Class
	Reason    string
	At        time.Time
	Dur       time.Duration
	Bytes     int64
	Egress    netip.Addr
	Loc       string
	Reused    bool
	// Inbound: the local probe inbound answered some request of this probe
	// (TCP only). The planner's router check reads it.
	Inbound bool
	Gen     Gen
	Round   uint64
}

// Params are the health thresholds.
type Params struct {
	MaxAge          time.Duration
	FailStreak      int
	FlakyRatio      int // percent
	FlakyMinSamples int
	FlakyMaxAge     time.Duration
	BackoffMin      time.Duration
	BackoffMax      time.Duration
}

// ParamsFrom extracts the thresholds from a validated config.
func ParamsFrom(c *config.Config) Params {
	return Params{
		MaxAge:          c.MaxAge.D(),
		FailStreak:      c.FailStreak,
		FlakyRatio:      c.FlakyRatio,
		FlakyMinSamples: c.FlakyMinSamples,
		FlakyMaxAge:     c.FlakyMaxAge.D(),
		BackoffMin:      c.Intervals.BackoffMin.D(),
		BackoffMax:      c.Intervals.BackoffMax.D(),
	}
}
