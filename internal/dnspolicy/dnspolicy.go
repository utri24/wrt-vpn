// Package dnspolicy is the deterministic tier state machine of the fleet DNS
// policy. It performs no I/O and reads no clock: callers feed probe rounds
// stamped with their own time and receive tier decisions.
package dnspolicy

import "time"

// Tier is the upstream DNS path currently selected.
type Tier int

// Tiers, in order of preference at steady state.
const (
	Tunnel Tier = iota // encrypted DNS through the VPN tunnel
	Direct             // encrypted DNS over the direct WAN
	Rescue             // plain fallback when no encrypted path works
)

func (t Tier) String() string {
	switch t {
	case Tunnel:
		return "tunnel"
	case Direct:
		return "direct"
	case Rescue:
		return "rescue"
	}
	return "unknown"
}

// Config holds the policy timings.
type Config struct {
	// FailAfter is how long a tier must have no passing round to be failing.
	FailAfter time.Duration
	// RecoverAfter is how long a tier (or any encrypted tier, for rescue exit)
	// must pass continuously before it is trusted again.
	RecoverAfter time.Duration
	// RescueAfter is how long both encrypted tiers must fail before rescue.
	RescueAfter time.Duration
	// Dwell is the minimum stay in Direct before a fail-back, unless the
	// policy is still in its boot state.
	Dwell time.Duration
	// RescueAllowed enables the Rescue tier (false on routers that must never
	// fall back to plain DNS).
	RescueAllowed bool
}

// Round is one probe result set. Rounds must arrive in time order.
type Round struct {
	At                     time.Time
	TunnelPass, DirectPass bool
}

// streak tracks consecutive passing rounds and the last pass time.
type streak struct {
	lastPass time.Time
	start    time.Time // first pass after the latest fail
	active   bool
}

func (s *streak) observe(at time.Time, pass bool) {
	if !pass {
		s.active = false
		return
	}
	s.lastPass = at
	if !s.active {
		s.start, s.active = at, true
	}
}

// failingFor reports no pass within the last d.
func (s *streak) failingFor(at time.Time, d time.Duration) bool {
	return at.Sub(s.lastPass) >= d
}

// passingFor reports an unbroken pass streak at least d long.
func (s *streak) passingFor(at time.Time, d time.Duration) bool {
	return s.active && at.Sub(s.start) >= d
}

// Policy is the tier state machine. It is not safe for concurrent use.
type Policy struct {
	cfg    Config
	tier   Tier
	since  time.Time
	boot   bool
	tunnel streak
	direct streak
	any    streak // at least one encrypted tier passed
	hold   string
}

// Hold reasons returned by Hold.
const (
	// HoldRescueProhibited: no encrypted tier passed for RescueAfter and the
	// profile forbids rescue, so the last encrypted tier is kept.
	HoldRescueProhibited = "rescue-prohibited"
	// HoldDwell: an elective fail-back is ready but the dwell has not elapsed.
	HoldDwell = "dwell"
)

// New returns a Policy in the Direct tier and boot state. start counts as the
// last pass time of every tier, so nothing fails before the configured
// durations have elapsed.
func New(cfg Config, start time.Time) *Policy {
	s := streak{lastPass: start}
	return &Policy{cfg: cfg, tier: Direct, since: start, boot: true,
		tunnel: s, direct: s, any: s}
}

// Hold returns why the last Evaluate wanted to move or had to stay and did
// not: "" (nothing held), HoldRescueProhibited or HoldDwell. It is a pure
// function of the rounds fed so far; the caller logs it.
func (p *Policy) Hold() string { return p.hold }

// Tier returns the current tier.
func (p *Policy) Tier() Tier { return p.tier }

// Since returns when the current tier was entered.
func (p *Policy) Since() time.Time { return p.since }

// Observe is Evaluate followed by Commit of any proposed transition.
func (p *Policy) Observe(r Round) (Tier, bool, string) {
	to, changed, reason := p.Evaluate(r)
	if changed {
		p.Commit(to, r.At)
	}
	return to, changed, reason
}

// Evaluate feeds one round and proposes a transition without making it: the
// caller applies the change and then calls Commit. If the caller refuses, it
// simply does not commit; the next round re-evaluates from the updated
// trackers, so the proposal is repeated only while its conditions still hold.
// With no change it returns the current tier and an empty reason.
func (p *Policy) Evaluate(r Round) (Tier, bool, string) {
	p.tunnel.observe(r.At, r.TunnelPass)
	p.direct.observe(r.At, r.DirectPass)
	p.any.observe(r.At, r.TunnelPass || r.DirectPass)

	to, reason := p.decide(r)
	if reason == "" {
		return p.tier, false, ""
	}
	return to, true, reason
}

// Commit makes to the current tier, entered at at.
func (p *Policy) Commit(to Tier, at time.Time) {
	p.tier, p.since, p.boot = to, at, false
}

// decide evaluates the transition rules in order; an empty reason means stay.
func (p *Policy) decide(r Round) (Tier, string) {
	c := p.cfg
	p.hold = ""
	if p.tier != Rescue && p.noEncryptedPassFor(r.At, c.RescueAfter) {
		if c.RescueAllowed {
			return Rescue, "encrypted-down"
		}
		p.hold = HoldRescueProhibited
	}
	switch p.tier {
	case Rescue:
		if p.any.passingFor(r.At, c.RecoverAfter) {
			if r.TunnelPass {
				return Tunnel, "encrypted-recovered"
			}
			return Direct, "encrypted-recovered"
		}
	case Tunnel:
		if p.tunnel.failingFor(r.At, c.FailAfter) && r.DirectPass {
			return Direct, "tunnel-failed"
		}
	case Direct:
		if p.direct.failingFor(r.At, c.FailAfter) && r.TunnelPass {
			return Tunnel, "direct-failed"
		}
		if p.tunnel.passingFor(r.At, c.RecoverAfter) {
			if p.boot || r.At.Sub(p.since) >= c.Dwell {
				return Tunnel, "fail-back"
			}
			p.hold = HoldDwell
		}
	}
	return p.tier, ""
}

func (p *Policy) noEncryptedPassFor(at time.Time, d time.Duration) bool {
	last := p.tunnel.lastPass
	if p.direct.lastPass.After(last) {
		last = p.direct.lastPass
	}
	return at.Sub(last) >= d
}
