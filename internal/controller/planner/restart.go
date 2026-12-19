package planner

import "time"

// RestartPolicy decides when a WAN change restarts xray-ts. It is pure state:
// the owner feeds it times and outcomes.
//
// Every attempt, successful or not, starts the gap (a timed-out init script
// may have restarted anyway), so a broken script is retried at most once per
// gap. Only a successful attempt clears the WAN flag. The gap is measured from
// the completion of the previous attempt to the start of the next one.
type RestartPolicy struct {
	gap         time.Duration
	lastAttempt time.Time
	wanNeeded   bool
}

// NewRestartPolicy returns a policy with the given minimum gap.
func NewRestartPolicy(gap time.Duration) *RestartPolicy { return &RestartPolicy{gap: gap} }

// WANChanged records that the WAN addresses or default route changed.
func (p *RestartPolicy) WANChanged() { p.wanNeeded = true }

// DueWAN reports that a WAN restart is wanted and the gap is over.
func (p *RestartPolicy) DueWAN(now time.Time) bool {
	return p.wanNeeded && (p.lastAttempt.IsZero() || now.Sub(p.lastAttempt) >= p.gap)
}

// Attempted records a restart attempt of any reason that finished at doneAt.
func (p *RestartPolicy) Attempted(doneAt time.Time, ok bool) {
	p.lastAttempt = doneAt
	if ok {
		p.wanNeeded = false
	}
}

// WANPending reports that a WAN restart is still wanted.
func (p *RestartPolicy) WANPending() bool { return p.wanNeeded }

// LastAttempt is when the last attempt finished (zero: none).
func (p *RestartPolicy) LastAttempt() time.Time { return p.lastAttempt }
