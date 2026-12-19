package health

import (
	"fmt"
	"time"
)

// State is the per-path health state.
type State uint8

const (
	Unknown State = iota
	Healthy
	Failed
	Backoff
	Unavailable
)

var stateNames = [...]string{"unknown", "healthy", "failed", "backoff", "unavailable"}

// String returns the lowercase state name.
func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "invalid"
}

const maxBackoffLevel = 30 // shift guard

// Path is the health record of one path within one net.
type Path struct {
	Tag     string
	Net     string
	Tailnet bool
	Ledger  *Ledger
	State   State

	// Degraded is set when the path had a path failure but is still within
	// thresholds; it drives fast cadence. Cleared by a fresh OK.
	Degraded bool
	// BackoffLevel is k in min(backoff_min*2^k, backoff_max); BackoffUntil is
	// the deadline while in Backoff.
	BackoffLevel int
	BackoffUntil time.Time
	// LeakUntil is when the evidence of an egress-identity leak expires (the
	// leak's time plus max_age); zero when there is none. A leak is sticky:
	// later target-class probes (the control works over the leak) do not erase
	// it, only a pass or a new generation does.
	LeakUntil time.Time
	// UnavailableReason is the last gate rejection reason.
	UnavailableReason string
	// LastReset is the reason of the last ResetBackoff.
	LastReset string
	// Discarded counts stale-generation observations.
	Discarded uint64

	backoffOn bool
	p         Params
}

// EgressLeakReason is the Observation.Reason of an egress leak.
const EgressLeakReason = "egress-leak"

// Misrouted reports a sticky egress-leak evidence at now.
func (p *Path) Misrouted(now time.Time) bool { return now.Before(p.LeakUntil) }

// NewPath builds a path record. backoff is the per-path config flag; it is
// ignored (forced off) for Tailnet paths.
func NewPath(net, tag string, tailnet, backoff bool, p Params) *Path {
	return &Path{
		Tag: tag, Net: net, Tailnet: tailnet,
		Ledger:    NewLedger(p.FlakyMaxAge),
		backoffOn: backoff && !tailnet,
		p:         p,
	}
}

// Observe applies one observation. It returns false (and counts it in
// Discarded) when o.Gen is not the current generation. Target, local and
// unknown observations only bump counters. isActive says whether the path is
// the currently selected one.
func (p *Path) Observe(o Observation, cur Gen, now time.Time, isActive bool) bool {
	if !o.Gen.Same(cur) {
		p.Discarded++
		return false
	}
	p.Ledger.Add(o)
	if o.Class == ClassPath && o.Reason == EgressLeakReason {
		p.LeakUntil = o.At.Add(p.p.MaxAge)
	}
	if o.Class == ClassOK && now.Sub(o.At) <= p.p.MaxAge {
		p.LeakUntil = time.Time{}
	}
	switch {
	case o.Class == ClassOK:
		// A success older than max_age is recorded but never qualifies.
		if now.Sub(o.At) > p.p.MaxAge {
			return true
		}
		// Data beats the gate: a fresh passing data test clears Unavailable,
		// so a stale or unknown gate verdict cannot hide a working path.
		p.UnavailableReason = ""
		p.State = Healthy
		p.Degraded = false
		p.BackoffLevel = 0
		p.BackoffUntil = time.Time{}
	case CountsAsDown(o):
		p.onPathFail(now, isActive)
	}
	return true
}

func (p *Path) flaky(now time.Time) bool {
	ok, n := p.Ledger.Ratio(now)
	return n >= p.p.FlakyMinSamples && ok*100 < p.p.FlakyRatio*n
}

func (p *Path) onPathFail(now time.Time, isActive bool) {
	switch p.State {
	case Unavailable:
		return
	case Backoff:
		if now.Before(p.BackoffUntil) {
			return // not eligible; an in-flight result changes nothing
		}
		fallthrough
	case Failed:
		if !isActive && p.backoffOn {
			p.enterBackoff(now)
		}
		return
	}
	_, failStreak := p.Ledger.Streak()
	if failStreak >= p.p.FailStreak || p.flaky(now) {
		p.State = Failed
		p.Degraded = false
		return
	}
	if isActive {
		p.State = Healthy
	}
	if p.State == Healthy {
		p.Degraded = true
	}
}

func (p *Path) enterBackoff(now time.Time) {
	k := p.BackoffLevel
	d := p.p.BackoffMax
	if k < maxBackoffLevel {
		if v := p.p.BackoffMin << uint(k); v > 0 && v < d {
			d = v
		}
	}
	if p.BackoffLevel < maxBackoffLevel {
		p.BackoffLevel++
	}
	p.State = Backoff
	p.BackoffUntil = now.Add(d)
}

// GateRejected marks the path Unavailable (gate rejection).
func (p *Path) GateRejected(reason string) {
	p.State = Unavailable
	p.UnavailableReason = reason
}

// GatePassed clears Unavailable back to Unknown, keeping the ledger.
func (p *Path) GatePassed() {
	if p.State == Unavailable {
		p.State = Unknown
		p.UnavailableReason = ""
	}
}

// ResetEvidence discards the evidence of a previous generation: the ledger
// window is cleared and a Failed or Healthy state returns to Unknown, so only
// fresh results can demote or promote the path. Gate (Unavailable) and
// back-off state are not derived from probe evidence and stay.
func (p *Path) ResetEvidence() {
	p.Ledger.ResetWindow()
	p.Degraded = false
	p.LeakUntil = time.Time{}
	if p.State == Failed || p.State == Healthy {
		p.State = Unknown
	}
}

// ResetBackoff clears back-off after an endpoint push, IP rotation or SIGHUP:
// the level returns to 0 and a path in Backoff becomes Failed (eligible).
func (p *Path) ResetBackoff(reason string) {
	p.BackoffLevel = 0
	p.BackoffUntil = time.Time{}
	p.LastReset = reason
	if p.State == Backoff {
		p.State = Failed
	}
}

// Eligible reports whether the path may be tested now: not Unavailable and not
// inside an unexpired back-off.
func (p *Path) Eligible(now time.Time) bool {
	switch p.State {
	case Unavailable:
		return false
	case Backoff:
		return !now.Before(p.BackoffUntil)
	}
	return true
}

// Display is the operator-facing state: "unknown(age)" when the path has no
// result fresher than maxAge, else the state name. A gate rejection is current
// information, so Unavailable is shown regardless of result age.
func (p *Path) Display(now time.Time, maxAge time.Duration) string {
	if p.State == Unavailable {
		return p.State.String()
	}
	if p.Ledger.Fresh(now, maxAge) {
		return p.State.String()
	}
	if last, ok := p.Ledger.Last(); ok {
		return fmt.Sprintf("unknown(%s)", now.Sub(last.At).Round(time.Second))
	}
	return "unknown(never)"
}
