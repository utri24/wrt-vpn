package dnsrecon

import "time"

// EscalationConfig bounds corrective actions.
type EscalationConfig struct {
	RestartCooldown, UnverifiedAlertAfter        time.Duration
	MismatchAlertAfter, UnresponsiveRestartAfter int
	MaxRestartsPerHour                           int
}

// DefaultEscalation returns the ADR defaults.
func DefaultEscalation() EscalationConfig {
	return EscalationConfig{
		RestartCooldown:          10 * time.Minute,
		UnverifiedAlertAfter:     2 * time.Minute,
		MismatchAlertAfter:       3,
		UnresponsiveRestartAfter: 3,
		MaxRestartsPerHour:       3,
	}
}

// Action is what the caller should do after a round. Alert is "" or one of
// "down", "unverified", "mismatch-persistent", "restart-limit". Only an
// unresponsive dnsmasq is ever restarted. Rewriting the servers file is not the
// escalator's business: internal/dnsact owns it.
type Action struct {
	Restart bool
	Alert   string
	// Refused is why an unresponsive dnsmasq was not restarted: "cooldown",
	// "hourly-limit" or "budget-unreadable"; "" when nothing was refused.
	Refused string
}

// Escalator turns a stream of States into bounded actions. Not safe for
// concurrent use.
type Escalator struct {
	cfg             EscalationConfig
	mismatchN       int
	unresponsiveN   int
	unverifiedSince time.Time
	restarts        []time.Time
	noRestarts      bool // budget unreadable: never restart
}

// NewEscalator returns an Escalator with cfg.
func NewEscalator(cfg EscalationConfig) *Escalator { return &Escalator{cfg: cfg} }

// Next consumes the state observed at now. Unverified, down and mismatch never
// produce a Restart.
func (e *Escalator) Next(s State, now time.Time) Action {
	var a Action
	if s != StateMismatch {
		e.mismatchN = 0
	}
	if s != StateUnresponsive {
		e.unresponsiveN = 0
	}
	if s != StateUnverified {
		e.unverifiedSince = time.Time{}
	}
	switch s {
	case StateOK:
	case StateDown:
		a.Alert = "down"
	case StateUnverified:
		if e.unverifiedSince.IsZero() {
			e.unverifiedSince = now
		}
		if now.Sub(e.unverifiedSince) >= e.cfg.UnverifiedAlertAfter {
			a.Alert = "unverified"
		}
	case StateMismatch:
		e.mismatchN++
		if e.mismatchN >= e.cfg.MismatchAlertAfter {
			a.Alert = "mismatch-persistent"
		}
	case StateUnresponsive:
		e.unresponsiveN++
		if e.unresponsiveN >= e.cfg.UnresponsiveRestartAfter {
			e.tryRestart(now, &a)
			if a.Restart {
				e.unresponsiveN = 0
			}
		}
	}
	return a
}

func (e *Escalator) tryRestart(now time.Time, a *Action) {
	if e.noRestarts {
		a.Alert, a.Refused = "budget-unreadable", "budget-unreadable"
		return
	}
	kept := e.restarts[:0]
	for _, t := range e.restarts {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	e.restarts = kept
	if len(kept) >= e.cfg.MaxRestartsPerHour {
		a.Alert, a.Refused = "restart-limit", "hourly-limit"
		return
	}
	if n := len(kept); n > 0 && now.Sub(kept[n-1]) < e.cfg.RestartCooldown {
		a.Alert, a.Refused = "restart-limit", "cooldown"
		return
	}
	e.restarts = append(e.restarts, now)
	a.Restart = true
}

// Restarts returns the restart times still inside the rolling hour at now,
// for persisting across a daemon respawn.
func (e *Escalator) Restarts(now time.Time) []time.Time {
	var out []time.Time
	for _, t := range e.restarts {
		if now.Sub(t) < time.Hour {
			out = append(out, t)
		}
	}
	return out
}

// LoadRestarts replaces the restart history (oldest first).
func (e *Escalator) LoadRestarts(ts []time.Time) {
	e.restarts = append([]time.Time(nil), ts...)
}

// CancelRestart gives back the most recent restart: the caller refused to
// perform it after Next had granted it.
func (e *Escalator) CancelRestart() {
	if n := len(e.restarts); n > 0 {
		e.restarts = e.restarts[:n-1]
	}
}

// ResetUnresponsive restarts the run of consecutive unresponsive reconciles:
// the caller saw that the process that timed out is not the one it observes now.
func (e *Escalator) ResetUnresponsive() { e.unresponsiveN = 0 }

// StampRestart replaces the time of the most recent granted restart with the
// time at which the restart is actually invoked.
func (e *Escalator) StampRestart(t time.Time) {
	if n := len(e.restarts); n > 0 {
		e.restarts[n-1] = t
	}
}

// DisableRestarts turns every restart into a "budget-unreadable" alert, for a
// daemon that could not read its persisted restart history.
func (e *Escalator) DisableRestarts() { e.noRestarts = true }
