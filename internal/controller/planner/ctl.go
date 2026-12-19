package planner

import (
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
)

// Ctl defaults where the plan is silent.
const (
	// DefaultCtlDwell is how long a rotation step holds after the xray-ts
	// escalation restart (G4: reconnect took 2 to 13 s) before the next step.
	DefaultCtlDwell = 30 * time.Second
	// DefaultCtlRestartAfter is how long control may stay down after an
	// acknowledged override before xray-ts is restarted once (tailscaled's
	// map-poll timeout is about 150 s, plus margin).
	DefaultCtlRestartAfter = 180 * time.Second
	// CtlLostAfter is how long control must be lost before rotating (ADR 6).
	CtlLostAfter = 60 * time.Second
	// CtlPauseMin and CtlPauseMax bound the doubling pause between passes.
	CtlPauseMin = 60 * time.Second
	CtlPauseMax = 10 * time.Minute
)

// CtlState is the priority-ctl machine state.
type CtlState uint8

// Ctl states.
const (
	CtlOK CtlState = iota
	CtlLost
	CtlRotating
)

// CtlAdopted tells the owner that the machine started on an override that is
// already installed and working: it keeps it and writes nothing.
type CtlAdopted struct{ Tag string }

// CtlCancelled tells the owner that control connected while the step was
// issued and unanswered (waiting for utri, or for the write): the step is
// dropped.
type CtlCancelled struct {
	Step int
	Tag  string
}

func (CtlAdopted) isAction()   {}
func (CtlCancelled) isAction() {}

// CtlInput is the only input of the machine: tailscaled's control-plane
// health. Since is when the current Connected value began.
type CtlInput struct {
	Connected bool
	Since     time.Time
}

// LastGood is the persisted last working control path.
type LastGood struct {
	Tag string
	At  time.Time
}

// PickLastGood returns the record with the newest timestamp (tmpfs vs flash).
func PickLastGood(a, b LastGood) LastGood {
	if b.At.After(a.At) {
		return b
	}
	return a
}

// CtlInstalled is the last acknowledged override: the path Xray actually
// routes coordination through. Tag is empty until the first acknowledgement.
type CtlInstalled struct {
	Step    int
	Tag     string
	AckedAt time.Time
}

// CtlPending is a step whose override was issued and not yet answered.
type CtlPending struct {
	Step int
	Tag  string
}

// CtlMachine rotates priority-ctl through ctl_rotation. It reads no clock and
// does no I/O; the owner feeds it Tick, Acked and Refused.
//
// Two slots hold the override state: Installed (acknowledged) and Pending
// (issued, unanswered). A refusal clears Pending and never touches Installed,
// so the utri lease and the last-good attribution always follow what Xray
// really runs.
type CtlMachine struct {
	rotation []string
	utri     map[string]bool
	dwell    time.Duration
	restart  time.Duration

	State     CtlState
	Step      int // rotation index of the current step
	Installed CtlInstalled
	Pending   *CtlPending
	// DwellUntil is zero until the current step is acknowledged. The CtlRestart
	// request sets it to now+dwell at once (live by construction); RestartRan
	// only extends it.
	DwellUntil time.Time
	RestartAt  time.Time // escalation restart due; zero once done or not armed
	// RewriteBy bounds an Xray restart that voided the acknowledged step: the
	// rewrite must be acknowledged by then (ctl_restart_after + ctl_dwell
	// after the restart) or the step counts as failed. Zero when not waiting.
	RewriteBy  time.Time
	Tried      int
	Pausing    bool
	PauseUntil time.Time
	NextPause  time.Duration
	LastGood   LastGood
	// MustWrite is set by Start when Xray holds no override that is a rotation
	// entry (a restart wipes it; the balancer is then random): the first step
	// is a mandatory write and a connected control does not cancel it. Cleared
	// by the first acknowledgement.
	MustWrite bool
}

// NewCtl validates the rotation (no Tailnet tags) and builds the machine.
func NewCtl(cfg *config.Config, dwell, restartAfter time.Duration) (*CtlMachine, error) {
	if dwell <= 0 {
		dwell = DefaultCtlDwell
	}
	if restartAfter <= 0 {
		restartAfter = DefaultCtlRestartAfter
	}
	m := &CtlMachine{rotation: append([]string(nil), cfg.CtlRotation...), utri: map[string]bool{}, dwell: dwell, restart: restartAfter, NextPause: CtlPauseMin}
	if len(m.rotation) == 0 {
		return nil, fmt.Errorf("ctl_rotation: empty")
	}
	for _, p := range cfg.Paths {
		if strings.HasPrefix(p.Gate, config.GateUtriPrefix) {
			m.utri[p.Tag] = true
		}
	}
	for _, t := range m.rotation {
		if cfg.IsTailnet(t) {
			return nil, fmt.Errorf("ctl_rotation: tailnet path %q cannot carry coordination", t)
		}
	}
	return m, nil
}

// Tag returns the rotation tag of the current step.
func (m *CtlMachine) Tag() string { return m.rotation[m.Step] }

func (m *CtlMachine) apply(step int, out []Action) []Action {
	m.Step, m.DwellUntil, m.RestartAt, m.RewriteBy = step, time.Time{}, time.Time{}, time.Time{}
	tag := m.rotation[step]
	m.Pending = &CtlPending{Step: step, Tag: tag}
	return append(out, CtlOverride{Tag: tag, Step: step})
}

// WantsUtri reports whether coordination needs the utri-socks session: the
// installed override uses it, or the pending step is about to.
func (m *CtlMachine) WantsUtri() bool {
	return m.utri[m.Installed.Tag] || (m.Pending != nil && m.utri[m.Pending.Tag])
}

// Adopt records an override found installed at startup (before Start): its
// path keeps the lease until a replacement is acknowledged. Tags outside the
// rotation are ignored.
func (m *CtlMachine) Adopt(tag string) {
	for i, t := range m.rotation {
		if t == tag {
			m.Installed = CtlInstalled{Step: i, Tag: tag}
		}
	}
}

// applied reports that the current step is acknowledged and settled.
func (m *CtlMachine) applied() bool { return m.Pending == nil && !m.DwellUntil.IsZero() }

// InRotation reports whether tag is a ctl_rotation entry.
func (m *CtlMachine) InRotation(tag string) bool {
	for _, t := range m.rotation {
		if t == tag {
			return true
		}
	}
	return false
}

// StateName is the machine state for telemetry: ok, lost, rotating or pausing.
func (m *CtlMachine) StateName() string {
	switch {
	case m.State == CtlRotating && m.Pausing:
		return "pausing"
	case m.State == CtlRotating:
		return "rotating"
	case m.State == CtlLost:
		return "lost"
	}
	return "ok"
}

// Start begins the machine. installed is the override Xray really holds ("" if
// none: after a restart the balancer is random over its principle, which is
// not a working choice). When control is already connected and installed
// is a rotation entry, the machine
// adopts it as the working path: state ok, no write, CtlAdopted. Otherwise it
// applies last-good when that is a valid rotation entry, else the first entry;
// the step counts as the first of a pass until control is seen connected.
func (m *CtlMachine) Start(lastGood LastGood, installed string, connected bool) []Action {
	step, adopted := 0, -1
	for i, t := range m.rotation {
		if t == lastGood.Tag {
			step, m.LastGood = i, lastGood
		}
		if t == installed {
			adopted = i
		}
	}
	if connected && adopted >= 0 {
		m.Adopt(installed)
		m.Step, m.State, m.Tried, m.Pausing = adopted, CtlOK, 0, false
		return []Action{CtlAdopted{Tag: installed}}
	}
	m.State, m.Tried = CtlRotating, 1
	m.MustWrite = adopted < 0
	return m.apply(step, nil)
}

// Acked reports that the override of step was acknowledged. The step waits
// for tailscaled to reconnect by itself; if control is still down at
// RestartAt the machine escalates with one xray-ts restart, then dwells.
func (m *CtlMachine) Acked(step int, now time.Time) []Action {
	if m.Pending == nil || step != m.Pending.Step {
		return nil
	}
	m.Installed = CtlInstalled{Step: step, Tag: m.Pending.Tag, AckedAt: now}
	m.Pending, m.MustWrite = nil, false
	m.RestartAt = now.Add(m.restart)
	m.DwellUntil = m.RestartAt.Add(m.dwell) // upper bound; reset at the restart
	return []Action{ScheduleAt{At: m.RestartAt, What: "ctl-restart"}}
}

// Refused reports that the step's override was refused or failed: the step is
// skipped at once. The installed override is untouched.
func (m *CtlMachine) Refused(step int, now time.Time) []Action {
	if m.Pending == nil || step != m.Pending.Step || m.State != CtlRotating {
		return nil
	}
	m.Pending = nil
	return m.advance(now, nil)
}

func (m *CtlMachine) advance(now time.Time, out []Action) []Action {
	m.RewriteBy = time.Time{}
	n := len(m.rotation)
	if m.Tried >= n {
		m.Pausing, m.PauseUntil = true, now.Add(m.NextPause)
		out = append(out,
			Alert{Kind: "ctl-exhausted", Detail: fmt.Sprintf("all %d ctl_rotation steps failed; retrying in %s", n, m.NextPause)},
			ScheduleAt{At: m.PauseUntil, What: "ctl-pause"})
		if m.NextPause *= 2; m.NextPause > CtlPauseMax {
			m.NextPause = CtlPauseMax
		}
		return out
	}
	m.Tried++
	return m.apply((m.Step+1)%n, out)
}

// Tick evaluates control health and the dwell/pause timers.
func (m *CtlMachine) Tick(in CtlInput, now time.Time) []Action {
	switch m.State {
	case CtlOK:
		if !in.Connected {
			m.State = CtlLost
		}
	case CtlLost:
		switch {
		case in.Connected:
			m.State = CtlOK
		case now.Sub(in.Since) > CtlLostAfter:
			m.State, m.Tried, m.Pausing = CtlRotating, 0, false
			return m.advance(now, nil)
		}
	case CtlRotating:
		return m.tickRotating(in, now)
	}
	return nil
}

func (m *CtlMachine) tickRotating(in CtlInput, now time.Time) []Action {
	if in.Connected {
		var out []Action
		if m.MustWrite && m.Pending != nil {
			return nil // no override exists yet: the first step must be written
		}
		// Control recovered while a step was issued and unanswered: cancel it.
		// The installed override stays; a late Acked/Refused of the step is
		// ignored because Pending is nil.
		if p := m.Pending; p != nil {
			out = append(out, CtlCancelled{Step: p.Step, Tag: p.Tag})
		}
		m.Pending, m.RewriteBy = nil, time.Time{}
		// Last-good advances only on a connected observation after the apply.
		if tag := m.Installed.Tag; tag != "" && !m.Installed.AckedAt.IsZero() && in.Since.After(m.Installed.AckedAt) {
			if m.LastGood.Tag != tag {
				out = append(out, PersistLastGood{tag, now})
			}
			m.LastGood = LastGood{tag, now}
		}
		m.State, m.Tried, m.Pausing, m.NextPause = CtlOK, 0, false, CtlPauseMin
		return out
	}
	switch {
	case m.Pausing:
		if !now.Before(m.PauseUntil) {
			m.Pausing, m.Tried = false, 0
			return m.advance(now, nil)
		}
	case !m.RewriteBy.IsZero() && m.Pending == nil && !now.Before(m.RewriteBy):
		// The rewrite after an Xray restart was never acknowledged: the step
		// counts as failed.
		return m.advance(now, nil)
	case m.applied() && !m.RestartAt.IsZero() && !now.Before(m.RestartAt):
		// Still not connected after tailscaled's own reconnect window: one
		// restart for this step, then the dwell.
		step, tag := m.Step, m.Installed.Tag
		m.RestartAt, m.DwellUntil = time.Time{}, now.Add(m.dwell)
		return []Action{CtlRestart{Tag: tag, Step: step}, ScheduleAt{At: m.DwellUntil, What: "ctl-dwell"}}
	case m.applied() && !now.Before(m.DwellUntil):
		return m.advance(now, nil)
	}
	return nil
}

// RestartRan reports that the xray-ts restart of step finished at doneAt (or
// that an earlier restart satisfied it): the recovery dwell runs from the
// completion, so a slow restart keeps its full dwell. It only extends
// DwellUntil, never shortens it, and ignores a stale step.
func (m *CtlMachine) RestartRan(step int, doneAt time.Time) []Action {
	if m.State != CtlRotating || step != m.Step || !m.RestartAt.IsZero() || m.DwellUntil.IsZero() {
		return nil
	}
	if d := doneAt.Add(m.dwell); d.After(m.DwellUntil) {
		m.DwellUntil = d
		return []Action{ScheduleAt{At: d, What: "ctl-dwell"}}
	}
	return nil
}

// XrayChanged reports an Xray generation change: the override is gone, so the
// installed step is not acknowledged in the new generation until it is
// rewritten (Rewritten). Until then no connection is credited to it, and the
// escalation deadline and dwell of the step (which counted the old Xray) are
// void: Rewritten arms them again. A rewrite that is never acknowledged ends
// the step ctl_restart_after + ctl_dwell after the restart.
func (m *CtlMachine) XrayChanged(now time.Time) {
	m.Installed.AckedAt = time.Time{}
	if m.State == CtlRotating && m.applied() {
		m.RestartAt, m.DwellUntil = time.Time{}, time.Time{}
		m.RewriteBy = now.Add(m.restart + m.dwell)
	}
}

// Rewritten reports that the installed override was written again after an
// Xray restart. It re-arms the escalation exactly as the first ack did.
func (m *CtlMachine) Rewritten(tag string, now time.Time) {
	if tag == "" || m.Installed.Tag != tag || !m.Installed.AckedAt.IsZero() {
		return
	}
	m.Installed.AckedAt = now
	if !m.RewriteBy.IsZero() && m.Pending == nil {
		m.RewriteBy = time.Time{}
		m.RestartAt = now.Add(m.restart)
		m.DwellUntil = m.RestartAt.Add(m.dwell)
	}
}

// NextWake returns the next time Tick must run, if any.
func (m *CtlMachine) NextWake() (time.Time, bool) {
	if m.State != CtlRotating {
		return time.Time{}, false
	}
	if m.Pausing {
		return m.PauseUntil, true
	}
	if !m.RewriteBy.IsZero() && m.Pending == nil {
		return m.RewriteBy, true
	}
	if m.applied() && !m.RestartAt.IsZero() {
		return m.RestartAt, true
	}
	return m.DwellUntil, m.applied()
}
