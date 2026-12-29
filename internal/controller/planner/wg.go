package planner

import (
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// The wg path: when and how to open a new tunnel flow (WGPolicy), and what a
// rejected or repairing path does to the view.

// WGReason says why a new tunnel flow is wanted. The lower value is the one
// reported when several are pending.
type WGReason uint8

// Reasons. The changes reset the back-off; probe-failure and stale-handshake
// are confirmed by one data probe before anything is opened.
const (
	WGAddressChange WGReason = iota
	WGWANChange
	WGBroken
	WGStart
	WGProbeFailure
	WGStaleHandshake
	numWGReasons
)

var wgReasonNames = [numWGReasons]string{"address-change", "wan-change", "broken", "start", "probe-failure", "stale-handshake"}

func (r WGReason) String() string {
	if r < numWGReasons {
		return wgReasonNames[r]
	}
	return "invalid"
}

// Change reports a reason that is an outside event, not a failure.
func (r WGReason) Change() bool { return r == WGAddressChange || r == WGWANChange }

// NeedsProbe reports a reason that a passing data probe dismisses.
func (r WGReason) NeedsProbe() bool { return r == WGProbeFailure || r == WGStaleHandshake }

// Timing of the tunnel.
const (
	// WGQuietReset: the back-off starts over after this long without a failure.
	WGQuietReset = 10 * time.Minute
	// WGChangeResetGap: changes reset the back-off at most this often.
	WGChangeResetGap = 30 * time.Second
	// WGHold delays the next try after a failed WAN check (no attempt counted).
	WGHold = 30 * time.Second
	// WGStaleAfter is the handshake age that asks for a data probe.
	WGStaleAfter = 200 * time.Second
	// WGAdoptBelow: a complete tunnel with a younger handshake is taken over.
	WGAdoptBelow = 180 * time.Second
	// WGGrace is how long a repair of the selected path may delay its
	// confirmation.
	WGGrace = 15 * time.Second
)

// wgDelays are the pauses after the n-th open since the back-off started.
var wgDelays = [...]time.Duration{0, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

// WGPolicy decides when the next open may start and by which method. It is
// pure state: the owner feeds it reasons, times and outcomes. The zero value is
// ready and opens directly.
type WGPolicy struct {
	// Carrier: a carrier is configured, so carried is a method.
	Carrier bool
	// flow made the live flow (an adopted one counts as direct), used the last
	// open, next is wanted. next changes only on evidence about a method.
	flow, used, next wgtun.Method

	pending   uint8 // bit per WGReason
	level     int   // opens since the back-off started, capped
	last      time.Time
	lastFail  time.Time
	lastReset time.Time
	hold      time.Time // no try before: the WAN check failed
	floor     time.Time // no try before: a command is not installed
}

func (p *WGPolicy) has(r WGReason) bool { return p.pending&(1<<r) != 0 }

func (p *WGPolicy) failing() bool {
	for r := WGReason(0); r < numWGReasons; r++ {
		if p.has(r) && !r.Change() {
			return true
		}
	}
	return false
}

// settle accounts for the time without a failure.
func (p *WGPolicy) settle(now time.Time) {
	switch {
	case p.failing():
		p.lastFail = now
	case p.level > 0 && now.Sub(p.lastFail) >= WGQuietReset:
		p.level = 0
	}
}

// Raise records a reason. It is consumed by the next open; raising a pending
// reason again changes nothing.
func (p *WGPolicy) Raise(r WGReason, now time.Time) {
	p.settle(now)
	if p.has(r) {
		return
	}
	p.pending |= 1 << r
	if !r.Change() {
		p.lastFail = now
		return
	}
	if p.lastReset.IsZero() || now.Sub(p.lastReset) >= WGChangeResetGap {
		p.level, p.lastReset, p.hold = 0, now, time.Time{}
	}
}

// NotBefore is the earliest time of the next try.
func (p *WGPolicy) NotBefore() time.Time {
	var at time.Time
	if d := wgDelays[p.level]; d > 0 {
		at = p.last.Add(d)
	}
	for _, t := range []time.Time{p.hold, p.floor} {
		if t.After(at) {
			at = t
		}
	}
	return at
}

// Due returns the reason to act on now. Without a probe (probeReady false)
// the reasons that need one wait.
func (p *WGPolicy) Due(now time.Time, probeReady bool) (WGReason, bool) {
	p.settle(now)
	if now.Before(p.NotBefore()) {
		return 0, false
	}
	for r := WGReason(0); r < numWGReasons; r++ {
		if p.has(r) && (probeReady || !r.NeedsProbe()) {
			return r, true
		}
	}
	return 0, false
}

// Started counts an open and consumes every pending reason.
func (p *WGPolicy) Started(now time.Time) {
	p.settle(now)
	// An open of any reason starts the ten quiet minutes anew.
	p.pending, p.last, p.lastFail = 0, now, now
	p.used = p.Method()
	p.level = min(p.level+1, len(wgDelays)-1)
}

// Finished records the outcome of the open. A success also drops the failure
// evidence that arrived meanwhile: it was about the old flow. noTool: a
// command is not installed, so no try before the back-off cap.
func (p *WGPolicy) Finished(now time.Time, ok, noTool bool) {
	p.last = now
	if ok {
		p.flow = p.used
		p.dropProbeReasons()
	} else {
		p.lastFail = now
	}
	if noTool {
		p.floor = now.Add(wgDelays[len(wgDelays)-1])
	}
}

// Method is the method of the next open.
func (p *WGPolicy) Method() wgtun.Method {
	if !p.Carrier {
		return wgtun.Direct
	}
	return p.next
}

// Flow is the method that made the live flow.
func (p *WGPolicy) Flow() wgtun.Method { return p.flow }

// Confirmed records that a data probe confirmed a failure of the live flow:
// the next open uses the other method.
func (p *WGPolicy) Confirmed() {
	p.next = wgtun.Carried
	if p.flow == wgtun.Carried {
		p.next = wgtun.Direct
	}
}

// CarryFailed records that a carried open got no handshake or could not move
// the flow to the hub.
func (p *WGPolicy) CarryFailed() { p.next = wgtun.Direct }

// Returned records that the live flow went back to the carrier.
func (p *WGPolicy) Returned() {
	if p.flow == wgtun.Carried {
		p.next = wgtun.Direct
	}
}

// ToolsPresent forgets a missing command.
func (p *WGPolicy) ToolsPresent() { p.floor = time.Time{} }

// Hold delays the next try; it is not an attempt.
func (p *WGPolicy) Hold(now time.Time) { p.hold = now.Add(WGHold) }

// ProbePassed dismisses the reasons a data probe disproves.
func (p *WGPolicy) ProbePassed(now time.Time) {
	p.dropProbeReasons()
	p.lastFail = now
}

func (p *WGPolicy) dropProbeReasons() { p.pending &^= 1<<WGProbeFailure | 1<<WGStaleHandshake }

// Level is the number of opens counted by the back-off now.
func (p *WGPolicy) Level() int { return p.level }

// Repair is the grace of the selected path while its tunnel is being checked
// or reopened: until then its own round does not see it as rejected.
type Repair struct {
	Tag   string
	Until time.Time
}

func (v *View) held(tag string, now time.Time) bool {
	return v.Repair != nil && v.Repair.Tag == tag && now.Before(v.Repair.Until)
}

// unprobeable: a probe of a rejected wg path would not test the tunnel.
func (v *View) unprobeable(tag string) bool {
	_, bad := v.KernelRejected[tag]
	return bad && v.isWG(tag)
}

func (v *View) isWG(tag string) bool {
	for _, p := range v.Cfg.Paths {
		if p.Tag == tag {
			return p.Gate == config.GateWG
		}
	}
	return false
}

// RejectKernel applies the transition of tag into KernelRejected: an open
// confirmation of it completes as down (unless its repair still holds) and its
// burst is dropped.
func (v *View) RejectKernel(tag string, now time.Time) {
	for _, ns := range []*NetView{&v.TCP, &v.UDP} {
		ns.dropBurst(tag)
		if r := ns.Round; r != nil && r.Kind == RoundFailover && r.Active == tag && !r.ConfirmDone && !v.held(tag, now) {
			r.ConfirmDone, r.ConfirmCls = true, health.ClassPath
		}
	}
}

// ResetFlow records that tag has a new flow: what was learned about the old
// one is dropped and the next probe of the path is due at once (a recovery
// probe within EarlyRecoveryMinGap of the last early one waits for its end).
func (v *View) ResetFlow(tag string, now time.Time) {
	for _, ns := range []*NetView{&v.TCP, &v.UDP} {
		p := ns.path(tag)
		if p == nil {
			continue
		}
		p.ResetBackoff("tunnel-reopened")
		p.ResetEvidence()
		ns.dropBurst(tag)
		if r := ns.Round; r != nil {
			delete(r.Results, tag)
			if r.Kind == RoundFailover && r.Active == tag {
				r.ConfirmDone, r.ConfirmAt = false, now
			}
			if r.Kind == RoundUDPTimeout && r.Active == tag {
				ns.Round = nil // its timeouts were about the old flow
			}
		}
		if ns.Selected == tag {
			ns.NextActive, ns.DownSince, ns.LocalFast, ns.UDPTimeouts = now, time.Time{}, false, 0
			continue
		}
		fo := v.inFailOpen(ns)
		if !fo && v.rank(ns, tag) >= v.rank(ns, ns.Selected) {
			continue
		}
		at := now
		if end := ns.LastEarlyRecovery.Add(EarlyRecoveryMinGap); !ns.LastEarlyRecovery.IsZero() && end.After(now) {
			at = end
		}
		switch {
		case fo && at.Before(ns.NextFailOpenRound):
			ns.LastEarlyRecovery, ns.NextFailOpenRound = at, at
		case !fo && ns.recoverBy(at):
			ns.LastEarlyRecovery = at
		}
	}
}

// recoverBy asks for a recovery tick at the given time, or right after the one
// that is running then. It reports false when an earlier request is pending.
func (ns *NetView) recoverBy(at time.Time) bool {
	if !ns.recoverAt.IsZero() && !at.Before(ns.recoverAt) {
		return false
	}
	ns.recoverAt = at
	return true
}

// recoveryDue is when the next recovery tick may start.
func (ns *NetView) recoveryDue() time.Time {
	if !ns.recoverAt.IsZero() && ns.recoverAt.Before(ns.NextRecovery) {
		return ns.recoverAt
	}
	return ns.NextRecovery
}

// recoveryDone schedules the next regular recovery tick after the last probe
// of one.
func (v *View) recoveryDone(ns *NetView, at time.Time) {
	ns.NextRecovery = at.Add(v.recoveryInterval(ns))
}

// Retire releases the in-flight probe of tag on net without a result.
func (v *View) Retire(net, tag string, now time.Time) {
	ns := v.net(net)
	in, ok := ns.Inflight[tag]
	if !ok {
		return
	}
	delete(ns.Inflight, tag)
	if in.Reason == ReasonRecovery && ns.RecoveryOpen > 0 {
		if ns.RecoveryOpen--; ns.RecoveryOpen == 0 {
			v.recoveryDone(ns, now)
		}
	}
}
