package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// xray-ts restarts. Two triggers: wan-change (WAN device addresses or the
// main-table default route changed) and the ctl escalation (control stayed
// lost for ctl_restart_after). Lab result (#48): `tailscale debug
// break-tcp-conns` does not bring control back, an xray-ts restart does.
//
// A restart costs 2 to 8 s of DERP-relayed tailnet traffic (xray-ts holds
// tailscaled's DERP legs), so none is made without a reason. After an uplink
// change the control and DERP legs die silently: without a restart recovery
// took about 6.5 min, with one 10 s.
//
// With wan_restart=false (mwan3 routers) the WAN trigger is off: the
// /etc/mwan3.user hook owns WAN-triggered restarts. Only the escalation runs.
//
// A WAN change is rate limited by planner.RestartPolicy (reconnect_min_gap,
// completion to start). The escalation runs at once, never deferred by the
// gap. Any executed restart is an attempt of the policy.

// wanChangeTick samples the WAN fingerprint (device addresses plus main-table
// default route) and flags a restart when it changes. The first sample is a
// baseline.
func (l *Loop) wanChangeTick() {
	if l.d.WANSig == nil || !l.cfg.WANRestartEnabled() {
		return
	}
	sig := l.d.WANSig()
	if sig == "" {
		return
	}
	prev := l.wanSig
	l.wanSig = sig
	if prev != "" && prev != sig {
		l.restartPol.WANChanged()
	}
}

// restartTick runs a flagged WAN restart once the gap is over. Shadow never
// restarts.
func (l *Loop) restartTick(now time.Time) {
	if l.mode.Shadow || l.d.Restarter == nil {
		return
	}
	if l.cfg.WANRestartEnabled() && l.restartPol.DueWAN(now) {
		l.restartXrayTS("wan-change", "", 0, "")
	}
}

// restartXrayTS runs the init script once and records the attempt (success or
// not) in the policy. The clock is read after the blocking call. It returns
// the completion time and the outcome.
func (l *Loop) restartXrayTS(reason, check string, step int, tag string) (time.Time, bool) {
	ctx, cancel := context.WithTimeout(l.runCtx, RestartTimeout)
	err := l.d.Restarter.Restart(ctx, CtlService)
	cancel()
	done := l.clk.Now()
	l.restartPol.Attempted(done, err == nil)
	if err == nil {
		l.lastRestartOK, l.lastRestartWhy = done, reason
	}
	r := "reason=" + reason
	if check != "" {
		r += " check=" + check
	}
	ev := state.Event{Kind: state.KindCtl, Net: "ctl", To: tag, Reason: fmt.Sprintf("xray-ts-restart %s %s step=%d ok=%v", r, CtlService, step, err == nil)}
	if err != nil {
		ev.Detail = err.Error()
	}
	l.event(ev)
	return done, err == nil
}

// ctlEscalate handles the machine's CtlRestart (its dwell is already running).
// Shadow never restarts and never checks: the dwell alone settles the step.
//
//   - A restart of any reason that finished after the step's ack satisfies it.
//   - Otherwise one fresh tailscaled status (2 s) decides: connected skips the
//     restart (the observation also feeds the ctl state), anything else
//     restarts.
func (l *Loop) ctlEscalate(a planner.CtlRestart, now time.Time) {
	if l.mode.Shadow || l.d.Restarter == nil {
		return
	}
	if acked := l.ctl.Installed.AckedAt; !acked.IsZero() && l.lastRestartOK.After(acked) {
		l.event(state.Event{Kind: state.KindCtl, Net: "ctl", To: a.Tag,
			Reason: fmt.Sprintf("restart-satisfied by=%s step=%d", l.lastRestartWhy, a.Step)})
		l.exec(l.ctl.RestartRan(a.Step, l.lastRestartOK), now)
		return
	}
	check := "none"
	if l.d.TS != nil {
		before := l.clk.Now()
		c, cancel := context.WithTimeout(l.runCtx, TSRPCTimeout)
		ch, err := l.d.TS.ControlHealthNow(c)
		cancel()
		switch {
		case err == nil && ch.Connected:
			l.observeCtl(true, before, l.clk.Now())
			l.event(state.Event{Kind: state.KindCtl, Net: "ctl", To: a.Tag,
				Reason: fmt.Sprintf("restart-skipped ctl-connected step=%d", a.Step)})
			return
		case err == nil:
			check = "disconnected"
		case errors.Is(err, context.DeadlineExceeded):
			check = "timeout"
		default:
			check = "error"
		}
	}
	done, _ := l.restartXrayTS("escalation", check, a.Step, a.Tag)
	l.exec(l.ctl.RestartRan(a.Step, done), done)
}
