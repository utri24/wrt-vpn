package controller

import (
	"fmt"
	"testing"
	"time"
)

// An Xray restart voids the escalation deadline of an acknowledged ctl step
// (#35, review round 4). All assertions rest on recorded timestamps: the fake
// Xray's override log (time and generation of every write) and the fake
// restarter's start times.

var xrayGenSeq int

// restartXray wipes the fake Xray's overrides and tells the host its
// generation changed.
func (e *env) restartXray() {
	xrayGenSeq++
	e.xr.restart()
	e.host.SetXrayGen(fmt.Sprintf("100:%d", 900+xrayGenSeq), nil)
}

// ctlRewriteAck is the fake time of the last acknowledged priority-ctl write
// in the current Xray generation (zero time when none yet).
func (e *env) ctlRewriteAck() time.Time {
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	var at time.Time
	for _, c := range e.xr.ovs {
		if c.bal == "priority-ctl" && c.ok && c.gen == e.xr.gen {
			at = c.at
		}
	}
	return at
}

func (e *env) setFailTag(key string, on bool) {
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	if on {
		if e.xr.failTags == nil {
			e.xr.failTags = map[string]bool{}
		}
		e.xr.failTags[key] = true
	} else {
		delete(e.xr.failTags, key)
	}
}

// b and c: Xray restarts 8 s before the escalation is due (the loop notices a generation change at the next 5 s reconcile); the rewrite is
// acknowledged at once (b) or 20 s late (c). The restart of xray-ts is due
// ctl_restart_after after the REWRITE's ack, never at the old deadline.
func TestCtlXrayRestartRearmsEscalation(t *testing.T) {
	for _, late := range []time.Duration{0, 20 * time.Second} {
		t.Run(fmt.Sprint("late=", late), func(t *testing.T) {
			e, rs, _ := restartEnv(t, opts{})
			ack := lostRotated(e)
			ra := e.l.cfg.Intervals.CtlRestartAfter.D()
			e.advanceTo(ack.Add(ra - 8*time.Second))
			if late > 0 {
				e.setFailTag("priority-ctl:utri-ssh", true)
			}
			e.restartXray()
			e.advanceTo(e.clk.Now().Add(late))
			e.setFailTag("priority-ctl:utri-ssh", false)
			e.advanceTo(ack.Add(ra + late + ra + 20*time.Second))
			rw := e.ctlRewriteAck()
			if rw.IsZero() || !rw.After(ack) {
				t.Fatalf("ctl override never rewritten after the Xray restart (rewrite=%v ack=%v)", rw, ack)
			}
			ats := rs.times()
			if len(ats) != 1 {
				t.Fatalf("restarts=%v, want exactly one", ats)
			}
			if ats[0].Before(rw.Add(ra)) {
				e.xr.mu.Lock()
				ovs := append(e.xr.ovs[:0:0], e.xr.ovs...)
				e.xr.mu.Unlock()
				t.Fatalf("restart at %v, %v before rewrite ack + ctl_restart_after (%v); first ack %v\nctl events: %+v\noverride writes: %+v", ats[0], rw.Add(ra).Sub(ats[0]), rw.Add(ra), ack, e.events("ctl"), ovs)
			}
			e.checkInvariants(rs)
		})
	}
}

// A rewrite that is never acknowledged: the step counts as failed after
// ctl_restart_after + ctl_dwell and the rotation moves on; no xray-ts restart
// runs against an unacknowledged override.
func TestCtlUnackedRewriteAdvances(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	dwell := e.l.cfg.Intervals.CtlDwell.D()
	e.advanceTo(ack.Add(20 * time.Second))
	e.setFailTag("priority-ctl:utri-ssh", true)
	xc := e.clk.Now()
	e.restartXray()
	e.advanceTo(xc.Add(ra + dwell + 3*ReconcileEvery + 10*time.Second))
	if n := len(rs.times()); n != 0 {
		t.Fatalf("xray-ts restarted %d times although the step's override was never acknowledged", n)
	}
	found := false
	e.xr.mu.Lock()
	for _, c := range e.xr.ovs {
		if c.bal == "priority-ctl" && c.ok && c.tag == "direct" && c.gen == e.xr.gen {
			found = true
			if c.at.Before(xc.Add(ra + dwell)) {
				t.Errorf("advanced at %v, before the bound %v", c.at, xc.Add(ra+dwell))
			}
		}
	}
	ovs := e.xr.ovs
	e.xr.mu.Unlock()
	if !found {
		t.Fatalf("rotation hung on an unacknowledged rewrite: ovs=%+v", ovs)
	}
	e.checkInvariants(rs)
}

// A restart that completed before the rewrite's ack does not satisfy the
// re-armed step: the escalation still checks and restarts.
func TestCtlRestartBeforeRewriteDoesNotSatisfy(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	e.advanceTo(ack.Add(15 * time.Second))
	e.setFailTag("priority-ctl:utri-ssh", true)
	e.restartXray()
	e.advance(5 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G") // restart completes before the rewrite is acked
	e.advance(10 * time.Second)
	e.setFailTag("priority-ctl:utri-ssh", false)
	e.advanceTo(e.clk.Now().Add(ra + 20*time.Second))
	rw := e.ctlRewriteAck()
	if rw.IsZero() || len(rs.completions()) == 0 || !rs.completions()[0].Before(rw) {
		t.Fatalf("setup: wan restart %v rewrite %v", rs.completions(), rw)
	}
	if e.ctlEvents("restart-satisfied") != 0 {
		t.Fatalf("a restart before the rewrite ack satisfied the step: %v", e.events("ctl"))
	}
	if e.restartEvents("escalation check=disconnected") != 1 {
		t.Fatalf("no escalation restart for the re-armed step: %v", e.events("ctl"))
	}
	if at := rs.times()[1]; at.Before(rw.Add(ra)) {
		t.Fatalf("escalation at %v, before rewrite ack + ctl_restart_after %v", at, rw.Add(ra))
	}
	e.checkInvariants(rs)
}
