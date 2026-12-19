package controller

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Deterministic scenarios for review round 4 (chosen over a randomized
// test). Each asserts zero UDP/TCP invariant violations (newLoop's cleanup and
// checkInvariants) plus its own expectation, on recorded timestamps.
//
// a) UDP recovery write fails while TCP recovery would succeed:
//    TestLeaveFailOpen_UDPWriteFailureHoldsTCPDirect (leave_failopen_test.go).
// b) Xray restart just before a control escalation is due, and
// c) an invalidated ctl ack followed by a late rewrite ack:
//    TestCtlXrayRestartRearmsEscalation, TestCtlUnackedRewriteAdvances
//    (ctl_xrayrestart_test.go).

// d) A WAN change arrives while a slow restart is running, and a restart
// fails: the flag survives the failure and every attempt starts at least
// reconnect_min_gap after the previous attempt COMPLETED.
func TestScenarioD_WANChangeDuringSlowAndFailedRestart(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	rs.mu.Lock()
	rs.delay = 8 * time.Second
	rs.failN = 1 // the first attempt fails after its 8 s
	rs.during = func() { sig.set("addr=C route=wan/G") }
	rs.mu.Unlock()
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G")
	e.advance(3 * time.Minute)
	ats, dones := rs.times(), rs.completions()
	if len(ats) < 2 {
		t.Fatalf("restarts=%v: the failed attempt was not retried", ats)
	}
	rs.mu.Lock()
	failed := append([]bool(nil), rs.failed...)
	rs.mu.Unlock()
	if !failed[0] || failed[1] {
		t.Fatalf("failed=%v, want the first attempt failed and the retry ok", failed)
	}
	if d := dones[0].Sub(ats[0]); d != 8*time.Second {
		t.Fatalf("first attempt took %v, want 8 s", d)
	}
	gap := e.l.cfg.Intervals.ReconnectMinGap.D()
	if d := ats[1].Sub(dones[0]); d < gap {
		t.Fatalf("retry started %v after the failed attempt completed, want >= %v", d, gap)
	}
	if e.l.restartPol.WANPending() {
		t.Fatal("WAN flag still set after a successful restart")
	}
	// The restarts stop once the flag is satisfied.
	n := len(rs.times())
	e.advance(3 * time.Minute)
	if len(rs.times()) != n {
		t.Fatalf("restart without a change: %v", rs.times())
	}
	e.checkInvariants(rs)
}

// e) Sustained control loss while the Xray API refuses two ctl writes: the
// rotation moves on after each refusal, the first acknowledged write lands
// within a bound, and xray-ts is never restarted against an unacknowledged
// override (the first restart is ctl_restart_after after an acknowledged ctl
// write).
func TestScenarioE_ControlLossWithPartialXrayAPIFailures(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	e.xr.mu.Lock()
	e.xr.failOv = 2
	e.xr.mu.Unlock()
	e.ts.setCtlDown(true)
	lostAt := e.clk.Now()
	e.advance(5 * time.Minute)
	e.xr.mu.Lock()
	var failed int
	for _, c := range e.xr.ovs {
		if c.bal == "priority-ctl" && !c.ok {
			failed++
		}
	}
	e.xr.mu.Unlock()
	if failed != 2 {
		t.Fatalf("ctl write failures=%d, want the 2 injected", failed)
	}
	// The acknowledgement of a step is the sync's read-back (an already installed
	// tag needs no RPC): the first "applied=true" event.
	var okAt []time.Time
	for _, ev := range e.events(state.KindCtl) {
		if strings.Contains(ev.Reason, "applied=true") {
			okAt = append(okAt, ev.At)
			// Ground truth: an applied step is backed by the fake Xray, whether a
			// write of this run put the tag there or it was already installed.
			real := ""
			e.xr.mu.Lock()
			for _, h := range e.xr.hist["priority-ctl"] {
				if !h.at.After(ev.At) {
					real = h.tag
				}
			}
			e.xr.mu.Unlock()
			if real != ev.To {
				t.Fatalf("step applied at %v for %q but the fake's ctl override then was %q", ev.At, ev.To, real)
			}
		}
	}
	if len(okAt) == 0 {
		t.Fatal("rotation never produced an acknowledged ctl step")
	}
	// Control lost for 60 s, then one step per refusal at once: the first
	// acknowledged step comes right after, well inside two reconciles.
	if lim := lostAt.Add(planner.CtlLostAfter + 3*ReconcileEvery + 5*time.Second); okAt[0].After(lim) {
		t.Fatalf("first acknowledged step at %v, want by %v", okAt[0], lim)
	}
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	for i, at := range rs.times() {
		if at.Before(okAt[0].Add(ra)) {
			t.Fatalf("restart %d at %v before the first acknowledged step + ctl_restart_after (%v)", i, at, okAt[0].Add(ra))
		}
	}
	if len(rs.times()) == 0 {
		t.Fatalf("no escalation restart in 5 min of lost control: events=%v", e.events(state.KindCtl))
	}
	e.checkInvariants(rs)
}
