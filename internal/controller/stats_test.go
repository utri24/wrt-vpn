package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Statistics are their own job: applied while the generation is current,
// discarded when it changed before the result arrived.
func TestStatsJobAppliedOnlyForCurrentGeneration(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.kickStats(e.clk.Now())
	e.drain()
	if got := e.l.outUp["ts-nano"]; got != 7 || e.l.statsGen != e.l.gen.Xray {
		t.Fatalf("stats not applied: up=%v gen=%q", e.l.outUp, e.l.statsGen)
	}
	e.clk.Advance(StatsEvery)
	e.l.kickStats(e.clk.Now())
	if !e.l.statsInflight {
		t.Fatal("setup: no stats job in flight")
	}
	g := e.l.gen
	g.Xray = "100:77"
	e.l.setGen(g, "xray-generation-change", e.clk.Now()) // cancels the job's context
	e.drain()
	if e.l.statsInflight || e.l.outUp != nil || e.l.statsGen != "" {
		t.Fatalf("stale stats applied: inflight=%v up=%v gen=%q", e.l.statsInflight, e.l.outUp, e.l.statsGen)
	}
}

// An endpoint push cancels the sync between a ctl override and its read-back
// while Xray stays up: the step is not refused, the next sync confirms the tag
// and the machine hears applied=true exactly once.
func TestCtlStepInterruptedByEndpointPushIsNotRefused(t *testing.T) {
	e := directLoop(t, opts{})
	a := planner.CtlOverride{Tag: "proxy-welcome", Step: 1}
	reached, release := make(chan struct{}), make(chan struct{})
	e.xr.mu.Lock()
	e.xr.afterOv = func(b, tag string) {
		if b == "priority-ctl" && tag == a.Tag {
			close(reached)
			<-release
		}
	}
	e.xr.mu.Unlock()
	e.l.ctlWrite(a, e.clk.Now())
	<-reached // the override landed; its read-back has not run
	e.l.onRequest(Request{Op: OpEndpointChanged})
	close(release)
	e.drain()
	applied, refused := 0, 0
	for _, ev := range e.events(state.KindCtl) {
		if strings.HasPrefix(ev.Reason, "step=1 applied=true") {
			applied++
		}
		if strings.HasPrefix(ev.Reason, "step=1 applied=false") {
			refused++
		}
	}
	if applied != 1 || refused != 0 || e.xr.get("priority-ctl") != a.Tag {
		t.Fatalf("applied=%d refused=%d override=%q events=%v", applied, refused, e.xr.get("priority-ctl"), e.events(state.KindCtl))
	}
}

func TestCtlStepInterruptedWithUnreadableGenerationRemainsPending(t *testing.T) {
	e := directLoop(t, opts{})
	a := planner.CtlOverride{Tag: "proxy-welcome", Step: 1}
	reached, release := make(chan struct{}), make(chan struct{})
	e.xr.mu.Lock()
	e.xr.afterOv = func(b, tag string) {
		if b == "priority-ctl" && tag == a.Tag {
			close(reached)
			<-release
		}
	}
	e.xr.mu.Unlock()
	e.l.ctlWrite(a, e.clk.Now())
	<-reached // the override landed; its read-back has not run
	e.l.onRequest(Request{Op: OpEndpointChanged})
	e.host.SetXrayGen("", errors.New("no proc"))
	close(release)
	e.drain()
	applied, refused := 0, 0
	for _, ev := range e.events(state.KindCtl) {
		if strings.HasPrefix(ev.Reason, "step=1 applied=true") {
			applied++
		}
		if strings.HasPrefix(ev.Reason, "step=1 applied=false") {
			refused++
		}
	}
	if applied != 0 || refused != 0 || e.l.ctlStep == nil || e.xr.get("priority-ctl") != a.Tag {
		t.Fatalf("applied=%d refused=%d override=%q events=%v", applied, refused, e.xr.get("priority-ctl"), e.events(state.KindCtl))
	}
	e.host.SetXrayGen(e.l.gen.Xray, nil)
	e.sync()
	if e.l.ctlStep != nil {
		t.Fatal("step remained pending after read-back")
	}
	applied = 0
	for _, ev := range e.events(state.KindCtl) {
		if strings.HasPrefix(ev.Reason, "step=1 applied=true") {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("applied=%d after recovery", applied)
	}
}

// A2(b): Xray restarts right after a sync completed. The generation change is
// seen at the next reconcile: within one reconcile period the published actual
// no longer names the wiped tag, and no switch event follows the restart.
func TestRestartRightAfterSyncDropsStaleActual(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(10 * time.Second)
	if a := e.status().Selections.TCP.Actual; a == "" {
		t.Fatal("setup: no actual before the restart")
	}
	switches := len(e.events(state.KindSwitch)) + len(e.events(state.KindFailOpen))
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.failTags = map[string]bool{} // the new process cannot be written to: stays wiped
	for _, tag := range []string{"proxy-welcome", "ts-nano", "utri-ssh", "direct"} {
		e.xr.failTags["priority-tcp:"+tag] = true
	}
	e.xr.mu.Unlock()
	e.xr.restart()
	e.host.SetXrayGen("100:9", nil)
	e.advance(chaosReconcile + time.Second)
	for i := 0; i < 5; i++ {
		e.advance(time.Second)
		if a, real := e.status().Selections.TCP.Actual, e.xr.get("priority-tcp"); a != real {
			t.Fatalf("+%ds after one reconcile period: actual %q, real override %q", i, a, real)
		}
	}
	if n := len(e.events(state.KindSwitch)) + len(e.events(state.KindFailOpen)); n != switches {
		t.Fatalf("switch events after the restart: %d new", n-switches)
	}
}
