package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Codex round 2 (I4): a ctl write whose read-back fails, after a successful
// pre-write read of the old tag, must keep the Utri lease: the real override is
// utri-ssh although the only read of this sync said proxy-welcome.
func TestFacts_LeaseKeptWhenReadbackFailsAfterPreWriteRead(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.setXray("proxy-welcome", "proxy-welcome")
		e.xr.mu.Lock()
		e.xr.override["priority-ctl"] = "proxy-welcome"
		e.xr.mu.Unlock()
	}})
	e.advance(10 * time.Second)
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("setup: ctl override=%q", got)
	}
	e.failReadbackOf("priority-ctl", "utri-ssh")
	e.ts.setCtlDown(true)
	e.advance(90 * time.Second)
	if got := e.xr.get("priority-ctl"); got != "utri-ssh" {
		t.Fatalf("setup: ctl override=%q, want applied utri-ssh", got)
	}
	if e.utri.leaseCount() == 0 {
		t.Fatal("Xray routes ctl through utri-ssh with no Utri lease")
	}
}

// An adopted utri override holds its lease from the first sync: the first
// successful read of tcp and ctl puts the read tag into the possible set before
// the first syncLeases.
func TestPossible_AdoptedUtriHoldsLeaseFromFirstSync(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.setXray("utri-ssh", "utri-ssh")
		e.xr.mu.Lock()
		e.xr.override["priority-ctl"] = "utri-ssh"
		e.xr.mu.Unlock()
	}})
	for _, n := range []string{"tcp", "ctl"} {
		if !e.l.bals[n].mayBe("utri-ssh") {
			t.Fatalf("%s: possible=%v after the first sync", n, e.l.bals[n].possible)
		}
	}
	if e.utri.leaseCount() == 0 {
		t.Fatalf("adopted utri override: no lease (released %v)", e.utri.rels)
	}
	for _, r := range e.utri.rels {
		if !strings.HasPrefix(r, "probe:") { // a finished probe's lease is fine
			t.Fatalf("adopted utri override: released %v", e.utri.rels)
		}
	}
}

// A step is cancelled while its write is in the running sync and the result
// shows the tag confirmed: the lease is held, want is back, the next sync
// rewrites the old tag, the machine hears nothing about the cancelled step.
func TestPossible_CancelledCtlStepWithConfirmedResult(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.bals["ctl"].want = "proxy-welcome"
	e.sync()
	a := planner.CtlOverride{Tag: "utri-ssh", Step: 1}
	gate := make(chan struct{})
	e.xr.mu.Lock()
	e.xr.gate = gate
	e.xr.mu.Unlock()
	e.l.ctlWrite(a, e.clk.Now())
	e.xr.waitGated()
	if !e.l.ctlMayUseUtri() {
		t.Fatal("running sync carries the utri write but the set does not say so")
	}
	e.l.ctlStepCancelled(a.Step)
	if st := e.l.ctlStep; st != nil || e.l.bals["ctl"].want != "proxy-welcome" {
		t.Fatalf("cancel: step=%+v want=%q", st, e.l.bals["ctl"].want)
	}
	close(gate)
	e.xr.mu.Lock()
	e.xr.gate = nil
	e.xr.mu.Unlock()
	e.drain()
	if got := e.xr.get("priority-ctl"); got != "utri-ssh" {
		t.Fatalf("setup: override %q, the cancelled write should have landed", got)
	}
	if !e.l.bals["ctl"].mayBe("utri-ssh") {
		t.Fatalf("lease not held after the result: %v", e.l.bals["ctl"].possible)
	}
	for _, ev := range e.events(state.KindCtl) {
		if strings.HasPrefix(ev.Reason, "step=1 applied") {
			t.Fatalf("outcome reported for the cancelled step: %+v", ev)
		}
	}
	e.sync()
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("next sync did not restore the want: override %q", got)
	}
	e.sync()
	if e.l.bals["ctl"].mayBe("utri-ssh") {
		t.Fatalf("lease still covers utri after a read of proxy-welcome: %v", e.l.bals["ctl"].possible)
	}
}

// L3: the final generation check is unreadable while every balancer reads
// healthy and every want is confirmed: no write is planned, yet the operator
// gets exactly one event; it clears when the generation reads again.
func TestFacts_GenUnreadableWithoutWritesRaisesOneEvent(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(10 * time.Second)
	count := func() int {
		n := 0
		for _, ev := range e.events(state.KindError) {
			if strings.Contains(ev.Detail, "xray generation unreadable; facts discarded, writes deferred") {
				n++
			}
		}
		return n
	}
	gen := e.l.gen.Xray
	e.host.SetXrayGen("", errors.New("no /proc"))
	e.advance(30 * time.Second)
	if n := count(); n != 1 {
		t.Fatalf("%d events for an unreadable generation, want 1", n)
	}
	e.host.SetXrayGen(gen, nil)
	e.advance(10 * time.Second)
	if n := count(); n != 1 {
		t.Fatalf("%d events after recovery, want still 1", n)
	}
	e.host.SetXrayGen("", errors.New("no /proc"))
	e.advance(30 * time.Second)
	if n := count(); n != 2 {
		t.Fatalf("%d events after a second outage, want 2 (the key cleared in between)", n)
	}
}
