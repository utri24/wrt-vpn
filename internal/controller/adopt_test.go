package controller

import (
	"errors"
	"testing"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// L2 (Codex round 3): a switch the planner committed before the first TCP read
// supersedes adoption: the read then shows direct as an ordinary fact, the want
// stays ts-nano and the next sync writes it.
func TestStartupReadPreservesQueuedVPNRecovery(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.tsAt = e.clk.Now()
	e.setXray("direct", "proxy-welcome")
	e.xr.mu.Lock()
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("initial read failed")}
	e.xr.mu.Unlock()
	e.sync()
	if e.l.bals["tcp"].adopted {
		t.Fatal("setup: the initial read should have failed")
	}

	gate := make(chan struct{})
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.gate = gate
	e.xr.mu.Unlock()
	e.l.kickSync(e.clk.Now())
	e.xr.waitGated()
	e.l.exec([]planner.Action{e.sw("ts-nano")}, e.clk.Now())
	close(gate)
	e.drain()

	if got := e.xr.get("priority-tcp"); got != "ts-nano" {
		t.Fatalf("queued recovery was lost: TCP override=%q, want=%q", got, e.l.bals["tcp"].want)
	}
	if got := e.l.view.TCP.Selected; got != "ts-nano" {
		t.Fatalf("selection %q, want ts-nano", got)
	}
	if m := e.l.forwardingMode(); m != state.ModeVPN {
		t.Fatalf("mode %q, want vpn", m)
	}
	found := false
	for _, ev := range e.events(state.KindSwitch) {
		found = found || (ev.Net == "tcp" && ev.From == "direct" && ev.To == "ts-nano")
	}
	if !found {
		t.Fatalf("no direct -> ts-nano switch event: %+v", e.events(state.KindSwitch))
	}
}

// A cancelled FIRST ctl step must restore the adopted installed tag, not "":
// Xray holds utri-ssh at start, the first step writes proxy-welcome, the step is
// cancelled while its write is in the running sync and the write lands. The
// controller restores utri-ssh, and the lease holds throughout.
func TestCtlCancelledFirstStepRestoresAdoptedTag(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.tsAt = e.clk.Now()
	e.xr.mu.Lock()
	e.xr.override["priority-ctl"] = "utri-ssh"
	e.xr.mu.Unlock()
	e.sync()
	if w := e.l.bals["ctl"].want; w != "utri-ssh" {
		t.Fatalf("setup: ctl want %q after adopting the installed tag", w)
	}
	if e.utri.leaseCount() == 0 {
		t.Fatal("setup: no lease for the adopted utri override")
	}
	a := planner.CtlOverride{Tag: "proxy-welcome", Step: 1}
	gate := make(chan struct{})
	e.xr.mu.Lock()
	e.xr.gate = gate
	e.xr.mu.Unlock()
	e.l.ctlWrite(a, e.clk.Now())
	e.xr.waitGated()
	e.l.ctlStepCancelled(a.Step)
	if w := e.l.bals["ctl"].want; w != "utri-ssh" {
		t.Fatalf("cancelled first step restored want %q", w)
	}
	e.l.syncLeases(e.clk.Now())
	if e.utri.leaseCount() == 0 {
		t.Fatal("lease dropped while the cancelled write is in the sync")
	}
	close(gate)
	e.xr.mu.Lock()
	e.xr.gate = nil
	e.xr.mu.Unlock()
	e.drain()
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("setup: the cancelled write should have landed, override %q", got)
	}
	e.l.syncLeases(e.clk.Now())
	e.sync()
	e.sync()
	e.l.syncLeases(e.clk.Now())
	if got := e.xr.get("priority-ctl"); got != "utri-ssh" {
		t.Fatalf("controller did not restore utri-ssh: override %q", got)
	}
	if e.utri.leaseCount() == 0 {
		t.Fatal("no lease while Xray routes ctl through utri-ssh")
	}
}

// Normal startup: no planner decision before the first read, Xray holds
// direct: adoption takes it over.
func TestStartupAdoptsDirectWhenNothingDecided(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("direct", "direct")
	e.sync()
	if !e.l.bals["tcp"].adopted || e.l.view.TCP.Selected != "direct" || e.l.bals["tcp"].want != "direct" {
		t.Fatalf("adopted=%v sel=%q want=%q", e.l.bals["tcp"].adopted, e.l.view.TCP.Selected, e.l.bals["tcp"].want)
	}
}
