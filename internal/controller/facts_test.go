package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Tests of the derived readers in facts.go: every published or decided value
// comes from a commit.Fact, and an unknown fact is never evidence.

func tagFact(tag string) commit.Fact { return commit.Fact{Kind: commit.Tag, Tag: tag} }

// B1: the mode is vpn only while TCP was read as a non-direct tag.
func TestFacts_ModeUnknownNeverVPN(t *testing.T) {
	cases := []struct {
		name          string
		fact          commit.Fact
		lastConfirmed string
		selected      string
		want          string
	}{
		{"read vpn", tagFact("ts-nano"), "ts-nano", "ts-nano", state.ModeVPN},
		{"read direct", tagFact("direct"), "direct", "ts-nano", state.ModeFailOpen},
		{"unknown, never confirmed", commit.Fact{Why: "xray-restart"}, "", "ts-nano", state.ModeUnknown},
		{"unknown, last confirmed vpn", commit.Fact{Why: "xray-restart"}, "ts-nano", "ts-nano", state.ModeUnknown},
		{"no override, last confirmed vpn", commit.Fact{Kind: commit.None}, "ts-nano", "ts-nano", state.ModeUnknown},
		{"unknown, last confirmed direct", commit.Fact{Why: "read-failed"}, "direct", "ts-nano", state.ModeFailOpen},
		{"unknown, direct selected", commit.Fact{Why: "read-failed"}, "ts-nano", "direct", state.ModeFailOpen},
		{"read-back failed after a write", commit.Fact{Why: "readback-failed"}, "ts-nano", "ts-nano", state.ModeUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := directLoop(t, opts{})
			b := e.l.bals["tcp"]
			b.fact, b.lastConfirmed = c.fact, c.lastConfirmed
			e.l.view.TCP.Selected = c.selected
			if got := e.l.forwardingMode(); got != c.want {
				t.Fatalf("mode %q, want %q", got, c.want)
			}
		})
	}
	// Ground truth after an Xray restart whose TCP balancer cannot be read: the
	// override is wiped, the mode is never vpn.
	e := startEnv(t, opts{})
	e.advance(10 * time.Second)
	if m := e.status().Mode; m != state.ModeVPN {
		t.Fatalf("setup: mode %q", m)
	}
	e.xr.mu.Lock()
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
	e.xr.mu.Unlock()
	e.xr.restart()
	e.host.SetXrayGen("100:9", nil)
	e.advance(6 * time.Second) // a restart is seen at the next reconcile
	for i := 0; i < 20; i++ {
		e.advance(time.Second)
		if m := e.status().Mode; m == state.ModeVPN {
			t.Fatalf("mode vpn at +%ds with the TCP override unreadable (real %q)", i+1, e.xr.get("priority-tcp"))
		}
	}
}

// B2: a switch is never reported from "unknown". A write that lands while reads
// fail changes nothing the controller can claim; the later read reports the
// switch from the last CONFIRMED tag, once.
func TestFacts_NoSwitchFromUnknown(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync()
	if n := len(e.events(state.KindSwitch)); n != 0 {
		t.Fatalf("switch events at the first confirmation: %v", e.events(state.KindSwitch))
	}
	if n := len(e.eventsReason("override-confirmed")); n != 2 { // tcp and udp
		t.Fatalf("override-confirmed events=%d, want 2 (first confirmation of tcp and udp)", n)
	}
	e.failReadbackOf("priority-tcp", "ts-nano")
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	if e.xr.get("priority-tcp") != "ts-nano" {
		t.Fatalf("setup: the write did not land: %q", e.xr.get("priority-tcp"))
	}
	if e.l.bals["tcp"].fact.Confirmed() {
		t.Fatalf("a written value became a fact: %+v", e.l.bals["tcp"].fact)
	}
	if n := len(e.events(state.KindSwitch)) + len(e.log.all()); n != 0 {
		t.Fatalf("switch reported from an unknown state: events=%v log=%v", e.events(state.KindSwitch), e.log.all())
	}
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.sync()
	evs := e.events(state.KindSwitch)
	if len(evs) != 1 || evs[0].From != "proxy-welcome" || evs[0].To != "ts-nano" {
		t.Fatalf("switch events %+v, want one proxy-welcome -> ts-nano", evs)
	}
	if lines := e.log.all(); len(lines) != 1 || lines[0] != "wrt-priority: tcp proxy-welcome -> ts-nano reason=failover" {
		t.Fatalf("syslog %v", lines)
	}
	e.sync() // nothing new
	if len(e.events(state.KindSwitch)) != 1 {
		t.Fatalf("a confirmed tag was reported again: %v", e.events(state.KindSwitch))
	}
}

// override-confirmed: the first confirmation and the re-confirmation after an
// Xray restart are info events, not switches.
func TestFacts_OverrideConfirmedEvent(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(10 * time.Second)
	n := len(e.eventsReason("override-confirmed"))
	if n < 2 {
		t.Fatalf("override-confirmed=%d after the first confirmation", n)
	}
	e.xr.restart()
	e.host.SetXrayGen("100:9", nil)
	e.advance(20 * time.Second)
	// Exactly one per net: read-only sync (None), self-check, writing sync, read-back.
	if got := len(e.eventsReason("override-confirmed")); got != n+2 {
		t.Fatalf("override-confirmed after the restart %d -> %d, want exactly one per tcp and udp", n, got)
	}
	if len(e.events(state.KindSwitch)) != 0 || len(e.log.all()) != 0 {
		t.Fatalf("a restart is not a switch: %v %v", e.events(state.KindSwitch), e.log.all())
	}
	for _, ev := range e.eventsReason("override-confirmed") {
		if ev.Kind != state.KindInfo || ev.To == "" || (ev.Net != "tcp" && ev.Net != "udp") {
			t.Fatalf("unexpected event %+v", ev)
		}
	}
}

func (e *env) eventsReason(reason string) []state.Event {
	evs, _, _ := e.ring.Since("inst", 0)
	var out []state.Event
	for _, ev := range evs {
		if ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

// B3: while the TCP override may still be utri-ssh the last utri lease is not
// released, whatever the planner selects and whatever a failed write did.
func TestFacts_LeaseKeptWhileUnknown(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.tsAt = e.clk.Now() // the owner is ready once tailscaled was sampled
	e.setXray("utri-ssh", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync()
	if !e.factOf("tcp").Is("utri-ssh") || e.utri.leaseCount() == 0 {
		t.Fatalf("setup: fact=%+v leases=%d", e.factOf("tcp"), e.utri.leaseCount())
	}
	// The planner leaves utri; the write is refused and reads fail.
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-tcp:proxy-welcome": true}
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
	e.xr.mu.Unlock()
	e.l.commit(e.sw("proxy-welcome"), e.clk.Now())
	e.l.view.TCP.Selected = "proxy-welcome"
	e.drain()
	e.l.syncLeases(e.clk.Now())
	if e.factOf("tcp").Confirmed() {
		t.Fatalf("setup: fact %+v", e.factOf("tcp"))
	}
	if e.xr.get("priority-tcp") != "utri-ssh" || e.utri.leaseCount() == 0 || len(e.utri.rels) != 0 {
		t.Fatalf("real override %q with %d leases, released %v", e.xr.get("priority-tcp"), e.utri.leaseCount(), e.utri.rels)
	}
	// Reads recover, the write still fails: Xray is confirmed utri, the lease stays.
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.sync()
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.rels) != 0 || e.utri.leaseCount() == 0 {
		t.Fatalf("lease released while the override is utri-ssh: rels=%v leases=%d", e.utri.rels, e.utri.leaseCount())
	}
	// The write succeeds: the override leaves utri and the lease goes.
	e.xr.mu.Lock()
	e.xr.failTags = nil
	e.xr.mu.Unlock()
	e.sync()
	e.l.syncLeases(e.clk.Now())
	if e.xr.get("priority-tcp") != "proxy-welcome" || e.utri.leaseCount() != 0 {
		t.Fatalf("override %q leases %d after the write", e.xr.get("priority-tcp"), e.utri.leaseCount())
	}
}

// B2 (no previous confirmation): a first-ever confirmation after blind writes
// is a confirmation, never a switch.
func TestFacts_NoSwitchWithoutPreviousConfirmation(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("", "")
	e.l.bals["tcp"].adopted = true
	e.failReadbackOf("priority-tcp", "ts-nano")
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.sync()
	if len(e.events(state.KindSwitch)) != 0 || len(e.log.all()) != 0 {
		t.Fatalf("switch without a previous confirmation: %v %v", e.events(state.KindSwitch), e.log.all())
	}
}

// S5 / I7: control health is unknown until tailscaled reported; no placeholder.
func TestFacts_ControlHealthUnknownAtStart(t *testing.T) {
	e := newLoop(t, opts{})
	e.ts.setErr(errors.New("localapi down"))
	startLoop(t, e)
	e.advance(20 * time.Second)
	if got := e.status().Tailscale.ControlHealth; got != "unknown" {
		t.Fatalf("control_health %q with tailscaled never sampled, want unknown", got)
	}
	e.ts.setErr(nil)
	e.advance(10 * time.Second)
	if got := e.status().Tailscale.ControlHealth; got != "ok" {
		t.Fatalf("control_health %q after a connected sample", got)
	}
	e.ts.setCtlDown(true)
	e.advance(10 * time.Second)
	if got := e.status().Tailscale.ControlHealth; got != "lost" {
		t.Fatalf("control_health %q after control was lost", got)
	}
	// A loop without tailscaled never invents a value.
	e2 := directLoop(t, opts{})
	e2.l.d.TS = nil
	if got := e2.l.snapshot(e2.clk.Now()).Tailscale.ControlHealth; got != "unknown" {
		t.Fatalf("control_health %q without tailscaled", got)
	}
}

// A refused write (tag missing from the outbound list) is reported once per
// cause (L3), and the cause clearing lets it report again.
func TestFacts_RefusalReportedOncePerCause(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync()
	delete(e.l.outbounds, "ts-nano")
	e.l.bals["tcp"].want = "ts-nano" // a want the generation cannot write
	for i := 0; i < 3; i++ {
		e.sync()
	}
	n := 0
	for _, ev := range e.events(state.KindError) {
		if ev.Reason == "override" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d refusal events for one cause, want 1", n)
	}
	e.l.outbounds["ts-nano"] = true
	e.sync()
	if e.xr.get("priority-tcp") != "ts-nano" {
		t.Fatalf("want not written once writable: %q", e.xr.get("priority-tcp"))
	}
	delete(e.l.outbounds, "ts-nano")
	e.l.bals["tcp"].want = "utri-ssh"
	delete(e.l.outbounds, "utri-ssh")
	e.sync()
	m := 0
	for _, ev := range e.events(state.KindError) {
		if ev.Reason == "override" {
			m++
		}
	}
	if m != 2 {
		t.Fatalf("%d refusal events after a second cause, want 2", m)
	}
}

// A ctl step is settled by the sync: an applied write acknowledges it, a failed
// one refuses it and the want returns to what it was.
func TestFacts_CtlStepSettledBySync(t *testing.T) {
	e := newLoop(t, opts{})
	startLoop(t, e)
	e.advance(10 * time.Second)
	e.ts.setCtlDown(true)
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-ctl:direct": true, "priority-ctl:utri-ssh": true}
	e.xr.mu.Unlock()
	e.advance(90 * time.Second)
	e.xr.mu.Lock()
	for _, c := range e.xr.ovs {
		if c.bal == "priority-ctl" && c.ok && c.tag != "proxy-welcome" {
			t.Fatalf("ctl write that must have failed: %+v", c)
		}
	}
	e.xr.mu.Unlock()
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("ctl override %q after refused steps, want the installed proxy-welcome", got)
	}
	if got := e.l.bals["ctl"].want; got != "proxy-welcome" {
		t.Fatalf("ctl want %q after refused steps, want it restored", got)
	}
	var refused int
	for _, ev := range e.events(state.KindCtl) {
		if ev.Reason == "step=1 applied=false shadow=false" || ev.Reason == "step=2 applied=false shadow=false" {
			refused++
		}
	}
	if refused != 2 {
		t.Fatalf("refused ctl steps=%d, want 2: %v", refused, e.events(state.KindCtl))
	}
}

func (e *env) confirmedCount(net string) int {
	n := 0
	for _, ev := range e.eventsReason("override-confirmed") {
		if ev.Net == net {
			n++
		}
	}
	return n
}

// Our own write attempt hiding the fact for a moment is not a loss: while every
// TCP write fails (F1) and the planner wants another tag, no override-confirmed
// is emitted, and the failure is reported once.
func TestFacts_NoOverrideConfirmedWhileWriteFails(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(10 * time.Second)
	before := e.confirmedCount("tcp")
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{}
	for _, tag := range []string{"proxy-welcome", "ts-nano", "utri-ssh", "direct"} {
		e.xr.failTags["priority-tcp:"+tag] = true
	}
	e.xr.mu.Unlock()
	e.failover(150 * time.Second) // the planner decides; every write of it fails
	e.advance(60 * time.Second)
	if got := e.confirmedCount("tcp"); got != before {
		t.Fatalf("%d override-confirmed events for tcp while its write kept failing", got-before)
	}
	n := 0
	want := "override priority-tcp=" + e.sel("tcp") + " failed"
	for _, ev := range e.events(state.KindError) {
		if ev.Reason == "override" && strings.HasPrefix(ev.Detail, want) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d refusal events for %q, want 1", n, want)
	}
}

// A ctl step that replaces a cancelled one (whose write is still in the running
// sync) must not inherit the cancellation: the machine gets its outcome.
func TestFacts_CtlStepReplacingCancelledOneIsSettled(t *testing.T) {
	e := directLoop(t, opts{})
	a := planner.CtlOverride{Tag: "proxy-welcome", Step: 1}
	b := planner.CtlOverride{Tag: "direct", Step: 2}
	gate := make(chan struct{})
	e.xr.mu.Lock()
	e.xr.gate = gate
	e.xr.mu.Unlock()
	e.l.ctlWrite(a, e.clk.Now())
	e.xr.waitGated()
	e.l.ctlStepCancelled(a.Step) // the write of a is in the running sync
	if st := e.l.ctlStep; st != nil {
		t.Fatalf("setup: cancelled step still pending: %+v", st)
	}
	e.l.ctlWrite(b, e.clk.Now()) // the machine issues the next step before the result
	if st := e.l.ctlStep; st == nil || st.step.Step != b.Step {
		t.Fatalf("new step not pending: %+v", st)
	}
	close(gate)
	e.drain()
	found := false
	for _, ev := range e.events(state.KindCtl) {
		found = found || strings.HasPrefix(ev.Reason, "step=2 applied=true")
	}
	if !found || e.xr.get("priority-ctl") != "direct" {
		t.Fatalf("no outcome for the new step: override=%q events=%v", e.xr.get("priority-ctl"), e.events(state.KindCtl))
	}
}

// A write that becomes allowed inside the sync (UDP direct after TCP direct) is
// hidden too: while the sync runs no snapshot names the old tag as actual.
func TestFacts_SecondStepWriteIsHidden(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted, e.l.bals["udp"].adopted = true, true
	e.sync()
	reached, release := make(chan struct{}), make(chan struct{})
	e.xr.mu.Lock()
	e.xr.afterOv = func(b, tag string) {
		if b == "priority-tcp" && tag == "direct" {
			close(reached)
			<-release
		}
	}
	e.xr.mu.Unlock()
	g := e.l.view.Gen
	e.l.exec([]planner.Action{
		planner.Switch{Net: "tcp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: g},
		planner.Switch{Net: "udp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: g},
	}, e.clk.Now())
	<-reached // the TCP write landed; the UDP write has not happened yet
	snap := e.l.snapshot(e.clk.Now())
	if a := snap.Selections.UDP.Actual; a != "" {
		t.Fatalf("UDP actual %q while the sync is about to write it", a)
	}
	if a := snap.Selections.TCP.Actual; a != "" && a != "direct" {
		t.Fatalf("TCP actual %q while the sync is writing it", a)
	}
	close(release)
	e.drain()
	snap = e.l.snapshot(e.clk.Now())
	if snap.Selections.TCP.Actual != "direct" || snap.Selections.UDP.Actual != "direct" {
		t.Fatalf("after the sync: tcp=%q udp=%q", snap.Selections.TCP.Actual, snap.Selections.UDP.Actual)
	}
}

// Codex r1 blocker 1 (I3): a net whose initial read fails is not written, and a
// same-tag rewrite never shows the old confirmation while its read-back is pending.
func TestActualHiddenDuringSameTagRewrite(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.sync()
	applied, release := make(chan struct{}), make(chan struct{})
	e.xr.mu.Lock()
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
	e.xr.afterOv = func(bal, tag string) {
		if bal == "priority-tcp" && tag == "proxy-welcome" {
			close(applied)
			<-release
		}
	}
	e.xr.mu.Unlock()
	e.l.kickSync(e.clk.Now())
	select {
	case <-applied:
		snap := e.l.snapshot(e.clk.Now())
		close(release)
		e.drain()
		if got := snap.Selections.TCP.Actual; got != "" {
			t.Fatalf("TCP actual=%q during an override with read-back pending", got)
		}
	case r := <-e.l.results:
		close(release)
		e.l.handleResult(r)
		e.l.pending.Add(-1)
		e.drain()
	}
}

// Codex r1 blocker 3 (I5): the read a sync takes before it writes is applied too.
func TestSwitchSourceIncludesInitialSyncRead(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.sync()
	e.failReadbackOf("priority-tcp", "ts-nano")
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	if e.xr.get("priority-tcp") != "ts-nano" || e.factOf("tcp").Confirmed() {
		t.Fatal("setup requires an applied switch with failed read-back")
	}
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	g := e.l.view.Gen
	e.l.exec([]planner.Action{
		planner.Switch{Net: "tcp", From: "ts-nano", To: "direct", Reason: planner.SwitchFailover, Gen: g},
		planner.Switch{Net: "udp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: g},
	}, e.clk.Now())
	e.drain()
	if e.xr.get("priority-tcp") != "direct" {
		t.Fatal("setup requires the direct override to land")
	}
	for _, ev := range e.events(state.KindFailOpen) {
		if ev.Net == "tcp" && ev.From == "ts-nano" && ev.To == "direct" {
			return
		}
	}
	t.Fatalf("missing TCP fail-open from the tag read before the write: %+v", e.events(state.KindFailOpen))
}
