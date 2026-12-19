package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

// Codex round 6 (#35). Contracts: (I) UDP is direct only while TCP is
// confirmed direct in the same Xray generation; (T) published actual and mode
// reflect confirmed forwarding state, unknown is never presented as recovered;
// a commit.Fact that is not a tag means unknown. Assertions rest on the fake Xray's
// ground truth and its invariant checker (zero violations, checked at cleanup).

// B1 (F2): an override RPC applies and returns an error (a lost reply). The
// read-back shows direct, so UDP is confirmed on its own evidence: no second
// write, TCP and UDP direct in the snapshot, and the fake's invariant checker
// (I1: udp direct only while tcp direct) stays clean.
func TestR6B1_ApplyThenErrorIsConfirmedByReadback(t *testing.T) {
	e := adoptEnv(t, "proxy-welcome", "proxy-welcome")
	e.advance(10 * time.Second)
	e.xr.mu.Lock()
	e.xr.applyErr = map[string]bool{"priority-udp:direct": true}
	n := len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.advance(5 * time.Minute) // every VPN path is down: both go direct
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("setup: tcp=%q udp=%q, want both direct", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	if got := e.attempts("priority-udp", n, true); got != 1 {
		t.Fatalf("UDP direct written %d times, want 1 (the read-back confirmed it)", got)
	}
	e.wantSnap(t, state.ModeFailOpen, e.sel("tcp"), "direct", "direct")
}

// B1 (F3 after a write): UDP direct applies and its read-back fails, so UDP is
// unreadable from then on. Later UDP's recovery write is refused before applying
// while TCP's recovery is due. The unreadable UDP voided its earlier
// confirmation (proxy-welcome), so TCP must stay direct.
func TestR6B1_ReadbackFailureVoidsConfirmation(t *testing.T) {
	e := adoptEnv(t, "proxy-welcome", "proxy-welcome")
	e.advance(10 * time.Second) // UDP read confirms proxy-welcome
	// UDP's direct write applies and its read-back fails (the lost-reply case):
	// UDP is unreadable from then on.
	e.failReadbackOf("priority-udp", "direct")
	e.advance(5 * time.Minute) // every VPN path is down: both go direct
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("setup: tcp=%q udp=%q, want both direct (the UDP write applied)", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{}
	for _, tag := range vpnTags {
		e.xr.failTags["priority-udp:"+tag] = true
	}
	n := len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.vpnUp()
	e.advance(4 * time.Minute)
	if got := e.attempts("priority-udp", n, false); got != 0 {
		t.Fatalf("UDP written %d times although its balancer cannot be read (no read, no write)", got)
	}
	if idx := e.nonDirectWrites("priority-tcp", n); len(idx) != 0 {
		t.Fatalf("TCP left direct on a stale UDP confirmation: log indices %v", idx)
	}
	if got := e.xr.get("priority-tcp"); got != "direct" {
		t.Fatalf("tcp=%q", got)
	}
	e.wantSnap(t, state.ModeFailOpen, e.sel("tcp"), "direct", "")
}

// B2: controller restart with both overrides direct; TCP's balancer is
// unreadable, UDP reads direct and refuses its recovery write, and another TCP
// VPN path passes. TCP must not be written to a VPN tag while UDP is direct,
// and the snapshot must never say vpn.
func TestR6B2_UnknownTCPHoldsDirectAndModeNeverVPN(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.mu.Lock()
		e.xr.override["priority-tcp"] = "direct"
		e.xr.override["priority-udp"] = "direct"
		e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
		e.xr.failTags = map[string]bool{}
		for _, tag := range vpnTags {
			e.xr.failTags["priority-udp:"+tag] = true
		}
		e.xr.mu.Unlock()
		e.pr.set("proxy-welcome", health.ClassPath) // the selected TCP path is down; ts-nano passes
	}})
	for i := 0; i < 240; i++ {
		e.advance(time.Second)
		if m := e.status().Mode; m == state.ModeVPN {
			t.Fatalf("snapshot mode vpn at +%ds while Xray forwards direct", i+1)
		}
	}
	if sel := e.sel("tcp"); sel == "direct" || sel == "proxy-welcome" {
		t.Fatalf("setup: planner did not select another TCP path (%s): vacuous", sel)
	}
	if idx := e.nonDirectWrites("priority-tcp", 0); len(idx) != 0 {
		t.Fatalf("TCP written to a VPN tag while UDP is direct: log indices %v", idx)
	}
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("tcp=%q udp=%q", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	if m := e.status().Mode; m == state.ModeVPN {
		t.Fatalf("mode %s", m)
	}
}

// B2 telemetry: unknown and never confirmed publishes "unknown"; confirmed
// states derive the mode; a later unknown is unknown again, never vpn.
func TestR6B2_ModeUnknownUntilConfirmed(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.mu.Lock()
		e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
		e.xr.mu.Unlock()
	}})
	e.advance(10 * time.Second)
	if m := e.status().Mode; m != state.ModeUnknown {
		t.Fatalf("mode %q with TCP unreadable and never confirmed, want unknown", m)
	}
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.advance(10 * time.Second)
	if m := e.status().Mode; m != state.ModeVPN {
		t.Fatalf("mode %q after a confirmation, want vpn", m)
	}
	e.xr.mu.Lock()
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
	e.xr.mu.Unlock()
	e.xr.restart()
	e.host.SetXrayGen("100:9", nil)
	e.advance(10 * time.Second)
	// B1: a later unknown never reads as vpn; only a last confirmed (or wanted)
	// fail-open keeps the mode (TestFacts_ModeUnknownNeverVPN).
	if m := e.status().Mode; m != state.ModeUnknown {
		t.Fatalf("mode %q after a later unknown, want unknown", m)
	}
}

// B3: the TCP direct write is acknowledged, then Xray restarts before UDP's
// write in the same batch. UDP direct must not reach the new generation.
func TestR6B3_GenerationChangeBeforeUDPDirect(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.bals["tcp"].adopted, e.l.bals["udp"].adopted = true, true
	e.setXray("proxy-welcome", "proxy-welcome")
	g := e.l.view.Gen
	e.xr.mu.Lock()
	e.xr.afterOv = func(b, tag string) {
		if b == "priority-tcp" && tag == "direct" {
			e.xr.restart()
			e.host.SetXrayGen("100:9", nil)
		}
	}
	e.xr.mu.Unlock()
	e.l.exec([]planner.Action{
		planner.Switch{Net: "tcp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: g},
		planner.Switch{Net: "udp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: g},
	}, e.clk.Now())
	e.drain()
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	for _, c := range e.xr.ovs {
		if c.bal == "priority-udp" && c.tag == "direct" {
			t.Fatalf("UDP direct written after the TCP ack's generation ended: %+v (xray gen now %d)", c, e.xr.gen)
		}
	}
	if e.l.gen.Xray != "100:9" {
		t.Fatalf("generation change not processed: %s", e.l.gen.Xray)
	}
}

// B4: the ctl health watcher never gives a verdict. After the 60 s wait the
// machine applies last-good without adoption and must keep rotating and
// escalating as disconnected; the startup placeholder must not make it ok.
func TestR6B4_UnknownControlHealthKeepsRotating(t *testing.T) {
	e := newLoop(t, opts{})
	e.ts.setCtlErr(tsapi.ErrNoVerdict)
	startLoop(t, e)
	e.advance(70 * time.Second)
	if !e.l.ctlStarted || len(e.xr.ovTags("priority-ctl")) == 0 {
		t.Fatalf("setup: ctl machine did not start: started=%v", e.l.ctlStarted)
	}
	if e.l.ctlHealth != ctlUnknown {
		t.Fatal("setup: control health became known")
	}
	e.advance(10 * time.Minute)
	if st := e.l.ctl.StateName(); st == "ok" {
		t.Fatalf("ctl machine went ok on the startup placeholder (state %s)", st)
	}
	if n := len(e.xr.ovTags("priority-ctl")); n < 2 {
		t.Fatalf("ctl rotation stopped after %d write(s): %v", n, e.xr.ovTags("priority-ctl"))
	}
}

// B5: Xray refuses TCP's VPN to direct move (the earlier switch never took
// effect); a read then confirms the original VPN tag, and the planner returns
// to it. The tag Xray already had is not a transition: no switch event,
// counter or syslog line.
func TestR6B5_NoPhantomSwitchBackToConfirmedTag(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	b := e.l.bals["tcp"]
	b.adopted = true
	e.sync() // a read confirms what Xray really holds
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-tcp:direct": true}
	e.xr.mu.Unlock()
	e.l.commit(planner.Switch{Net: "tcp", From: "proxy-welcome", To: "direct", Reason: planner.SwitchFailover, Gen: e.l.view.Gen}, e.clk.Now())
	e.drain()
	if b.intent == nil || !b.fact.Is("proxy-welcome") {
		t.Fatalf("setup: intent=%v fact=%+v", b.intent, b.fact)
	}
	e.xr.mu.Lock()
	e.xr.failTags = nil
	e.xr.mu.Unlock()
	e.l.commit(planner.Switch{Net: "tcp", From: "direct", To: "proxy-welcome", Reason: planner.SwitchRecover, Gen: e.l.view.Gen}, e.clk.Now())
	e.drain()
	if b.want != "proxy-welcome" || !b.fact.Is("proxy-welcome") || b.intent != nil {
		t.Fatalf("setup: the recovery did not settle: want=%q fact=%+v intent=%v", b.want, b.fact, b.intent)
	}
	if n := len(e.events(state.KindSwitch)) + len(e.events(state.KindFailOpen)); n != 0 {
		t.Fatalf("%d switch events for a move Xray never made", n)
	}
	if c := e.l.ctr.switches + e.l.ctr.failOpen; c != 0 {
		t.Fatalf("switch counters %d", c)
	}
	if lines := e.log.all(); len(lines) != 0 {
		t.Fatalf("syslog lines for a non-transition: %v", lines)
	}
}

// B5 source: a confirmed switch names the previously CONFIRMED tag, never the
// planner's previous selection and never "unknown".
func TestR6B5_SwitchFromIsConfirmedActual(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("utri-ssh", "proxy-welcome") // Xray really has utri-ssh
	e.l.bals["tcp"].adopted = true
	e.sync()
	e.l.commit(e.sw("ts-nano"), e.clk.Now()) // planner believed proxy-welcome
	e.drain()
	lines := e.log.all()
	if len(lines) != 1 || lines[0] != "wrt-priority: tcp utri-ssh -> ts-nano reason=failover" {
		t.Fatalf("syslog: %v", lines)
	}
	evs := e.events(state.KindSwitch)
	if len(evs) != 1 || evs[0].From != "utri-ssh" {
		t.Fatalf("events: %+v", evs)
	}
}

// S2: with no override Xray balances by principle. The principle decides what
// is adopted as the selection but is never published as the actual state.
func TestR6S2_PrincipleNeverBecomesActual(t *testing.T) {
	e := startEnv(t, opts{shadow: true}) // shadow writes nothing: the override stays empty
	e.advance(10 * time.Second)
	for _, net := range []string{"tcp", "udp"} {
		if a := e.status().Selections.Net(net).Actual; a != "" {
			t.Errorf("%s actual %q, want unknown (no override in Xray)", net, a)
		}
	}
	if e.sel("tcp") != "proxy-welcome" {
		t.Fatalf("principle not used for adoption: %s", e.sel("tcp"))
	}
}
