package controller

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

func (e *env) directAttempts(bal string) int {
	n := 0
	for _, t := range e.xr.ovTags(bal) {
		if t == "direct" {
			n++
		}
	}
	return n
}

// allPathsDown makes every VPN path fail with a path-class result.
func (e *env) allPathsDown() {
	for _, p := range []string{"proxy-welcome", "ts-nano", "utri-ssh"} {
		e.pr.set(p, health.ClassPath)
	}
}

func (e *env) untilDirectAttempt(bal string, max time.Duration) {
	e.t.Helper()
	for el := time.Duration(0); el < max; el += time.Second {
		if e.directAttempts(bal) > 0 {
			return
		}
		e.advance(time.Second)
	}
	e.t.Fatalf("no direct write attempt on %s within %s", bal, max)
}

// FIN-F4: a refused fail-open write is not retried once the endpoint
// generation that justified it is gone.
func TestFinal_F4_StaleFailOpenWriteDroppedAfterEndpointChange(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-tcp:direct": true}
	e.xr.mu.Unlock()
	e.allPathsDown()
	e.untilDirectAttempt("priority-tcp", 4*time.Minute)
	// Vision is restored by the endpoint push; the VPN works again.
	e.pr.set("proxy-welcome", health.ClassOK)
	e.pr.set("ts-nano", health.ClassOK)
	e.pr.set("utri-ssh", health.ClassOK)
	e.xr.mu.Lock()
	e.xr.failTags = nil
	e.xr.mu.Unlock()
	n := e.directAttempts("priority-tcp")
	e.req(OpEndpointChanged, nil)
	e.advance(12 * time.Second)
	if got := e.directAttempts("priority-tcp"); got != n {
		t.Fatalf("stale direct write retried after the generation changed (%d -> %d)", n, got)
	}
	if got := e.xr.get("priority-tcp"); got == "direct" {
		t.Fatal("tcp went direct without current-generation evidence")
	}
	if e.sel("tcp") == "direct" {
		t.Fatal("planner selection still direct")
	}
}

// FIN-F5: UDP enters direct only after Xray acknowledged TCP direct.
func TestFinal_F5_UDPWaitsForTCPFailOpenAck(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-tcp:direct": true}
	e.xr.mu.Unlock()
	e.allPathsDown()
	e.untilDirectAttempt("priority-tcp", 4*time.Minute)
	e.advance(20 * time.Second)
	if n := e.directAttempts("priority-udp"); n != 0 {
		t.Fatalf("UDP written to direct while the TCP write was refused (%d)", n)
	}
	if e.xr.get("priority-udp") == "direct" {
		t.Fatal("real UDP override moved to direct")
	}
	e.xr.mu.Lock()
	e.xr.failTags = nil
	e.xr.mu.Unlock()
	e.advance(15 * time.Second) // reconcile retries the TCP write, UDP follows
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("tcp=%q udp=%q after the ack", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
}

// FIN-F6: a failed first balancer read must not seed leases as empty.
func TestFinal_F6_FailedFirstReadDefersLeaseSync(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.infoErr = map[string]error{"priority-tcp": errors.New("api down")}
	}})
	e.advance(60 * time.Second)
	e.utri.mu.Lock()
	recs, rels := len(e.utri.recs), len(e.utri.rels)
	e.utri.mu.Unlock()
	if recs != 0 || rels != 0 {
		t.Fatalf("leases seeded or released before a successful read: reconcile=%d releases=%d", recs, rels)
	}
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.advance(11 * time.Second)
	e.utri.mu.Lock()
	recs = len(e.utri.recs)
	e.utri.mu.Unlock()
	if recs != 1 {
		t.Fatalf("reconcile calls=%d after the read recovered, want 1", recs)
	}
}

// advanceLoose advances fake time in 1 s settled steps while a gated utri
// acquisition keeps one worker running: that parked worker is expected work,
// everything else (the owner queue, every other worker) must be idle before
// the next step. It never spins a fixed number of times, so a loaded host
// cannot let fake time run ahead of a worker that has not been scheduled yet.
func (e *env) advanceLoose(d time.Duration) {
	e.t.Helper()
	gu, ok := e.l.utri.(*gateUtri)
	if !ok {
		e.t.Fatal("advanceLoose needs a gateUtri")
	}
	for ; d > 0; d -= time.Second {
		e.clk.Advance(time.Second)
		e.settleExcept(gu.parked)
	}
}

func ctlLostEnv(t *testing.T, o opts) (*env, *fakeRestarter) {
	t.Helper()
	var rs *fakeRestarter
	pre := o.pre
	o.pre = func(e *env) {
		rs = &fakeRestarter{clk: e.clk}
		e.l.d.Restarter = rs
		// A real override that is a rotation entry: the machine adopts it.
		e.xr.mu.Lock()
		e.xr.override["priority-ctl"] = "proxy-welcome"
		e.xr.record("priority-ctl", "proxy-welcome") // ground-truth history
		e.xr.mu.Unlock()
		if pre != nil {
			pre(e)
		}
	}
	e := startEnv(t, o)
	e.advance(6 * time.Second)
	return e, rs
}

// FIN-F7: the utri ctl step takes the lease and waits for ready before the
// override is written.
func TestFinal_F7_CtlUtriStepAcquiresBeforeWrite(t *testing.T) {
	gu := &gateUtri{gate: make(chan error, 1)}
	e, _ := ctlLostEnv(t, opts{pre: func(e *env) { e.l.utri = gu }})
	e.ts.setCtlDown(true)
	e.advanceLoose(75 * time.Second)
	gu.mu.Lock()
	acq := append([]string(nil), gu.acqs...)
	gu.mu.Unlock()
	found := false
	for _, a := range acq {
		found = found || a == "ctl:ctl"
	}
	if !found {
		t.Fatalf("ctl lease not acquired: %v", acq)
	}
	// The machine adopted the connected proxy-welcome at start (no write), so
	// nothing may be written before the session is ready.
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 0 {
		t.Fatalf("override written before the session was ready: %v", tags)
	}
	gu.open(nil)
	e.settle()
	e.advanceLoose(2 * time.Second)
	e.settle()
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 1 || tags[0] != "utri-ssh" {
		t.Fatalf("override after ready: %v", tags)
	}
}

func TestFinal_F7_CtlUtriAcquireFailureSkipsStep(t *testing.T) {
	gu := &gateUtri{gate: make(chan error, 1)}
	e, _ := ctlLostEnv(t, opts{pre: func(e *env) { e.l.utri = gu }})
	e.ts.setCtlDown(true)
	e.advanceLoose(75 * time.Second)
	gu.open(errors.New("ssh down"))
	e.settle()
	e.advanceLoose(2 * time.Second)
	e.settle()
	tags := e.xr.ovTags("priority-ctl")
	for _, tg := range tags {
		if tg == "utri-ssh" {
			t.Fatalf("utri-ssh written despite the acquire failure: %v", tags)
		}
	}
	if len(tags) != 1 || tags[0] != "direct" {
		t.Fatalf("step not skipped to direct: %v", tags)
	}
}

// G4 (escalation): an acknowledged ctl override does not restart xray-ts;
// tailscaled's own reconnect follows it. Only if control is still down
// ctl_restart_after (30 s) after the ack is xray-ts restarted, once; the
// dwell (30 s) counts from that restart.
func TestFinal_G4_CtlSelfReconnectNeverRestarts(t *testing.T) {
	e, rs := ctlLostEnv(t, opts{})
	e.ts.setCtlDown(true)
	e.advance(70 * time.Second) // > 60 s lost: utri-ssh applied
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 1 {
		t.Fatalf("override not rotated: %v", tags)
	}
	e.advanceTo(e.ctlAckAt().Add(20 * time.Second)) // tailscaled re-dials by itself (reset case, ~20 s), before restart_after
	e.ts.setCtlDown(false)
	e.advance(10 * time.Minute)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restarted xray-ts %d times although control reconnected by itself", n)
	}
}

func TestFinal_G4_CtlEscalationRestartsOncePerStep(t *testing.T) {
	e, rs := ctlLostEnv(t, opts{})
	e.ts.setCtlDown(true)
	e.advance(70 * time.Second)
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 1 {
		t.Fatalf("override not rotated: %v", tags)
	}
	ack := e.ctlAckAt()
	e.advanceTo(ack.Add(20 * time.Second))
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restart before ctl_restart_after: %d", n)
	}
	e.advanceTo(ack.Add(35 * time.Second))
	ats := rs.times()
	if len(ats) != 1 || rs.svcs[0] != "xray-ts" {
		t.Fatalf("restarts=%v svcs=%v, want exactly one", ats, rs.svcs)
	}
	if d := ats[0].Sub(ack); d < 25*time.Second || d > 40*time.Second {
		t.Fatalf("restart %v after the ack, want ~30 s", d)
	}
	// Dwell (30 s) counts from the restart: no next step before it elapsed.
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 1 {
		t.Fatalf("next step before the dwell: %v", tags)
	}
	e.advanceTo(ats[0].Add(40 * time.Second))
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 2 {
		t.Fatalf("no next step after restart+dwell: %v", tags)
	}
	if n := len(rs.times()); n != 1 {
		t.Fatalf("restarts=%d, want 1 for the step", n)
	}
	var evs int
	for _, ev := range e.events(state.KindCtl) {
		if strings.Contains(ev.Reason, "xray-ts-restart reason=escalation") {
			evs++
		}
	}
	if evs != 1 {
		t.Fatalf("escalation events=%d", evs)
	}
}

func TestFinal_G4_ShadowNeverRestarts(t *testing.T) {
	e, rs := ctlLostEnv(t, opts{shadow: true})
	e.ts.setCtlDown(true)
	e.advance(3 * time.Minute)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("shadow restarted xray-ts %d times", n)
	}
	if n := e.xr.nOv(); n != 0 {
		t.Fatalf("shadow wrote %d overrides", n)
	}
}

// FIN-F1: a TestRoute mismatch disables the path locally; it is never a path
// failure, so the other paths failing must not send traffic direct.
func TestFinal_F1_SelfcheckMismatchNeverFailsOpen(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) { e.xr.routes["ts-nano"] = "proxy-welcome" }})
	e.advance(6 * time.Second)
	e.pr.set("proxy-welcome", health.ClassPath)
	e.pr.set("utri-ssh", health.ClassPath)
	e.advance(5 * time.Minute)
	if n := e.directAttempts("priority-tcp"); n != 0 {
		t.Fatalf("TCP went direct (%d) with ts-nano disabled by the self-check", n)
	}
	if e.sel("tcp") == "direct" {
		t.Fatal("selection is direct")
	}
}

// H3: control connects while the utri ctl step waits for its session: the step
// is cancelled with an event, never silently; nothing is written when the
// session comes up later and the snapshot shows the working selection.
func TestH3_CtlStepCancelledByConnectedControl(t *testing.T) {
	gu := &gateUtri{gate: make(chan error, 1)}
	e, _ := ctlLostEnv(t, opts{pre: func(e *env) { e.l.utri = gu }})
	e.ts.setCtlDown(true)
	e.advanceLoose(75 * time.Second) // step issued, waiting for the session
	e.ts.setCtlDown(false)           // control recovers by itself
	e.advanceLoose(10 * time.Second)
	found := false
	for _, ev := range e.events(state.KindCtl) {
		found = found || strings.Contains(ev.Reason, "cancelled reason=control-connected")
	}
	if !found {
		t.Fatalf("no cancellation event: %v", e.events(state.KindCtl))
	}
	gu.open(nil)
	e.settle()
	e.advanceLoose(5 * time.Second)
	e.settle()
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != 0 {
		t.Fatalf("override written for a cancelled step: %v", tags)
	}
	if got := e.sel("ctl"); got != "proxy-welcome" {
		t.Fatalf("ctl selected %q after the cancellation", got)
	}
	if cm := e.status().CtlMachine; cm == nil || cm.State != "ok" || cm.Pending != "" {
		t.Fatalf("ctl machine telemetry: %+v", cm)
	}
}
