package controller

import (
	"context"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// selectedWG runs a fresh loop until both nets are on the wg path and quiet.
func selectedWG(t *testing.T) *wgEnv {
	t.Helper()
	w := startWG(t, opts{}, nil)
	w.run(120 * time.Second)
	if tcp, udp := w.sel("tcp"), w.sel("udp"); tcp != "wg" || udp != "wg" {
		t.Fatalf("selected tcp=%s udp=%s", tcp, udp)
	}
	return w
}

func (w *wgEnv) switches() int64 { return w.status().Counters.Switches }

func wgEvents(e *env, reason string) []state.Event {
	evs, _, _ := e.ring.Since("inst", 0)
	var out []state.Event
	for _, ev := range evs {
		if ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

// runUntil advances one second at a time until ok; it fails after max.
func (w *wgEnv) runUntil(max time.Duration, what string, ok func() bool) {
	w.t.Helper()
	for d := time.Duration(0); !ok(); d += time.Second {
		if d >= max {
			w.t.Fatalf("%s: not within %v; status %+v", what, max, w.status().WG)
		}
		w.run(time.Second)
	}
}

func TestWGStartOpensOnce(t *testing.T) {
	w := selectedWG(t)
	s := w.status()
	if w.nOpens() != 1 || s.WG.State != "ready" || s.WG.Opens != 1 || s.WG.LastReason != "start" || s.WG.Port == 0 {
		t.Fatalf("opens=%d wg=%+v", w.nOpens(), s.WG)
	}
	evs := wgEvents(w.env, "wg-open")
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "reason=start") || !strings.Contains(evs[0].Detail, "ok=true") {
		t.Fatalf("events %+v", evs)
	}
	for _, ev := range w.events(state.KindError) {
		if strings.Contains(ev.Detail, wgHub.String()) {
			t.Fatalf("event names the hub: %+v", ev)
		}
	}
	// Ready, so no more change reports.
	n := len(wgEvents(w.env, "wg-rejected")) + len(wgEvents(w.env, "wg-ready"))
	w.run(60 * time.Second)
	if got := len(wgEvents(w.env, "wg-rejected")) + len(wgEvents(w.env, "wg-ready")); got != n {
		t.Fatalf("rejection events repeat: %d -> %d", n, got)
	}
}

func TestWGSelectedStaysThroughStart(t *testing.T) {
	// Xray already routes by wg when the controller starts.
	w := startWG(t, opts{}, func(w *wgEnv) {
		w.xr.override["priority-tcp"], w.xr.override["priority-udp"] = "wg", "wg"
	})
	w.run(60 * time.Second)
	if w.switches() != 0 || w.sel("tcp") != "wg" || w.nOpens() != 1 {
		t.Fatalf("switches=%d tcp=%s opens=%d", w.switches(), w.sel("tcp"), w.nOpens())
	}
}

func TestWGRotationWithoutSwitch(t *testing.T) {
	w := selectedWG(t)
	before := w.switches()
	port := w.status().WG.Port
	w.freeze()
	w.run(120 * time.Second)
	if w.nOpens() != 2 || w.switches() != before || w.sel("tcp") != "wg" {
		t.Fatalf("opens=%d switches %d->%d tcp=%s", w.nOpens(), before, w.switches(), w.sel("tcp"))
	}
	if s := w.status().WG; s.Port == port || s.LastReason != "probe-failure" {
		t.Fatalf("wg %+v", s)
	}
}

func TestWGBackoff(t *testing.T) {
	w := selectedWG(t)
	w.set(func() { w.freezeNew = true })
	w.freeze()
	w.run(45 * time.Minute)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.opens) < 6 {
		t.Fatalf("opens %d", len(w.opens))
	}
	// opens[0] is the start; opens[1] is the first failure open.
	for i, min := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute} {
		if gap := w.opens[i+2].at.Sub(w.opens[i+1].at); gap < min {
			t.Errorf("gap %d: %v, want at least %v", i, gap, min)
		}
	}
}

// A result of the old flow that arrives after the open is ignored, and a
// manual waiter for it is answered.
func TestWGOldFlowResultRetired(t *testing.T) {
	w := selectedWG(t)
	release := make(chan struct{})
	w.pr.mu.Lock()
	w.pr.gate["wg"] = release
	w.pr.mu.Unlock()
	w.pr.set("wg", health.ClassPath) // what the old probe will report
	manual := w.l.Submit(Request{Op: OpProbe, Args: map[string]string{"path": "wg"}})
	w.settleWG()
	w.pr.set("wg", health.ClassOK)
	if r := w.l.Submit(Request{Op: OpWGReopen}); r == nil {
		t.Fatal("no answer channel")
	}
	w.runGated(2 * time.Second)
	if w.nOpens() != 2 {
		t.Fatalf("opens %d", w.nOpens())
	}
	select {
	case r := <-manual:
		if r.OK || !strings.Contains(r.Err, "retired") {
			t.Fatalf("manual waiter %+v", r)
		}
	default:
		t.Fatal("manual waiter not answered when the open ended")
	}
	before := w.switches()
	w.pr.mu.Lock()
	delete(w.pr.gate, "wg")
	w.pr.mu.Unlock()
	close(release)
	w.settle()
	w.run(60 * time.Second)
	if w.nOpens() != 2 || w.switches() != before || w.pathState("tcp", "wg") != "healthy" {
		t.Fatalf("opens=%d switches=%d state=%s", w.nOpens(), w.switches()-before, w.pathState("tcp", "wg"))
	}
}

func TestWGRepairLongerThanGraceSwitches(t *testing.T) {
	w := selectedWG(t)
	release := make(chan struct{})
	w.set(func() { w.openGate = release })
	w.freeze()
	failed := func() bool {
		for _, ev := range w.events(state.KindProbe) {
			if ev.Path == "wg" && ev.Net == "tcp" {
				return true
			}
		}
		return false
	}
	for i := 0; !failed(); i++ {
		if i > 120 {
			t.Fatal("no failed probe")
		}
		w.runGated(time.Second)
	}
	at := w.clk.Now()
	// The confirmation is due 15 s after the failure; the repair holds it for
	// up to 15 s more.
	w.runGated(28 * time.Second)
	if got := w.sel("tcp"); got != "wg" {
		t.Fatalf("switched to %s after %v, inside the grace", got, w.clk.Now().Sub(at))
	}
	w.runGated(4 * time.Second)
	if got := w.sel("tcp"); got != "proxy-welcome" {
		t.Fatalf("still %s %v after the failure: the grace is over", got, w.clk.Now().Sub(at))
	}
	w.set(func() { w.openGate = nil })
	close(release)
	w.settle()
	w.run(120 * time.Second)
	if got := w.sel("tcp"); got != "wg" {
		t.Fatalf("no return to wg: %s", got)
	}
}

// A hung tunnel job delays neither the self-check after an Xray restart nor the
// syncs.
func TestWGHeldJobDoesNotDelayOthers(t *testing.T) {
	w := selectedWG(t)
	release := make(chan struct{})
	w.set(func() { w.checkGate = release })
	w.runGated(10 * time.Second)
	if w.held.Load() != 1 {
		t.Fatalf("held jobs %d", w.held.Load())
	}
	runs := func() int { w.xr.mu.Lock(); defer w.xr.mu.Unlock(); return w.xr.scRuns }
	before := runs()
	w.xr.restart()
	w.host.SetXrayGen("200:2", nil)
	w.runGated(10 * time.Second)
	if runs() == before || w.xr.get("priority-tcp") != "wg" {
		t.Fatalf("self-check runs %d->%d, override %q", before, runs(), w.xr.get("priority-tcp"))
	}
	w.set(func() { w.checkGate = nil })
	close(release)
	w.settle()
}

// An open that keeps failing: the path stays rejected whatever other samples
// arrive, is never probed, and traffic is on the next path.
func TestWGRejectedStaysRejected(t *testing.T) {
	w := selectedWG(t)
	w.set(func() { w.openerFail = true })
	w.k.DeleteLinks()
	w.run(20 * time.Second)
	if w.sel("tcp") != "proxy-welcome" || w.sel("udp") != "proxy-welcome" {
		t.Fatalf("tcp=%s udp=%s", w.sel("tcp"), w.sel("udp"))
	}
	probes := w.pr.count("wg") + w.pr.count("udp:wg")
	w.run(90 * time.Second) // tailscaled, route and statistics samples
	if got := w.pr.count("wg") + w.pr.count("udp:wg"); got != probes {
		t.Fatalf("rejected path probed %d times", got-probes)
	}
	if r := w.req(OpProbe, map[string]string{"path": "wg"}); r.OK || !strings.Contains(r.Err, "rejected") {
		t.Fatalf("manual probe: %+v", r)
	}
	if s := w.status().WG; s.State != "incomplete" {
		t.Fatalf("state %s", s.State)
	}
	// The unselected path returns early once it works again, long before the
	// 600 s recovery cadence.
	w.set(func() { w.openerFail = false })
	w.runUntil(17*time.Minute, "reopen", func() bool { return w.status().WG.State == "ready" })
	w.runUntil(90*time.Second, "early return", func() bool { return w.sel("tcp") == "wg" })
}

func TestWGNoGuardNoProbe(t *testing.T) {
	w := startWG(t, opts{}, func(w *wgEnv) { w.k.MissingTool = "nft" })
	w.run(60 * time.Second)
	if r := w.req(OpProbe, map[string]string{"path": "wg"}); r.OK || !strings.Contains(r.Err, "rejected") {
		t.Fatalf("manual probe: %+v", r)
	}
	if n := w.pr.count("wg"); n != 0 || w.sel("tcp") == "wg" {
		t.Fatalf("probes %d, tcp %s", n, w.sel("tcp"))
	}
}

func TestWGMissingBinary(t *testing.T) {
	w := startWG(t, opts{}, func(w *wgEnv) { w.k.MissingTool = "wg" })
	w.run(40 * time.Minute)
	s := w.status()
	if s.WG.State != "unavailable" || s.WG.Opens < 1 || s.WG.Opens > 3 {
		t.Fatalf("wg %+v", s.WG)
	}
	if n := len(wgEvents(w.env, "wg-unavailable")); n != 1 {
		t.Fatalf("alerts %d", n)
	}
	if w.sel("tcp") != "proxy-welcome" {
		t.Fatalf("tcp %s", w.sel("tcp"))
	}
}

func TestWGWANDown(t *testing.T) {
	w := selectedWG(t)
	w.set(func() { w.wanDown = true })
	w.run(5 * time.Minute)
	if w.nOpens() != 1 {
		t.Fatalf("opened %d times with the WAN down", w.nOpens()-1)
	}
	if n := len(wgEvents(w.env, "wg-wan-down")); n != 1 {
		t.Fatalf("WAN-down events %d", n)
	}
	// A dead WAN is not the tunnel's fault: the flow still works afterwards.
	w.set(func() { w.wanDown = false })
	w.run(2 * time.Minute)
	if !w.flowWorks() {
		t.Fatal("no working flow")
	}
}

func TestWGAddressChange(t *testing.T) {
	for name, push := range map[string]bool{"check": false, "endpoint-changed": true} {
		t.Run(name, func(t *testing.T) {
			w := selectedWG(t)
			w.moveHub("192.0.2.7")
			if push {
				w.req(OpEndpointChanged, nil)
				w.settle()
			} else {
				w.run(7 * time.Second)
			}
			if s := w.status().WG; w.nOpens() != 2 || s.LastReason != "address-change" || !w.flowWorks() {
				t.Fatalf("opens=%d wg=%+v", w.nOpens(), s)
			}
		})
	}
}

func TestWGReopenAndWANChange(t *testing.T) {
	w := selectedWG(t)
	before := w.switches()
	if r := w.req(OpWGReopen, nil); !r.OK {
		t.Fatalf("reopen: %+v", r)
	}
	w.settle()
	if s := w.status().WG; w.nOpens() != 2 || s.LastReason != "wan-change" {
		t.Fatalf("opens=%d wg=%+v", w.nOpens(), s)
	}
	w.run(40 * time.Second)
	w.set(func() { w.sig = "b" })
	w.run(7 * time.Second)
	if w.nOpens() != 3 {
		t.Fatalf("fingerprint change: opens %d", w.nOpens())
	}
	if w.switches() != before {
		t.Fatalf("a quick reopen switched: %d -> %d", before, w.switches())
	}
	e := startEnv(t, opts{})
	if r := e.req(OpWGReopen, nil); r.OK {
		t.Fatalf("reopen without wg: %+v", r)
	}
}

func TestWGAdoption(t *testing.T) {
	w := startWG(t, opts{}, func(w *wgEnv) {
		// A tunnel left by an earlier process.
		tun := wgtun.NewTunnel(wgtun.Options{Config: w.wcfg, Run: w.k, Clock: w.clk, Root: w.k.Root()}, w.k)
		if _, err := tun.Open(context.Background(), "earlier", wgtun.Direct); err != nil {
			t.Fatal(err)
		}
	})
	w.run(90 * time.Second)
	if s := w.status().WG; w.nOpens() != 0 || s.State != "ready" || s.OpenedAt == nil || w.sel("tcp") != "wg" {
		t.Fatalf("opens=%d wg=%+v tcp=%s", w.nOpens(), s, w.sel("tcp"))
	}
}

func TestWGRulesVanish(t *testing.T) {
	w := selectedWG(t)
	before := w.switches()
	w.k.FlushRules()
	w.run(10 * time.Second)
	if !w.flowWorks() || w.nOpens() != 1 || w.switches() != before {
		t.Fatalf("flow=%v opens=%d switches=%d", w.flowWorks(), w.nOpens(), w.switches()-before)
	}
}

func TestWGShadowNeverWrites(t *testing.T) {
	w := startWG(t, opts{shadow: true}, nil)
	w.run(5 * time.Minute)
	if r := w.req(OpWGReopen, nil); r.OK {
		t.Fatalf("reopen in shadow: %+v", r)
	}
	w.mu.Lock()
	writes := w.writes
	w.mu.Unlock()
	if writes != 0 || w.nOpens() != 0 {
		t.Fatalf("writes=%d opens=%d", writes, w.nOpens())
	}
	for _, c := range w.k.Calls {
		if !strings.Contains(c, " show") && !strings.Contains(c, " list") {
			t.Fatalf("shadow ran %q", c)
		}
	}
	if s := w.status().WG; s == nil || s.State != "incomplete" {
		t.Fatalf("wg %+v", s)
	}
}

func TestNoWGSection(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(30 * time.Second)
	if e.l.wg != nil || e.status().WG != nil {
		t.Fatal("wg state without a wg section")
	}
}

// Both nets on the path: the repair may not outlast the earlier confirmation.
func TestWGGraceUsesEarlierConfirmation(t *testing.T) {
	w := newWGEnv(t, opts{}, nil)
	l := w.l
	l.start(t.Context())
	now := w.clk.Now()
	l.view.Repair, l.view.KernelRejected, l.wg.graceUntil = nil, nil, time.Time{}
	l.view.TCP.Selected, l.view.UDP.Selected = "wg", "wg"
	l.view.Apply(planner.OpenRound{Net: planner.NetUDP, ID: 1, Kind: planner.RoundFailover}, now.Add(-10*time.Second))
	l.view.Apply(planner.OpenRound{Net: planner.NetTCP, ID: 2, Kind: planner.RoundFailover}, now)
	l.wgGrace(now)
	limit := l.view.UDP.Round.ConfirmAt.Add(planner.WGGrace)
	if r := l.view.Repair; r == nil || !r.Until.Equal(limit) {
		t.Fatalf("repair %+v, want until %v", r, limit)
	}
}

// A WAN check made over the previous uplink must not allow an open on the new one.
func TestWGDiscardsVerificationOnUplinkChange(t *testing.T) {
	w := newWGEnv(t, opts{}, nil)
	l := w.l
	l.start(t.Context())
	l.pumping = true
	l.wg.wanSig = "a"
	now := w.clk.Now()
	l.wgReopen(Request{reply: make(chan Response, 1)}, now)
	if l.wg.job != wgVerify {
		t.Fatalf("job %v, want verify", l.wg.job)
	}
	sampled := workResult{gen: l.gen, wg: &wgRes{}}
	w.set(func() { w.sig, w.wanDown = "b", true })
	l.wgTick(now.Add(time.Second))
	l.onWG(sampled, now.Add(time.Second))
	if l.wg.job != wgVerify {
		t.Fatalf("job %v after an uplink change, want a new verify", l.wg.job)
	}
}
