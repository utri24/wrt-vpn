package planner

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func TestClassVerdict(t *testing.T) {
	for _, c := range []struct {
		net  string
		cls  health.Class
		want Verdict
	}{
		{NetTCP, health.ClassOK, VerdictUp},
		{NetTCP, health.ClassPath, VerdictDown},
		{NetTCP, health.ClassUnknown, VerdictDown},
		{NetTCP, health.ClassTarget, VerdictAlive},
		{NetTCP, health.ClassLocal, VerdictNoEvidence},
		{NetUDP, health.ClassUnknown, VerdictNoEvidence}, // udp-timeout: today's UDP rules
		{NetUDP, health.ClassPath, VerdictDown},
	} {
		if got := classVerdict(c.net, c.cls); got != c.want {
			t.Errorf("%s/%s: %v, want %v", c.net, c.cls, got, c.want)
		}
	}
}

// memberVerdict rows, first match wins.
func TestMemberVerdictRows(t *testing.T) {
	h := newH(t)
	v := h.v
	h.tcp("ts-exit", health.ClassPath)
	h.step() // round open
	ns, r := &v.TCP, v.TCP.Round
	if r == nil {
		t.Fatal("no round")
	}
	get := func(tag string) (Verdict, string) {
		return v.memberVerdict(ns, r, ns.path(tag), h.now)
	}
	check := func(tag string, want Verdict, why string) {
		t.Helper()
		got, reason := get(tag)
		if got != want || !strings.Contains(reason, why) {
			t.Errorf("%s: %v (%s), want %v (%s)", tag, got, reason, want, why)
		}
	}
	check("ts-nano", VerdictPending, "")
	// Fresh results.
	h.obs(NetTCP, "ts-nano", health.ClassUnknown, "budget-exhausted")
	check("ts-nano", VerdictDown, "unknown")
	h.tcp("proxy-welcome", health.ClassTarget)
	check("proxy-welcome", VerdictAlive, "target")
	h.tcp("utri-ssh", health.ClassLocal)
	check("utri-ssh", VerdictNoEvidence, "local")
	// A stale result does not count.
	h.at(3 * time.Minute)
	check("ts-nano", VerdictPending, "")
	h.at(0)
	// Misrouted: a target-class result over a sticky leak is down; the leak
	// does not need a result in this round.
	ns.path("proxy-welcome").LeakUntil = h.now.Add(time.Minute)
	check("proxy-welcome", VerdictDown, "misrouted")
	// A fresh pass wins over a leak older than the pass (the pass clears it).
	ns.path("proxy-welcome").LeakUntil = time.Time{}
	h.tcp("proxy-welcome", health.ClassOK)
	check("proxy-welcome", VerdictUp, "")
	// Kernel rejection first, whatever the data says.
	v.KernelRejected = map[string]string{"proxy-welcome": "fwmark"}
	check("proxy-welcome", VerdictDown, "kernel-route")
	v.KernelRejected = nil
	// Self-check disabled is no evidence (a config error), even with the gate
	// rejection the owner derives from it.
	v.SelfDisabled["ts-exit"] = "testroute"
	v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	delete(r.Results, "ts-exit")
	check("ts-exit", VerdictNoEvidence, "selfcheck")
	delete(v.SelfDisabled, "ts-exit")
	// Tailnet gate rejected: down, unless a probe is still in flight.
	check("ts-exit", VerdictDown, "gate-rejected")
	ns.Inflight["ts-exit"] = inflight{}
	check("ts-exit", VerdictPending, "in flight")
	delete(ns.Inflight, "ts-exit")
}

func TestMemberVerdictUtriRows(t *testing.T) {
	h := newH(t)
	v := h.v
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	ns, r := &v.TCP, v.TCP.Round
	u := ns.path("utri-ssh")
	get := func() (Verdict, string) { return v.memberVerdict(ns, r, u, h.now) }
	if vd, _ := get(); vd != VerdictPending {
		t.Fatalf("idle utri: %v", vd)
	}
	// A recent acquisition failure of this generation is down without any
	// result in the round (it may predate the round).
	v.Utri.FailAt, v.Utri.FailGen = h.now.Add(-30*time.Second), v.Gen
	if vd, why := get(); vd != VerdictDown || why != "acquire-failed" {
		t.Fatalf("recent failure: %v %s", vd, why)
	}
	// Older than max_age, or from another generation: no evidence either way.
	v.Utri.FailAt = h.now.Add(-v.Params.MaxAge - time.Second)
	if vd, _ := get(); vd != VerdictPending {
		t.Fatalf("old failure: %v", vd)
	}
	v.Utri.FailAt, v.Utri.FailGen = h.now.Add(-time.Second), health.Gen{Xray: "other", Endpoint: 1}
	if vd, _ := get(); vd != VerdictPending {
		t.Fatalf("other generation failure: %v", vd)
	}
	v.Utri.FailAt = time.Time{}
	// An acquisition in flight is pending for ready_timeout, then down.
	v.Utri.Attempting, v.Utri.AttemptAt = true, h.now
	if vd, why := get(); vd != VerdictPending || why != "acquiring" {
		t.Fatalf("acquiring: %v %s", vd, why)
	}
	h.at(time.Minute)
	if vd, why := get(); vd != VerdictDown || why != "utri-not-ready" {
		t.Fatalf("stuck acquisition: %v %s", vd, why)
	}
}

// R-L1: a failover round waits for a higher-ranked candidate that has no
// result for one probe budget, then takes the best passing lower one.
func TestFailoverRankWaitIsBounded(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.KernelRejected = map[string]string{"ts-exit": "fwmark"} // no confirmation to wait for
	h.step()                                                    // round opens, candidates dispatched
	h.at(2 * time.Second)
	h.tcp("utri-ssh", health.ClassOK) // the slowest candidate passes first
	h.tcp("proxy-welcome", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("took the first passing candidate over a pending higher-ranked one: %v", s)
	}
	h.at(14 * time.Second)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("switched before the wait bound: %v", s)
	}
	h.at(16 * time.Second)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "utri-ssh" {
		t.Fatalf("want utri-ssh after the bound: %v", s)
	}
}

func TestFailoverPicksHighestPassing(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.KernelRejected = map[string]string{"ts-exit": "fwmark"}
	h.step()
	h.at(2 * time.Second)
	h.tcp("utri-ssh", health.ClassOK)
	h.tcp("proxy-welcome", health.ClassPath)
	h.step()
	h.at(5 * time.Second)
	h.tcp("ts-nano", health.ClassOK)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("want ts-nano over a faster utri: %v", s)
	}
}

// A confirmation that proves the transport (target class) or cannot judge
// (local) closes the round with an alert; the selection holds and the round
// does not reopen until a new down result arrives.
func TestConfirmAliveOrLocalClosesRound(t *testing.T) {
	for _, c := range []struct {
		cls   health.Class
		why   string
		alert string
	}{
		{health.ClassTarget, "transport-alive", "confirm-transport-alive"},
		{health.ClassLocal, "local", "confirm-local"},
	} {
		h := newH(t)
		h.v.Utri.State = UtriReady
		h.tcp("ts-exit", health.ClassPath)
		h.step()
		h.at(15 * time.Second)
		h.step() // confirmation probe
		h.at(16 * time.Second)
		h.tcp("ts-exit", c.cls)
		acts := h.step()
		cl := of[CloseRound](acts)
		if len(cl) != 1 || cl[0].Reason != c.why {
			t.Fatalf("%v: %v", c.cls, acts)
		}
		if a := of[Alert](acts); len(a) != 1 || a[0].Kind != c.alert {
			t.Fatalf("%v: alerts %v", c.cls, a)
		}
		if h.v.TCP.Selected != "ts-exit" || h.v.TCP.Round != nil {
			t.Fatalf("%v: selection %s round %v", c.cls, h.v.TCP.Selected, h.v.TCP.Round)
		}
		h.at(17 * time.Second)
		if again := h.step(); len(of[OpenRound](again)) != 0 {
			t.Fatalf("%v: the round reopened on the same evidence: %v", c.cls, again)
		}
	}
}

// !X or !I hold the decision with a local-down alert naming what failed; with
// both fresh the decision proceeds.
func TestRouterCheckHoldsFailOpen(t *testing.T) {
	h := failOpenSetup(t)
	h.v.RouterCheck = true
	h.at(2 * time.Second)
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.tcp("proxy-welcome", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	if len(switches(acts, NetTCP)) != 0 {
		t.Fatalf("failed open without router evidence: %v", acts)
	}
	a := of[Alert](acts)
	if len(a) != 1 || a[0].Kind != LocalDownAlert || !strings.Contains(a[0].Detail, "xray-api+probe-inbound") {
		t.Fatalf("want local-down naming both: %v", acts)
	}
	// The held round restarts: confirm again, then decide. Xray fresh, inbound
	// stale: only the inbound is named.
	redecide := func(at time.Duration) []Action {
		h.at(at)
		h.step() // candidates and the confirmation probe
		for _, tag := range []string{"ts-exit", "ts-nano", "proxy-welcome", "utri-ssh"} {
			h.tcp(tag, health.ClassPath)
		}
		return h.step()
	}
	h.v.SetXrayOK(t0.Add(31 * time.Second))
	acts = redecide(31 * time.Second)
	if a := of[Alert](acts); len(a) != 1 || !strings.Contains(a[0].Detail, "probe-inbound") || strings.Contains(a[0].Detail, "xray-api") {
		t.Fatalf("%v", acts)
	}
	h.v.SetXrayOK(t0.Add(46 * time.Second))
	h.v.InboundAt = t0.Add(46 * time.Second)
	if s := switches(redecide(46*time.Second), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("no fail-open with fresh router checks: %v", s)
	}
}

func TestInboundObservedByTCPProbe(t *testing.T) {
	h := newH(t)
	o := health.Observation{Path: "ts-exit", Net: NetTCP, Class: health.ClassUnknown, At: h.now, Gen: h.v.Gen, Inbound: true}
	h.v.Observe(o, h.now)
	if h.v.InboundAt != h.now {
		t.Fatal("inbound not recorded")
	}
	h.v.SetGen(health.Gen{Xray: "200", Endpoint: 1}, h.now)
	if !h.v.InboundAt.IsZero() || !h.v.XrayOKAt.IsZero() {
		t.Fatal("a new generation must void the router evidence")
	}
}

// A utri acquisition failure recorded before the round (inside max_age, same
// generation) resolves the member as down without a result in the round, so
// the decision does not wait for the host-key back-off.
func TestFailOpenDoesNotWaitForUtriBackoff(t *testing.T) {
	h := newH(t)
	h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.TCP.Selected = "proxy-welcome"
	h.v.Utri.FailAt, h.v.Utri.FailGen = h.now.Add(-20*time.Second), h.v.Gen
	h.tcp("proxy-welcome", health.ClassPath)
	h.step()
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("proxy-welcome", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("decision waited for utri: %v", s)
	}
}

func TestUtriAcquireNow(t *testing.T) {
	h := newH(t)
	if h.v.UtriAcquireNow(h.now) {
		t.Fatal("no round")
	}
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	if !h.v.UtriAcquireNow(h.now) {
		t.Fatal("a failover round with an untested utri candidate must acquire now")
	}
	h.v.Utri.FailAt, h.v.Utri.FailGen = h.now, h.v.Gen
	if h.v.UtriAcquireNow(h.now) {
		t.Fatal("after a failure the back-off applies again")
	}
}

// The held alert fires only after 120 s down, only on TCP, not during a WAN
// outage and never in fail-open.
func TestHeldAlertConditions(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	n := func() int {
		c := 0
		for _, a := range of[Alert](h.step()) {
			if a.Kind == SelectedDownHeldAlert {
				c++
			}
		}
		return c
	}
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	h.v.Apply(MarkDown{Net: NetTCP}, h.now)
	h.at(HeldAfter - time.Second)
	if n() != 0 {
		t.Fatal("alert too early")
	}
	h.at(HeldAfter + time.Second)
	h.v.SetWAN(false, h.now)
	if n() != 0 {
		t.Fatal("alert during a WAN outage")
	}
	h.v.WAN = WANVerdict{}
	if n() != 1 {
		t.Fatal("alert missing")
	}
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	if !h.v.TCP.DownSince.IsZero() || n() != 0 {
		t.Fatal("a switch must clear the down time")
	}
}

// Review finding 10: a selected path whose newest verdict is alive (a target
// error over a working transport) is not paged as down-held, and the down
// time is cleared by an Alive or Up result.
func TestHeldAlertNotForAliveSelected(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	held := func() int {
		c := 0
		for _, a := range of[Alert](h.step()) {
			if a.Kind == SelectedDownHeldAlert {
				c++
			}
		}
		return c
	}
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	h.v.Apply(MarkDown{Net: NetTCP}, h.now)
	h.at(HeldAfter - 10*time.Second)
	h.tcp("ts-exit", health.ClassTarget)
	if !h.v.TCP.DownSince.IsZero() {
		t.Fatal("an alive result must clear the down time")
	}
	h.at(HeldAfter + time.Second)
	if held() != 0 {
		t.Fatal("paged down-held for an alive selected path")
	}
	// Even if the down time were still set, the newest verdict decides.
	h.v.TCP.DownSince = t0
	if held() != 0 {
		t.Fatal("paged down-held while the newest verdict is alive")
	}
	h.tcp("ts-exit", health.ClassPath)
	if held() != 1 {
		t.Fatal("a path verdict must page again")
	}
}

// Review finding 2: a local (no-evidence) TCP result of the selected path in
// steady state keeps the selection, switches the active probe to the fast
// cadence and asks for a local-down alert.
func TestSteadyLocalVerdictFastCadenceAndAlert(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	// A probe of the selected path is in flight (as dispatched by the active tick).
	h.step()
	h.at(time.Second)
	h.obs(NetTCP, "ts-exit", health.ClassLocal, "probe-inbound-down")
	if !h.v.TCP.NextActive.Equal(h.now.Add(h.v.Cfg.Intervals.Fast.D())) {
		t.Fatalf("next active probe in %v, want the fast cadence %v", h.v.TCP.NextActive.Sub(h.now), h.v.Cfg.Intervals.Fast.D())
	}
	acts := h.step()
	n := 0
	for _, a := range of[Alert](acts) {
		if a.Kind == LocalDownAlert {
			n++
		}
	}
	if n != 1 || len(switches(acts, NetTCP)) != 0 || h.v.TCP.Selected != "ts-exit" {
		t.Fatalf("local verdict: %d alerts, acts %v", n, acts)
	}
	// A pass returns to the normal cadence and stops the alert.
	h.at(20 * time.Second)
	h.step()
	h.tcp("ts-exit", health.ClassOK)
	if h.v.TCP.LocalFast {
		t.Fatal("fast cadence kept after a pass")
	}
	for _, a := range of[Alert](h.step()) {
		if a.Kind == LocalDownAlert {
			t.Fatal("local-down after a pass")
		}
	}
}
