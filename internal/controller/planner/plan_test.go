package planner

import (
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func tags(ps []*health.Path) []string {
	var o []string
	for _, p := range ps {
		o = append(o, p.Tag)
	}
	return o
}

func TestOrderDERP(t *testing.T) {
	cases := []struct {
		name  string
		relay bool
		net   string
		want  []string
	}{
		{"direct tcp", false, NetTCP, []string{"ts-exit", "ts-nano", "proxy-welcome", "utri-ssh"}},
		{"relay tcp: tailnet below vision, above last_resort", true, NetTCP, []string{"proxy-welcome", "ts-exit", "ts-nano", "utri-ssh"}},
		{"direct udp has no utri", false, NetUDP, []string{"ts-exit", "ts-nano", "proxy-welcome"}},
		{"relay udp", true, NetUDP, []string{"proxy-welcome", "ts-exit", "ts-nano"}},
	}
	for _, c := range cases {
		h := newH(t)
		h.v.DERPRelay = c.relay
		if got := tags(h.v.Order(h.v.net(c.net))); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestUDPNeverSelectsUtri(t *testing.T) {
	h := newH(t)
	for _, p := range h.v.UDP.Chain {
		if p.Tag == "utri-ssh" {
			t.Fatal("utri-ssh in UDP chain")
		}
	}
	h.v.Utri.State = UtriReady
	h.tcp("ts-exit", health.ClassOK)
	for i := 0; i < UDPTimeoutN; i++ {
		h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	}
	acts := h.step()
	for _, p := range of[ProbeAction](acts) {
		if p.Net == NetUDP && p.Path == "utri-ssh" {
			t.Fatal("UDP probed utri")
		}
	}
}

func TestActiveCadenceJitterAndFast(t *testing.T) {
	h := newH(t)
	acts := h.step()
	if !probeSet(acts, NetTCP, ReasonActive)["ts-exit"] {
		t.Fatalf("first active probe: %v", acts)
	}
	h.at(3 * time.Second)
	h.tcp("ts-exit", health.ClassOK)
	d := h.v.TCP.NextActive.Sub(h.now)
	if d < 54*time.Second || d > 66*time.Second {
		t.Fatalf("jitter out of +-10%%: %v", d)
	}
	if d == 60*time.Second {
		t.Fatalf("expected jitter, got exact interval")
	}
	h.at(10 * time.Second)
	if len(probeSet(h.step(), NetTCP, ReasonActive)) != 0 {
		t.Fatal("probed before due")
	}
	h.now = h.v.TCP.NextActive
	if !probeSet(h.step(), NetTCP, ReasonActive)["ts-exit"] {
		t.Fatal("not probed when due")
	}
	// Fast cadence (degraded / just after a switch) has no jitter.
	h.v.TCP.FastAfterSwitch = true
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "ts-nano"}, h.now)
	if got := h.v.TCP.NextActive.Sub(h.now); got != 15*time.Second {
		t.Fatalf("fast interval %v", got)
	}
	h.v.TCP.Inflight = map[string]inflight{}
	p := h.v.TCP.path("ts-nano")
	p.Degraded = true
	h.v.Apply(ProbeAction{Net: NetTCP, Path: "ts-nano", Reason: ReasonActive}, h.now)
	h.tcp("ts-nano", health.ClassOK) // OK clears FastAfterSwitch; Degraded is cleared too -> normal
	if d := h.v.TCP.NextActive.Sub(h.now); d < 54*time.Second {
		t.Fatalf("normal after healthy: %v", d)
	}
}

func TestNextIsPure(t *testing.T) {
	h := newH(t)
	h.tcp("ts-exit", health.ClassPath)
	a1 := Next(*h.v, h.now)
	a2 := Next(*h.v, h.now)
	if !reflect.DeepEqual(a1, a2) || h.v.TCP.Round != nil || len(h.v.TCP.Inflight) != 0 {
		t.Fatal("Next mutated the view or is not deterministic")
	}
}

// openFailover returns a harness whose TCP active (ts-exit) just failed.
func openFailover(t *testing.T, utriReady bool) (*hh, []Action) {
	h := newH(t)
	if utriReady {
		h.v.Utri.State = UtriReady
	}
	h.tcp("ts-exit", health.ClassPath)
	return h, h.step()
}

func TestFailoverRoundOpensAndSchedulesConfirmation(t *testing.T) {
	h, acts := openFailover(t, false)
	if len(of[OpenRound](acts)) != 1 || of[OpenRound](acts)[0].Kind != RoundFailover {
		t.Fatalf("no failover round: %v", acts)
	}
	got := probeSet(acts, NetTCP, ReasonCandidate)
	if !got["ts-nano"] || !got["proxy-welcome"] || got["utri-ssh"] || got["ts-exit"] {
		t.Fatalf("candidates %v", got)
	}
	if len(probeSet(acts, NetTCP, ReasonConfirm)) != 0 {
		t.Fatal("confirmation probe sent before +15 s")
	}
	if got := Leases(h.v, false, false); len(got) != 1 || !got[keyPrewarm] {
		t.Fatalf("utri prewarm lease set: %v", got)
	}
	var sched time.Time
	for _, s := range of[ScheduleAt](acts) {
		if s.What == "confirm" {
			sched = s.At
		}
	}
	if !sched.Equal(h.now.Add(15 * time.Second)) {
		t.Fatalf("confirm scheduled at %v", sched)
	}
	// No duplicate round or probes on a second Next.
	if again := h.step(); len(of[OpenRound](again)) != 0 || len(of[ProbeAction](again)) != 0 {
		t.Fatalf("duplicate dispatch: %v", again)
	}
	h.at(15 * time.Second)
	if !probeSet(h.step(), NetTCP, ReasonConfirm)["ts-exit"] {
		t.Fatal("no confirmation at +15 s")
	}
}

func TestFailoverHighestPassedWinsAfterConfirmFails(t *testing.T) {
	h, _ := openFailover(t, true)
	h.at(2 * time.Second)
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("proxy-welcome", health.ClassOK)
	h.at(3 * time.Second)
	h.tcp("utri-ssh", health.ClassOK) // lower than proxy-welcome
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("switched before confirmation: %v", s)
	}
	h.at(15 * time.Second)
	h.step() // confirm probe
	h.at(20 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	s := switches(acts, NetTCP)
	if len(s) != 1 || s[0].To != "proxy-welcome" || s[0].From != "ts-exit" || s[0].Reason != SwitchFailover {
		t.Fatalf("switch %+v", s)
	}
	if got := Leases(h.v, false, false); len(got) != 0 {
		t.Fatalf("prewarm still wanted after the switch: %v", got)
	}
	if h.v.TCP.Selected != "proxy-welcome" || h.v.TCP.Round != nil {
		t.Fatal("state not applied")
	}
}

func TestFailoverParallelCandidatesHigherBeatsLower(t *testing.T) {
	h, _ := openFailover(t, true)
	h.tcp("proxy-welcome", health.ClassOK)
	h.tcp("ts-nano", health.ClassOK)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("%v", s)
	}
}

func TestConfirmationPassClosesRoundNoSwitch(t *testing.T) {
	h, _ := openFailover(t, false)
	h.tcp("ts-nano", health.ClassOK)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassOK)
	acts := h.step()
	if len(switches(acts, NetTCP)) != 0 || len(of[CloseRound](acts)) != 1 || of[CloseRound](acts)[0].Reason != "false-alarm" {
		t.Fatalf("%v", acts)
	}
	if got := Leases(h.v, false, false); len(got) != 0 {
		t.Fatalf("prewarm lease kept after false alarm: %v", got)
	}
	if got := h.v.TCP.NextActive.Sub(h.now); got != 15*time.Second {
		t.Fatalf("fast cadence after false alarm: %v", got)
	}
}

func TestGateRejectedSkipsTailnetUnknownKeepsEligible(t *testing.T) {
	for _, k := range []tsapi.Kind{tsapi.Unknown, tsapi.Unverified, tsapi.Eligible, tsapi.Rejected} {
		h := newH(t)
		h.v.Utri.State = UtriReady
		h.v.TCP.Selected = "proxy-welcome"
		h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: k}
		h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: k}
		h.tcp("proxy-welcome", health.ClassPath)
		got := probeSet(h.step(), NetTCP, ReasonCandidate)
		if tailnetTested := got["ts-exit"] && got["ts-nano"]; tailnetTested == (k == tsapi.Rejected) {
			t.Errorf("%v: tailnet candidates tested=%v", k, tailnetTested)
		}
		if !got["utri-ssh"] {
			t.Errorf("%v: utri not tested", k)
		}
	}
}

func TestDataBeatsGate(t *testing.T) {
	h := newH(t)
	p := h.v.TCP.path("ts-nano")
	p.GateRejected("peer absent")
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Unknown}
	if !h.v.testable(p, h.now, false) {
		t.Fatal("Unknown verdict must keep an Unavailable-state Tailnet path testable")
	}
	h.v.TCP.Selected = "proxy-welcome"
	h.tcp("ts-nano", health.ClassOK)
	if p.State != health.Healthy {
		t.Fatalf("fresh pass did not clear Unavailable: %v", p.State)
	}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	if h.v.testable(p, h.now, false) {
		t.Fatal("Rejected must skip")
	}
}

func TestFlakyDemotesWithoutConfirmation(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	for _, c := range []health.Class{health.ClassPath, health.ClassOK, health.ClassPath, health.ClassOK, health.ClassPath} {
		h.now = h.now.Add(time.Second)
		h.tcp("ts-exit", c)
	}
	p := h.v.TCP.path("ts-exit")
	if _, fs := p.Ledger.Streak(); p.State != health.Failed || fs != 1 {
		t.Fatalf("setup: state %v streak %d", p.State, fs)
	}
	acts := h.step()
	if or := of[OpenRound](acts); len(or) != 1 || or[0].Kind != RoundFlaky {
		t.Fatalf("%v", acts)
	}
	if len(probeSet(acts, NetTCP, ReasonConfirm)) != 0 {
		t.Fatal("flaky round must not send a confirmation probe")
	}
	h.now = h.now.Add(time.Second)
	h.tcp("ts-nano", health.ClassOK)
	h.tcp("proxy-welcome", health.ClassOK)
	h.tcp("utri-ssh", health.ClassOK)
	s := switches(h.step(), NetTCP)
	if len(s) != 1 || s[0].To != "ts-nano" || s[0].Reason != SwitchFlaky {
		t.Fatalf("%+v", s)
	}
}

func TestFlakyNeverFailsOpen(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	for _, c := range []health.Class{health.ClassPath, health.ClassOK, health.ClassPath, health.ClassOK, health.ClassPath} {
		h.now = h.now.Add(time.Second)
		h.tcp("ts-exit", c)
	}
	h.step()
	for _, tg := range []string{"ts-nano", "proxy-welcome", "utri-ssh"} {
		h.tcp(tg, health.ClassPath)
	}
	acts := h.step()
	if len(switches(acts, NetTCP)) != 0 || len(of[Alert](acts)) != 1 {
		t.Fatalf("%v", acts)
	}
}

func TestEgressLeakCountsTowardFailStreak(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.obs(NetTCP, "ts-exit", health.ClassPath, EgressLeakReason)
	h.step()
	h.tcp("ts-nano", health.ClassOK)
	h.at(15 * time.Second)
	h.step()
	h.obs(NetTCP, "ts-exit", health.ClassPath, EgressLeakReason)
	if p := h.v.TCP.path("ts-exit"); p.State != health.Failed {
		t.Fatalf("state %v", p.State)
	}
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("%v", s)
	}
}

// failOpenSetup fails ts-exit with proxy-welcome in back-off.
func failOpenSetup(t *testing.T) *hh {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.setBackoff(NetTCP, "proxy-welcome")
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	return h
}

func TestFailOpenReusesRoundResultsAndTestsOnlyMissing(t *testing.T) {
	h := failOpenSetup(t)
	h.at(2 * time.Second)
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	fo := probeSet(acts, NetTCP, ReasonFailOpen)
	if len(fo) != 1 || !fo["proxy-welcome"] {
		t.Fatalf("fail-open must test only the member without a result (ignoring back-off): %v", fo)
	}
	if len(switches(acts, NetTCP)) != 0 {
		t.Fatal("switched before every member had a result")
	}
	h.at(20 * time.Second)
	h.tcp("proxy-welcome", health.ClassPath)
	acts = h.step()
	s := switches(acts, NetTCP)
	if len(s) != 1 || s[0].To != "direct" || s[0].Reason != SwitchFailOpen {
		t.Fatalf("%v", acts)
	}
	// UDP follows TCP fail-open in the same batch.
	if u := switches(acts, NetUDP); len(u) != 1 || u[0].To != "direct" {
		t.Fatalf("udp did not follow: %v", acts)
	}
}

func TestFailOpenBlockedByNonPathResults(t *testing.T) {
	for _, blocker := range []health.Class{health.ClassTarget, health.ClassLocal} {
		h := failOpenSetup(t)
		h.at(2 * time.Second)
		h.tcp("ts-nano", health.ClassPath)
		h.tcp("utri-ssh", blocker)
		h.at(15 * time.Second)
		h.step()
		h.at(16 * time.Second)
		h.tcp("ts-exit", health.ClassPath)
		h.step()
		h.at(20 * time.Second)
		h.tcp("proxy-welcome", health.ClassPath)
		acts := h.step()
		if len(switches(acts, NetTCP)) != 0 {
			t.Fatalf("%v: failed open on a non-path result", blocker)
		}
		if a := of[Alert](acts); len(a) != 1 || a[0].Kind != "fail-open-blocked" {
			t.Fatalf("%v: %v", blocker, acts)
		}
		if h.v.TCP.Selected != "ts-exit" {
			t.Fatal("selection must hold")
		}
		if again := h.step(); len(of[Alert](again)) != 0 {
			t.Fatal("alert repeated")
		}
	}
}

func TestFailOpenCountsGateRejectionAsPathFailure(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	if p := probeSet(acts, NetTCP, ReasonCandidate); p["ts-nano"] {
		t.Fatal("rejected tailnet path probed")
	}
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("%v", s)
	}
}

// A failed utri acquisition reaches the planner as a path observation stamped
// with the round it was attempted for (no latched gate flag).
func TestUtriAcquireFailureCountsAsPathFailure(t *testing.T) {
	h := newH(t)
	h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.TCP.Selected = "proxy-welcome"
	h.tcp("proxy-welcome", health.ClassPath)
	h.step()
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("round with a utri candidate must want the prewarm lease")
	}
	h.at(2 * time.Second)
	h.tcp("utri-ssh", health.ClassPath) // the owner's acquire-failure observation
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("proxy-welcome", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("%v", s)
	}
}

// An unknown TCP result is down evidence like a path result: a probe that
// ended without a verdict means the path did not answer in time.
func TestFailOpenUnknownCountsAsDown(t *testing.T) {
	h := failOpenSetup(t)
	h.at(2 * time.Second)
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("utri-ssh", health.ClassUnknown)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassUnknown)
	h.at(20 * time.Second)
	h.step()
	h.tcp("proxy-welcome", health.ClassUnknown)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("want fail-open on unknown results: %v", s)
	}
}

// The owner reports every utri acquisition failure, a local launch error
// included, as a path-class observation (owner decision 2026-12-16): a session
// that cannot be brought up carries no traffic. The local cause stays visible
// in the reason.
func TestUtriLocalObservationHoldsSelection(t *testing.T) {
	h := newH(t)
	h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.TCP.Selected = "proxy-welcome"
	h.tcp("proxy-welcome", health.ClassPath)
	h.step()
	h.at(2 * time.Second)
	h.obs(NetTCP, "utri-ssh", health.ClassPath, "utri-local")
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("proxy-welcome", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("a local acquisition error must count as down: %v", s)
	}
}

// A local PROBE result (the probe inbound is down) is no evidence: it holds.
func TestLocalProbeResultHoldsFailOpen(t *testing.T) {
	h := newH(t)
	h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.v.TCP.Selected = "proxy-welcome"
	h.tcp("proxy-welcome", health.ClassPath)
	h.step()
	h.at(2 * time.Second)
	h.tcp("utri-ssh", health.ClassLocal)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("proxy-welcome", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("failed open on a local probe result: %v", s)
	}
}

// A utri path disabled by the self-check is gate-rejected like a Tailnet one.
func TestUtriSelfcheckDisabledIsGateRejected(t *testing.T) {
	h := newH(t)
	h.v.Gate["utri-ssh"] = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "selfcheck"}
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	if probeSet(acts, NetTCP, ReasonCandidate)["utri-ssh"] {
		t.Fatal("rejected utri probed")
	}
	if !h.v.rejected(h.v.TCP.path("utri-ssh")) {
		t.Fatal("utri not rejected")
	}
}

func TestLeavingFailOpenOnFirstPass(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Apply(Switch{Net: NetUDP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.at(15 * time.Second)
	h.setBackoff(NetTCP, "proxy-welcome")
	acts := h.step()
	got := probeSet(acts, NetTCP, ReasonFailOpen)
	if !got["ts-exit"] || !got["ts-nano"] || !got["utri-ssh"] || got["proxy-welcome"] {
		t.Fatalf("fail-open candidates (back-off respected here): %v", got)
	}
	// ADR 4: the first passing VPN test leaves fail-open at once, without
	// waiting for the higher-ranked probes still in flight.
	h.tcp("utri-ssh", health.ClassOK)
	acts = h.step()
	s := switches(acts, NetTCP)
	if len(s) != 1 || s[0].To != "utri-ssh" || s[0].Reason != SwitchFailOpenRecover || s[0].From != "direct" {
		t.Fatalf("%v", acts)
	}
	if got := Leases(h.v, false, false); !got[keySel] {
		t.Fatalf("no TCP lease for utri selection: %v", got)
	}
}

func TestFailOpenCadenceFastThenSlow(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct"}, h.now)
	h.v.TCP.Inflight = map[string]inflight{} // probes of the failover round are gone
	for i := 1; i <= 3; i++ {
		h.at(time.Duration(i*15) * time.Second)
		acts := h.step()
		opened := 0
		for _, o := range of[OpenRound](acts) {
			if o.Net == NetTCP {
				opened++
			}
		}
		if opened != 1 {
			t.Fatalf("round %d not opened: %v", i, acts)
		}
		for _, tg := range []string{"ts-exit", "ts-nano", "utri-ssh"} {
			h.tcp(tg, health.ClassPath)
		}
		h.tcp("proxy-welcome", health.ClassPath)
		h.step() // closes (no pass)
		if got := h.v.TCP.NextFailOpenRound.Sub(h.now); got != 15*time.Second {
			t.Fatalf("fast cadence: %v", got)
		}
	}
	h.now = h.v.TCP.FailOpenSince.Add(301 * time.Second)
	h.step()
	for _, tg := range []string{"ts-exit", "ts-nano", "utri-ssh", "proxy-welcome"} {
		h.tcp(tg, health.ClassPath)
	}
	h.step()
	if got := h.v.TCP.NextFailOpenRound.Sub(h.now); got != 60*time.Second {
		t.Fatalf("slow cadence after 5 min: %v", got)
	}
}

func TestUDPTimeoutsOpenVPNOnlyRound(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.tcp("ts-exit", health.ClassOK)
	for i := 0; i < UDPTimeoutN-1; i++ {
		h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	}
	if len(of[OpenRound](h.step())) != 0 {
		t.Fatal("opened after only 2 timeouts")
	}
	h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	acts := h.step()
	or := of[OpenRound](acts)
	if len(or) != 1 || or[0].Net != NetUDP || or[0].Kind != RoundUDPTimeout {
		t.Fatalf("%v", acts)
	}
	got := probeSet(acts, NetUDP, ReasonCandidate)
	if !got["ts-nano"] || !got["proxy-welcome"] || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	h.obs(NetUDP, "ts-nano", health.ClassPath, "")
	h.obs(NetUDP, "proxy-welcome", health.ClassPath, "")
	acts = h.step()
	if len(switches(acts, NetUDP)) != 0 || len(of[Alert](acts)) != 1 {
		t.Fatalf("UDP-only outage must never go direct: %v", acts)
	}
	if h.v.UDP.Selected != "ts-exit" || h.v.TCP.Selected != "ts-exit" {
		t.Fatal("selection changed")
	}
}

func TestUDPTimeoutRoundSwitchesToPassingVPNPath(t *testing.T) {
	h := newH(t)
	h.tcp("ts-exit", health.ClassOK)
	for i := 0; i < UDPTimeoutN; i++ {
		h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	}
	h.step()
	h.obs(NetUDP, "ts-nano", health.ClassOK, "")
	h.obs(NetUDP, "proxy-welcome", health.ClassOK, "")
	if s := switches(h.step(), NetUDP); len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("%v", s)
	}
}

func TestUDPTimeoutsIgnoredWhileTCPUnhealthy(t *testing.T) {
	h := newH(t)
	h.tcp("ts-exit", health.ClassPath)
	for i := 0; i < UDPTimeoutN; i++ {
		h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	}
	for _, o := range of[OpenRound](h.step()) {
		if o.Net == NetUDP {
			t.Fatal("UDP round while TCP is failing")
		}
	}
	// A non-timeout result resets the counter.
	h2 := newH(t)
	h2.tcp("ts-exit", health.ClassOK)
	h2.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	h2.obs(NetUDP, "ts-exit", health.ClassOK, "")
	h2.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	if h2.v.UDP.UDPTimeouts != 1 {
		t.Fatal("counter not reset by OK")
	}
}

func TestUDPDirectOnlyWhileTCPFailOpenAndLeavesOnFirstPass(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	// Safety net: UDP follows by state even if its switch was not applied.
	acts := h.step()
	if s := switches(acts, NetUDP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("%v", acts)
	}
	h.at(15 * time.Second)
	h.step() // opens UDP + TCP fail-open rounds
	h.obs(NetUDP, "proxy-welcome", health.ClassOK, "")
	h.obs(NetUDP, "ts-exit", health.ClassPath, "")
	h.obs(NetUDP, "ts-nano", health.ClassPath, "")
	acts = h.step()
	s := switches(acts, NetUDP)
	if len(s) != 1 || s[0].To != "proxy-welcome" || s[0].Reason != SwitchFailOpenRecover {
		t.Fatalf("%v", acts)
	}
	h.at(40 * time.Second) // TCP still in fail-open: UDP must not bounce back
	if s := switches(h.step(), NetUDP); len(s) != 0 {
		t.Fatalf("UDP bounced back into the same episode: %v", s)
	}
}

// recoverySetup: TCP active on utri-ssh, higher paths ts-exit/ts-nano/proxy.
func recoverySetup(t *testing.T) *hh {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.TCP.Selected = "utri-ssh"
	h.v.TCP.NextActive = t0.Add(time.Hour)
	return h
}

func TestRecoveryTestsEveryEligibleHigherPathNotInBackoff(t *testing.T) {
	h := recoverySetup(t)
	h.setBackoff(NetTCP, "proxy-welcome")
	acts := h.step()
	got := probeSet(acts, NetTCP, ReasonRecovery)
	if len(got) != 2 || !got["ts-exit"] || !got["ts-nano"] {
		t.Fatalf("%v", got)
	}
	var wake bool
	for _, s := range of[ScheduleAt](acts) {
		wake = wake || s.What == "recovery-backoff"
	}
	if !wake {
		t.Fatal("no wake for back-off expiry")
	}
	// Standard chain: never more than three higher paths.
	h2 := recoverySetup(t)
	if n := len(probeSet(h2.step(), NetTCP, ReasonRecovery)); n != 3 {
		t.Fatalf("tests %d", n)
	}
}

func TestRecoveryBurstOfThreeSpacedFifteenSeconds(t *testing.T) {
	h := recoverySetup(t)
	h.step()
	h.tcp("ts-exit", health.ClassOK)
	h.tcp("ts-nano", health.ClassOK)
	h.tcp("proxy-welcome", health.ClassPath)
	if len(h.v.TCP.Bursts) != 2 {
		t.Fatalf("bursts %d", len(h.v.TCP.Bursts))
	}
	if got := h.v.TCP.NextRecovery.Sub(h.now); got != 120*time.Second {
		t.Fatalf("recovery cadence on utri-ssh: %v", got)
	}
	h.at(10 * time.Second)
	if n := len(probeSet(h.step(), NetTCP, ReasonBurst)); n != 0 {
		t.Fatal("burst probe before spacing")
	}
	for i, at := range []time.Duration{15, 30} {
		h.at(at * time.Second)
		acts := h.step()
		got := probeSet(acts, NetTCP, ReasonBurst)
		if !got["ts-exit"] || !got["ts-nano"] {
			t.Fatalf("burst %d: %v", i, got)
		}
		if i == 1 {
			// second burst probe of ts-exit fails: its burst is dead.
			h.tcp("ts-exit", health.ClassPath)
			h.tcp("ts-nano", health.ClassOK)
			continue
		}
		h.tcp("ts-exit", health.ClassOK)
		h.tcp("ts-nano", health.ClassOK)
	}
	acts := h.step()
	s := switches(acts, NetTCP)
	if len(s) != 1 || s[0].To != "ts-nano" || s[0].Reason != SwitchFailback {
		t.Fatalf("highest whole-burst path must win: %v", acts)
	}
	if got := Leases(h.v, false, false); len(got) != 0 {
		t.Fatalf("utri TCP lease not dropped on fail-back: %v", got)
	}
	if !Leases(h.v, false, true)[keySel] {
		t.Fatal("lease must stay until Xray runs the new override")
	}
}

func TestRecoveryBurstSwitchesToHighestWholeBurst(t *testing.T) {
	h := recoverySetup(t)
	h.step()
	h.tcp("ts-exit", health.ClassOK)
	h.tcp("ts-nano", health.ClassOK)
	for _, at := range []time.Duration{15, 30} {
		h.at(at * time.Second)
		h.step()
		h.tcp("ts-exit", health.ClassOK)
		h.tcp("ts-nano", health.ClassOK)
	}
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "ts-exit" {
		t.Fatalf("%v", s)
	}
}

func TestRecoveryIntervalsByActiveState(t *testing.T) {
	cases := []struct {
		active string
		want   time.Duration
	}{{"utri-ssh", 120 * time.Second}, {"ts-nano", 120 * time.Second}, {"proxy-welcome", 600 * time.Second}}
	for _, c := range cases {
		h := newH(t)
		h.v.Utri.State = UtriReady
		h.v.TCP.Selected = c.active
		h.v.TCP.NextActive = t0.Add(time.Hour)
		h.step()
		for _, p := range h.v.TCP.Chain {
			if h.v.rank(&h.v.TCP, p.Tag) < h.v.rank(&h.v.TCP, c.active) {
				h.tcp(p.Tag, health.ClassPath)
			}
		}
		if got := h.v.TCP.NextRecovery.Sub(h.now); got != c.want {
			t.Errorf("%s: %v", c.active, got)
		}
	}
}

func TestRecoveryDERPOrdering(t *testing.T) {
	h := newH(t)
	h.v.DERPRelay = true
	h.v.TCP.Selected = "ts-exit"
	h.v.TCP.NextActive = t0.Add(time.Hour)
	got := probeSet(h.step(), NetTCP, ReasonRecovery)
	if len(got) != 1 || !got["proxy-welcome"] {
		t.Fatalf("with DERP only Vision is higher than ts-exit: %v", got)
	}
}

func TestGenerationChangeInvalidatesRoundAndBursts(t *testing.T) {
	h, _ := openFailover(t, true)
	h.tcp("ts-nano", health.ClassOK)
	old := h.v.Gen
	epoch := h.v.TCP.Epoch
	h.v.TCP.Bursts = []*Burst{{Path: "ts-nano"}}
	h.at(time.Second)
	h.v.SetGen(health.Gen{Xray: "101", Endpoint: 1}, h.now)
	if h.v.TCP.Round != nil || h.v.UDP.Round != nil {
		t.Fatalf("round survived the generation change: %+v", h.v.TCP.Round)
	}
	if h.v.TCP.Epoch != epoch+1 || !h.v.TCP.NextActive.Equal(h.now) {
		t.Fatalf("epoch %d (was %d), next active %v", h.v.TCP.Epoch, epoch, h.v.TCP.NextActive)
	}
	if len(h.v.TCP.Bursts) != 0 || len(h.v.TCP.Inflight) != 0 {
		t.Fatal("bursts/inflight kept")
	}
	if h.v.CommitAllowed(old) || !h.v.CommitAllowed(h.v.Gen) {
		t.Fatal("CommitAllowed")
	}
	// A late result from the old generation is dropped and counted.
	ok := h.v.Observe(health.Observation{Path: "ts-nano", Net: NetTCP, Class: health.ClassOK, At: h.now, Gen: old}, h.now)
	if ok || h.v.TCP.path("ts-nano").Discarded != 1 {
		t.Fatal("stale result admitted")
	}
	// The selected path is re-tested at once, under the new generation.
	acts := h.step()
	if got := probeSet(acts, NetTCP, ReasonActive); !got["ts-exit"] {
		t.Fatalf("%v", acts)
	}
	for _, p := range of[ProbeAction](acts) {
		if !p.Gen.Same(h.v.Gen) {
			t.Fatal("probe under stale gen")
		}
	}
}

func TestStaleCandidateResultCannotQualify(t *testing.T) {
	h, _ := openFailover(t, false)
	h.tcp("ts-nano", health.ClassOK)
	h.at(15 * time.Second)
	h.step()
	h.now = t0.Add(200 * time.Second) // ts-nano result now older than max_age
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	if len(switches(acts, NetTCP)) != 0 || !probeSet(acts, NetTCP, ReasonCandidate)["ts-nano"] {
		t.Fatalf("stale result used or not retested: %v", acts)
	}
}

// Planner-level only: it injects completions at fixed times and applies every
// action instantly (no worker queues, API latency or utri start-up). The
// 120 s acceptance proof is the integrated A12 timing test. A silently
// dropping path ends a probe after about 7 s (5 s connect timeout plus the 2 s
// trace transfer), and the direct-WAN check adds up to 6 s to a fail-open.
func TestWorstCaseFailoverTimingWithinBudget(t *testing.T) {
	const probeFail = 7 * time.Second
	const wanCheck = 6 * time.Second
	for _, allFail := range []bool{false, true} {
		h := newH(t)
		h.v.Rand = rand.New(maxSource{})
		h.v.WANCheck = allFail
		h.step()                         // active probe dispatched at t=0
		h.tcp("ts-exit", health.ClassOK) // passes at t=0
		due := h.v.TCP.NextActive
		if d := due.Sub(t0); d < 65*time.Second || d > 66*time.Second {
			t.Fatalf("worst-case jitter: %v", d)
		}
		// Active probe starts at 66 s and fails after probeFail.
		h.now = due
		h.step()
		h.now = due.Add(probeFail)
		h.tcp("ts-exit", health.ClassPath)
		acts := h.step()
		opened := h.now
		if len(of[OpenRound](acts)) != 1 {
			t.Fatal("round not opened at first failure")
		}
		// utri session ready within 10 s of the pre-warm; candidates take probeFail.
		h.now = opened.Add(10 * time.Second)
		h.v.Utri.State = UtriReady
		h.step()
		h.now = opened.Add(probeFail)
		h.tcp("ts-nano", health.ClassPath)
		if allFail {
			h.tcp("proxy-welcome", health.ClassPath)
		} else {
			h.tcp("proxy-welcome", health.ClassOK)
		}
		h.step()
		h.now = opened.Add(15 * time.Second)
		if !probeSet(h.step(), NetTCP, ReasonConfirm)["ts-exit"] {
			t.Fatal("confirmation not sent at +15 s")
		}
		h.now = opened.Add(10*time.Second + probeFail)
		h.tcp("utri-ssh", health.ClassPath)
		h.step()
		h.now = opened.Add(15*time.Second + probeFail) // confirmation fails
		h.tcp("ts-exit", health.ClassPath)
		acts = h.step()
		if allFail {
			if len(of[CheckWAN](acts)) != 1 || len(switches(acts, NetTCP)) != 0 {
				t.Fatalf("want the WAN check first: %v", acts)
			}
			h.now = h.now.Add(wanCheck)
			h.v.SetWAN(true, h.now)
			acts = h.step()
		}
		s := switches(acts, NetTCP)
		if len(s) != 1 {
			t.Fatalf("allFail=%v: no switch: %v", allFail, acts)
		}
		if total := h.now.Sub(t0); total > 105*time.Second {
			t.Fatalf("allFail=%v: switch emitted at %v (> 105 s)", allFail, total)
		}
		t.Logf("allFail=%v: switch at %v after the last pass (%v after the 66 s probe start)", allFail, h.now.Sub(t0), h.now.Sub(t0.Add(66*time.Second)))
		want := "proxy-welcome"
		if allFail {
			want = "direct"
		}
		if s[0].To != want {
			t.Fatalf("allFail=%v: switched to %s", allFail, s[0].To)
		}
	}
}

// PA-F3: the batch that moves TCP out of fail-open also moves UDP out of
// direct, independent of any UDP probe result.
func TestPA_F3_UDPLeavesInSamePassAsTCP(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Apply(Switch{Net: NetUDP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.at(15 * time.Second)
	h.step()
	h.tcp("utri-ssh", health.ClassOK) // UDP has no result at all
	acts := h.step()
	ts, us := switches(acts, NetTCP), switches(acts, NetUDP)
	if len(ts) != 1 || len(us) != 1 || us[0].From != "direct" || us[0].To == "direct" {
		t.Fatalf("tcp=%v udp=%v", ts, us)
	}
}

// Leaving fail-open: the batch lists UDP's move before TCP's, so UDP is
// direct only while TCP is, in the executor's order too.
func TestPlanUDPSwitchPrecedesTCPOnRecovery(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Apply(Switch{Net: NetUDP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.at(15 * time.Second)
	h.step()
	h.tcp("utri-ssh", health.ClassOK)
	acts := h.step()
	ti, ui := -1, -1
	for i, a := range acts {
		if s, ok := a.(Switch); ok && s.From == "direct" {
			if s.Net == NetTCP {
				ti = i
			} else {
				ui = i
			}
		}
	}
	if ti < 0 || ui < 0 || ui > ti {
		t.Fatalf("udp switch at %d, tcp switch at %d, want udp first: %v", ui, ti, acts)
	}
}

// TestDERPClearedPullsRecoveryForward: with the hub peer relayed the shadow
// sits on Vision with the 600 s recovery cadence; when the peer goes direct the
// Tailnet paths rank above it again and are tested at once (ADR 4).
func TestDERPClearedPullsRecoveryForward(t *testing.T) {
	h := newH(t)
	h.v.SetPeer(true, false, h.now)
	h.v.TCP.Selected, h.v.UDP.Selected = "proxy-welcome", "proxy-welcome"
	h.v.TCP.NextActive, h.v.UDP.NextActive = t0.Add(time.Hour), t0.Add(time.Hour)
	h.v.TCP.NextRecovery, h.v.UDP.NextRecovery = t0.Add(600*time.Second), t0.Add(600*time.Second)
	h.at(100 * time.Second)
	if got := probeSet(h.step(), NetTCP, ReasonRecovery); len(got) != 0 {
		t.Fatalf("recovery before its time: %v", got)
	}
	// direct -> relay and relay -> relay change nothing.
	h.v.SetPeer(true, false, h.now)
	if !h.v.TCP.NextRecovery.Equal(t0.Add(600 * time.Second)) {
		t.Fatalf("relay state moved the tick: %v", h.v.TCP.NextRecovery)
	}
	h.v.SetPeer(false, true, h.now) // relay -> direct
	acts := h.step()
	got := probeSet(acts, NetTCP, ReasonRecovery)
	if len(got) != 2 || !got["ts-exit"] || !got["ts-nano"] {
		t.Fatalf("expected an immediate Tailnet recovery tick: %v", got)
	}
	if u := probeSet(acts, NetUDP, ReasonRecovery); !u["ts-exit"] {
		t.Fatalf("udp net not pulled forward: %v", u)
	}
}

func TestDERPClearedIgnoredOnTailnetSelection(t *testing.T) {
	h := newH(t)
	h.v.SetPeer(true, false, h.now)
	h.v.TCP.Selected = "ts-nano"
	want := t0.Add(120 * time.Second)
	h.v.TCP.NextRecovery = want
	h.v.SetPeer(false, true, h.now)
	if !h.v.TCP.NextRecovery.Equal(want) || !h.v.TCP.LastEarlyRecovery.IsZero() {
		t.Fatalf("tailnet selection must not trigger: %v", h.v.TCP.NextRecovery)
	}
	// A peer that was never relayed (or lacks a direct address) is no trigger.
	h.v.TCP.Selected = "proxy-welcome"
	h.v.SetPeer(false, true, h.now)
	h.v.SetPeer(true, false, h.now)
	h.v.SetPeer(false, false, h.now)
	if !h.v.TCP.NextRecovery.Equal(want) {
		t.Fatalf("spurious trigger: %v", h.v.TCP.NextRecovery)
	}
}

// TestDERPClearedRateLimit: flapping relay/direct pulls the tick forward at
// most once per net per 60 s.
func TestDERPClearedRateLimit(t *testing.T) {
	h := newH(t)
	h.v.TCP.Selected = "proxy-welcome"
	far := t0.Add(time.Hour)
	flap := func() {
		h.v.TCP.NextRecovery = far
		h.v.SetPeer(true, false, h.now)
		h.v.SetPeer(false, true, h.now)
	}
	flap()
	if !h.v.TCP.NextRecovery.Equal(h.now) {
		t.Fatalf("first flap did not trigger: %v", h.v.TCP.NextRecovery)
	}
	h.at(30 * time.Second)
	flap()
	if !h.v.TCP.NextRecovery.Equal(far) {
		t.Fatalf("second flap within 60 s triggered: %v", h.v.TCP.NextRecovery)
	}
	h.at(61 * time.Second)
	flap()
	if !h.v.TCP.NextRecovery.Equal(h.now) {
		t.Fatalf("flap after the window did not trigger: %v", h.v.TCP.NextRecovery)
	}
}

// TestBurstTieWaitsForHigherPath: ts-nano's burst completes a moment before
// ts-exit's (both tested in one recovery tick); the switch waits for ts-exit,
// but only for BurstTieWait.
func TestBurstTieWaitsForHigherPath(t *testing.T) {
	h := newH(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.v.TCP.NextActive = t0.Add(time.Hour)
	h.v.TCP.NextRecovery = t0.Add(time.Hour)
	ep := h.v.TCP.Epoch
	h.v.TCP.Bursts = []*Burst{
		{Path: "ts-exit", Need: 3, Passes: 2, NextAt: t0.Add(5 * time.Second), LastPass: t0.Add(-10 * time.Second), Epoch: ep},
		{Path: "ts-nano", Need: 3, Passes: 3, LastPass: t0, Epoch: ep},
	}
	if sw := switches(h.step(), NetTCP); len(sw) != 0 {
		t.Fatalf("switched during a near tie: %+v", sw)
	}
	h.at(31 * time.Second)
	h.v.TCP.Bursts[0].LastPass = h.now // ts-exit still alive, but the wait is over
	h.v.TCP.Bursts[1].LastPass = t0
	sw := switches(h.step(), NetTCP)
	if len(sw) != 1 || sw[0].To != "ts-nano" {
		t.Fatalf("wait did not lapse: %+v", sw)
	}
}

// Review finding 3: a member that is down only because of the sticky leak
// evidence is still probed during fail-open recovery; a clean pass clears the
// leak and leaves direct on that first probe.
func TestFailOpenRecoveryProbesLeakedMember(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Apply(Switch{Net: NetUDP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.v.UDP.Inflight = map[string]inflight{}
	ts := h.v.TCP.path("ts-exit")
	ts.LeakUntil = h.now.Add(h.v.Params.MaxAge)
	// Every other member is down; only ts-exit's leak is left.
	h.at(15 * time.Second)
	acts := h.step()
	got := probeSet(acts, NetTCP, ReasonFailOpen)
	if !got["ts-exit"] {
		t.Fatalf("leaked member not probed in recovery: %v", got)
	}
	// While the probe is in flight the round waits (no no-pass close).
	if len(of[CloseRound](h.step())) != 0 {
		t.Fatal("round closed while the leaked member's probe is in flight")
	}
	h.at(20 * time.Second)
	h.tcp("ts-exit", health.ClassOK)
	if ts.Misrouted(h.now) {
		t.Fatal("a clean pass must clear the leak")
	}
	s := switches(h.step(), NetTCP)
	if len(s) != 1 || s[0].To != "ts-exit" || s[0].From != "direct" || s[0].Reason != SwitchFailOpenRecover {
		t.Fatalf("%v", s)
	}
}

// A kernel-rejected member is never probed (it stays down whatever data says).
func TestFailOpenRecoverySkipsKernelRejected(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.v.KernelRejected = map[string]string{"ts-exit": "fwmark"}
	h.v.TCP.path("ts-exit").LeakUntil = h.now.Add(time.Minute)
	h.at(15 * time.Second)
	if got := probeSet(h.step(), NetTCP, ReasonFailOpen); got["ts-exit"] {
		t.Fatalf("kernel-rejected member probed: %v", got)
	}
}

// R3 L2: a stale failure ratio (an earlier, recovered outage) must not turn a
// fresh silence of a path that had been passing into a "flaky" demotion.
func TestStaleRatioThenFreshSilenceIsFailover(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	seq := []health.Class{health.ClassPath, health.ClassPath, health.ClassPath, health.ClassPath, health.ClassOK, health.ClassOK, health.ClassOK, health.ClassPath}
	for _, c := range seq {
		h.now = h.now.Add(time.Second)
		h.tcp("ts-exit", c)
	}
	p := h.v.TCP.path("ts-exit")
	if _, fs := p.Ledger.Streak(); p.State != health.Failed || fs != 1 {
		t.Fatalf("setup: state %v streak %d", p.State, fs)
	}
	acts := h.step()
	if or := of[OpenRound](acts); len(or) != 1 || or[0].Kind != RoundFailover {
		t.Fatalf("want a failover round, got %v", acts)
	}
}
