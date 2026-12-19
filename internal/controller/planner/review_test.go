package planner

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func flakyActive(h *hh) {
	for _, c := range []health.Class{health.ClassPath, health.ClassOK, health.ClassPath, health.ClassOK, health.ClassPath} {
		h.now = h.now.Add(time.Second)
		h.tcp("ts-exit", c)
	}
}

// F1: a probe that passed after dispatch beats a cached gate Rejected.
func TestReview_F1_FreshPassBeatsCachedGateRejection(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.tcp("ts-exit", health.ClassPath)
	h.step() // round opens, ts-nano probed while eligible
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.tcp("ts-nano", health.ClassOK)
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	s := switches(h.step(), NetTCP)
	if len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("want switch to the passing ts-nano, got %v", s)
	}
}

func TestReview_F1_GateRejectionDoesNotMaskNonPathResult(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
	h.tcp("ts-nano", health.ClassTarget)
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("failed open despite a target-class result: %v", s)
	}
}

// F2: a gate-rejected (Unavailable) active path must still be demotable.
func TestReview_F2_UnavailableActiveFailsOverAndOpens(t *testing.T) {
	for _, passing := range []bool{true, false} {
		h := newH(t)
		h.v.Utri.State = UtriReady
		h.v.TCP.path("ts-exit").GateRejected("peer gone")
		h.v.Gate["ts-exit"] = tsapi.Verdict{Kind: tsapi.Rejected}
		h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected}
		h.tcp("ts-exit", health.ClassPath)
		h.step()
		if passing {
			h.tcp("proxy-welcome", health.ClassOK)
		} else {
			h.tcp("proxy-welcome", health.ClassPath)
		}
		h.tcp("utri-ssh", health.ClassPath)
		h.at(15 * time.Second)
		h.step()
		h.at(16 * time.Second)
		h.tcp("ts-exit", health.ClassPath)
		acts := h.step()
		s := switches(acts, NetTCP)
		want := "direct"
		if passing {
			want = "proxy-welcome"
		}
		if len(s) != 1 || s[0].To != want {
			t.Fatalf("passing=%v: want switch to %s, got %v", passing, want, acts)
		}
	}
}

// F3: a flaky round with no fallback keeps probing the active path.
func TestReview_F3_FlakyNoFallbackConvertsToFailover(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	flakyActive(h)
	h.step() // flaky round opens
	for _, tg := range []string{"ts-nano", "proxy-welcome", "utri-ssh"} {
		h.tcp(tg, health.ClassPath)
	}
	h.step() // no candidate; round held
	h.at(30 * time.Second)
	acts := h.step()
	if !probeSet(acts, NetTCP, ReasonActive)["ts-exit"] && !h.v.TCP.busy("ts-exit") {
		t.Fatalf("selected path not probed during the flaky round: %v", acts)
	}
	h.tcp("ts-exit", health.ClassPath) // active streak reaches fail_streak
	acts = h.step()
	if o := of[OpenRound](acts); len(o) != 1 || o[0].Kind != RoundFailover {
		t.Fatalf("flaky round did not convert to failover: %v", acts)
	}
}

func TestReview_F3_FlakyNoFallbackClosesWhenActiveRecovers(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	flakyActive(h)
	h.step()
	for _, tg := range []string{"ts-nano", "proxy-welcome", "utri-ssh"} {
		h.tcp(tg, health.ClassPath)
	}
	h.step()
	h.at(30 * time.Second)
	h.step()
	h.tcp("ts-exit", health.ClassOK)
	acts := h.step()
	if c := of[CloseRound](acts); len(c) != 1 {
		t.Fatalf("flaky round not closed on recovery: %v", acts)
	}
}

// F4 / R2-F2: a utri session lost while the round waits for it is brought
// back by the lease set, never by a latched flag.
func TestReview_F4_UtriWantedWhileFailOpenRoundWaits(t *testing.T) {
	h := newH(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Utri = UtriView{State: UtriNone, LastErrAt: h.now}
	h.at(15 * time.Second)
	acts := h.step()
	if probeSet(acts, NetTCP, ReasonFailOpen)["utri-ssh"] {
		t.Fatalf("utri probed without a session: %v", acts)
	}
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("no prewarm lease for the new fail-open round")
	}
	h.v.Utri.State = UtriReady // acquisition succeeded
	h.tcp("ts-exit", health.ClassPath)
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("proxy-welcome", health.ClassPath)
	h.step() // utri probed now that the session is ready
	h.tcp("utri-ssh", health.ClassOK)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "utri-ssh" {
		t.Fatalf("%v", s)
	}
}

// F5: UDP cannot stay direct once TCP left fail-open.
func TestReview_F5_UDPLeavesDirectWhenTCPLeavesFailOpen(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Apply(Switch{Net: NetUDP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.at(20 * time.Second)
	h.v.Apply(Switch{Net: NetTCP, From: "direct", To: "proxy-welcome", Reason: SwitchFailOpenRecover}, h.now)
	h.v.UDP.Inflight = map[string]inflight{}
	acts := h.step()
	s := switches(acts, NetUDP)
	if len(s) != 1 || s[0].To != "ts-exit" || s[0].From != "direct" {
		t.Fatalf("UDP must return to the highest eligible UDP path: %v", acts)
	}
}

// F6: an expired or order-stale burst never suppresses recovery probes.
func TestReview_F6_StaleBurstDoesNotSuppressRecovery(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.TCP.Selected = "proxy-welcome"
	h.v.TCP.NextActive = t0.Add(time.Hour)
	h.v.TCP.NextRecovery = t0
	h.v.TCP.Bursts = []*Burst{{Path: "ts-nano", Need: 3, Passes: 3, LastPass: t0, Epoch: h.v.TCP.Epoch}}
	h.v.DERPRelay = true // order flip: tailnet now below proxy-welcome
	h.at(20 * time.Second)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("switched on an out-of-order burst: %v", s)
	}
	h.v.DERPRelay = false
	h.at(10 * time.Minute) // burst long expired
	acts := h.step()
	if got := probeSet(acts, NetTCP, ReasonRecovery); !got["ts-nano"] || !got["ts-exit"] {
		t.Fatalf("recovery suppressed by a stale burst: %v", acts)
	}
	h.tcp("ts-nano", health.ClassOK)
	if b := h.v.TCP.burstFor("ts-nano"); b == nil || b.Passes != 1 || !b.LastPass.Equal(h.now) {
		t.Fatalf("fresh pass did not restart the burst: %+v", b)
	}
}

// F7: old-generation failures cannot demote the path in the new generation.
func TestReview_F7_SetGenClearsOldGenerationHealth(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	flakyActive(h)
	if p := h.v.TCP.path("ts-exit"); p.State != health.Failed {
		t.Fatalf("setup: %v", p.State)
	}
	h.v.SetGen(health.Gen{Xray: "100", Endpoint: 2}, h.now)
	acts := h.step()
	if len(of[OpenRound](acts)) != 0 {
		t.Fatalf("round opened on old-generation evidence: %v", acts)
	}
	if st := h.v.TCP.path("ts-exit").State; st == health.Failed {
		t.Fatal("Failed state survived the generation change")
	}
	if !probeSet(acts, NetTCP, ReasonActive)["ts-exit"] {
		t.Fatalf("selected path not re-tested: %v", acts)
	}
}

// F8: only results dispatched under the round's ID enter the round.
func TestReview_F8_ObservationFromOtherDispatchNotAdmitted(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.Apply(ProbeAction{Net: NetTCP, Path: "ts-nano", Reason: ReasonRecovery, Gen: h.v.Gen}, h.now)
	h.tcp("ts-exit", health.ClassPath)
	h.step() // round opens; ts-nano busy with the older recovery probe
	h.at(time.Second)
	h.obsRound(NetTCP, "ts-nano", health.ClassPath, "", 0)
	if _, ok := h.v.TCP.Round.Results["ts-nano"]; ok {
		t.Fatal("result of a probe dispatched before the round entered the round")
	}
	if got := probeSet(h.step(), NetTCP, ReasonCandidate); !got["ts-nano"] {
		t.Fatalf("ts-nano not re-tested under the round: %v", got)
	}
}

// F9: leaving fail-open on the first passing VPN test, immediately.
func TestReview_F9_FailOpenLeavesOnFirstPassWithoutWaiting(t *testing.T) {
	h := failOpenSetup(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.TCP.Inflight = map[string]inflight{}
	h.at(15 * time.Second)
	h.step()
	h.tcp("utri-ssh", health.ClassOK) // ts-exit/ts-nano still in flight
	s := switches(h.step(), NetTCP)
	if len(s) != 1 || s[0].To != "utri-ssh" {
		t.Fatalf("%v", s)
	}
}
