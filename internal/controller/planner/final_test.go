package planner

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

// FIN-F1: a self-check mismatch is local, never path-failure evidence.
func TestFinal_F1_SelfcheckDisabledBlocksFailOpen(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "selfcheck: testroute"}
	h.v.SelfDisabled["ts-nano"] = "testroute returned x"
	h.tcp("ts-exit", health.ClassPath)
	h.step()
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step()
	if s := switches(acts, NetTCP); len(s) != 0 {
		t.Fatalf("failed open on a self-check disablement: %v", s)
	}
	if a := of[Alert](acts); len(a) != 1 || a[0].Kind != "fail-open-blocked" {
		t.Fatalf("want fail-open-blocked, got %v", acts)
	}
}

// FIN-F3: an in-flight probe of a gate-rejected member blocks fail-open.
func TestFinal_F3_InflightProbeBlocksFailOpen(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.tcp("ts-exit", health.ClassPath)
	acts := h.step() // round opens, ts-nano probed while eligible
	if p := probeSet(acts, NetTCP, ReasonCandidate); !p["ts-nano"] {
		t.Fatalf("ts-nano not probed: %v", acts)
	}
	h.v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected} // probe still in flight
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step()
	h.at(16 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	if s := switches(h.step(), NetTCP); len(s) != 0 {
		t.Fatalf("committed fail-open with a probe in flight: %v", s)
	}
	// The probe completes with a pass: the round now switches to it.
	h.at(17 * time.Second)
	h.tcp("ts-nano", health.ClassOK)
	if s := switches(h.step(), NetTCP); len(s) != 1 || s[0].To != "ts-nano" {
		t.Fatalf("want switch to ts-nano, got %v", s)
	}
}
