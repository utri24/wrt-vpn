package planner

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// A recovery probe is in flight while the DERP ordering changes: the burst it
// starts records the NEW ordering flag, so burstLive holds, yet its path now
// ranks below the active one. It must never be selected, nor keep probing.
func TestBurstDoesNotPromoteLowerRankedPathAfterDERPChange(t *testing.T) {
	h := newH(t)
	h.v.TCP.Selected = "proxy-welcome" // direct order: ts-exit, ts-nano, proxy-welcome
	h.v.TCP.NextActive = t0.Add(time.Hour)
	if got := probeSet(h.step(), NetTCP, ReasonRecovery); !got["ts-exit"] || !got["ts-nano"] {
		t.Fatalf("setup: recovery probes not dispatched: %v", got)
	}
	h.v.DERPRelay = true // relayed: proxy-welcome now outranks both Tailnet paths
	h.tcp("ts-exit", health.ClassOK)
	h.tcp("ts-nano", health.ClassOK)
	for _, at := range []time.Duration{15, 30, 45} {
		h.at(at * time.Second)
		acts := h.step()
		if s := switches(acts, NetTCP); len(s) != 0 {
			t.Fatalf("t+%ds: burst promoted a lower-ranked path: %v", at, s)
		}
		if got := probeSet(acts, NetTCP, ReasonBurst); len(got) != 0 {
			t.Fatalf("t+%ds: bursts of non-outranking paths keep probing: %v", at, got)
		}
	}
	if h.v.TCP.Selected != "proxy-welcome" {
		t.Fatalf("selected=%s", h.v.TCP.Selected)
	}
}
