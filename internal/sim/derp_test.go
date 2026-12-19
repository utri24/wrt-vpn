package sim

import (
	"testing"
	"time"
)

// TestDERPClearedReturnsToTsExitQuickly: the hub peer goes relayed, the
// selection moves to Vision (Tailnet paths rank below it on DERP), and when
// the peer is direct again the early recovery tick tests the Tailnet paths at
// once: back on ts-exit within a burst (3 x 15 s spacing) plus the probe
// budget, instead of waiting out the 600 s Vision cadence (<= 12 min).
func TestDERPClearedReturnsToTsExitQuickly(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	w.PeerRelayed(true)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Sel("tcp") == Vision }); !ok {
		t.Fatalf("no move to Vision on DERP: %v", w.OvHistory(BalTCP))
	}
	// Let the 600 s recovery timer be well away from firing.
	w.Advance(30 * time.Second)
	w.mustSel("tcp", Vision)
	cleared := w.Now()
	w.PeerRelayed(false)
	// ts-exit and ts-nano are tested in parallel with equal bursts; the
	// planner waits briefly for the higher burst on a near tie.
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Sel("tcp") == TsExit }); !ok {
		t.Fatalf("no return to ts-exit after DERP cleared: %v", w.OvHistory(BalTCP))
	}
	within(t, "DERP cleared -> ts-exit", w.Now().Sub(cleared), 90*time.Second)
	w.neverDirect("derp flap")
}

// TestFailOpenRecoveryAppliesDERPOrdering: R3 L1. The peer is relayed (Vision
// outranks the Tailnet paths), every path fails (fail-open), then everything
// heals. Leaving fail-open must rank with the current relay state: Vision
// passes in the recovery round and wins, with no ts-exit detour and no
// derp-demote at the next Vision test.
func TestFailOpenRecoveryAppliesDERPOrdering(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.PeerRelayed(true)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Sel("tcp") == Vision }); !ok {
		t.Fatalf("no move to Vision on DERP: %v", w.OvHistory(BalTCP))
	}
	w.Advance(30 * time.Second)
	w.Blackhole(TsExit, TsNano, Vision, Utri)
	if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvHistory(BalTCP))
	}
	w.Advance(30 * time.Second)
	w.Heal(TsExit, TsNano, Vision, Utri)
	if _, ok := w.Until(10*time.Minute, func() bool { return w.Effective(BalTCP) != Direct }); !ok {
		t.Fatalf("no recovery: %v", w.OvHistory(BalTCP))
	}
	h := w.OvHistory(BalTCP)
	if got := h[len(h)-1].Tag; got != Vision {
		t.Fatalf("recovered onto %s with the peer relayed, want %s: %v", got, Vision, h)
	}
	w.Advance(15 * time.Minute)
	if got := w.Sel("tcp"); got != Vision {
		t.Fatalf("selection moved to %s later: %v", got, w.OvHistory(BalTCP))
	}
}
