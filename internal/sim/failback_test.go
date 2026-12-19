package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// slowPass is the worst-case duration of a passing recovery probe: just under
// the Range transfer's own -m (12 s budget - margin - 2 s trace = 9.75 s); a
// slower transfer times out in curl and is not a pass.
const slowPass = 9500 * time.Millisecond

// switchedTo is the time of the first override of bal to tag after at.
func (w *World) switchedAfter(bal, tag string, at time.Time) (time.Time, bool) {
	for _, r := range w.OvHistory(bal) {
		if r.Tag == tag && r.At.After(at) {
			return r.At, true
		}
	}
	return time.Time{}, false
}

// TestTailnetFailbackFromUtri: on utri-ssh, ts-nano recovers right after a
// failed recovery probe (worst phase) and passes slowly (9.5 s); Vision stays
// dead. Fail-back to ts-nano within 6 min.
func TestTailnetFailbackFromUtri(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no failover to utri-ssh: %v", w.OvTags(BalTCP))
	}
	w.Advance(12 * time.Minute) // Vision backs off; ts-nano keeps failing its tests
	w.mustSel("tcp", Utri)
	w.untilProbe("tcp", TsNano, 5*time.Minute) // a failed recovery probe just ended
	w.Heal(TsNano)
	w.Slow(TsNano, slowPass)
	healed := w.Now()
	if _, ok := w.Until(6*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("no fail-back to ts-nano within 6 min; %v", w.OvHistory(BalTCP))
	}
	within(t, "fail-back from utri-ssh", w.Now().Sub(healed), 6*time.Minute)
}

// TestTailnetFailbackFromDirect: the same from fail-open (after the 5 min
// fast period, so the 60 s cadence applies).
func TestTailnetFailbackFromDirect(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano, Vision, Utri)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvTags(BalTCP))
	}
	w.Advance(10 * time.Minute)
	w.mustSel("tcp", Direct)
	w.untilProbe("tcp", TsNano, 5*time.Minute)
	w.Heal(TsNano)
	w.Slow(TsNano, slowPass)
	healed := w.Now()
	if _, ok := w.Until(6*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("no fail-back to ts-nano within 6 min; %v", w.OvHistory(BalTCP))
	}
	within(t, "fail-back from direct", w.Now().Sub(healed), 6*time.Minute)
}

// TestVisionToTailnetFailback: on Vision, higher paths are tested every 600 s;
// the bound is 600 + 3 x 12 + 2 x 15 = 666 s plus overhead, <= 12 min.
func TestVisionToTailnetFailback(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no failover to Vision: %v", w.OvTags(BalTCP))
	}
	w.Advance(15 * time.Minute)
	w.mustSel("tcp", Vision)
	w.untilProbe("tcp", TsNano, 12*time.Minute) // worst phase: a failed test just ended
	w.Heal(TsNano)
	w.Slow(TsNano, slowPass)
	healed := w.Now()
	if _, ok := w.Until(12*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("no fail-back to ts-nano within 12 min; %v", w.OvHistory(BalTCP))
	}
	within(t, "Vision to Tailnet fail-back", w.Now().Sub(healed), 12*time.Minute)
}

// TestFailOpenLeavesOnFirstVPNPass: from direct, the first passing VPN test
// (the lowest path, utri-ssh) is enough: no burst, no wait for higher paths.
func TestFailOpenLeavesOnFirstVPNPass(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano, Vision, Utri)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvTags(BalTCP))
	}
	for _, phase := range []time.Duration{2 * time.Minute, 8 * time.Minute} { // fast period, then the 60 s cadence
		w.Advance(phase)
		w.mustSel("tcp", Direct)
		w.Heal(Utri)
		healed := w.Now()
		limit := 40 * time.Second
		if phase > 5*time.Minute {
			limit = 100 * time.Second
		}
		if _, ok := w.Until(limit, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
			t.Fatalf("still in fail-open %v after the first VPN pass; %v", limit, w.OvHistory(BalTCP))
		}
		within(t, "leave fail-open", w.Now().Sub(healed), limit)
		w.Blackhole(Utri) // go back to dead for the next phase
		if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no second fail-open: %v", w.OvTags(BalTCP))
		}
	}
	// The last event comes from the read that confirms direct: wait for it.
	failOpens := func() int {
		n := 0
		for _, e := range w.Events(state.KindFailOpen) {
			if e.Net == "tcp" {
				n++
			}
		}
		return n
	}
	if _, ok := w.Until(time.Minute, func() bool { return failOpens() >= 3 }); !ok {
		t.Fatalf("tcp fail-open events=%d want 3", failOpens())
	}
	if n := failOpens(); n != 3 {
		t.Fatalf("tcp fail-open events=%d want 3", n)
	}
}
