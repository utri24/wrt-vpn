package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

func hasRecovery(w *World, reason string) bool {
	for _, e := range w.Events(state.KindRecovery) {
		if e.Reason == reason {
			return true
		}
	}
	return false
}

// TestXrayRestartMidRound: a restart while a failover round is in flight
// makes the old results worthless (no switch on stale evidence; the round
// restarts with a fresh confirmation); a restart on a switched balancer is
// repaired within 5 s.
func TestXrayRestartMidRound(t *testing.T) {
	t.Run("stale-results-discarded", func(t *testing.T) {
		w := steady(t, Options{})
		w.untilPass("tcp", TsNano, 3*time.Minute)
		w.Blackhole(TsNano)
		// Wait for the confirmation probe (the second failing probe) in flight.
		if _, ok := w.Until(3*time.Minute, func() bool { return w.fails("tcp", TsNano) >= 1 && w.ProbeInflight("tcp", TsNano) }); !ok {
			t.Fatal("no confirmation probe in flight")
		}
		restart := w.Now()
		w.RestartXray(0)
		if _, ok := w.Until(2*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
			t.Fatalf("no failover after the restart: %v", w.OvHistory(BalTCP))
		}
		sw := w.OvHistory(BalTCP)
		at := sw[len(sw)-1].At
		if at.Sub(restart) < 15*time.Second {
			t.Fatalf("switched %v after the restart: the old confirmation was used", at.Sub(restart))
		}
		if !hasRecovery(w, "xray-generation-change") && !hasRecovery(w, "commit-generation-mismatch") {
			t.Fatal("generation change not recorded")
		}
	})
	t.Run("override-reapplied-within-5s", func(t *testing.T) {
		l := DefaultLatencies() // API latency 0: the bound is the reconcile tick
		w := steady(t, Options{Lat: &l})
		w.Blackhole(TsNano)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Override(BalTCP) == Vision }); !ok {
			t.Fatalf("no failover: %v", w.OvHistory(BalTCP))
		}
		w.Advance(20 * time.Second)
		restart := w.Now()
		w.RestartXray(0)
		if w.Override(BalTCP) != "" {
			t.Fatal("restart did not clear the override")
		}
		if _, ok := w.Until(10*time.Second, func() bool { return w.Override(BalTCP) == Vision }); !ok {
			for _, k := range []string{state.KindRecovery, state.KindError, state.KindSwitch} {
				for _, e := range w.Events(k) {
					t.Logf("%v %s %s %s %s %s", e.At.Sub(Start), e.Kind, e.Net, e.Reason, e.To, e.Detail)
				}
			}
			t.Fatalf("override not re-applied; selected=%s now=%v restart=%v", w.Sel("tcp"), w.Elapsed(), restart.Sub(Start))
		}
		if w.Now().Sub(restart) > 6*time.Second {
			for _, k := range []string{state.KindRecovery, state.KindError, state.KindSwitch, state.KindCtl} {
				for _, e := range w.Events(k) {
					t.Logf("%v %s %s %s %s %s", e.At.Sub(Start), e.Kind, e.Net, e.Reason, e.To, e.Detail)
				}
			}
			t.Logf("restart at %v", restart.Sub(Start))
			for _, o := range w.OvHistory(BalTCP) {
				t.Logf("ov %v %s", o.At.Sub(Start), o.Tag)
			}
		}
		within(t, "re-apply after restart (5 s reconcile + one 1 s test tick)", w.Now().Sub(restart), 6*time.Second)
		if w.Effective(BalCtl) != Vision {
			t.Fatalf("ctl not back on Vision after the restart: %q", w.Effective(BalCtl))
		}
	})
	t.Run("api-down-during-restart", func(t *testing.T) {
		l := DefaultLatencies()
		w := steady(t, Options{Lat: &l})
		w.Blackhole(TsNano)
		w.Until(150*time.Second, func() bool { return w.Override(BalTCP) == Vision })
		w.Advance(20 * time.Second)
		restart := w.Now()
		w.RestartXray(7 * time.Second) // the API refuses for 7 s
		if _, ok := w.Until(30*time.Second, func() bool { return w.Override(BalTCP) == Vision }); !ok {
			t.Fatal("override not re-applied after the API came back")
		}
		within(t, "re-apply after restart with the API down", w.Now().Sub(restart), 15*time.Second)
	})
}

func (w *World) pathEntry(net, tag string) state.PathEntry {
	for _, p := range w.Snap().Paths[net] {
		if p.Tag == tag {
			return p
		}
	}
	w.T.Fatalf("no path %s/%s", net, tag)
	return state.PathEntry{}
}

// TestEndpointPushResetsVisionBackoffAndDiscardsInflight: Vision is dead and
// backing off (we sit on utri-ssh). A push (a new hub IP) resets the
// back-off at once, so the recovered Vision is found within a recovery round;
// a probe in flight during a push is discarded.
func TestEndpointPushResetsVisionBackoffAndDiscardsInflight(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
	}
	if _, ok := w.Until(40*time.Minute, func() bool { return w.pathEntry("tcp", Vision).BackoffLevel >= 2 }); !ok {
		t.Fatalf("Vision never backed off: %+v", w.pathEntry("tcp", Vision))
	}
	if w.pathEntry("tcp", Vision).BackoffUntil == nil {
		t.Fatal("no back-off deadline")
	}
	w.Heal(Vision)
	if r := w.Request(controllerEndpointChanged, nil); !r.OK {
		t.Fatalf("endpoint-changed: %+v", r)
	}
	if e := w.pathEntry("tcp", Vision); e.BackoffLevel != 0 || e.BackoffUntil != nil && e.BackoffUntil.After(w.Now()) {
		t.Fatalf("back-off survived the push: %+v", e)
	}
	push := w.Now()
	// Back on Vision within one recovery round plus its burst (ts-nano stays dead).
	if _, ok := w.Until(6*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("Vision not found after the push: %+v / %v", w.pathEntry("tcp", Vision), w.OvHistory(BalTCP))
	}
	within(t, "Vision found after the endpoint push", w.Now().Sub(push), 6*time.Minute)

	// In-flight discard: slow probes on a dead-again Vision, push mid-probe.
	w.Blackhole(Vision)
	w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Utri })
	w.Heal(Vision)
	w.Slow(Vision, 10*time.Second)
	before := w.Snap().Counters.DiscardedStale
	if _, ok := w.Until(10*time.Minute, func() bool { return w.ProbeInflight("tcp", Vision) }); !ok {
		t.Fatal("no Vision probe in flight")
	}
	if r := w.Request(controllerEndpointChanged, nil); !r.OK {
		t.Fatalf("endpoint-changed: %+v", r)
	}
	w.Advance(15 * time.Second)
	if after := w.Snap().Counters.DiscardedStale; after <= before {
		t.Fatalf("in-flight result not discarded: %d -> %d", before, after)
	}
	if !hasRecovery(w, "endpoint-changed") {
		t.Fatal("no endpoint-changed recovery event")
	}
}
