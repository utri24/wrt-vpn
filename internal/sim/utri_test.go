package sim

import (
	"syscall"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
)

func noLatency() *Latencies {
	l := DefaultLatencies()
	return &l
}

// firstTerm is the time of the first SIGTERM to the session's process group.
func (w *World) firstTerm() (time.Time, bool) {
	for _, s := range w.Launch.Signals() {
		if s.Sig == syscall.SIGTERM {
			return s.At, true
		}
	}
	return time.Time{}, false
}

func (w *World) lastOverride(bal string) OvRec {
	h := w.OvHistory(bal)
	return h[len(h)-1]
}

// TestUtriSessionLifecycle: the session starts at the first failure (pre-warm
// in parallel with the confirmation), is kept while TCP or coordination uses
// it, and stops 10 min after the last user - only when no flow is open, else
// after the bounded drain.
func TestUtriSessionLifecycle(t *testing.T) {
	const stopAfter, drainMax = 600 * time.Second, 120 * time.Second

	t.Run("prewarm-at-first-failure-then-idle-stop", func(t *testing.T) {
		w := steady(t, Options{Lat: noLatency()})
		if len(w.Launch.Starts()) != 0 || w.Mgr.Status().State != utrisocks.StateNone {
			t.Fatalf("session alive before any failure: %+v", w.Mgr.Status())
		}
		w.Blackhole(TsNano)
		if _, ok := w.Until(3*time.Minute, func() bool { return w.fails("tcp", TsNano) >= 1 }); !ok {
			t.Fatal("no failed active probe")
		}
		failedAt := w.Now()
		w.Advance(2 * time.Second)
		starts := w.Launch.Starts()
		if len(starts) != 1 {
			t.Fatalf("ssh starts after the first failure: %d", len(starts))
		}
		if d := starts[0].At.Sub(failedAt); d > 3*time.Second {
			t.Fatalf("pre-warm started %v after the first failure", d)
		}
		if len(w.OvHistory(BalTCP)) != 1 {
			t.Fatal("pre-warm raced a switch: it must start before the confirmation result")
		}
		if _, ok := w.Until(2*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
			t.Fatalf("no failover to Vision: %v", w.OvTags(BalTCP))
		}
		released := w.lastOverride(BalTCP).At
		w.Advance(stopAfter - 30*time.Second)
		if st := w.Mgr.Status(); st.State != utrisocks.StateReady {
			t.Fatalf("session stopped before the idle time: %+v", st)
		}
		if _, ok := w.firstTerm(); ok {
			t.Fatal("TERM before the idle time")
		}
		if _, ok := w.Until(time.Minute, func() bool { _, ok := w.firstTerm(); return ok }); !ok {
			t.Fatal("session never stopped")
		}
		at, _ := w.firstTerm()
		if at.Sub(released) < stopAfter-2*time.Second || at.Sub(released) > stopAfter+20*time.Second {
			t.Fatalf("stopped %v after release, want about %v", at.Sub(released), stopAfter)
		}
		w.Advance(10 * time.Second)
		if st := w.Mgr.Status(); st.State != utrisocks.StateNone || w.Launch.Alive() != 0 {
			t.Fatalf("session not gone: %+v alive=%d", st, w.Launch.Alive())
		}
	})

	t.Run("false-alarm-releases-prewarm", func(t *testing.T) {
		w := steady(t, Options{Lat: noLatency()})
		w.Blackhole(TsNano)
		if _, ok := w.Until(3*time.Minute, func() bool { return w.fails("tcp", TsNano) >= 1 }); !ok {
			t.Fatal("no failed active probe")
		}
		w.Heal(TsNano) // a one-off glitch: the confirmation passes
		if _, ok := w.Until(time.Minute, func() bool {
			return w.passes("tcp", TsNano) > 0 && w.lastPassEnd("tcp", TsNano).After(w.Now().Add(-30*time.Second)) && len(w.Launch.Starts()) == 1 && w.Sel("tcp") == TsNano && w.Snap().Utri.Leases == 0
		}); !ok {
			t.Fatalf("prewarm lease not released after the false alarm: %+v", w.Snap().Utri)
		}
		cleared := w.Now()
		w.mustSel("tcp", TsNano)
		w.Advance(stopAfter - 20*time.Second)
		if _, ok := w.firstTerm(); ok {
			t.Fatal("stopped early")
		}
		if _, ok := w.Until(time.Minute, func() bool { _, ok := w.firstTerm(); return ok }); !ok {
			t.Fatal("never stopped after the false alarm")
		}
		at, _ := w.firstTerm()
		if at.Sub(cleared) < stopAfter-40*time.Second || at.Sub(cleared) > stopAfter+30*time.Second {
			t.Fatalf("stopped %v after the false alarm cleared", at.Sub(cleared))
		}
		if len(w.OvHistory(BalTCP)) != 1 {
			t.Fatalf("a false alarm switched: %v", w.OvTags(BalTCP))
		}
	})

	t.Run("kept-while-tcp-selected", func(t *testing.T) {
		w := steady(t, Options{Lat: noLatency()})
		w.Blackhole(TsNano, Vision)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
			t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
		}
		w.Advance(40 * time.Minute) // far beyond the 10 min idle time
		if st := w.Mgr.Status(); st.State != utrisocks.StateReady || st.Leases == 0 {
			t.Fatalf("session dropped while TCP uses it: %+v", st)
		}
		if _, ok := w.firstTerm(); ok || len(w.Launch.Starts()) != 1 {
			t.Fatalf("session restarted or stopped: starts=%d", len(w.Launch.Starts()))
		}
	})

	t.Run("kept-while-ctl-selected", func(t *testing.T) {
		w := steady(t, Options{Lat: noLatency()})
		w.CoordDown(Vision, true)
		if _, ok := w.Until(3*time.Minute, func() bool { return w.Override(BalCtl) == Utri && w.ctlConnected() }); !ok {
			t.Fatalf("ctl did not rotate to utri: %v", w.OvHistory(BalCtl))
		}
		w.Advance(40 * time.Minute) // TCP never uses utri-ssh here
		w.mustSel("tcp", TsNano)
		if st := w.Mgr.Status(); st.State != utrisocks.StateReady || st.Leases == 0 {
			t.Fatalf("session dropped while coordination uses it: %+v", st)
		}
		if _, ok := w.firstTerm(); ok {
			t.Fatal("stopped while ctl uses it")
		}
	})

	failback := func(t *testing.T, flows int, wantMin, wantMax time.Duration, clearAt time.Duration) {
		w := steady(t, Options{Lat: noLatency()})
		w.Blackhole(TsNano, Vision)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
			t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
		}
		w.Advance(5 * time.Minute)
		w.SetFlows(flows)
		w.Heal(TsNano, Vision)
		if _, ok := w.Until(12*time.Minute, func() bool { return w.Effective(BalTCP) != Utri }); !ok {
			t.Fatalf("no fail-back: %v", w.OvTags(BalTCP))
		}
		released := w.lastOverride(BalTCP).At
		w.Advance(wantMin - 30*time.Second)
		if _, ok := w.firstTerm(); ok {
			t.Fatalf("session stopped %v after fail-back (flows=%d)", w.Now().Sub(released), flows)
		}
		if clearAt > 0 {
			w.Advance(clearAt - (wantMin - 30*time.Second) - 10*time.Second)
			if _, ok := w.firstTerm(); ok {
				t.Fatalf("stopped while %d flows were open and drain_max not reached", flows)
			}
			if st := w.Mgr.Status(); st.State != utrisocks.StateDraining {
				t.Fatalf("not draining with open flows: %+v", st)
			}
			w.SetFlows(0)
		}
		if _, ok := w.Until(5*time.Minute, func() bool { _, ok := w.firstTerm(); return ok }); !ok {
			t.Fatal("session never stopped")
		}
		at, _ := w.firstTerm()
		if d := at.Sub(released); d < wantMin-2*time.Second || d > wantMax {
			t.Fatalf("stopped %v after fail-back, want within [%v, %v]", d, wantMin, wantMax)
		}
		t.Logf("flows=%d: stopped %v after fail-back", flows, at.Sub(released))
	}
	t.Run("stop-10min-after-failback-no-flows", func(t *testing.T) {
		failback(t, 0, stopAfter, stopAfter+20*time.Second, 0)
	})
	t.Run("drain-waits-for-flows-then-stops", func(t *testing.T) {
		// Flows end 100 s into the drain: the stop follows the last flow.
		failback(t, 2, stopAfter+drainMax-30*time.Second, stopAfter+drainMax, stopAfter+100*time.Second)
	})
	t.Run("drain-max-forces-stop", func(t *testing.T) {
		w := steady(t, Options{Lat: noLatency()})
		w.Blackhole(TsNano, Vision)
		w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri })
		w.Advance(5 * time.Minute)
		w.SetFlows(3) // never closes
		w.Heal(TsNano, Vision)
		w.Until(12*time.Minute, func() bool { return w.Effective(BalTCP) != Utri })
		released := w.lastOverride(BalTCP).At
		w.Advance(stopAfter + drainMax - 30*time.Second)
		if _, ok := w.firstTerm(); ok {
			t.Fatal("forced stop before drain_max")
		}
		if _, ok := w.Until(time.Minute, func() bool { _, ok := w.firstTerm(); return ok }); !ok {
			t.Fatal("drain_max did not force the stop")
		}
		at, _ := w.firstTerm()
		if d := at.Sub(released); d < stopAfter+drainMax-2*time.Second || d > stopAfter+drainMax+20*time.Second {
			t.Fatalf("forced stop %v after release", d)
		}
	})
}

// TestMissingSSHBinaryCountsAsDown (owner decision 2026-12-16): when ssh cannot
// even be launched, the utri session cannot carry traffic, so for fail-open
// utri-ssh is down like any failed acquisition. The local cause is still
// reported (acquire-local-error event, utri-local-error alert) but the gate is
// not rejected and no stale "blocked" page is raised.
func TestMissingSSHBinaryCountsAsDown(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.SSHMissing(true)
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open with ssh missing and every other path dead: %v", w.OvHistory(BalTCP))
	}
	if !contains(w.errorReasons(), "utri-local-error") {
		t.Fatalf("no local alert: %v", w.errorReasons())
	}
	if c := w.probeClasses(Utri); c["local"] != 0 {
		t.Fatalf("a local launch error must not be a local-class observation: %v", c)
	}
	for _, p := range w.Snap().Paths["tcp"] {
		if p.Tag == Utri && p.Gate == "rejected" {
			t.Fatalf("utri gate rejected by a local error: %+v", p)
		}
	}
	// ssh comes back and the paths heal: the first VPN pass leaves direct.
	w.SSHMissing(false)
	w.Heal(TsNano, Vision)
	if _, ok := w.Until(10*time.Minute, func() bool { return w.Effective(BalTCP) != Direct }); !ok {
		t.Fatalf("no recovery from fail-open: %v", w.OvHistory(BalTCP))
	}
}

// TestTargetFailureOnActivePathAlertsRateLimited: with the control destination
// reachable, a steady-state target outage keeps the path and raises a
// target-failure alert at most once per 10 minutes.
func TestTargetFailureOnActivePathAlertsRateLimited(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.TargetsDown(true)
	w.Advance(35 * time.Minute)
	w.neverDirect("targets down, control ok")
	w.mustSel("tcp", TsNano)
	n := 0
	for _, r := range w.errorReasons() {
		if r == "target-failure" {
			n++
		}
	}
	if n < 2 || n > 4 {
		t.Fatalf("want 2..4 rate-limited target-failure alerts in 35 min, got %d (%v)", n, w.errorReasons())
	}
}

// TestControlDestinationBlackholeAlone (12b): the control destination being
// unreachable while everything else works changes nothing.
func TestControlDestinationBlackholeAlone(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.ControlDown(true)
	w.Advance(20 * time.Minute)
	w.neverDirect("control destination blackholed")
	if len(w.OvHistory(BalTCP)) != 1 || len(w.Events(state.KindProbe)) != 0 {
		t.Fatalf("state moved: %v probe events=%d", w.OvHistory(BalTCP), len(w.Events(state.KindProbe)))
	}
}

// TestUtriSessionExitsAfterReadyIsReacquired (R2-F2): while TCP is direct the
// session reaches Ready and holds the prewarm lease; ssh then exits before a
// probe passes. The lease set is declarative, so the session is started again
// and TCP moves to utri-ssh once it works.
func TestUtriSessionExitsAfterReadyIsReacquired(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.Blackhole(TsNano, Vision, Utri)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvHistory(BalTCP))
	}
	if _, ok := w.Until(2*time.Minute, func() bool {
		st := w.Mgr.Status()
		return st.State == utrisocks.StateReady && st.Leases > 0
	}); !ok {
		t.Fatalf("session never ready with a lease while direct: %+v", w.Mgr.Status())
	}
	starts := len(w.Launch.Starts())
	oldPID := w.Mgr.Status().PID
	w.Launch.exitAll() // ssh dies by itself (no signal)
	w.Settle()
	if st := w.Mgr.Status(); st.PID == oldPID {
		t.Fatalf("settled before the exit watcher handled PID %d: %+v", oldPID, st)
	}
	w.Heal(Utri)
	if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("TCP stayed off utri-ssh after the session exited: starts=%d->%d %+v %v",
			starts, len(w.Launch.Starts()), w.Mgr.Status(), w.OvTags(BalTCP))
	}
	if len(w.Launch.Starts()) <= starts {
		t.Fatalf("session not restarted: %d starts", len(w.Launch.Starts()))
	}
}

// exitAll ends every fake ssh process as if it exited on its own.
func (l *Launcher) exitAll() { l.killAll() }
