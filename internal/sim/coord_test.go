package sim

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

func (w *World) ctlConnected() bool { return w.Snap().Tailscale.ControlHealth == "ok" }

func noTailnetTag(t *testing.T, w *World) {
	t.Helper()
	for _, tag := range w.OvTags(BalCtl) {
		if strings.HasPrefix(tag, "ts-") {
			t.Fatalf("priority-ctl took a Tailnet tag: %v", w.OvTags(BalCtl))
		}
	}
}

// TestCoordinationRotatesOnControlLoss: coordination is cut through the
// current priority-ctl outbound. The fast signal reports it within seconds;
// after more than 60 s of loss the rotation walks proxy-welcome -> utri-ssh
// -> direct and stops at the first step that brings the connection back. It
// never uses a Tailnet tag.
func TestCoordinationRotatesOnControlLoss(t *testing.T) {
	t.Run("vision-to-utri", func(t *testing.T) {
		w := steady(t, Options{})
		if got := w.Effective(BalCtl); got != Vision {
			t.Fatalf("ctl effective %q", got)
		}
		cut := w.Now()
		w.CoordDown(Vision, true)
		if _, ok := w.Until(25*time.Second, func() bool { return !w.ctlConnected() }); !ok {
			t.Fatal("loss not signalled within 25 s")
		}
		within(t, "control-loss signal", w.Now().Sub(cut), 25*time.Second)
		if _, ok := w.Until(3*time.Minute, func() bool { return w.Override(BalCtl) == Utri && w.ctlConnected() }); !ok {
			t.Fatalf("rotation did not recover: %v", w.OvHistory(BalCtl))
		}
		within(t, "coordination recovered", w.Now().Sub(cut), 3*time.Minute)
		if d := w.OvHistory(BalCtl); d[len(d)-1].At.Sub(cut) < 60*time.Second {
			t.Fatalf("rotated %v after the cut, before the 60 s loss threshold", d[len(d)-1].At.Sub(cut))
		}
		noTailnetTag(t, w)
		if w.Sel("tcp") != TsNano {
			t.Fatalf("data selection disturbed: %s", w.Sel("tcp"))
		}
	})
	t.Run("through-to-direct", func(t *testing.T) {
		w := steady(t, Options{})
		w.DirectCoordOK(true)
		cut := w.Now()
		w.CoordDown(Vision, true)
		w.CoordDown(Utri, true)
		if _, ok := w.Until(8*time.Minute, func() bool { return w.Override(BalCtl) == Direct && w.ctlConnected() }); !ok {
			t.Fatalf("rotation did not reach direct: %v", w.OvHistory(BalCtl))
		}
		within(t, "coordination recovered over direct", w.Now().Sub(cut), 8*time.Minute)
		got := w.OvTags(BalCtl)
		// With no override at start Vision is written explicitly (R3 M1), then
		// the rotation writes the next two steps.
		if len(got) != 3 || got[0] != Vision || got[1] != Utri || got[2] != Direct {
			t.Fatalf("ctl history %v", got)
		}
		noTailnetTag(t, w)
		// The Utri lease taken for the ctl step is released once direct holds.
		w.Advance(15 * time.Minute)
		if st := w.Mgr.Status(); st.Leases != 0 {
			t.Fatalf("utri leases left: %+v", st)
		}
	})
	t.Run("all-steps-fail-keeps-trying", func(t *testing.T) {
		w := steady(t, Options{})
		w.CoordDown(Vision, true)
		w.CoordDown(Utri, true) // direct stays broken as well
		w.Advance(30 * time.Minute)
		noTailnetTag(t, w)
		var exhausted int
		for _, e := range w.Events(state.KindError) {
			if e.Reason == "ctl-exhausted" {
				exhausted++
			}
		}
		if exhausted < 2 {
			t.Fatalf("ctl-exhausted alerts=%d", exhausted)
		}
		w.CoordDown(Vision, false)
		if _, ok := w.Until(15*time.Minute, w.ctlConnected); !ok {
			t.Fatalf("not recovered after the path came back: %v", w.OvHistory(BalCtl))
		}
	})
}

// TestCoordinationAfterHoursWithoutNonTailnetDataProbes: three hours on
// ts-nano, during which no probe goes through Vision or utri-ssh. When
// coordination then breaks, the rotation (independent of data probes) finds a
// working control path, starting utri-socks on demand.
func TestCoordinationAfterHoursWithoutNonTailnetDataProbes(t *testing.T) {
	w := steady(t, Options{})
	// The startup round may still probe Vision/utri-ssh (when it probes them
	// depends on goroutine scheduling); only probes after steady state count.
	dataProbes := func() int { return w.ProbeCount("tcp", Vision) + w.ProbeCount("tcp", Utri) }
	base := dataProbes()
	w.AdvanceStep(3*time.Hour, 5*time.Second)
	w.mustSel("tcp", TsNano)
	if n := dataProbes() - base; n != 0 {
		t.Fatalf("%d non-Tailnet data probes during the idle hours", n)
	}
	if st := w.Mgr.Status(); st.State != "none" {
		t.Fatalf("utri session alive while idle: %+v", st)
	}
	// Vision is dead for coordination (and for data, unnoticed: never probed).
	w.CoordDown(Vision, true)
	w.Blackhole(Vision)
	cut := w.Now()
	if _, ok := w.Until(4*time.Minute, func() bool { return w.Override(BalCtl) == Utri && w.ctlConnected() }); !ok {
		t.Fatalf("no working control path after hours idle: %v", w.OvHistory(BalCtl))
	}
	within(t, "coordination recovered after hours without data probes", w.Now().Sub(cut), 4*time.Minute)
	noTailnetTag(t, w)
	if dataProbes() != base {
		t.Fatal("rotation needed data probes")
	}
	// Only direct works: the rotation must still find it.
	w.DirectCoordOK(true)
	w.CoordDown(Utri, true)
	if _, ok := w.Until(10*time.Minute, func() bool { return w.Override(BalCtl) == Direct && w.ctlConnected() }); !ok {
		t.Fatalf("direct not found: %v", w.OvHistory(BalCtl))
	}
}

// TestCoordinationRotationSelfReconnect: after an upstream RESET tailscaled
// re-dials by itself (lab1 trial T1: about 35 s; modelled as 20 s after the
// switch, inside ctl_restart_after) and the new dial follows the override, so
// the rotation recovers with no xray-ts restart. A silent hang never re-dials
// (trial T2) and is covered by the escalation scenario.
func TestCoordinationRotationSelfReconnect(t *testing.T) {
	w := steady(t, Options{})
	w.StickyCtl()
	w.SelfDial(20 * time.Second)
	base := len(w.XrayTSRestarts())
	cut := w.Now()
	w.CoordDown(Vision, true)
	if _, ok := w.Until(8*time.Minute, func() bool { return w.Override(BalCtl) == Utri && w.ctlConnected() }); !ok {
		t.Fatalf("no self-reconnect recovery: %v", w.OvHistory(BalCtl))
	}
	within(t, "coordination recovered by tailscaled's own re-dial", w.Now().Sub(cut), 5*time.Minute)
	if n := len(w.XrayTSRestarts()) - base; n != 0 {
		t.Fatalf("restarts=%d, want none when tailscaled reconnects by itself", n)
	}
	noTailnetTag(t, w)
}

// TestCoordinationRotationEscalatesToRestart (G4, #48 rework): the connection
// never follows the override by itself. One ctl_restart_after (30 s) after the
// override control is still down (a fresh sample confirms it), so xray-ts is
// restarted once for the step and the connection then follows the override.
func TestCoordinationRotationEscalatesToRestart(t *testing.T) {
	w := steady(t, Options{})
	w.StickyCtl()
	base := len(w.XrayTSRestarts())
	cut := w.Now()
	w.CoordDown(Vision, true)
	if _, ok := w.Until(8*time.Minute, func() bool { return w.Override(BalCtl) == Utri && w.ctlConnected() }); !ok {
		t.Fatalf("rotation with escalation did not recover: %v", w.OvHistory(BalCtl))
	}
	within(t, "coordination recovered via the escalation restart", w.Now().Sub(cut), 5*time.Minute)
	rs := w.XrayTSRestarts()[base:]
	if len(rs) != 1 {
		t.Fatalf("restarts=%d after the cut, want one", len(rs))
	}
	hist := w.OvHistory(BalCtl)
	if last := hist[len(hist)-1]; rs[0].Sub(last.At) < 25*time.Second {
		t.Fatalf("restart %v after the override: want >= ~30 s (ctl_restart_after)", rs[0].Sub(last.At))
	}
	noTailnetTag(t, w)
}

// TestWANChangeRestartsAndFlapIsRateLimited (#48): a change of the WAN
// address or default route restarts xray-ts; a flapping WAN yields at
// most one restart per restart_min_gap (30 s), one event each, and the
// last change is not lost.
func TestWANChangeRestartsAndFlapIsRateLimited(t *testing.T) {
	w := steady(t, Options{})
	w.SetWANSig("addr=A route=wan/G")
	w.Advance(10 * time.Second) // baseline, no restart
	if n := len(w.XrayTSRestarts()); n != 0 {
		t.Fatalf("restart on the baseline sample: %d", n)
	}
	w.SetWANSig("addr=B route=wan/G")
	w.Advance(10 * time.Second)
	if n := len(w.XrayTSRestarts()); n != 1 {
		t.Fatalf("restarts after one address change: %d", n)
	}
	w.SetWANSig("") // unreadable is not a change
	w.Advance(10 * time.Second)
	if n := len(w.XrayTSRestarts()); n != 1 {
		t.Fatalf("restart on an unreadable signature: %d", n)
	}
	t0, n0 := w.Now(), len(w.XrayTSRestarts())
	for i := 0; i < 36; i++ { // 3 minutes of flapping, a change every 5 s
		w.SetWANSig([]string{"addr=C route=wan/G", "addr=D route=wan/H"}[i%2])
		w.Advance(5 * time.Second)
	}
	w.Advance(40 * time.Second)
	rs := w.XrayTSRestarts()[n0:]
	span := w.Now().Sub(t0)
	if max := int(span/(30*time.Second)) + 1; len(rs) > max || len(rs) < 4 {
		t.Fatalf("%d restarts in %v of flapping, want 4..%d", len(rs), span, max)
	}
	for i := 1; i < len(rs); i++ {
		if d := rs[i].Sub(rs[i-1]); d < 30*time.Second {
			t.Fatalf("restarts %v apart, limit 30 s", d)
		}
	}
	ev := 0
	for _, e := range w.Events(state.KindCtl) {
		if strings.Contains(e.Reason, "xray-ts-restart reason=wan-change") {
			ev++
		}
	}
	if ev != len(w.XrayTSRestarts()) {
		t.Fatalf("%d events for %d restarts", ev, len(w.XrayTSRestarts()))
	}
	// Quiet WAN: no more calls.
	n1 := len(w.XrayTSRestarts())
	w.Advance(2 * time.Minute)
	if n := len(w.XrayTSRestarts()); n != n1 {
		t.Fatalf("restart without a change: %d -> %d", n1, n)
	}
}

// TestShadowNeverRestarts (#48): the shadow controller runs neither the
// ctl escalation restart nor the WAN-change restart, although the fake
// exec is wired in.
func TestShadowNeverRestarts(t *testing.T) {
	w := steady(t, Options{Shadow: true})
	w.StickyCtl()
	w.SetWANSig("addr=A")
	w.Advance(10 * time.Second)
	w.SetWANSig("addr=B")
	w.CoordDown(Vision, true)
	w.Advance(6 * time.Minute)
	w.SetWANSig("addr=C")
	w.Advance(time.Minute)
	if n := len(w.XrayTSRestarts()); n != 0 {
		t.Fatalf("shadow restarted/restarted %d times", n)
	}
}
