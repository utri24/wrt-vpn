package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// TestFailOpenWhenAllVPNPathsTrulyFail: every VPN path shows a path failure
// confirmed by the control destination -> direct, for TCP and (following) UDP.
func TestFailOpenWhenAllVPNPathsTrulyFail(t *testing.T) {
	t.Run("all-transports-dead", func(t *testing.T) {
		w := steady(t, Options{})
		w.Blackhole(TsNano, Vision, Utri)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no fail-open: %v", w.OvHistory(BalTCP))
		}
		if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) == Direct }); !ok {
			t.Fatalf("UDP did not follow TCP into fail-open: %v", w.OvTags(BalUDP))
		}
	})
	t.Run("tailscaled-stopped-gate-rejected", func(t *testing.T) {
		// ts-nano's data path is not even probed: the rejected gate counts as
		// a path failure, together with the dead Vision and utri.
		w := steady(t, Options{})
		w.StopTailscaled()
		w.Blackhole(Vision, Utri)
		if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no fail-open with tailscaled stopped: %v / alerts %v", w.OvHistory(BalTCP), w.errorReasons())
		}
	})
	t.Run("peer-absent-gate-rejected", func(t *testing.T) {
		w := steady(t, Options{})
		w.PeerPresent(false)
		w.Blackhole(Vision, Utri)
		if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no fail-open with the peer absent: %v", w.OvHistory(BalTCP))
		}
	})
	t.Run("utri-cannot-reach-host", func(t *testing.T) {
		// ssh starts but never greets within 10 s: a gate rejection that
		// counts as a path failure (unlike a local launch error).
		w := steady(t, Options{})
		w.UtriHostDown(true)
		w.Blackhole(TsNano, Vision)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no fail-open: %v alerts %v", w.OvHistory(BalTCP), w.errorReasons())
		}
	})
}

// TestNoFailOpenWhenAllTargetsFailButControlOK: a destination outage (the
// transports work, the control destination answers) is a target failure.
func TestNoFailOpenWhenAllTargetsFailButControlOK(t *testing.T) {
	w := steady(t, Options{})
	w.TargetsDown(true)
	w.Advance(15 * time.Minute)
	w.neverDirect("all targets down, control ok")
	w.mustSel("tcp", TsNano)
	if n := len(w.OvHistory(BalTCP)); n != 1 {
		t.Fatalf("selection changed on a target outage: %v", w.OvHistory(BalTCP))
	}
	if c := w.probeClasses(TsNano); c["target"] == 0 {
		t.Fatalf("no target-class probe events: %v", c)
	}
	// The outage ends: the path simply keeps working.
	w.TargetsDown(false)
	w.Advance(3 * time.Minute)
	w.mustSel("tcp", TsNano)
}

// TestNoFailOpenWhenLocalAPIErrorsButTailscaledRuns: a broken LocalAPI socket
// with a live daemon is gate Unknown (host state does not confirm a failure):
// Tailnet stays eligible and is tested, even though Vision and utri die.
func TestNoFailOpenWhenLocalAPIErrorsButTailscaledRuns(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no failover to Vision: %v", w.OvTags(BalTCP))
	}
	w.Advance(30 * time.Second)
	n := w.ProbeCount("tcp", TsNano)
	w.Heal(TsNano)
	w.LocalAPIDown(true)
	w.Advance(10 * time.Second) // the gate refresh sees the socket errors
	w.Blackhole(Vision, Utri)
	if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("ts-nano not selected with the LocalAPI down: %v alerts %v", w.OvHistory(BalTCP), w.errorReasons())
	}
	if w.ProbeCount("tcp", TsNano) <= n {
		t.Fatal("ts-nano was never tested")
	}
	w.Advance(5 * time.Minute)
	w.mustSel("tcp", TsNano)
	if contains(w.OvTags(BalTCP), Direct) {
		t.Fatalf("fail-open: %v", w.OvHistory(BalTCP))
	}
}

// TestNoFailOpenWhenProbeInboundDown: a refused probe inbound is the proxy's
// fault (local class): the selection is held, alerts are raised, and the
// failover proceeds as soon as the probes work again.
func TestNoFailOpenWhenProbeInboundDown(t *testing.T) {
	w := steady(t, Options{})
	w.ProbeInboundDown(true)
	w.Blackhole(TsNano) // a real failure that the broken probes cannot see
	w.Advance(15 * time.Minute)
	w.neverDirect("probe inbound down")
	w.mustSel("tcp", TsNano)
	if n := len(w.OvHistory(BalTCP)); n != 1 {
		t.Fatalf("selection moved on local failures: %v", w.OvHistory(BalTCP))
	}
	if c := w.probeClasses(TsNano); c["local"] == 0 {
		t.Fatalf("no local-class events: %v", c)
	}
	w.ProbeInboundDown(false)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no failover after the inbound came back: %v", w.OvHistory(BalTCP))
	}
}

// TestNoFailOpenWhenControlOutageOnly: a control destination outage alone
// changes nothing (targets answer, nothing fails).
func TestNoFailOpenWhenControlDestinationDown(t *testing.T) {
	w := steady(t, Options{})
	w.ControlDown(true)
	w.Advance(15 * time.Minute)
	w.neverDirect("control destination down")
	if n := len(w.OvHistory(BalTCP)); n != 1 {
		t.Fatalf("selection changed: %v", w.OvHistory(BalTCP))
	}
	if n := len(w.Events(state.KindProbe)); n != 0 {
		t.Fatalf("%d failing probes with healthy targets", n)
	}
}

// TestEgressLeakOnActivePathSwitchesAway: the blocked target is reachable
// directly, so a routing leak still passes the transfer; the identity check
// (loc RU, WAN address on the same connection) fails the path at once.
func TestEgressLeakOnActivePathSwitchesAway(t *testing.T) {
	w := steady(t, Options{WorstJitter: true})
	w.untilPass("tcp", TsNano, 3*time.Minute)
	last := w.lastPassEnd("tcp", TsNano)
	w.Leak(TsNano, true)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no switch away from the leaking path: %v", w.OvHistory(BalTCP))
	}
	within(t, "switch away from a leak", w.Now().Sub(last), 120*time.Second)
	if c := w.probeClasses(TsNano); c["path"] == 0 {
		t.Fatalf("leak not classified as a path failure: %v", c)
	}
}

// TestIdleTailnetPeerStillDiscovered: a healthy idle peer has a zero
// LastHandshake and its data test fails until a disco ping woke it. The
// controller must ping first, then test, and never demote the path.
func TestIdleTailnetPeerStillDiscovered(t *testing.T) {
	w := New(t, Options{TsExit: true})
	w.IdlePeer(true, true)
	w.Start()
	w.Advance(10 * time.Minute)
	w.mustSel("tcp", TsExit)
	if len(w.Discos()) == 0 {
		t.Fatal("no disco ping for the unverified peer")
	}
	if f := w.fails("tcp", TsExit) + w.fails("tcp", TsNano); f != 0 {
		t.Fatalf("%d failed Tailnet probes against a healthy idle peer", f)
	}
	var gate string
	for _, p := range w.Snap().Paths["tcp"] {
		if p.Tag == TsExit {
			gate = p.Gate
		}
	}
	if gate != "unverified" && gate != "eligible" {
		t.Fatalf("gate=%q", gate)
	}
	// Idle again later: still no demotion.
	w.IdlePeer(true, true)
	w.Advance(10 * time.Minute)
	w.mustSel("tcp", TsExit)
	if len(w.OvHistory(BalTCP)) != 1 {
		t.Fatalf("selection moved: %v", w.OvHistory(BalTCP))
	}
}

// TestPersistentTsExitFailureDoesNotHideTsNano: ts-exit dies for good. The
// failover picks ts-nano (highest passing candidate) and every later recovery
// round tests ts-exit and ts-nano independently; ts-exit never backs off.
func TestPersistentTsExitFailureDoesNotHideTsNano(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	w.Blackhole(TsExit)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("ts-nano not selected: %v", w.OvHistory(BalTCP))
	}
	w.Advance(20 * time.Minute)
	w.mustSel("tcp", TsNano)
	if contains(w.OvTags(BalTCP), Vision) || contains(w.OvTags(BalTCP), Utri) {
		t.Fatalf("fell below ts-nano: %v", w.OvTags(BalTCP))
	}
	if w.fails("tcp", TsExit) < 5 {
		t.Fatalf("ts-exit was tested only %d times in 20 min", w.fails("tcp", TsExit))
	}
	for _, p := range w.Snap().Paths["tcp"] {
		if p.Tag == TsExit && p.BackoffLevel != 0 {
			t.Fatalf("a Tailnet path backed off: %+v", p)
		}
	}
	// From utri-ssh the same: both are tested, ts-nano wins.
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
	}
	w.Heal(TsNano)
	if _, ok := w.Until(6*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
		t.Fatalf("ts-nano hidden behind failing ts-exit: %v", w.OvHistory(BalTCP))
	}
}
