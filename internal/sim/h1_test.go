package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// lastProbe is the newest finished probe of net/path.
func (w *World) lastProbe(net, path string) ProbeRec {
	var r ProbeRec
	for _, p := range w.Probes() {
		if p.Net == net && p.Path == path {
			r = p
		}
	}
	return r
}

// TestH1_SilentTwoTargetsIsPathNotBudget: R3 H1. A path that drops silently
// and a config with two targets: the probe must end as path evidence in about
// 7 s (curl exit 28, the second attempt never starts), not as the unknown
// budget-exhausted of a SIGKILLed second attempt.
func TestH1_SilentTwoTargetsIsPathNotBudget(t *testing.T) {
	w := steady(t, Options{})
	w.Silent(Vision)
	n := w.ProbeCount("tcp", Vision)
	// A manual probe answers when it is done: do not wait for the reply.
	w.Loop.Submit(controller.Request{Op: controllerOpProbe, Args: map[string]string{"net": "tcp", "path": Vision}})
	if _, ok := w.Until(40*time.Second, func() bool { return w.ProbeCount("tcp", Vision) > n }); !ok {
		t.Fatal("manual probe never finished")
	}
	r := w.lastProbe("tcp", Vision)
	t.Logf("probe: class=%s reason=%s dur=%v", r.Class, r.Reason, r.End.Sub(r.Start))
	if r.Class != health.ClassPath || r.Reason != "curl-28-control-fail" {
		t.Fatalf("silent drop classified %s/%s, want path/curl-28-control-fail", r.Class, r.Reason)
	}
	if d := r.End.Sub(r.Start); d > 8*time.Second {
		t.Fatalf("silent probe took %v, want about 7 s", d)
	}
}

// TestRowE_LabRerun_FailOpenWithin120s: the R3 rerun row e fault set on a
// lab-like world: the ts-exit kernel route is missing, ts-nano answers for
// the first 5 s and then drops silently, Vision drops silently, utri fails the
// host-key check, two targets. TCP must be direct within 120 s, UDP following.
func TestRowE_LabRerun_FailOpenWithin120s(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	t0 := w.Now()
	w.Silent(Vision, Utri)
	w.UtriHostKeyFail(true)
	w.RouteMissing(true)
	w.Advance(5 * time.Second)
	w.Silent(TsNano)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: tcp %v alerts %v nano=%v vision=%v exit=%v", w.OvHistory(BalTCP), w.errorReasons(),
			w.probeClasses(TsNano), w.probeClasses(Vision), w.probeClasses(TsExit))
	}
	within(t, "row e rerun: fault to TCP fail-open", w.Now().Sub(t0), 120*time.Second)
	if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) == Direct }); !ok {
		t.Fatalf("UDP did not follow TCP into direct: %v", w.OvTags(BalUDP))
	}
	if w.Snap().Mode != state.ModeFailOpen {
		t.Fatalf("mode %q", w.Snap().Mode)
	}
}

// TestH2_HealthySelectedGoesUnknown: R3 H2. The selected path was healthy and
// then stalls: curl ends each transfer at its own -m with the write-out (CONNECT
// 200, no data), so the probes are path failures from a live inbound and the
// fail-open decision runs (and never silently holds).
func TestH2_HealthySelectedGoesUnknown(t *testing.T) {
	t.Run("all-paths-stall-goes-direct", func(t *testing.T) {
		w := steady(t, Options{})
		w.mustSel("tcp", TsNano)
		t0 := w.Now()
		w.Stall(TsNano, Vision, Utri)
		if _, ok := w.Until(200*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no fail-open: %v alerts %v nano=%v", w.OvHistory(BalTCP), w.errorReasons(), w.probeClasses(TsNano))
		}
		within(t, "stall: fault to TCP fail-open", w.Now().Sub(t0), 150*time.Second)
		// curl's own -m ends each stalled transfer with a write-out, so the
		// stall is path evidence from a live inbound, never a budget kill.
		if c := w.probeClasses(TsNano); c["path"] == 0 {
			t.Fatalf("the stall never produced a path result: %v", c)
		}
		if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) == Direct }); !ok {
			t.Fatalf("UDP did not follow: %v", w.OvTags(BalUDP))
		}
	})
	t.Run("vision-target-class-holds-and-alerts", func(t *testing.T) {
		w := steady(t, Options{})
		t0 := w.Now()
		w.Stall(TsNano, Utri)
		w.TargetFail(Vision, true) // answers, but not the targets: alive
		w.Advance(25 * time.Minute)
		w.neverDirect("Vision proves the transport")
		var at []time.Time
		for _, e := range w.Events(state.KindError) {
			if e.Reason == "selected-down-held" {
				at = append(at, e.At)
			}
		}
		if len(at) < 2 || len(at) > 3 {
			t.Fatalf("%d held alerts in 25 min", len(at))
		}
		if d := at[0].Sub(t0); d > 220*time.Second {
			t.Fatalf("first held alert %v after the fault", d)
		}
	})
	t.Run("router-check-holds-with-probe-inbound-down", func(t *testing.T) {
		// ts-exit is down by its kernel route alone (no probe needed), every
		// other probe is local because the probe inbound is gone: nothing
		// proves the router is alive, so fail-open must hold and page local-down.
		w := steady(t, Options{TsExit: true})
		w.mustSel("tcp", TsExit)
		w.RouteMissing(true)
		w.ProbeInboundDown(true)
		w.Silent(TsNano, Vision, Utri)
		w.Advance(6 * time.Minute)
		w.neverDirect("probe inbound down")
		if !contains(w.errorReasons(), "local-down") {
			t.Fatalf("no local-down alert: %v", w.errorReasons())
		}
	})
}

// TestFailOpenUtriBackoffDoesNotHold: utri sits in its 10 min host-key
// back-off with its last failure long past; a fail-open decision must not wait
// for the next scheduled attempt. The decision brings the session up at once
// (the attempt fails again) and completes within a probe round of the
// confirmation.
func TestFailOpenUtriBackoffDoesNotHold(t *testing.T) {
	w := steady(t, Options{})
	w.UtriHostKeyFail(true)
	w.Silent(TsNano, Vision)
	w.Advance(20 * time.Minute) // fail-open, utri retries at the 10 min cap
	w.mustEffective(t, BalTCP, Direct)
	w.UtriHostKeyFail(true)
	w.Heal(TsNano, Vision)
	w.Advance(17 * time.Minute) // back on the VPN, the flaky window empty, utri idle in back-off
	w.mustSel("tcp", TsNano)
	if c := w.Effective(BalTCP); c == Direct {
		t.Fatal("not back on the VPN")
	}
	t0 := w.Now()
	w.Silent(TsNano, Vision)
	if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvHistory(BalTCP))
	}
	var firstFail time.Time
	for _, p := range w.Probes() {
		if p.Net == "tcp" && p.Path == TsNano && p.Class != health.ClassOK && !p.End.Before(t0) {
			firstFail = p.End
			break
		}
	}
	within(t, "first failed probe to direct (utri in back-off)", w.Now().Sub(firstFail), 30*time.Second)
}

func (w *World) mustEffective(t *testing.T, bal, want string) {
	t.Helper()
	if got := w.Effective(bal); got != want {
		t.Fatalf("%s effective %q, want %q (t=%v)", bal, got, want, w.Elapsed())
	}
}

// TestFailoverPicksHighestPassing: R-L1. ts-exit is rejected by the kernel
// route check (no confirmation to wait for); utri passes in a second while
// ts-nano needs six: the round waits for the higher-ranked ts-nano.
func TestFailoverPicksHighestPassing(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	w.Silent(Vision)
	w.Slow(TsNano, 6*time.Second)
	w.RouteMissing(true)
	if _, ok := w.Until(90*time.Second, func() bool { return w.Sel("tcp") != TsExit }); !ok {
		t.Fatalf("no failover: %v", w.OvHistory(BalTCP))
	}
	if got := w.Sel("tcp"); got != TsNano {
		t.Fatalf("failover picked %s, want the highest-ranked passing ts-nano: %v", got, w.OvHistory(BalTCP))
	}
	if contains(w.OvTags(BalTCP), Utri) {
		t.Fatalf("utri was selected on the way: %v", w.OvTags(BalTCP))
	}
}

// Review finding 3: fail-open entered on a ts-exit egress leak, the leak is
// then repaired (no generation change): the first passing probe of ts-exit
// clears the sticky leak and leaves direct, well before max_age.
func TestFailOpenLeakRepairedLeavesOnFirstPass(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	w.Leak(TsExit, true)
	w.Blackhole(TsNano, Vision, Utri)
	if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v alerts %v", w.OvHistory(BalTCP), w.errorReasons())
	}
	w.Leak(TsExit, false)
	t0 := w.Now()
	if _, ok := w.Until(90*time.Second, func() bool { return w.Effective(BalTCP) == TsExit }); !ok {
		t.Fatalf("did not leave direct after the repair: %v", w.OvHistory(BalTCP))
	}
	within(t, "leak repaired to leave direct", w.Now().Sub(t0), 60*time.Second)
}

// Review finding 1 end to end: a probe listener that accepts TCP but never
// answers the CONNECT is no inbound evidence, so the router check I fails:
// fail-open holds and local-down is paged.
func TestProbeConnectNeverAnsweredHoldsFailOpen(t *testing.T) {
	w := New(t, Options{WorstJitter: true, Lat: worstLat(), TsExit: true})
	w.ProbeConnectDead(true) // from the start: no inbound evidence is ever seen
	w.Start()
	w.Advance(8 * time.Minute)
	w.neverDirect("probe inbound accepts but never answers")
	if !contains(w.errorReasons(), "local-down") {
		t.Fatalf("no local-down alert: %v", w.errorReasons())
	}
}

// Review finding 2: the selected path stays, probes go to the fast cadence and
// exactly one local-down is paged within about two probe periods.
func TestSteadyProbeInboundDeadFastCadenceLocalDown(t *testing.T) {
	w := steady(t, Options{})
	w.mustSel("tcp", TsNano)
	t0 := w.Now()
	w.ProbeInboundDown(true)
	w.Advance(60 * time.Second)
	w.neverDirect("probe inbound dead, selected path kept")
	w.mustSel("tcp", TsNano)
	var at []time.Time
	for _, e := range w.Events(state.KindError) {
		if e.Reason == "local-down" {
			at = append(at, e.At)
		}
	}
	if len(at) != 1 || at[0].Sub(t0) > 45*time.Second {
		t.Fatalf("local-down alerts %v (fault at %v)", at, t0)
	}
	if got := w.probeClasses(TsNano)["local"]; got < 3 {
		t.Fatalf("only %d local probes in 60 s: the cadence did not go fast", got)
	}
}
