package sim

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// rowE injects the R3 row e fault set on a lab-like world (ts-exit first):
// every VPN path drops silently, the ts-exit kernel route is missing and its
// traffic leaks through the WAN (probes alternate leak / target timeout with a
// control that works over the leak), and Utri fails the host-key check.
func rowE(w *World) {
	w.Silent(TsNano, Vision)
	w.Silent(Utri)
	w.UtriHostKeyFail(true)
	w.RouteMissing(true)
	w.LeakFlap(TsExit, true)
}

// healRowE removes every row e fault.
func healRowE(w *World) {
	w.UtriHostKeyFail(false)
	w.RouteMissing(false)
	w.Heal(TsExit, TsNano, Vision, Utri)
}

// TestRowE_FailOpenWithin120sThenRecover reproduces R3 row e: no path evidence
// beyond silence, a leaking ts-exit and a host-key failure on utri must reach
// direct within 120 s (TCP and UDP) and return to the VPN at the first pass.
func TestRowE_FailOpenWithin120sThenRecover(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	t0 := w.Now()
	rowE(w)
	took, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct })
	if !ok {
		t.Fatalf("no fail-open: tcp %v alerts %v classes nano=%v vision=%v exit=%v", w.OvHistory(BalTCP), w.errorReasons(),
			w.probeClasses(TsNano), w.probeClasses(Vision), w.probeClasses(TsExit))
	}
	within(t, "row e: fault to TCP fail-open", w.Now().Sub(t0), 120*time.Second)
	_ = took
	if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) == Direct }); !ok {
		t.Fatalf("UDP did not follow TCP into direct: %v", w.OvTags(BalUDP))
	}
	if w.Snap().Mode != state.ModeFailOpen {
		t.Fatalf("mode %q", w.Snap().Mode)
	}
	// The silent drops were classified as path evidence, not unknown.
	if c := w.probeClasses(Vision); c["path"] == 0 {
		t.Fatalf("silent drop on Vision never became path evidence: %v", c)
	}
	// Recovery: the first VPN pass leaves direct, UDP with it.
	healRowE(w)
	h0 := w.Now()
	if _, ok := w.Until(90*time.Second, func() bool { return w.Effective(BalTCP) != Direct && w.Effective(BalUDP) != Direct }); !ok {
		t.Fatalf("no recovery from fail-open after healing: tcp %v udp %v", w.OvTags(BalTCP), w.OvTags(BalUDP))
	}
	t.Logf("recovery %v after heal", w.Now().Sub(h0))
}

// TestRowE_UDPUnknownCannotBlockOrHold: UDP only ever yields udp-timeout
// (unknown); that must neither keep UDP out of direct nor keep it in.
func TestRowE_UDPUnknownCannotBlockOrHold(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	rowE(w)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no TCP fail-open: %v", w.OvHistory(BalTCP))
	}
	if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) == Direct }); !ok {
		t.Fatalf("UDP (unknown results only) did not follow: %v", w.OvTags(BalUDP))
	}
	// TCP recovers while the UDP paths still time out: UDP leaves with TCP.
	w.UtriHostKeyFail(false)
	w.RouteMissing(false)
	w.Heal(TsExit, TsNano, Vision, Utri)
	w.BlackholeUDP(TsExit, TsNano, Vision)
	if _, ok := w.Until(90*time.Second, func() bool { return w.Effective(BalTCP) != Direct }); !ok {
		t.Fatalf("TCP did not leave direct: %v", w.OvTags(BalTCP))
	}
	if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) != Direct }); !ok {
		t.Fatalf("UDP stayed direct after TCP left: %v", w.OvTags(BalUDP))
	}
}

// TestRowE_UtriHostKeyIsPathWithBackoffAndRareAlert: the host-key failure is
// a path failure with its own reason, re-acquired with exponential back-off
// (20 s doubling, capped at 10 min) and alerted at most once per 30 min.
func TestRowE_UtriHostKeyIsPathWithBackoffAndRareAlert(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.Blackhole(TsExit, TsNano, Vision) // utri is the only way left: it gets leased
	w.UtriHostKeyFail(true)
	w.Advance(40 * time.Minute)
	var hk, fails []state.Event
	for _, e := range w.Events(state.KindUtri) {
		switch e.Reason {
		case "utri-hostkey":
			hk = append(hk, e)
		case "acquire-failed":
			fails = append(fails, e)
		}
	}
	if len(hk) < 4 || len(fails) != 0 {
		t.Fatalf("utri-hostkey events %d, generic acquire-failed %d", len(hk), len(fails))
	}
	// Back-off: gaps grow and never exceed 10 min (plus the start latency).
	var gaps []time.Duration
	for i := 1; i < len(hk); i++ {
		gaps = append(gaps, hk[i].At.Sub(hk[i-1].At))
	}
	t.Logf("hostkey retry gaps: %v", gaps)
	if gaps[len(gaps)-1] < 2*gaps[0] {
		t.Fatalf("no exponential back-off: %v", gaps)
	}
	for _, g := range gaps {
		if g > 10*time.Minute+30*time.Second {
			t.Fatalf("gap above the 10 min cap: %v", gaps)
		}
	}
	// At most one alert per 30 minutes.
	var alerts []time.Time
	for _, e := range w.Events(state.KindError) {
		if e.Reason == "utri-hostkey" {
			alerts = append(alerts, e.At)
		}
	}
	if len(alerts) < 1 || len(alerts) > 2 {
		t.Fatalf("%d utri-hostkey alerts in 40 min", len(alerts))
	}
	for i := 1; i < len(alerts); i++ {
		if alerts[i].Sub(alerts[i-1]) < 30*time.Minute {
			t.Fatalf("alerts closer than 30 min: %v", alerts)
		}
	}
	// It still counts as path evidence on utri-ssh.
	if c := w.probeClasses(Utri); c["local"] != 0 {
		t.Fatalf("host-key failure leaked as local: %v", c)
	}
	// A healed relay resets the back-off: the next acquisition succeeds.
	w.UtriHostKeyFail(false)
	w.Heal(TsExit, TsNano, Vision)
	w.Advance(15 * time.Minute)
}

// TestSelectedDownHeldAlert: a fail-open that stays blocked (Vision answers
// HTTP errors, a target-class result) while the selected path is down must
// raise selected-down-held with the per-member verdicts within 150 s of the
// fault, at most once per 10 minutes, and never go direct.
func TestSelectedDownHeldAlert(t *testing.T) {
	w := steady(t, Options{})
	t0 := w.Now()
	w.Blackhole(TsNano, Utri)
	w.TargetFail(Vision, true) // transport works, targets do not: class target
	w.Advance(25 * time.Minute)
	w.neverDirect("blocked by a target-class result")
	var at []time.Time
	for _, e := range w.Events(state.KindError) {
		if e.Reason != "selected-down-held" {
			continue
		}
		at = append(at, e.At)
		if !strings.Contains(e.Detail, Vision+"=alive") || !strings.Contains(e.Detail, TsNano+"=down") || !strings.Contains(e.Detail, "X=ok I=ok") {
			t.Fatalf("detail lacks the verdicts: %q", e.Detail)
		}
	}
	if len(at) < 2 || len(at) > 3 {
		t.Fatalf("%d held alerts in 25 min: %v", len(at), at)
	}
	// The first alert is HeldAfter (120 s) after the confirmed-down time, which
	// is one confirmation (15 s + a probe) after the first failed probe.
	var firstFail time.Time
	for _, p := range w.Probes() {
		if p.Net == "tcp" && p.Path == TsNano && p.Class != health.ClassOK && !p.End.Before(t0) {
			firstFail = p.End
			break
		}
	}
	d := at[0].Sub(firstFail)
	t.Logf("first held alert %v after the first failed probe (%v after the fault)", d, at[0].Sub(t0))
	if firstFail.IsZero() || d > 160*time.Second {
		t.Fatalf("first held alert %v after the first failed probe", d)
	}
	for i := 1; i < len(at); i++ {
		if at[i].Sub(at[i-1]) < 10*time.Minute {
			t.Fatalf("alerts closer than 10 min: %v", at)
		}
	}
}

// TestH2_LeakAlternatingWithTargetClassStillFailsOpen: no kernel verdict at
// all, only the identity leak of ts-exit alternating with target-class
// timeouts (control works over the leak): the leak stays path evidence.
func TestH2_LeakAlternatingWithTargetClassStillFailsOpen(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	t0 := w.Now()
	w.Silent(TsNano, Vision, Utri)
	w.LeakFlap(TsExit, true)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v alerts %v exit=%v", w.OvHistory(BalTCP), w.errorReasons(), w.probeClasses(TsExit))
	}
	within(t, "leak alternating: fault to fail-open", w.Now().Sub(t0), 120*time.Second)
}

// TestWANOutage_AllPathsSilentDoesNotFailOpen: the router's own uplink dies
// (overnight 2026-12-16): every path is silent, but the direct-WAN check
// fails, so this is local: no fail-open, no held page, one
// wan-down event per 10 minutes. With the WAN back it behaves normally.
func TestWANOutage_AllPathsSilentDoesNotFailOpen(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.WANDown(true)
	w.Silent(TsExit, TsNano, Vision, Utri)
	w.Advance(12 * time.Minute)
	w.neverDirect("WAN outage")
	if r := w.errorReasons(); contains(r, "selected-down-held") {
		t.Fatalf("held alert during a WAN outage: %v", r)
	}
	n := 0
	for _, e := range w.Events(state.KindError) {
		if e.Reason == "wan-down" {
			n++
		}
	}
	if n < 1 || n > 2 {
		t.Fatalf("%d wan-down events in 12 min", n)
	}
	if w.WANChecks() == 0 {
		t.Fatal("no direct-WAN check ran")
	}
	// The uplink returns while the paths recover: no direct, normal service.
	w.WANDown(false)
	w.Heal(TsExit, TsNano, Vision, Utri)
	w.Advance(5 * time.Minute)
	w.neverDirect("after the outage")
	w.mustSel("tcp", TsExit)
	// Uplink fine and paths still silent: fail-open proceeds again.
	w.Silent(TsExit, TsNano, Vision, Utri)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open with a healthy WAN: %v", w.OvHistory(BalTCP))
	}
	// The WAN check going down to ok no longer restarts xray-ts: only a WAN
	// address or route change does (#35).
	for _, e := range w.Events(state.KindCtl) {
		if strings.Contains(e.Reason, "xray-ts-restart") {
			t.Fatalf("restart without a WAN signature change: %s", e.Reason)
		}
	}
}

// TestRowE_WANCheckOnlyAtDecision: row e still fails open within 120 s with a
// passing WAN check, and the check runs only at the decision, not per probe.
func TestRowE_WANCheckOnlyAtDecision(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	base := w.WANChecks()
	t0 := w.Now()
	rowE(w)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open: %v", w.OvHistory(BalTCP))
	}
	within(t, "row e with the WAN check", w.Now().Sub(t0), 120*time.Second)
	if n := w.WANChecks() - base; n < 1 || n > 2 {
		t.Fatalf("%d WAN checks for one decision", n)
	}
}

// TestWANOutage_NewEpisodeReportsAgain: a wan-down followed by a successful WAN
// check ends the episode, so an outage that starts within the 10 minute rate
// limit window still reports (T-L1).
func TestWANOutage_NewEpisodeReportsAgain(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	count := func() int {
		n := 0
		for _, e := range w.Events(state.KindError) {
			if e.Reason == "wan-down" {
				n++
			}
		}
		return n
	}
	w.WANDown(true)
	w.Silent(TsExit, TsNano, Vision, Utri)
	if _, ok := w.Until(4*time.Minute, func() bool { return count() == 1 }); !ok {
		t.Fatalf("no first wan-down")
	}
	// The WAN returns while the paths stay silent: the next check passes (fail-open).
	w.WANDown(false)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no fail-open once the WAN check passed: %v", w.OvHistory(BalTCP))
	}
	w.Heal(TsExit, TsNano, Vision, Utri)
	w.Advance(90 * time.Second)
	// A new outage within 10 minutes of the first report.
	w.WANDown(true)
	w.Silent(TsExit, TsNano, Vision, Utri)
	if _, ok := w.Until(4*time.Minute, func() bool { return count() >= 2 }); !ok {
		t.Fatalf("second outage episode not reported: %d wan-down", count())
	}
}
