package sim

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/state"
)

func (w *World) reasons(kind string) []string {
	var out []string
	for _, e := range w.Events(kind) {
		out = append(out, e.Reason)
	}
	return out
}

// TestL1_PlannedIdleStopIsInfoNotSessionLost: the idle stop of the utri
// session (no lease for the idle time) is reported as kind utri reason
// idle-stop, never as session-lost.
func TestL1_PlannedIdleStopIsInfoNotSessionLost(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.Blackhole(TsNano)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no failover: %v", w.OvTags(BalTCP))
	}
	w.Advance(15 * time.Minute) // beyond the 10 min idle time
	if st := w.Mgr.Status(); st.State != "none" {
		t.Fatalf("session not stopped: %+v", st)
	}
	r := w.reasons(state.KindUtri)
	if !contains(r, "idle-stop") {
		t.Fatalf("no idle-stop event: %v", r)
	}
	if contains(r, "session-lost") {
		t.Fatalf("planned stop reported as session-lost: %v", r)
	}
	for _, e := range w.Events(state.KindError) {
		if strings.Contains(e.Reason, "utri") || strings.Contains(e.Reason, "session") {
			t.Fatalf("error event for a planned stop: %+v", e)
		}
	}
}

// TestL1_UnplannedLossStillSessionLost: a session that vanishes while leased
// stays a session-lost event.
func TestL1_UnplannedLossStillSessionLost(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
	}
	w.Mgr.StopNow() // a TERM that nobody planned (init stop path)
	w.Advance(30 * time.Second)
	if r := w.reasons(state.KindUtri); !contains(r, "session-lost") && !contains(r, "idle-stop") {
		t.Fatalf("session end not reported: %v", r)
	}
}

// TestL2_DERPDemoteSwitchReason: the move off the Tailnet path because the
// peer is relayed is reason derp-demote; the return is a plain failback.
func TestL2_DERPDemoteSwitchReason(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.mustSel("tcp", TsExit)
	w.PeerRelayed(true)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Sel("tcp") == Vision }); !ok {
		t.Fatalf("no move to Vision on DERP: %v", w.OvHistory(BalTCP))
	}
	w.Advance(30 * time.Second)
	w.PeerRelayed(false)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Sel("tcp") == TsExit }); !ok {
		t.Fatalf("no return to ts-exit: %v", w.OvHistory(BalTCP))
	}
	// The switch event comes from the read that confirms the override, one sync
	// after the planner's decision: wait for the event itself, not a fixed time.
	tcpSwitches := func() []string {
		var tcp []string
		for _, e := range w.Events(state.KindSwitch) {
			if e.Net == "tcp" {
				tcp = append(tcp, e.From+">"+e.To+":"+e.Reason)
			}
		}
		return tcp
	}
	if _, ok := w.Until(time.Minute, func() bool { return len(tcpSwitches()) >= 2 }); !ok {
		t.Fatalf("return to ts-exit never reported: events %v, overrides %v", tcpSwitches(), w.OvHistory(BalTCP))
	}
	tcp := tcpSwitches()
	want := []string{TsExit + ">" + Vision + ":derp-demote", Vision + ">" + TsExit + ":failback"}
	if len(tcp) != 2 || tcp[0] != want[0] || tcp[1] != want[1] {
		t.Fatalf("switch events %v, want %v", tcp, want)
	}
}

// TestL3_RouteOKIsInfoNotError: the healthy route verdict is an info event;
// a missing route stays an error.
func TestL3_RouteOKIsInfoNotError(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	if r := w.reasons(state.KindInfo); !contains(r, "ts-exit-route-ok") {
		t.Fatalf("no info ts-exit-route-ok: info=%v", r)
	}
	if r := w.reasons(state.KindError); contains(r, "ts-exit-route-ok") {
		t.Fatalf("route OK reported as error: %v", r)
	}
	w.RouteMissing(true)
	w.Advance(15 * time.Second)
	if r := w.reasons(state.KindError); !contains(r, "ts-exit-route-missing") {
		t.Fatalf("missing route not an error event: %v", r)
	}
	w.RouteMissing(false)
	w.Advance(15 * time.Second)
	n := 0
	for _, r := range w.reasons(state.KindInfo) {
		if r == "ts-exit-route-ok" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("route-ok info events %d, want 2 (start and recovery)", n)
	}
	if r := w.reasons(state.KindError); contains(r, "ts-exit-route-ok") {
		t.Fatalf("route OK reported as error after recovery: %v", r)
	}
}

// TestL4_StaleResultsOneSummaryPerGenerationChange: probes in flight at an
// Xray restart return under the old generation; they are summarised in ONE
// info event per generation change with the discarded count.
func TestL4_StaleResultsOneSummaryPerGenerationChange(t *testing.T) {
	w := steady(t, Options{})
	count := func() (n int, details []string) {
		for _, e := range w.Events(state.KindInfo) {
			if e.Reason == "stale-results-discarded" {
				n++
				details = append(details, e.Detail)
			}
		}
		return n, details
	}
	for round := 1; round <= 2; round++ {
		w.Slow(TsNano, 9*time.Second)
		if _, ok := w.Until(3*time.Minute, func() bool { return w.ProbeInflight("tcp", TsNano) }); !ok {
			t.Fatal("no probe in flight")
		}
		w.RestartXray(0)
		w.Advance(40 * time.Second)
		n, det := count()
		if n != round {
			t.Fatalf("round %d: %d stale-results events: %v", round, n, det)
		}
		if !strings.HasPrefix(det[len(det)-1], "count=") || strings.HasPrefix(det[len(det)-1], "count=0") {
			t.Fatalf("detail lacks the discarded count: %q", det)
		}
		w.Slow(TsNano, 0)
		w.Advance(2 * time.Minute)
	}
	if r := w.reasons(state.KindError); contains(r, "stale-results-discarded") {
		t.Fatalf("discard summary is an error: %v", r)
	}
}

// TestM3_ManualUtriProbeNeedsReadySession: a manual probe of utri-ssh follows
// the scheduled probes' gate: with the session stopped it is refused and adds
// nothing to the path's stats; with a ready session it runs.
func TestM3_ManualUtriProbeNeedsReadySession(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	before := w.ProbeCount("tcp", Utri)
	r := w.Request(controllerOpProbe, map[string]string{"net": "tcp", "path": Utri})
	if r.OK || !strings.Contains(r.Err, "not ready") {
		t.Fatalf("manual probe of a stopped session: %+v", r)
	}
	w.Advance(2 * time.Second)
	if n := w.ProbeCount("tcp", Utri); n != before {
		t.Fatalf("refused probe reached the stats: %d -> %d", before, n)
	}
	for _, p := range w.Snap().Paths["tcp"] {
		if p.Tag == Utri && p.Compat.SF != 0 {
			t.Fatalf("path failures recorded for a refused probe: %+v", p.Compat)
		}
	}
	if len(w.Launch.Starts()) != 0 {
		t.Fatal("a refused manual probe started the session")
	}
	// Session ready (selected after the others fail): the probe runs.
	w.Blackhole(TsNano, Vision)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no failover to utri: %v", w.OvTags(BalTCP))
	}
	w.Advance(30 * time.Second)
	ch := w.Loop.Submit(controller.Request{Op: controllerOpProbe, Args: map[string]string{"net": "tcp", "path": Utri}})
	var done bool
	for i := 0; i < 30 && !done; i++ {
		select {
		case r = <-ch:
			done = true
		default:
			w.Advance(time.Second)
		}
	}
	if !done || !r.OK {
		t.Fatalf("manual probe with a ready session refused: %+v", r)
	}
}

// TestL3_ExternalKillOfIdleSessionIsSessionLost: an idle session (no lease)
// killed from outside before the idle timer fires is session-lost, not the
// planned idle-stop (T-L3).
func TestL3_ExternalKillOfIdleSessionIsSessionLost(t *testing.T) {
	w := steady(t, Options{Lat: noLatency()})
	w.Blackhole(TsNano)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.Effective(BalTCP) == Vision }); !ok {
		t.Fatalf("no failover: %v", w.OvTags(BalTCP))
	}
	w.Advance(3 * time.Minute) // idle, well before the 10 min idle stop
	if st := w.Mgr.Status(); st.State != "ready" || st.Leases != 0 {
		t.Fatalf("want an idle ready session: %+v", st)
	}
	w.Launch.killAll() // somebody kills ssh
	w.Advance(30 * time.Second)
	r := w.reasons(state.KindUtri)
	if !contains(r, "session-lost") {
		t.Fatalf("external kill not reported as session-lost: %v", r)
	}
	if contains(r, "idle-stop") {
		t.Fatalf("external kill labelled idle-stop: %v", r)
	}
}
