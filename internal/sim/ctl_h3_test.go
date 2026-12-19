package sim

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// TestH3_CtlColdStartUtriLastGood: R3 H3. The persisted ctl last-good is
// utri-ssh (the flash copy survives a reboot), no -D session is ready at start
// and tailscaled reports control connected. Whatever override Xray holds, the
// ctl machine must not stay silent: it either adopts the connected override or
// writes the last-good one, and the snapshot shows the ctl selection.
func TestH3_CtlColdStartUtriLastGood(t *testing.T) {
	for _, c := range []struct{ name, override string }{
		{"override-utri-ssh", Utri},
		{"override-proxy-welcome", Vision},
		{"override-empty", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := New(t, Options{
				WorstJitter: true, Lat: worstLat(), NoUtriMgr: false,
				CtlLastGood: planner.LastGood{Tag: Utri, At: Start.Add(-time.Hour)},
				CtlOverride: c.override,
			})
			w.Start()
			w.Advance(90 * time.Second)
			sel := w.Snap().Selections.Ctl.Selected
			var evs []string
			for _, e := range w.Events(state.KindCtl) {
				evs = append(evs, e.Reason)
			}
			t.Logf("override %q: ctl selected %q, events %v, ovs %v", c.override, sel, evs, w.OvTags(BalCtl))
			if sel == "" {
				t.Fatalf("snapshot shows no ctl selection")
			}
			if len(evs) == 0 {
				t.Fatalf("the ctl machine was silent")
			}
		})
	}
}

// TestM1_CtlNeverAdoptsPrincipleAndSurvivesRestart: R3 M1. Without an override
// the ctl balancer is random, so a cold start must write one (never adopt the
// principle), and an Xray restart that wipes it is repaired within ~5 s.
func TestM1_CtlNeverAdoptsPrincipleAndSurvivesRestart(t *testing.T) {
	l := DefaultLatencies()
	w := New(t, Options{WorstJitter: true, Lat: &l})
	w.Start()
	if _, ok := w.Until(30*time.Second, func() bool { return w.Override(BalCtl) != "" }); !ok {
		t.Fatalf("cold start wrote no ctl override: %v", w.OvTags(BalCtl))
	}
	for _, e := range w.Events(state.KindCtl) {
		if strings.Contains(e.Reason, "adopted") {
			t.Fatalf("adopted without an override: %s", e.Reason)
		}
	}
	want := w.Override(BalCtl)
	w.Advance(30 * time.Second)
	restart := w.Now()
	w.RestartXray(0)
	if w.Override(BalCtl) != "" {
		t.Fatal("restart did not clear the ctl override")
	}
	if _, ok := w.Until(10*time.Second, func() bool { return w.Override(BalCtl) == want }); !ok {
		t.Fatalf("ctl override not re-applied: %v", w.OvTags(BalCtl))
	}
	within(t, "ctl re-apply after restart", w.Now().Sub(restart), 6*time.Second)
}

// TestM1_AdoptedCtlOverrideReappliedAfterRestart: an adopted (real, connected)
// override is desired too, so a later restart restores it.
func TestM1_AdoptedCtlOverrideReappliedAfterRestart(t *testing.T) {
	l := DefaultLatencies()
	w := New(t, Options{WorstJitter: true, Lat: &l, CtlOverride: Vision})
	w.Start()
	w.Advance(30 * time.Second)
	if n := len(w.OvTags(BalCtl)); n != 0 {
		t.Fatalf("adopted override rewritten: %v", w.OvTags(BalCtl))
	}
	restart := w.Now()
	w.RestartXray(0)
	if _, ok := w.Until(10*time.Second, func() bool { return w.Override(BalCtl) == Vision }); !ok {
		t.Fatalf("adopted ctl override not re-applied: %v", w.OvTags(BalCtl))
	}
	within(t, "adopted ctl re-apply", w.Now().Sub(restart), 6*time.Second)
}
