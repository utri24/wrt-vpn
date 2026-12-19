package sim

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// TestShadowIssuesNoOverridesAndNoUtriLaunches: the failover scenario, the
// fail-open scenario and a coordination loss, all in shadow mode, with an
// Xray writer and a utri manager wired in on purpose. The controller must
// drop both: zero Override calls, zero ssh starts or signals, simulated
// selections that still move, and no change to what Xray really uses.
func TestShadowIssuesNoOverridesAndNoUtriLaunches(t *testing.T) {
	w := New(t, Options{Shadow: true, WorstJitter: true, Lat: worstLat()})
	w.Start()
	w.Advance(2 * time.Minute)

	w.Blackhole(TsNano)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Sel("tcp") == Vision }); !ok {
		t.Fatalf("shadow did not simulate the failover: tcp=%s", w.Sel("tcp"))
	}
	w.CoordDown(Vision, true) // a coordination loss: the ctl machine only simulates
	w.Blackhole(Vision)
	w.Advance(5 * time.Minute)
	w.Blackhole(Utri)
	if _, ok := w.Until(10*time.Minute, func() bool { return w.Sel("tcp") == Direct }); !ok {
		t.Fatalf("shadow did not simulate fail-open: tcp=%s", w.Sel("tcp"))
	}
	w.Advance(2 * time.Minute)
	w.RestartXray(0) // a restart must not make the shadow write anything either
	w.Advance(30 * time.Second)

	if n := w.OverrideCalls(); n != 0 {
		t.Fatalf("shadow issued %d overrides: %v %v", n, w.OvHistory(BalTCP), w.OvHistory(BalCtl))
	}
	if n := len(w.Launch.Starts()) + len(w.Launch.Signals()); n != 0 {
		t.Fatalf("shadow touched ssh: starts=%v signals=%v", w.Launch.Starts(), w.Launch.Signals())
	}
	for _, b := range []string{BalTCP, BalUDP, BalCtl} {
		if o := w.Override(b); o != "" {
			t.Fatalf("%s holds an override %q", b, o)
		}
	}
	s := w.Snap()
	if !s.Shadow || s.Selections.TCP.Selected != Direct {
		t.Fatalf("snapshot: shadow=%v tcp=%+v", s.Shadow, s.Selections.TCP)
	}
	if s.Selections.TCP.Actual != "" { // no override in Xray: unknown, never the principle fallback
		t.Fatalf("actual must stay unknown while Xray holds no override: %+v", s.Selections.TCP)
	}
	if len(w.Events(state.KindSwitch))+len(w.Events(state.KindFailOpen)) == 0 {
		t.Fatal("no simulated switch events")
	}
	if len(w.Log.Lines()) == 0 {
		t.Fatal("no syslog switch lines")
	}
	for _, l := range w.Log.Lines() {
		if !strings.HasPrefix(l, "wrt-priority-shadow: ") || !strings.Contains(l, " -> ") || !strings.Contains(l, " reason=") {
			t.Fatalf("switch line not in shadow format: %q", l)
		}
	}
	// Every simulated switch event has exactly one syslog line.
	if n, e := len(w.Log.Lines()), len(w.Events(state.KindSwitch))+len(w.Events(state.KindFailOpen)); n != e {
		t.Fatalf("%d syslog lines for %d switch events", n, e)
	}
}
