package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// Includes reconstructed silence durations from #20, not captured probe data.
func TestBlackoutRecoveryDoesNotFlap(t *testing.T) {
	for _, duration := range []time.Duration{71 * time.Second, 75 * time.Second, 94 * time.Second, 191 * time.Second, 4 * time.Minute} {
		t.Run(duration.String(), func(t *testing.T) {
			w := steady(t, Options{TsExit: true})
			w.WANDown(true)
			w.Silent(TsExit, TsNano, Vision, Utri)
			w.Advance(duration)
			w.neverDirect("WAN blackout")
			start := w.Now()
			before := len(w.OvHistory(BalTCP))
			w.WANDown(false)
			w.Heal(TsExit, TsNano, Vision, Utri)
			w.Advance(5 * time.Minute)
			if h := w.OvHistory(BalTCP); len(h)-before != 0 {
				t.Fatalf("%d switches after recovery: %v", len(h)-before, h)
			}
			for _, e := range w.Events(state.KindSwitch) {
				if !e.At.Before(start) && e.Reason == "flaky" {
					t.Fatalf("flaky after recovery: %+v", e)
				}
			}
		})
	}
}

func TestBlackoutRecoveryActiveStillDown(t *testing.T) {
	w := steady(t, Options{TsExit: true})
	w.WANDown(true)
	w.Silent(TsExit, TsNano, Vision, Utri)
	w.Advance(191 * time.Second)
	w.WANDown(false)
	w.Heal(TsNano, Vision, Utri)
	if _, ok := w.Until(time.Minute, func() bool {
		return w.Effective(BalTCP) == Vision || w.Effective(BalTCP) == TsNano
	}); !ok {
		t.Fatalf("failed active path retained after WAN recovery: %v", w.OvHistory(BalTCP))
	}
}
