package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

func TestBlackoutRecoveryDoesNotFlap(t *testing.T) {
	for _, duration := range []time.Duration{75 * time.Second, 4 * time.Minute} {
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
			if h := w.OvHistory(BalTCP); len(h)-before > 1 {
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
