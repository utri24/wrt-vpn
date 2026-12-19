package sim

import (
	"testing"
	"time"
)

// TestFailoverWithin120s: the active path blackholes right after a passing
// probe; with worst-case jitter, probe timeouts and latencies (gate eval,
// disco ping, utri start 5 s, API 1 s per call, worker queueing on the single
// ctl slot) user traffic must be on a working path within 120 s of that
// last passing probe.
func TestFailoverWithin120s(t *testing.T) {
	cases := []struct {
		name string
		dead []string
		udp  bool
		pre  func(*World)
		want string
	}{
		{"to-tailnet-idle-peer", []string{TsExit}, false, func(w *World) { w.IdlePeer(true, false) }, TsNano},
		{"to-utri-when-tailnet-and-vision-dead", []string{TsExit, TsNano, Vision}, false, nil, Utri},
		{"to-vision-when-tailscaled-stopped", nil, false, func(w *World) { w.StopTailscaled() }, Vision},
		{"escalate-to-fail-open", []string{TsExit, TsNano, Vision, Utri}, true, nil, Direct},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := steady(t, Options{TsExit: true})
			w.mustSel("tcp", TsExit)
			w.untilPass("tcp", TsExit, 3*time.Minute) // the last passing probe
			last := w.lastPassEnd("tcp", TsExit)
			if c.pre != nil {
				c.pre(w)
			}
			w.Blackhole(c.dead...)
			if c.name == "to-vision-when-tailscaled-stopped" {
				w.Blackhole(TsExit) // ts-exit was the active path; tailscaled stop kills it too
			}
			if c.udp {
				w.BlackholeUDP(TsExit, TsNano, Vision)
			}
			if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == c.want }); !ok {
				t.Fatalf("no failover to %s within 150 s; tcp history %v", c.want, w.OvHistory(BalTCP))
			}
			within(t, "failover from last passing probe", w.Now().Sub(last), 120*time.Second)
			if c.want != Direct && !w.UserTCPWorks() {
				t.Fatalf("user traffic still broken on %s", c.want)
			}
			if c.name == "to-tailnet-idle-peer" && len(w.Discos()) == 0 {
				t.Fatal("no disco ping for the idle Tailnet candidate")
			}
			if c.want == Utri && len(w.Launch.Starts()) == 0 {
				t.Fatal("utri-socks was never started")
			}
		})
	}
}
