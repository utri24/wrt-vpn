package controller

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// The checks themselves must be able to fail. Each case starts a healthy loop,
// confirms the checks are quiet, then corrupts the ground truth (or the
// published record) the way a controller bug would, and expects exactly that
// invariant to fire.
func TestChaosChecksCanFail(t *testing.T) {
	setup := func(t *testing.T) *chaos {
		e := startEnv(t, opts{})
		e.advance(40 * time.Second)
		c := &chaos{
			t: t, e: e, rng: rand.New(rand.NewSource(1)), seed: 1, hostGen: 1,
			res:  &chaosResult{fails: map[string]*chaosFail{}},
			evTo: map[string]string{}, lineTo: map[string]string{},
		}
		c.checkAll(e.status())
		// I8 is red on the current code (Override runs on the owner goroutine),
		// so it fires on the healthy loop; that is its own proof of life.
		delete(c.res.fails, "I8")
		if len(c.res.fails) != 0 {
			t.Fatalf("healthy loop already fails: %v", c.res.fails)
		}
		return c
	}
	cases := []struct {
		id   string
		do   func(c *chaos)
		want bool
	}{
		{"I1", func(c *chaos) {
			c.e.xr.override["priority-tcp"] = "ts-nano"
			_ = c.e.xr.Override(context.Background(), "priority-udp", "direct")
		}, true},
		{"I2", func(c *chaos) { c.e.xr.mu.Lock(); c.e.xr.override["priority-tcp"] = "direct"; c.e.xr.mu.Unlock() }, true},
		{"I3", func(c *chaos) { c.e.xr.mu.Lock(); c.e.xr.override["priority-udp"] = "ts-nano"; c.e.xr.mu.Unlock() }, true},
		{"I4", func(c *chaos) { c.e.xr.mu.Lock(); c.e.xr.override["priority-ctl"] = "utri-ssh"; c.e.xr.mu.Unlock() }, true},
		{"I5", func(c *chaos) {
			c.e.ring.Add(state.Event{Kind: state.KindSwitch, Net: "tcp", From: "unknown", To: "proxy-welcome", At: c.e.clk.Now()})
		}, true},
		{"I6", func(c *chaos) {
			c.e.xr.restart() // a new generation: nothing listed yet
			_ = c.e.xr.Override(context.Background(), "priority-ctl", "proxy-welcome")
		}, true},
		{"I7", func(c *chaos) { c.e.ts.mu.Lock(); c.e.ts.connSamples = 0; c.e.ts.mu.Unlock() }, true},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			c := setup(t)
			tc.do(c)
			c.checkAll(c.e.status())
			if (c.res.fails[tc.id] != nil) != tc.want {
				t.Fatalf("%s did not fire after corrupting the ground truth: %v", tc.id, c.res.fails)
			}
			c.e.xr.mu.Lock()
			c.e.xr.violation = nil
			c.e.xr.mu.Unlock()
		})
	}
}
