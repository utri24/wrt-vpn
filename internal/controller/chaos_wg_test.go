package controller

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

// The config with a wg path under the same random faults, plus the tunnel
// faults F12 to F15, outside changes (address, fingerprint, wg-reopen), a dead
// WAN and a missing command. W1 to W6 are read from the tunnel model, the
// openers it was asked to send and what the controller publishes.

// chaosWithWG selects the config of the run (see chaosExecute).
var chaosWithWG bool

var (
	chaosWGPaths = []string{"wg", "proxy-welcome", "ts-nano", "utri-ssh"}
	chaosWGTags  = []string{"wg", "proxy-welcome", "ts-nano", "utri-ssh", "direct"}
)

type chaosWG struct {
	*wgEnv
	evSeq uint64
	// W4: the previous open and the opens the back-off counts since it
	// started over.
	lastOpen time.Time
	counted  int
	// W5: since when the path is not ready, and since when nothing but the
	// tunnel is at fault.
	notReady, calm time.Time
	addrs          int
}

func (c *chaos) startWG(o opts) {
	c.paths, c.tags = chaosWGPaths, chaosWGTags
	w := newWGEnv(c.t, o, nil)
	w.noAssert = true
	c.wg = &chaosWG{wgEnv: w}
	startLoop(c.t, w.env)
	c.e = w.env
}

func (c *chaos) advance(d time.Duration) {
	if c.wg != nil {
		c.wg.run(d)
		return
	}
	c.e.advance(d)
}

func chaosWGActions() []chaosAction {
	return []chaosAction{
		{4, "F12 opener", func(c *chaos) {
			w := c.wg
			w.set(func() { w.openerFail = true })
			c.addFault(&fault{name: "F12 opener cannot be sent", heal: func() { w.set(func() { w.openerFail = false }) }})
			c.logf("F12 the opener cannot be sent")
		}},
		{9, "F13 command", func(c *chaos) {
			n := 1 + c.pick(24)
			f := wgfake.Failure{Applied: c.pick(2) == 0, Exit: c.pick(2) == 0}
			c.wg.k.FailAt(n, f)
			c.logf("F13 tunnel command %d from now fails %+v", n, f)
		}},
		{2, "F13 missing command", func(c *chaos) {
			w := c.wg
			name := []string{"ip", "wg", "nft"}[c.pick(3)]
			w.k.MissingTool = name
			c.addFault(&fault{name: "F13 no " + name, heal: func() { w.k.MissingTool = "" }})
			c.logf("F13 command %s is missing", name)
		}},
		{9, "F14 freeze", func(c *chaos) {
			c.wg.freeze()
			c.logf("F14 the current flow is frozen")
		}},
		{3, "F14 freeze all", func(c *chaos) {
			w := c.wg
			w.set(func() { w.freezeNew = true })
			w.freeze()
			c.addFault(&fault{name: "F14 every flow freezes", heal: func() { w.set(func() { w.freezeNew = false }) }})
			c.logf("F14 every flow is frozen")
		}},
		{3, "F15 rules", func(c *chaos) { c.wg.k.FlushRules(); c.logf("F15 ip rules flushed") }},
		{3, "F15 link", func(c *chaos) { c.wg.k.DeleteLinks(); c.logf("F15 interface removed") }},
		{2, "F15 route", func(c *chaos) { c.wg.k.DropRoutes(); c.logf("F15 route removed") }},
		{4, "WAN down", func(c *chaos) {
			w := c.wg
			w.set(func() { w.wanDown = true })
			c.addFault(&fault{name: "tunnel WAN down", heal: func() { w.set(func() { w.wanDown = false }) }})
			c.logf("the WAN under the tunnel is down")
		}},
		{3, "address", func(c *chaos) {
			c.wg.addrs++
			a := fmt.Sprintf("192.0.2.%d", 1+c.wg.addrs%200)
			c.wg.moveHub(a)
			c.logf("the hub moves to %s", a)
		}},
		{2, "fingerprint", func(c *chaos) {
			w := c.wg
			w.set(func() { w.sig += "x" })
			c.logf("WAN fingerprint changes")
		}},
		{2, "reopen", func(c *chaos) { c.e.req(OpWGReopen, nil); c.logf("wg-reopen") }},
	}
}

func (c *chaos) healWG() {
	if c.wg == nil {
		return
	}
	w := c.wg
	w.k.FailAt(0, wgfake.Failure{})
	w.k.MissingTool = ""
	w.set(func() { w.openerFail, w.freezeNew, w.wanDown = false, false, false })
	// A path the self-check disabled for a wrong route (F10) stays so until a
	// new Xray generation: the fixed routing arrives with a restart. Without
	// one the path has no data probe, and W6 is about the tunnel.
	evs, _, _ := c.e.ring.Since("inst", 0)
	for _, ev := range evs {
		if ev.Reason == "path-disabled" && strings.HasPrefix(ev.Detail, "wg:") {
			c.e.xr.restart()
			c.hostGen++
			c.setHostGen()
			c.restartAt, c.restartPending = c.e.clk.Now(), true
			c.logf("the routing of wg is fixed by an Xray restart -> gen %d", c.hostGen)
			return
		}
	}
}

// tunnelFault reports a fault that only the tunnel sees.
func tunnelFault(name string) bool {
	for _, p := range []string{"F12", "F13", "F14", "tunnel ", "F6 wg "} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// w5After is how long the tunnel must be unready, with no other fault, before
// W5 requires the traffic to be elsewhere: far longer than the 15 s grace.
const w5After = 60 * time.Second

func (c *chaos) checkWG(snap *state.Snapshot) {
	w := c.wg
	if w == nil {
		return
	}
	now := c.e.clk.Now()
	// W1 and W2, as the model saw the packets.
	for _, v := range w.k.Violations() {
		c.fail(v[:2], "%s", v)
	}
	w.mu.Lock()
	unguarded, onOwner := w.unguarded, w.onOwner
	opens := append([]wgOpenRec(nil), w.opens...)
	w.mu.Unlock()
	// W1: not eligible before the guard.
	if unguarded != 0 {
		c.fail("W1", "%d probes of wg without the guard", unguarded)
	}
	if !w.k.Guarded() {
		for _, b := range []string{"priority-tcp", "priority-udp"} {
			if c.e.xr.get(b) == "wg" {
				c.fail("W1", "%s is on wg without the guard", b)
			}
		}
	}
	// W3.
	if onOwner != 0 {
		c.fail("W3", "%d tunnel operations on the owner goroutine", onOwner)
	}
	if n := w.overlap.Load(); n > 1 {
		c.fail("W3", "%d tunnel operations overlapped", n)
	}
	// W4: nothing opens while the WAN check fails; failures follow the back-off.
	for _, o := range opens {
		if o.wanDown {
			c.fail("W4", "opener sent at %s while the WAN check fails", o.at.Format("15:04:05"))
		}
	}
	evs, _, _ := c.e.ring.Since("inst", w.evSeq)
	for _, ev := range evs {
		w.evSeq = ev.Seq
		if ev.Reason != "wg-open" {
			continue
		}
		change := strings.Contains(ev.Detail, "reason=address-change") || strings.Contains(ev.Detail, "reason=wan-change")
		gap := ev.At.Sub(w.lastOpen)
		if change || gap >= 10*time.Minute {
			w.counted = 0
		} else if w.counted > 0 {
			delays := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}
			if min := delays[minInt(w.counted, len(delays))-1]; gap < min {
				c.fail("W4", "open %d since the back-off started came after %v, want %v (%s)", w.counted+1, gap, min, ev.Detail)
			}
		}
		w.counted++
		w.lastOpen = ev.At
	}
	// W5: an unusable tunnel takes only its own path out.
	calm := true
	for _, f := range c.faults {
		calm = calm && tunnelFault(f.name)
	}
	x := c.e.xr
	x.mu.Lock()
	calm = calm && x.failOv == 0 && x.applyErrNext == 0 && x.failList == 0
	x.mu.Unlock()
	switch {
	case !calm:
		w.calm = time.Time{}
	case w.calm.IsZero():
		w.calm = now
	}
	switch {
	case snap.WG == nil || snap.WG.State == "ready":
		w.notReady = time.Time{}
	case w.notReady.IsZero():
		w.notReady = now
	}
	if !w.notReady.IsZero() && !w.calm.IsZero() && now.Sub(w.notReady) >= w5After && now.Sub(w.calm) >= w5After {
		for _, net := range []string{"tcp", "udp"} {
			if real := x.get(chaosBal + net); snap.Selections.Net(net).Selected == "wg" || real == "wg" {
				c.fail("W5", "%s still on wg (selected %q, real %q) with the tunnel %s for %v", net, snap.Selections.Net(net).Selected, real, snap.WG.State, now.Sub(w.notReady))
			}
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// w6Bound is the recovery cadence of the path, one back-off step and 90 s.
const w6Bound = 600*time.Second + 900*time.Second + 90*time.Second

// checkW6: with every fault healed the tunnel gets a working flow by itself.
func (c *chaos) checkW6(healed time.Time) {
	w := c.wg
	if w == nil {
		return
	}
	for !w.flowWorks() {
		if c.e.clk.Now().Sub(healed) > w6Bound {
			c.fail("W6", "no working flow %v after the faults stopped: %+v", w6Bound, c.e.status().WG)
			return
		}
		c.advance(chaosReconcile)
		c.checkAll(c.e.status())
	}
}

func TestChaosWG(t *testing.T) {
	seeds, steps, one := chaosEnv(t)
	chaosWithWG = true
	t.Cleanup(func() { chaosWithWG = false })
	if one != 0 {
		runChaos(t, one, steps)
		return
	}
	for s := int64(1); s <= int64(seeds); s++ {
		s := s
		t.Run(fmt.Sprintf("seed-%d", s), func(t *testing.T) { runChaos(t, s, steps) })
	}
}

// The W checks must be able to fail (see TestChaosChecksCanFail).
func TestChaosWGChecksCanFail(t *testing.T) {
	setup := func(t *testing.T) *chaos {
		c := &chaos{
			t: t, rng: rand.New(rand.NewSource(1)), seed: 1, hostGen: 1,
			res:  &chaosResult{fails: map[string]*chaosFail{}},
			evTo: map[string]string{}, lineTo: map[string]string{},
		}
		c.startWG(opts{})
		c.advance(120 * time.Second)
		c.checkAll(c.e.status())
		if len(c.res.fails) != 0 || c.e.xr.get("priority-tcp") != "wg" {
			t.Fatalf("healthy loop: tcp %q, failures %v", c.e.xr.get("priority-tcp"), c.res.fails)
		}
		return c
	}
	check := func(c *chaos) { c.checkAll(c.e.status()) }
	cases := map[string]struct {
		id string
		do func(c *chaos)
	}{
		"guard gone under the override": {"W1", func(c *chaos) { c.wg.k.RemoveGuard(); check(c) }},
		"new port without opener": {"W2", func(c *chaos) {
			if _, _, err := c.wg.k.Exec(c.t.Context(), "wg", "set", "wgvpn", "listen-port", "1234", "private-key", c.wg.wcfg.PrivateKeyFile); err != nil {
				c.t.Fatal(err)
			}
			check(c)
		}},
		"overlapping operations": {"W3", func(c *chaos) { c.wg.overlap.Store(2); check(c) }},
		"open with the WAN down": {"W4", func(c *chaos) {
			c.wg.set(func() { c.wg.opens = append(c.wg.opens, wgOpenRec{wanDown: true}) })
			check(c)
		}},
		"opens without back-off": {"W4", func(c *chaos) {
			for range 2 {
				c.e.ring.Add(state.Event{Kind: state.KindInfo, Path: "wg", Reason: "wg-open", Detail: "reason=broken", At: c.e.clk.Now()})
			}
			check(c)
		}},
		"unready tunnel keeps traffic": {"W5", func(c *chaos) {
			snap := c.e.status()
			bad := *snap
			bad.WG = &state.WG{State: "incomplete"}
			c.checkAll(&bad)
			c.advance(w5After)
			c.checkAll(&bad)
		}},
		"no flow comes back": {"W6", func(c *chaos) {
			c.wg.set(func() { c.wg.freezeNew = true })
			c.wg.freeze()
			c.checkW6(c.e.clk.Now())
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := setup(t)
			tc.do(c)
			if c.res.fails[tc.id] == nil {
				t.Fatalf("%s did not fire: %v", tc.id, c.res.fails)
			}
			c.e.xr.mu.Lock()
			c.e.xr.violation = nil
			c.e.xr.mu.Unlock()
		})
	}
}
