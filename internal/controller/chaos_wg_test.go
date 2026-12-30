package controller

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

// The config with a wg path under the same random faults, plus the tunnel
// faults F12 to F16, outside changes (address, fingerprint, wg-reopen), a dead
// WAN, a dead carrier, a dead direct route, late carrier packets and a missing
// command. The hub always has inner traffic. W1 to W7 are read from the tunnel model, the
// opens it started and what the controller publishes.

// chaosWithWG selects the config of the run (see chaosExecute).
var chaosWithWG bool

var (
	chaosWGPaths = []string{"wg", "proxy-welcome", "ts-nano", "utri-ssh"}
	chaosWGTags  = []string{"wg", "proxy-welcome", "ts-nano", "utri-ssh", "direct"}
)

type chaosWG struct {
	*wgEnv
	evSeq uint64
	// W4: the previous open, the opens the back-off counts since it started
	// over, and the last sample that does not prove a failure (see sampleWG).
	lastOpen, unproven time.Time
	counted            int
	// W5: since when the path is not ready, and since when nothing but the
	// tunnel is at fault.
	notReady, calm time.Time
	addrs          int
}

func (c *chaos) startWG(o opts) {
	c.paths, c.tags = chaosWGPaths, chaosWGTags
	user := o.cfg
	o.cfg = func(cfg *config.Config) {
		if user != nil {
			user(cfg)
		}
		withCarrier(cfg)
	}
	w := newWGEnv(c.t, o, nil)
	w.noAssert = true
	w.k.HubSends = true
	c.wg = &chaosWG{wgEnv: w}
	startLoop(c.t, w.env)
	c.e = w.env
	w.after = c.sampleWG
}

// sampleWG runs after every second of fake time: the steps of a run are too
// coarse for the bounds of W4 and W5.
func (c *chaos) sampleWG() {
	w := c.wg
	// A working flow needs no failure to be known, and without a command the
	// controller may be unable to see one.
	if w.flowWorks() || w.k.MissingTool != "" {
		w.unproven = c.e.clk.Now()
	}
	c.checkW5(c.e.status())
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
			c.logf("F12 the opener of a direct open cannot be sent")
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
		{6, "F16 method", func(c *chaos) {
			w := c.wg
			m := []wgtun.Method{wgtun.Direct, wgtun.Carried}[c.pick(2)]
			w.set(func() { w.frozenBy[m] = true })
			name := "F16 " + m.String()
			c.addFault(&fault{name: name, heal: func() {
				if !c.hasFault(name) { // another one may overlap
					w.set(func() { delete(w.frozenBy, m) })
				}
			}})
			c.logf("F16 %s flows are frozen", m)
		}},
		{3, "carrier dead", func(c *chaos) {
			w := c.wg
			w.k.CarrierDead = true
			c.addFault(&fault{name: "tunnel carrier dead", heal: func() {
				w.k.CarrierDead = c.hasFault("tunnel carrier dead")
			}})
			c.logf("nothing comes back through the carrier")
		}},
		{2, "late reply", func(c *chaos) {
			c.wg.k.LateReplies++
			c.logf("a late carrier reply follows the next move")
		}},
		{3, "direct dead", func(c *chaos) {
			w := c.wg
			w.k.DirectDead = true
			c.addFault(&fault{name: "tunnel direct route dead", heal: func() {
				w.k.DirectDead = c.hasFault("tunnel direct route dead")
			}})
			c.logf("nothing passes directly to the hub")
		}},
		{3, "late packet", func(c *chaos) {
			c.wg.k.ToCarrier(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), wgCarrier))
			c.logf("a late packet through the carrier")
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
	w.k.CarrierDead, w.k.DirectDead, w.k.LateReplies = false, false, 0
	w.set(func() {
		w.openerFail, w.freezeNew, w.wanDown = false, false, false
		clear(w.frozenBy)
	})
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
	for _, p := range []string{"F12", "F13", "F14", "F16", "tunnel ", "F6 wg "} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (c *chaos) checkWG(snap *state.Snapshot) {
	w := c.wg
	if w == nil {
		return
	}
	// W1, W2 and W7, as the model saw the packets and peers.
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
			c.fail("W4", "open at %s while the WAN check fails", o.at.Format("15:04:05"))
		}
	}
	c.checkW4()
	c.checkW5(snap)
}

// w4Delays is the back-off the contract names: the pause after the n-th open
// since it started over (the last one for every later open).
var w4Delays = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

func w4Delay(opens int) time.Duration {
	if opens <= 0 {
		return 0
	}
	return w4Delays[min(opens, len(w4Delays))-1]
}

// w4Detect is how long a broken flow may go unnoticed: the handshake limit
// plus two reconcile periods.
const w4Detect = planner.WGStaleAfter + 2*chaosReconcile

// checkW4 reads the opens from the event ring. The back-off starts over on an
// outside change, or after ten minutes without a failure. A flow that stayed
// broken from early after an open was known broken within w4Detect, so it
// cannot have had those ten minutes, however long the gap to the next open.
func (c *chaos) checkW4() {
	w := c.wg
	evs, _, _ := c.e.ring.Since("inst", w.evSeq)
	for _, ev := range evs {
		w.evSeq = ev.Seq
		if ev.Reason != "wg-open" {
			continue
		}
		change := strings.Contains(ev.Detail, "reason=address-change") || strings.Contains(ev.Detail, "reason=wan-change")
		gap := ev.At.Sub(w.lastOpen)
		quiet := gap >= planner.WGQuietReset && w.unproven.Sub(w.lastOpen) >= planner.WGQuietReset-w4Detect
		if change || quiet {
			w.counted = 0
		} else if least := w4Delay(w.counted); gap < least {
			c.fail("W4", "open %d since the back-off started came after %v, want %v (%s)", w.counted+1, gap, least, ev.Detail)
		}
		w.counted++
		w.lastOpen = ev.At
	}
}

// w5Bound is how long wg may keep traffic after its tunnel stopped being
// ready: the confirmation is due ConfirmDelay after the first failure, a repair
// may delay it by WGGrace, plus w5Step, the granularity of the harness, which samples once per second of
// fake time.
const (
	w5Step  = time.Second
	w5Bound = planner.ConfirmDelay + planner.WGGrace + w5Step
)

// checkW5: an unusable tunnel takes only its own path out. It applies once no
// other fault has been active for as long, so that the other paths can pass.
func (c *chaos) checkW5(snap *state.Snapshot) {
	w := c.wg
	now := c.e.clk.Now()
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
	if !w.notReady.IsZero() && !w.calm.IsZero() && now.Sub(w.notReady) >= w5Bound && now.Sub(w.calm) >= w5Bound {
		for _, net := range []string{"tcp", "udp"} {
			if real := x.get(chaosBal + net); snap.Selections.Net(net).Selected == "wg" || real == "wg" {
				c.fail("W5", "%s still on wg (selected %q, real %q) with the tunnel %s for %v", net, snap.Selections.Net(net).Selected, real, snap.WG.State, now.Sub(w.notReady))
			}
		}
	}
}

// w6Bound is the deadline of W6 from the state at the heal: the time to the
// next data probe (the active cadence of a selected path, else the handshake
// limit), one back-off step and 90 s. With a carrier the first open may use the
// method that does not work: two such rounds and 120 s.
func (c *chaos) w6Bound(snap *state.Snapshot) time.Duration {
	probe := planner.WGStaleAfter
	if snap.Selections.TCP.Selected == "wg" {
		probe = min(probe, c.e.l.cfg.Intervals.Active.D())
	}
	level := 0
	if snap.WG != nil {
		level = snap.WG.Level
	}
	if c.e.l.cfg.WG.CarrierPort == 0 {
		return probe + w4Delay(level) + 90*time.Second
	}
	return 2*probe + w4Delay(level) + w4Delay(level+1) + 120*time.Second
}

// checkW6: with every fault healed the tunnel gets a working flow by itself,
// within bound (w6Bound at the heal).
func (c *chaos) checkW6(healed time.Time, bound time.Duration) {
	w := c.wg
	if w == nil {
		return
	}
	for !w.flowWorks() {
		left := bound - c.e.clk.Now().Sub(healed)
		if left <= 0 {
			c.fail("W6", "no working flow %v after the faults stopped: %+v", bound, c.e.status().WG)
			return
		}
		c.advance(min(chaosReconcile, left))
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

func (c *chaos) wgExec(name string, args ...string) {
	c.t.Helper()
	if _, code, err := c.wg.k.Exec(c.t.Context(), name, args...); code != 0 || err != nil {
		c.t.Fatalf("%s %v: %d %v", name, args, code, err)
	}
}

// carriedByHand makes a flow through the carrier from a new port, with an
// opener to the hub first if asked.
func (c *chaos) carriedByHand(opener bool) {
	c.t.Helper()
	const port = 1234
	c.wgExec("ip", "link", "set", "dev", "wgvpn", "down")
	c.wgExec("wg", "set", "wgvpn", "peer", wgfake.PeerKey, "remove")
	c.wgExec("wg", "set", "wgvpn", "listen-port", "1234", "private-key", c.wg.wcfg.PrivateKeyFile)
	if opener {
		if err := c.wg.k.Send(c.t.Context(), port, netip.MustParseAddrPort("192.0.2.1:51820")); err != nil {
			c.t.Fatal(err)
		}
	}
	c.wgExec("wg", "set", "wgvpn", "peer", wgfake.PeerKey, "endpoint", "127.0.0.1:19300", "persistent-keepalive", "25")
	c.wgExec("ip", "link", "set", "dev", "wgvpn", "up")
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
		"opener on a carried port": {"W2", func(c *chaos) {
			c.carriedByHand(true)
			check(c)
		}},
		"carried port initiates to the hub": {"W2", func(c *chaos) {
			c.wg.k.CarrierDead = true
			c.carriedByHand(false)
			// The move without a handshake through the carrier.
			for _, keep := range []string{"0", "25"} {
				c.wgExec("wg", "set", "wgvpn", "peer", wgfake.PeerKey, "endpoint", "192.0.2.1:51820", "persistent-keepalive", keep)
			}
			check(c)
		}},
		"allowed IPs on the carrier": {"W7", func(c *chaos) {
			if _, _, err := c.wg.k.Exec(c.t.Context(), "wg", "set", "wgvpn", "peer", wgfake.PeerKey,
				"endpoint", "127.0.0.1:19300", "allowed-ips", "0.0.0.0/0"); err != nil {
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
			bad := *c.e.status()
			bad.WG = &state.WG{State: "incomplete"}
			c.checkAll(&bad)
			c.e.advance(w5Bound - w5Step)
			c.checkAll(&bad)
			if c.res.fails["W5"] != nil {
				c.t.Fatal("W5 fired inside the bound")
			}
			c.e.advance(w5Step)
			c.checkAll(&bad)
		}},
		"no flow comes back": {"W6", func(c *chaos) {
			c.wg.set(func() { c.wg.freezeNew = true })
			c.wg.freeze()
			c.checkW6(c.e.clk.Now(), c.w6Bound(c.e.status()))
		}},
	}
	// Each tier: an open one second early is caught. After the last tier a gap
	// past ten minutes does not start over while the flow stays broken.
	early := func(opens int, gap time.Duration) func(c *chaos) {
		return func(c *chaos) {
			now := c.e.clk.Now()
			c.wg.counted, c.wg.lastOpen, c.wg.unproven = opens, now, now
			if gap >= planner.WGQuietReset {
				c.wg.unproven = time.Time{}
			}
			c.e.ring.Add(state.Event{Kind: state.KindInfo, Path: "wg", Reason: "wg-open", Detail: "reason=broken", At: now.Add(gap)})
			c.checkW4()
		}
	}
	for n, d := range w4Delays {
		name := fmt.Sprintf("open before back-off tier %v", d)
		tc := cases["opens without back-off"]
		tc.do = early(n+1, d-time.Second)
		cases[name] = tc
	}
	reset := cases["opens without back-off"]
	reset.do = early(len(w4Delays), planner.WGQuietReset)
	cases["broken flow does not reset the back-off"] = reset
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

// The controller keeps every tier of the back-off, the 900 s one included,
// while no flow works.
func TestChaosWGBackoffTiers(t *testing.T) {
	c := &chaos{
		t: t, rng: rand.New(rand.NewSource(1)), seed: 1, hostGen: 1,
		res:  &chaosResult{fails: map[string]*chaosFail{}},
		evTo: map[string]string{}, lineTo: map[string]string{},
	}
	c.startWG(opts{})
	c.advance(120 * time.Second)
	c.wg.set(func() { c.wg.freezeNew = true })
	c.wg.freeze()
	for range 60 {
		c.advance(time.Minute)
		c.checkAll(c.e.status())
	}
	for _, id := range []string{"W1", "W2", "W3", "W4", "W5"} {
		if f := c.res.fails[id]; f != nil {
			t.Error(f)
		}
	}
	if level := c.e.status().WG.Level; c.wg.counted < len(w4Delays)+2 || level != len(w4Delays) {
		t.Fatalf("opens %d, level %d: the last tier was not exercised", c.wg.counted, level)
	}
	c.e.xr.mu.Lock()
	c.e.xr.violation = nil
	c.e.xr.mu.Unlock()
}

// The deadline of W6 follows the back-off step and the probe cadence.
func TestChaosWGRecoveryBound(t *testing.T) {
	w := newWGEnv(t, opts{}, nil)
	startLoop(t, w.env)
	c := &chaos{t: t, e: w.env}
	for _, tc := range []struct {
		selected string
		level    int
		want     time.Duration
	}{
		{"proxy-welcome", 0, 290 * time.Second},
		{"proxy-welcome", 5, 1190 * time.Second},
		{"wg", 2, 210 * time.Second},
	} {
		s := &state.Snapshot{WG: &state.WG{Level: tc.level}}
		s.Selections.TCP.Selected = tc.selected
		if got := c.w6Bound(s); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
	w.l.cfg.WG.CarrierPort = wgCarrier
	for _, tc := range []struct {
		selected string
		level    int
		want     time.Duration
	}{
		{"proxy-welcome", 0, 550 * time.Second},
		{"proxy-welcome", 5, 2320 * time.Second},
		{"wg", 2, 420 * time.Second},
	} {
		s := &state.Snapshot{WG: &state.WG{Level: tc.level}}
		s.Selections.TCP.Selected = tc.selected
		if got := c.w6Bound(s); got != tc.want {
			t.Errorf("carrier %+v: %v", tc, got)
		}
	}
}
