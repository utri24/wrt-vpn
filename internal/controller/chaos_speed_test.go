package controller

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// The config with a speed section under the same random faults, plus changes
// of rates, user traffic, the uplink, downloads, the hub relay and the WAN
// fingerprint. S2 and S3 are read from the fake downloader, S4 from it and the
// event ring, S5 from the planner's effective order (read while the owner is
// idle).

// chaosWithSpeed selects the config of the run (see chaosExecute).
var chaosWithSpeed bool

type chaosSpeed struct {
	*speedEnv
	evSeq uint64
	// S4: the counting comparisons since the last thing that ends a streak,
	// and the announced swap ("" when none).
	counted []string // "a b"
	swap    string
	sig     string
}

func (c *chaos) startSpeed(o opts) {
	s, o := speedOpts(c.t, o)
	s.scfg.Interval, s.scfg.Hold = config.Duration(20*time.Second), config.Duration(time.Minute)
	s.scfg.DailyMB = 40
	s.env = newLoop(c.t, o)
	if o.pre != nil {
		o.pre(s.env)
	}
	startLoop(c.t, s.env)
	c.e = s.env
	c.sp = &chaosSpeed{speedEnv: s, sig: "a"}
}

func chaosSpeedActions() []chaosAction {
	flag := func(w int, name string, on func(s *speedEnv), off func(s *speedEnv)) chaosAction {
		return chaosAction{w, name, func(c *chaos) {
			s := c.sp.speedEnv
			s.set(func() { on(s) })
			c.addFault(&fault{name: name, heal: func() { s.set(func() { off(s) }) }})
			c.logf("%s", name)
		}}
	}
	relay := func(s *speedEnv, v bool) { s.ts.mu.Lock(); s.ts.relayed = v; s.ts.mu.Unlock() }
	return []chaosAction{
		{60, "quiet", func(c *chaos) { c.logf("quiet") }},
		{6, "rates", func(c *chaos) {
			r := [][2]float64{{1, 20}, {1, 20}, {1, 20}, {9, 20}, {1, 2}, {4, 6}}[c.pick(6)]
			c.sp.set(func() { c.sp.rate["proxy-welcome"], c.sp.rate["ts-nano"] = r[0], r[1] })
			c.logf("rates %v", r)
		}},
		flag(3, "users busy", func(s *speedEnv) { s.busyBps = 1 << 20 }, func(s *speedEnv) { s.busyBps = 0 }),
		flag(3, "uplink down", func(s *speedEnv) { s.up = false }, func(s *speedEnv) { s.up = true }),
		flag(2, "downloads fail", func(s *speedEnv) { s.dlErr = "curl-exit-56" }, func(s *speedEnv) { s.dlErr = "" }),
		flag(2, "foreign traffic", func(s *speedEnv) { s.foreign = 1 << 20 }, func(s *speedEnv) { s.foreign = 0 }),
		flag(2, "hub relayed", func(s *speedEnv) { relay(s, true) }, func(s *speedEnv) { relay(s, false) }),
		{2, "speed fingerprint", func(c *chaos) {
			c.sp.set(func() { c.sp.speedEnv.sig += "x" })
			c.logf("WAN fingerprint changes")
		}},
	}
}

func (c *chaos) checkSpeed() {
	if c.sp == nil {
		return
	}
	recs := c.sp.records()
	// S2 and S3.
	day := map[string]int64{}
	for _, r := range recs {
		day[r.at.Format(time.DateOnly)] += c.sp.scfg.Charge()
		if !r.wired {
			c.fail("S3", "download of %s at %s with the uplink down", r.path, r.at.Format("15:04:05"))
		}
	}
	for d, n := range day {
		if n > c.sp.scfg.DailyBytes() {
			c.fail("S2", "%d bytes of downloads started on %s, budget %d", n, d, c.sp.scfg.DailyBytes())
		}
	}
	c.checkS4(recs)
	c.checkS5()
}

// proven reports whether the last three valid downloads before the comparison
// event at `at` were a, b, a with the rates the event names, and b was faster
// by the configured rule.
func (c *chaos) proven(recs []speedRec, a, b string, at time.Time, rates []float64) bool {
	var v []speedRec
	for _, r := range recs {
		if r.err == "" && !r.at.After(at) {
			v = append(v, r)
		}
	}
	if len(v) < 3 || len(rates) != 3 {
		return false
	}
	v = v[len(v)-3:]
	for i, p := range []string{a, b, a} {
		if v[i].path != p || v[i].mbit != rates[i] {
			return false
		}
	}
	return rates[1] >= c.sp.scfg.SlowMbit && rates[1] >= c.sp.scfg.Ratio*max(rates[0], rates[2])
}

func (c *chaos) checkS4(recs []speedRec) {
	s := c.sp
	s.mu.Lock()
	sig := s.speedEnv.sig
	s.mu.Unlock()
	if sig != s.sig {
		s.sig, s.counted = sig, nil
	}
	evs, _, _ := c.e.ring.Since("inst", s.evSeq)
	for _, ev := range evs {
		s.evSeq = ev.Seq
		switch {
		case ev.Kind == state.KindRecovery, ev.Net == "tcp" && ev.Reason == "stale-write-dropped",
			ev.Net == "tcp" && strings.HasPrefix(ev.Reason, "switch-pending:"):
			s.counted = nil // another generation or selection
		case ev.Reason == "speed-compare":
			f := strings.Fields(ev.Detail) // below=b mbit=x/y/z outcome streak=n
			below := strings.TrimPrefix(f[0], "below=")
			switch {
			case f[2] == "counted=true":
				var rates []float64
				for _, x := range strings.Split(strings.TrimPrefix(f[1], "mbit="), "/") {
					r, _ := strconv.ParseFloat(x, 64)
					rates = append(rates, r)
				}
				if !c.proven(recs, ev.Path, below, ev.At, rates) {
					c.fail("S4", "comparison counted without the downloads to show it: %s %s", ev.Path, ev.Detail)
				}
				s.counted = append(s.counted, ev.Path+" "+below)
			case !strings.HasPrefix(f[2], "void="):
				s.counted = nil
			}
		case ev.Reason == "speed-swap":
			c.res.swaps++
			pair := ev.From + " " + ev.To
			ok := len(s.counted) >= s.scfg.Confirm
			for i := 0; ok && i < s.scfg.Confirm; i++ {
				ok = s.counted[len(s.counted)-1-i] == pair
			}
			if !ok {
				c.fail("S4", "swap %s without %d counting comparisons in a row: %v", pair, s.scfg.Confirm, s.counted)
			}
			s.swap, s.counted = pair, nil
		case ev.Reason == "speed-swap-end":
			s.swap, s.counted = "", nil
		}
	}
	got := ""
	if w := c.e.l.view.TCP.Slow; w != nil {
		got = w.Tag + " " + w.Below
	}
	if got != s.swap {
		c.fail("S4", "the order carries the swap %q, announced %q", got, s.swap)
	}
}

// checkS5: the effective TCP order is every path once, in the relayed-peer
// order with at most the two swapped paths, of one tier, exchanged. UDP never
// carries the swap.
func (c *chaos) checkS5() {
	v := c.e.l.view
	cfg := c.e.l.cfg
	want := func(tags []string) []string {
		if !v.DERPRelay {
			return tags
		}
		var other, tail, last []string
		for _, t := range tags {
			switch {
			case cfg.IsTailnet(t):
				tail = append(tail, t)
			case len(cfg.LastResort) > 0 && t == cfg.LastResort[0]:
				last = append(last, t)
			default:
				other = append(other, t)
			}
		}
		return append(append(other, tail...), last...)
	}
	got := func(ns *planner.NetView) (out []string) {
		for _, p := range v.Order(ns) {
			out = append(out, p.Tag)
		}
		return out
	}
	tcp := want(cfg.TCPChain())
	if w := v.TCP.Slow; w != nil && (!v.DERPRelay || cfg.IsTailnet(w.Tag) == cfg.IsTailnet(w.Below)) {
		for i := 0; i+1 < len(tcp); i++ {
			if tcp[i] == w.Tag && tcp[i+1] == w.Below {
				tcp = append([]string(nil), tcp...)
				tcp[i], tcp[i+1] = tcp[i+1], tcp[i]
				break
			}
		}
	}
	if g := got(&v.TCP); fmt.Sprint(g) != fmt.Sprint(tcp) {
		c.fail("S5", "tcp order %v, want %v", g, tcp)
	}
	if g, w := got(&v.UDP), want(cfg.UDPChain()); fmt.Sprint(g) != fmt.Sprint(w) {
		c.fail("S5", "udp order %v, want %v", g, w)
	}
}

func TestChaosSpeed(t *testing.T) {
	seeds, steps, one := chaosEnv(t)
	chaosWithSpeed = true
	t.Cleanup(func() { chaosWithSpeed = false })
	if one != 0 {
		runChaos(t, one, steps)
		return
	}
	swaps := 0
	for s := int64(1); s <= int64(seeds); s++ {
		s := s
		t.Run(fmt.Sprintf("seed-%d", s), func(t *testing.T) {
			runChaos(t, s, steps)
			swaps += chaosRunSeed(t, s, steps).swaps
		})
	}
	// S4 and S5 say nothing about a run without swaps.
	t.Logf("%d swaps in %d seeds", swaps, seeds)
	if swaps == 0 && seeds >= 40 && steps >= 150 {
		t.Error("no seed reached a swap")
	}
}

// The S checks must be able to fail (see TestChaosChecksCanFail).
func TestChaosSpeedChecksCanFail(t *testing.T) {
	setup := func(t *testing.T) *chaos {
		c := &chaos{
			t: t, rng: rand.New(rand.NewSource(1)), seed: 1, hostGen: 1,
			res:  &chaosResult{fails: map[string]*chaosFail{}},
			evTo: map[string]string{}, lineTo: map[string]string{},
		}
		c.startSpeed(opts{})
		for range 200 {
			c.e.advance(time.Second)
			c.checkAll(c.e.status())
		}
		if len(c.res.fails) != 0 || c.res.swaps == 0 {
			t.Fatalf("healthy loop: swaps %d, failures %v", c.res.swaps, c.res.fails)
		}
		return c
	}
	add := func(c *chaos, recs ...speedRec) {
		c.sp.set(func() { c.sp.recs = append(c.sp.recs, recs...) })
	}
	cases := map[string]struct {
		id string
		do func(c *chaos)
	}{
		"over the budget": {"S2", func(c *chaos) {
			for range 40 {
				add(c, speedRec{path: "ts-nano", at: c.e.clk.Now(), wired: true})
			}
		}},
		"download without uplink": {"S3", func(c *chaos) { add(c, speedRec{path: "ts-nano", at: c.e.clk.Now()}) }},
		"swap without comparisons": {"S4", func(c *chaos) {
			c.e.ring.Add(state.Event{Kind: state.KindInfo, Net: "tcp", From: "proxy-welcome", To: "ts-nano", Reason: "speed-swap"})
		}},
		"counted without downloads": {"S4", func(c *chaos) {
			c.e.ring.Add(state.Event{Kind: state.KindInfo, Net: "tcp", Path: "proxy-welcome", Reason: "speed-compare",
				Detail: "below=ts-nano mbit=1.00/30.00/1.00 counted=true streak=1"})
		}},
		"unannounced swap": {"S4", func(c *chaos) {
			c.e.l.view.TCP.Slow = &planner.Slow{Tag: "ts-nano", Below: "utri-ssh"}
		}},
		"path removed from the order": {"S5", func(c *chaos) { c.e.l.view.TCP.Chain = c.e.l.view.TCP.Chain[1:] }},
		"udp order changed": {"S5", func(c *chaos) {
			u := c.e.l.view.UDP.Chain
			c.e.l.view.UDP.Chain = []*health.Path{u[1], u[0]}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := setup(t)
			tc.do(c)
			c.checkSpeed()
			if c.res.fails[tc.id] == nil {
				t.Fatalf("%s did not fire: %v", tc.id, c.res.fails)
			}
			c.e.xr.mu.Lock()
			c.e.xr.violation = nil
			c.e.xr.mu.Unlock()
		})
	}
}
