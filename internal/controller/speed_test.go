package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

const speedURL = "https://speed.example.com/file"

// speedRec is one download the controller started.
type speedRec struct {
	path    string
	at      time.Time
	wired   bool // the uplink was up
	mbit    float64
	err     string
	downBps int64
}

// speedEnv is env with a speed section, a fake downloader, a fake uplink and
// outbound counters that move with the downloads and with "users".
type speedEnv struct {
	*env
	scfg config.Speed
	dir  string

	mu      sync.Mutex
	rate    map[string]float64
	dlErr   string
	short   int64 // body bytes of a download when not 0
	up      bool
	busyBps int64 // users' bytes per second
	foreign int64 // other bytes moved during each download
	statErr error
	total   int64 // bytes of the downloads and foreign traffic
	users   int64 // users' bytes up to usersAt
	usersAt time.Time
	sig     string
	recs    []speedRec
	gate    chan struct{} // non-nil: a download blocks on it (or its ctx)
	held    atomic.Int64
}

func (s *speedEnv) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.account()
	f()
}

// account adds the users' traffic since the last call (mu held).
func (s *speedEnv) account() {
	now := s.clk.Now()
	s.users += int64(float64(s.busyBps) * now.Sub(s.usersAt).Seconds())
	s.usersAt = now
}

func (s *speedEnv) counters() ([]xrayapi.Stat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.statErr != nil {
		return nil, s.statErr
	}
	s.account()
	return []xrayapi.Stat{
		{Name: "outbound>>>proxy-welcome>>>traffic>>>downlink", Value: s.total + s.users},
		{Name: "outbound>>>direct>>>traffic>>>uplink", Value: 0},
	}, nil
}

// Speed implements SpeedFetcher.
func (s *speedEnv) Speed(ctx context.Context, path string) probe.SpeedResult {
	s.mu.Lock()
	rec := speedRec{path: path, at: s.clk.Now(), wired: s.up, mbit: s.rate[path], err: s.dlErr}
	s.recs = append(s.recs, rec)
	bytes := s.scfg.Bytes
	if s.short != 0 {
		bytes = s.short
	}
	g := s.gate
	s.mu.Unlock()
	if g != nil {
		s.held.Add(1)
		select {
		case <-g:
		case <-ctx.Done():
		}
		s.held.Add(-1)
	}
	if ctx.Err() != nil {
		return probe.SpeedResult{Err: "cancelled"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total += bytes + s.foreign
	if rec.err != "" {
		return probe.SpeedResult{Err: rec.err}
	}
	return probe.SpeedResult{Bytes: bytes, Mbit: rec.mbit}
}

// Up implements UplinkState.
func (s *speedEnv) Up(context.Context, string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.up
}

func (s *speedEnv) records() []speedRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]speedRec(nil), s.recs...)
}

func (s *speedEnv) paths() string {
	var p []string
	for _, r := range s.records() {
		p = append(p, r.path)
	}
	return strings.Join(p, " ")
}

func (s *speedEnv) settleSpeed() {
	s.t.Helper()
	s.settleExcept(func() int64 { return s.held.Load() + s.pr.blocked.Load() })
}

func (s *speedEnv) runGated(d time.Duration) {
	s.t.Helper()
	for ; d > 0; d -= time.Second {
		s.clk.Advance(time.Second)
		s.settleSpeed()
	}
}

// speedOpts wires the speed section into o. A is proxy-welcome and slow, B is
// ts-nano and fast.
func speedOpts(t *testing.T, o opts) (*speedEnv, opts) {
	s := &speedEnv{
		rate: map[string]float64{"proxy-welcome": 1, "ts-nano": 20, "utri-ssh": 20},
		up:   true, sig: "a", usersAt: t0, dir: t.TempDir(),
		scfg: config.Speed{
			URL: speedURL, Bytes: 1 << 20, Interval: config.Duration(time.Minute), SlowMbit: 5, Ratio: 2,
			Confirm: 3, Hold: config.Duration(10 * time.Minute), DailyMB: 300, WANInterface: "wan",
		},
	}
	userCfg, userDeps := o.cfg, o.deps
	o.cfg = func(c *config.Config) {
		cp := s.scfg
		c.Speed, c.StateDir, c.Intervals.JitterPct = &cp, s.dir, 0
		if userCfg != nil {
			userCfg(c)
			if c.Speed != nil {
				s.scfg = *c.Speed
			}
		}
	}
	o.deps = func(e *env, d *Deps) {
		s.env = e
		e.xr.stats = s.counters
		d.Speed, d.Uplink = s, s
		d.WANSig = func() string { s.mu.Lock(); defer s.mu.Unlock(); return s.sig }
		if userDeps != nil {
			userDeps(e, d)
		}
	}
	return s, o
}

func startSpeed(t *testing.T, o opts, pre func(*speedEnv)) *speedEnv {
	t.Helper()
	s, o := speedOpts(t, o)
	s.env = newLoop(t, o)
	if pre != nil {
		pre(s)
	}
	startLoop(t, s.env)
	return s
}

func (s *speedEnv) runUntil(max time.Duration, what string, ok func() bool) {
	s.t.Helper()
	for d := time.Duration(0); !ok(); d += time.Second {
		if d >= max {
			evs, _, _ := s.ring.Since("inst", 0)
			s.t.Fatalf("%s: not within %v; speed %+v, events %+v", what, max, s.status().Speed, evs)
		}
		s.runGated(time.Second)
	}
}

func (s *speedEnv) swapped() bool { return s.status().Speed.Swap != nil }

func (s *speedEnv) compares() []state.Event { return wgEvents(s.env, "speed-compare") }

func TestSpeedSwapAndReturn(t *testing.T) {
	s := startSpeed(t, opts{}, nil)
	s.runGated(50 * time.Second)
	if n := len(s.records()); n != 0 {
		t.Fatalf("%d downloads before the first interval", n)
	}
	s.runUntil(5*time.Minute, "swap", s.swapped)
	if got := s.paths(); got != strings.TrimSpace(strings.Repeat("proxy-welcome ts-nano proxy-welcome ", 3)) {
		t.Fatalf("downloads %q", got)
	}
	recs := s.records()
	for i := 1; i < len(recs); i++ {
		if d := recs[i].at.Sub(recs[i-1].at); d < speedIdleFor {
			t.Fatalf("download %d started %v after the one before", i, d)
		}
	}
	evs := s.compares()
	if len(evs) != 3 || !strings.Contains(evs[2].Detail, "counted=true streak=3") || evs[0].Path != "proxy-welcome" ||
		evs[0].Detail != "below=ts-nano mbit=1.00/20.00/1.00 counted=true streak=1" {
		t.Fatalf("events %+v", evs)
	}
	st := s.status()
	if sw := st.Speed.Swap; sw.Tag != "proxy-welcome" || sw.Below != "ts-nano" || st.Speed.Rates["ts-nano"].Mbit != 20 ||
		st.Speed.BudgetUsedBytes != 9*s.scfg.Charge() {
		t.Fatalf("speed %+v", st.Speed)
	}
	if b, _ := json.Marshal(st); strings.Contains(string(b), "example.com") {
		t.Fatal("state.json names the url")
	}
	s.runUntil(2*time.Minute, "move to B", func() bool { return s.xr.get("priority-tcp") == "ts-nano" })
	if udp := s.xr.get("priority-udp"); udp != "proxy-welcome" || s.sel("udp") != "proxy-welcome" {
		t.Fatalf("udp moved to %s", udp)
	}
	n := len(s.records())
	s.runGated(5 * time.Minute)
	if len(s.records()) != n {
		t.Fatal("measured during a swap")
	}
	s.runUntil(6*time.Minute, "end", func() bool { return !s.swapped() })
	s.runUntil(2*time.Minute, "return", func() bool { return s.xr.get("priority-tcp") == "proxy-welcome" })
	if end := wgEvents(s.env, "speed-swap-end"); len(end) != 1 || end[0].Detail != "hold" {
		t.Fatalf("end events %+v", end)
	}
	// The second swap of the pair holds twice as long.
	s.runUntil(6*time.Minute, "second swap", s.swapped)
	if sw := wgEvents(s.env, "speed-swap"); len(sw) != 2 || sw[1].Detail != "hold=20m0s" {
		t.Fatalf("swap events %+v", sw)
	}
}

func TestSpeedAbsentSection(t *testing.T) {
	s := startSpeed(t, opts{cfg: func(c *config.Config) { c.Speed = nil }}, nil)
	s.runGated(5 * time.Minute)
	if len(s.records()) != 0 || s.status().Speed != nil {
		t.Fatalf("downloads %q", s.paths())
	}
}

func TestSpeedShadow(t *testing.T) {
	s := startSpeed(t, opts{shadow: true}, nil)
	s.runUntil(5*time.Minute, "swap", s.swapped)
	s.runUntil(2*time.Minute, "simulated move", func() bool { return s.sel("tcp") == "ts-nano" })
	if s.xr.nOv() != 0 || s.sel("udp") != "proxy-welcome" {
		t.Fatalf("writes %d udp %s", s.xr.nOv(), s.sel("udp"))
	}
}

func (s *speedEnv) ledger(day string, bytes int64) {
	b, _ := json.Marshal(speedDay{day, bytes})
	if err := os.WriteFile(filepath.Join(s.dir, speedLedgerFile), b, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// Every admission condition on its own keeps a download from starting.
func TestSpeedConditions(t *testing.T) {
	relay := func(s *speedEnv) { s.ts.relayed = true }
	cases := map[string]struct {
		o   opts
		pre func(*speedEnv)
		do  func(*speedEnv)
	}{
		"uplink down":    {do: func(s *speedEnv) { s.set(func() { s.up = false }) }},
		"users busy":     {do: func(s *speedEnv) { s.set(func() { s.busyBps = 130_000 }) }},
		"counters fail":  {do: func(s *speedEnv) { s.set(func() { s.statErr = errors.New("no stats") }) }},
		"tcp unreadable": {do: func(s *speedEnv) { failRead(s, "priority-tcp") }},
		"generation unreadable": {do: func(s *speedEnv) {
			s.host.SetXrayGen("", errors.New("no /proc"))
		}},
		"B fails its probe": {pre: func(s *speedEnv) { s.pr.set("ts-nano", health.ClassPath) },
			do: func(s *speedEnv) {
				for range 2 {
					s.req(OpProbe, map[string]string{"net": "tcp", "path": "ts-nano"})
					s.settle()
				}
			}},
		"B fails the self-check": {pre: func(s *speedEnv) { s.xr.routes["ts-nano"] = "direct" }},
		"A fails the self-check": {pre: func(s *speedEnv) { s.xr.routes["proxy-welcome"] = "direct" }},
		"B relayed":              {pre: relay},
		"B is last resort":       {o: opts{cfg: func(c *config.Config) { c.LastResort = []string{"ts-nano", "utri-ssh"} }}},
		"budget spent":           {pre: func(s *speedEnv) { s.ledger("2026-12-15", 300<<20) }},
		"ledger unreadable": {pre: func(s *speedEnv) {
			if err := os.WriteFile(filepath.Join(s.dir, speedLedgerFile), []byte("x"), 0o600); err != nil {
				s.t.Fatal(err)
			}
		}},
		"ledger not writable": {o: opts{cfg: func(c *config.Config) { c.StateDir = filepath.Join(c.StateDir, "none") }}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := startSpeed(t, tc.o, tc.pre)
			s.advance(20 * time.Second)
			if tc.do != nil {
				tc.do(s)
			}
			s.runGated(5 * time.Minute)
			if got := s.paths(); got != "" {
				t.Fatalf("downloads %q", got)
			}
		})
	}
}

func failRead(s *speedEnv, bal string) {
	s.xr.mu.Lock()
	s.xr.infoErr = map[string]error{bal: errors.New("read failed")}
	s.xr.mu.Unlock()
}

// Users who turn busy, or an uplink that goes, between the downloads of one
// comparison stop the next download.
func TestSpeedRecheckedBeforeEachDownload(t *testing.T) {
	for name, do := range map[string]func(s *speedEnv){
		"busy":   func(s *speedEnv) { s.busyBps = 130_000 },
		"uplink": func(s *speedEnv) { s.up = false },
	} {
		t.Run(name, func(t *testing.T) {
			s := startSpeed(t, opts{}, nil)
			s.runUntil(2*time.Minute, "first download", func() bool { return len(s.records()) == 1 })
			s.set(func() { do(s) })
			s.runGated(5 * time.Minute)
			if got := s.paths(); got != "proxy-welcome" {
				t.Fatalf("downloads %q", got)
			}
			if ev := s.compares(); len(ev) != 1 || !strings.Contains(ev[0].Detail, "void=") {
				t.Fatalf("events %+v", ev)
			}
		})
	}
}

// A void download keeps the streak and ends the comparison.
func TestSpeedVoid(t *testing.T) {
	for name, tc := range map[string]struct {
		why string
		do  func(s *speedEnv)
	}{
		"error":   {"curl-exit-56", func(s *speedEnv) { s.dlErr = "curl-exit-56" }},
		"short":   {"short", func(s *speedEnv) { s.dlErr = "short" }},
		"foreign": {"foreign-traffic", func(s *speedEnv) { s.foreign = 300 << 10 }},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSpeed(t, opts{}, nil)
			s.runUntil(2*time.Minute, "one counting comparison", func() bool { return len(s.compares()) == 1 })
			s.set(func() { tc.do(s) })
			s.runUntil(2*time.Minute, "void comparison", func() bool { return len(s.compares()) == 2 })
			if d := s.compares()[1].Detail; !strings.Contains(d, "void="+tc.why+" streak=1") || len(s.records()) != 4 {
				t.Fatalf("event %q, downloads %q", d, s.paths())
			}
			s.set(func() { s.dlErr, s.foreign = "", 0 })
			s.runUntil(2*time.Minute, "next", func() bool { return len(s.compares()) == 3 })
			if d := s.compares()[2].Detail; !strings.Contains(d, "streak=2") {
				t.Fatalf("event %q", d)
			}
		})
	}
}

// A fine A ends the streak after one download; both slow raises an alert, at
// most hourly.
func TestSpeedFineAndBothSlow(t *testing.T) {
	s := startSpeed(t, opts{}, nil)
	s.runUntil(2*time.Minute, "one counting comparison", func() bool { return len(s.compares()) == 1 })
	s.set(func() { s.rate["proxy-welcome"] = 9 })
	s.runUntil(2*time.Minute, "fine", func() bool { return len(s.compares()) == 2 })
	if d := s.compares()[1].Detail; d != "below=ts-nano mbit=9.00 fine streak=0" {
		t.Fatalf("event %q", d)
	}
	s.set(func() { s.rate["proxy-welcome"], s.rate["ts-nano"] = 1, 2 })
	s.runGated(20 * time.Minute)
	if n := len(wgEvents(s.env, "slow-paths")); n != 1 || s.swapped() {
		t.Fatalf("slow-paths alerts %d, swapped %v", n, s.swapped())
	}
}

// gated holds the first download at a gate.
func gated(t *testing.T) (*speedEnv, chan struct{}) {
	t.Helper()
	g := make(chan struct{})
	s := startSpeed(t, opts{}, func(s *speedEnv) { s.gate = g })
	s.runUntil(2*time.Minute, "download", func() bool { return s.held.Load() == 1 })
	return s, g
}

// Probes of both nets, syncs and self-checks go on while a download runs, also
// with a probe pool that is full.
func TestSpeedProbesDuringDownload(t *testing.T) {
	g := make(chan struct{})
	s := startSpeed(t, opts{cfg: func(c *config.Config) {
		c.MaxParallel, c.ReserveTCP, c.ReserveUDP, c.ReserveCtl = 3, 1, 1, 1
	}}, func(s *speedEnv) { s.gate = g })
	s.runUntil(2*time.Minute, "download", func() bool { return s.held.Load() == 1 })
	tcp, udp := s.pr.count("proxy-welcome"), s.pr.count("udp:proxy-welcome")
	s.runGated(3 * time.Minute)
	if s.pr.count("proxy-welcome") <= tcp || s.pr.count("udp:proxy-welcome") <= udp {
		t.Fatal("probes waited for the download")
	}
	if r := s.req(OpSelfcheck, nil); !r.OK {
		t.Fatalf("selfcheck %+v", r)
	}
	// With the whole pool held by probes a download still has its slot.
	for _, p := range []string{"proxy-welcome", "ts-nano", "utri-ssh"} {
		s.pr.mu.Lock()
		s.pr.gate[p] = g
		s.pr.mu.Unlock()
	}
	s.runGated(2 * time.Minute)
	if s.held.Load() != 1 || s.l.pool.total() < 2 {
		t.Fatalf("held %d, running %d", s.held.Load(), s.l.pool.total())
	}
	close(g)
	s.runGated(time.Second)
}

func TestSpeedRoundCancelsDownload(t *testing.T) {
	s, _ := gated(t)
	s.pr.set("proxy-welcome", health.ClassPath)
	s.runUntil(2*time.Minute, "cancel", func() bool { return s.held.Load() == 0 })
	s.runUntil(2*time.Minute, "failover", func() bool { return s.sel("tcp") == "ts-nano" })
	if ev := s.compares(); len(ev) != 1 || !strings.Contains(ev[0].Detail, "void=round-opened") || len(s.records()) != 1 {
		t.Fatalf("events %+v downloads %q", ev, s.paths())
	}
}

// A changed key cancels the running download; its result is ignored.
func TestSpeedKeyChange(t *testing.T) {
	for name, do := range map[string]func(s *speedEnv){
		"endpoint": func(s *speedEnv) { s.req(OpEndpointChanged, nil) },
		"wan":      func(s *speedEnv) { s.set(func() { s.sig = "b" }) },
		"xray": func(s *speedEnv) {
			s.xr.restart()
			s.host.SetXrayGen("2:2", nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := gated(t)
			do(s)
			s.runUntil(10*time.Second, "cancel", func() bool { return s.held.Load() == 0 })
			if ev := s.compares(); len(ev) != 1 || ev[0].Detail != "below=ts-nano mbit= void=key-changed streak=0" {
				t.Fatalf("events %+v", ev)
			}
			if len(s.status().Speed.Rates) != 0 {
				t.Fatal("an ignored result was kept")
			}
		})
	}
}

// Generation and WAN changes end a swap early; the doubling stays.
func TestSpeedSwapEndsEarly(t *testing.T) {
	for why, do := range map[string]func(s *speedEnv){
		"generation": func(s *speedEnv) { s.req(OpEndpointChanged, nil) },
		"wan":        func(s *speedEnv) { s.set(func() { s.sig = "b" }) },
	} {
		t.Run(why, func(t *testing.T) {
			s := startSpeed(t, opts{}, nil)
			s.runUntil(5*time.Minute, "swap", s.swapped)
			s.runUntil(2*time.Minute, "move", func() bool { return s.xr.get("priority-tcp") == "ts-nano" })
			do(s)
			s.runUntil(10*time.Second, "end", func() bool { return !s.swapped() })
			if ev := wgEvents(s.env, "speed-swap-end"); len(ev) != 1 || ev[0].Detail != why {
				t.Fatalf("events %+v", ev)
			}
			s.runUntil(2*time.Minute, "return", func() bool { return s.xr.get("priority-tcp") == "proxy-welcome" })
			s.runUntil(6*time.Minute, "second swap", s.swapped)
			if sw := wgEvents(s.env, "speed-swap"); sw[len(sw)-1].Detail != "hold=20m0s" {
				t.Fatalf("swap events %+v", sw)
			}
		})
	}
}

// A relayed peer ranks over the swap: with it no third path moves and the swap
// has no effect.
func TestSpeedRelayedDuringSwap(t *testing.T) {
	s := startSpeed(t, opts{}, nil)
	s.runUntil(5*time.Minute, "swap", s.swapped)
	s.runUntil(2*time.Minute, "move", func() bool { return s.xr.get("priority-tcp") == "ts-nano" })
	s.ts.mu.Lock()
	s.ts.relayed = true
	s.ts.mu.Unlock()
	s.runUntil(5*time.Minute, "demotion", func() bool { return s.xr.get("priority-tcp") == "proxy-welcome" })
	s.runGated(2 * time.Minute)
	if got := s.sel("tcp"); got != "proxy-welcome" {
		t.Fatalf("selected %s", got)
	}
}

// The budget holds across a restart of the controller, and a new day starts
// it again.
func TestSpeedBudgetRestartAndMidnight(t *testing.T) {
	small := func(c *config.Config) { c.Speed.DailyMB = 4 } // three downloads
	dir := t.TempDir()
	cfg := func(c *config.Config) { small(c); c.StateDir = dir }
	s := startSpeed(t, opts{cfg: cfg}, nil)
	s.runGated(5 * time.Minute)
	if n := len(s.records()); n != 3 {
		t.Fatalf("downloads %d", n)
	}
	s.cancel()
	<-s.done
	r := startSpeed(t, opts{cfg: cfg}, nil)
	if used := r.status().Speed.BudgetUsedBytes; used != 3*r.scfg.Charge() {
		t.Fatalf("used %d after the restart", used)
	}
	r.runGated(5 * time.Minute)
	if n := len(r.records()); n != 0 {
		t.Fatalf("downloads %d after the restart", n)
	}
}

func TestSpeedLedger(t *testing.T) {
	g := speedLedger{path: filepath.Join(t.TempDir(), "speed.budget")}
	day := time.Date(2026, 12, 15, 23, 59, 59, 0, time.UTC)
	charge := func(now time.Time, want bool, used int64) {
		t.Helper()
		if r, ok := g.charge(now, 40, 100); ok != want || r.Bytes != used {
			t.Fatalf("at %v: %v %+v, want %v %d", now, ok, r, want, used)
		}
	}
	charge(day, true, 40)
	charge(day, true, 80)
	charge(day, false, 80)
	charge(day.Add(time.Second), true, 40) // midnight
	charge(day, false, 40)                 // the clock went back: nothing until it catches up
	charge(day.Add(time.Second), true, 80)
	if u := g.used(day.Add(48 * time.Hour)); u.Bytes != 0 {
		t.Fatalf("used %+v", u)
	}
	if err := os.WriteFile(g.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	charge(day, false, 100)
	charge(day, false, 100)
	charge(day.Add(time.Second), true, 40)
	// Unreadable: a directory in its place.
	g.path = t.TempDir()
	charge(day, false, 100)
}

// A new tunnel flow of A ends the swap.
func TestSpeedSwapEndsOnNewTunnelFlow(t *testing.T) {
	s, o := speedOpts(t, opts{})
	s.rate["wg"], s.rate["proxy-welcome"] = 1, 20
	w := startWG(t, o, nil)
	run := func(max time.Duration, what string, ok func() bool) {
		t.Helper()
		for d := time.Duration(0); !ok(); d += time.Second {
			if d >= max {
				t.Fatalf("%s: not within %v; speed %+v, downloads %q", what, max, s.status().Speed, s.paths())
			}
			w.run(time.Second)
		}
	}
	run(10*time.Minute, "swap", s.swapped)
	if sw := s.status().Speed.Swap; sw.Tag != "wg" || sw.Below != "proxy-welcome" {
		t.Fatalf("swap %+v", sw)
	}
	run(2*time.Minute, "move", func() bool { return w.sel("tcp") == "proxy-welcome" })
	if !s.swapped() {
		t.Fatal("swap ended by itself")
	}
	w.req(OpWGReopen, nil)
	run(time.Minute, "end", func() bool { return !s.swapped() })
	if ev := wgEvents(w.env, "speed-swap-end"); len(ev) != 1 || ev[0].Detail != "tunnel" {
		t.Fatalf("events %+v", ev)
	}
}

func TestSpeedMoved(t *testing.T) {
	read := func(gen string, ok bool, kv ...any) speedSample {
		s := speedSample{bytes: map[string]int64{}, gen: gen, ok: ok}
		for i := 0; i < len(kv); i += 2 {
			s.bytes[kv[i].(string)] = int64(kv[i+1].(int))
		}
		return s
	}
	from := read("1", true, "a", 10, "b", 5)
	for name, tc := range map[string]struct {
		to speedSample
		n  int64
		ok bool
	}{
		"moved":         {read("1", true, "a", 15, "b", 5, "c", 2), 7, true},
		"went back":     {read("1", true, "a", 100, "b", 4), 0, false},
		"disappeared":   {read("1", true, "a", 100), 0, false},
		"failed":        {read("1", false, "a", 10, "b", 5), 0, false},
		"other process": {read("2", true, "a", 10, "b", 5), 0, false},
	} {
		if n, ok := speedMoved(from, tc.to); n != tc.n || ok != tc.ok {
			t.Errorf("%s: %d %v", name, n, ok)
		}
	}
}

// Between the booking and the start: a new day, another Xray process or a lost
// uplink start nothing.
func TestSpeedNothingStartsAfterAChange(t *testing.T) {
	for name, change := range map[string]func(s *speedEnv){
		"midnight":   func(s *speedEnv) { s.clk.Advance(24 * time.Hour) },
		"uplink":     func(s *speedEnv) { s.set(func() { s.up = false }) },
		"generation": func(s *speedEnv) { s.host.SetXrayGen("200:1", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var changed atomic.Bool
			s := startSpeed(t, opts{}, func(s *speedEnv) {
				s.l.speed.ledger.booked = func() {
					if !changed.Swap(true) {
						change(s)
					}
				}
			})
			s.runUntil(3*time.Minute, "a booking", changed.Load)
			s.runGated(2 * time.Second) // less than the idle sample of a next try
			if r := s.records(); len(r) != 0 {
				t.Fatalf("download started: %+v", r)
			}
		})
	}
}

// A body that did not move Xray's counters did not use the path.
func TestSpeedBodyOutsideThePathIsVoid(t *testing.T) {
	s := startSpeed(t, opts{}, func(s *speedEnv) { s.foreign = -(1 << 20) })
	s.runUntil(3*time.Minute, "a comparison", func() bool { return len(s.compares()) > 0 })
	if d := s.compares()[0].Detail; !strings.Contains(d, "void=not-through-path") {
		t.Fatalf("event %q", d)
	}
}

// Without a WAN fingerprint a WAN change would go unnoticed: no measurement.
func TestSpeedNeedsAWANFingerprint(t *testing.T) {
	s := startSpeed(t, opts{}, func(s *speedEnv) { s.sig = "" })
	s.runGated(3 * time.Minute)
	if n := len(s.records()); n != 0 {
		t.Fatalf("downloads %d without a fingerprint", n)
	}
	s.set(func() { s.sig = "a" })
	s.runUntil(3*time.Minute, "a download", func() bool { return len(s.records()) > 0 })
}

// B becoming unusable while a download runs ends the comparison at once.
func TestSpeedPairLostDuringDownload(t *testing.T) {
	s, gate := gated(t)
	defer close(gate)
	s.xr.mu.Lock()
	s.xr.routes["ts-nano"] = "direct"
	s.xr.mu.Unlock()
	s.l.Submit(Request{Op: OpSelfcheck})
	s.runGated(6 * time.Second)
	if n := s.held.Load(); n != 0 {
		t.Fatal("download still running without a pair")
	}
}

// A's self-check failing while its last download is being booked: nothing
// starts and nothing is swapped.
func TestSpeedBookingLosesSelectedSelfcheck(t *testing.T) {
	var bookings atomic.Int64
	s := startSpeed(t, opts{cfg: func(c *config.Config) { c.Speed.Confirm = 1 }}, func(s *speedEnv) {
		s.l.speed.ledger.booked = func() {
			if bookings.Add(1) != 3 {
				return
			}
			s.xr.mu.Lock()
			s.xr.routeErrs = map[string]error{"proxy-welcome": errors.New("TestRoute failed")}
			s.xr.mu.Unlock()
			<-s.l.Submit(Request{Op: OpSelfcheck})
		}
	})
	s.runGated(3 * time.Minute)
	if n := bookings.Load(); n != 3 {
		t.Fatalf("bookings %d, want 3", n)
	}
	if got := s.paths(); got != "proxy-welcome ts-nano" || s.swapped() {
		t.Fatalf("downloads %q, swapped %v", got, s.swapped())
	}
}

// A full probe pool leaves the one speed slot free, and there is only one.
func TestSpeedSlotIsItsOwn(t *testing.T) {
	p := newPool(3, 1, 1, 1)
	for c := clsTCP; c < clsSpeed; c++ {
		for p.canStart(c) {
			p.running[c]++
		}
	}
	if !p.canStart(clsSpeed) {
		t.Fatal("no slot for a download with the pool full")
	}
	p.running[clsSpeed]++
	if p.canStart(clsSpeed) || p.canStart(clsTCP) {
		t.Fatal("a download adds shared capacity")
	}
}

// The confirmation of A lost while its last download is being booked.
func TestSpeedBookingLosesTCPConfirmation(t *testing.T) {
	release := make(chan struct{})
	var bookings atomic.Int64
	s := startSpeed(t, opts{cfg: func(c *config.Config) { c.Speed.Confirm = 1 }}, func(s *speedEnv) {
		s.l.speed.ledger.booked = func() {
			if bookings.Add(1) == 3 {
				s.held.Add(1)
				<-release
				s.held.Add(-1)
			}
		}
	})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	s.runUntil(2*time.Minute, "third booking held", func() bool { return s.held.Load() == 1 })
	failRead(s, "priority-tcp")
	s.runUntil(10*time.Second, "TCP confirmation lost", func() bool { return s.status().Selections.TCP.Actual == "" })
	free()
	s.runGated(time.Second)
	if got := s.paths(); got != "proxy-welcome ts-nano" || s.swapped() {
		t.Fatalf("downloads %q, swapped %v", got, s.swapped())
	}
}

// A last-resort path is in no pair, above or below.
func TestSpeedDoesNotSwapAcrossLastResortTier(t *testing.T) {
	s := startSpeed(t, opts{cfg: func(c *config.Config) {
		c.LastResort = []string{"proxy-welcome", "utri-ssh"}
		c.Speed.Interval = config.Duration(5 * time.Minute)
		c.Speed.Confirm = 1
	}}, nil)
	s.runGated(6 * time.Minute)
	if sw := s.status().Speed.Swap; sw != nil || len(s.records()) != 0 {
		t.Fatalf("swap %+v, downloads %d", sw, len(s.records()))
	}
}
