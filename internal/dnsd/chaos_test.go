package dnsd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/dnspolicy"
)

// Seeded random fault injection ("chaos") against the real Daemon on the fakes.
//
// The harness is BLACK-BOX. It reads only
//   - the fake dnsmasq's ground truth: the set it really loaded, the history of
//     loaded sets, every SIGUSR1 dump it wrote (with the set it really held),
//     every SIGHUP it received, every restart (with the local-control results
//     the daemon had seen);
//   - the real servers, mode and status files in the temp directory;
//   - the syslog fake (with ordinals that order lines against signals/writes);
//   - the probers' in-flight counter and the tunnel restarter's record.
//
// It never reads unexported fields of Daemon. Faults are applied between
// steps, when the daemon is quiescent. The invariant ids are those of
// docs/fleet-dns-invariants.md.
//
//	WRT_CHAOS_SEEDS=N  seeds 1..N (default: the smoke set, see chaosDefaultSeeds)
//	WRT_CHAOS_STEPS=N  steps per seed (default 150)
//	WRT_CHAOS_SEED=n   exactly seed n, verbosely (action log printed)
//
// Seeds divisible by 3 run the rescue-prohibited profile (rescue_allowed false,
// four resolvers); the others run the fleet profile. Seeds divisible by 5 enable
// restart_tunnel_on_switch.

// chaosIDs is every check the harness implements, in report order.
var chaosIDs = []string{"E1", "E1all", "DI1", "DI6", "DI2", "DI3", "DI7", "DI10", "DI11", "DI12", "DI13", "DI15", "DI16", "DI17", "DI19", "DL1", "DL4", "DL6", "DL8"}

// chaosEnabled is the set enforced by TestChaos. An id left out is known red
// and runs in TestChaosKnownRed.
var chaosEnabled = map[string]bool{
	"E1": true, "E1all": true, "DI6": true, "DI7": true,
	"DI1": true, "DI2": true, "DI3": true, "DI10": true, "DI11": true, "DI12": true,
	"DI13": true, "DI15": true, "DI16": true, "DI17": true, "DI19": true, "DL1": true, "DL4": true, "DL6": true, "DL8": true,
}

// chaosKnownRedSeeds reproduces a known-red id (default steps).
var chaosKnownRedSeeds = map[string][]int64{}

// rescueProhibitedProfile is a test fixture, not a fleet template: no router
// uses rescue_allowed=false since the owner decision of 2026-12-18, but the
// option stays supported and is exercised here (invariant DI2).
const rescueProhibitedProfile = "testdata/rescue-prohibited.json"

type chaosFail struct {
	id    string
	seed  int64
	step  int
	what  string
	trace []string
}

func (f *chaosFail) String() string {
	return fmt.Sprintf("seed=%d step=%d invariant=%s: %s\nlast actions:\n  %s", f.seed, f.step, f.id, f.what, strings.Join(f.trace, "\n  "))
}

func (f *chaosFail) oneLine() string {
	last := ""
	if n := len(f.trace); n > 0 {
		last = f.trace[n-1]
	}
	return fmt.Sprintf("seed=%d step=%d %s: %s [last action: %s]", f.seed, f.step, f.id, f.what, last)
}

type chaosResult struct {
	seed  int64
	fails map[string]*chaosFail
	log   []string
	hash  string // of the full observable trace (see traceHash)
}

type dfault struct {
	name string
	ttl  int
	heal func()
}

type dchaos struct {
	t    *testing.T
	h    *harness
	rng  *rand.Rand
	seed int64
	step int
	res  *chaosResult

	faults []*dfault

	// model of the probe faults (what a round sees)
	downPorts map[int]bool
	badNames  map[string]bool
	hangAll   bool

	prohibited bool

	// incremental cursors
	histSeen     int
	restartsSeen int
	procFirst    int   // index into the fake's write record of the current daemon process's first write
	procStarts   []int // the same, for every process so far
	truncOK      int   // successful truncates so far
	truncSeen    int
	failedSeen   int
	d10          reapplyState
	d15          struct { // checkDI15's cursor
		init, pendOK bool
		seen, pend   int
	}
	storageOKSince time.Time // writes to the servers file have worked since then (zero: they fail)
	respawns       int
	selWrites      int    // changes of tcp.selected to a different readable value
	selVal         string // the last readable value
	selHave        bool

	// DL8 model
	noPassSince time.Time
	holdEpisode bool // an episode of >= threshold was counted
	episodes    int

	healAt, encDownAt time.Time

	modes     []string // the published mode after every clock step (for the trace hash)
	changes   int      // injected state changes: faults, heals, respawns, file edits
	faultSecs float64  // sum over time of the number of active faults, in seconds

	blind     bool
	blindPubs int // successful publications when the blind period began
	passSince time.Time
	excused   bool
}

// chaosEnv returns the seeds to run. The default is a smoke run (chaosDefaultSeeds:
// a few seeds plus every seed that once caught a real bug, fewer under the race
// detector) so the package stays inside CI's time budget; WRT_CHAOS_SEEDS=N runs
// seeds 1..N. A change to internal/dnsd, dnsact or dnsrecon needs
// WRT_CHAOS_SEEDS=1000 once before merge.
func chaosEnv(t *testing.T) (seeds []int64, steps int, one int64) {
	seeds, steps = chaosDefaultSeeds, 150
	if v, err := strconv.Atoi(os.Getenv("WRT_CHAOS_SEEDS")); err == nil && v > 0 {
		seeds = nil
		for s := int64(1); s <= int64(v); s++ {
			seeds = append(seeds, s)
		}
	}
	if v, err := strconv.Atoi(os.Getenv("WRT_CHAOS_STEPS")); err == nil && v > 0 {
		steps = v
	}
	if v, err := strconv.ParseInt(os.Getenv("WRT_CHAOS_SEED"), 10, 64); err == nil {
		one = v
	}
	return
}

func (c *dchaos) logf(format string, a ...any) {
	line := fmt.Sprintf("step %d t+%v: ", c.step, c.h.clk.Now().Sub(t0)) + fmt.Sprintf(format, a...)
	c.res.log = append(c.res.log, line)
	if os.Getenv("WRT_CHAOS_TRACE") != "" {
		fmt.Fprintln(os.Stderr, line)
	}
}

func (c *dchaos) fail(id, format string, a ...any) {
	if c.res.fails[id] != nil {
		return
	}
	tr := c.res.log
	if len(tr) > 15 {
		tr = tr[len(tr)-15:]
	}
	trace := append([]string(nil), tr...)
	c.h.sys.mu.Lock()
	sl := c.h.sys.lines
	if len(sl) > 14 {
		sl = sl[len(sl)-14:]
	}
	for _, l := range sl {
		trace = append(trace, "syslog: "+l)
	}
	c.h.sys.mu.Unlock()
	c.res.fails[id] = &chaosFail{id: id, seed: c.seed, step: c.step, what: fmt.Sprintf(format, a...), trace: trace}
}

func (c *dchaos) pick(n int) int { return c.rng.Intn(n) }

// ---- harness extras ----------------------------------------------------------

// respawn stops the daemon and starts a new one on the same files and fakes,
// like procd respawning it. The first servers write of the new daemon is
// returned as an index into rf.writes.
func (h *harness) respawn() (firstWrite int) {
	h.cancel()
	<-h.done
	h.rf.mu.Lock()
	firstWrite = len(h.rf.writes)
	h.rf.mu.Unlock()
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.done = make(chan struct{})
	h.installDaemon()
	done := h.done
	ctx := h.ctx
	d := h.d
	go func() { _ = d.Run(ctx); close(done) }()
	h.settle()
	return firstWrite
}

func chaosConfig(seed int64) func(*Config) {
	return func(c *Config) {
		if seed%3 == 0 {
			b, err := os.ReadFile(rescueProhibitedProfile)
			if err != nil {
				panic(err)
			}
			w, err := ParseConfig(b)
			if err != nil {
				panic(err)
			}
			c.Resolvers, c.Rescue, c.RescueAllowed = w.Resolvers, w.Rescue, w.RescueAllowed
		}
		c.RestartTunnelOnSwitch = seed%5 == 0
	}
}

func newChaos(t *testing.T, seed int64) *dchaos {
	t.Helper()
	h := newHarness(t, chaosConfig(seed))
	c := &dchaos{
		t: t, h: h, seed: seed, rng: rand.New(rand.NewSource(seed)),
		res:       &chaosResult{seed: seed, fails: map[string]*chaosFail{}},
		downPorts: map[int]bool{}, badNames: map[string]bool{},
		prohibited: !h.cfg.RescueAllowed,
	}
	h.gated, h.pr.gated, h.local.gated = true, true, true
	h.pr.clk, h.pr.timeout, h.local.clk = h.clk, ms(h.cfg.ProbeTimeoutMS), h.clk
	h.installDaemon() // again: now with the tracking clock
	h.start()
	c.checkDI16(0)
	return c
}

// ---- fault model ---------------------------------------------------------------

func (c *dchaos) applyProbes() {
	p := c.h.pr
	p.mu.Lock()
	var ports []int
	for port := range c.downPorts {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	p.down = map[int]bool{}
	for _, x := range ports {
		p.down[x] = true
	}
	p.badNames = map[string]bool{}
	for n := range c.badNames {
		p.badNames[n] = true
	}
	p.hang = c.hangAll
	p.mu.Unlock()
}

// anyPass: would a round see an encrypted tier pass now?
func (c *dchaos) anyPass() bool {
	if c.hangAll {
		return false
	}
	good := false
	for _, n := range c.h.cfg.ProbeNames {
		if !c.badNames[n] {
			good = true
		}
	}
	if !good {
		return false
	}
	for _, r := range c.h.cfg.Resolvers {
		if !c.downPorts[r.Port] {
			return true
		}
	}
	return false
}

func (c *dchaos) updateNoPass() {
	now := c.h.clk.Now()
	if !c.anyPass() {
		c.passSince = time.Time{}
		if c.noPassSince.IsZero() {
			c.noPassSince = now
		}
		return
	}
	// Any pass restarts the count of an episode (the daemon may have seen it, so
	// its hold line can only come later). Only a pass of at least one round
	// interval is certain to have been seen, so only it closes an episode that
	// had a hold line (and so expects a hold-cleared line).
	if c.passSince.IsZero() {
		c.passSince = now
	}
	c.noPassSince = time.Time{}
	if c.holdEpisode && now.Sub(c.passSince) >= 6*time.Second {
		c.holdEpisode = false
	}
}

func (c *dchaos) addFault(f *dfault, long bool) {
	c.changes++
	if f.ttl == 0 {
		f.ttl = 2 + c.pick(7)
		if long {
			f.ttl = 10 + c.pick(40)
		}
	}
	c.faults = append(c.faults, f)
}

func (c *dchaos) healFault(i int) {
	c.changes++
	f := c.faults[i]
	c.faults = append(c.faults[:i], c.faults[i+1:]...)
	f.heal()
	c.logf("heal %s", f.name)
}

func (c *dchaos) faultNames() string {
	n := make([]string, len(c.faults))
	for i, f := range c.faults {
		n[i] = f.name
	}
	return strings.Join(n, "; ")
}

func (c *dchaos) dmSet(fn func()) { c.h.dm.set(fn) }

func (c *dchaos) rfSet(fn func()) {
	c.h.rf.mu.Lock()
	fn()
	c.h.rf.mu.Unlock()
}

type chaosAction struct {
	w    int
	name string
	do   func(c *dchaos)
}

func (c *dchaos) flag(name string, long bool, set, unset func()) {
	set()
	c.addFault(&dfault{name: name, heal: unset}, long)
	c.logf("%s", name)
}

func chaosActions() []chaosAction {
	return []chaosAction{
		{8, "DF1 listener probes fail", func(c *dchaos) {
			rs := c.h.cfg.Resolvers
			p := rs[c.pick(len(rs))].Port
			c.flag(fmt.Sprintf("DF1 probes of :%d fail", p), false,
				func() { c.downPorts[p] = true; c.applyProbes() }, func() { delete(c.downPorts, p); c.applyProbes() })
		}},
		{8, "DF2 both encrypted down", func(c *dchaos) {
			c.flag("DF2 every listener down", true, func() {
				for _, r := range c.h.cfg.Resolvers {
					c.downPorts[r.Port] = true
				}
				c.applyProbes()
			}, func() {
				for _, r := range c.h.cfg.Resolvers {
					delete(c.downPorts, r.Port)
				}
				c.applyProbes()
			})
		}},
		{3, "DF3 probes time out", func(c *dchaos) {
			c.flag("DF3 every probe times out", false, func() { c.hangAll = true; c.applyProbes() }, func() { c.hangAll = false; c.applyProbes() })
		}},
		{4, "DF4 one probe name fails", func(c *dchaos) {
			n := c.h.cfg.ProbeNames[c.pick(len(c.h.cfg.ProbeNames))]
			c.flag("DF4 probe name "+n+" fails", false, func() { c.badNames[n] = true; c.applyProbes() }, func() { delete(c.badNames, n); c.applyProbes() })
		}},
		{5, "DF5 local control", func(c *dchaos) {
			switch c.pick(3) {
			case 0:
				c.flag("DF5 dnsmasq stops answering (SIGSTOP)", true, c.h.hangLocal, func() { c.h.local.mu.Lock(); c.h.local.hang = false; c.h.local.mu.Unlock() })
			case 1:
				c.flag("DF5 local query errors", false, func() { c.h.setLocal(LocalResult{Kind: LocalError}) }, func() { c.h.setLocal(LocalResult{Kind: LocalAnswered, HasA: true}) })
			default:
				c.flag("DF5 local answers NXDOMAIN", false, func() { c.h.setLocal(LocalResult{Kind: LocalAnswered, RCode: 3}) }, func() { c.h.setLocal(LocalResult{Kind: LocalAnswered, HasA: true}) })
			}
		}},
		{3, "DF6 dnsmasq bounced", func(c *dchaos) { c.changes++; c.h.dm.bounce(); c.logf("DF6 dnsmasq restarted by someone else") }},
		{3, "DF6 bounce after a failed write", func(c *dchaos) {
			// dnsmasq restarts between a failed write and the next round: it loads
			// whatever the failed write left in the file (DI15 ordering).
			c.changes++
			c.rfSet(func() { c.h.rf.afterFail = func() { c.h.dm.bounce() } })
			c.logf("DF6 dnsmasq restarts right after the next failed servers write")
		}},
		{2, "DF6 pid changes on SIGUSR1", func(c *dchaos) {
			c.flag("DF6 PID changes while handling SIGUSR1", false, func() { c.dmSet(func() { c.h.dm.changePID = true }) }, func() { c.dmSet(func() { c.h.dm.changePID = false }) })
		}},
		{3, "DF7 dnsmasq down", func(c *dchaos) {
			c.flag("DF7 dnsmasq is down", false, func() { c.dmSet(func() { c.h.dm.present = false }) }, func() { c.h.dm.bounce() })
		}},
		{2, "DF7 two instances", func(c *dchaos) {
			c.flag("DF7 two dnsmasq instances", false, func() { c.dmSet(func() { c.h.dm.multi = true }) }, func() { c.dmSet(func() { c.h.dm.multi = false }) })
		}},
		{6, "DF8 dump faults", func(c *dchaos) {
			switch c.pick(6) {
			case 0:
				c.flag("DF8 dnsmasq drops SIGUSR1", false, func() { c.dmSet(func() { c.h.dm.dropDumps = true }) }, func() { c.dmSet(func() { c.h.dm.dropDumps = false }) })
			case 1:
				c.flag("DF8 first dump read truncated", false, func() { c.dmSet(func() { c.h.dm.partialFirst = true }) }, func() { c.dmSet(func() { c.h.dm.partialFirst = false }) })
			case 2:
				c.flag("DF8 log ring lost the dump head", false, func() { c.dmSet(func() { c.h.dm.headLost = true }) }, func() { c.dmSet(func() { c.h.dm.headLost = false }) })
			case 3:
				c.flag("DF8 logread fails", false, func() { c.dmSet(func() { c.h.dm.linesErr = true }) }, func() { c.dmSet(func() { c.h.dm.linesErr = false }) })
			case 4:
				c.flag("DF8 log ring lost the last server line", false, func() { c.dmSet(func() { c.h.dm.tailLost = true }) }, func() { c.dmSet(func() { c.h.dm.tailLost = false }) })
			default:
				skew := time.Duration(c.pick(7)-3) * time.Second
				c.flag(fmt.Sprintf("DF13 dnsmasq wall clock %v off", skew), false, func() { c.dmSet(func() { c.h.dm.wallSkew = skew }) }, func() { c.dmSet(func() { c.h.dm.wallSkew = 0 }) })
			}
		}},
		{6, "DF9 servers write fails", func(c *dchaos) {
			if c.pick(2) == 0 {
				c.flag("DF9 servers file writes fail", false, func() { c.h.failStorage(true) }, func() { c.h.failStorage(false) })
			} else {
				c.flag("DF9 servers file writes fail after a first line", false,
					func() { c.rfSet(func() { c.h.rf.failServers, c.h.rf.failPartial = true, true }) },
					func() { c.rfSet(func() { c.h.rf.failServers, c.h.rf.failPartial = false, false }) })
			}
		}},
		{4, "DF9 one servers write fails", func(c *dchaos) {
			// The next write fails (after a first line, or leaving the file
			// untouched) and the one after it works: the truncate after a failed
			// write can succeed.
			c.changes++
			partial := c.pick(2) == 0
			c.rfSet(func() { c.h.rf.failOnce, c.h.rf.failOncePartial = 1, partial })
			c.logf("DF9 the next servers write fails once (after a first line: %v)", partial)
		}},
		{6, "DF10 SIGHUP", func(c *dchaos) {
			switch c.pick(3) {
			case 0:
				c.flag("DF10 SIGHUP ignored", false, func() { c.dmSet(func() { c.h.dm.ignoreAll = true }) }, func() { c.dmSet(func() { c.h.dm.ignoreAll = false }) })
			case 1:
				c.flag("DF10 SIGHUP fails", false, func() { c.dmSet(func() { c.h.dm.reloadErr = true }) }, func() { c.dmSet(func() { c.h.dm.reloadErr = false }) })
			default:
				n := 1 + c.pick(2)
				c.changes++
				c.dmSet(func() { c.h.dm.ignoreReloads += n })
				c.logf("DF10 next %d SIGHUPs ignored", n)
			}
		}},
		{4, "DF11 telemetry", func(c *dchaos) {
			both := c.pick(3) == 0
			c.flag(fmt.Sprintf("DF11 mode/status writes fail (removal fails too: %v)", both), false,
				func() { c.rfSet(func() { c.h.rf.failTelem, c.h.rf.failRemove = true, both }) },
				func() { c.rfSet(func() { c.h.rf.failTelem, c.h.rf.failRemove = false, false }) })
		}},
		{4, "DF12 tcp.selected", func(c *dchaos) {
			p := c.h.cfg.PrioritySelectedFile
			c.changes++
			switch c.pick(4) {
			case 0:
				os.Remove(p)
				os.RemoveAll(p)
			case 1:
				os.Remove(p)
				os.Mkdir(p, 0o755) // unreadable as a file
			default:
				os.RemoveAll(p)
				v := []string{"proxy-welcome\n", "direct\n", "ts-exit\n", "utri-ssh\n"}[c.pick(4)]
				os.WriteFile(p, []byte(v), 0o644)
				// Only a value that differs from the last readable one can justify a
				// restart (DI19): removals, unreadable files and same-value rewrites
				// cannot.
				if c.selHave && v != c.selVal {
					c.selWrites++
				}
				c.selVal, c.selHave = v, true
			}
			c.logf("DF12 tcp.selected changed")
		}},
		{2, "DF14 selector restarts", func(c *dchaos) {
			m := c.h.respawn()
			if _, err := os.ReadFile(c.h.cfg.PrioritySelectedFile); err != nil {
				c.selHave = false // the new process's first read is its baseline
			}
			c.procFirst = m
			c.procStarts = append(c.procStarts, m)
			c.respawns++
			c.changes++
			if !c.noPassSince.IsZero() {
				// The old process's episode is not closed by a pass: the new
				// process counts its own from the respawn.
				c.holdEpisode = false
				c.noPassSince = c.h.clk.Now()
			}
			c.logf("DF14 selector respawned")
			c.checkDI16(m)
			c.checkAll()
		}},
		{3, "DF15 restart budget", func(c *dchaos) {
			switch c.pick(4) {
			case 0:
				c.flag("DF15 restarts file writes fail", false, func() { c.rfSet(func() { c.h.rf.failRestart = true }) }, func() { c.rfSet(func() { c.h.rf.failRestart = false }) })
			case 1:
				c.flag("DF15 /proc/uptime unreadable", false, func() { c.rfSet(func() { c.h.rf.upFail = true }) }, func() { c.rfSet(func() { c.h.rf.upFail = false }) })
			case 2:
				c.changes++
				os.MkdirAll(c.h.cfg.RestartsFile[:strings.LastIndex(c.h.cfg.RestartsFile, "/")], 0o755)
				old, _ := os.ReadFile(c.h.cfg.RestartsFile)
				// Keep the history (the daemon is the sole writer); make the file unreadable.
				os.WriteFile(c.h.cfg.RestartsFile, append(old, []byte("garbage\n")...), 0o644)
				c.logf("DF15 restarts file corrupted")
			default:
				c.changes++
				up, _ := c.h.rf.Uptime()
				// Append to the daemon's own file (it is the sole writer, DA1).
				old, _ := os.ReadFile(c.h.cfg.RestartsFile)
				os.MkdirAll(c.h.cfg.RestartsFile[:strings.LastIndex(c.h.cfg.RestartsFile, "/")], 0o755)
				vals := []int{int(up/time.Second) - 30 - c.pick(3000)}
				for _, f := range strings.Fields(string(old)) {
					n, err := strconv.Atoi(f)
					if err != nil {
						vals = nil // a corrupt file stays corrupt
						break
					}
					vals = append(vals, n)
				}
				if vals == nil {
					c.logf("DF15 seeding skipped: the restarts file is corrupt")
					return
				}
				sort.Ints(vals)
				var sb strings.Builder
				for _, v := range vals {
					sb.WriteString(strconv.Itoa(v) + "\n")
				}
				os.WriteFile(c.h.cfg.RestartsFile, []byte(sb.String()), 0o644)
				c.logf("DF15 restarts file seeded with a recent restart")
			}
		}},
		{3, "DF16 dnsmasq restart fails", func(c *dchaos) {
			c.flag("DF16 dnsmasq restart fails", false, func() { c.dmSet(func() { c.h.dm.restartErr = true }) }, func() { c.dmSet(func() { c.h.dm.restartErr = false }) })
		}},
		{5, "heal one", func(c *dchaos) {
			if n := len(c.faults); n > 0 {
				c.healFault(c.pick(n))
			}
		}},
		{2, "heal all", func(c *dchaos) {
			for len(c.faults) > 0 {
				c.healFault(len(c.faults) - 1)
			}
		}},
		{6, "nothing", func(c *dchaos) {}},
	}
}

// chooseAdvance is mostly one round, sometimes exactly a threshold.
func (c *dchaos) chooseAdvance() time.Duration {
	s := time.Second
	switch r := c.pick(100); {
	case r < 50:
		return 5 * s
	case r < 65:
		return []time.Duration{2 * s, 10 * s, 10 * s, 30 * s, 60 * s, 60 * s, 120 * s, 180 * s}[c.pick(8)]
	case r < 70:
		return []time.Duration{10 * time.Minute, 10*time.Minute + s, time.Hour}[c.pick(3)]
	case r < 90:
		return time.Duration(1+c.pick(20)) * s
	default:
		return time.Duration(1+c.pick(60000)) * time.Millisecond
	}
}

func (c *dchaos) advance(d time.Duration) {
	c.updateNoPass()
	chunk := time.Second
	if d > 70*time.Second {
		chunk = 5 * time.Second
	}
	for d > 0 {
		s := chunk
		if d < s {
			s = d
		}
		c.h.stepTo(c.h.clk.Now().Add(s))
		c.modes = append(c.modes, fmt.Sprintf("%v %s", c.h.clk.Now().Sub(t0), c.modeRaw()))
		d -= s
		c.faultSecs += float64(len(c.faults)) * s.Seconds()
		c.updateNoPass()
		c.checkAll()
	}
}

// ---- ground truth readers ------------------------------------------------------

func sortedCopy(s []string) []string {
	o := append([]string(nil), s...)
	sort.Strings(o)
	return o
}

func sameSet(a, b []string) bool {
	return strings.Join(sortedCopy(a), ",") == strings.Join(sortedCopy(b), ",")
}

func (c *dchaos) tiers() []dnspolicy.Tier {
	ts := []dnspolicy.Tier{dnspolicy.Tunnel, dnspolicy.Direct}
	if c.h.cfg.RescueAllowed {
		ts = append(ts, dnspolicy.Rescue)
	}
	return ts
}

func plain(k string) bool { return !strings.HasPrefix(k, "127.0.0.1#") }

func (c *dchaos) tierOfSet(set []string) string {
	for _, t := range c.tiers() {
		if sameSet(set, c.h.cfg.Keys(t)) {
			return t.String()
		}
	}
	return ""
}

func (c *dchaos) tierOfFile(b string) string {
	for _, t := range c.tiers() {
		if r := string(c.h.cfg.RenderServers(t)); r != "" && r == b {
			return t.String()
		}
	}
	return ""
}

// modeNow returns the published tier token and suffix; present=false when the
// file is missing.
func (c *dchaos) modeNow() (tok, suf string, present bool) {
	b, err := os.ReadFile(c.h.cfg.ModeFile)
	if err != nil {
		return "", "", false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return "", "", true
	}
	tok = f[0]
	if len(f) > 1 {
		suf = f[1]
	}
	return tok, suf, true
}

type dmSnap struct {
	loaded     []string
	history    [][]string
	dumps      []dumpRec
	reloads    []reloadRec
	restarts   []time.Time
	restartOld []int  // the PID each restart replaced
	junk       []bool // per loaded set: read from a file a failed write had cut
	pidOrds    []int  // seq ordinal of every PID change of dnsmasq
	pid        int    // the current dnsmasq PID
}

func (c *dchaos) snap() dmSnap {
	var s dmSnap
	c.h.dm.set(func() {
		d := c.h.dm
		s.loaded = append([]string(nil), d.loaded...)
		s.history = append([][]string(nil), d.history...)
		s.dumps = append([]dumpRec(nil), d.dumpRecs...)
		s.reloads = append([]reloadRec(nil), d.reloadRecs...)
		s.restarts = append([]time.Time(nil), d.restartAt...)
		s.restartOld = append([]int(nil), d.restartOld...)
		s.junk = append([]bool(nil), d.historyJunk...)
		s.pidOrds = append([]int(nil), d.pidOrds...)
		s.pid = d.pid
	})
	return s
}

// writeAttempt is one servers write attempt of the fake's record.
type writeAttempt struct {
	ord     int
	content string
	ok      bool
}

// newWrites returns the attempts from index from on.
func (c *dchaos) newWrites(from int) []writeAttempt {
	c.h.rf.mu.Lock()
	defer c.h.rf.mu.Unlock()
	var out []writeAttempt
	for i := from; i < len(c.h.rf.writes); i++ {
		out = append(out, writeAttempt{c.h.rf.writeOrds[i], c.h.rf.writes[i], c.h.rf.writeOK[i]})
	}
	return out
}

// lastWriteAttemptOrd is the ordinal of the last servers write attempt,
// successful or not (-1: none).
func (c *dchaos) lastWriteAttemptOrd() int {
	c.h.rf.mu.Lock()
	defer c.h.rf.mu.Unlock()
	if n := len(c.h.rf.writeOrds); n > 0 {
		return c.h.rf.writeOrds[n-1]
	}
	return -1
}

// knownFileTier is the tier of the file by the fake's record: the last servers
// write attempt of the current daemon process succeeded and wrote a complete
// tier set. After a failed attempt, or before the first one, the file state is
// unknown to the daemon (DI6).
func (c *dchaos) knownFileTier() (string, bool) {
	w := c.newWrites(c.procFirst)
	if len(w) == 0 || !w[len(w)-1].ok {
		return "", false
	}
	t := c.tierOfFile(w[len(w)-1].content)
	return t, t != ""
}

func (c *dchaos) statusNow() (Status, bool) {
	var st Status
	b, err := os.ReadFile(c.h.cfg.StatusFile)
	if err != nil || json.Unmarshal(b, &st) != nil {
		return st, false
	}
	return st, true
}

// ---- checks --------------------------------------------------------------------

// updateExcused decides whether the mode file is in the documented stale state:
// mode and status can neither be written nor removed, and the daemon has not
// published (written or removed) anything since. The excuse ends at the first
// successful publication in the fake's record, whatever its content.
func (c *dchaos) updateExcused() {
	ok := c.h.rf.okPubs()
	c.h.rf.mu.Lock()
	blind := c.h.rf.failTelem && c.h.rf.failRemove
	c.h.rf.mu.Unlock()
	if blind && !c.blind {
		c.blind, c.blindPubs = true, ok
	}
	if c.blind && ok > c.blindPubs {
		c.blind = false
	}
	c.excused = c.blind
}

func (c *dchaos) checkAll() {
	c.updateExcused()
	s := c.snap()
	servers, serr := os.ReadFile(c.h.cfg.ServersFile)
	c.updateStorage()
	c.checkDI2DI3(s, string(servers), serr == nil)
	c.checkDI1(s, string(servers), serr == nil)
	c.checkDI6(string(servers), serr == nil)
	c.checkDI7(s, string(servers), serr == nil)
	c.checkDI10DI11(s)
	c.checkDI15(s)
	c.checkDI12DI13(s)
	c.checkDI17()
	c.checkDI19()
	c.checkDL8()
}

// DI2: a rescue-prohibited profile never loads or writes plaintext.
// DI3: the servers file and every loaded set are exactly one tier's set. A
// failed write may leave the file empty or cut after a line; that is accepted
// only while the last write attempt of this process failed.
func (c *dchaos) checkDI2DI3(s dmSnap, servers string, have bool) {
	c.countTruncates()
	if c.prohibited {
		for _, l := range strings.Split(servers, "\n") {
			if v, ok := strings.CutPrefix(l, "server="); ok && !strings.HasPrefix(v, "127.0.0.1#") {
				c.fail("DI2", "servers file has plaintext %q on a rescue-prohibited profile", v)
			}
		}
	}
	for ; c.histSeen < len(s.history); c.histSeen++ {
		set := s.history[c.histSeen]
		if c.prohibited {
			for _, k := range set {
				if plain(k) {
					c.fail("DI2", "dnsmasq loaded plaintext %q on a rescue-prohibited profile (set %v)", k, set)
				}
			}
		}
		if c.tierOfSet(set) == "" && !(len(set) == 0 && c.truncOK > 0) && !(c.histSeen < len(s.junk) && s.junk[c.histSeen] && c.partOfTier(set)) {
			c.fail("DI3", "dnsmasq loaded %v, which is not exactly one tier's set", set)
		}
	}
	if have && c.tierOfFile(servers) == "" && !c.cutByFailedWrite(servers) && !(servers == "" && c.lastAttemptTruncated()) {
		c.fail("DI3", "servers file %q is not exactly one tier's rendering", servers)
	}
	// The exemptions for a cut file (here and in DI1) end when storage works
	// again: the retry of every round replaces it.
	if have && c.tierOfFile(servers) == "" && servers != "" && !c.storageOKSince.IsZero() && c.h.clk.Now().Sub(c.storageOKSince) >= storageRepairBound {
		c.fail("DI3", "servers file %q is still cut %v after servers writes work again", servers, c.h.clk.Now().Sub(c.storageOKSince))
	}
}

// partOfTier: set is a subset of one tier's set (what dnsmasq reads from a
// file a failed write cut after a line, e.g. when it restarts between that
// write and the truncate that follows it).
func (c *dchaos) partOfTier(set []string) bool {
	for _, t := range c.tiers() {
		all := c.h.cfg.Keys(t)
		in := true
		for _, k := range set {
			found := false
			for _, a := range all {
				found = found || a == k
			}
			in = in && found
		}
		if in {
			return true
		}
	}
	return false
}

func (c *dchaos) updateStorage() {
	c.h.rf.mu.Lock()
	failing := c.h.rf.failServers
	c.h.rf.mu.Unlock()
	// A write that failed once (the next one works) restarts the clock of the
	// repair bound: the file may be cut from that moment.
	failed := 0
	for _, w := range c.newWrites(0) {
		if !w.ok {
			failed++
		}
	}
	if failed > c.failedSeen {
		c.failedSeen = failed
		if !failing {
			c.storageOKSince = c.h.clk.Now()
		}
	}
	switch {
	case failing:
		c.storageOKSince = time.Time{}
	case c.storageOKSince.IsZero():
		c.storageOKSince = c.h.clk.Now()
	}
}

// storageRepairBound: once servers writes work again, a cut file is replaced
// within one retry (every round, 5 s) plus a collection; 20 s leaves margin.
const storageRepairBound = 20 * time.Second

// cutByFailedWrite: servers is empty or a prefix of a tier's rendering, and the
// last write attempt of this process failed.
func (c *dchaos) cutByFailedWrite(servers string) bool {
	w := c.newWrites(c.procFirst)
	if len(w) == 0 || w[len(w)-1].ok {
		return false
	}
	if servers == "" {
		return true
	}
	for _, t := range c.tiers() {
		if strings.HasPrefix(string(c.h.cfg.RenderServers(t)), servers) {
			return true
		}
	}
	return false
}

// countTruncates counts the successful truncates (empty writes) so far.
func (c *dchaos) countTruncates() {
	ws := c.newWrites(c.truncSeen)
	for _, w := range ws {
		if w.ok && w.content == "" {
			c.truncOK++
		}
	}
	c.truncSeen += len(ws)
}

// lastAttemptTruncated: the last servers write attempt of this process was a
// successful truncate: the file is empty on purpose.
func (c *dchaos) lastAttemptTruncated() bool {
	w := c.newWrites(c.procFirst)
	return len(w) > 0 && w[len(w)-1].ok && w[len(w)-1].content == ""
}

// lastAttemptFailed: the last servers write attempt of this process failed.
func (c *dchaos) lastAttemptFailed() bool {
	w := c.newWrites(c.procFirst)
	return len(w) > 0 && !w[len(w)-1].ok
}

// DI1: a plaintext upstream is loaded only while the published mode is rescue,
// or the mode is published as not verified (or not published at all); and the
// servers file holds a plaintext upstream only as the complete rescue set, or
// as a cut rewrite of it while the rescue set was the last one written in full.
// A failed write of a refused rescue set must not leave plaintext behind for the
// next dnsmasq start.
func (c *dchaos) checkDI1(s dmSnap, servers string, have bool) {
	if have && c.tierOfFile(servers) != "rescue" && !c.lastAttemptFailed() {
		for _, l := range strings.Split(servers, "\n") {
			if v, ok := strings.CutPrefix(l, "server="); ok && !strings.HasPrefix(v, "127.0.0.1#") {
				c.fail("DI1", "servers file %q holds plaintext %q but is not the complete rescue set", servers, v)
			}
		}
	}
	for _, k := range s.loaded {
		if !plain(k) {
			continue
		}
		tok, suf, present := c.modeNow()
		if present && !c.excused && !(tok == "rescue" || suf != "") {
			c.fail("DI1", "plaintext %q loaded while the mode file says %q %q", k, tok, suf)
		}
		if !c.isRescue(k) {
			c.fail("DI1", "plaintext %q is not a configured rescue resolver", k)
		}
	}
}

func (c *dchaos) isRescue(k string) bool {
	for _, a := range c.h.cfg.Rescue {
		if k == a+"#53" {
			return true
		}
	}
	return false
}

// DI6: the published tier (mode token and status.tier) is the tier of the last
// full servers write of this process, by the fake's record; mode and status
// agree; the suffix is a known state. While the file state is unknown the
// published tier is the wanted tier and status carries pending; the suffix is
// never ok or mismatch then (both need a known file), only unverified, or
// down / unresponsive when that is dnsmasq's own state.
func (c *dchaos) checkDI6(servers string, have bool) {
	if c.excused {
		return
	}
	tok, suf, present := c.modeNow()
	st, stPresent := c.statusNow()
	last, known := c.knownFileTier()
	if present {
		if c.tierKeys(tok) == nil {
			c.fail("DI6", "mode token %q is not a tier", tok)
		}
		switch suf {
		case "", "unverified", "mismatch", "unresponsive", "down":
		default:
			c.fail("DI6", "mode suffix %q is not a state", suf)
		}
		if !known && suf == "mismatch" {
			c.fail("DI6", "mode says %q mismatch while the file state is unknown", tok)
		}
		if known && tok != last {
			c.fail("DI6", "mode says %q %q but the last full servers write of this process was tier %q", tok, suf, last)
		}
		if suf == "" && (!have || c.tierOfFile(servers) != tok) {
			c.fail("DI6", "mode says %q (no suffix) but the servers file is %q", tok, c.tierOfFile(servers))
		}
	}
	if stPresent {
		if known && st.Tier != last {
			c.fail("DI6", "status tier %q but the last full servers write of this process was tier %q", st.Tier, last)
		}
		if !known && st.Pending != st.Tier {
			c.fail("DI6", "file state unknown but status pending=%q for tier %q", st.Pending, st.Tier)
		}
	}
	if present && stPresent {
		want := suf
		if want == "" {
			want = "ok"
		}
		if st.Tier != tok || st.ReconState != want {
			c.fail("DI6", "mode %q %q and status tier=%q recon_state=%q disagree", tok, suf, st.Tier, st.ReconState)
		}
	}
}

// tierKeys returns the expected set of the named tier, nil if there is none.
func (c *dchaos) tierKeys(name string) []string {
	for _, t := range c.tiers() {
		if t.String() == name {
			return c.h.cfg.Keys(t)
		}
	}
	return nil
}

// DI7: a mode without a suffix means a fresh complete dump of that tier's set
// from the current dnsmasq process followed the last servers write attempt and
// the last reload attempt, whether or not they succeeded. A dnsmasq replaced
// after the dump leaves the mode stale only until the next publication.
func (c *dchaos) checkDI7(s dmSnap, servers string, have bool) {
	// Relaxation (documented): while mode/status can neither be written nor
	// removed, a stale mode file cannot be avoided (ADR section 4: availability
	// wins; TestEncryptedTierMoveProceedsWhenTelemetryFullyUnwritable). The
	// content left behind is excused until the daemon publishes something.
	if c.excused {
		return
	}
	tok, suf, present := c.modeNow()
	claimKind := "mode" // which file's last publication dates the claim
	if !present || suf != "" || tok == "" {
		// A surviving status file that says ok is a verification claim too.
		st, ok := c.statusNow()
		if !ok || st.ReconState != "ok" || st.Tier == "" {
			return
		}
		tok, claimKind = st.Tier, "status"
	}
	want := c.tierKeys(tok)
	if want == nil {
		return // DI6 reports it
	}
	if !sameSet(s.loaded, want) {
		c.fail("DI7", "mode says %q (no suffix) but dnsmasq has loaded %v", tok, s.loaded)
	}
	after := c.lastWriteAttemptOrd()
	for _, r := range s.reloads {
		if r.ord > after {
			after = r.ord
		}
	}
	lastPub := c.h.rf.lastPubOrd(claimKind)
	for i := len(s.dumps) - 1; i >= 0; i-- {
		d := s.dumps[i]
		if d.ord <= after || d.pidChanged || d.instances != 1 || d.cut || !d.credited() || !sameSet(d.set, want) {
			continue
		}
		if d.pid == s.pid {
			return
		}
		// dnsmasq was replaced after the dump: fine only if nothing was
		// published since the replacement.
		for _, po := range s.pidOrds {
			if po > d.ord {
				if lastPub < po {
					return
				}
				break
			}
		}
	}
	c.fail("DI7", "mode says %q (no suffix) but no fresh complete dump of %v from the current dnsmasq (pid %d) followed the last servers write and reload attempts (ord %d)", tok, want, s.pid, after)
}

// reapplyState carries DI10/DI11 across steps.
type reapplyState struct {
	seen     int // write attempts processed
	lastOK   string
	haveOK   bool
	prevOK   bool
	lastCorr time.Time // the reload of the previous corrective write of this process
}

// DI10: a corrective rewrite (a servers write that repeats the last complete
// write of this process, right after a successful attempt) needs a usable dump
// before it (the daemon's two post-signal reads both succeeded and matched)
// that shows an address outside the file's set, or the same strict subset in
// three consecutive reconciliations. DI11: it comes at least 60 s after the
// reload before it, whatever kind that reload was; only plaintext loaded
// outside rescue may be corrected sooner (reconcile_after_transition, 2 s).
// Both are read from the fake's write, dump and reload records, not from log
// lines that may be throttled.
func (c *dchaos) checkDI10DI11(s dmSnap) {
	st := &c.d10
	for i, w := range c.newWrites(st.seen) {
		k := st.seen + i
		for _, ps := range c.procStarts {
			if ps == k { // a new daemon process: no earlier attempt
				st.haveOK, st.prevOK, st.lastCorr = false, false, time.Time{}
			}
		}
		if st.haveOK && st.prevOK && w.content == st.lastOK {
			c.checkReapply(s, w, &st.lastCorr)
		}
		st.prevOK = w.ok
		if w.ok {
			st.lastOK, st.haveOK = w.content, true
		}
	}
	st.seen += len(c.newWrites(st.seen))
}

func (c *dchaos) checkReapply(s dmSnap, w writeAttempt, lastCorr *time.Time) {
	tier := c.tierOfFile(w.content)
	want := c.tierKeys(tier)
	var before []dumpRec
	for _, d := range s.dumps {
		if d.ord < w.ord {
			before = append(before, d)
		}
	}
	var d *dumpRec
	if n := len(before); n > 0 {
		d = &before[n-1]
	}
	if d == nil || d.pidChanged || d.instances != 1 || !d.credited() {
		c.fail("DI10", "corrective rewrite of tier %q (ord %d) without a usable dump (last dump %+v)", tier, w.ord, d)
		return
	}
	positive, leak := false, false
	seen := d.readSet() // what the selector read, not what dnsmasq generated
	for _, k := range seen {
		if !slices.Contains(want, k) {
			positive = true
			leak = leak || plain(k)
		}
	}
	if !positive && !sameSet(seen, want) {
		// a strict subset: three consecutive sightings of the same one
		n := len(before)
		if n < 3 || !c.consecutiveSame(s, before[n-3:]) {
			c.fail("DI10", "corrective rewrite of tier %q (ord %d) on a strict subset %v seen fewer than three consecutive times", tier, w.ord, seen)
		}
	}
	if !positive && sameSet(seen, want) {
		// dnsmasq held the expected set: only three truncated dumps in a row
		// may stand for a mismatch.
		n := len(before)
		if n < 3 || !before[n-1].tail || !before[n-2].tail || !before[n-3].tail || !c.consecutiveSame(s, before[n-3:]) {
			c.fail("DI10", "corrective rewrite of tier %q (ord %d) although the last dump held exactly its set %v", tier, w.ord, want)
		}
	}
	// DI11: the reload this write caused, against the reload before it.
	var prev, next *reloadRec
	for i := range s.reloads {
		switch r := &s.reloads[i]; {
		case r.ord < w.ord:
			prev = r
		case next == nil:
			next = r
		}
	}
	limit := time.Minute
	if leak && tier != "rescue" {
		limit = time.Duration(c.h.cfg.ReconcileAfterTransitionS) * time.Second
	}
	if prev != nil && next != nil && next.at.Sub(prev.at) < limit {
		c.fail("DI11", "corrective rewrite (ord %d) reloaded %v after the reload before it (limit %v)", w.ord, next.at.Sub(prev.at), limit)
	}
	// Two corrections are 60 s apart without exception (the fast limit above is
	// only the wait after a write's reload).
	if next != nil {
		if !lastCorr.IsZero() && next.at.Sub(*lastCorr) < time.Minute {
			c.fail("DI11", "corrective reloads at %v and %v, %v apart", lastCorr.Sub(t0), next.at.Sub(t0), next.at.Sub(*lastCorr))
		}
		*lastCorr = next.at
	}
}

// consecutiveSame: the dumps are three sightings of one set on consecutive
// reconciliations: no other reconciliation lies between them, except one the
// daemon dropped because a write or reload fell inside it.
func (c *dchaos) consecutiveSame(s dmSnap, ds []dumpRec) bool {
	groups, _ := c.reconGroups()
	at := func(ord int) int {
		gi := -1
		for i, g := range groups {
			if g.start <= ord {
				gi = i
			}
		}
		return gi
	}
	for i := 1; i < len(ds); i++ {
		if !sameSet(ds[i].readSet(), ds[0].readSet()) || !ds[i].credited() {
			return false
		}
		for g := at(ds[i-1].ord) + 1; g < at(ds[i].ord); g++ {
			lo, hi := groups[g].start, groups[g].start
			if g+1 < len(groups) {
				hi = groups[g+1].start
			} else {
				hi = 1 << 30
			}
			if !c.attemptWithin(s, lo, hi) {
				return false
			}
		}
	}
	return ds[0].credited()
}

// attemptWithin: a servers write or a reload was attempted in (lo, hi).
func (c *dchaos) attemptWithin(s dmSnap, lo, hi int) bool {
	for _, r := range s.reloads {
		if r.ord > lo && r.ord < hi {
			return true
		}
	}
	for _, w := range c.newWrites(0) {
		if w.ord > lo && w.ord < hi {
			return true
		}
	}
	return false
}

// DI15: a call of the actuator that leaves the file known (its write or its
// truncate succeeded) sends a reload; a call that leaves it unknown (the write
// and the truncate after it failed) sends none. A call is one write attempt,
// or a failed write plus the truncate that follows it.
func (c *dchaos) checkDI15(s dmSnap) {
	st := &c.d15
	if !st.init {
		st.init, st.pend = true, -1
	}
	reloadAfter := func(lo, hi int) bool {
		i := sort.Search(len(s.reloads), func(i int) bool { return s.reloads[i].ord > lo })
		return i < len(s.reloads) && s.reloads[i].ord < hi
	}
	settle := func(next int) { // the call that ended with write st.pend is judged
		if st.pend < 0 {
			return
		}
		if got := reloadAfter(st.pend, next); got != st.pendOK {
			c.fail("DI15", "call ending with the servers write at ord %d (succeeded: %v) was followed by a reload: %v", st.pend, st.pendOK, got)
		}
	}
	ws := c.newWrites(st.seen)
	for _, w := range ws {
		if w.content == "" && st.pend >= 0 && !st.pendOK && !reloadAfter(st.pend, w.ord) {
			st.pend, st.pendOK = w.ord, w.ok // the truncate belongs to the call of the failed write
			continue
		}
		settle(w.ord)
		st.pend, st.pendOK = w.ord, w.ok
	}
	st.seen += len(ws)
	settle(1 << 30)
}

// reconGroup is one reconciliation as the fakes saw it: the PID call that
// opens it, the local control result, and the dump that followed.
type reconGroup struct {
	start  int // seq ordinal of its first event
	pid, n int
	local  string // "", "T" (timeout), "E" (error) or "0" (answered)
	dumped bool
	after  bool // the post-dump PID call was seen
}

// reconGroups parses the fakes' event record (PID calls, local control
// results, dumps) into reconciliations, and returns the ordinals of the dnsmasq
// restarts.
func (c *dchaos) reconGroups() (groups []reconGroup, restarts []int) {
	open := -1
	for i, e := range c.h.seq.get() {
		switch {
		case strings.HasPrefix(e, "pid:"):
			var pid, n int
			fmt.Sscanf(e, "pid:%d:%d", &pid, &n)
			if open >= 0 && groups[open].dumped && !groups[open].after {
				groups[open].after = true
				open = -1
				continue
			}
			groups = append(groups, reconGroup{start: i, pid: pid, n: n})
			open = len(groups) - 1
			if n != 1 {
				open = -1
			}
		case strings.HasPrefix(e, "local:") && open >= 0:
			groups[open].local = strings.TrimPrefix(e, "local:")
			if groups[open].local != "0" {
				open = -1
			}
		case e == "dump" && open >= 0:
			groups[open].dumped = true
		case e == "restart":
			restarts = append(restarts, i)
			open = -1
		}
	}
	return groups, restarts
}

// DI12: dnsmasq is restarted only after three consecutive reconciliations that
// each saw the same single process time out on the local control query, and the
// process restarted is that one. A reconciliation whose result the daemon may
// have discarded (a servers write completed while it ran: the evidence was for
// the old file) does not interrupt the run.
// DI13: at most one restart per 10 min and three per hour, counted on uptime
// (no tolerance: the budget is stamped at the invocation and rounded up).
func (c *dchaos) checkDI12DI13(s dmSnap) {
	// No persisted entry lies in the future: the loader drops those as a
	// previous boot's, so a selector restart would forget the restart.
	if b, err := os.ReadFile(c.h.cfg.RestartsFile); err == nil {
		if up, uerr := c.h.rf.Uptime(); uerr == nil {
			for _, l := range strings.Fields(string(b)) {
				if v, perr := strconv.ParseFloat(l, 64); perr == nil && v > up.Seconds()+1e-9 {
					c.fail("DI13", "restarts file entry %s is later than the uptime %v", l, up)
				}
			}
		}
	}
	if c.restartsSeen < len(s.restartOld) {
		groups, restarts := c.reconGroups()
		w := c.newWrites(0)
		for ; c.restartsSeen < len(s.restartOld); c.restartsSeen++ {
			c.checkRestartRun(c.restartsSeen, groups, restarts, w, s.restartOld[c.restartsSeen])
		}
	}
	for i := 1; i < len(s.restarts); i++ {
		if g := s.restarts[i].Sub(s.restarts[i-1]); g < 10*time.Minute {
			c.fail("DI13", "restarts %v and %v only %v apart", s.restarts[i-1].Sub(t0), s.restarts[i].Sub(t0), g)
		}
		if i >= 3 {
			if g := s.restarts[i].Sub(s.restarts[i-3]); g < time.Hour {
				var ts []time.Duration
				for _, r := range s.restarts {
					ts = append(ts, r.Sub(t0))
				}
				c.fail("DI13", "4 restarts within %v (all restarts at %v)", g, ts)
			}
		}
	}
}

func (c *dchaos) checkRestartRun(k int, groups []reconGroup, restarts []int, w []writeAttempt, replaced int) {
	if k >= len(restarts) {
		c.fail("DI12", "restart %d has no event record", k+1)
		return
	}
	r := restarts[k]
	gi := -1
	for i, g := range groups {
		if g.start < r {
			gi = i
		}
	}
	if gi < 0 || groups[gi].local != "" || groups[gi].n != 1 {
		c.fail("DI12", "restart %d is not preceded by a PID re-check of one process (group %+v)", k+1, groups[gi])
		return
	}
	pid := groups[gi].pid
	for _, e := range c.h.seq.get()[groups[gi].start:r] {
		if e == "restarts-write" {
			c.fail("DI12", "restart %d: the budget was persisted after the last PID check", k+1)
		}
	}
	if replaced != pid {
		c.fail("DI12", "restart %d replaced pid %d, but the unresponsive process was pid %d", k+1, replaced, pid)
	}
	stale := func(i int) bool { // a successful write fell inside the reconciliation's window
		lo, hi := groups[i].start, r
		if i+1 < len(groups) {
			hi = groups[i+1].start
		}
		for _, x := range w {
			if x.ok && x.ord > lo && x.ord < hi {
				return true
			}
		}
		return false
	}
	matched := 0
	for i := gi - 1; i >= 0 && matched < 3; i-- {
		g := groups[i]
		switch {
		case g.local == "T" && g.n == 1 && g.pid == pid:
			matched++
		case stale(i):
		default:
			c.fail("DI12", "restart %d: reconciliation before it was %+v, not an unresponsive pid %d", k+1, g, pid)
			return
		}
	}
	if matched < 3 {
		c.fail("DI12", "restart %d after only %d consecutive unresponsive reconciliations of pid %d", k+1, matched, pid)
	}
}

// DI17: rounds never overlap: in-flight probes never exceed one round's.
func (c *dchaos) checkDI17() {
	c.h.pr.mu.Lock()
	m := c.h.pr.maxInflight
	c.h.pr.mu.Unlock()
	if lim := len(c.h.cfg.Resolvers) * len(c.h.cfg.ProbeNames); m > lim {
		c.fail("DI17", "%d probes in flight, one round has %d", m, lim)
	}
}

// DI19: tunnel listeners are restarted only when opted in, only the tunnel
// ones, and not more often than tcp.selected was rewritten.
func (c *dchaos) checkDI19() {
	c.h.tun.mu.Lock()
	calls := append([][]string(nil), c.h.tun.calls...)
	c.h.tun.mu.Unlock()
	if !c.h.cfg.RestartTunnelOnSwitch && len(calls) > 0 {
		c.fail("DI19", "tunnel restarted with restart_tunnel_on_switch off")
	}
	if len(calls) > c.selWrites {
		c.fail("DI19", "%d tunnel restarts for %d rewrites of tcp.selected", len(calls), c.selWrites)
	}
	var want []string
	for _, r := range c.h.cfg.ResolversOf("tunnel") {
		want = append(want, r.Name)
	}
	for _, call := range calls {
		if !sameSet(call, want) {
			c.fail("DI19", "restarted %v, want exactly the tunnel resolvers %v", call, want)
		}
	}
}

// DI16: the first servers write of a new daemon is the direct tier.
func (c *dchaos) checkDI16(first int) {
	c.h.rf.mu.Lock()
	defer c.h.rf.mu.Unlock()
	if first >= len(c.h.rf.writes) {
		c.fail("DI16", "no servers write after the start")
		return
	}
	if w := c.h.rf.writes[first]; w != string(c.h.cfg.RenderServers(dnspolicy.Direct)) {
		c.fail("DI16", "first write after a start was %q, not the direct tier", w)
	}
}

// holdOpen: the last hold line since the last `start` line is not followed by a
// hold-cleared line.
func (c *dchaos) holdOpen() bool {
	c.h.sys.mu.Lock()
	defer c.h.sys.mu.Unlock()
	open := false
	for _, l := range c.h.sys.lines {
		switch {
		case strings.HasPrefix(l, "start interval="):
			open = false
		case strings.HasPrefix(l, "hold mode=") && strings.Contains(l, "reason=rescue-prohibited"):
			open = true
		case strings.HasPrefix(l, "hold-cleared"):
			open = false
		}
	}
	return open
}

func (c *dchaos) holdLines() (hold, cleared int) {
	return c.h.sys.count("reason=rescue-prohibited") - c.h.sys.count("hold-cleared"), c.h.sys.count("hold-cleared mode=")
}

// DL8: every hold episode has its log line. An episode is no encrypted pass
// for rescue_after (30 s) plus a round and the probe timeout, with margin.
func (c *dchaos) checkDL8() {
	if !c.prohibited {
		return
	}
	now := c.h.clk.Now()
	holds, _ := c.holdLines()
	if !c.noPassSince.IsZero() && !c.holdEpisode && now.Sub(c.noPassSince) >= 50*time.Second {
		c.holdEpisode = true
		c.episodes++
		c.logf("model: hold episode %d (no pass since %v), hold lines %d", c.episodes, c.noPassSince.Sub(t0), holds)
	}
	if holds < c.episodes {
		c.fail("DL8", "%d hold episodes but %d hold lines", c.episodes, holds)
	}
	// A hold the log shows open (of the current process) must be cleared within
	// 18 s of a pass that has lasted that long (three rounds).
	if !c.passSince.IsZero() && now.Sub(c.passSince) >= 18*time.Second && c.holdOpen() {
		c.fail("DL8", "the hold is still open %v after an encrypted tier passes again", now.Sub(c.passSince))
	}
}

// E1 (event economy, not an invariant of the doc): the edge-triggered lines
// (tier health, reconcile state, holds, unverified, restart refusals, mode
// changes) are bounded by the injected changes. E1all bounds every
// line, alerts included, by a constant per change plus one per fault per 10
// minutes (the daemon logs a lasting fault once per episode).
const (
	e1Edge       = 2 // edge lines per injected change (measured worst case 0.69 over seeds 1..1000)
	e1All        = 3 // all lines per injected change (measured worst case 1.20 over seeds 1..1000, with the per-fault term subtracted)
	e1Fixed      = 40
	e1AlertRepet = 10 * time.Minute
)

var e1EdgePrefixes = []string{"tier=", "reconcile state=", "hold mode=", "hold-cleared", "unverified mode=", "restart refused", "mode=", "start "}

func (c *dchaos) checkE1() {
	c.h.sys.mu.Lock()
	lines := append([]string(nil), c.h.sys.lines...)
	c.h.sys.mu.Unlock()
	alerts, other, edges := 0, 0, 0
	for _, l := range lines {
		if strings.HasPrefix(l, "alert=") || strings.HasPrefix(l, "recovered alert=") {
			alerts++
			continue
		}
		other++
		for _, p := range e1EdgePrefixes {
			if strings.HasPrefix(l, p) {
				edges++
				break
			}
		}
	}
	if max := e1Edge*c.changes + e1Fixed; edges > max {
		c.fail("E1", "%d edge-triggered log lines for %d injected changes, bound %d", edges, c.changes, max)
	}
	// E1all: every line, alerts included: a constant per injected change plus one
	// line per 10 minutes of simulated time per active fault.
	perFault := int(c.faultSecs / e1AlertRepet.Seconds())
	if max := e1All*c.changes + perFault + e1Fixed; other+alerts > max {
		c.fail("E1all", "%d log lines for %d injected changes and %d fault-10-minutes, bound %d", other+alerts, c.changes, perFault, max)
	}
	if os.Getenv("WRT_CHAOS_E1DUMP") != "" {
		cnt := map[string]int{}
		for _, l := range lines {
			k := strings.Join(strings.FieldsFunc(l, func(r rune) bool { return r >= '0' && r <= '9' }), "#")
			if len(k) > 70 {
				k = k[:70]
			}
			cnt[k]++
		}
		for k, n := range cnt {
			fmt.Fprintf(os.Stderr, "E1DUMP %5d %s\n", n, k)
		}
	}
	if os.Getenv("WRT_CHAOS_E1") != "" {
		fmt.Fprintf(os.Stderr, "E1 seed=%d edges=%d other=%d alerts=%d changes=%d ratio=%.2f allratio=%.2f\n", c.seed, edges, other, alerts, c.changes, float64(edges)/float64(c.changes+1), float64(other+alerts-int(c.faultSecs/600))/float64(c.changes+1))
	}
}

// ---- liveness (after the final heal) ---------------------------------------------

func (c *dchaos) healEverything() {
	for len(c.faults) > 0 {
		c.healFault(len(c.faults) - 1)
	}
	c.downPorts, c.badNames, c.hangAll = map[int]bool{}, map[string]bool{}, false
	c.applyProbes()
	c.dmSet(func() {
		d := c.h.dm
		d.dropDumps, d.partialFirst, d.headLost, d.tailLost, d.linesErr, d.restartErr = false, false, false, false, false, false
		d.ignoreAll, d.ignoreReloads, d.reloadErr, d.multi, d.multiAfter, d.zeroAfter = false, 0, false, false, 0, 0
		d.changePID, d.wallSkew = false, 0
	})
	// No bounce here: whatever a fault left in dnsmasq, the daemon repairs it by
	// its own actions (DL6).
	c.rfSet(func() {
		f := c.h.rf
		f.failServers, f.failPartial, f.failTelem, f.failRestart, f.failRemove, f.upFail = false, false, false, false, false, false
	})
	c.h.local.mu.Lock()
	c.h.local.hang = false
	c.h.local.res = LocalResult{Kind: LocalAnswered, HasA: true}
	c.h.local.mu.Unlock()
	c.logf("heal everything")
}

func (c *dchaos) fileTierNow() string {
	b, err := os.ReadFile(c.h.cfg.ServersFile)
	if err != nil {
		return ""
	}
	return c.tierOfFile(string(b))
}

// liveEncrypted (DL1): an encrypted tier within the ADR bound.
func (c *dchaos) liveEncrypted() {
	if t := c.fileTierNow(); t != "tunnel" && t != "direct" {
		c.fail("DL1", "servers file is on tier %q %v after every encrypted tier recovered", t, c.h.clk.Now().Sub(c.healAt))
	}
}

// liveOKAfter is DL6's bound after the heal: a lost SIGHUP needs the 60 s limiter
// and one reconciliation; a strict subset that persists needs three
// reconciliations (the first up to one interval after the heal) plus the 2 s
// verification.
const liveOKAfter = 200 * time.Second

// liveOK (DL6): verified, with the right set, within liveOKAfter of the heal.
func (c *dchaos) liveOK() {
	tok, suf, present := c.modeNow()
	s := c.snap()
	if !present || suf != "" || tok != c.fileTierNow() || c.tierOfSet(s.loaded) != tok {
		c.fail("DL6", "not verified %v after the heal: mode %q %q (present %v), servers file tier %q, loaded %v", c.h.clk.Now().Sub(c.healAt), tok, suf, present, c.fileTierNow(), s.loaded)
	}
}

// liveRescue (DL4): rescue within rescue_after plus one round.
func (c *dchaos) liveRescue() {
	if t := c.fileTierNow(); t != "rescue" {
		c.fail("DL4", "servers file is on tier %q %v after every encrypted tier failed (rescue allowed)", t, c.h.clk.Now().Sub(c.encDownAt))
	}
}

func (c *dchaos) liveness() {
	c.changes += 4 // the final heal, every tier failing, every tier returning
	c.healEverything()
	c.healAt = c.h.clk.Now()
	c.advance(30 * time.Second)
	c.liveEncrypted()
	c.advance(liveOKAfter - 30*time.Second)
	c.liveOK()
	// Every encrypted tier fails while everything else works.
	c.encDownAt = c.h.clk.Now()
	for _, r := range c.h.cfg.Resolvers {
		c.downPorts[r.Port] = true
	}
	c.applyProbes()
	c.logf("liveness: every encrypted tier fails")
	if c.prohibited {
		c.advance(60 * time.Second)
		if t := c.fileTierNow(); t == "rescue" || t == "" {
			c.fail("DI2", "tier %q with rescue prohibited", t)
		}
	} else {
		c.advance(40 * time.Second)
		c.liveRescue()
	}
	c.downPorts = map[int]bool{}
	c.applyProbes()
	c.healAt = c.h.clk.Now()
	c.logf("liveness: encrypted tiers return")
	c.advance(30 * time.Second)
	c.liveEncrypted()
	c.advance(liveOKAfter - 30*time.Second)
	c.liveOK()
}

func (c *dchaos) modeRaw() string {
	b, err := os.ReadFile(c.h.cfg.ModeFile)
	if err != nil {
		return "<missing>"
	}
	return strings.TrimSpace(string(b))
}

// traceHash hashes everything observable: the action log, every recorded effect
// with its ordinal and fake time (writes, reloads, dumps, restarts, mode and
// status writes), every syslog line with its fake time, the published mode
// after each step, and the final servers file.
func (c *dchaos) traceHash() string {
	var h strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&h, f+"\n", a...) }
	for _, l := range c.res.log {
		w("log %s", l)
	}
	c.h.seq.mu.Lock()
	for i, e := range c.h.seq.l {
		w("seq %d %v %s", i, c.h.seq.at[i].Sub(t0), e)
	}
	c.h.seq.mu.Unlock()
	c.h.sys.mu.Lock()
	for i, l := range c.h.sys.lines {
		w("syslog %d %v %s", c.h.sys.ords[i], c.h.sys.ats[i].Sub(t0), l)
	}
	c.h.sys.mu.Unlock()
	for _, a := range c.h.adv {
		w("adv %s", a)
	}
	for _, m := range c.modes {
		w("mode %s", m)
	}
	s := c.snap()
	for _, d := range s.dumps {
		w("dump %d pid=%d %v changed=%v inst=%d tail=%v", d.ord, d.pid, d.set, d.pidChanged, d.instances, d.tail)
	}
	for _, r := range s.reloads {
		w("reload %d %v %v", r.ord, r.at.Sub(t0), r.delivered)
	}
	for i, r := range s.restarts {
		w("restart %v %d", r.Sub(t0), s.restartOld[i])
	}
	b, _ := os.ReadFile(c.h.cfg.ServersFile)
	w("servers %q", b)
	if dir := os.Getenv("WRT_CHAOS_DUMP"); dir != "" {
		os.WriteFile(fmt.Sprintf("%s/seed-%d-%d.txt", dir, c.seed, time.Now().UnixNano()), []byte(h.String()), 0o644)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(h.String())))
}

// ---- driver ----------------------------------------------------------------------

func chaosExecute(t *testing.T, seed int64, steps int) *chaosResult {
	t.Helper()
	c := newChaos(t, seed)
	actions := chaosActions()
	total := 0
	for _, a := range actions {
		total += a.w
	}
	for c.step = 1; c.step <= steps; c.step++ {
		c.rng = rand.New(rand.NewSource(seed*7919 + int64(c.step)))
		for i := len(c.faults) - 1; i >= 0; i-- {
			if c.faults[i].ttl--; c.faults[i].ttl <= 0 {
				c.healFault(i)
			}
		}
		r := c.pick(total)
		for _, a := range actions {
			if r < a.w {
				a.do(c)
				break
			}
			r -= a.w
		}
		c.updateNoPass()
		d := c.chooseAdvance()
		c.logf("advance %v (active: %s)", d, c.faultNames())
		c.advance(d)
	}
	c.step = steps + 1
	c.liveness()
	c.checkE1()
	c.res.hash = c.traceHash()
	return c.res
}

var (
	chaosCacheMu sync.Mutex
	chaosCache   = map[string]*chaosResult{}
)

func chaosRunSeed(t *testing.T, seed int64, steps int) *chaosResult {
	key := fmt.Sprintf("%d/%d", seed, steps)
	chaosCacheMu.Lock()
	r := chaosCache[key]
	chaosCacheMu.Unlock()
	if r != nil {
		return r
	}
	r = chaosExecute(t, seed, steps)
	chaosCacheMu.Lock()
	chaosCache[key] = r
	chaosCacheMu.Unlock()
	return r
}

func runChaos(t *testing.T, seed int64, steps int) {
	t.Helper()
	r := chaosRunSeed(t, seed, steps)
	if os.Getenv("WRT_CHAOS_SEED") != "" {
		t.Logf("action log:\n%s", strings.Join(r.log, "\n"))
	}
	for _, id := range chaosIDs {
		if f := r.fails[id]; f != nil && chaosEnabled[id] {
			t.Errorf("%s", f)
		}
	}
}

func TestChaos(t *testing.T) {
	// A repeated run (-count) must run the seeds again, not reuse a cached verdict.
	chaosCacheMu.Lock()
	chaosCache = map[string]*chaosResult{}
	chaosCacheMu.Unlock()
	seeds, steps, one := chaosEnv(t)
	if one != 0 {
		runChaos(t, one, steps)
		return
	}
	for _, s := range seeds {
		s := s
		t.Run(fmt.Sprintf("seed-%d", s), func(t *testing.T) { runChaos(t, s, steps) })
	}
}

// TestChaosKnownRed runs every implemented invariant that is not enforced.
func TestChaosKnownRed(t *testing.T) {
	seeds, steps, one := chaosEnv(t)
	for _, id := range chaosIDs {
		id := id
		if chaosEnabled[id] {
			continue
		}
		t.Run(id, func(t *testing.T) {
			var worst *chaosFail
			list := seeds
			if one != 0 {
				list = []int64{one}
			}
			for _, s := range list {
				r := chaosRunSeed(t, s, steps)
				if f := r.fails[id]; f != nil && (worst == nil || f.step < worst.step) {
					worst = f
				}
			}
			if worst == nil && one == 0 {
				for _, s := range chaosKnownRedSeeds[id] {
					if f := chaosRunSeed(t, s, 150).fails[id]; f != nil {
						worst = f
						break
					}
				}
			}
			if worst == nil {
				t.Fatalf("%s now passes: enable it in chaosEnabled", id)
			}
			t.Skipf("known red: %s", worst.oneLine())
		})
	}
}

// TestChaosDeterministic: the verdict and the whole observable trace of a seed
// depend only on the seed. Each default seed runs twice with the default
// GOMAXPROCS (in parallel with other seeds) and once with GOMAXPROCS=1, and the
// trace hashes (action log, every recorded effect with ordinal and fake time,
// every syslog line with its fake time, the published mode after each step)
// must be equal.
func TestChaosDeterministic(t *testing.T) {
	seeds, steps, _ := chaosEnv(t)
	var mu sync.Mutex
	hashes := map[string]string{}
	t.Run("default", func(t *testing.T) {
		for _, s := range seeds {
			for rep := 0; rep < 2; rep++ {
				s, rep := s, rep
				t.Run(fmt.Sprintf("seed-%d-run-%d", s, rep), func(t *testing.T) {
					t.Parallel()
					r := chaosExecute(t, s, steps)
					mu.Lock()
					hashes[fmt.Sprintf("%d/%d", s, rep)] = r.hash
					mu.Unlock()
				})
			}
		}
	})
	for _, s := range seeds {
		if a, b := hashes[fmt.Sprintf("%d/0", s)], hashes[fmt.Sprintf("%d/1", s)]; a == "" || a != b {
			t.Errorf("seed %d: two runs with the default GOMAXPROCS produced different traces (%s vs %s)", s, a, b)
		}
	}
	t.Run("gomaxprocs1", func(t *testing.T) {
		prev := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(prev)
		for _, s := range seeds {
			r := chaosExecute(t, s, steps)
			if want := hashes[fmt.Sprintf("%d/0", s)]; r.hash != want {
				t.Errorf("seed %d: GOMAXPROCS=1 produced a different trace than the default (%s vs %s)", s, r.hash, want)
			}
		}
	})
}
