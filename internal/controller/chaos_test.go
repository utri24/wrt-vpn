package controller

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Seeded random fault injection ("chaos") against the real Loop on the fakes.
//
// The harness is BLACK-BOX. It reads only
//   - the fakes' ground truth: the fake Xray's real overrides, their history
//     with fake timestamps, its call records and the generation; the fake utri
//     manager's lease set; the fake tailscale's control-health samples;
//   - what the controller publishes: the status snapshot obtained through
//     Submit(OpStatus), the event ring and the syslog fake.
//
// It never touches unexported fields of Loop. (env.settle, from fakes_test.go,
// reads the owner's idle counters to wait for quiescence; that is waiting, not
// checking.) Faults are applied only between steps, when the owner is
// quiescent, so assumption A2 (a restart inside a sync) is not injected.
//
// The invariants are the ids of docs/wrt-priority-v2-invariants.md.
// chaosEnabled lists the ones enforced by TestChaos (all of them now). An id left
// out is "known red": TestChaosKnownRed/<id> runs it, skips with the failing
// seed and step while it fails, and fails ("now passes: enable it") once it
// passes.
//
//	WRT_CHAOS_SEEDS=N  seeds 1..N (default 40)
//	WRT_CHAOS_STEPS=N  steps per seed (default 150)
//	WRT_CHAOS_SEED=n   exactly seed n, verbosely (action log printed)
//	WRT_CHAOS_WG=1     with WRT_CHAOS_SEED or WRT_CHAOS_MIN: the config with a wg path
//	WRT_CHAOS_SPEED=1  likewise: the config with a speed section
//
// TestChaosWG runs the same seeds on the config with a wg path, with the
// tunnel faults F12 to F15 and the checks W1 to W6 (chaos_wg_test.go).
// TestChaosSpeed runs them with the throughput check on and adds S2 to S5
// (chaos_speed_test.go).

// chaosIDs is every check the harness implements, in report order.
// I2p is the published half of I2 (no confirmed TCP override must not read
// "vpn"); I2 is the ground-truth half (real TCP override direct must not read
// "vpn").
// E1 is "event economy", not an invariant of the doc: over a whole run the
// override-confirmed events of a net are bounded by the injected restarts, the
// steps in which a balancer read failed for that net or the generation was unreadable, and 2 (the boot and the
// slack of a fault that straddles a step). A repeating event (one per
// reconcile while a write keeps failing) breaks it.
var chaosIDs = []string{"I1", "I2", "I2p", "I3", "I4", "I5", "I6", "I7", "I8", "E1", "L1", "L2", "L3",
	"W1", "W2", "W3", "W4", "W5", "W6", "W7", "S2", "S3", "S4", "S5"}

// chaosEnabled is the set of invariants TestChaos enforces. An id left out is
// known red and runs in TestChaosKnownRed (with its seeds in chaosKnownRedSeeds);
// the commit-layer rebuild enforces every id. I2p stays: the published half of
// I2 is not implied by I3 and I2 (mode vpn with an unknown actual and a real
// VPN override passes both).
var chaosEnabled = map[string]bool{
	"I1": true, "I2": true, "I2p": true, "I3": true, "I4": true, "I5": true,
	"I6": true, "I7": true, "I8": true, "E1": true, "L1": true, "L2": true, "L3": true,
	"W1": true, "W2": true, "W3": true, "W4": true, "W5": true, "W6": true, "W7": true,
	"S2": true, "S3": true, "S4": true, "S5": true,
}

// chaosKnownRedSeeds are seeds (at the default 150 steps) that reproduce an
// invariant while it is left out of chaosEnabled; empty now that every id is
// enforced. TestChaosKnownRed tries them after the default seeds. Replay one with
// GOMAXPROCS=1 WRT_CHAOS_SEED=<n> WRT_CHAOS_MIN=<id> go test -run TestChaosMinimize -v.
var chaosKnownRedSeeds = map[string][]int64{}

const (
	chaosBal = "priority-"
	// reconcilePeriod is the controller's reconcile period (5 s, state model 07).
	chaosReconcile = 5 * time.Second
)

var chaosBals = []string{"priority-tcp", "priority-udp", "priority-ctl"}
var chaosPaths = []string{"proxy-welcome", "ts-nano", "utri-ssh"}
var chaosTags = []string{"proxy-welcome", "ts-nano", "utri-ssh", "direct"}
var chaosNets = []string{"tcp", "udp", "ctl"}

type chaosFail struct {
	id    string
	seed  int64
	step  int
	what  string
	trace []string
}

func (f *chaosFail) String() string {
	return fmt.Sprintf("seed=%d step=%d invariant=%s: %s\nlast actions:\n  %s",
		f.seed, f.step, f.id, f.what, strings.Join(f.trace, "\n  "))
}

// oneLine is the failure on a single line (for skip messages).
func (f *chaosFail) oneLine() string {
	last := ""
	if n := len(f.trace); n > 0 {
		last = f.trace[n-1]
	}
	return fmt.Sprintf("seed=%d step=%d %s: %s [last action: %s]", f.seed, f.step, f.id, f.what, last)
}

type chaosResult struct {
	seed  int64
	fails map[string]*chaosFail // first failure per invariant id
	log   []string              // the whole action log
	swaps int                   // speed swaps the run saw
}

// fault is an injected, healable fault.
type fault struct {
	name string
	ttl  int // steps left before it heals on its own
	heal func()
	// A path fault: path is down for the nets set.
	path     string
	tcp, udp bool
}

type chaos struct {
	t    *testing.T
	e    *env
	rng  *rand.Rand
	seed int64
	step int

	// paths and tags are what the faults pick from; wg is set for the config
	// with a wg path.
	paths, tags []string
	wg          *chaosWG
	sp          *chaosSpeed // set for the config with a speed section

	res      *chaosResult
	faults   []*fault
	dialDown atomic.Bool

	hostGen int
	genErr  error

	// E1: steps in which a balancer read failed, per net.
	readFailSteps map[string]int

	// I3 grace (see checkI3).
	restartAt      time.Time
	restartPending bool

	// incremental cursors
	evSeq          uint64
	switchEvents   int64
	failOpenEvents int64
	observedActual map[string]string
	observedEvents map[string][]state.Event
	logSeen        int
	ovSeen         int
	violSeen       int

	// I5 chains
	evTo   map[string]string
	evAt   map[string]time.Time // net -> time of its previous switch event
	lineTo map[string]string
}

// chaosEnv reads the WRT_CHAOS_* variables. It also pins GOMAXPROCS to 1 for
// the test: the controller's probe workers finish in scheduler order, which
// would make two runs of one seed diverge (same actions, different verdicts).
// With one P a seed replays exactly, which the minimiser needs. Set
// WRT_CHAOS_PROCS=0 to keep the parallel scheduler and explore more
// interleavings (verdicts then vary from run to run).
func chaosEnv(t *testing.T) (seeds, steps int, one int64) {
	chaosWithWG = os.Getenv("WRT_CHAOS_WG") == "1"
	chaosWithSpeed = os.Getenv("WRT_CHAOS_SPEED") == "1"
	if os.Getenv("WRT_CHAOS_PROCS") != "0" {
		prev := runtime.GOMAXPROCS(1)
		t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	}
	seeds, steps = 40, 150
	if v, err := strconv.Atoi(os.Getenv("WRT_CHAOS_SEEDS")); err == nil && v > 0 {
		seeds = v
	}
	if v, err := strconv.Atoi(os.Getenv("WRT_CHAOS_STEPS")); err == nil && v > 0 {
		steps = v
	}
	if v, err := strconv.ParseInt(os.Getenv("WRT_CHAOS_SEED"), 10, 64); err == nil {
		one = v
	}
	return
}

func (c *chaos) logf(format string, a ...any) {
	c.res.log = append(c.res.log, fmt.Sprintf("step %d: ", c.step)+fmt.Sprintf(format, a...))
}

// fail records the first failure of an invariant id.
func (c *chaos) fail(id, format string, a ...any) {
	if c.res.fails[id] != nil {
		return
	}
	tr := c.res.log
	if len(tr) > 15 {
		tr = tr[len(tr)-15:]
	}
	c.res.fails[id] = &chaosFail{id: id, seed: c.seed, step: c.step, what: fmt.Sprintf(format, a...), trace: append([]string(nil), tr...)}
}

// ---- fault injection ---------------------------------------------------------

func (c *chaos) pick(n int) int { return c.rng.Intn(n) }

func (c *chaos) addFault(f *fault) {
	if f.ttl == 0 {
		f.ttl = 2 + c.pick(7)
	}
	c.faults = append(c.faults, f)
	c.applyPaths()
}

// hasFault reports an active fault of that name; a healing one is not active.
func (c *chaos) hasFault(name string) bool {
	return slices.ContainsFunc(c.faults, func(f *fault) bool { return f.name == name })
}

func (c *chaos) healFault(i int) {
	f := c.faults[i]
	c.faults = append(c.faults[:i], c.faults[i+1:]...)
	if f.heal != nil {
		f.heal()
	}
	c.applyPaths()
	c.logf("heal %s", f.name)
}

// applyPaths derives each path's class per net from the active path faults, so
// overlapping faults heal independently.
func (c *chaos) applyPaths() {
	for _, p := range c.paths {
		tcp, udp := health.ClassOK, health.ClassOK
		for _, f := range c.faults {
			if f.path == p {
				if f.tcp {
					tcp = health.ClassPath
				}
				if f.udp {
					udp = health.ClassPath
				}
			}
		}
		c.e.pr.setNets(p, tcp, udp)
	}
}

func (c *chaos) setHostGen() { c.e.host.SetXrayGen(fmt.Sprintf("100:%d", c.hostGen), c.genErr) }

func (c *chaos) setInfoErr(b string, err error) {
	x := c.e.xr
	x.mu.Lock()
	if x.infoErr == nil {
		x.infoErr = map[string]error{}
	}
	if err == nil {
		delete(x.infoErr, b)
	} else {
		x.infoErr[b] = err
	}
	x.mu.Unlock()
}

type chaosAction struct {
	w    int
	name string
	do   func(c *chaos)
}

func chaosActions() []chaosAction {
	return []chaosAction{
		{8, "F1 failOv", func(c *chaos) {
			n := 1 + c.pick(4)
			c.e.xr.mu.Lock()
			c.e.xr.failOv += n
			c.e.xr.mu.Unlock()
			c.logf("F1 next %d override RPCs fail", n)
		}},
		{4, "F1 refuse tag", func(c *chaos) {
			k := chaosBals[c.pick(3)] + ":" + c.tags[c.pick(len(c.tags))]
			x := c.e.xr
			x.mu.Lock()
			if x.failTags == nil {
				x.failTags = map[string]bool{}
			}
			x.failTags[k] = true
			x.mu.Unlock()
			c.addFault(&fault{name: "F1 refuse " + k, heal: func() { x.mu.Lock(); delete(x.failTags, k); x.mu.Unlock() }})
			c.logf("F1 writes of %s are refused", k)
		}},
		{4, "F2 applyErr", func(c *chaos) {
			k := chaosBals[c.pick(3)] + ":" + c.tags[c.pick(len(c.tags))]
			x := c.e.xr
			x.mu.Lock()
			if x.applyErr == nil {
				x.applyErr = map[string]bool{}
			}
			x.applyErr[k] = true
			x.mu.Unlock()
			c.addFault(&fault{name: "F2 lost reply " + k, heal: func() { x.mu.Lock(); delete(x.applyErr, k); x.mu.Unlock() }})
			c.logf("F2 writes of %s apply then error", k)
		}},
		{4, "F2 applyErrNext", func(c *chaos) {
			n := 1 + c.pick(3)
			c.e.xr.mu.Lock()
			c.e.xr.applyErrNext += n
			c.e.xr.mu.Unlock()
			c.logf("F2 next %d writes apply then error", n)
		}},
		{7, "F3 info", func(c *chaos) {
			var bs []string
			if c.pick(3) == 0 {
				bs = chaosBals
			} else {
				bs = []string{chaosBals[c.pick(3)]}
			}
			for _, b := range bs {
				c.setInfoErr(b, errors.New("info failed"))
			}
			bs = append([]string(nil), bs...)
			c.addFault(&fault{name: "F3 BalancerInfo " + strings.Join(bs, ","), heal: func() {
				for _, b := range bs {
					c.setInfoErr(b, nil)
				}
			}})
			c.logf("F3 BalancerInfo fails for %v", bs)
		}},
		{8, "F4 restart", func(c *chaos) {
			c.e.xr.restart()
			c.hostGen++
			c.setHostGen()
			c.restartAt, c.restartPending = c.e.clk.Now(), true
			c.logf("F4 xray restart -> gen %d", c.hostGen)
		}},
		{4, "F5 gen unreadable", func(c *chaos) {
			c.genErr = errors.New("/proc unreadable")
			c.setHostGen()
			c.addFault(&fault{name: "F5 generation unreadable", heal: func() { c.genErr = nil; c.setHostGen() }})
			c.logf("F5 generation unreadable")
		}},
		{14, "F6 path down", func(c *chaos) {
			p := c.paths[c.pick(len(c.paths))]
			f := &fault{path: p, tcp: true, udp: true}
			switch c.pick(4) {
			case 0:
				f.udp = false
			case 1:
				f.tcp = false
			}
			if p == "utri-ssh" { // no UDP probe for utri
				f.tcp, f.udp = true, false
			}
			f.name = fmt.Sprintf("F6 %s down tcp=%v udp=%v", p, f.tcp, f.udp)
			c.addFault(f)
			c.logf("%s", f.name)
		}},
		{4, "F6 all VPN down", func(c *chaos) {
			for _, p := range c.paths {
				c.addFault(&fault{name: "F6 " + p + " down (all)", ttl: 3 + c.pick(6), path: p, tcp: true, udp: p != "utri-ssh"})
			}
			c.logf("F6 all VPN paths down")
		}},
		{3, "F6 probe inbound", func(c *chaos) {
			c.dialDown.Store(true)
			c.addFault(&fault{name: "F6 probe inbound down", heal: func() { c.dialDown.Store(false) }})
			c.logf("F6 probe inbound refuses")
		}},
		{5, "F7 control lost", func(c *chaos) {
			c.e.ts.setCtlDown(true)
			c.addFault(&fault{name: "F7 control lost", heal: func() { c.e.ts.setCtlDown(false) }})
			c.logf("F7 tailscale control lost")
		}},
		{2, "F7 ctl error", func(c *chaos) {
			c.e.ts.setCtlErr(errors.New("no verdict"))
			c.addFault(&fault{name: "F7 control-health error", heal: func() { c.e.ts.setCtlErr(nil) }})
			c.logf("F7 control-health errors")
		}},
		{3, "F7 LocalAPI", func(c *chaos) {
			c.e.ts.setErr(errors.New("localapi down"))
			c.addFault(&fault{name: "F7 LocalAPI error", heal: func() { c.e.ts.setErr(nil) }})
			c.logf("F7 LocalAPI errors")
		}},
		{3, "F8 acquire fails", func(c *chaos) {
			c.e.utri.setFailAcq(errors.New("ssh: connect timeout"))
			c.addFault(&fault{name: "F8 utri acquisition fails", heal: func() { c.e.utri.setFailAcq(nil) }})
			c.logf("F8 utri acquisitions fail")
		}},
		{3, "F8 session state", func(c *chaos) {
			st := []string{"stopped", "starting", "draining", "stopping"}[c.pick(4)]
			c.e.utri.setState(st)
			c.addFault(&fault{name: "F8 utri session " + st, heal: func() { c.e.utri.setState("") }})
			c.logf("F8 utri session state %s", st)
		}},
		{4, "F9 endpoint", func(c *chaos) {
			c.e.req(OpEndpointChanged, nil)
			c.logf("F9 endpoint-changed")
		}},
		{3, "F10 list fails", func(c *chaos) {
			n := 1 + c.pick(5)
			c.e.xr.mu.Lock()
			c.e.xr.failList += n
			c.e.xr.mu.Unlock()
			c.logf("F10 next %d ListOutbounds fail", n)
		}},
		{3, "F10 route", func(c *chaos) {
			tag := c.paths[c.pick(len(c.paths))]
			x := c.e.xr
			x.mu.Lock()
			x.routes[tag] = "direct"
			x.mu.Unlock()
			c.addFault(&fault{name: "F10 TestRoute " + tag, heal: func() { x.mu.Lock(); delete(x.routes, tag); x.mu.Unlock() }})
			c.logf("F10 TestRoute of %s resolves to the wrong outbound", tag)
		}},
		{8, "heal one", func(c *chaos) {
			if len(c.faults) == 0 {
				c.logf("heal one: nothing to heal")
				return
			}
			c.healFault(c.pick(len(c.faults)))
		}},
		{3, "heal all", func(c *chaos) {
			for len(c.faults) > 0 {
				c.healFault(len(c.faults) - 1)
			}
			c.e.xr.mu.Lock()
			c.e.xr.failOv, c.e.xr.applyErrNext, c.e.xr.failList = 0, 0, 0
			c.e.xr.mu.Unlock()
			c.logf("heal all")
		}},
		{2, "noop", func(c *chaos) { c.logf("noop") }},
	}
}

func (c *chaos) chooseAdvance() time.Duration {
	switch r := c.pick(100); {
	case r < 45:
		return time.Duration(c.pick(8)) * 250 * time.Millisecond // 0 .. 1.75 s
	case r < 70:
		return 2*time.Second + time.Duration(c.pick(16))*250*time.Millisecond // 2 .. 5.75 s
	case r < 85:
		return chaosReconcile * time.Duration(1+c.pick(3)) // exactly a reconcile boundary
	default:
		return 6*time.Second + time.Duration(c.pick(57))*250*time.Millisecond // 6 .. 20 s
	}
}

// ---- checks ------------------------------------------------------------------

func (c *chaos) enabledFaultNames() string {
	n := make([]string, len(c.faults))
	for i, f := range c.faults {
		n[i] = f.name
	}
	return strings.Join(n, "; ")
}

var switchLine = regexp.MustCompile(`^[^:]+: (\w+) (\S+) -> (\S+) reason=\S+`)

func (c *chaos) realTCP() string { return c.e.xr.get("priority-tcp") }

// noteReadFail counts the step once per net whose balancer read fails now.
func (c *chaos) noteReadFail(seen map[string]bool) {
	x := c.e.xr
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, n := range chaosNets {
		// An unreadable generation (F5) ties no fact to a process: the same loss.
		if x.infoErr[chaosBal+n] != nil || c.genErr != nil {
			seen[n] = true
		}
	}
}

// checkE1 bounds the override-confirmed events per net (see chaosIDs).
func (c *chaos) checkE1() {
	evs, _, _ := c.e.ring.Since("inst", 0)
	got := map[string]int{}
	for _, ev := range evs {
		if ev.Reason == "override-confirmed" {
			got[ev.Net]++
		}
	}
	for _, n := range []string{"tcp", "udp"} {
		if max := (c.hostGen - 1) + c.readFailSteps[n] + 2; got[n] > max {
			c.fail("E1", "%d override-confirmed events for %s, bound %d (restarts %d, read-failure steps %d)", got[n], n, max, c.hostGen-1, c.readFailSteps[n])
		}
	}
}

func (c *chaos) checkAll(snap *state.Snapshot) {
	c.checkI1()
	c.checkI2(snap)
	c.checkI3(snap)
	c.checkI4()
	c.checkI5()
	if c.observedActual == nil {
		c.observedActual = map[string]string{}
	}
	if c.observedEvents == nil {
		c.observedEvents = map[string][]state.Event{}
	}
	for _, net := range []string{"tcp", "udp"} {
		actual := snap.Selections.Net(net).Actual
		prev := c.observedActual[net]
		if actual == "" {
			continue
		}
		if prev != "" && prev != actual {
			last := prev
			for _, ev := range c.observedEvents[net] {
				if ev.From == last {
					last = ev.To
				}
			}
			if last != actual {
				c.fail("I5", "%s confirmed %q -> %q without matching switch events", net, prev, actual)
			}
		}
		c.observedActual[net] = actual
		c.observedEvents[net] = nil
	}
	if snap.Counters.Switches != c.switchEvents || snap.Counters.FailOpenCount != c.failOpenEvents {
		c.fail("I5", "counters switches=%d fail-open=%d, events switches=%d fail-open=%d", snap.Counters.Switches, snap.Counters.FailOpenCount, c.switchEvents, c.failOpenEvents)
	}
	c.checkI6()
	c.checkI7(snap)
	c.checkI8()
	c.checkWG(snap)
	c.checkSpeed()
}

func (c *chaos) checkI1() {
	x := c.e.xr
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.violation) > c.violSeen {
		c.fail("I1", "UDP direct while TCP is not: %s", x.violation[c.violSeen])
		c.violSeen = len(x.violation)
	}
}

func (c *chaos) checkI2(snap *state.Snapshot) {
	// I2p, the published half of the contract: with no confirmed TCP override
	// the mode is fail-open or unknown, never vpn (state model gap B1). It
	// fires after nearly every restart, because the controller reports vpn
	// while it has not read the override back.
	if snap.Mode == state.ModeVPN && snap.Selections.TCP.Actual == "" {
		c.fail("I2p", "mode=vpn while the controller has no confirmed TCP override (selected=%q, real override %q)", snap.Selections.TCP.Selected, c.realTCP())
	}
	if snap.Mode == state.ModeVPN && c.realTCP() == "direct" {
		c.fail("I2", "mode=vpn while the real TCP override is direct (tcp actual=%q selected=%q)", snap.Selections.TCP.Actual, snap.Selections.TCP.Selected)
	}
}

// checkI3: a non-empty reported actual equals the real override, more than one
// reconcile period after the last injected restart. Nothing else is excused:
// the owner sees a restart through the generation at the next reconcile, and a
// sync whose final generation check is unreadable (F5) ties no fact to a
// process, so neither F5 nor F3 widens the grace; stale actuals after lost
// replies are flagged.
func (c *chaos) checkI3(snap *state.Snapshot) {
	now := c.e.clk.Now()
	if !c.restartPending {
		c.i3check(snap)
		return
	}
	if now.Sub(c.restartAt) <= chaosReconcile {
		return
	}
	if c.i3check(snap) {
		c.restartPending = false
	}
}

func (c *chaos) i3check(snap *state.Snapshot) bool {
	ok := true
	for _, n := range chaosNets {
		a := snap.Selections.Net(n).Actual
		if a == "" {
			continue
		}
		if real := c.e.xr.get(chaosBal + n); a != real {
			c.fail("I3", "snapshot %s actual=%q but the real override is %q", n, a, real)
			ok = false
		}
	}
	return ok
}

func (c *chaos) checkI4() {
	tcp, ctl := c.e.xr.get("priority-tcp"), c.e.xr.get("priority-ctl")
	if (tcp == "utri-ssh" || ctl == "utri-ssh") && c.e.utri.leaseCount() == 0 {
		c.fail("I4", "real override is utri-ssh (tcp=%q ctl=%q) with no utri lease outstanding", tcp, ctl)
	}
}

// realBefore returns the nearest non-empty real value of a balancer before
// index i of its history ("" when none). Wipes (restarts) are skipped: the
// controller confirmed From before the wipe.
func realBefore(h []ovHist, i int) string {
	for j := i - 1; j >= 0; j-- {
		if h[j].tag != "" {
			return h[j].tag
		}
	}
	return ""
}

// heldBefore reports that the balancer held tag at some point before index i of
// its history. The controller writes while reads fail (fail-open must not wait
// for a read), so the real override can pass through a tag between two
// confirmations that no read ever showed; the event then names the last
// CONFIRMED tag, which is what I5 requires, and the chain rule keeps the
// events consistent. A from that Xray never held stays a failure.
func heldBefore(h []ovHist, i int, tag string) bool {
	for j := 0; j < i; j++ {
		if h[j].tag == tag {
			return true
		}
	}
	return false
}

func (c *chaos) checkI5() {
	evs, _, _ := c.e.ring.Since("inst", c.evSeq)
	x := c.e.xr
	for _, ev := range evs {
		c.evSeq = ev.Seq
		if ev.Kind != state.KindSwitch && ev.Kind != state.KindFailOpen {
			continue
		}
		if c.observedEvents == nil {
			c.observedEvents = map[string][]state.Event{}
		}
		c.observedEvents[ev.Net] = append(c.observedEvents[ev.Net], ev)
		c.switchEvents++
		if ev.Kind == state.KindFailOpen {
			c.failOpenEvents++
		}
		if ev.Net != "tcp" && ev.Net != "udp" {
			continue
		}
		desc := fmt.Sprintf("%s event net=%s %q -> %q reason=%q at %s", ev.Kind, ev.Net, ev.From, ev.To, ev.Reason, ev.At.Format("15:04:05"))
		switch {
		case ev.From == "" || ev.From == "unknown":
			c.failI5("unknown", "%s: from is %q", desc, ev.From)
		case ev.From == ev.To:
			c.failI5("same", "%s: from == to", desc)
		}
		if prev, ok := c.evTo[ev.Net]; ok && prev != ev.From && validFrom(ev.From) {
			c.failI5("chain", "%s: chain broken, the previous event ended at %q", desc, prev)
		}
		c.evTo[ev.Net] = ev.To
		if c.evAt == nil {
			c.evAt = map[string]time.Time{}
		}
		prevAt := c.evAt[ev.Net]
		c.evAt[ev.Net] = ev.At
		x.mu.Lock()
		// Confirmed by a read: an event is valid only if a SUCCESSFUL read of the
		// balancer returned its To at or before the event and not before the
		// previous event of the net (equal times count: the fake clock is coarse).
		// Reads the owner discarded (an unreadable final generation check) are
		// recorded too; they only make the rule lenient, never stricter.
		confirmed := false
		for _, r := range x.reads[chaosBal+ev.Net] {
			if r.tag == ev.To && !r.at.After(ev.At) && !r.at.Before(prevAt) {
				confirmed = true
			}
		}
		h := x.hist[chaosBal+ev.Net]
		idx := -1
		for i, e := range h {
			if e.tag == ev.To && !e.at.After(ev.At) {
				idx = i // the latest such entry
			}
		}
		x.mu.Unlock()
		if !confirmed {
			c.failI5("unconfirmed", "%s: no successful read returned %q between the previous event and this one", desc, ev.To)
		}
		if idx < 0 {
			c.failI5("never", "%s: Xray never held %q at or before the event", desc, ev.To)
			continue
		}
		// A write of the value the balancer already holds (the controller writes
		// blind while reads fail) is not a transition: the real override "before"
		// B is the one before the first of consecutive writes of B.
		for idx > 0 && h[idx-1].tag == ev.To {
			idx--
		}
		if b := realBefore(h, idx); b != ev.From && validFrom(ev.From) && !heldBefore(h, idx, ev.From) {
			c.failI5("before", "%s: the real override before %q was %q", desc, ev.To, b)
		}
	}
	// Syslog lines: the same shape, chain and reality rules. The chain and
	// "before" rules apply to a well-formed from only, so the sub-kinds are
	// independent of the "unknown" one.
	lines := c.e.log.all()
	for ; c.logSeen < len(lines); c.logSeen++ {
		m := switchLine.FindStringSubmatch(lines[c.logSeen])
		if m == nil || (m[1] != "tcp" && m[1] != "udp") {
			continue
		}
		net, from, to := m[1], m[2], m[3]
		desc := fmt.Sprintf("syslog %q", lines[c.logSeen])
		if from == "unknown" || from == "" || from == to {
			c.failI5("lineunknown", "%s: from is %q", desc, from)
		}
		if prev, ok := c.lineTo[net]; ok && prev != from && validFrom(from) {
			c.failI5("linechain", "%s: chain broken, the previous line ended at %q", desc, prev)
		}
		c.lineTo[net] = to
		x.mu.Lock()
		held := false
		for _, e := range x.hist[chaosBal+net] {
			if e.tag == to {
				held = true
			}
		}
		x.mu.Unlock()
		if !held {
			c.failI5("linenever", "%s: Xray never held %q", desc, to)
		}
	}
}

func (c *chaos) checkI6() {
	x := c.e.xr
	x.mu.Lock()
	defer x.mu.Unlock()
	for ; c.ovSeen < len(x.ovs); c.ovSeen++ {
		o := x.ovs[c.ovSeen]
		switch {
		case !o.listed:
			c.fail("I6", "Override %s=%s at %s in generation %d before any successful ListOutbounds", o.bal, o.tag, o.at.Format("15:04:05"), o.gen)
		case !o.known:
			c.fail("I6", "Override %s=%s at %s: tag is not in the outbound list", o.bal, o.tag, o.at.Format("15:04:05"))
		}
	}
}

func (c *chaos) checkI7(snap *state.Snapshot) {
	ts := c.e.ts
	ts.mu.Lock()
	n := ts.connSamples
	ts.mu.Unlock()
	if snap.Tailscale.ControlHealth == "ok" && n == 0 {
		c.fail("I7", "control_health=ok but tailscaled never reported control connected in this run")
	}
}

func (c *chaos) checkI8() {
	x := c.e.xr
	x.mu.Lock()
	defer x.mu.Unlock()
	owner := c.e.owner
	for _, o := range x.ovs {
		if o.gid == owner {
			c.fail("I8", "Override %s=%s ran on the owner goroutine", o.bal, o.tag)
			break
		}
	}
	for _, g := range x.infoGids {
		if g == owner {
			c.fail("I8", "BalancerInfo ran on the owner goroutine")
			break
		}
	}
	if m := x.maxInflight.Load(); m > 1 {
		c.fail("I8", "%d balancer RPCs overlapped", m)
	}
}

// ---- run ---------------------------------------------------------------------

var (
	chaosCacheMu sync.Mutex
	chaosCache   = map[string]*chaosResult{}
)

// chaosRunSeed runs one seed (cached per seed and step count) and returns the
// first failure of every invariant.
func chaosRunSeed(t *testing.T, seed int64, steps int) *chaosResult {
	key := fmt.Sprintf("%d/%d/%v/%v", seed, steps, chaosWithWG, chaosWithSpeed)
	chaosCacheMu.Lock()
	r := chaosCache[key]
	chaosCacheMu.Unlock()
	if r != nil {
		return r
	}
	r = chaosExecute(t, seed, steps, nil, "")
	chaosCacheMu.Lock()
	chaosCache[key] = r
	chaosCacheMu.Unlock()
	return r
}

// chaosExecute runs one seed. Every step draws from its own generator
// (seed, step), so a step behaves the same whether or not other steps run:
// skip removes steps (the minimiser's lever). stopOn ends the run at the first
// failure of that invariant id.
func chaosExecute(t *testing.T, seed int64, steps int, skip map[int]bool, stopOn string) *chaosResult {
	t.Helper()
	c := &chaos{
		paths: chaosPaths, tags: chaosTags,
		t: t, rng: rand.New(rand.NewSource(seed)), seed: seed,
		res:     &chaosResult{seed: seed, fails: map[string]*chaosFail{}},
		hostGen: 1, evTo: map[string]string{}, evAt: map[string]time.Time{}, lineTo: map[string]string{}, readFailSteps: map[string]int{},
	}
	startFaulty := c.rng.Intn(4) == 0 // some seeds boot with the tailscaled LocalAPI down
	o := opts{
		dial: func(context.Context, string) error {
			if c.dialDown.Load() {
				return errors.New("probe inbound refused")
			}
			return nil
		},
		pre: func(e *env) {
			if startFaulty {
				e.ts.setErr(errors.New("localapi down"))
			}
		},
	}
	actions := chaosActions()
	if chaosWithWG {
		c.startWG(o)
		actions = append(actions, chaosWGActions()...)
	} else if chaosWithSpeed {
		c.startSpeed(o)
		actions = append(actions, chaosSpeedActions()...)
	} else {
		c.e = startEnv(t, o)
	}
	e := c.e
	if startFaulty {
		c.addFault(&fault{name: "F7 LocalAPI error (boot)", ttl: 1 + c.pick(5), heal: func() { e.ts.setErr(nil) }})
		c.logf("boot with the tailscaled LocalAPI down")
	}
	total := 0
	for _, a := range actions {
		total += a.w
	}
	// Step -1 .. checks of the freshly started loop.
	c.step = 0
	c.checkAll(e.status())
	for c.step = 1; c.step <= steps; c.step++ {
		if skip[c.step] {
			continue
		}
		if stopOn != "" && c.res.fails[stopOn] != nil {
			break
		}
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
		e.settle()
		failing := map[string]bool{}
		c.noteReadFail(failing)
		d := c.chooseAdvance()
		c.logf("advance %v (active: %s)", d, c.enabledFaultNames())
		c.advance(d)
		c.noteReadFail(failing)
		for n := range failing {
			c.readFailSteps[n]++
		}
		c.checkAll(e.status())
	}
	if stopOn != "" && stopOn != "L1" && stopOn != "W6" {
		e.cancel()
		<-e.done
		e.xr.mu.Lock()
		e.xr.violation = nil
		e.xr.mu.Unlock()
		return c.res
	}
	// Liveness: heal everything, every path passes, 120 s in reconcile-sized steps.
	c.step = steps + 1
	for len(c.faults) > 0 {
		c.healFault(len(c.faults) - 1)
	}
	e.xr.mu.Lock()
	e.xr.failOv, e.xr.applyErrNext, e.xr.failList = 0, 0, 0
	e.xr.failTags, e.xr.applyErr, e.xr.infoErr = nil, nil, nil
	for k := range e.xr.routes {
		delete(e.xr.routes, k)
	}
	e.xr.mu.Unlock()
	c.genErr = nil
	c.setHostGen()
	c.dialDown.Store(false)
	e.ts.setErr(nil)
	e.ts.setCtlErr(nil)
	e.ts.setCtlDown(false)
	e.utri.setFailAcq(nil)
	e.utri.setState("")
	c.applyPaths()
	c.healWG()
	healed := e.clk.Now()
	var w6 time.Duration
	if c.wg != nil {
		w6 = c.w6Bound(e.status())
	}
	c.logf("final heal; 120 s of recovery")
	// L1 (exact): from three reconcile periods (15 s) after the heal and at EVERY
	// later reconcile boundary up to 60 s, the real override of each net equals the
	// snapshot's Selected (when set) and Actual equals the real override. Selected
	// is the controller's want for tcp and udp (commit() sets both together with
	// the want), which is why a black-box check may use it. The planner may still
	// move the selection during recovery; each check compares against the
	// selection at that instant, after the loop settled. L2: with every path
	// passing, the real TCP override is not direct by 60 s.
	probeCursor := c.evSeq
	firstPass := time.Time{}
	for i := 1; i <= 24; i++ {
		c.advance(chaosReconcile)
		snap := e.status()
		evs, _, _ := e.ring.Since("inst", probeCursor)
		for _, ev := range evs {
			probeCursor = ev.Seq
			if firstPass.IsZero() && ev.Kind == state.KindProbe && ev.Net == "tcp" && ev.Class == "ok" {
				firstPass = ev.At
			}
		}
		c.checkAll(snap)
		if !firstPass.IsZero() && c.realTCP() == "direct" {
			c.fail("L2", "TCP still direct after first passing TCP probe at %s", firstPass)
		}
		if i >= 3 && i <= 12 {
			if m := c.l1Mismatch(snap); m != "" {
				c.fail("L1", "not converged %d s after the heal: %s", i*int(chaosReconcile/time.Second), m)
			}
		}
		if i == 12 && c.realTCP() == "direct" {
			c.fail("L2", "real TCP override still direct 60 s after every path passes")
		}
	}
	c.checkL1(e.status())
	c.checkW6(healed, w6)
	c.checkE1()
	// Exercise one sustained refusal episode and its rearming in the fault run.
	cursor := c.evSeq
	for episode := 1; episode <= 2; episode++ {
		e.host.SetXrayGen("", errors.New("generation unavailable"))
		e.advance(30 * time.Second)
		evs, _, _ := e.ring.Since("inst", cursor)
		count := 0
		for _, ev := range evs {
			cursor = ev.Seq
			if ev.Kind == state.KindError && strings.Contains(ev.Detail, "xray generation unreadable; facts discarded, writes deferred") {
				count++
			}
		}
		if count != 1 {
			c.fail("L3", "generation unreadable episode %d produced %d refusal events", episode, count)
		}
		c.setHostGen()
		e.advance(10 * time.Second)
		evs, _, _ = e.ring.Since("inst", cursor)
		for _, ev := range evs {
			cursor = ev.Seq
		}
	}
	// The harness reported the violations itself; do not fail the env cleanup
	// for an invariant that is known red.
	e.xr.mu.Lock()
	e.xr.violation = nil
	e.xr.mu.Unlock()
	return c.res
}

// checkL1: with every fault healed and 120 s elapsed, the real override of each
// managed balancer equals the reported selection and actual, and the mode is vpn.
func (c *chaos) l1Mismatch(snap *state.Snapshot) string {
	for _, n := range chaosNets {
		s := snap.Selections.Net(n)
		real := c.e.xr.get(chaosBal + n)
		if s.Selected != "" && real != s.Selected {
			return fmt.Sprintf("%s: real override %q, selected %q (actual %q)", n, real, s.Selected, s.Actual)
		}
		if s.Actual != real {
			return fmt.Sprintf("%s: reported actual %q, real override %q", n, s.Actual, real)
		}
	}
	return ""
}

func (c *chaos) checkL1(snap *state.Snapshot) {
	if snap.CtlMachine != nil && snap.CtlMachine.Pending != "" {
		c.fail("L1", "ctl step toward %q still pending after recovery", snap.CtlMachine.Pending)
	}
	if m := c.l1Mismatch(snap); m != "" {
		c.fail("L1", "%s", m)
	}
	if snap.Mode != state.ModeVPN {
		c.fail("L1", "mode %q after recovery with every path passing", snap.Mode)
	}
}

// runChaos runs one seed and fails t for every enforced invariant that broke.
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
	seeds, steps, one := chaosEnv(t)
	if one != 0 {
		runChaos(t, one, steps)
		return
	}
	for s := int64(1); s <= int64(seeds); s++ {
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
			lo, hi := int64(1), int64(seeds)
			if one != 0 {
				lo, hi = one, one
			}
			for s := lo; s <= hi; s++ {
				r := chaosRunSeed(t, s, steps)
				if f := r.fails[id]; f != nil && (worst == nil || f.step < worst.step) {
					worst = f
				}
			}
			if worst == nil && one == 0 {
				for _, s := range chaosKnownRedSeeds[id] {
					r := chaosRunSeed(t, s, 150)
					if f := r.fails[id]; f != nil {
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

// The action log depends only on the seed.
func TestChaosDeterministicLog(t *testing.T) {
	chaosEnv(t)
	a := chaosExecute(t, 3, 40, nil, "")
	b := chaosExecute(t, 3, 40, nil, "")
	if len(a.log) == 0 || strings.Join(a.log, "\n") != strings.Join(b.log, "\n") {
		t.Fatalf("two runs of seed 3 logged different actions:\n%v\n---\n%v", a.log, b.log)
	}
}
