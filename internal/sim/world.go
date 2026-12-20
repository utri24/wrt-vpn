// Package sim is the fake world of the wrt-priority v2 scenario suite (plan
// task A12). It builds the real controller.Loop on a fake clock and drives it
// through fakes of everything outside the process: paths with switchable
// behaviour, a control destination, Xray (balancers, generation, API
// latency), tailscaled, host state and the utri-socks ssh launcher (behind
// the real utrisocks.Manager). The scenario tests are in *_test.go.
//
// Nothing here is used by production code.
package sim

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/hoststate"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
)

// Path tags.
const (
	Vision = "proxy-welcome"
	TsNano = "ts-nano"
	TsExit = "ts-exit"
	Utri   = "utri-ssh"
	Direct = "direct"
)

// Balancer names.
const (
	BalTCP = "priority-tcp"
	BalUDP = "priority-udp"
	BalCtl = "priority-ctl"
)

// Start is the fake time at which every world begins.
var Start = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// ConfigJSON is the lab-style configuration (ts-nano above Vision above the
// utri-ssh last resort). withTsExit puts ts-exit first.
func ConfigJSON(withTsExit bool) string {
	paths := `{"tag":"ts-nano","gate":"tailscale","udp_probe_port":19201},
    {"tag":"proxy-welcome","backoff":true,"udp_probe_port":19200},
    {"tag":"utri-ssh","gate":"utri-socks:127.0.0.1:1088"}`
	if withTsExit {
		paths = `{"tag":"ts-exit","gate":"tailscale","udp_probe_port":19202},` + paths
	}
	return `{
  "tailnet_peer": "100.64.0.1",
  "paths": [` + paths + `],
  "last_resort": ["utri-ssh"],
  "fail_open": "direct",
  "ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"],
  "targets": [{"url": "https://meduza.io/", "max_end": 400000},
              {"url": "https://novayagazeta.eu/main_snippet_europe_v4.png", "max_end": 276000}],
  "control_destination": "https://control.example.net/",
  "utri": {"host": "203.0.113.10", "user": "lab1-socks", "port": 8080, "key": "/k", "known_hosts": "/kh"}
}`
}

// Latencies are the injectable fake-time costs of one call each.
type Latencies struct {
	API       time.Duration // every Xray API call (Override included)
	TSStatus  time.Duration // tailscaled Status and ControlHealth
	Disco     time.Duration // one disco ping
	UtriStart time.Duration // ssh start until the SOCKS listener greets
	ProbeOK   time.Duration // a passing TCP probe
	UDPOK     time.Duration // a passing UDP probe
}

// DefaultLatencies are small but non-zero.
func DefaultLatencies() Latencies {
	return Latencies{API: 0, TSStatus: 0, Disco: time.Second, UtriStart: 5 * time.Second,
		ProbeOK: 1500 * time.Millisecond, UDPOK: time.Second}
}

// Options configure New.
type Options struct {
	TsExit      bool // add the ts-exit path above ts-nano
	Shadow      bool
	WorstJitter bool // every +-10% jitter draw is the worst case (+10%)
	Seed        int64
	Lat         *Latencies
	Tune        func(*config.Config)
	// NoUtriMgr runs without the real utri-socks manager (controller default).
	NoUtriMgr bool
	// CtlLastGood is the persisted ctl last-good record at start and
	// CtlOverride the override Xray already holds for priority-ctl ("" none).
	CtlLastGood planner.LastGood
	CtlOverride string
}

// PathSim is the switchable behaviour of one path (tcp, udp and coordination).
type PathSim struct {
	TCPUp    bool          // transport works for the TCP probe
	UDPUp    bool          // transport works for the UDP probe
	TargetOK bool          // targets answer through this path
	Leak     bool          // egress leaks (loc RU, WAN address)
	Latency  time.Duration // 0: Latencies.ProbeOK
	CoordUp  bool          // tailscaled coordination works through this path
	// Silent: the local Xray answers the probe's CONNECT but the path drops
	// every byte (a TSPU silent drop): probes end on the shared budget.
	Silent bool
	// Stall: the path accepts the request and then hangs: curl never gets a
	// byte nor a timeout of its own before the budget kill (no output at all,
	// the probe ends as the unknown budget-exhausted).
	Stall bool
	// LeakFlap: probes alternate between an egress leak (target reached via
	// the WAN, identity RU) and a target timeout whose control request works
	// over the same leak.
	LeakFlap bool
}

// ProbeRec is one finished probe, as the fake prober saw it.
type ProbeRec struct {
	Net, Path  string
	Start, End time.Time
	Class      health.Class
	Reason     string
}

// OvRec is one acknowledged override.
type OvRec struct {
	At       time.Time
	Bal, Tag string
}

type tsSim struct {
	running       bool
	peerPresent   bool
	relay         bool
	idle          bool // zero LastHandshake
	idleNeedsDisc bool // an idle peer's data test fails until a disco ping
	idleSince     time.Time
	discovered    bool
	localAPIDown  bool // the socket errors although tailscaled runs
	discos        []time.Time
	// coordination signal model
	cond, reported bool
	condSince      time.Time
}

// World is the fake world plus the controller under test.
type World struct {
	T      testing.TB
	Clk    *clock.Fake
	Cfg    *config.Config
	Host   *hoststate.Fake
	Ring   *state.Ring
	Loop   *controller.Loop
	Mgr    *utrisocks.Manager
	Launch *Launcher
	Log    *lineLog

	shadow  bool
	opts    Options
	adapter controller.ProbeAdapter

	mu               sync.Mutex
	lat              Latencies
	paths            map[string]*PathSim
	targetsDown      bool
	controlDown      bool
	probeInboundDown bool
	// probeConnectDead: the probe listener accepts TCP but never answers the
	// proxy CONNECT (curl write-out http_connect 000).
	probeConnectDead bool
	// dnsDown: the router's resolver answers nothing. Probes of a local_dns
	// path fail (its freedom outbound cannot resolve the probe name) and the
	// prober's Resolve hook fails; remote-resolving paths are unaffected.
	dnsDown       bool
	routeMissing  bool // the ts-exit kernel route check reports Missing
	wanDown       bool // the router's own uplink is dead (direct-WAN check fails)
	wanChecks     int
	wanSig        string
	flaps         map[string]int
	directCoordOK bool
	wanIP         netip.Addr
	ts            tsSim
	xr            xraySim
	probes        []ProbeRec
	inflight      map[string]int
	lastSnap      *state.Snapshot

	// quiescence accounting
	active       int
	sleepers     map[int]time.Time
	nextSleeper  int
	ownerParked  int
	activity     int64
	sshReadyAt   time.Time
	utriHostDown bool // ssh starts but never reaches Utri (never ready)

	// coordination connection model: with stickyCtl the connection keeps the
	// outbound of the last xray-ts restart (G4: an override alone never moves it).
	stickyCtl  bool
	ctlConnTag string
	restarts   []time.Time
	// selfDial > 0: a sticky connection re-dials by itself (following the
	// override) this long after the override moved; staleSince is when it did.
	selfDial   time.Duration
	staleSince time.Time

	cancel context.CancelFunc
	done   chan struct{}
}

// maxSource makes every rand draw the maximum (worst-case jitter).
type maxSource struct{}

func (maxSource) Int63() int64   { return math.MaxInt64 - 1<<20 }
func (maxSource) Seed(int64)     {}
func (maxSource) Uint64() uint64 { return math.MaxUint64 - 1<<21 }
func newRand(o Options) *rand.Rand {
	if o.WorstJitter {
		return rand.New(maxSource{})
	}
	s := o.Seed
	if s == 0 {
		s = 7
	}
	return rand.New(rand.NewSource(s))
}

// New builds a world with every path healthy. Call Start to run the loop.
func New(t testing.TB, o Options) *World {
	t.Helper()
	cfg, err := config.Parse([]byte(ConfigJSON(o.TsExit)))
	if err != nil {
		t.Fatal(err)
	}
	if o.Tune != nil {
		o.Tune(cfg)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	w := &World{
		T: t, Clk: clock.NewFake(Start), Cfg: cfg, Host: hoststate.NewFake(), Log: &lineLog{},
		shadow: o.Shadow, opts: o, lat: DefaultLatencies(),
		paths: map[string]*PathSim{}, flaps: map[string]int{}, inflight: map[string]int{}, sleepers: map[int]time.Time{},
		wanIP: netip.MustParseAddr("203.0.113.7"), directCoordOK: false,
	}
	if o.Lat != nil {
		w.lat = *o.Lat
	}
	for _, p := range cfg.Paths {
		w.paths[p.Tag] = &PathSim{TCPUp: true, UDPUp: true, TargetOK: true, CoordUp: true}
	}
	w.ts = tsSim{running: true, peerPresent: true, cond: true, reported: true, condSince: Start}
	w.xr = xraySim{override: map[string]string{}, gen: 1, pid: 1000}
	if o.CtlOverride != "" {
		w.xr.override[BalCtl] = o.CtlOverride
	}
	w.Host.SetXrayGen(w.xr.genString(), nil)
	w.Host.SetProc("ssh", true) // v1 session exists (shadow passive observer)
	w.Ring = state.NewRing(w.Clk, "inst", 16384)
	w.Launch = newLauncher(w)
	w.adapter = controller.ProbeAdapter{
		// Resolve answers at once, so the LocalDNS bound timer is never needed.
		P:   (&probe.Prober{Run: curlRunner{w}, Now: w.Clk.Now, Resolve: w.resolve}).WithRand(rand.New(rand.NewSource(11))),
		Cfg: cfg, WANIP: w.wanIP,
	}

	var utri controller.UtriManager
	if !o.NoUtriMgr {
		m, err := utrisocks.New(utrisocks.Options{
			Clock: w.Clk, Launcher: w.Launch, Host: w.Host, Shadow: o.Shadow,
			SocksAddr: cfg.Utri.SocksAddr, User: cfg.Utri.User, Server: cfg.Utri.Host, Port: cfg.Utri.Port,
			Key: cfg.Utri.Key, KnownHosts: cfg.Utri.KnownHosts, SSHPath: "/usr/bin/ssh",
			ReadyTimeout: cfg.Utri.ReadyTimeout.D(), StopAfter: cfg.Utri.StopAfter.D(), DrainMax: cfg.Utri.DrainMax.D(),
			StateDir: t.TempDir(), ProcRoot: t.TempDir(), ReadyCheck: w.readyCheck,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		w.Mgr = m
		utri = &controller.SessionUtri{M: m}
		t.Cleanup(func() { m.Close(); w.Launch.killAll() })
	}

	d := controller.Deps{
		Clock: w.Clk, Prober: w, XrayR: xrayReader{w}, TS: tsFake{w}, Host: w.Host,
		Ring: w.Ring, Log: w.Log, Rand: newRand(o), Utri: utri,
		ProbeDial: w.probeDial, Restarter: restarterSim{w}, Route: routeSim{w}, WANCheck: w.wanCheck,
		WANSig:      w.wanSigFn,
		CtlLastGood: o.CtlLastGood,
	}
	// Shadow is constructed with a writer too: the controller must drop it.
	d.XrayW = xrayWriter{w}
	w.Loop = controller.New(d, cfg, controller.Mode{Shadow: o.Shadow})
	return w
}

// Start runs the owner loop and lets the controller settle its first read.
func (w *World) Start() {
	w.T.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		_ = w.Loop.Run(ctx)
	}()
	w.T.Cleanup(func() { cancel(); <-w.done })
	w.Settle()
}

func (w *World) busy() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active > 0 {
		return true
	}
	now := w.Clk.Now()
	for _, dl := range w.sleepers {
		if !dl.After(now) { // woken, not yet resumed
			return true
		}
	}
	return false
}

func (w *World) begin() {
	w.mu.Lock()
	w.active++
	w.activity++
	w.mu.Unlock()
}

func (w *World) end() {
	w.mu.Lock()
	w.active--
	w.mu.Unlock()
}

// sleep parks the calling fake call for d of fake time (or until ctx ends).
func (w *World) sleep(ctx context.Context, d time.Duration, owner bool) {
	if d <= 0 {
		return
	}
	// Timer first, registration second: the registered deadline is then never
	// earlier than the timer's, so an "overdue" sleeper always has a fired (or
	// firing) timer and Settle cannot wait for one that needs more fake time.
	t := w.Clk.NewTimer(d)
	w.mu.Lock()
	id := w.nextSleeper
	w.nextSleeper++
	w.sleepers[id] = w.Clk.Now().Add(d)
	w.active--
	if owner {
		w.ownerParked++
	}
	w.mu.Unlock()
	select {
	case <-t.C():
	case <-ctx.Done():
	}
	t.Stop()
	w.mu.Lock()
	delete(w.sleepers, id)
	w.active++
	if owner {
		w.ownerParked--
	}
	w.mu.Unlock()
}

// Settle fires due timers and waits, without sleeping in real time, until the
// owner and every fake call are idle: no active call, no woken sleeper and
// three consecutive status round trips with an unchanged fingerprint.
func (w *World) Settle() {
	w.T.Helper()
	deadline := time.Now().Add(20 * time.Second)
	clean, last := 0, ""
	for clean < 4 {
		for i := 0; i < 50; i++ {
			runtime.Gosched()
		}
		w.Clk.Advance(0)
		fp := ""
		if w.busy() {
			clean = 0
		} else {
			fp = w.fingerprint()
			if fp == last {
				clean++
			} else {
				clean, last = 0, fp
			}
		}
		// The goroutine dump stops the world and is the costly check: take it only
		// once the cheap ones agree, and start over if it finds work in flight.
		if clean >= 4 {
			if clock.OtherGoroutinesRunnable() || w.relayChanged() {
				clean = 0
			} else {
				// Every other goroutine is parked, so nothing changes unless
				// this drain delivers a timer (one armed at zero delay after
				// the last Advance(0)). If it does, its receiver has work to
				// do and may arm further timers: start over. The count of
				// fired timers decides, not a second dump, which the receiver
				// could beat by parking again.
				fired := w.Clk.Fires()
				w.Clk.Advance(0)
				if w.Clk.Fires() != fired || w.busy() {
					clean = 0
				}
			}
		}
		if time.Now().After(deadline) {
			w.mu.Lock()
			sl := fmt.Sprint(w.sleepers)
			active := w.active
			w.mu.Unlock()
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			w.T.Logf("%s", buf)
			w.T.Fatalf("settle timed out at %v (active=%d sleepers=%s now=%v fp=%s)", w.Clk.Now().Sub(Start), active, sl, w.Clk.Now(), fp)
		}
	}
}

// An exit watcher can be inside pidfile I/O when the goroutine dump
// reports quiescence. Status takes the same mutex as the watcher, so it
// cannot observe the half-updated state. A closed fake process may also be
// waiting for its watcher to acquire that mutex; wait for its PID to clear.
func (w *World) relayChanged() bool {
	if w.Mgr == nil || w.shadow { // shadow never launches a process or an exit watcher
		return false
	}
	st := (&controller.SessionUtri{M: w.Mgr}).Status()
	if st.PID != 0 && w.Launch.exited(st.PID) {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ownerParked == 0 && w.lastSnap != nil && (w.lastSnap.Utri.PID != st.PID || w.lastSnap.Utri.State != st.State)
}

func (w *World) fingerprint() string {
	s := w.roundTrip()
	w.mu.Lock()
	act := w.activity
	if s != nil {
		w.lastSnap = s
	}
	w.mu.Unlock()
	if s == nil {
		return fmt.Sprintf("parked/%d", act) // the owner is inside a slow fake call
	}
	return fmt.Sprintf("%d|%d|%d|%d|%d|%s|%s|%s|%s|%d", act, s.Counters.Probes, s.Counters.DiscardedStale, s.Counters.Switches,
		s.Counters.ProbeErrors, s.Selections.TCP.Selected, s.Selections.UDP.Selected, s.Selections.Ctl.Selected, s.Utri.State, s.Utri.Leases)
}

// roundTrip asks the owner for a snapshot. It returns nil when the owner is
// parked inside a slow fake API call (no longer happens: every Xray call runs
// in the controller's sync job, off the owner).
func (w *World) roundTrip() *state.Snapshot {
	ch := w.Loop.Submit(controller.Request{Op: controller.OpStatus})
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case r := <-ch:
			return r.Data.(*state.Snapshot)
		default:
		}
		w.mu.Lock()
		parked := w.ownerParked
		w.mu.Unlock()
		if parked > 0 {
			return nil
		}
		if time.Now().After(deadline) {
			w.T.Fatalf("controller did not answer a status request")
		}
		runtime.Gosched()
	}
}

// Snap returns a current snapshot (the last settled one while the owner is
// parked inside a slow fake API call).
func (w *World) Snap() *state.Snapshot {
	w.T.Helper()
	if s := w.roundTrip(); s != nil {
		return s
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastSnap
}

// Request submits an operator request and waits for the answer.
func (w *World) Request(op string, args map[string]string) controller.Response {
	w.T.Helper()
	ch := w.Loop.Submit(controller.Request{Op: op, Args: args})
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case r := <-ch:
			return r
		default:
			runtime.Gosched()
			w.Clk.Advance(0)
			if time.Now().After(deadline) {
				w.T.Fatalf("request %s timed out", op)
			}
		}
	}
}

// ---- time ------------------------------------------------------------------

// Now is the fake time.
func (w *World) Now() time.Time { return w.Clk.Now() }

// Elapsed is the fake time since the world began.
func (w *World) Elapsed() time.Duration { return w.Clk.Now().Sub(Start) }

// Advance moves fake time by d in steps of one second (timers re-armed during
// a fire need another Advance), settling after each step.
func (w *World) Advance(d time.Duration) { w.AdvanceStep(d, time.Second) }

// AdvanceStep is Advance with a custom step (coarse steps for idle hours).
func (w *World) AdvanceStep(d, step time.Duration) {
	w.T.Helper()
	for d > 0 {
		s := step
		if d < s {
			s = d
		}
		w.Clk.Advance(s)
		w.Settle()
		d -= s
	}
}

// Until advances in one-second steps until cond holds, for at most max. It
// returns the fake time spent and whether cond held.
func (w *World) Until(max time.Duration, cond func() bool) (time.Duration, bool) {
	w.T.Helper()
	var el time.Duration
	for {
		if cond() {
			return el, true
		}
		if el >= max {
			return el, false
		}
		w.Advance(time.Second)
		el += time.Second
	}
}

// ---- observation -----------------------------------------------------------

// Sel is the selected tag of net (tcp, udp, ctl) as the controller sees it.
func (w *World) Sel(net string) string { return w.Snap().Selections.Net(net).Selected }

// Override is the override the fake Xray currently holds for a balancer.
func (w *World) Override(bal string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.xr.override[bal]
}

// Effective is the outbound a balancer routes to now: its override, else its
// principle (first configured path).
func (w *World) Effective(bal string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.effectiveLocked(bal)
}

func (w *World) effectiveLocked(bal string) string {
	if o := w.xr.override[bal]; o != "" {
		return o
	}
	if bal == BalCtl {
		return w.Cfg.CtlRotation[0]
	}
	if bal == BalUDP {
		return w.Cfg.UDPChain()[0]
	}
	return w.Cfg.Paths[0].Tag
}

// OvHistory is every acknowledged override of bal, oldest first.
func (w *World) OvHistory(bal string) []OvRec {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []OvRec
	for _, r := range w.xr.hist {
		if r.Bal == bal {
			out = append(out, r)
		}
	}
	return out
}

// OvTags is the tag sequence of OvHistory.
func (w *World) OvTags(bal string) []string {
	var out []string
	for _, r := range w.OvHistory(bal) {
		out = append(out, r.Tag)
	}
	return out
}

// OverrideCalls counts every Override call that reached the fake Xray.
func (w *World) OverrideCalls() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.xr.overrideCalls
}

// Probes returns a copy of the probe log.
func (w *World) Probes() []ProbeRec {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]ProbeRec(nil), w.probes...)
}

// ProbeCount counts finished probes of net/path since the world began.
func (w *World) ProbeCount(net, path string) int {
	n := 0
	for _, p := range w.Probes() {
		if p.Net == net && p.Path == path {
			n++
		}
	}
	return n
}

// ProbeInflight reports whether a probe of net/path is running now.
func (w *World) ProbeInflight(net, path string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.inflight[net+"/"+path] > 0
}

// Events returns the ring's events of a kind.
func (w *World) Events(kind string) []state.Event {
	evs, _, _ := w.Ring.Since("inst", 0)
	var out []state.Event
	for _, e := range evs {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// Discos is the time of every disco ping the fake tailscaled received.
func (w *World) Discos() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.ts.discos...)
}

// UserTCPWorks reports whether user TCP traffic would work right now: the
// outbound the TCP balancer holds carries traffic (direct does not unblock).
func (w *World) UserTCPWorks() bool { return w.userWorks(BalTCP) }

// UserUDPWorks is UserTCPWorks for UDP.
func (w *World) UserUDPWorks() bool { return w.userWorks(BalUDP) }

func (w *World) userWorks(bal string) bool {
	w.mu.Lock()
	tag := w.effectiveLocked(bal)
	w.mu.Unlock()
	if tag == Direct {
		return false
	}
	return w.pathUp(tag, bal == BalUDP)
}

// SelectedIs is a cond helper.
func (w *World) SelectedIs(net, tag string) func() bool {
	return func() bool { return w.Sel(net) == tag }
}
