package controller

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/hoststate"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

const cfgJSON = `{
  "tailnet_peer": "100.64.0.1",
  "paths": [
    {"tag": "proxy-welcome", "backoff": true,     "udp_probe_port": 19200},
    {"tag": "ts-nano",       "gate": "tailscale", "udp_probe_port": 19202},
    {"tag": "utri-ssh",      "gate": "utri-socks:127.0.0.1:1088"}
  ],
  "last_resort": ["utri-ssh"],
  "fail_open": "direct",
  "ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"],
  "targets": ["https://meduza.io/"],
  "utri": {"host": "203.0.113.10", "user": "u", "port": 8080, "key": "/k", "known_hosts": "/kh"}
}`

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func goid() int64 {
	var b [64]byte
	n := runtime.Stack(b[:], false)
	id, _ := strconv.ParseInt(strings.Fields(string(b[:n]))[1], 10, 64)
	return id
}

// ---- prober ----------------------------------------------------------------

type fakeProber struct {
	mu  sync.Mutex
	cls map[string]health.Class // default ClassOK
	// udpCls, when it has an entry for a path, overrides cls for UDP probes
	// only (chaos harness: a path can be down for one net).
	udpCls map[string]health.Class
	gate   map[string]chan struct{}
	calls  map[string]int
	// blocked counts probes parked at their gate now: expected in-flight work
	// that settleGated does not wait for. started holds, per path, a channel
	// closed when the first probe for it enters run (before it blocks).
	blocked atomic.Int64
	started map[string]chan struct{}
	// pass, when it says false for a path, turns a passing probe into a path
	// failure (the tunnel model of the wg path).
	pass func(path string) bool
}

// startSignal returns a channel that is closed once a probe for path has
// entered run. Register it BEFORE the probe can start.
func (p *fakeProber) startSignal(path string) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started == nil {
		p.started = map[string]chan struct{}{}
	}
	ch, ok := p.started[path]
	if !ok {
		ch = make(chan struct{})
		p.started[path] = ch
	}
	return ch
}

func newProber() *fakeProber {
	return &fakeProber{cls: map[string]health.Class{}, gate: map[string]chan struct{}{}, calls: map[string]int{}}
}

func (p *fakeProber) set(path string, c health.Class) { p.mu.Lock(); p.cls[path] = c; p.mu.Unlock() }
func (p *fakeProber) setNets(path string, tcp, udp health.Class) {
	p.mu.Lock()
	p.cls[path] = tcp
	if p.udpCls == nil {
		p.udpCls = map[string]health.Class{}
	}
	p.udpCls[path] = udp
	p.mu.Unlock()
}
func (p *fakeProber) count(path string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.calls[path] }

func (p *fakeProber) run(ctx context.Context, key, path string) probe.Result {
	p.mu.Lock()
	p.calls[key]++
	if ch, ok := p.started[path]; ok && key == path {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
	g := p.gate[path]
	c := p.cls[path]
	if uc, ok := p.udpCls[path]; ok && strings.HasPrefix(key, "udp:") {
		c = uc
	}
	pass := p.pass
	p.mu.Unlock()
	if pass != nil && c == health.ClassOK && !pass(path) {
		c = health.ClassPath
	}
	if g != nil {
		p.blocked.Add(1)
		select {
		case <-g:
		case <-ctx.Done():
		}
		p.blocked.Add(-1)
	}
	reason := "ok"
	if c != health.ClassOK {
		reason = "connect-timeout"
	}
	return probe.Result{Class: c, Reason: reason, Bytes: 1000, Inbound: c != health.ClassLocal}
}

func (p *fakeProber) TCP(ctx context.Context, path string) probe.Result {
	return p.run(ctx, path, path)
}
func (p *fakeProber) UDP(ctx context.Context, path string, _ int) probe.Result {
	return p.run(ctx, "udp:"+path, path)
}

// ---- xray ------------------------------------------------------------------

type ovCall struct {
	bal, tag string
	gid      int64
	gen      int       // fake Xray generation at the call
	at       time.Time // fake time of the call
	ok       bool
	listed   bool // a ListOutbounds succeeded in this generation before the call
	known    bool // the tag was in the outbound list at the call
}

// ovHist is one real override value of a balancer ("" = wiped by a restart).
type ovHist struct {
	tag string
	at  time.Time
	gen int
}

type fakeXray struct {
	mu        sync.Mutex
	override  map[string]string
	outbounds []string
	routes    map[string]string
	routeErrs map[string]error
	ovs       []ovCall
	infoGids  []int64
	scRuns    int
	failOv    int
	failTags  map[string]bool     // "balancer:tag" writes that always fail
	applyErr  map[string]bool     // "balancer:tag" writes that APPLY and then report failure (lost reply)
	afterOv   func(b, tag string) // runs after a successful write, without the lock held
	infoErr   map[string]error    // balancer -> BalancerInfo error
	clk       clock.Clock
	gen       int      // bumped by restart(), which wipes every override
	failList  int      // the next N ListOutbounds calls fail
	violation []string // state violations: udp==direct while tcp!=direct, with time and generation (ground truth)

	// Ground truth for the chaos harness (all additive; zero values keep the
	// behaviour of every existing test).
	hist         map[string][]ovHist // balancer -> real override values over time
	reads        map[string][]ovHist // balancer -> every SUCCESSFUL BalancerInfo return (tag, fake time)
	listedGen    map[int]bool        // generations with a successful ListOutbounds
	applyErrNext int                 // the next N successful writes apply, then report failure
	inflight     atomic.Int32        // balancer RPCs (BalancerInfo/Override) running now
	maxInflight  atomic.Int32        // high-water mark of inflight
	gate         chan struct{}       // non-nil: BalancerInfo blocks until it is closed
	gated        atomic.Int32        // BalancerInfo calls that reached the gate
	// stats, when set, answers QueryStats (the speed tests' counters).
	stats func() ([]xrayapi.Stat, error)
}

// waitGated waits (spinning) until a BalancerInfo call is parked at the gate.
func (x *fakeXray) waitGated() {
	for x.gated.Load() == 0 {
		runtime.Gosched()
	}
}

func (x *fakeXray) enter() {
	n := x.inflight.Add(1)
	for {
		m := x.maxInflight.Load()
		if n <= m || x.maxInflight.CompareAndSwap(m, n) {
			return
		}
	}
}
func (x *fakeXray) leave() { x.inflight.Add(-1) }

func (x *fakeXray) record(b, tag string) {
	if x.hist == nil {
		x.hist = map[string][]ovHist{}
	}
	var at time.Time
	if x.clk != nil {
		at = x.clk.Now()
	}
	x.hist[b] = append(x.hist[b], ovHist{tag: tag, at: at, gen: x.gen})
}

func newXray() *fakeXray {
	return &fakeXray{
		override:  map[string]string{},
		outbounds: []string{"proxy-welcome", "ts-nano", "utri-ssh", "direct"},
		routes:    map[string]string{},
	}
}

func (x *fakeXray) BalancerInfo(_ context.Context, b string) (xrayapi.BalancerInfo, error) {
	x.enter()
	defer x.leave()
	x.mu.Lock()
	g := x.gate
	x.mu.Unlock()
	if g != nil {
		x.gated.Add(1)
		<-g
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.infoGids = append(x.infoGids, goid())
	if err := x.infoErr[b]; err != nil {
		return xrayapi.BalancerInfo{}, err
	}
	if x.reads == nil {
		x.reads = map[string][]ovHist{}
	}
	x.reads[b] = append(x.reads[b], ovHist{tag: x.override[b], at: x.clk.Now(), gen: x.gen})
	return xrayapi.BalancerInfo{Override: x.override[b], Principle: []string{"proxy-welcome"}}, nil
}

func (x *fakeXray) TestRoute(_ context.Context, _, user string) (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	tag := strings.TrimPrefix(user, "probe-")
	if err := x.routeErrs[tag]; err != nil {
		return "", err
	}
	if r, ok := x.routes[tag]; ok {
		return r, nil
	}
	return tag, nil
}

func (x *fakeXray) SysStats(context.Context) (xrayapi.SysStats, error) {
	return xrayapi.SysStats{}, nil
}
func (x *fakeXray) QueryStats(context.Context, string) ([]xrayapi.Stat, error) {
	x.mu.Lock()
	f := x.stats
	x.mu.Unlock()
	if f != nil {
		return f()
	}
	return []xrayapi.Stat{{Name: "outbound>>>ts-nano>>>traffic>>>uplink", Value: 7}}, nil
}

func (x *fakeXray) ListOutbounds(context.Context) ([]string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.scRuns++
	if x.failList > 0 {
		x.failList--
		return nil, errors.New("list failed")
	}
	if x.listedGen == nil {
		x.listedGen = map[int]bool{}
	}
	x.listedGen[x.gen] = true
	return append([]string(nil), x.outbounds...), nil
}

func (x *fakeXray) Override(ctx context.Context, b, tag string) error {
	x.enter()
	defer x.leave()
	err := x.override1(ctx, b, tag)
	x.mu.Lock()
	hook := x.afterOv
	x.mu.Unlock()
	if err == nil && hook != nil {
		hook(b, tag)
	}
	return err
}

func (x *fakeXray) override1(_ context.Context, b, tag string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	c := ovCall{bal: b, tag: tag, gid: goid(), gen: x.gen, listed: x.listedGen[x.gen]}
	for _, o := range x.outbounds {
		if o == tag {
			c.known = true
		}
	}
	if x.clk != nil {
		c.at = x.clk.Now()
	}
	defer func() { x.ovs = append(x.ovs, c) }()
	if x.failTags[b+":"+tag] {
		return errors.New("refused")
	}
	if x.failOv > 0 {
		x.failOv--
		return errors.New("api down")
	}
	x.override[b] = tag
	x.record(b, tag)
	c.ok = true
	// The strict fail-open invariant, checked after every successful mutation:
	// UDP direct implies TCP direct in the same Xray generation.
	if x.override["priority-udp"] == "direct" && x.override["priority-tcp"] != "direct" {
		x.violation = append(x.violation, fmt.Sprintf("at %s gen %d: udp=%q tcp=%q after write %s=%s",
			c.at.Format("15:04:05"), x.gen, x.override["priority-udp"], x.override["priority-tcp"], b, tag))
	}
	if x.applyErr[b+":"+tag] {
		return errors.New("reply lost") // applied, but the caller sees a failure
	}
	if x.applyErrNext > 0 {
		x.applyErrNext--
		return errors.New("reply lost")
	}
	return nil
}

func (x *fakeXray) failTagsSet() bool { x.mu.Lock(); defer x.mu.Unlock(); return len(x.failTags) > 0 }
func (x *fakeXray) restart() {
	x.mu.Lock()
	x.gen++
	for b, t := range x.override {
		if t != "" {
			x.record(b, "")
		}
	}
	x.override = map[string]string{}
	x.mu.Unlock()
}
func (x *fakeXray) get(b string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.override[b]
}
func (x *fakeXray) nOv() int { x.mu.Lock(); defer x.mu.Unlock(); return len(x.ovs) }
func (x *fakeXray) ovTags(b string) []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	var o []string
	for _, c := range x.ovs {
		if c.bal == b {
			o = append(o, c.tag)
		}
	}
	return o
}

// ---- tailscale -------------------------------------------------------------

type fakeTS struct {
	mu      sync.Mutex
	clk     clock.Clock
	err     error
	calls   int
	discos  int
	ctlDown bool
	relayed bool  // the hub peer is relayed
	ctlErr  error // ControlHealth only (e.g. tsapi.ErrNoVerdict)
	// ControlHealthNow (the escalation's fresh check): an error, or a fixed
	// connected value when nowSet, else the same reading as ControlHealth.
	nowErr   error
	nowSet   bool
	nowConn  bool
	nowCalls int
	// connSamples counts control-health answers that reported connected
	// (ground truth for the chaos harness).
	connSamples int
}

func (f *fakeTS) Status(context.Context) (tsapi.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return tsapi.Status{}, f.err
	}
	p := &tsapi.PeerStatus{
		TailscaleIPs: []string{"100.64.0.1"}, InNetworkMap: true, CurAddr: "1.2.3.4:5", LastHandshake: f.clk.Now(),
	}
	if f.relayed {
		p.CurAddr, p.Relay = "", "relay"
	}
	return tsapi.Status{BackendState: "Running", Peers: map[string]*tsapi.PeerStatus{"k": p}}, nil
}

func (f *fakeTS) DiscoPing(context.Context, string) error {
	f.mu.Lock()
	f.discos++
	f.mu.Unlock()
	return nil
}

func (f *fakeTS) ControlHealth(context.Context) (tsapi.ControlHealth, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return tsapi.ControlHealth{}, f.err
	}
	if f.ctlErr != nil {
		return tsapi.ControlHealth{}, f.ctlErr
	}
	if !f.ctlDown {
		f.connSamples++
	}
	return tsapi.ControlHealth{Connected: !f.ctlDown}, nil
}

func (f *fakeTS) ControlHealthNow(ctx context.Context) (tsapi.ControlHealth, error) {
	f.mu.Lock()
	f.nowCalls++
	err, set, conn := f.nowErr, f.nowSet, f.nowConn
	f.mu.Unlock()
	switch {
	case err != nil:
		return tsapi.ControlHealth{}, err
	case set:
		if conn {
			f.mu.Lock()
			f.connSamples++
			f.mu.Unlock()
		}
		return tsapi.ControlHealth{Connected: conn}, nil
	}
	return f.ControlHealth(ctx)
}

func (f *fakeTS) setNow(err error, set, conn bool) {
	f.mu.Lock()
	f.nowErr, f.nowSet, f.nowConn = err, set, conn
	f.mu.Unlock()
}

func (f *fakeTS) nNow() int { f.mu.Lock(); defer f.mu.Unlock(); return f.nowCalls }

func (f *fakeTS) setCtlErr(e error) { f.mu.Lock(); f.ctlErr = e; f.mu.Unlock() }

func (f *fakeTS) setCtlDown(v bool) { f.mu.Lock(); f.ctlDown = v; f.mu.Unlock() }

func (f *fakeTS) setErr(e error) { f.mu.Lock(); f.err = e; f.mu.Unlock() }
func (f *fakeTS) nCalls() int    { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

// ---- misc ------------------------------------------------------------------

type fakeLog struct {
	mu    sync.Mutex
	lines []string
}

func (f *fakeLog) WriteLine(tag, msg string) error {
	f.mu.Lock()
	f.lines = append(f.lines, tag+": "+msg)
	f.mu.Unlock()
	return nil
}
func (f *fakeLog) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

type fakeUtri struct {
	mu   sync.Mutex
	st   string // session state; "" is ready
	acqs []string
	rels []string
	recs [][2]string
	// Chaos bookkeeping: the set of leases the manager holds now (Acquire
	// adds, Release removes, Reconcile rebuilds the selection leases), and an
	// error every acquisition reports while failAcq is set.
	leases  map[string]bool
	failAcq error
}

func (u *fakeUtri) Reconcile(tcp, ctl string) {
	u.mu.Lock()
	u.recs = append(u.recs, [2]string{tcp, ctl})
	if u.leases == nil {
		u.leases = map[string]bool{}
	}
	if tcp == "utri-ssh" {
		u.leases[string(planner.ConsumerTCP)+":"+planner.LeaseTCPSel] = true
	}
	if ctl == "utri-ssh" {
		u.leases[string(planner.ConsumerCtl)+":"+planner.LeaseCtl] = true
	}
	u.mu.Unlock()
}

func (u *fakeUtri) Acquire(c planner.Consumer, id string) <-chan error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.acqs = append(u.acqs, string(c)+":"+id)
	if u.leases == nil {
		u.leases = map[string]bool{}
	}
	u.leases[string(c)+":"+id] = true
	if u.failAcq != nil {
		ch := make(chan error, 1)
		ch <- u.failAcq
		return ch
	}
	return nil
}
func (u *fakeUtri) Release(c planner.Consumer, id string) {
	u.mu.Lock()
	u.rels = append(u.rels, string(c)+":"+id)
	delete(u.leases, string(c)+":"+id)
	u.mu.Unlock()
}

// leaseCount is the number of leases outstanding now.
func (u *fakeUtri) leaseCount() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.leases) }

func (u *fakeUtri) setFailAcq(err error) { u.mu.Lock(); u.failAcq = err; u.mu.Unlock() }
func (u *fakeUtri) Status() UtriStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.st == "" {
		return UtriStatus{State: "ready"}
	}
	return UtriStatus{State: u.st}
}

func (u *fakeUtri) setState(s string) { u.mu.Lock(); u.st = s; u.mu.Unlock() }

// fakeRestarter records xray-ts restarts with the fake time they started and
// completed. delay advances the fake clock inside Restart (a slow init
// script); fail makes the next calls fail.
type fakeRestarter struct {
	mu     sync.Mutex
	clk    *clock.Fake
	at     []time.Time // start times
	done   []time.Time
	svcs   []string
	delay  time.Duration
	failN  int
	failed []bool
	during func() // runs inside Restart, between its start and completion (clock already advanced by delay/2)
}

func (r *fakeRestarter) Restart(_ context.Context, svc string) error {
	r.mu.Lock()
	r.at, r.svcs = append(r.at, r.clk.Now()), append(r.svcs, svc)
	delay := r.delay
	fail := r.failN != 0
	if r.failN > 0 {
		r.failN--
	}
	r.mu.Unlock()
	if delay > 0 {
		r.clk.Advance(delay / 2)
	}
	if r.during != nil {
		r.during()
	}
	if delay > 0 {
		r.clk.Advance(delay - delay/2)
	}
	r.mu.Lock()
	r.done, r.failed = append(r.done, r.clk.Now()), append(r.failed, fail)
	r.mu.Unlock()
	if fail {
		return errors.New("init script failed")
	}
	return nil
}
func (r *fakeRestarter) times() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}
func (r *fakeRestarter) completions() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.done...)
}

// gateUtri is a fakeUtri whose ctl acquisition waits for the test.
type gateUtri struct {
	fakeUtri
	gate    chan error // non-nil: ctl acquisitions return it
	waiting atomic.Int64
}

func (u *gateUtri) Acquire(c planner.Consumer, id string) <-chan error {
	u.fakeUtri.Acquire(c, id)
	if c == planner.ConsumerCtl {
		u.waiting.Add(1)
		return u.gate
	}
	return nil
}

// open answers the parked ctl acquisition. The owner's worker for it then
// posts its result; settleExcept(parked) waits for that, because a released
// acquisition no longer counts as expected work.
func (u *gateUtri) open(err error) {
	u.gate <- err
	u.waiting.Add(-1)
}

// parked is the number of ctl acquisitions still waiting at the gate: each
// holds one running worker in the controller (the expected, harmless work).
func (u *gateUtri) parked() int64 { return u.waiting.Load() }

// ---- environment -----------------------------------------------------------

type opts struct {
	shadow bool
	pub    *state.Publisher
	cfg    func(*config.Config)
	dial   func(context.Context, string) error
	pre    func(*env)
	deps   func(*env, *Deps)
}

type env struct {
	t      *testing.T
	clk    *clock.Fake
	l      *Loop
	pr     *fakeProber
	xr     *fakeXray
	ts     *fakeTS
	host   *hoststate.Fake
	ring   *state.Ring
	log    *fakeLog
	utri   *fakeUtri
	cancel context.CancelFunc
	done   chan struct{}
	owner  int64
}

func testCfg(t testing.TB) *config.Config {
	c, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newLoop builds a Loop on fakes without running it.
func newLoop(t *testing.T, o opts) *env {
	t.Helper()
	cfg := testCfg(t)
	if o.cfg != nil {
		o.cfg(cfg)
	}
	e := &env{t: t, clk: clock.NewFake(t0), pr: newProber(), xr: newXray(), host: hoststate.NewFake(), log: &fakeLog{}, utri: &fakeUtri{}}
	e.ts = &fakeTS{clk: e.clk}
	e.xr.clk = e.clk
	e.ring = state.NewRing(e.clk, "inst", 512)
	d := Deps{
		Clock: e.clk, Prober: e.pr, XrayR: e.xr, XrayW: e.xr, TS: e.ts, Host: e.host,
		Pub: o.pub, Ring: e.ring, Log: e.log, Rand: rand.New(rand.NewSource(7)), Utri: e.utri,
		ProbeDial: o.dial,
	}
	if d.ProbeDial == nil {
		d.ProbeDial = func(context.Context, string) error { return nil }
	}
	if o.deps != nil {
		o.deps(e, &d)
	}
	e.l = New(d, cfg, Mode{Shadow: o.shadow})
	// Every scenario that uses the fake Xray asserts the fail-open invariant.
	t.Cleanup(func() {
		e.xr.mu.Lock()
		defer e.xr.mu.Unlock()
		if v := e.xr.violation; len(v) != 0 {
			t.Errorf("UDP/TCP fail-open invariant violated: %v", v)
		}
	})
	return e
}

// newLoopWithUtri is newLoop with an injected utri manager and ring (the
// clock is the ring's; callers pass a ring built on a clock they share).
func newLoopWithUtri(t *testing.T, o opts, u UtriManager, ring *state.Ring) *env {
	t.Helper()
	e := newLoop(t, o)
	e.l.d.Utri, e.l.d.Ring = u, ring
	e.ring = ring
	return e
}

// startEnv starts the owner goroutine and waits until it is idle.
func startEnv(t *testing.T, o opts) *env {
	t.Helper()
	e := newLoop(t, o)
	if o.pre != nil {
		o.pre(e)
	}
	startLoop(t, e)
	return e
}

func startLoop(t *testing.T, e *env) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.done = make(chan struct{})
	ready := make(chan struct{})
	go func() {
		defer close(e.done)
		e.owner = goid()
		close(ready)
		_ = e.l.Run(ctx)
	}()
	<-ready
	t.Cleanup(func() { cancel(); <-e.done })
	e.settle()
}

// settle fires due timers and waits (spinning, never sleeping) until the
// owner has handled every queued event and no worker is running.
//
// The rule has no spin count and no timeout other than the 10 s hang
// deadline. The loop is settled when all of these hold at once:
//   - the loop counters are idle (pending == 0, running == expected);
//   - nextDue is after now, and a final Advance(0) drains nothing new;
//   - no other goroutine is runnable or running (clock.OtherGoroutinesRunnable).
//
// The last condition is what makes the counters trustworthy: a fired timer
// whose handler the owner has not run yet is in no counter, and a loaded host
// can leave the owner unscheduled for arbitrarily long. A woken goroutine is
// runnable from the wake, so "none runnable" means everything is parked.
//
// Race it must absorb: Scheduler.Arm reads Now(), then Reset(d) computes the
// fake deadline from Now() again. If the test goroutine advanced the clock in
// between, the timer is armed late (deadline = at + skew) while nextDue <= now
// and nothing is queued; Advance(0) never fires it. A real clock only runs
// late by the skew, so production is unaffected. Only when the counters are
// idle, nextDue <= now AND every other goroutine is parked (so the owner sits
// in its select and nothing will fire the timer) is the clock nudged forward
// exactly to the stale timer's deadline (the skew, not a guess), which fires
// it. That is a consequence of the state, not of how
// long the host took. A genuine hang still hits the deadline.
//
// Order matters: nextDue and the counters are read after the dump that found
// every other goroutine parked, never before it. Read earlier, they could
// describe a timer the owner has handled since, and the nudge would then jump
// to the next healthy deadline and run controller work the test did not ask for.
func (e *env) settle() { e.settleExcept(nil) }

// settleGated is settle for a test that keeps probes parked at a gate: they
// count as expected in-flight work (fakeProber.blocked), everything else must
// be idle.
func (e *env) settleGated() { e.settleExcept(e.pr.blocked.Load) }

func (e *env) settleExcept(expected func() int64) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	l := e.l
	idleNow := func() bool {
		want := int64(0)
		if expected != nil {
			want = expected()
		}
		return l.pending.Load() == 0 && l.running.Load() == want
	}
	for {
		if time.Now().After(deadline) {
			e.t.Logf("timers pending=%d now=%v", e.clk.Pending(), e.clk.Now())
			e.t.Fatalf("settle timed out: pending=%d running=%d nextDue-now=%v", l.pending.Load(), l.running.Load(), time.Unix(0, l.nextDue.Load()).Sub(e.clk.Now()))
		}
		e.clk.Advance(0)
		runtime.Gosched()
		// The goroutine dump stops the world: take it only once the counters
		// look idle. Every state read that decides anything comes AFTER a
		// dump that found nothing runnable: from then on every other
		// goroutine is parked and only this one can wake them, so the state
		// cannot change between the reads below.
		if idleNow() {
			if clock.OtherGoroutinesRunnable() {
				e.yield() // pacing only: the dump is costly, do not spam it
				continue
			}
			fired := e.clk.Fires()
			e.clk.Advance(0) // a zero-delay timer armed since the last drain
			switch {
			case e.clk.Fires() != fired:
				// delivered a due timer: its receiver is runnable now
			case !idleNow():
				e.yield() // parked work the test did not declare: wait for the deadline
			case l.nextDue.Load() > e.clk.Now().UnixNano():
				return
			default:
				// Stale timer: the owner is parked in its select, nextDue is
				// not after now and nothing is due on the clock, so nothing
				// will fire it. Advance exactly to its deadline.
				if dl, ok := e.clk.NextDeadline(); ok {
					e.clk.Advance(dl.Sub(e.clk.Now()))
				}
			}
		}
	}
}

// yield lets other goroutines run before the next check. It only paces the
// settle loop; no decision depends on how often it was called.
func (e *env) yield() {
	for i := 0; i < 20; i++ {
		runtime.Gosched()
	}
}

// advance moves fake time in 1 s steps (timers re-armed during a fire need
// another Advance) and settles after each step.
func (e *env) advance(d time.Duration) {
	e.t.Helper()
	for d > 0 {
		s := time.Second
		if d < s {
			s = d
		}
		e.clk.Advance(s)
		e.settle()
		d -= s
	}
}

func (e *env) status() *state.Snapshot {
	e.t.Helper()
	ch := e.l.Submit(Request{Op: OpStatus})
	for {
		select {
		case r := <-ch:
			return r.Data.(*state.Snapshot)
		default:
			runtime.Gosched()
		}
	}
}

func (e *env) req(op string, args map[string]string) Response {
	e.t.Helper()
	ch := e.l.Submit(Request{Op: op, Args: args})
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case r := <-ch:
			return r
		default:
			runtime.Gosched()
			e.clk.Advance(0)
			if time.Now().After(deadline) {
				e.t.Fatalf("request %s timed out", op)
			}
		}
	}
}

func (e *env) sel(net string) string {
	s := e.status()
	return s.Selections.Net(net).Selected
}

func (e *env) pathState(net, tag string) string {
	for _, p := range e.status().Paths[net] {
		if p.Tag == tag {
			return p.State
		}
	}
	return ""
}

func (e *env) events(kind string) []state.Event {
	evs, _, _ := e.ring.Since("inst", 0)
	var out []state.Event
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// advanceUntilStarted advances fake time one second at a time, settling after
// each step with gated probes counted as expected work, until a probe for path
// has entered run (started comes from fakeProber.startSignal). It never yields
// in hope: settleGated waits for the owner and the workers to go idle. The
// real-time timer is a guard that only fails the test (never a sleep that
// decides anything); the bound on fake seconds is the real limit.
func (e *env) advanceUntilStarted(started <-chan struct{}, path string, maxSeconds int) {
	e.t.Helper()
	guard := time.NewTimer(10 * time.Second)
	defer guard.Stop()
	for i := 0; ; i++ {
		select {
		case <-started:
			return
		case <-guard.C:
			e.t.Fatalf("guard: probe for %s never started", path)
		default:
		}
		if i >= maxSeconds {
			e.t.Fatalf("probe for %s never started in %d s of fake time", path, maxSeconds)
		}
		e.clk.Advance(time.Second)
		e.settleGated()
	}
}

// drain handles every worker result of a loop that is not running (direct
// loops: the test is the owner), until no job is left.
func (e *env) drain() {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case r := <-e.l.results:
			e.l.handleResult(r)
			e.l.pending.Add(-1)
			continue
		default:
		}
		if e.l.running.Load() == 0 {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("drain timed out: running=%d", e.l.running.Load())
		}
		runtime.Gosched()
	}
}

// sync runs one sync job on a direct loop and applies its result.
func (e *env) sync() {
	e.t.Helper()
	e.l.kickSync(e.clk.Now())
	e.drain()
}

// failReadbackOf makes the next successful write of bal land and every later
// read of bal fail (infoErr is set right after the write, before the read-back).
func (e *env) failReadbackOf(bal, tag string) {
	e.xr.mu.Lock()
	e.xr.afterOv = func(b, t string) {
		if b == bal && t == tag {
			e.xr.mu.Lock()
			if e.xr.infoErr == nil {
				e.xr.infoErr = map[string]error{}
			}
			e.xr.infoErr[bal] = errors.New("read failed")
			e.xr.mu.Unlock()
		}
	}
	e.xr.mu.Unlock()
}

// factOf is the commit fact the loop holds for a net.
func (e *env) factOf(net string) commit.Fact { return e.l.bals[net].fact }

// setXray sets the fake Xray's real overrides (ground truth) without a restart.
func (e *env) setXray(tcp, udp string) {
	e.xr.mu.Lock()
	e.xr.override["priority-tcp"], e.xr.override["priority-udp"] = tcp, udp
	e.xr.mu.Unlock()
}

func xrayInfo(override string) xrayapi.BalancerInfo {
	return xrayapi.BalancerInfo{Override: override, Principle: []string{"proxy-welcome"}}
}

// ctlAckAt is the fake time at which the controller acknowledged the first
// applied ctl step (the "step=N applied=true" event). The escalation windows
// count from this instant, not from when the test happened to look: the
// loop's tick phase decides how long before the test's own clock reading the
// ack happened.
func (e *env) ctlAckAt() time.Time {
	e.t.Helper()
	for _, ev := range e.events(state.KindCtl) {
		if strings.Contains(ev.Reason, "applied=true") {
			return ev.At
		}
	}
	e.t.Fatalf("no acknowledged ctl step yet")
	return time.Time{}
}

// advanceTo advances fake time to t in settled 1 s steps.
func (e *env) advanceTo(t time.Time) {
	e.t.Helper()
	if d := t.Sub(e.clk.Now()); d > 0 {
		e.advance(d)
	}
}
