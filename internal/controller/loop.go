package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/sched"
	"github.com/utri24/wrt-vpn/internal/state"
)

// intent is a decided, not yet confirmed tcp/udp switch: it names the switch
// event when Xray confirms the target.
type intent struct {
	from, to, reason string
	gen              health.Gen // generation that justified the switch
}

// balancer is the owner's record of one Xray balancer. fact is what the last
// applied sync read from Xray (valid for l.gen.Xray only); want is the tag the
// owner wants as override. See facts.go for every reader of fact.
type balancer struct {
	name, net     string
	want          string      // "" = none yet
	fact          commit.Fact // from the last applied sync
	lastConfirmed string      // last tag ever confirmed in this process; survives unknown periods
	everRead      bool        // a read succeeded at least once (lease seeding needs it for tcp and ctl)
	adopted       bool        // first known fact was adopted as the selection (tcp, udp)
	intent        *intent     // tcp/udp: the unconfirmed switch
	// possible is the set of tags the override MAY hold (commit.Set): grown by
	// MayWrite when a sync starts, shrunk by Settle on a read, nowhere else. The
	// lease reader (mayBe) is its only reader.
	possible commit.Set
	// lost: the override was not known for a real reason (start, restart, failed
	// read or read-back) since the last confirmation; gates override-confirmed.
	lost bool
}

type counters struct {
	switches, failOpen, probes, probeBytes, probeErrors int64
	discarded                                           int64
	byClass                                             map[string]int64
	alerts                                              map[string]int64
}

// Loop is the single-owner controller. Everything below the "owner state"
// comment is touched only by the goroutine running Run.
type Loop struct {
	d    Deps
	cfg  *config.Config
	mode Mode
	clk  clock.Clock
	log  state.SwitchLogger

	results chan workResult
	reqs    chan Request
	done    chan struct{}
	runCtx  context.Context

	// observability for tests and the heartbeat
	running atomic.Int64
	pending atomic.Int64 // results and requests queued or being handled
	nextDue atomic.Int64

	// ---- owner state ----
	view     *planner.View
	sched    *sched.Scheduler
	timer    clock.Timer
	pool     *pool
	pumping  bool
	utri     UtriManager
	gen      health.Gen
	genCtx   context.Context
	genStop  context.CancelFunc
	bals     map[string]*balancer
	ready    bool
	dirty    bool
	started  time.Time
	instance string

	outbounds   map[string]bool
	outboundsOK bool
	disabled    map[string]string
	needSC      bool
	scInflight  bool
	scWaiters   []chan Response

	// One sync job at a time talks to Xray's balancers (see kickSync).
	syncInflight bool
	syncAgain    bool
	synced       bool // a sync result was applied (first one makes the owner ready)
	holdKick     bool // an exec batch is running: its sync requests collapse into one
	kickWanted   bool

	tsInflight    bool
	routeInflight bool
	route         egress.RouteVerdict // last ts-exit kernel verdict (Unknown until run)
	routeKnown    bool
	routeSeen     egress.Kind // last verdict kind reported (events)
	lastStats     time.Time
	statsInflight bool // one statistics job at most
	outUp, outDn  map[string]int64
	statsGen      string
	// stale-result discards since the last generation change (one summary
	// event per generation change, flushed by the "discard-flush" timer).
	discards       int
	discardGen     string
	discardPending bool

	ts         tsRes
	tsAt       time.Time
	alertAt    map[string]time.Time
	alerted    map[string]alertedRound
	leases     leaseState
	ctl        *planner.CtlMachine
	ctlErr     error
	ctlStarted bool
	ctlWait    *planner.CtlOverride // step waiting for the utri lease to be ready
	ctlStep    *ctlPending          // the ctl step whose write the sync has not settled
	ctlHealth  ctlHealthKind
	ctlWaitAt  time.Time // first time the ctl start waited only for it
	ctlSince   time.Time // when ctlHealth took its current value

	// xray-ts restarts (see restart.go).
	restartPol     *planner.RestartPolicy
	lastRestartOK  time.Time // completion of the last successful restart
	lastRestartWhy string
	wanSig         string // last WAN address/route fingerprint

	waiters map[string][]chan Response
	outbox  []outMsg
	refused map[string]bool
	ctr     counters

	memst       memState
	memInflight bool
	curlRunning int // running TCP probes (each is one curl child)

	wg       *wgState    // nil without a wg path
	speed    *speedState // nil without the throughput check
	probeSeq uint64      // identifies each probe dispatch
}

// New builds a Loop. In shadow mode d.XrayW is ignored (forced nil) and a
// passive utri observer replaces d.Utri, so isolation holds by construction.
func New(d Deps, cfg *config.Config, mode Mode) *Loop {
	l := &Loop{
		d: d, cfg: cfg, mode: mode, clk: d.Clock,
		results: make(chan workResult, 64),
		reqs:    make(chan Request, 16),
		done:    make(chan struct{}),
		bals:    map[string]*balancer{},
		waiters: map[string]([]chan Response){}, refused: map[string]bool{},
		disabled: map[string]string{},
		ctr:      counters{byClass: map[string]int64{}, alerts: map[string]int64{}},
	}
	l.log = state.SwitchLogger{W: d.Log, Shadow: mode.Shadow}
	if mode.Shadow {
		l.d.XrayW = nil
		l.d.WGW = nil
		l.utri = &passiveUtri{host: d.Host, clk: d.Clock}
	} else if d.Utri != nil {
		l.utri = d.Utri
	} else {
		l.utri = NoopUtri{}
	}
	if d.ProbeDial == nil {
		l.d.ProbeDial = dialProbe
	}
	l.pool = newPool(cfg.MaxParallel, cfg.ReserveTCP, cfg.ReserveUDP, cfg.ReserveCtl)
	for net, name := range map[string]string{"tcp": cfg.TCPBalancer, "udp": cfg.UDPBalancer, "ctl": cfg.CtlBalancer} {
		l.bals[net] = &balancer{name: name, net: net, fact: commit.Fact{Why: "start"}, lost: true}
	}
	l.ctl, l.ctlErr = planner.NewCtl(cfg, cfg.Intervals.CtlDwell.D(), cfg.Intervals.CtlRestartAfter.D())
	l.restartPol = planner.NewRestartPolicy(cfg.Intervals.ReconnectMinGap.D())
	l.wg = newWGState(cfg)
	l.speed = newSpeedState(cfg, d)
	return l
}

func (l *Loop) readGen() (string, bool) {
	x, err := l.d.Host.XrayGen()
	return x, err == nil
}

// Run is the owner goroutine. It returns nil when ctx is cancelled.
func (l *Loop) Run(ctx context.Context) error {
	defer close(l.done)
	l.start(ctx)
	defer l.genStop()
	for {
		l.sched.Arm(l.timer)
		l.publishNextDue()
		l.flush()
		select {
		case <-ctx.Done():
			return nil
		case <-l.timer.C():
			l.onTimer()
		case r := <-l.results:
			l.handleResult(r)
			l.pending.Add(-1)
		case rq := <-l.reqs:
			l.onRequest(rq)
			l.pending.Add(-1)
		}
		if l.dirty {
			l.publish(l.clk.Now())
		}
	}
}

// start initialises the owner state (called on the owner goroutine).
func (l *Loop) start(ctx context.Context) {
	l.runCtx = ctx
	l.started = l.clk.Now()
	// One instance id for state.json and events.json: the ring's. Without a
	// ring (tests) a random id is generated; Deps.Rand never derives it.
	if l.d.Ring != nil {
		l.instance = l.d.Ring.Instance()
	} else {
		l.instance = randHex()
	}
	boot, _ := l.d.Host.BootID()
	x, _ := l.readGen() // "" when xray is not running yet
	l.gen = health.Gen{Boot: boot, Instance: l.instance, Xray: x, Endpoint: 1}
	l.view = planner.NewView(l.cfg, l.gen, l.d.Rand)
	l.view.WANCheck = l.d.WANCheck != nil
	l.view.RouterCheck = true
	l.sched = sched.New(l.clk)
	l.timer = l.clk.NewTimer(time.Hour)
	l.genCtx, l.genStop = context.WithCancel(ctx)
	if l.ctlErr != nil {
		l.event(state.Event{Kind: state.KindError, Detail: "ctl disabled: " + l.ctlErr.Error()})
	}
	now := l.clk.Now()
	l.needSC = true
	l.sched.Add("reconcile", now, nil)
	l.sched.Add("heartbeat", now.Add(HeartbeatEvery), nil)
	l.wgStart(now)
	l.speedStart(now)
	if l.d.Mem != nil {
		l.sched.Add("mem", now, nil)
	}
	l.publish(now)
}

func (l *Loop) publishNextDue() {
	if at, ok := l.sched.Next(); ok {
		l.nextDue.Store(at.UnixNano())
	} else {
		l.nextDue.Store(1<<63 - 1)
	}
}

// RandHex returns a fresh random 16-hex-digit instance id.
func RandHex() string { return randHex() }

func randHex() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (l *Loop) onTimer() {
	now := l.clk.Now()
	for _, j := range l.sched.PopDue(now) {
		switch j.Key {
		case "reconcile":
			l.reconcile(now)
			l.sched.Add("reconcile", now.Add(ReconcileEvery), nil)
		case "heartbeat":
			l.dirty = true
			l.sched.Add("heartbeat", now.Add(HeartbeatEvery), nil)
		case "mem":
			l.startMem()
			l.sched.Add("mem", now.Add(MemEvery), nil)
		case "ctl":
			l.ctlTick(now)
		case "discard-flush":
			l.flushDiscards()
		case wgGraceKey:
			l.wgGraceOver(now)
		}
	}
	l.iterate(now)
}

// iterate asks the planner what to do now and executes it.
func (l *Loop) iterate(now time.Time) {
	if !l.ready {
		return
	}
	l.speedSwapTick(now) // an expired swap must not reach the planner
	l.exec(planner.Next(*l.view, now), now)
	l.speedStep(now)
}

func (l *Loop) touch() { l.dirty = true }

// discardFlushAfter is how long after the first stale result of a generation
// the summary event is written: the late results of the cancelled jobs all
// arrive within a probe budget.
const discardFlushAfter = 15 * time.Second

// noteDiscard counts one result dropped because its generation is stale.
func (l *Loop) noteDiscard(now time.Time) {
	l.ctr.discarded++
	l.discards++
	if !l.discardPending {
		l.discardPending = true
		l.discardGen = "xray_gen=" + l.gen.Xray + " endpoint=" + strconv.FormatUint(l.gen.Endpoint, 10)
		l.sched.Add("discard-flush", now.Add(discardFlushAfter), nil)
	}
}

// flushDiscards writes the one summary event of the discards counted since the
// generation changed (info level: expected after every Xray restart).
func (l *Loop) flushDiscards() {
	if l.discards == 0 {
		l.discardPending = false
		return
	}
	l.event(state.Event{Kind: state.KindInfo, Reason: "stale-results-discarded",
		Detail: "count=" + strconv.Itoa(l.discards) + " " + l.discardGen})
	l.discards, l.discardPending = 0, false
}

func (l *Loop) event(ev state.Event) {
	if l.d.Ring != nil {
		l.d.Ring.Add(ev)
	}
}

func (l *Loop) alert(net, kind, detail string) {
	l.ctr.alerts[kind]++
	l.event(state.Event{Kind: state.KindError, Net: net, Reason: kind, Detail: detail})
}

// Steady-state alert rate limits, per kind and net.
const (
	utriAlertEvery = 10 * time.Minute
	// heldAlertEvery limits selected-down-held and local-down.
	heldAlertEvery = 10 * time.Minute
	// utriHostKeyAlertEvery limits the utri host-key verification alert.
	utriHostKeyAlertEvery = 30 * time.Minute
	// wanDownAlertEvery limits the wan-down event (fail-open held, uplink dead).
	wanDownAlertEvery = 10 * time.Minute
	targetAlertEvery  = 10 * time.Minute
)

// resetAlertLimit forgets the last time kind was raised on any net, so the next
// occurrence reports at once (a new episode after the condition cleared).
func (l *Loop) resetAlertLimit(kind string) {
	for k := range l.alertAt {
		if strings.HasSuffix(k, "/"+kind) {
			delete(l.alertAt, k)
		}
	}
}

// alertLimited raises an alert at most once per every for the same net+kind.
func (l *Loop) alertLimited(net, kind string, every time.Duration, detail string, now time.Time) {
	k := net + "/" + kind
	if l.alertAt == nil {
		l.alertAt = map[string]time.Time{}
	}
	if t, ok := l.alertAt[k]; ok && now.Sub(t) < every {
		return
	}
	l.alertAt[k] = now
	l.alert(net, kind, detail)
}

// Submit queues a request for the owner and returns its answer channel.
func (l *Loop) Submit(req Request) <-chan Response {
	req.reply = make(chan Response, 1)
	l.pending.Add(1)
	select {
	case l.reqs <- req:
	case <-l.done:
		l.pending.Add(-1)
		req.reply <- Response{Err: "controller not running"}
	}
	return req.reply
}

type outMsg struct {
	c chan Response
	r Response
}

// respond queues an answer; the owner delivers it at the top of its loop,
// after the timer is re-armed, so a caller that sees the answer also sees a
// consistent, idle owner.
func (l *Loop) respond(c chan Response, r Response) { l.outbox = append(l.outbox, outMsg{c, r}) }

func (l *Loop) flush() {
	for _, m := range l.outbox {
		m.c <- m.r // buffered, one answer per request
	}
	l.outbox = l.outbox[:0]
}

func (l *Loop) onRequest(rq Request) {
	now := l.clk.Now()
	switch rq.Op {
	case OpStatus:
		l.respond(rq.reply, Response{OK: true, Data: l.snapshot(now)})
	case OpOnce:
		l.view.TCP.NextActive, l.view.UDP.NextActive = time.Time{}, time.Time{}
		l.reconcile(now)
		l.iterate(now)
		l.respond(rq.reply, Response{OK: true, Data: l.snapshot(now)})
	case OpEndpointChanged:
		g := l.gen
		g.Endpoint++
		// setGen first: it discards old-generation evidence; the back-off
		// reset (Backoff -> Failed, eligible) is not evidence and must survive.
		l.setGen(g, "endpoint-changed", now)
		for _, ns := range []*planner.NetView{&l.view.TCP, &l.view.UDP} {
			for _, p := range ns.Chain {
				p.ResetBackoff("endpoint-changed")
			}
		}
		l.wgCheckNow(now)
		l.iterate(now)
		l.respond(rq.reply, Response{OK: true, Data: g.Endpoint})
	case OpSelfcheck:
		l.scWaiters = append(l.scWaiters, rq.reply)
		l.needSC = true
		l.startSelfcheck()
	case OpProbe:
		l.manualProbe(rq, now)
	case OpWGReopen:
		l.wgReopen(rq, now)
	default:
		l.respond(rq.reply, Response{Err: "unknown op " + strconv.Quote(rq.Op)})
	}
	l.touch()
}

func (l *Loop) manualProbe(rq Request, now time.Time) {
	net, path := rq.Args["net"], rq.Args["path"]
	if net == "" {
		net = planner.NetTCP
	}
	var ns *planner.NetView
	switch net {
	case planner.NetTCP:
		ns = &l.view.TCP
	case planner.NetUDP:
		ns = &l.view.UDP
	}
	known := false
	if ns != nil {
		for _, p := range ns.Chain {
			known = known || p.Tag == path
		}
	}
	if !known {
		l.respond(rq.reply, Response{Err: fmt.Sprintf("unknown path %q on %s", path, net)})
		return
	}
	if why := l.wgRejection(path); why != "" {
		l.respond(rq.reply, Response{Err: path + " is rejected (" + why + "); a probe would not test the tunnel"})
		return
	}
	if _, busy := ns.Inflight[path]; busy {
		l.respond(rq.reply, Response{Err: "probe already in flight for " + path})
		return
	}
	if net == planner.NetTCP && path == l.utriTag() && l.view.Utri.State != planner.UtriReady {
		// The same gate as scheduled probes: a utri probe needs a Ready
		// session. Probing a stopped or starting one would race the start and
		// put a spurious path failure into the path's stats.
		l.respond(rq.reply, Response{Err: fmt.Sprintf("%s session is not ready (utri state %s); a probe needs a ready session, retry shortly", path, l.utri.Status().State)})
		return
	}
	key := net + "/" + path
	l.waiters[key] = append(l.waiters[key], rq.reply)
	l.dispatchProbe(planner.ProbeAction{Net: net, Path: path, Reason: ReasonManual, Gen: l.view.Gen}, now)
	l.syncLeases(now) // the in-flight utri probe takes the probe lease, like a scheduled one
}

// setGen records a new generation: stale jobs are cancelled, open rounds
// restart without evidence, and the self-check re-runs (plan 2.3, 2.5).
func (l *Loop) setGen(g health.Gen, why string, now time.Time) {
	xrayChanged := g.Xray != l.gen.Xray
	l.flushDiscards() // the previous generation's summary, before the new one starts counting
	l.gen = g
	l.view.SetGen(g, now)
	l.genStop()
	l.genCtx, l.genStop = context.WithCancel(l.runCtx)
	l.needSC = true
	if xrayChanged {
		l.outboundsOK = false
		l.outUp, l.outDn, l.statsGen = nil, nil, ""
		// The restart wiped every override: nothing is known in the new
		// generation until a sync reads it back (and, after the self-check,
		// writes what is wanted). possible stays as it is (conservative): after
		// a restart Xray routes by its selector until the override is rewritten,
		// and only a read shrinks the set.
		for _, b := range l.bals {
			b.fact, b.lost = commit.Fact{Why: "xray-restart"}, true
		}
		l.refused = map[string]bool{}
		if l.ctl != nil {
			l.ctl.XrayChanged(now)
		}
	}
	for k, ws := range l.waiters {
		for _, w := range ws {
			l.respond(w, Response{Err: "generation changed"})
		}
		delete(l.waiters, k)
	}
	l.event(state.Event{Kind: state.KindRecovery, Reason: why, Detail: "xray_gen=" + g.Xray + " endpoint=" + strconv.FormatUint(g.Endpoint, 10)})
	l.touch()
}

func (l *Loop) handleResult(r workResult) {
	now := l.clk.Now()
	if !r.cancelled {
		l.running.Add(-1)
		if r.cls != clsNone {
			l.pool.running[r.cls]--
		}
		if r.kind == resProbe && r.cls == clsTCP {
			l.curlRunning--
		}
	}
	defer l.pump()
	defer l.touch()
	switch r.kind {
	case resProbe:
		l.onProbe(r, now)
	case resTS:
		l.tsInflight = false
		if !r.cancelled && r.ts != nil {
			l.onTS(r.ts, now)
		}
	case resWAN:
		if r.cancelled {
			l.view.WANInflight = false // no verdict: ask again at the next decision
		} else {
			l.view.SetWAN(r.err == nil, now)
			if r.err == nil {
				// The WAN answered: the outage a previous wan-down reported is over, so a
				// later outage is a new episode and must report (T-L1).
				l.resetAlertLimit("wan-down")
			}
		}
	case resMem:
		l.memInflight = false
		if !r.cancelled && r.mem != nil {
			l.onMem(r.mem, now)
		}
	case resRoute:
		l.routeInflight = false
		if !r.cancelled {
			l.onRoute(r.route, now)
		}
	case resSync:
		l.onSync(r, now)
	case resStats:
		l.statsInflight = false
		if !r.cancelled && r.err == nil && r.gen.Same(l.gen) {
			l.takeStats(r.stats)
		}
	case resSelfcheck:
		l.scInflight = false
		if !r.cancelled && r.sc != nil && r.gen.Same(l.gen) {
			l.onSelfcheck(r.sc, now)
		} else {
			l.needSC = true
		}
	case resUtri:
		l.leases.inflight--
		l.onUtri(r, now)
		l.ctlResume(r.err, now)
	case resWG:
		l.onWG(r, now)
	case resSpeed:
		l.onSpeed(r, now)
	}
	if r.kind != resDisco && r.kind != resMem {
		l.iterate(now)
	}
}

func (l *Loop) onProbe(r workResult, now time.Time) {
	key := r.act.Net + "/" + r.act.Path
	if l.wgRetired(r.act) || r.cancelled {
		return
	}
	if !l.view.Observe(r.obs, now) {
		l.noteDiscard(now)
		l.reply(key, Response{Err: "result discarded (stale generation)"})
		return
	}
	l.ctr.probes++
	l.ctr.probeBytes += r.obs.Bytes
	if r.obs.Class == health.ClassTarget {
		// ADR 4: a target failure keeps the path; it only raises an alert.
		if ns := l.view.NetView(r.obs.Net); ns != nil && ns.Selected == r.obs.Path {
			l.alertLimited(r.obs.Net, "target-failure", targetAlertEvery, r.obs.Path+": "+r.obs.Reason, now)
		}
	}
	if r.obs.Class != health.ClassOK {
		l.ctr.byClass[r.obs.Class.String()]++
		l.event(state.Event{Kind: state.KindProbe, Net: r.obs.Net, Path: r.obs.Path, Class: r.obs.Class.String(), Reason: r.obs.Reason})
	}
	if r.obs.Class == health.ClassLocal || r.obs.Class == health.ClassUnknown {
		l.ctr.probeErrors++
	}
	l.reply(key, Response{OK: true, Data: r.obs})
	l.wgObserved(r.obs, now)
}

func (l *Loop) reply(key string, resp Response) {
	for _, w := range l.waiters[key] {
		l.respond(w, resp)
	}
	delete(l.waiters, key)
}
