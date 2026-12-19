package dnsd

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/dnsact"
	"github.com/utri24/wrt-vpn/internal/dnspolicy"
	"github.com/utri24/wrt-vpn/internal/dnsrecon"
	"github.com/utri24/wrt-vpn/internal/state"
)

// SyslogTag is kept from the shell predecessor so wrt-fleet-watch and the
// operators' greps keep working.
const SyslogTag = "encrypted-dns"

// alertRepeat is the minimum gap between two identical alert lines.
const alertRepeat = 10 * time.Minute

// Prober asks one local https-dns-proxy for an SOA record.
type Prober interface {
	Probe(ctx context.Context, addr, name string) bool
}

// LocalDNS checks that dnsmasq itself answers on the local address.
type LocalDNS interface {
	Check(ctx context.Context) LocalResult
}

// LocalKind classifies the outcome of the local control query.
type LocalKind int

const (
	// LocalAnswered: a well-formed response matching the query arrived (any
	// RCode), so dnsmasq is responsive.
	LocalAnswered LocalKind = iota
	// LocalTimeout: the deadline expired with no matching response.
	LocalTimeout
	// LocalError: a build or socket error; no proof either way.
	LocalError
)

// LocalResult is the typed result of LocalDNS.Check.
type LocalResult struct {
	Kind  LocalKind
	RCode int
	HasA  bool
}

// Dnsmasq controls the dnsmasq process.
type Dnsmasq interface {
	// PID returns the host PID (the ujail wrapper's) and the number of
	// running instances: 0 means absent, more than 1 is never acted on.
	PID(ctx context.Context) (pid, instances int)
	// Reload sends SIGHUP to the same PID; its status proves nothing about
	// what was loaded.
	Reload(ctx context.Context) error
	// Dump sends SIGUSR1 so dnsmasq writes its statistics to the log.
	Dump(pid int) error
	Restart(ctx context.Context) error
}

// LogReader returns the most recent system log lines.
type LogReader interface {
	Lines(ctx context.Context) ([]string, error)
}

// Files is every file the daemon reads or writes.
type Files interface {
	ReadSelected() (string, error)
	// WriteServers must rewrite the existing inode (no rename).
	WriteServers(data []byte) error
	WriteMode(s string) error
	WriteStatus(data []byte) error
	// RemoveTelemetry deletes the mode and status files and reports the
	// error of each removal.
	RemoveTelemetry() (mode, status error)
	// ReadRestarts and WriteRestarts persist the restart budget across a
	// respawn of this daemon.
	// Times are boot-relative uptimes, immune to wall-clock steps.
	ReadRestarts() ([]time.Duration, error)
	WriteRestarts(ts []time.Duration) error
	// Uptime is the time since boot (/proc/uptime).
	Uptime() (time.Duration, error)
}

// TunnelRestarter restarts the tunnel https-dns-proxy instances.
type TunnelRestarter interface {
	RestartTunnels(ctx context.Context, names []string) error
}

// Deps are the OS dependencies of the daemon.
type Deps struct {
	Clock   clock.Clock
	Prober  Prober
	Local   LocalDNS
	Dnsmasq Dnsmasq
	Logs    LogReader
	Files   Files
	Syslog  state.LineWriter
	Tunnels TunnelRestarter
	Version string
}

type roundResult struct {
	at                     time.Time
	tunnelPass, directPass bool
	tunnelOK, directOK     int // providers passing, per tier
}

// episode counts consecutive failures of one action so that a lasting fault is
// logged once when it starts and once, with the count, when it ends.
type episode struct{ n int }

func (d *Daemon) epFail(e *episode, what string, err error) {
	if e.n == 0 {
		d.logf("%s failed err=%v", what, err)
	}
	e.n++
}

func (d *Daemon) epOK(e *episode, what string) {
	if e.n > 0 {
		d.logf("%s ok after=%d failures", what, e.n)
		e.n = 0
	}
}

// dedup throttles an identical repeating line to one per dedupRepeat, with
// the number of suppressed repeats.
type dedup struct {
	text string
	at   time.Time
	n    int
}

const dedupRepeat = 10 * time.Minute

func (d *Daemon) logDedup(class, text string) { d.logDedupKey(class, text, text) }

// logDedupKey throttles by key: the line may carry a value (a PID) that changes
// without the line being news.
func (d *Daemon) logDedupKey(class, key, text string) {
	if d.logged == nil {
		d.logged = map[string]dedup{}
	}
	now := d.mono()
	l := d.logged[class]
	if l.text == key && now.Sub(l.at) < dedupRepeat {
		l.n++
		d.logged[class] = l
		return
	}
	out := text
	if l.text == key && l.n > 0 {
		out += fmt.Sprintf(" repeated=%d", l.n)
	}
	d.logged[class] = dedup{text: key, at: now}
	d.logf("%s", out)
}

// edge turns a stream of round results into change events with a symmetric
// two-round debounce: a change is reported when the new result has held for
// two consecutive rounds, so a one-round blip logs nothing and the log never
// disagrees with the last result for more than a round.
type edge struct {
	have     bool
	reported bool
	cur      bool
	run      int
}

// observe returns whether the new result is a reportable change.
func (e *edge) observe(v bool) bool {
	if !e.have {
		e.have, e.reported, e.cur, e.run = true, v, v, 1
		return false
	}
	if v == e.cur {
		e.run++
	} else {
		e.cur, e.run = v, 1
	}
	if e.cur != e.reported && e.run >= 2 {
		e.reported = e.cur
		return true
	}
	return false
}

// collectFlags carry alert evidence that Classify does not model.
type collectFlags struct {
	multi    bool // more than one dnsmasq instance runs
	localBad bool // dnsmasq answered the control query, but not NOERROR + A
	localErr bool // the control query failed with a build or socket error
}

type reconResult struct {
	epoch int // dnsact.Actuator.Epoch when the collection began
	obs   dnsrecon.Observation
	flags collectFlags
}

// Daemon owns all state in Run's goroutine; probes and reconcile evidence
// collection run in helper goroutines that report back over channels.
type Daemon struct {
	cfg Config
	d   Deps
	clk clock.Clock

	policy *dnspolicy.Policy
	esc    *dnsrecon.Escalator

	tier       dnspolicy.Tier
	since      time.Time
	reason     string
	reconState dnsrecon.State
	lastOK     time.Time
	restarts   int
	alerts     int
	active     map[string]time.Time // alert key -> last logged
	escAlert   string               // escalator or restart-guard alert from the last reconcile
	lastFlags  collectFlags
	lastSel    string
	haveSel    bool
	holdRescue bool   // a rescue-prohibited hold episode is open
	holdDwell  bool   // a dwell deferral is open
	lastUnv    string // last logged "unverified" key: state + loaded set
	tunEdge    edge
	dirEdge    edge
	lastRecon  string // last logged reconcile state label
	lastRefuse string // last logged restart refusal

	// What is wanted, what is in the file, what dnsmasq loaded. d.tier is the
	// wanted tier (what the policy committed); act holds the other two facts
	// and is the only code that writes the servers file or signals dnsmasq.
	act *dnsact.Actuator

	modeW, statusW, reloadE episode    // lasting-fault episodes (log once)
	srvW                    [3]episode // one per written set (tier): a failing rescue write and a working rollback are two faults, not one that flaps
	budgetW                 episode
	logged                  map[string]dedup
	removeFailed            bool   // the last removal of stale telemetry failed
	published               string // what the mode and status files hold, when both writes succeeded

	// unrespPID is the dnsmasq PID of the current run of unresponsive
	// reconciliations (0: none).
	unrespPID int

	roundT, reconT clock.Timer
	roundActive    bool
	roundQueued    bool
	telemRefused   bool // a transition was refused because telemetry is unwritable
	lastUp         time.Duration
	lastUpAt       time.Time
	reconActive    bool
	reconPending   bool
	reconAt        time.Time
	roundCh        chan roundResult
	reconCh        chan reconResult
	syncCh         chan chan struct{}
	waiters        []chan struct{}
	hook           func(ev string) // tests only; may be nil
	idle           func() bool     // tests only; may be nil: replaces the busy test of quiescent
	// helpers counts the round and reconcile goroutines. Run waits for them
	// before it returns, so a stopped daemon leaves nothing behind (a respawn
	// never overlaps the old instance). The wait is bounded by the call
	// timeouts: every external call runs under bounded.
	helpers sync.WaitGroup
}

// New builds a daemon. cfg must be valid.
func New(cfg Config, deps Deps) *Daemon {
	pc := dnspolicy.Config{
		FailAfter: sec(cfg.FailAfterS), RecoverAfter: sec(cfg.RecoverAfterS),
		RescueAfter: sec(cfg.RescueAfterS), Dwell: sec(cfg.DwellS), RescueAllowed: cfg.RescueAllowed,
	}
	now := deps.Clock.Now()
	return &Daemon{
		cfg: cfg, d: deps, clk: deps.Clock,
		policy: dnspolicy.New(pc, now),
		esc:    dnsrecon.NewEscalator(dnsrecon.DefaultEscalation()),
		act: dnsact.New(dnsact.Config{
			CorrectiveEvery: time.Minute, PlainEvery: sec(cfg.ReconcileAfterTransitionS),
			Plain: func(a string) bool { return !strings.HasPrefix(a, "127.0.0.1#") },
		}),
		reconState: dnsrecon.StateUnverified,
		lastUpAt:   now, // mono() runs on the process clock until a real uptime reading replaces the base
		roundCh:    make(chan roundResult, 1),
		reconCh:    make(chan reconResult, 1),
		syncCh:     make(chan chan struct{}),
	}
}

// mono returns a monotonic time for the escalator: the Unix epoch plus the
// boot uptime, so wall-clock steps cannot distort restart windows. If the
// uptime cannot be read it extrapolates from the last good reading. With no good reading ever
// (restarts are then disabled) it runs from zero on the process clock; the first
// real reading jumps it forward to boot time, which can only fire an alert
// timer or repeat a throttled alert once early, never lose one.
func (d *Daemon) mono() time.Time {
	if u, err := d.d.Files.Uptime(); err == nil {
		d.lastUp, d.lastUpAt = u, d.clk.Now()
	} else if !d.lastUpAt.IsZero() {
		return time.Unix(0, 0).Add(d.lastUp + d.clk.Since(d.lastUpAt))
	}
	return time.Unix(0, 0).Add(d.lastUp)
}

func (d *Daemon) emit(ev string) {
	if d.hook != nil {
		d.hook(ev)
	}
}

func (d *Daemon) logf(format string, args ...any) {
	if d.d.Syslog != nil {
		_ = d.d.Syslog.WriteLine(SyslogTag, fmt.Sprintf(format, args...))
	}
}

// Keys returns the dnsmasq "addr#port" keys expected for tier t.
func (c Config) Keys(t dnspolicy.Tier) []string {
	var out []string
	if t == dnspolicy.Rescue {
		for _, ip := range c.Rescue {
			out = append(out, ip+"#53")
		}
		return out
	}
	mode := "direct"
	if t == dnspolicy.Tunnel {
		mode = "tunnel"
	}
	for _, r := range c.ResolversOf(mode) {
		out = append(out, fmt.Sprintf("127.0.0.1#%d", r.Port))
	}
	return out
}

// RenderServers renders the dnsmasq servers file for tier t.
func (c Config) RenderServers(t dnspolicy.Tier) []byte {
	var b strings.Builder
	for _, k := range c.Keys(t) {
		b.WriteString("server=" + strings.TrimSuffix(k, "#53") + "\n")
	}
	return []byte(b.String())
}

// bounded runs fn with a timeout measured on the injected clock. On timeout
// fn's context is cancelled and bounded waits for fn to return (fn must honour
// its context) before reporting ok=false, so no helper outlives its caller.
func bounded[T any](parent context.Context, clk clock.Clock, d time.Duration, fn func(context.Context) T) (T, bool) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	tm := clk.NewTimer(d)
	defer tm.Stop()
	ch := make(chan T, 1)
	go func() { ch <- fn(ctx) }()
	select {
	case v := <-ch:
		return v, true
	case <-tm.C():
	case <-parent.Done():
	}
	cancel()
	<-ch
	var zero T
	return zero, false
}

// newWaitTimer arms a timer for a reconcile wait. A test clock may implement
// NewWaitTimer to tell these waits from the timers of bounded calls.
func (d *Daemon) newWaitTimer(dur time.Duration) clock.Timer {
	if c, ok := d.clk.(interface {
		NewWaitTimer(time.Duration) clock.Timer
	}); ok {
		return c.NewWaitTimer(dur)
	}
	return d.clk.NewTimer(dur)
}

// Run selects the direct tier, then runs probe rounds and reconciliation
// until ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	d.roundT = d.clk.NewTimer(sec(d.cfg.IntervalS))
	d.reconT = d.clk.NewTimer(time.Hour)
	d.reconT.Stop()
	defer d.roundT.Stop()
	defer d.reconT.Stop()
	defer d.helpers.Wait()

	d.loadRestarts()
	d.logStart()
	d.transition(ctx, dnspolicy.Direct, "none", "start")
	d.emit("start")
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.roundT.C():
			d.roundT.Reset(sec(d.cfg.IntervalS))
			if d.roundActive {
				d.roundQueued = true // never overlap: ticks during a round coalesce into one follow-up round (DI17)
				d.emit("skip")
			} else {
				d.startRound(ctx)
			}
		case r := <-d.roundCh:
			d.roundActive = false
			d.onRound(ctx, r)
			if d.roundQueued {
				d.roundQueued = false
				d.startRound(ctx)
			}
			d.emit("round")
		case <-d.reconT.C():
			d.reconAt = time.Time{}
			if d.reconActive {
				d.reconPending = true
			} else {
				d.startReconcile(ctx)
			}
		case r := <-d.reconCh:
			d.reconActive = false
			d.onReconcile(ctx, r)
			d.emit("reconcile")
		case w := <-d.syncCh:
			d.waiters = append(d.waiters, w)
		}
		d.releaseWaiters()
	}
}

func ports(rs []Resolver) string {
	var p []string
	for _, r := range rs {
		p = append(p, strconv.Itoa(r.Port))
	}
	return strings.Join(p, ",")
}

// logStart logs the effective profile once.
func (d *Daemon) logStart() {
	rescue := "prohibited"
	if d.cfg.RescueAllowed {
		rescue = "allowed"
	}
	d.logf("start interval=%d fail_after=%d recover_after=%d rescue_after=%d dwell=%d rescue=%s rescue_servers=%d tunnel=%s direct=%s",
		d.cfg.IntervalS, d.cfg.FailAfterS, d.cfg.RecoverAfterS, d.cfg.RescueAfterS, d.cfg.DwellS,
		rescue, len(d.cfg.Rescue), ports(d.cfg.ResolversOf("tunnel")), ports(d.cfg.ResolversOf("direct")))
}

// quiescent reports that no work is in flight and no timer value is waiting.
// A test may replace the in-flight test with d.idle (calls it parks on
// purpose count as idle).
func (d *Daemon) quiescent() bool {
	if len(d.roundT.C()) != 0 || len(d.reconT.C()) != 0 {
		return false
	}
	if d.idle != nil {
		return d.idle()
	}
	return !d.roundActive && !d.reconActive
}

func (d *Daemon) releaseWaiters() {
	if len(d.waiters) == 0 || !d.quiescent() {
		return
	}
	for _, w := range d.waiters {
		close(w)
	}
	d.waiters = nil
}

// Sync returns once the daemon has no work in flight and nothing pending on
// its timers. Test hook; it blocks forever if Run is not running.
func (d *Daemon) Sync(ctx context.Context) {
	w := make(chan struct{})
	select {
	case d.syncCh <- w:
	case <-ctx.Done():
		return
	}
	select {
	case <-w:
	case <-ctx.Done():
	}
}

func (d *Daemon) startRound(ctx context.Context) {
	d.roundActive = true
	at := d.clk.Now()
	d.helpers.Add(1)
	go func() {
		defer d.helpers.Done()
		var mu sync.Mutex
		passed := map[int]bool{} // listener port -> some probe name passed
		var wg sync.WaitGroup
		timeout := ms(d.cfg.ProbeTimeoutMS)
		for _, r := range d.cfg.Resolvers {
			for _, name := range d.cfg.ProbeNames {
				wg.Add(1)
				go func() {
					defer wg.Done()
					addr := fmt.Sprintf("127.0.0.1:%d", r.Port)
					v, ok := bounded(ctx, d.clk, timeout, func(c context.Context) bool {
						return d.d.Prober.Probe(c, addr, name)
					})
					if ok && v {
						mu.Lock()
						passed[r.Port] = true
						mu.Unlock()
					}
				}()
			}
		}
		wg.Wait()
		rr := roundResult{at: at}
		for _, r := range d.cfg.Resolvers {
			if !passed[r.Port] {
				continue
			}
			if r.Mode == "tunnel" {
				rr.tunnelOK++
			} else {
				rr.directOK++
			}
		}
		rr.tunnelPass, rr.directPass = rr.tunnelOK > 0, rr.directOK > 0
		select {
		case d.roundCh <- rr:
		case <-ctx.Done():
		}
	}()
}

func (d *Daemon) onRound(ctx context.Context, r roundResult) {
	d.telemRefused = false
	d.noteHealth(r)
	to, changed, reason := d.policy.Evaluate(dnspolicy.Round{At: r.at, TunnelPass: r.tunnelPass, DirectPass: r.directPass})
	if changed && d.transition(ctx, to, d.tier.String(), reason) {
		d.policy.Commit(to, r.at)
	}
	// A refused transition is not committed: the next round re-evaluates, and
	// a refused rescue is proposed again only while it still holds.
	d.actuate(ctx) // after every round: retries a failed write (DL7)
	d.noteHold(d.policy.Hold())
	d.refreshAlerts()
	d.watchSelected(ctx)
}

// noteHealth logs a tier health edge: the result changed after at least two
// stable rounds.
func (d *Daemon) noteHealth(r roundResult) {
	tun, dir := len(d.cfg.ResolversOf("tunnel")), len(d.cfg.ResolversOf("direct"))
	if d.tunEdge.observe(r.tunnelPass) {
		d.logf("tier=tunnel health=%s providers=%d/%d", passFail(r.tunnelPass), r.tunnelOK, tun)
	}
	if d.dirEdge.observe(r.directPass) {
		d.logf("tier=direct health=%s providers=%d/%d", passFail(r.directPass), r.directOK, dir)
	}
}

func passFail(ok bool) string {
	if ok {
		return "passing"
	}
	return "failing"
}

// noteHold logs one line per hold episode: a rescue-prohibited hold when both
// encrypted tiers have failed for rescue_after (with a hold-cleared line when
// one passes again) and one line per dwell deferral.
func (d *Daemon) noteHold(h string) {
	if h == dnspolicy.HoldRescueProhibited && !d.holdRescue {
		d.holdRescue = true
		d.logf("hold mode=%s reason=%s", d.tier, h)
	} else if h != dnspolicy.HoldRescueProhibited && d.holdRescue {
		d.holdRescue = false
		d.logf("hold-cleared mode=%s reason=%s", d.tier, dnspolicy.HoldRescueProhibited)
	}
	if h == dnspolicy.HoldDwell && !d.holdDwell {
		d.holdDwell = true
		d.logf("hold mode=%s reason=%s", d.tier, h)
	} else if h != dnspolicy.HoldDwell {
		d.holdDwell = false
	}
}

// watchSelected restarts the tunnel proxies when wrt-priority moved the
// tunnel egress (opt-in).
func (d *Daemon) watchSelected(ctx context.Context) {
	if !d.cfg.RestartTunnelOnSwitch || d.d.Tunnels == nil {
		return
	}
	cur, err := d.d.Files.ReadSelected()
	if err != nil {
		return
	}
	cur = strings.TrimSpace(cur)
	if d.haveSel && cur != d.lastSel {
		var names []string
		for _, r := range d.cfg.ResolversOf("tunnel") {
			names = append(names, r.Name)
		}
		if err := d.d.Tunnels.RestartTunnels(ctx, names); err != nil {
			d.logf("tunnel-restart failed: %v", err)
		} else {
			d.logf("tunnel-restart reason=egress-changed")
		}
	}
	d.lastSel, d.haveSel = cur, true
}

// setOf is the server set of tier t, sorted, as dnsact wants it.
func (d *Daemon) setOf(t dnspolicy.Tier) dnsact.Set {
	return dnsact.Set{Name: t.String(), Keys: slices.Sorted(slices.Values(d.cfg.Keys(t))), Plain: t == dnspolicy.Rescue}
}

func tierNamed(name string) (dnspolicy.Tier, bool) {
	for _, t := range []dnspolicy.Tier{dnspolicy.Tunnel, dnspolicy.Direct, dnspolicy.Rescue} {
		if t.String() == name {
			return t, true
		}
	}
	return 0, false
}

// actIO lets dnsact act through the daemon's files and dnsmasq.
type actIO struct {
	d   *Daemon
	ctx context.Context
}

func (a actIO) Invalidate() {
	a.d.reconState = dnsrecon.StateUnverified
	a.d.publish()
}

func (a actIO) Write(s dnsact.Set) error {
	var data []byte
	if t, ok := tierNamed(s.Name); ok {
		data = a.d.cfg.RenderServers(t)
	}
	return a.d.d.Files.WriteServers(data)
}

func (a actIO) Reload() error { return a.d.d.Dnsmasq.Reload(a.ctx) }

// dirty: the servers file is unknown or is not the wanted tier's.
func (d *Daemon) dirty() bool { return d.act.Dirty(d.setOf(d.tier)) }

// actuate is the only place that writes the servers file or signals dnsmasq.
// It runs after every round, every transition and every reconciliation; the
// planner decides, so a retry, a repair and a corrective reload all obey the
// same rules. refused: the wanted tier is rescue but rescue is prohibited.
func (d *Daemon) actuate(ctx context.Context) (res dnsact.Result, refused bool) {
	if d.tier == dnspolicy.Rescue && !d.cfg.RescueAllowed {
		d.logDedup("refused", "refused: rescue tier with rescue_allowed=false")
		return res, true
	}
	before := d.reconState
	res = d.act.Run(d.clk.Now, d.setOf(d.tier), actIO{d, ctx})
	if res.Action == dnsact.None {
		return res, false
	}
	d.reconState = dnsrecon.StateUnverified
	if res.Action == dnsact.Correct {
		d.logDedup("reapply", fmt.Sprintf("reapply mode=%s state=%s", d.tier, before))
	}
	if res.WriteErr != nil {
		d.epFail(&d.srvW[d.tier], "servers file write", res.WriteErr)
	} else {
		d.epOK(&d.srvW[d.tier], "servers file write")
		d.logDedup("servers:"+d.tier.String(), fmt.Sprintf("servers written mode=%s servers=%s", d.tier, strings.Join(d.cfg.Keys(d.tier), ",")))
	}
	if res.Action == dnsact.Empty {
		d.logDedup("empty:"+d.tier.String(), fmt.Sprintf("servers file emptied mode=%s: the write failed and the file may hold plaintext (truncate err=%v)", d.tier, res.EmptyErr))
	}
	switch {
	case !res.Reloaded: // the file may still hold plaintext: not reloaded
	case res.ReloadErr != nil:
		d.epFail(&d.reloadE, "reload", res.ReloadErr)
	default:
		d.epOK(&d.reloadE, "reload")
		key := "reload sent mode=" + d.tier.String()
		line := key
		if ri, ok := d.d.Dnsmasq.(interface{ LastReload() (int, string) }); ok {
			pid, via := ri.LastReload()
			line += fmt.Sprintf(" pid=%d via=%s", pid, via)
		}
		d.logDedupKey("reload:"+d.tier.String(), key, line)
	}
	d.armReconcile(sec(d.cfg.ReconcileAfterTransitionS)) // verify the write; an earlier armed run would be too early
	d.publish()
	return res, false
}

// transition moves to tier to. It reports false if the move was refused:
// entering rescue (plaintext) while no telemetry can be written or removed
// would leave monitors believing a stale verified mode, and plaintext counts
// as applied only if its servers were written.
func (d *Daemon) transition(ctx context.Context, to dnspolicy.Tier, from, reason string) bool {
	old := struct {
		tier   dnspolicy.Tier
		reason string
		since  time.Time
		state  dnsrecon.State
	}{d.tier, d.reason, d.since, d.reconState}
	d.tier, d.reason, d.since = to, reason, d.clk.Now()
	// Crash window: publish "unverified" before touching the servers file, so
	// a crash in between never leaves a stale verified mode behind. If the
	// telemetry cannot be written, it is removed (monitors alert on a missing
	// file) and the transition still applies: DNS availability wins.
	d.reconState = dnsrecon.StateUnverified
	if d.publish() && to == dnspolicy.Rescue {
		d.tier, d.reason, d.since, d.reconState = old.tier, old.reason, old.since, old.state
		d.telemRefused = true
		return false
	}
	if res, refused := d.actuate(ctx); to == dnspolicy.Rescue && (refused || res.WriteErr != nil) {
		// The refused write may have left plaintext in the file: the committed
		// tier's servers (or an empty file) replace it, and are reloaded, at once.
		d.tier, d.reason, d.since = old.tier, old.reason, old.since
		d.reconState = dnsrecon.StateUnverified
		d.actuate(ctx)
		d.publish()
		return false
	}
	for t := range d.srvW { // a move to another tier that took ends the other sets' write failures
		if dnspolicy.Tier(t) != to {
			d.epOK(&d.srvW[t], "servers file write")
		}
	}
	d.logf("mode=%s from=%s reason=%s", to, from, reason)
	d.scheduleReconcile(sec(d.cfg.ReconcileAfterTransitionS))
	return true
}

// loadRestarts restores the restart budget. Entries from a previous boot (an
// uptime above the current one) or older than an hour are dropped.
func (d *Daemon) loadRestarts() {
	cur, err := d.d.Files.Uptime() // the one read: it checks and dates the history, and seeds mono()
	if err != nil {
		// Without a boot-relative clock the persisted history cannot be
		// interpreted: fail closed, leave the file alone.
		d.logf("uptime unreadable, automatic restarts disabled: %v", err)
		d.esc.DisableRestarts()
		return
	}
	ts, err := d.d.Files.ReadRestarts()
	if err != nil {
		// Fail closed: without the history the budget is unknown, so no
		// automatic restarts for this process lifetime, and the file is
		// never overwritten.
		d.logf("restarts file unreadable, automatic restarts disabled: %v", err)
		d.esc.DisableRestarts()
		return
	}
	d.lastUp, d.lastUpAt = cur, d.clk.Now()
	var keep []time.Time
	for _, u := range ts {
		if u <= cur && cur-u < time.Hour {
			keep = append(keep, time.Unix(0, 0).Add(u))
		}
	}
	d.esc.LoadRestarts(keep)
}

func monoDurations(ts []time.Time) []time.Duration {
	out := make([]time.Duration, len(ts))
	for i, t := range ts {
		out[i] = t.Sub(time.Unix(0, 0))
	}
	return out
}

// scheduleReconcile arms the reconcile timer unless an earlier run is due.
func (d *Daemon) scheduleReconcile(after time.Duration) {
	at := d.clk.Now().Add(after)
	if d.reconAt.IsZero() || at.Before(d.reconAt) {
		d.reconAt = at
		d.reconT.Reset(after)
	}
}

// armReconcile arms the reconcile timer for exactly after from now, replacing
// an earlier armed run.
func (d *Daemon) armReconcile(after time.Duration) {
	d.reconAt = d.clk.Now().Add(after)
	d.reconT.Reset(after)
}

func (d *Daemon) startReconcile(ctx context.Context) {
	d.reconActive = true
	epoch := d.act.Epoch()
	d.helpers.Add(1)
	go func() {
		defer d.helpers.Done()
		obs, fl := d.collect(ctx)
		select {
		case d.reconCh <- reconResult{epoch, obs, fl}:
		case <-ctx.Done():
		}
	}()
}

// collect gathers the evidence for one reconcile round. Every OS call is
// bounded on the clock; a call that times out counts as a failure of that
// piece of evidence.
func (d *Daemon) collect(ctx context.Context) (dnsrecon.Observation, collectFlags) {
	var fl collectFlags
	to := ms(d.cfg.ProbeTimeoutMS)
	var obs dnsrecon.Observation
	type pidRes struct{ pid, n int }
	getPID := func(c context.Context) pidRes {
		p, n := d.d.Dnsmasq.PID(c)
		return pidRes{p, n}
	}
	pid, fin := bounded(ctx, d.clk, to, getPID)
	if !fin || pid.n == 0 {
		return obs, fl // ProcessPresent=false
	}
	obs.ProcessPresent, obs.PIDBefore, obs.PIDAfter = true, pid.pid, pid.pid
	if pid.n > 1 {
		// Ambiguous: never signal or act. Unverified plus an alert.
		obs.LocalDNSOK = true
		obs.DumpErr = errors.New("multiple dnsmasq instances")
		fl.multi = true
		return obs, fl
	}
	local, fin := bounded(ctx, d.clk, to, d.d.Local.Check)
	switch {
	case !fin || local.Kind == LocalTimeout:
		obs.LocalTimeout = true // only a proven timeout counts as unresponsive
		return obs, fl
	case local.Kind == LocalError:
		fl.localErr = true // unverified: never a restart
		return obs, fl
	}
	obs.LocalDNSOK = true
	fl.localBad = local.RCode != 0 || !local.HasA
	type linesRes struct {
		l   []string
		err error
	}
	readLines := func() (linesRes, bool) {
		return bounded(ctx, d.clk, to, func(c context.Context) linesRes {
			l, err := d.d.Logs.Lines(c)
			return linesRes{l, err}
		})
	}
	// Snapshot the log before the signal: only lines that appear after it
	// can belong to this dump.
	pre, fin := readLines()
	obs.PIDAfter = pid.pid
	if !fin || pre.err != nil {
		obs.DumpErr = errors.New("pre-dump log read failed")
		return obs, fl
	}
	notBefore := d.clk.Now().Unix()
	if err := d.d.Dnsmasq.Dump(pid.pid); err != nil {
		obs.DumpErr = err
		return obs, fl
	}
	wait := func(ev string, dur time.Duration) bool {
		tm := d.newWaitTimer(dur)
		defer tm.Stop()
		d.emit(ev)
		select {
		case <-tm.C():
			return true
		case <-ctx.Done():
			return false
		}
	}
	if !wait("dumpwait", ms(d.cfg.DumpWaitMS)) {
		obs.DumpErr = ctx.Err()
		return obs, fl
	}
	p1, fin1 := readLines()
	if !wait("dumpsettle", ms(d.cfg.DumpSettleMS)) {
		obs.DumpErr = ctx.Err()
		return obs, fl
	}
	p2, fin2 := readLines()
	after, fin3 := bounded(ctx, d.clk, to, getPID)
	obs.PIDAfter = 0
	if fin3 && after.n == 1 {
		obs.PIDAfter = after.pid
	}
	if !fin1 || !fin2 || p1.err != nil || p2.err != nil {
		obs.DumpErr = errors.New("post-dump log read failed")
		return obs, fl
	}
	// Two reads a little apart must agree: a snapshot cut mid-write would
	// otherwise look like a short server list.
	d1, err1 := dnsrecon.ParseFreshDump(pre.l, p1.l, notBefore)
	d2, err2 := dnsrecon.ParseFreshDump(pre.l, p2.l, notBefore)
	switch {
	case err1 != nil:
		obs.DumpErr = err1
	case err2 != nil:
		obs.DumpErr = err2
	case !reflect.DeepEqual(d1.Servers, d2.Servers):
		obs.DumpErr = dnsrecon.ErrIncomplete
	default:
		obs.Dump = d2
	}
	return obs, fl
}

func (d *Daemon) onReconcile(ctx context.Context, r reconResult) {
	pending := d.reconPending
	d.reconPending = false
	if r.epoch != d.act.Epoch() {
		// The file or dnsmasq was touched while collecting: the evidence says
		// nothing about the result.
		d.scheduleReconcile(sec(d.cfg.ReconcileAfterTransitionS))
		return
	}
	now := d.mono()
	// Verification compares the loaded set with the file's set, because the
	// file is what a reload or restart will load. An unknown or emptied file
	// verifies nothing.
	fileSet := d.act.File().Keys
	known := d.act.FileKnown() && len(fileSet) > 0
	if known {
		r.obs.Expected = fileSet
	}
	st := dnsrecon.Classify(r.obs)
	var loaded []string
	usable := dnsrecon.Usable(r.obs)
	if usable {
		for k := range r.obs.Dump.Servers {
			loaded = append(loaded, k)
		}
	}
	d.act.Observe(r.epoch, usable, loaded)
	switch {
	case !known && (st == dnsrecon.StateOK || st == dnsrecon.StateMismatch):
		st = dnsrecon.StateUnverified
	case st == dnsrecon.StateUnverified && usable && d.act.Streak() >= dnsact.StreakMin:
		// The same strict subset of the file three times in a row is no
		// truncated read: dnsmasq really loaded less than the file holds.
		st = dnsrecon.StateMismatch
	}
	if st == dnsrecon.StateUnresponsive {
		if d.unrespPID != r.obs.PIDBefore {
			d.esc.ResetUnresponsive() // the streak belongs to one dnsmasq process
		}
		d.unrespPID = r.obs.PIDBefore
	} else {
		d.unrespPID = 0
	}
	if st != dnsrecon.StateUnresponsive && d.budgetW.n > 0 {
		d.logf("restarts file write failure ended after=%d refusals", d.budgetW.n)
		d.budgetW.n = 0
	}
	d.reconState = st
	label := string(st)
	if r.flags.multi {
		label = "multiple"
	}
	if label != d.lastRecon {
		d.lastRecon = label
		d.logf("reconcile state=%s mode=%s", label, d.tier)
	}
	if st == dnsrecon.StateOK {
		d.lastOK = d.clk.Now()
	}
	act := d.esc.Next(st, now)

	d.reconAt = time.Time{}
	d.scheduleReconcile(sec(d.cfg.ReconcileIntervalS))
	if pending {
		d.scheduleReconcile(sec(d.cfg.ReconcileAfterTransitionS))
	}
	// Rewrite first, then restart: a restart reads the freshly written file.
	d.actuate(ctx)
	if st == dnsrecon.StateDown || st == dnsrecon.StateUnresponsive {
		d.reconState = st // dnsmasq's own state, whatever the file's (the actuation made it unverified)
	}
	if st != dnsrecon.StateUnresponsive {
		d.lastRefuse = ""
	}
	if act.Restart {
		d.restart(ctx, &act, st, now)
	}
	if act.Refused != "" {
		d.noteRefused(act.Refused)
	}
	d.escAlert, d.lastFlags = act.Alert, r.flags
	d.refreshAlerts()
	d.logUnverified(st, r.obs)
	d.publish()
}

// noteRefused logs a restart refusal once per run of identical refusals.
func (d *Daemon) noteRefused(reason string) {
	if reason == d.lastRefuse {
		return
	}
	d.lastRefuse = reason
	d.logf("restart refused reason=%s", reason)
}

// logUnverified logs a failed reconciliation with the loaded upstream set (or
// "unknown" when no usable dump exists), once per change of (state, set).
func (d *Daemon) logUnverified(st dnsrecon.State, obs dnsrecon.Observation) {
	if st != dnsrecon.StateUnverified && st != dnsrecon.StateMismatch {
		d.lastUnv = ""
		return
	}
	loaded := "unknown"
	if obs.DumpErr == nil && obs.Dump.Epoch != 0 {
		keys := make([]string, 0, len(obs.Dump.Servers))
		for k := range obs.Dump.Servers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		loaded = strings.Join(keys, ",")
		if loaded == "" {
			loaded = "none"
		}
	}
	key := string(st) + " " + loaded
	if key == d.lastUnv {
		return
	}
	d.lastUnv = key
	d.logf("unverified mode=%s loaded=%s", d.tier, loaded)
}

// alertKeys returns the independent alert conditions that are active now.
func (d *Daemon) alertKeys() map[string]bool {
	k := map[string]bool{}
	if d.escAlert != "" {
		k[d.escAlert] = true
	}
	if d.telemRefused {
		k["telemetry-unwritable"] = true
	}
	if d.lastFlags.multi {
		k["multiple-dnsmasq"] = true
	}
	if d.lastFlags.localErr {
		k["local-control-error"] = true
	}
	if d.lastFlags.localBad {
		k["local-control-bad"] = true
	}
	if d.dirty() {
		k["write-failed"] = true
	}
	if d.budgetW.n > 0 {
		k["budget-write-failed"] = true // stays active while the failure lasts
	}
	return k
}

func (d *Daemon) activeAlerts() []string {
	out := make([]string, 0, len(d.active))
	for k := range d.active {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// refreshAlerts gives every alert key its own throttle: a line on first
// appearance, then at most every alertRepeat while it stays active, and a
// "recovered" line when it clears. Lines are sorted by key.
func (d *Daemon) refreshAlerts() {
	if d.active == nil {
		d.active = map[string]time.Time{}
	}
	now := d.mono()
	keys := d.alertKeys()
	var want []string
	for k := range keys {
		want = append(want, k)
	}
	sort.Strings(want)
	for _, k := range want {
		if last, ok := d.active[k]; !ok || now.Sub(last) >= alertRepeat {
			d.logf("alert=%s mode=%s state=%s", k, d.tier, d.reconState)
			d.active[k] = now
			d.alerts++
		}
	}
	for _, k := range d.activeAlerts() {
		if !keys[k] {
			d.logf("recovered alert=%s mode=%s state=%s", k, d.tier, d.reconState)
			delete(d.active, k)
		}
	}
}

// restart performs a restart the escalator granted, in one fixed order, unless
// a guard refuses it: the servers file is dirty, uptime is unreadable (nothing
// is persisted or extrapolated), the budget cannot be persisted (the slot is
// given back), or the dnsmasq that is there now is not the one that timed out
// three times. The budget is stamped with the exact uptime and persisted
// BEFORE the PID is read for the last time, so a replacement during the
// persistence is not restarted; an entry charged for a restart that the final
// check then refuses stays (the conservative side, DI12).
func (d *Daemon) restart(ctx context.Context, act *dnsrecon.Action, st dnsrecon.State, now time.Time) {
	refuse := func(alert string, giveBack bool) {
		if giveBack {
			d.esc.CancelRestart()
		}
		act.Alert = alert
		d.noteRefused(alert)
	}
	if d.dirty() {
		refuse("write-failed", true)
		return
	}
	up, err := d.d.Files.Uptime()
	if err != nil {
		refuse("budget-unreadable", true)
		return
	}
	stamp := time.Unix(0, 0).Add(up.Truncate(time.Millisecond))
	d.esc.StampRestart(stamp)
	if err := d.d.Files.WriteRestarts(monoDurations(d.esc.Restarts(stamp))); err != nil {
		d.epFail(&d.budgetW, "restarts file write", err)
		refuse("budget-write-failed", true)
		return
	}
	d.epOK(&d.budgetW, "restarts file write")
	type pidRes struct{ pid, n int }
	pr, fin := bounded(ctx, d.clk, ms(d.cfg.ProbeTimeoutMS), func(c context.Context) pidRes {
		p, n := d.d.Dnsmasq.PID(c)
		return pidRes{p, n}
	})
	giveBack := func(alert string) {
		refuse(alert, true)
		// The history without this entry replaces the persisted one; if that
		// write fails the entry stays charged (the conservative side).
		_ = d.d.Files.WriteRestarts(monoDurations(d.esc.Restarts(stamp)))
	}
	switch {
	case !fin:
		giveBack("unverified")
		return
	case pr.n == 0:
		giveBack("down")
		return
	case pr.n > 1:
		giveBack("multiple-dnsmasq")
		return
	case pr.pid != d.unrespPID:
		// The process that timed out three times is gone; its replacement has
		// not been observed unresponsive. The streak starts again, and the
		// charge stays: nothing was restarted, which is the safe side.
		d.esc.ResetUnresponsive()
		d.unrespPID = 0
		d.noteRefused("pid-changed")
		return
	}
	err = d.d.Dnsmasq.Restart(ctx) // nothing but the command follows the final PID check
	d.logf("restart dnsmasq mode=%s state=%s reason=unresponsive n=%d", d.tier, st, len(d.esc.Restarts(stamp)))
	if err != nil {
		d.logf("dnsmasq restart failed: %v", err)
	}
	d.restarts++
	d.unrespPID = 0
	d.lastRefuse = ""
	d.scheduleReconcile(sec(d.cfg.ReconcileAfterTransitionS))
}
