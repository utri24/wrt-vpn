package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// reconcile runs every 5 s: local Xray generation check, cached tailscaled
// refresh, balancer read, ctl machine tick.
func (l *Loop) reconcile(now time.Time) {
	// Generation first, from /proc only (no RPC). An unreadable /proc keeps
	// the old generation; commit-time checks still refuse to switch blind.
	if x, ok := l.readGen(); ok && x != l.gen.Xray {
		g := l.gen
		g.Xray = x
		l.setGen(g, "xray-generation-change", now)
	}
	if l.needSC && !l.scInflight {
		l.startSelfcheck()
	}
	if !l.tsInflight && l.d.TS != nil {
		l.tsInflight = true
		l.submit(job{cls: clsCtl, kind: resTS, ctx: l.runCtx, run: l.tsJob})
	}
	if l.d.Route != nil && l.hasPath(TSExitTag) && !l.routeInflight {
		l.routeInflight = true
		l.submit(job{cls: clsCtl, kind: resRoute, ctx: l.runCtx, run: func(ctx context.Context) workResult {
			c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
			defer cancel()
			return workResult{route: l.d.Route.Check(c)}
		}})
	}
	l.kickStats(now)
	l.kickSync(now)
	l.syncLeases(now)
	l.wanChangeTick()
	l.wgTick(now)
	l.speedSampleWAN()
	l.restartTick(now)
	l.ctlTick(now)
}

func (l *Loop) hasPath(tag string) bool {
	for _, p := range l.cfg.Paths {
		if p.Tag == tag {
			return true
		}
	}
	return false
}

// onRoute records the ts-exit kernel route verdict (PA-F2). Missing rejects
// ts-exit like a failed gate (misrouting is a path problem: traffic moves
// away). Unknown (the check could not run) is reported but never changes the
// gate: the last definitive verdict stands.
func (l *Loop) onRoute(v egress.RouteVerdict, now time.Time) {
	changed := !l.routeKnown || v.Kind != l.routeSeen
	l.routeSeen, l.routeKnown = v.Kind, true
	if changed {
		kind := state.KindError
		if v.Kind == egress.OK {
			kind = state.KindInfo // a healthy verdict is not an error
		}
		l.event(state.Event{Kind: kind, Path: TSExitTag, Reason: "ts-exit-route-" + v.Kind.String(), Detail: v.Reason})
	}
	if v.Kind != egress.Unknown && v.Kind != l.route.Kind {
		l.route = v
		l.refreshGates()
		if v.Kind == egress.Missing && l.hasPath(TSExitTag) {
			l.view.RejectKernel(TSExitTag, l.clk.Now())
		}
	}
}

// kickSync starts the one sync job (commit.Run) that reads every balancer and
// writes what differs from the wants. At most one runs at a time: a request
// during a sync only sets syncAgain, and the result handler starts the next.
// The owner goroutine never calls an Xray balancer RPC itself.
func (l *Loop) kickSync(now time.Time) {
	if l.holdKick {
		l.kickWanted = true
		return
	}
	if l.syncInflight {
		l.syncAgain = true
		return
	}
	l.dropStaleIntents(now)
	rq := commit.Request{
		Gen: l.gen.Xray, Balancers: map[string]string{}, Want: map[string]string{},
		FailOpen: l.cfg.FailOpen,
	}
	for net, b := range l.bals {
		if b.name == "" || (net == planner.NetUDP && len(l.cfg.UDPChain()) == 0) {
			continue // unmanaged
		}
		rq.Balancers[net] = b.name
		if b.want != "" {
			rq.Want[net] = b.want
		}
	}
	if l.outboundsOK && l.writes() {
		rq.Writable = l.outbounds // replaced wholesale by onSelfcheck, never mutated
	}
	deps := commit.Deps{
		Read: l.d.XrayR, Gen: l.readGen, Now: l.clk.Now,
		ReadTimeout: TSRPCTimeout, WriteTimeout: OverrideTimeout,
	}
	if l.writes() {
		deps.Write = l.d.XrayW
	}
	for net, b := range l.bals {
		b.possible = commit.MayWrite(b.possible, rq, net)
	}
	l.markWriting(rq)
	l.syncInflight, l.syncAgain = true, false
	l.submit(job{cls: clsSync, kind: resSync, gen: l.gen, ctx: l.genCtx, run: func(ctx context.Context) workResult {
		res := commit.Run(ctx, deps, rq)
		return workResult{sync: &res}
	}})
}

// writes reports that the controller may write overrides (not shadow).
func (l *Loop) writes() bool { return !l.mode.Shadow && l.d.XrayW != nil }

// tsJob refreshes the cached tailscaled view (2 s RPC timeout, plan S1) and
// backs a failed RPC with host state (gate 1).
func (l *Loop) tsJob(ctx context.Context) workResult {
	res := &tsRes{}
	c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
	st, err := l.d.TS.Status(c)
	cancel()
	res.err = err
	if err == nil {
		res.status = &st
	}
	res.verdict = tsapi.GateVerdictAt(st, err, l.cfg.TailnetPeer, l.clk.Now(), l.cfg.MaxAge.D())
	if res.verdict.Kind == tsapi.Unknown {
		if alive, herr := l.d.Host.ProcAlive("tailscaled"); herr == nil && !alive {
			res.verdict = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "tailscaled not running"}
		} else if up, herr := l.d.Host.IfaceUp("tailscale0"); herr == nil && !up {
			res.verdict = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "tailscale0 down"}
		}
	}
	res.sampledAt = l.clk.Now() // before the call: never later than the state it reports
	c, cancel = context.WithTimeout(ctx, TSRPCTimeout)
	ch, cerr := l.d.TS.ControlHealth(c)
	cancel()
	switch {
	case cerr == nil:
		res.ctlKnown, res.ctlOK, res.ctlDetail = true, ch.Connected, ch.Detail
	case res.verdict.Kind == tsapi.Rejected:
		res.ctlKnown, res.ctlOK, res.ctlDetail = true, false, res.verdict.Reason
	}
	return workResult{ts: res}
}

func (l *Loop) onTS(r *tsRes, now time.Time) {
	l.ts, l.tsAt = *r, now
	defer l.maybeStartCtl(now)
	defer l.tryReady(now)
	if st := r.status; st != nil {
		if p, ok := st.Peer(l.cfg.TailnetPeer); ok {
			l.view.SetPeer(p.CurAddr == "" && p.Relay != "", p.CurAddr != "", now)
		}
	}
	if r.ctlKnown {
		l.observeCtl(r.ctlOK, r.sampledAt, now)
	}
	l.refreshGates()
}

// ctlHealthKind is the tri-state of tailscaled's control connection: nothing is
// known until the first sample (I7).
type ctlHealthKind uint8

const (
	ctlUnknown ctlHealthKind = iota
	ctlConnected
	ctlLost
)

func (k ctlHealthKind) String() string {
	switch k {
	case ctlConnected:
		return "ok"
	case ctlLost:
		return "lost"
	}
	return "unknown"
}

// observeCtl records a control-health observation. Since is the sample time,
// not the owner's handling time: a result queued before an override ack must
// not look newer than it.
func (l *Loop) observeCtl(ok bool, sampledAt, now time.Time) {
	k := ctlLost
	if ok {
		k = ctlConnected
	}
	if k == l.ctlHealth {
		return
	}
	l.ctlHealth, l.ctlSince = k, now
	if !sampledAt.IsZero() && sampledAt.Before(now) {
		l.ctlSince = sampledAt
	}
}

// refreshGates recomputes the planner's gate view from the cached tailscaled
// verdict and self-check disablement.
func (l *Loop) refreshGates() {
	l.view.SelfDisabled = map[string]string{}
	l.view.KernelRejected = map[string]string{}
	if l.route.Kind == egress.Missing && l.hasPath(TSExitTag) {
		l.view.KernelRejected[TSExitTag] = l.route.Reason
	}
	if l.wg != nil && l.wg.rejected != "" {
		l.view.KernelRejected[l.wg.tag] = l.wg.rejected
	}
	for tag, why := range l.disabled {
		l.view.SelfDisabled[tag] = why
	}
	for _, p := range l.cfg.Paths {
		why, dis := l.disabled[p.Tag]
		tailnet := l.cfg.IsTailnet(p.Tag)
		utri := strings.HasPrefix(p.Gate, "utri-socks:")
		rejected, usable, reason := false, false, ""
		switch {
		case tailnet:
			v := l.ts.verdict
			if dis {
				v = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "selfcheck: " + why}
			}
			if p.Tag == TSExitTag && l.route.Kind == egress.Missing {
				v = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "kernel route: " + l.route.Reason}
			}
			l.view.Gate[p.Tag] = v
			// Unknown (RPC failed, host state does not confirm a failure) keeps
			// the path eligible and clears a host-induced Unavailable.
			rejected, usable, reason = v.Kind == tsapi.Rejected, v.Usable() || v.Kind == tsapi.Unknown, v.Reason
		case utri:
			// A self-check disablement is a gate rejection, like a Tailnet
			// verdict; acquisition failures are observations, not gate state.
			if dis {
				l.view.Gate[p.Tag] = tsapi.Verdict{Kind: tsapi.Rejected, Reason: "selfcheck: " + why}
			} else {
				delete(l.view.Gate, p.Tag)
			}
			continue
		default:
			rejected, usable, reason = dis, !dis, "selfcheck: "+why
		}
		for _, ns := range []*planner.NetView{&l.view.TCP, &l.view.UDP} {
			for _, hp := range ns.Chain {
				if hp.Tag != p.Tag {
					continue
				}
				if rejected {
					hp.GateRejected(reason)
				} else if usable {
					hp.GatePassed()
				}
			}
		}
	}
}

func (l *Loop) startSelfcheck() {
	if l.scInflight {
		return
	}
	l.scInflight = true
	l.needSC = false
	gen := l.gen
	l.submit(job{cls: clsCtl, kind: resSelfcheck, gen: gen, ctx: l.genCtx, run: func(ctx context.Context) workResult {
		sc := &scRes{routes: map[string]string{}, routeErrs: map[string]error{}}
		c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
		sc.outbounds, sc.outboundsErr = l.d.XrayR.ListOutbounds(c)
		cancel()
		for _, p := range l.cfg.Paths {
			c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
			got, err := l.d.XrayR.TestRoute(c, ProbeInboundTag, l.cfg.ProbeInbound.UserPrefix+p.Tag)
			cancel()
			sc.routes[p.Tag], sc.routeErrs[p.Tag] = got, err
		}
		return workResult{sc: sc}
	}})
}

// onSelfcheck validates routes and the outbound set. A path whose TestRoute
// differs from its own tag (or whose tag is missing) is disabled; a missing
// fail_open tag makes every switch to it refuse in commit validation.
func (l *Loop) onSelfcheck(sc *scRes, now time.Time) {
	retry := false
	if sc.outboundsErr != nil {
		retry = true
		l.event(state.Event{Kind: state.KindError, Reason: "selfcheck", Detail: "ListOutbounds: " + sc.outboundsErr.Error()})
	} else {
		l.outbounds = map[string]bool{}
		for _, t := range sc.outbounds {
			l.outbounds[t] = true
		}
		l.outboundsOK = true
		if !l.outbounds[l.cfg.FailOpen] {
			l.alert("", "fail-open-disabled", "fail_open tag "+l.cfg.FailOpen+" missing from ListOutbounds")
		}
		dis := map[string]string{}
		for _, p := range l.cfg.Paths {
			switch err := sc.routeErrs[p.Tag]; {
			case !l.outbounds[p.Tag]:
				dis[p.Tag] = "outbound missing"
			case err != nil:
				retry = true
				dis[p.Tag] = "testroute failed: " + err.Error()
			case sc.routes[p.Tag] != p.Tag:
				dis[p.Tag] = fmt.Sprintf("testroute returned %q", sc.routes[p.Tag])
			}
		}
		for tag, why := range dis {
			if l.disabled[tag] != why {
				l.alert("", "path-disabled", tag+": "+why)
			}
		}
		l.disabled = dis
		l.refreshGates()
	}
	l.needSC = retry
	if !retry {
		l.kickSync(now) // rewrites what an Xray restart wiped
	}
	for _, w := range l.scWaiters {
		l.respond(w, Response{OK: !retry, Data: l.disabled})
	}
	l.scWaiters = nil
	l.maybeStartCtl(now)
}

// valid reports whether tag is a selectable target of net.
func (l *Loop) valid(net, tag string) bool {
	if tag == l.cfg.FailOpen {
		return true
	}
	chain := l.cfg.TCPChain()
	if net == planner.NetUDP {
		chain = l.cfg.UDPChain()
	}
	for _, t := range chain {
		if t == tag {
			return true
		}
	}
	return false
}

func (l *Loop) selectedPtr(net string) *string {
	switch net {
	case planner.NetTCP:
		return &l.view.TCP.Selected
	case planner.NetUDP:
		return &l.view.UDP.Selected
	}
	return &l.view.CtlSelected
}

// kickStats starts the statistics read: its own read-only job, never part of
// the sync transaction (which ends with its final generation check). At most one
// runs; the owner applies it only when it finished, succeeded and its generation
// is still the current one (handleResult).
func (l *Loop) kickStats(now time.Time) {
	if l.statsInflight || now.Sub(l.lastStats) < StatsEvery {
		return
	}
	l.lastStats, l.statsInflight = now, true
	rd := l.d.XrayR
	l.submit(job{cls: clsCtl, kind: resStats, gen: l.gen, ctx: l.genCtx, run: func(ctx context.Context) workResult {
		c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
		defer cancel()
		st, err := rd.QueryStats(c, "outbound>>>")
		return workResult{stats: st, err: err}
	}})
}

func (l *Loop) takeStats(st []xrayapi.Stat) {
	up, dn := map[string]int64{}, map[string]int64{}
	for _, s := range st {
		p := strings.Split(s.Name, ">>>") // outbound>>>tag>>>traffic>>>uplink
		if len(p) != 4 || p[0] != "outbound" {
			continue
		}
		switch p[3] {
		case "uplink":
			up[p[1]] = s.Value
		case "downlink":
			dn[p[1]] = s.Value
		}
	}
	l.outUp, l.outDn, l.statsGen = up, dn, l.gen.Xray
}

func (l *Loop) refuseOnce(key, detail string) {
	if l.refused[key] {
		return
	}
	l.refused[key] = true
	l.event(state.Event{Kind: state.KindError, Reason: "override", Detail: detail})
}

// ctlUnknownWait bounds how long the ctl machine waits for the first known
// control-health sample before starting without adoption.
const ctlUnknownWait = 60 * time.Second

// ---- ctl machine -----------------------------------------------------------

// maybeStartCtl starts the ctl machine once the owner knows everything it
// decides on: the balancers were read, the outbound set is known and
// tailscaled reported control health (never start on an unknown health: a
// started machine would cancel its first step on a stale "connected").
func (l *Loop) maybeStartCtl(now time.Time) {
	if l.ctl == nil || l.ctlStarted || !l.ready || !l.outboundsOK || !l.leasesReadable() {
		return
	}
	if l.d.TS != nil && l.ctlHealth == ctlUnknown {
		// Wait for a sample with known control health. After ctlUnknownWait the
		// machine starts as if control were disconnected (no adoption: last-good
		// is applied).
		if l.ctlWaitAt.IsZero() {
			l.ctlWaitAt = now
		}
		if now.Sub(l.ctlWaitAt) < ctlUnknownWait {
			return
		}
		l.event(state.Event{Kind: state.KindError, Net: "ctl", Reason: "ctl-health-unknown",
			Detail: "tailscaled control health unknown for " + ctlUnknownWait.String() + ": starting without adoption"})
	}
	l.ctlStarted = true
	l.exec(l.ctl.Start(l.d.CtlLastGood, l.actualTag("ctl"), l.ctlHealth == ctlConnected), now)
}

func (l *Loop) ctlTick(now time.Time) {
	if l.ctl == nil || !l.ctlStarted {
		return
	}
	l.exec(l.ctl.Tick(planner.CtlInput{Connected: l.ctlHealth == ctlConnected, Since: l.ctlSince}, now), now)
	// Recheck readiness after cancellation decisions: an acquisition can have
	// returned before the session became ready, leaving a step waiting.
	l.ctlResume(nil, now)
	if at, ok := l.ctl.NextWake(); ok {
		l.sched.Add("ctl", at, nil)
	}
}

// ctlOverride applies one rotation step. Shadow only simulates it. A step
// onto the utri-socks path first takes the ctl lease and waits for the session
// to be ready (ctlAwaitUtri): Xray must never route coordination into a
// session that is stopping or not yet up.
func (l *Loop) ctlOverride(a planner.CtlOverride, now time.Time) {
	switch {
	case l.mode.Shadow:
		l.view.CtlSelected = a.Tag
		l.ctlDone(a, true, now)
	case !l.outboundsOK || !l.outbounds[a.Tag] || l.cfg.IsTailnet(a.Tag):
		l.refuseOnce("ctl:"+a.Tag, "ctl step refused: "+a.Tag)
		l.ctlDone(a, false, now)
	case a.Tag == l.utriTag():
		l.ctlWait = &a
		l.syncLeases(now) // the pending step wants the ctl lease
		l.ctlResume(nil, now)
	default:
		l.ctlWrite(a, now)
	}
}

// ctlResume continues a step waiting for utri-socks. err is the outcome of an
// acquisition (nil: it became ready, or the call only re-checks).
func (l *Loop) ctlResume(err error, now time.Time) {
	a := l.ctlWait
	if a == nil {
		return
	}
	if l.ctl == nil || l.ctl.Pending == nil || l.ctl.Pending.Step != a.Step {
		l.ctlWait = nil // superseded
		return
	}
	switch {
	case err != nil:
		l.ctlWait = nil
		l.refuseOnce("ctl:"+a.Tag+":utri", "ctl step refused, utri-socks not ready: "+err.Error())
		l.ctlDone(*a, false, now)
	case l.leases.inflight == 0 && l.utri.Status().State == "ready":
		l.ctlWait = nil
		l.ctlWrite(*a, now)
	}
}

// ctlPending is a ctl step whose override the sync has not settled yet.
type ctlPending struct {
	step     planner.CtlOverride
	prevWant string
}

// ctlWrite makes the step's tag the ctl want and asks for a sync. The outcome
// reaches the machine from the sync result (ctlStepOutcome), not from here.
// An acknowledged write does not restart xray-ts: tailscaled re-dials a dead
// long-poll by itself and the new dial follows the override. The machine
// escalates with one restart if control is still down after ctl_restart_after
// (planner.CtlRestart).
func (l *Loop) ctlWrite(a planner.CtlOverride, now time.Time) {
	b := l.bals["ctl"]
	if l.ctlStep == nil {
		// Never an empty previous want when something is known: a cancelled step
		// restores it, and "" would make later syncs read-only for ctl.
		prev := b.want
		if t := l.actualTag("ctl"); prev == "" && l.ctl != nil && l.ctl.InRotation(t) {
			prev = t
		}
		l.ctlStep = &ctlPending{step: a, prevWant: prev}
	} else {
		l.ctlStep.step = a
	}
	b.want = a.Tag
	l.kickSync(now)
}

// ctlDone records the step's outcome and reports it to the machine.
func (l *Loop) ctlDone(a planner.CtlOverride, ok bool, now time.Time) {
	l.event(state.Event{Kind: state.KindCtl, Net: "ctl", To: a.Tag, Reason: fmt.Sprintf("step=%d applied=%v shadow=%v", a.Step, ok, l.mode.Shadow)})
	if ok {
		l.exec(l.ctl.Acked(a.Step, now), now)
	} else {
		l.exec(l.ctl.Refused(a.Step, now), now)
	}
}
