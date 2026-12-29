package planner

import (
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// Next returns the actions the owner should execute now. It never mutates v.
func Next(v View, now time.Time) []Action {
	var out []Action
	id := v.NextRoundID
	if id == 0 {
		id = 1
	}
	for _, ns := range []*NetView{&v.TCP, &v.UDP} {
		if len(ns.Chain) == 0 {
			continue
		}
		if ns.Net == NetUDP && v.udpFollowsTCPOut(out) {
			// TCP leaves fail-open in this batch: UDP leaves direct in the same
			// batch, independent of UDP probe results (PA-F3). UDP is listed
			// BEFORE TCP's move: UDP is direct only while TCP is, so on the way
			// out UDP leaves first (the executor also holds TCP's write until
			// UDP's succeeded).
			udp := v.doSwitch(ns, v.udpReturnTarget(ns, now), SwitchFailOpenRecover, nil)
			out = insertBeforeTCPLeave(out, udp, v.Cfg.FailOpen)
			continue
		}
		out = v.nextNet(ns, now, out, &id)
	}
	return out
}

// insertBeforeTCPLeave inserts ins in front of the Switch that moves TCP out
// of fail-open (after its CloseRound, which stays attached to the TCP side).
func insertBeforeTCPLeave(out, ins []Action, failOpen string) []Action {
	for i, a := range out {
		if s, ok := a.(Switch); ok && s.Net == NetTCP && s.From == failOpen && s.To != failOpen {
			res := append([]Action(nil), out[:i]...)
			res = append(res, ins...)
			return append(res, out[i:]...)
		}
	}
	return append(out, ins...)
}

// udpFollowsTCPOut reports whether out moves TCP out of fail-open while UDP
// is still direct.
func (v *View) udpFollowsTCPOut(out []Action) bool {
	if !v.inFailOpen(&v.UDP) {
		return false
	}
	for _, a := range out {
		if s, ok := a.(Switch); ok && s.Net == NetTCP && s.From == v.Cfg.FailOpen && s.To != v.Cfg.FailOpen {
			return true
		}
	}
	return false
}

func (v *View) nextNet(ns *NetView, now time.Time, out []Action, id *uint64) []Action {
	if ns.Net == NetUDP {
		tcp := &v.TCP
		if v.inFailOpen(tcp) && !v.inFailOpen(ns) && ns.LeftEpisode != tcp.Episode {
			// UDP goes direct only while TCP is in fail-open.
			return v.doSwitch(ns, v.Cfg.FailOpen, SwitchFailOpen, out)
		}
	}
	if ns.Net == NetUDP && v.inFailOpen(ns) && !v.inFailOpen(&v.TCP) {
		// UDP is direct only while TCP is in fail-open: follow TCP back.
		return v.doSwitch(ns, v.udpReturnTarget(ns, now), SwitchFailOpenRecover, out)
	}
	switch {
	case v.inFailOpen(ns):
		return v.nextFailOpen(ns, now, out, id)
	case ns.Round != nil:
		out = v.heldAlert(ns, now, out)
		return v.nextRound(ns, now, out, id)
	}
	out = v.heldAlert(ns, now, out)
	out = v.localAlert(ns, now, out)
	return v.nextSteady(ns, now, out, id)
}

// ---- steady state --------------------------------------------------------

// udpReturnTarget picks the VPN path UDP returns to when TCP left fail-open:
// the highest-ranked path with a fresh pass (round result or ledger), else the
// highest eligible one. The normal UDP round machinery takes over from there.
func (v *View) udpReturnTarget(ns *NetView, now time.Time) string {
	order := v.Order(ns)
	for _, p := range order {
		if _, bad := v.KernelRejected[p.Tag]; bad {
			continue
		}
		if ns.Round != nil {
			if res, ok := ns.Round.Results[p.Tag]; ok && res.Class == health.ClassOK && v.fresh(res, now) {
				return p.Tag
			}
		}
		if last, ok := p.Ledger.Last(); ok && last.Class == health.ClassOK && last.Gen.Same(v.Gen) && now.Sub(last.At) <= v.Params.MaxAge {
			return p.Tag
		}
	}
	for _, p := range order {
		if !v.rejected(p) && p.Eligible(now) {
			return p.Tag
		}
	}
	for _, p := range order {
		if _, bad := v.KernelRejected[p.Tag]; !bad {
			return p.Tag
		}
	}
	return order[0].Tag
}

func (v *View) tcpHealthy() bool {
	t := &v.TCP
	if v.inFailOpen(t) || t.Round != nil {
		return false
	}
	p := t.path(t.Selected)
	return p != nil && p.State != health.Failed && !p.Degraded
}

func (v *View) trigger(ns *NetView, p *health.Path, now time.Time) (RoundKind, bool) {
	_, failStreak := p.Ledger.Streak()
	latest, have := p.Ledger.Latest()
	_, kernelBad := v.KernelRejected[p.Tag]
	kernelBad = kernelBad && !v.held(p.Tag, now)
	// answered: the newest TCP result is neither a pass nor down (target or
	// local): the path carried the request or the probe could not judge, so a
	// down streak behind it is no reason to open another round.
	answered := ns.Net == NetTCP && have && latest.Class != health.ClassOK && !health.CountsAsDown(latest)
	switch {
	case kernelBad:
		return RoundFailover, true
	case p.State == health.Failed && failStreak >= v.Params.FailStreak:
		return RoundFailover, !answered
	case p.State == health.Failed && v.freshOutage(p, latest, have):
		// Marked Failed by an old failure ratio, but the path had been stable
		// (a run of passes) and the newest result is down: a path that went
		// silent, not an intermittent one (R3 L2).
		return RoundFailover, !answered
	case p.State == health.Failed:
		return RoundFlaky, true
	case have && failStreak >= 1 && health.CountsAsDown(latest) && latest.Gen.Same(v.Gen):
		return RoundFailover, true
	case ns.Net == NetUDP && ns.UDPTimeouts >= v.udpTimeoutN(p.Tag) && v.tcpHealthy():
		return RoundUDPTimeout, true
	}
	return 0, false
}

// udpTimeoutN is how many UDP timeouts move UDP off tag: one for a wg path
// that TCP has left and finds down, else UDPTimeoutN.
func (v *View) udpTimeoutN(tag string) int {
	if t := v.TCP.path(tag); t != nil && v.TCP.Selected != tag && v.isWG(tag) {
		latest, have := t.Ledger.Latest()
		if have && latest.Gen.Same(v.Gen) { // newer than the state
			if health.CountsAsDown(latest) {
				return 1
			}
			if vd := classVerdict(latest.Net, latest.Class); vd == VerdictUp || vd == VerdictAlive {
				return UDPTimeoutN
			}
		}
		if t.State == health.Failed || t.State == health.Backoff {
			return 1
		}
	}
	return UDPTimeoutN
}

// freshOutage reports a down newest result right after a stable run of passes
// (at least FailStreak). Intermittent paths alternate, so their pass runs are
// short; a stale failure ratio from an earlier outage does not make this one
// "flaky".
func (v *View) freshOutage(p *health.Path, latest health.Observation, have bool) bool {
	if !have || !health.CountsAsDown(latest) || !latest.Gen.Same(v.Gen) {
		return false
	}
	_, failRun := p.Ledger.Streak()
	return failRun >= 1 && p.Ledger.PrevRun() >= v.Params.FailStreak
}

func (v *View) nextSteady(ns *NetView, now time.Time, out []Action, id *uint64) []Action {
	active := ns.path(ns.Selected)
	if active == nil {
		return out
	}
	if kind, ok := v.trigger(ns, active, now); ok {
		rid := *id
		*id++
		tmp := *ns
		tmp.Round = v.newRound(ns, kind, rid, now)
		out = append(out, OpenRound{Net: ns.Net, Kind: kind, ID: rid, Active: ns.Selected})
		return v.nextRound(&tmp, now, out, id)
	}

	// Active probe.
	if !ns.busy(active.Tag) && !v.unprobeable(active.Tag) {
		if !now.Before(ns.NextActive) {
			out = append(out, v.probe(ns, active.Tag, ReasonActive, 0))
		} else {
			out = append(out, ScheduleAt{ns.Net, ns.NextActive, "active"})
		}
	}

	// Bursts: switch to the highest path whose whole burst passed.
	ar := v.rank(ns, active.Tag)
	var best *Burst
	for _, b := range ns.Bursts {
		if b.Passes >= b.Need && v.burstLive(ns, b, now) && v.burstOutranks(ns, b, ar) {
			if best == nil || v.rank(ns, b.Path) < v.rank(ns, best.Path) {
				best = b
			}
		}
	}
	if best != nil && !v.deferToHigherBurst(ns, best, now) {
		reason := SwitchFailback
		if bp := ns.path(best.Path); v.DERPRelay && active.Tailnet && bp != nil && !bp.Tailnet && !v.isLastResort(bp.Tag) {
			reason = SwitchDERPDemote // the relayed peer ranks Tailnet below this path
		}
		return v.doSwitch(ns, best.Path, reason, out)
	}
	for _, b := range ns.Bursts {
		switch {
		case b.Passes >= b.Need || ns.busy(b.Path) || !v.burstLive(ns, b, now) || !v.burstOutranks(ns, b, ar):
		case !now.Before(b.NextAt):
			out = append(out, v.probe(ns, b.Path, ReasonBurst, 0))
		default:
			out = append(out, ScheduleAt{ns.Net, b.NextAt, "burst"})
		}
	}

	// Recovery tick: every eligible higher path not in back-off, in parallel.
	if ns.RecoveryOpen > 0 {
		return out
	}
	var wake time.Time
	hasHigher := false
	due := ns.recoveryDue()
	if now.Before(due) {
		for _, p := range v.Order(ns) {
			if v.rank(ns, p.Tag) < ar {
				hasHigher = true
			}
		}
		if hasHigher {
			out = append(out, ScheduleAt{ns.Net, due, "recovery"})
		}
		return out
	}
	for _, p := range v.Order(ns) {
		if v.rank(ns, p.Tag) >= ar {
			break
		}
		hasHigher = true
		if v.testable(p, now, false) {
			if !v.burstActive(ns, p.Tag, now) && !ns.busy(p.Tag) {
				out = append(out, v.probe(ns, p.Tag, ReasonRecovery, 0))
			}
		} else if p.State == health.Backoff && (wake.IsZero() || p.BackoffUntil.Before(wake)) {
			wake = p.BackoffUntil
		}
	}
	if hasHigher && !wake.IsZero() {
		out = append(out, ScheduleAt{ns.Net, wake, "recovery-backoff"})
	}
	return out
}

// activeDown reports whether the active path counts as failed for selection:
// Failed by health, rejected by the gate, or a completed fail streak (an
// Unavailable path never reaches Failed, its ledger still records failures).
func (v *View) activeDown(p *health.Path, now time.Time) bool {
	if p.State == health.Failed || v.rejected(p) || v.misrouted(p, now) {
		return true
	}
	_, fs := p.Ledger.Streak()
	return fs >= v.Params.FailStreak
}

func (v *View) probe(ns *NetView, tag string, r ProbeReason, rid uint64) ProbeAction {
	return ProbeAction{Net: ns.Net, Path: tag, Reason: r, RoundID: rid, Gen: v.Gen}
}

// ---- rounds --------------------------------------------------------------

// misrouted reports a gate rejection that later probe classes must not
// dilute: the kernel route check failed, or an egress-identity leak is still
// sticky on the path (Path.LeakUntil: a target-class probe over the leak does
// not erase it).
func (v *View) misrouted(p *health.Path, now time.Time) bool {
	if _, bad := v.KernelRejected[p.Tag]; bad {
		return true
	}
	return p.Misrouted(now)
}

func (v *View) hasFresh(r *Round, p *health.Path, now time.Time) bool {
	res, ok := r.Results[p.Tag]
	return ok && v.fresh(res, now)
}

func (v *View) fresh(res Result, now time.Time) bool { return now.Sub(res.At) <= v.Params.MaxAge }

// dispatch probes the members whose verdict is still pending; it reports
// whether any member is still unresolved (probe sent, in flight, or waiting
// for utri). A member that may not be tested now (back-off, gate) is not
// waited for, except a rejected one whose probe is still in flight.
func (v *View) dispatch(ns *NetView, r *Round, now time.Time, members []*health.Path, reason ProbeReason, ib bool, out []Action) ([]Action, bool) {
	pending := false
	for _, p := range members {
		if vd, _ := v.memberVerdict(ns, r, p, now); vd != VerdictPending {
			continue
		}
		if !v.testable(p, now, ib) {
			if v.rejected(p) && ns.busy(p.Tag) {
				pending = true // in-flight probe of a rejected member still decides
			}
			continue
		}
		pending = true
		if ns.busy(p.Tag) {
			continue
		}
		if v.isUtri(p.Tag) && v.Utri.State != UtriReady {
			continue // the prewarm lease (Leases) brings the session up
		}
		out = append(out, v.probe(ns, p.Tag, reason, r.ID))
	}
	return out, pending
}

func (v *View) candidates(ns *NetView) []*health.Path {
	var c []*health.Path
	for _, p := range v.Order(ns) {
		if p.Tag != ns.Selected {
			c = append(c, p)
		}
	}
	return c
}

// failoverWaitUntil is how long a failover round waits for a higher-ranked
// candidate that has no result yet: one probe budget (plus slack) from the
// dispatch. After that a passing lower-ranked candidate wins.
func (v *View) failoverWaitUntil(r *Round) time.Time {
	return r.TestAt.Add(time.Duration(v.Cfg.Intervals.ProbeBudget)*time.Second + failoverWaitSlack)
}

// best returns the highest-ranked candidate that passed in this round (fresh;
// a round never outlives its epoch). It declines while a higher-ranked
// testable candidate still lacks a result: without bound for the other round
// kinds, until failoverWaitUntil for a failover (R-L1: the first passing
// candidate must not win over a higher-ranked one that is about to answer).
func (v *View) best(ns *NetView, r *Round, now time.Time) (*health.Path, bool) {
	wait := r.Kind != RoundFailover || now.Before(v.failoverWaitUntil(r))
	for _, p := range v.candidates(ns) {
		switch vd, _ := v.memberVerdict(ns, r, p, now); vd {
		case VerdictUp:
			return p, true
		case VerdictPending:
			if wait && v.testable(p, now, false) {
				return nil, false
			}
		}
	}
	return nil, false
}

func (v *View) closeRound(ns *NetView, why string, out []Action) []Action {
	return append(out, CloseRound{ns.Net, ns.Round.ID, why})
}

// doSwitch emits CloseRound (if any) and the Switch.
func (v *View) doSwitch(ns *NetView, to string, reason SwitchReason, out []Action) []Action {
	var rid uint64
	if ns.Round != nil {
		rid = ns.Round.ID
		out = append(out, CloseRound{ns.Net, rid, "switch"})
	}
	return append(out, Switch{Net: ns.Net, From: ns.Selected, To: to, Reason: reason, RoundID: rid, Gen: v.Gen})
}

// alertOnce asks for an alert; the owner raises it once per net, round and kind.
func (v *View) alertOnce(ns *NetView, r *Round, kind, detail string, out []Action) []Action {
	return append(out, Alert{Net: ns.Net, Kind: kind, Detail: detail, RoundID: r.ID})
}

func (v *View) nextRound(ns *NetView, now time.Time, out []Action, id *uint64) []Action {
	r := ns.Round
	active := ns.path(ns.Selected)
	if active == nil {
		return out
	}
	if r.Kind == RoundFlaky {
		if active.State != health.Failed {
			// The selected path passed again: the demotion is over.
			return append(out, CloseRound{ns.Net, r.ID, "recovered"})
		}
		if kind, ok := v.trigger(ns, active, now); ok && kind == RoundFailover {
			// The streak completed: continue as a normal failover round
			// (fail-open capable).
			out = append(out, CloseRound{ns.Net, r.ID, "converted"})
			tmp := *ns
			tmp.Round = nil
			return v.nextSteady(&tmp, now, out, id)
		}
		// Keep testing the selected path at the fast cadence.
		switch {
		case ns.busy(active.Tag), v.unprobeable(active.Tag):
		case !now.Before(ns.NextActive):
			out = append(out, v.probe(ns, active.Tag, ReasonActive, 0))
		default:
			out = append(out, ScheduleAt{ns.Net, ns.NextActive, "active"})
		}
	}
	cands := v.candidates(ns)
	pending := false
	if !now.Before(r.TestAt) {
		out, pending = v.dispatch(ns, r, now, cands, ReasonCandidate, false, out)
	} else {
		out = append(out, ScheduleAt{ns.Net, r.TestAt, "round-test"})
		pending = true
	}

	if v.held(active.Tag, now) {
		// The tunnel of the selected path is being repaired: decide nothing.
		return append(out, ScheduleAt{ns.Net, v.Repair.Until, "repair"})
	}
	confirmed, confirmCls := r.ConfirmDone, r.ConfirmCls
	if !confirmed && v.unprobeable(active.Tag) {
		// No probe can confirm a rejected tunnel: it is down.
		confirmed, confirmCls = true, health.ClassPath
	}
	if r.Kind == RoundFailover && !confirmed {
		switch {
		case ns.busy(active.Tag):
		case !now.Before(r.ConfirmAt):
			out = append(out, v.probe(ns, active.Tag, ReasonConfirm, r.ID))
		default:
			out = append(out, ScheduleAt{ns.Net, r.ConfirmAt, "confirm"})
		}
		return out
	}
	if r.Kind == RoundFailover {
		cd := classVerdict(ns.Net, confirmCls)
		if cd != VerdictUp && v.misrouted(active, now) {
			// The control works over the leak, so the confirmation probe of a
			// misrouted selected path alternates with target-class results.
			cd = VerdictDown
		}
		switch cd {
		case VerdictUp:
			return v.closeRound(ns, "false-alarm", out)
		case VerdictAlive:
			// The transport is proven: the selected path stays, the target
			// failure alert (owner) already told the operator.
			out = v.alertOnce(ns, r, "confirm-transport-alive", fmt.Sprintf("%s confirmation %s: transport alive, holding %s", active.Tag, confirmCls, active.Tag), out)
			return v.closeRound(ns, "transport-alive", out)
		case VerdictNoEvidence:
			out = v.alertOnce(ns, r, "confirm-local", fmt.Sprintf("%s confirmation %s: local condition, holding %s", active.Tag, confirmCls, active.Tag), out)
			return v.closeRound(ns, "local", out)
		}
		if !v.activeDown(active, now) { // fail_streak not reached: confirm again
			return append(out, RestartRound{ns.Net, r.ID, now.Add(v.Cfg.Intervals.Fast.D()), true})
		}
		out = append(out, MarkDown{Net: ns.Net})
	}

	if p, ok := v.best(ns, r, now); ok {
		// During a shared outage the active probe can start before recovery
		// and time out after a candidate passes. Confirm once with a probe
		// scheduled no earlier than that pass before abandoning the path.
		if r.Kind == RoundFailover && v.wanDownRecently(now) && !v.misrouted(active, now) && r.ConfirmAt.Before(r.Results[p.Tag].At) {
			return append(out, RestartRound{ns.Net, r.ID, now, true})
		}
		reason := SwitchFailover
		if r.Kind == RoundFlaky {
			reason = SwitchFlaky
		}
		return v.doSwitch(ns, p.Tag, reason, out)
	}
	if pending {
		if wake := v.failoverWaitUntil(r); r.Kind == RoundFailover && now.Before(wake) {
			out = append(out, ScheduleAt{ns.Net, wake, "failover-wait"})
		}
		return out
	}
	// No candidate passed and none is outstanding.
	if r.Kind == RoundFailover && ns.Net == NetTCP {
		return v.failOpenStage(ns, r, now, out)
	}
	out = v.alertOnce(ns, r, "no-candidate", fmt.Sprintf("%s round: no %s path passed; holding %s", ns.Net, ns.Net, ns.Selected), out)
	return append(out, RestartRound{ns.Net, r.ID, now.Add(v.Cfg.Intervals.Active.D()), false})
}

// failOpenStage is the fail-open decision of a failover round on TCP: the
// selected path is confirmed down and no candidate passed. It reuses the
// round's results, probes only the members that have none (ignoring back-off)
// and decides on the member verdicts and the router checks:
//
//	any member up                      switch to it
//	pending member                     wait
//	!X or !I (local Xray / probe-in)   hold, local-down alert
//	any member alive or no evidence    hold, fail-open-blocked alert
//	direct-WAN check stale             run it, wait
//	direct-WAN check failed            hold (wan-down)
//	otherwise                          TCP and UDP go direct
func (v *View) failOpenStage(ns *NetView, r *Round, now time.Time, out []Action) []Action {
	members := v.Order(ns)
	// A kernel-rejected or leaking member is resolved without a probe: never
	// wait for (or send) one.
	var live []*health.Path
	for _, p := range members {
		if !v.misrouted(p, now) {
			live = append(live, p)
		}
	}
	out, _ = v.dispatch(ns, r, now, live, ReasonFailOpen, true, out)
	pending, blocked := false, false
	for _, p := range members {
		switch vd, _ := v.memberVerdict(ns, r, p, now); vd {
		case VerdictUp:
			return v.doSwitch(ns, p.Tag, SwitchFailover, out)
		case VerdictPending:
			pending = true
		case VerdictAlive, VerdictNoEvidence:
			blocked = true
		}
	}
	if pending {
		return out
	}
	verdicts := joinVerdicts(v.verdictList(ns, r, now))
	hold := func(out []Action) []Action {
		return append(out, RestartRound{ns.Net, r.ID, now.Add(v.Cfg.Intervals.Fast.D()), false})
	}
	if v.RouterCheck {
		if x, i := v.routerOK(now); !x || !i {
			var failed []string
			if !x {
				failed = append(failed, "xray-api")
			}
			if !i {
				failed = append(failed, "probe-inbound")
			}
			out = append(out, Alert{Net: ns.Net, Kind: LocalDownAlert, Detail: fmt.Sprintf("%s: %s; %s; fail-open held", ns.Net, strings.Join(failed, "+"), verdicts)})
			return hold(out)
		}
	}
	if blocked {
		out = v.alertOnce(ns, r, "fail-open-blocked", verdicts, out)
		return hold(out)
	}
	if v.WANCheck {
		// Silence on every path is also what a dead uplink of this router looks
		// like. One direct-WAN check, only here, tells them apart.
		fresh := v.WAN.Known && now.Sub(v.WAN.At) <= WANFreshFor
		switch {
		case !fresh && v.WANInflight:
			return append(out, ScheduleAt{ns.Net, now.Add(time.Second), "wan-check"})
		case !fresh:
			return append(out, CheckWAN{}, ScheduleAt{ns.Net, now.Add(time.Second), "wan-check"})
		case !v.WAN.OK:
			// Local problem: the round's path evidence is void; retry next round.
			out = append(out, WANDown{Net: ns.Net, Detail: fmt.Sprintf("%s; fail-open held", verdicts)})
			return hold(out)
		}
	}
	out = v.doSwitch(ns, v.Cfg.FailOpen, SwitchFailOpen, out)
	if u := &v.UDP; !v.inFailOpen(u) && len(u.Chain) > 0 {
		out = v.doSwitch(u, v.Cfg.FailOpen, SwitchFailOpen, out)
	}
	return out
}

// dispatchLeaked probes, in a fail-open recovery round, the members that are
// down only because of the sticky egress-leak evidence (Path.LeakUntil): the
// leak was seen while the path carried traffic, and only a clean pass (or a
// new generation) clears it, so without a probe a repaired path would stay
// down until max_age. A kernel-rejected member is not probed (it stays down
// whatever the data says) until its route check reports OK. It reports whether
// such a member still awaits its result.
func (v *View) dispatchLeaked(ns *NetView, r *Round, now time.Time, out []Action) ([]Action, bool) {
	pending := false
	for _, p := range v.Order(ns) {
		if _, bad := v.KernelRejected[p.Tag]; bad || !p.Misrouted(now) || v.hasFresh(r, p, now) || !v.testable(p, now, false) {
			continue
		}
		pending = true
		if ns.busy(p.Tag) || (v.isUtri(p.Tag) && v.Utri.State != UtriReady) {
			continue
		}
		out = append(out, v.probe(ns, p.Tag, ReasonFailOpen, r.ID))
	}
	return out, pending
}

// bestFailOpen is the first passing member of a fail-open recovery round: it
// leaves direct at once, without waiting for higher-ranked probes (ADR 4).
// One exception (R3 L1): with a relayed hub peer the Tailnet paths rank
// below the other paths, and a passing Tailnet path waits, for at most one
// probe budget from the dispatch (failoverWaitUntil), for a higher-ranked
// non-Tailnet member that is still being tested. Without it the recovery
// would land on a relayed Tailnet path and be demoted only at the next Vision
// test, minutes later.
func (v *View) bestFailOpen(ns *NetView, r *Round, now time.Time) (*health.Path, bool) {
	wait := v.DERPRelay && now.Before(v.failoverWaitUntil(r))
	for _, p := range v.candidates(ns) {
		switch vd, _ := v.memberVerdict(ns, r, p, now); vd {
		case VerdictUp:
			if wait && p.Tailnet && v.pendingAbove(ns, r, p, now) {
				return nil, false
			}
			return p, true
		}
	}
	return nil, false
}

// pendingAbove reports a non-Tailnet member ranked above p that has no result
// yet and may be probed (a back-off is ignored: see dispatch in nextFailOpen).
func (v *View) pendingAbove(ns *NetView, r *Round, p *health.Path, now time.Time) bool {
	for _, q := range v.candidates(ns) {
		if q == p {
			return false
		}
		if q.Tailnet {
			continue
		}
		if vd, _ := v.memberVerdict(ns, r, q, now); vd == VerdictPending && v.testable(q, now, true) {
			return true
		}
	}
	return false
}

// heldAlert raises selected-down-held when the selected TCP path has been
// confirmed down for HeldAfter and the net is still not in fail-open, unless
// the direct WAN is down (then it is a local outage, wan-down says so). The
// owner rate-limits it.
func (v *View) heldAlert(ns *NetView, now time.Time, out []Action) []Action {
	if ns.Net != NetTCP || ns.DownSince.IsZero() || now.Sub(ns.DownSince) < HeldAfter || v.wanDownRecently(now) {
		return out
	}
	if sp := ns.path(ns.Selected); sp != nil {
		if l, ok := sp.Ledger.Latest(); ok && l.Gen.Same(v.Gen) {
			if vd := classVerdict(ns.Net, l.Class); vd == VerdictAlive || vd == VerdictUp {
				return out // the transport works: not a down path
			}
		}
	}
	detail := fmt.Sprintf("%s down for %ds, no fail-open: %s", ns.Selected, int(now.Sub(ns.DownSince).Seconds()), v.routerSummary(now))
	detail += "; " + joinVerdicts(v.verdictList(ns, v.latestRound(ns), now))
	return append(out, Alert{Net: ns.Net, Kind: SelectedDownHeldAlert, Detail: detail})
}

// localAlert raises local-down when the newest TCP result of the selected path
// is a local, unjudgeable one (the probe inbound or curl is broken): the path
// is kept, the active probe runs at the fast cadence and the operator is told.
// The owner rate-limits it to once per 10 minutes.
func (v *View) localAlert(ns *NetView, now time.Time, out []Action) []Action {
	if ns.Net != NetTCP || v.inFailOpen(ns) {
		return out
	}
	sp := ns.path(ns.Selected)
	if sp == nil {
		return out
	}
	l, ok := sp.Ledger.Latest()
	if !ok || !l.Gen.Same(v.Gen) || !v.fresh(Result{At: l.At}, now) || classVerdict(ns.Net, l.Class) != VerdictNoEvidence {
		return out
	}
	return append(out, Alert{Net: ns.Net, Kind: LocalDownAlert, Detail: fmt.Sprintf("%s: %s (%s); %s; selected path kept", ns.Net, l.Class, l.Reason, v.routerSummary(now))})
}

// ---- fail-open mode ------------------------------------------------------

func (v *View) nextFailOpen(ns *NetView, now time.Time, out []Action, id *uint64) []Action {
	if ns.Round == nil {
		if now.Before(ns.NextFailOpenRound) {
			return append(out, ScheduleAt{ns.Net, ns.NextFailOpenRound, "failopen-round"})
		}
		rid := *id
		*id++
		tmp := *ns
		tmp.Round = v.newRound(ns, RoundFailOpenRecover, rid, now)
		out = append(out, OpenRound{Net: ns.Net, Kind: RoundFailOpenRecover, ID: rid, Active: ns.Selected})
		ns = &tmp
	}
	r := ns.Round
	out, pending := v.dispatch(ns, r, now, v.Order(ns), ReasonFailOpen, v.DERPRelay, out)
	var leakPending bool
	out, leakPending = v.dispatchLeaked(ns, r, now, out)
	pending = pending || leakPending
	// ADR 4: leave fail-open on the FIRST passing VPN test (no waiting for
	// higher-ranked probes, unlike ordinary fail-back).
	if p, ok := v.bestFailOpen(ns, r, now); ok {
		return v.doSwitch(ns, p.Tag, SwitchFailOpenRecover, out)
	}
	if !pending {
		return v.closeRound(ns, "no-pass", out)
	}
	return out
}

// burstOutranks reports whether the burst's path still outranks the active
// path (rank ar) in the CURRENT ordering and may be selected. A burst records
// the DERP flag at completion of its first probe, so the ordering can have
// changed while that probe was in flight; the rank is therefore re-checked
// here, at decision time, rather than trusted from the burst.
func (v *View) burstOutranks(ns *NetView, b *Burst, ar int) bool {
	p := ns.path(b.Path)
	return p != nil && v.rank(ns, b.Path) < ar && !v.rejected(p)
}

// BurstTieWait bounds how long a completed burst waits for a higher path whose
// own burst is under way: one spacing plus one probe budget, rounded up.
const BurstTieWait = 30 * time.Second

// deferToHigherBurst reports that a higher-ranked path has a live burst with
// at least one pass that is still running (it is tested in parallel with best
// in the same recovery tick, e.g. ts-exit and ts-nano), so best's completion
// is a near tie, not a verdict. The switch waits at most BurstTieWait after
// best's last pass; the higher burst either completes (and wins), fails (is
// dropped) or the wait lapses, so fail-back is never held up for long.
func (v *View) deferToHigherBurst(ns *NetView, best *Burst, now time.Time) bool {
	if now.Sub(best.LastPass) >= BurstTieWait {
		return false
	}
	for _, b := range ns.Bursts {
		if _, bad := v.KernelRejected[b.Path]; bad {
			continue
		}
		if b != best && b.Passes > 0 && b.Passes < b.Need && v.burstLive(ns, b, now) &&
			v.rank(ns, b.Path) < v.rank(ns, best.Path) {
			return true
		}
	}
	return false
}
