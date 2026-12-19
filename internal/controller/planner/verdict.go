package planner

import (
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// Verdict is what the evidence says about one member of a decision round.
type Verdict uint8

// Verdicts.
const (
	// VerdictPending: no usable evidence yet (a probe is or will be in flight).
	VerdictPending Verdict = iota
	// VerdictUp: a fresh pass.
	VerdictUp
	// VerdictAlive: the transport is proven (a target-class answer). The path
	// carries traffic, so fail-open would be wrong.
	VerdictAlive
	// VerdictNoEvidence: a local or unjudgeable result. It holds the decision.
	VerdictNoEvidence
	// VerdictDown: the path does not carry traffic.
	VerdictDown
)

var verdictNames = [...]string{"pending", "up", "alive", "no-evidence", "down"}

func (d Verdict) String() string {
	if int(d) < len(verdictNames) {
		return verdictNames[d]
	}
	return "invalid"
}

// classVerdict maps one probe class to its verdict on net: ok is up, a path
// failure is down, an unknown TCP result is down (a silent drop ends without a
// verdict), a target-class answer proves the transport, and local or UDP
// unknown results are no evidence.
func classVerdict(net string, c health.Class) Verdict {
	switch {
	case c == health.ClassOK:
		return VerdictUp
	case health.CountsAsDown(health.Observation{Net: net, Class: c}):
		return VerdictDown
	case c == health.ClassTarget:
		return VerdictAlive
	}
	return VerdictNoEvidence
}

// memberVerdict is the verdict of member p in round r at now (first matching
// row wins):
//
//	kernel route rejected                         down
//	a fresh pass in this round                    up
//	misrouted (sticky egress leak)                down
//	a fresh result in this round                  that result's verdict
//	self-check disabled                           no evidence (a config error)
//	Tailnet/utri gate rejected, no probe in flight down
//	utri not Ready, acquisition failed < max_age  down (any error, local ones too)
//	utri acquisition in flight                    pending, up to ready_timeout, then down
//	otherwise                                     pending
func (v *View) memberVerdict(ns *NetView, r *Round, p *health.Path, now time.Time) (Verdict, string) {
	if why, bad := v.KernelRejected[p.Tag]; bad {
		return VerdictDown, "kernel-route: " + why
	}
	res, have := r.Results[p.Tag]
	have = have && v.fresh(res, now)
	if have && res.Class == health.ClassOK {
		return VerdictUp, res.Reason
	}
	if v.misrouted(p, now) {
		return VerdictDown, "misrouted"
	}
	if have {
		return classVerdict(ns.Net, res.Class), res.Class.String() + ":" + res.Reason
	}
	if why, dis := v.SelfDisabled[p.Tag]; dis {
		return VerdictNoEvidence, "selfcheck-disabled(" + why + ")"
	}
	if v.rejected(p) {
		if ns.busy(p.Tag) {
			return VerdictPending, "probe in flight"
		}
		return VerdictDown, "gate-rejected"
	}
	if v.isUtri(p.Tag) && v.Utri.State != UtriReady {
		u := &v.Utri
		switch {
		case !u.FailAt.IsZero() && now.Sub(u.FailAt) <= v.Params.MaxAge && u.FailGen.Same(v.Gen):
			return VerdictDown, "acquire-failed"
		case u.Attempting && now.Sub(u.AttemptAt) <= v.Cfg.Utri.ReadyTimeout.D()+failoverWaitSlack:
			return VerdictPending, "acquiring"
		case u.Attempting:
			return VerdictDown, "utri-not-ready"
		}
	}
	return VerdictPending, ""
}

// verdictList renders "tag=verdict(reason)" for the members of a round.
func (v *View) verdictList(ns *NetView, r *Round, now time.Time) []string {
	var out []string
	for _, p := range v.Order(ns) {
		vd, why := v.memberVerdict(ns, r, p, now)
		s := p.Tag + "=" + vd.String()
		if why != "" {
			s += "(" + why + ")"
		}
		out = append(out, s)
	}
	return out
}

// routerSummary renders the X/I/W checks of a decision.
func (v *View) routerSummary(now time.Time) string {
	x, i := v.routerOK(now)
	w := "unknown"
	switch {
	case v.WAN.Known && now.Sub(v.WAN.At) <= WANFreshFor && v.WAN.OK:
		w = "ok"
	case v.WAN.Known && !v.WAN.OK:
		w = "down"
	}
	b := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "fail"
	}
	return fmt.Sprintf("X=%s I=%s W=%s", b(x), b(i), w)
}

func joinVerdicts(l []string) string { return strings.Join(l, " ") }

// UtriAcquireNow reports that a TCP failover round is waiting for the utri
// candidate and no acquisition failure is on record: the owner brings the
// session up at once instead of waiting out the host-key back-off. Once an
// attempt failed, the member counts as down (see memberVerdict) and the
// back-off applies again.
func (v *View) UtriAcquireNow(now time.Time) bool {
	t := &v.TCP
	r := t.Round
	if r == nil || r.Kind != RoundFailover || v.Utri.State == UtriReady || v.Utri.Attempting {
		return false
	}
	for _, p := range t.Chain {
		if p.Tag == t.Selected || !v.isUtri(p.Tag) {
			continue
		}
		if vd, _ := v.memberVerdict(t, r, p, now); vd == VerdictPending {
			return true
		}
	}
	return false
}

// latestRound is a synthetic round whose results are each member's newest
// observation of this generation, for reports that must not depend on the
// current round (a held round restarts with its results cleared).
func (v *View) latestRound(ns *NetView) *Round {
	r := &Round{Results: map[string]Result{}}
	for _, p := range ns.Chain {
		if o, ok := p.Ledger.Latest(); ok && o.Gen.Same(v.Gen) {
			r.Results[p.Tag] = Result{o.Class, o.Reason, o.At}
		}
	}
	return r
}
