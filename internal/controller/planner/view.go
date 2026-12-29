package planner

import (
	"math/rand"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/sched"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

// RoundKind is the kind of a decision round.
type RoundKind uint8

// Round kinds.
const (
	// RoundFailover is opened by the first path failure of the active path:
	// confirmation at +15 s plus candidate tests; may escalate to fail-open (TCP).
	RoundFailover RoundKind = iota
	// RoundFlaky is a ratio-based demotion: candidate tests, no confirmation.
	RoundFlaky
	// RoundUDPTimeout is a UDP VPN-to-VPN round after N UDP timeouts; never direct.
	RoundUDPTimeout
	// RoundFailOpenRecover tests VPN paths while the net is on the fail-open tag.
	RoundFailOpenRecover
)

// Result is one round member's evidence.
type Result struct {
	Class  health.Class
	Reason string
	At     time.Time
}

// Round is the evidence of one decision round (one generation).
type Round struct {
	ID          uint64
	Kind        RoundKind
	Active      string
	Gen         health.Gen
	OpenedAt    time.Time
	TestAt      time.Time // candidates are dispatched from here
	ConfirmAt   time.Time
	ConfirmDone bool
	ConfirmCls  health.Class
	Results     map[string]Result
}

// Burst is a fail-back burst of one higher path; its first pass counts.
type Burst struct {
	Path     string
	Need     int
	Passes   int
	NextAt   time.Time
	LastPass time.Time
	Epoch    uint64
	DERP     bool // the hub peer was relayed when the burst started
}

type inflight struct {
	Reason ProbeReason
	Round  uint64
}

// NetView is the planner state of one net (tcp or udp).
type NetView struct {
	Net string
	// Epoch counts the net's evidence epochs: it advances on every generation
	// change and every selection change. Rounds and bursts never outlive it.
	Epoch    uint64
	Chain    []*health.Path // config order
	Selected string
	Round    *Round
	Bursts   []*Burst

	// Cadence bookkeeping (zero time means due now).
	NextActive      time.Time
	FastAfterSwitch bool
	// LocalFast: the newest active probe of the selected path was a local
	// (no-evidence) result: probe at the fast cadence until it passes.
	LocalFast     bool
	NextRecovery  time.Time
	RecoveryOpen  int
	FailOpenSince time.Time
	// DownSince is when the selected path was first confirmed down (MarkDown);
	// zero while it is not. A Switch, a pass of the selected path or a new
	// generation clears it.
	DownSince         time.Time
	NextFailOpenRound time.Time

	// Episode counts TCP fail-open entries. LeftEpisode (UDP) is the TCP
	// episode in which UDP already left the fail-open tag, so it does not
	// bounce back into the same episode.
	Episode     uint64
	LeftEpisode uint64

	UDPTimeouts int
	Inflight    map[string]inflight
	LastSwitch  time.Time

	// LastEarlyRecovery is when the DERP-cleared trigger last pulled this
	// net's recovery tick forward (zero: never); see View.SetPeer.
	LastEarlyRecovery time.Time
	// recoverAt is the time from which a new tunnel flow or a change of the
	// speed swap wants a recovery tick (zero: none). Only the start of a tick
	// or a switch to the first path consumes it; NextRecovery is apart.
	recoverAt time.Time
	// Slow is the active speed swap (TCP only, see speed.go).
	Slow *Slow
}

// EarlyRecoveryMinGap is the rate limit of the DERP-cleared recovery tick: at
// most one per net in this window, so a flapping peer cannot storm probes.
const EarlyRecoveryMinGap = 60 * time.Second

// UtriState is the utri-socks session state.
type UtriState uint8

// Utri session states.
const (
	UtriNone UtriState = iota
	UtriStarting
	UtriReady
)

// UtriView is what the planner knows of the utri-socks session. Only the
// owner writes it; the planner reads State alone (a probe needs Ready).
type UtriView struct {
	State UtriState
	// LastErrAt is when the session last failed to come up or was lost.
	LastErrAt time.Time
	// Attempting is true while an acquisition is awaiting readiness;
	// AttemptAt is when the oldest one began.
	Attempting bool
	AttemptAt  time.Time
	// FailAt/FailGen: the last acquisition that failed (any error, local ones
	// included), and the generation it failed in; zero FailAt after a success.
	FailAt  time.Time
	FailGen health.Gen
}

// View is everything the planner needs. Mutate it only through Observe,
// SetGen and Apply (owner goroutine).
type View struct {
	Cfg    *config.Config
	Params health.Params
	Gen    health.Gen

	TCP, UDP    NetView
	CtlSelected string

	// Gate holds the cached tailscaled verdict per Tailnet path tag.
	Gate map[string]tsapi.Verdict
	// SelfDisabled holds the tags the owner's self-check disabled (a local
	// configuration condition: never path-failure evidence, and it blocks
	// fail-open while any VPN path is in it).
	SelfDisabled map[string]string
	// KernelRejected holds tags whose independent kernel route check failed
	// (ts-exit with its fwmark rule missing). Unlike Gate it also overrides
	// passing probes: Xray can resolve the probe user to the path while the
	// kernel misroutes the marked traffic, so data must not rescue it.
	KernelRejected map[string]string
	// Repair, when set, is the grace of the selected wg path (see wg.go).
	Repair *Repair
	// DERPRelay is true when the hub peer is relayed.
	DERPRelay bool
	Utri      UtriView

	// WANCheck enables the direct-WAN liveness guard on fail-open. WAN is the
	// latest verdict; WANInflight is true while a check runs.
	WANCheck    bool
	WAN         WANVerdict
	WANInflight bool

	// RouterCheck enables the router-level checks of a fail-open decision (the
	// owner sets it): XrayOKAt is the last successful Xray balancer read and
	// InboundAt the last TCP probe the local probe inbound answered, both in
	// the current generation.
	RouterCheck         bool
	XrayOKAt, InboundAt time.Time

	NextRoundID uint64
	Rand        *rand.Rand
}

// WANVerdict is the outcome of the direct-WAN liveness check.
type WANVerdict struct {
	Known bool
	OK    bool
	At    time.Time
}

// SetWAN records a finished direct-WAN check.
func (v *View) SetWAN(ok bool, now time.Time) {
	v.WAN, v.WANInflight = WANVerdict{Known: true, OK: ok, At: now}, false
}

// SetXrayOK records a successful Xray balancer read.
func (v *View) SetXrayOK(now time.Time) {
	if now.After(v.XrayOKAt) {
		v.XrayOKAt = now
	}
}

// routerOK reports the Xray (X) and probe-inbound (I) checks at now.
func (v *View) routerOK(now time.Time) (x, i bool) {
	x = !v.XrayOKAt.IsZero() && now.Sub(v.XrayOKAt) <= XrayFreshFor
	i = !v.InboundAt.IsZero() && now.Sub(v.InboundAt) <= InboundFreshFor
	return
}

// wanDownRecently reports a failed direct-WAN check within two minutes.
func (v *View) wanDownRecently(now time.Time) bool {
	return v.WAN.Known && !v.WAN.OK && now.Sub(v.WAN.At) <= 2*time.Minute
}

// NewView builds a View with fresh health paths for both nets; the first path
// of each chain is selected. rnd drives the active-interval jitter.
func NewView(cfg *config.Config, gen health.Gen, rnd *rand.Rand) *View {
	hp := health.ParamsFrom(cfg)
	v := &View{Cfg: cfg, Params: hp, Gen: gen, Gate: map[string]tsapi.Verdict{}, SelfDisabled: map[string]string{}, NextRoundID: 1, Rand: rnd}
	build := func(net string, tags []string) NetView {
		nv := NetView{Net: net, Inflight: map[string]inflight{}}
		for _, t := range tags {
			var gate string
			var backoff bool
			for _, p := range cfg.Paths {
				if p.Tag == t {
					gate, backoff = p.Gate, p.Backoff
				}
			}
			nv.Chain = append(nv.Chain, health.NewPath(net, t, gate == config.GateTailscale, backoff, hp))
		}
		if len(tags) > 0 {
			nv.Selected = tags[0]
		}
		return nv
	}
	v.TCP = build(NetTCP, cfg.TCPChain())
	v.UDP = build(NetUDP, cfg.UDPChain())
	return v
}

// NetView returns the per-net state ("tcp"/"udp"), or nil.
func (v *View) NetView(n string) *NetView { return v.net(n) }

func (v *View) net(n string) *NetView {
	switch n {
	case NetTCP:
		return &v.TCP
	case NetUDP:
		return &v.UDP
	}
	return nil
}

func (ns *NetView) path(tag string) *health.Path {
	for _, p := range ns.Chain {
		if p.Tag == tag {
			return p
		}
	}
	return nil
}

func (ns *NetView) burstFor(tag string) *Burst {
	for _, b := range ns.Bursts {
		if b.Path == tag {
			return b
		}
	}
	return nil
}

func (ns *NetView) busy(tag string) bool { _, ok := ns.Inflight[tag]; return ok }

func (v *View) failOpenTag() string { return v.Cfg.FailOpen }

func (v *View) inFailOpen(ns *NetView) bool { return ns.Selected == v.Cfg.FailOpen }

func (v *View) isUtri(tag string) bool {
	for _, p := range v.Cfg.Paths {
		if p.Tag == tag {
			return len(p.Gate) >= len(config.GateUtriPrefix) && p.Gate[:len(config.GateUtriPrefix)] == config.GateUtriPrefix
		}
	}
	return false
}

func (v *View) isLastResort(tag string) bool {
	for _, t := range v.Cfg.LastResort {
		if t == tag {
			return true
		}
	}
	return false
}

// SetPeer records the hub peer's relay state from the cached tailscaled
// view. relay is true while the peer is relayed (CurAddr empty, Relay set);
// direct is true when it has a direct address (CurAddr non-empty).
//
// On relay -> direct, a net whose selected path is not a Tailnet path gets its
// recovery tick pulled forward to now (ADR 4): with the DERP ordering gone, the
// Tailnet paths rank above the selection again and must be tested at once
// instead of waiting out the 600 s Vision cadence. The normal burst rules still
// apply. At most one early tick per net per EarlyRecoveryMinGap. direct -> relay
// needs nothing: the DERP ordering takes effect at once.
func (v *View) SetPeer(relay, direct bool, now time.Time) {
	was := v.DERPRelay
	v.DERPRelay = relay
	if !was || !direct {
		return
	}
	for _, ns := range []*NetView{&v.TCP, &v.UDP} {
		p := ns.path(ns.Selected)
		if p == nil || p.Tailnet {
			continue
		}
		if !ns.LastEarlyRecovery.IsZero() && now.Sub(ns.LastEarlyRecovery) < EarlyRecoveryMinGap {
			continue
		}
		ns.LastEarlyRecovery = now
		if ns.NextRecovery.After(now) {
			ns.NextRecovery = now
		}
	}
}

// Order returns the net's chain in effective order: config order, except that
// with a relayed hub peer the Tailnet paths move below every other
// non-last-resort path and stay above the last_resort tags. After that rule an
// active speed swap exchanges its two TCP paths, if they are still adjacent.
func (v *View) Order(ns *NetView) []*health.Path {
	return v.swapSlow(ns, v.relayOrder(ns))
}

func (v *View) relayOrder(ns *NetView) []*health.Path {
	if !v.DERPRelay {
		return ns.Chain
	}
	var other, tail, last []*health.Path
	for _, p := range ns.Chain {
		switch {
		case p.Tailnet:
			tail = append(tail, p)
		case v.isLastResort(p.Tag):
			last = append(last, p)
		default:
			other = append(other, p)
		}
	}
	return append(append(other, tail...), last...)
}

func (v *View) rank(ns *NetView, tag string) int {
	for i, p := range v.Order(ns) {
		if p.Tag == tag {
			return i
		}
	}
	return len(ns.Chain)
}

// rejected reports a gate rejection: a Tailnet verdict of Rejected, or a
// utri-socks path disabled by the self-check. Acquisition failures are not
// gate state: the owner reports them as observations.
func (v *View) rejected(p *health.Path) bool {
	if _, bad := v.KernelRejected[p.Tag]; bad {
		return true
	}
	return (p.Tailnet || v.isUtri(p.Tag)) && v.Gate[p.Tag].Kind == tsapi.Rejected
}

// testable says whether the path may be probed now. Tailnet and utri gates
// are decided by the cached verdict (data beats a stale Unavailable state);
// Tailnet paths never back off.
func (v *View) testable(p *health.Path, now time.Time, ignoreBackoff bool) bool {
	if v.rejected(p) {
		return false
	}
	if p.Tailnet {
		return true
	}
	if p.State == health.Backoff && now.Before(p.BackoffUntil) {
		return ignoreBackoff
	}
	if p.State == health.Unavailable && !v.isUtri(p.Tag) {
		return p.Eligible(now)
	}
	return true
}

// CommitAllowed reports whether a Switch decided under v.Gen may still be
// applied given the current generation (plan S3).
func (v *View) CommitAllowed(currentGen health.Gen) bool { return v.Gen.Same(currentGen) }

func (v *View) newRound(ns *NetView, kind RoundKind, id uint64, now time.Time) *Round {
	r := &Round{
		ID: id, Kind: kind, Active: ns.Selected, Gen: v.Gen, OpenedAt: now, TestAt: now,
		Results: map[string]Result{},
	}
	if _, bad := v.KernelRejected[ns.Selected]; kind == RoundFailover && bad && !v.held(ns.Selected, now) {
		// A kernel-route rejection is not a transient probe result: nothing to confirm.
		r.ConfirmDone, r.ConfirmCls = true, health.ClassPath
	} else if kind == RoundFailover {
		r.ConfirmAt = now.Add(ConfirmDelay)
	} else {
		r.ConfirmDone, r.ConfirmCls = true, health.ClassPath
	}
	if p := ns.path(ns.Selected); p != nil && kind != RoundFailOpenRecover {
		if last, ok := p.Ledger.Last(); ok && health.CountsAsDown(last) && last.Gen.Same(v.Gen) {
			r.Results[p.Tag] = Result{last.Class, last.Reason, last.At}
		}
	}
	return r
}

// SetGen records a new generation (Xray or Endpoint). Every net starts a new
// epoch: its round, bursts, in-flight bookkeeping and health evidence are
// dropped, and the active path is probed at once. Nothing decided under the
// old generation keeps any authority.
func (v *View) SetGen(g health.Gen, now time.Time) {
	if v.Gen.Same(g) {
		v.Gen = g
		return
	}
	v.Gen = g
	v.XrayOKAt, v.InboundAt = time.Time{}, time.Time{}
	for _, ns := range []*NetView{&v.TCP, &v.UDP} {
		ns.DownSince = time.Time{}
		ns.newEpoch(now)
		ns.Inflight, ns.RecoveryOpen = map[string]inflight{}, 0
		for _, p := range ns.Chain {
			p.ResetEvidence()
		}
	}
}

// newEpoch starts a new evidence epoch for the net.
func (ns *NetView) newEpoch(now time.Time) {
	ns.Epoch++
	ns.Round, ns.Bursts, ns.UDPTimeouts = nil, nil, 0
	ns.LocalFast = false
	ns.NextActive = now
}

func (v *View) activeInterval(ns *NetView, p *health.Path) time.Duration {
	iv := v.Cfg.Intervals
	if p.Degraded || p.State == health.Failed || ns.FastAfterSwitch || ns.LocalFast {
		return iv.Fast.D()
	}
	return sched.Jitter(iv.Active.D(), iv.JitterPct, v.Rand)
}

func (v *View) recoveryInterval(ns *NetView) time.Duration {
	iv := v.Cfg.Intervals
	switch {
	case v.isLastResort(ns.Selected):
		return iv.RecoveryLastResort.D()
	case ns.path(ns.Selected) != nil && ns.path(ns.Selected).Tailnet:
		return iv.RecoveryTsNano.D()
	}
	return iv.RecoveryVision.D()
}

// Adopt records the tag Xray was found using at controller start. A VPN tag is
// simply selected; the fail-open tag starts the fail-open state exactly as the
// planner's own Switch into it does (FailOpenSince, the fail-open round and
// recovery schedule, and for TCP a new Episode), so UDP follows TCP into direct
// and recovery probing proceeds after a controller restart.
func (v *View) Adopt(net, tag string, now time.Time) {
	ns := v.net(net)
	if ns == nil {
		return
	}
	ns.Selected = tag
	if tag != v.Cfg.FailOpen {
		return
	}
	ns.FailOpenSince = now
	ns.NextFailOpenRound = now.Add(v.Cfg.Intervals.Fast.D())
	ns.NextRecovery = now.Add(v.recoveryInterval(ns))
	if net == NetTCP {
		ns.Episode++
	}
}

// Observe feeds one probe result into the health ledger and the open round or
// burst. A result from another generation is discarded (counted on the path)
// and returns false.
func (v *View) Observe(o health.Observation, now time.Time) bool {
	return v.observe(o, now, true)
}

// ObserveAcquire feeds the outcome of a utri-socks acquisition (a failure the
// owner observed, not a probe) into the ledger and the matching round. It does
// not consume an in-flight probe entry or touch any probe cadence.
func (v *View) ObserveAcquire(o health.Observation, now time.Time) bool {
	return v.observe(o, now, false)
}

func (v *View) observe(o health.Observation, now time.Time, probe bool) bool {
	ns := v.net(o.Net)
	if ns == nil {
		return false
	}
	p := ns.path(o.Path)
	if p == nil {
		return false
	}
	if !o.Gen.Same(v.Gen) {
		p.Discarded++
		return false
	}
	var in inflight
	if probe {
		in = ns.Inflight[o.Path]
		delete(ns.Inflight, o.Path)
	}
	p.Observe(o, v.Gen, now, ns.Selected == o.Path)
	if probe && o.Net == NetTCP && o.Inbound {
		v.InboundAt = o.At
	}
	if o.Path == ns.Selected {
		// A pass or an alive (target-class) answer ends the confirmed-down
		// episode: the transport works, the target-failure alert says the rest.
		if vd := classVerdict(o.Net, o.Class); vd == VerdictUp || vd == VerdictAlive {
			ns.DownSince = time.Time{}
		}
	}

	if o.Net == NetUDP && o.Path == ns.Selected {
		if o.Class == health.ClassUnknown && o.Reason == UDPTimeoutReason {
			ns.UDPTimeouts++
		} else {
			ns.UDPTimeouts = 0
		}
	}
	// Only results dispatched under the round's own ID are round evidence;
	// others (a standby probe that started earlier) feed the ledger only.
	if r := ns.Round; r != nil && o.Round == r.ID && !o.At.Before(r.OpenedAt) {
		r.Results[o.Path] = Result{o.Class, o.Reason, o.At}
		if in.Reason == ReasonConfirm && o.Path == r.Active {
			r.ConfirmDone, r.ConfirmCls = true, o.Class
		}
	}
	spacing := v.Cfg.FailbackSpacing.D()
	switch in.Reason {
	case ReasonActive:
		if o.Class == health.ClassOK {
			ns.FastAfterSwitch = false
		}
		ns.LocalFast = o.Net == NetTCP && o.Path == ns.Selected && classVerdict(o.Net, o.Class) == VerdictNoEvidence
		ns.NextActive = o.At.Add(v.activeInterval(ns, p))
	case ReasonRecovery:
		if ns.RecoveryOpen > 0 {
			ns.RecoveryOpen--
		}
		if b := ns.burstFor(o.Path); b != nil && !v.burstLive(ns, b, now) {
			ns.dropBurst(o.Path) // stale: a fresh pass starts a new burst
		}
		if o.Class == health.ClassOK && ns.burstFor(o.Path) == nil && o.Path != ns.Selected && !v.unprobeable(o.Path) {
			ns.Bursts = append(ns.Bursts, &Burst{
				Path: o.Path, Need: v.Cfg.FailbackBurst, Passes: 1,
				NextAt: o.At.Add(spacing), LastPass: o.At, Epoch: ns.Epoch, DERP: v.DERPRelay,
			})
		}
		if ns.RecoveryOpen == 0 {
			v.recoveryDone(ns, o.At)
		}
	case ReasonBurst:
		if b := ns.burstFor(o.Path); b != nil {
			if o.Class == health.ClassOK {
				b.Passes++
				b.NextAt, b.LastPass = o.At.Add(spacing), o.At
			} else {
				ns.dropBurst(o.Path)
			}
		}
	}
	return true
}

// burstLive reports whether a burst still qualifies: same epoch, same DERP
// ordering, and not older than max_age.
func (v *View) burstLive(ns *NetView, b *Burst, now time.Time) bool {
	return b.Epoch == ns.Epoch && b.DERP == v.DERPRelay && now.Sub(b.LastPass) <= v.Params.MaxAge
}

// burstActive reports a live burst for tag.
func (v *View) burstActive(ns *NetView, tag string, now time.Time) bool {
	b := ns.burstFor(tag)
	return b != nil && v.burstLive(ns, b, now)
}

func (ns *NetView) dropBurst(tag string) {
	out := ns.Bursts[:0]
	for _, b := range ns.Bursts {
		if b.Path != tag {
			out = append(out, b)
		}
	}
	ns.Bursts = out
}

// Apply records an executed action into the View.
func (v *View) Apply(a Action, now time.Time) {
	switch a := a.(type) {
	case ProbeAction:
		ns := v.net(a.Net)
		ns.Inflight[a.Path] = inflight{a.Reason, a.RoundID}
		if a.Reason == ReasonRecovery {
			if ns.RecoveryOpen == 0 && !now.Before(ns.recoverAt) {
				ns.recoverAt = time.Time{}
			}
			ns.RecoveryOpen++
		}
	case OpenRound:
		ns := v.net(a.Net)
		ns.Round = v.newRound(ns, a.Kind, a.ID, now)
		ns.Bursts = nil
		if a.ID >= v.NextRoundID {
			v.NextRoundID = a.ID + 1
		}
	case CloseRound:
		ns := v.net(a.Net)
		if ns.Round == nil || ns.Round.ID != a.ID {
			return
		}
		kind := ns.Round.Kind
		ns.Round = nil
		if kind == RoundFailOpenRecover {
			wait := v.Cfg.Intervals.Active.D()
			if now.Sub(ns.FailOpenSince) < v.Cfg.Intervals.FailOpenFastFor.D() {
				wait = v.Cfg.Intervals.Fast.D()
			}
			ns.NextFailOpenRound = now.Add(wait)
		} else {
			ns.NextActive = now.Add(v.Cfg.Intervals.Fast.D())
		}
	case RestartRound:
		ns := v.net(a.Net)
		if r := ns.Round; r != nil && r.ID == a.ID {
			r.TestAt = a.At
			if r.Kind == RoundFailover {
				r.ConfirmAt, r.ConfirmDone = a.At, false
			}
			if !a.KeepResults {
				r.Results = map[string]Result{}
			}
		}
	case CheckWAN:
		v.WANInflight = true
	case MarkDown:
		if ns := v.net(a.Net); ns.DownSince.IsZero() {
			ns.DownSince = now
		}
	case Switch:
		ns := v.net(a.Net)
		ns.DownSince = time.Time{}
		ns.Selected = a.To
		ns.newEpoch(now) // drops the round and bursts, resets UDP timeouts
		if v.rank(ns, a.To) == 0 {
			ns.recoverAt = time.Time{} // nothing left to recover to
		}
		ns.LastSwitch = now
		ns.FastAfterSwitch = true
		ns.NextActive = now.Add(v.Cfg.Intervals.Fast.D())
		if a.To == v.Cfg.FailOpen {
			ns.FailOpenSince = now
			ns.NextFailOpenRound = now.Add(v.Cfg.Intervals.Fast.D())
			if a.Net == NetTCP {
				ns.Episode++
			}
		}
		if a.From == v.Cfg.FailOpen {
			ns.FailOpenSince = time.Time{}
			if a.Net == NetUDP {
				ns.LeftEpisode = v.TCP.Episode
			}
		}
		ns.NextRecovery = now.Add(v.recoveryInterval(ns))
	}
}
