package controller

import (
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/state"
)

// This file is the ONLY place that interprets a commit.Fact. A fact is what the
// last sync read from Xray for one balancer (a tag, no override, or unknown); a
// written value is never a fact until it is read back. Unknown is never
// evidence: no reader below treats `want` or the planner's selection as if it
// were what Xray holds, except where a reader says so.

// actualTag is the override Xray was read to hold in this generation ("" =
// not known): what state.json reports as actual and the compat files carry (I3).
func (l *Loop) actualTag(net string) string { return l.bals[net].fact.TagOrEmpty() }

// mayBe reports that the balancer's override may be tag (I4: an unconfirmed
// override never releases the last lease of a path that may be in use). The
// set is kept by commit.MayWrite and commit.Settle and nowhere else; the fact
// stays for events and the mode.
func (b *balancer) mayBe(tag string) bool { return tag != "" && b.possible[tag] }

// tcpMayUseUtri and ctlMayUseUtri feed the lease set (planner.Leases). A ctl
// step toward utri is covered from the moment its sync starts (MayWrite), even
// when the machine cancels the step meanwhile.
func (l *Loop) tcpMayUseUtri() bool { return l.bals[planner.NetTCP].mayBe(l.utriTag()) }
func (l *Loop) ctlMayUseUtri() bool { return l.bals["ctl"].mayBe(l.utriTag()) }

// forwardingMode derives the mode from the forwarding state, never from the
// planner's desire (I2): fail-open when Xray's TCP override was read as the
// fail-open tag, vpn only when it was read as another tag. While it is not
// known (restart, failed read) a tag last confirmed as fail-open, or a planner
// selection of fail-open, keeps fail-open; otherwise the mode is "unknown".
// Shadow has no forwarding of its own: simulated.
func (l *Loop) forwardingMode() string {
	fo := l.cfg.FailOpen
	if !l.writes() {
		if l.view.TCP.Selected == fo {
			return state.ModeFailOpen
		}
		return state.ModeVPN
	}
	b := l.bals[planner.NetTCP]
	switch {
	case b.fact.Is(fo):
		return state.ModeFailOpen
	case b.fact.ConfirmedNot(fo):
		return state.ModeVPN
	case b.lastConfirmed == fo || l.view.TCP.Selected == fo:
		return state.ModeFailOpen
	}
	return state.ModeUnknown
}

// markUnknown makes every balancer's fact unknown for why.
func (l *Loop) markUnknown(why string) {
	for _, b := range l.bals {
		b.fact, b.lost = commit.Fact{Why: why}, true
	}
}

// markWriting makes the fact of every balancer the coming sync is about to write
// unknown until its read-back: from the moment a write may land, no published
// state may claim what Xray holds (I2, I3).
func (l *Loop) markWriting(rq commit.Request) {
	if rq.Writable == nil {
		return
	}
	facts := make(map[string]commit.Fact, len(l.bals))
	for net, b := range l.bals {
		facts[net] = b.fact
	}
	for _, s := range commit.Plan(facts, rq) {
		// Every net the sync may write is hidden, whatever the precondition says
		// before the sync: a second step (UDP after TCP, TCP after UDP) becomes
		// allowed inside it. A held step flips its fact to "writing" and back
		// with the result: no event, no lease change (the possible set is not touched here),
		// no mode change beyond lastConfirmed, and no compat-file rewrite (the
		// files stay unchanged while actual is empty). An unknown fact keeps its
		// reason; lost is never set here.
		if b := l.bals[s.Net]; b.fact.Kind != commit.Unknown && rq.Writable[s.Tag] {
			b.fact = commit.Fact{Why: "writing"}
		}
	}
}

// recheckGen applies a generation change the sync or the reconcile noticed. live
// is the generation a sync saw ("" = read /proc now).
func (l *Loop) recheckGen(live string, now time.Time) {
	if live == "" {
		x, ok := l.readGen()
		if !ok {
			return
		}
		live = x
	}
	if live != l.gen.Xray {
		g := l.gen
		g.Xray = live
		l.setGen(g, "xray-generation-change", now)
	}
}

// onSync applies the result of the one sync job. It runs on the owner.
func (l *Loop) onSync(r workResult, now time.Time) {
	l.syncInflight = false
	again := l.syncAgain
	l.syncAgain = false
	res := r.sync
	if r.cancelled || res == nil {
		l.markUnknown("interrupted") // possible keeps what MayWrite added: the writes may have landed
		if l.runCtx.Err() == nil {
			l.recheckGen("", now)
			l.kickSync(now)
		}
		return
	}
	if res.GenChanged || res.Gen != l.gen.Xray {
		l.markUnknown("xray-restart")
		l.recheckGen(res.LiveGen, now)
		l.kickSync(now)
		return
	}
	ctl := l.bals["ctl"]
	ctlWasWanted := ctl.want != "" && ctl.fact.Is(ctl.want)
	if at := res.ReadOKAt; !at.IsZero() {
		if at.After(now) {
			at = now
		}
		l.view.SetXrayOK(at) // router check X, stamped with the RPC completion
	}
	for net, b := range l.bals {
		b.possible = commit.Settle(b.possible, res, net) // the only place the set shrinks
	}
	for _, net := range [...]string{planner.NetTCP, planner.NetUDP, "ctl"} {
		if f, ok := res.Facts[net]; ok {
			// Every read is applied: the one before the write too, so a hop it
			// showed is reported (I5) before the written tag's own switch.
			if bf, had := res.Before[net]; had && !sameFact(bf, f) {
				l.applyFact(l.bals[net], bf, now)
			}
			l.applyFact(l.bals[net], f, now)
			again = again || f.Why == "interrupted"
		}
	}
	l.noteRefusals(res)
	l.ctlStepOutcome(res, ctlWasWanted, now)
	l.synced = true
	l.tryReady(now)
	l.maybeStartCtl(now)
	if again && l.runCtx.Err() == nil {
		l.kickSync(now)
	}
}

func sameFact(a, b commit.Fact) bool {
	return a.Kind == b.Kind && a.Tag == b.Tag && a.Why == b.Why && a.At.Equal(b.At)
}

// tryReady makes the owner ready (the planner runs) once the first sync was
// applied and, when tailscaled is configured, its first sample was taken: the
// first probes must see the peer's gate, or an idle peer's first test fails
// without the disco ping that wakes it.
func (l *Loop) tryReady(now time.Time) {
	if l.ready || !l.synced || (l.d.TS != nil && l.tsAt.IsZero()) {
		return
	}
	l.ready = true
	l.syncLeases(now) // first call: adopts the acknowledged selections
}

// applyFact replaces b's fact, adopts the first known one and reports the
// switch it proves (I5).
func (l *Loop) applyFact(b *balancer, f commit.Fact, now time.Time) {
	b.fact = f
	if f.Kind != commit.Tag {
		b.lost = true
	}
	if f.Kind == commit.Unknown {
		return
	}
	b.everRead = true
	if !b.adopted && b.net != "ctl" {
		b.adopted = true
		// The principle is used ONLY to decide what to adopt as the selection (no
		// override: Xray balances by principle); it is never reported as actual.
		adopt := f.TagOrEmpty()
		if adopt == "" && len(f.Principle) > 0 {
			adopt = f.Principle[0]
		}
		if l.valid(b.net, adopt) {
			l.view.Adopt(b.net, adopt, now) // adopt what Xray really uses (starts the fail-open episode)
		}
		b.want = *l.selectedPtr(b.net)
	}
	if f.Kind != commit.Tag {
		return
	}
	if b.net != "ctl" && l.writes() {
		l.noteConfirmed(b, f.Tag)
	}
	b.lastConfirmed, b.lost = f.Tag, false
}

// noteConfirmed emits what a read of tag proves for a tcp/udp balancer. The
// previous CONFIRMED tag is the event's source, never the planner's previous
// selection and never "unknown"; a tag Xray already had is not a transition.
// (When writes land while reads fail, a hop between two confirmations can be
// invisible: the event then names the last CONFIRMED tag, which keeps the
// chain of events unbroken.)
func (l *Loop) noteConfirmed(b *balancer, tag string) {
	switched := false
	if b.lastConfirmed != "" && b.lastConfirmed != tag {
		reason := "reconcile"
		if b.intent != nil && b.intent.to == tag {
			reason = b.intent.reason
		}
		l.recordSwitch(b.net, b.lastConfirmed, tag, reason)
		switched = true
	}
	if !switched && b.lost {
		// First confirmation, or re-confirmation after an Xray restart or a failed
		// read: the measured "no override" window. Our own write attempt hiding
		// the fact for a moment (markWriting) does not count.
		l.event(state.Event{Kind: state.KindInfo, Net: b.net, To: tag, Reason: "override-confirmed"})
	}
	if b.intent != nil && b.intent.to == tag {
		b.intent = nil
	}
}

// dropStaleIntents reverts a tcp/udp switch that was decided under a generation
// (Xray or endpoint) that is gone and that Xray never confirmed: the planner's
// selection returns to the tag it switched from and recomputes from there.
func (l *Loop) dropStaleIntents(now time.Time) {
	for _, net := range [...]string{planner.NetTCP, planner.NetUDP} {
		b := l.bals[net]
		in := b.intent
		if in == nil || in.gen.Same(l.gen) || b.fact.Is(in.to) {
			continue
		}
		b.intent = nil
		if *l.selectedPtr(net) == in.to && l.valid(net, in.from) {
			l.view.Apply(planner.Switch{Net: net, From: in.to, To: in.from, Reason: planner.SwitchRecover, Gen: l.gen}, now)
		}
		b.want = in.from
		l.event(state.Event{Kind: state.KindError, Net: net, From: in.from, To: in.to, Reason: "stale-write-dropped",
			Detail: "unacknowledged switch decided under an older generation"})
	}
}

// noteRefusals raises one event per cause for what the sync did not write or
// could not write (L3). A key clears when its cause is gone from a result.
func (l *Loop) noteRefusals(res *commit.Result) {
	seen := map[string]bool{}
	raise := func(key, detail string) {
		seen[key] = true
		l.refuseOnce(key, detail)
	}
	for _, rf := range res.Refused {
		switch rf.Why {
		case "not-writable":
			raise("sync:"+rf.Net+":"+rf.Tag, "override for tag missing from this generation's ListOutbounds: "+rf.Tag)
		case "hold-not-read":
			raise("sync:"+rf.Net+":"+rf.Tag+":hold-not-read", fmt.Sprintf("override %s=%s held: balancer not read", rf.Net, rf.Tag))
		case "gen-unreadable":
			// Reported below through Result.GenUnreadable, which is set with it.
		default:
			raise("sync:"+rf.Net+":"+rf.Tag+":"+rf.Why, fmt.Sprintf("override %s=%s held: %s", rf.Net, rf.Tag, rf.Why))
		}
	}
	if res.GenUnreadable {
		// A generation check could not be read: a write was refused for it, or
		// the final check failed and Run discarded every fact. The second case
		// has no refusal when no write was planned (L3).
		raise("sync:gen-unreadable", "xray generation unreadable; facts discarded, writes deferred")
	}
	for _, w := range res.Writes {
		if w.Err != nil && !w.Confirmed {
			raise("sync:"+w.Net+":"+w.Tag+":err", fmt.Sprintf("override %s=%s failed: %v", l.bals[w.Net].name, w.Tag, w.Err))
		}
	}
	for k := range l.refused {
		if strings.HasPrefix(k, "sync:") && !seen[k] {
			delete(l.refused, k)
		}
	}
}

// ctlStepOutcome settles the pending ctl step from the result and tells the
// machine. wasWanted: the ctl fact was already the want before this result.
func (l *Loop) ctlStepOutcome(res *commit.Result, wasWanted bool, now time.Time) {
	if l.ctl == nil {
		return
	}
	b := l.bals["ctl"]
	st := l.ctlStep
	if st == nil {
		// Re-applied after an Xray restart: the installed step is acknowledged again.
		if b.want != "" && b.fact.Is(b.want) && !wasWanted {
			l.ctl.Rewritten(b.want, now)
		}
		return
	}
	tag := st.step.Tag
	failed := false
	// An interrupted sync (an endpoint push cancelled it between the override and
	// its read-back) is no evidence that the step failed: it waits for the next
	// sync, like an unreadable generation.
	fact := res.Facts["ctl"]
	pending := fact.Kind == commit.Unknown && (fact.Why == "interrupted" || fact.Why == "gen-unreadable")
	for _, w := range res.Writes {
		failed = failed || (w.Net == "ctl" && w.Tag == tag && !w.Confirmed && !pending)
	}
	for _, rf := range res.Refused {
		// An unreadable generation is transient: the step waits for the next sync.
		failed = failed || (rf.Net == "ctl" && rf.Tag == tag && rf.Why != "gen-unreadable")
	}
	switch {
	case b.fact.Is(tag):
		l.ctlStep = nil
		l.view.CtlSelected = tag
		l.ctl.Rewritten(tag, now)
		l.ctlDone(st.step, true, now)
	case failed:
		l.ctlStep = nil
		b.want = st.prevWant
		l.ctlDone(st.step, false, now)
	}
}

// ctlStepCancelled drops the pending step the machine cancelled: the want goes
// back to what it was and the next sync restores it. A write of the step that is
// in the running sync is already in the possible set (MayWrite), so the lease
// stays until a read says what Xray holds; the result brings no outcome for the
// cancelled step.
func (l *Loop) ctlStepCancelled(step int) {
	st := l.ctlStep
	if st == nil || st.step.Step != step {
		return
	}
	l.bals["ctl"].want = st.prevWant
	l.ctlStep = nil
}
