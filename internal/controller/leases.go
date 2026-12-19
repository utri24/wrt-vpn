package controller

import (
	"sort"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
)

// leaseState is the owner's bookkeeping of utri-socks leases. The desired set
// is planner.Leases; held is what the owner acquired from the manager.
type leaseState struct {
	held     map[planner.LeaseKey]bool
	seeded   bool
	inflight int // acquisitions awaiting readiness
	// hostKeyFails counts consecutive host-key verification failures of the
	// acquisition (0 after any other outcome); it drives the re-acquire
	// back-off.
	hostKeyFails int
}

// Host-key failure back-off: the re-acquire delay starts at 20 s and doubles
// per consecutive failure up to 10 min.
const (
	utriHostKeyBackoffStart = 20 * time.Second
	utriHostKeyBackoffMax   = 10 * time.Minute
)

// utriRetryDelay is the delay before a stopped, held session is re-acquired
// after its last failure.
func (l *Loop) utriRetryDelay() time.Duration {
	n := l.leases.hostKeyFails
	if n == 0 {
		return l.cfg.Intervals.Fast.D()
	}
	d := utriHostKeyBackoffStart
	for i := 1; i < n && d < utriHostKeyBackoffMax; i++ {
		d *= 2
	}
	if d > utriHostKeyBackoffMax {
		d = utriHostKeyBackoffMax
	}
	return d
}

// alertedRound remembers which alert kinds were raised for the latest round of
// a net: an alert carrying a round id is raised once per net, round and kind.
type alertedRound struct {
	id    uint64
	kinds map[string]bool
}

func (l *Loop) alertOnceFor(a planner.Alert) bool {
	if a.RoundID == 0 {
		return true
	}
	if l.alerted == nil {
		l.alerted = map[string]alertedRound{}
	}
	ar := l.alerted[a.Net]
	if ar.id != a.RoundID {
		ar = alertedRound{id: a.RoundID, kinds: map[string]bool{}}
		l.alerted[a.Net] = ar
	}
	if ar.kinds[a.Kind] {
		return false
	}
	ar.kinds[a.Kind] = true
	return true
}

// utriTag returns the TCP utri path's tag ("" when the config has none).
func (l *Loop) utriTag() string {
	for _, p := range l.cfg.Paths {
		if strings.HasPrefix(p.Gate, "utri-socks:") {
			return p.Tag
		}
	}
	return ""
}

// seedLeases runs once, at the first sync after the first complete override
// read. The acknowledged selections rebuild the leases of an adopted
// utri-socks session before its idle timer may run: the ctl machine learns the
// installed override, the manager rebuilds its selection leases, and the
// owner's held set mirrors them. Shadow has no manager to reconcile.
func (l *Loop) seedLeases() {
	l.leases.seeded = true
	l.leases.held = map[planner.LeaseKey]bool{}
	ctlActual := l.actualTag("ctl")
	if l.ctl != nil {
		l.ctl.Adopt(ctlActual)
		if b := l.bals["ctl"]; b.want == "" && l.ctl.InRotation(ctlActual) {
			b.want = ctlActual // the installed step is wanted: a restart re-applies it and a cancelled first step restores it
		}
		if l.ctl.InRotation(ctlActual) {
			l.view.CtlSelected = ctlActual // adopted: the snapshot shows what Xray runs
		}
	}
	if l.mode.Shadow {
		return
	}
	if r, ok := l.utri.(UtriReconciler); ok {
		r.Reconcile(l.view.TCP.Selected, ctlActual)
		if l.view.TCP.Selected == utrisocks.PathTag {
			l.leases.held[planner.LeaseKey{C: planner.ConsumerTCP, ID: planner.LeaseTCPSel}] = true
		}
		if ctlActual == utrisocks.PathTag {
			l.leases.held[planner.LeaseKey{C: planner.ConsumerCtl, ID: planner.LeaseCtl}] = true
		}
	}
}

// leasesReadable reports that the tcp and ctl balancers were each read
// successfully at least once.
func (l *Loop) leasesReadable() bool {
	return l.bals[planner.NetTCP].everRead && l.bals["ctl"].everRead
}

// syncLeases reconciles the manager to planner.Leases: missing leases are
// acquired before extra ones are released (the session never dips), and when a
// held lease finds the session stopped with nothing in flight it is kicked
// again after the fast interval. It runs at the end of every exec.
func (l *Loop) syncLeases(now time.Time) {
	if !l.ready || l.view == nil {
		return
	}
	// Seeding needs a successful TCP and ctl read: an unread balancer must not
	// become "no lease", or an adopted session would get an idle timer while
	// Xray may still route through it.
	if !l.leases.seeded && !l.leasesReadable() {
		return
	}
	if !l.leases.seeded {
		l.seedLeases()
	}
	l.syncUtriState(now)
	want := planner.Leases(l.view, l.ctl != nil && (l.ctl.WantsUtri() || l.ctlMayUseUtri()), l.tcpMayUseUtri())
	keys := make([]planner.LeaseKey, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].C != keys[j].C {
			return keys[i].C < keys[j].C
		}
		return keys[i].ID < keys[j].ID
	})
	acquired := false
	for _, k := range keys {
		if !l.leases.held[k] {
			l.leases.held[k] = true
			l.utriAcquire(k, now)
			acquired = true
		}
	}
	for k := range l.leases.held {
		if !want[k] {
			delete(l.leases.held, k)
			l.utri.Release(k.C, k.ID)
		}
	}
	if !acquired {
		l.kickUtri(keys, now)
	}
	l.view.Utri.Attempting = l.leases.inflight > 0
}

// syncUtriState mirrors the manager's session state into the planner's view.
// A Ready or Starting session that vanished without an acquisition error
// counts as a failure of its own (the kick timer starts).
func (l *Loop) syncUtriState(now time.Time) {
	if l.leases.inflight > 0 {
		return // the pending acquisition decides
	}
	var ns planner.UtriState
	switch l.utri.Status().State {
	case "ready":
		ns = planner.UtriReady
	case "starting":
		ns = planner.UtriStarting
	}
	if ns == planner.UtriNone && l.view.Utri.State != planner.UtriNone {
		// The manager's planned stop (idle timer) is no failure. It may run through
		// draining and stopping between two syncs, so the manager records that it
		// initiated the stop (LastEndPlanned). A session killed from outside is a
		// session-lost whatever the lease state was.
		switch st := l.utri.Status(); {
		case st.State == "draining" || st.State == "stopping" || st.LastEndPlanned:
			l.event(state.Event{Kind: state.KindUtri, Reason: "idle-stop", Detail: "planned stop of the idle session"})
		default:
			l.view.Utri.LastErrAt = now
			l.event(state.Event{Kind: state.KindUtri, Reason: "session-lost"})
		}
	}
	l.view.Utri.State = ns
}

// kickUtri re-acquires a held lease when the session is stopped, nothing is in
// flight and the fast interval passed since the last failure.
func (l *Loop) kickUtri(keys []planner.LeaseKey, now time.Time) {
	if len(keys) == 0 || l.leases.inflight > 0 || l.utri.Status().State != "stopped" {
		return
	}
	due := l.view.Utri.LastErrAt.Add(l.utriRetryDelay())
	if l.view.UtriAcquireNow(now) {
		due = now // a failover decision is waiting for utri: no back-off
	}
	if now.Before(due) {
		l.sched.Add("utri", due, nil)
		return
	}
	l.utriAcquire(keys[0], now)
}

// onUtri handles the outcome of an acquisition. A failure becomes an
// observation of the utri path, stamped with the TCP round the attempt began
// in. Every failure is path evidence: host-key and remote errors by their own
// reasons, and local launch errors too (owner decision 2026-12-16: a session
// that cannot be brought up carries no traffic, whatever the cause). The local
// cause is still told apart by the acquire-local-error event and the
// utri-local-error alert.
func (l *Loop) onUtri(r workResult, now time.Time) {
	if r.err == nil {
		l.view.Utri.State = planner.UtriReady
		l.view.Utri.FailAt = time.Time{}
		l.leases.hostKeyFails = 0
		return
	}
	l.view.Utri.State = planner.UtriNone
	l.view.Utri.LastErrAt = now
	l.view.Utri.FailAt, l.view.Utri.FailGen = now, r.gen
	cls, reason := health.ClassPath, "acquire-failed"
	if utrisocks.IsHostKey(r.err) {
		// Still path evidence (interception, or a rebuilt relay), but told
		// apart: re-acquire backs off exponentially and the alert is rare.
		reason = "utri-hostkey"
		l.leases.hostKeyFails++
		l.event(state.Event{Kind: state.KindUtri, Reason: "utri-hostkey", Detail: r.err.Error()})
		l.alertLimited(planner.NetTCP, "utri-hostkey", utriHostKeyAlertEvery, r.err.Error(), now)
	} else if utrisocks.IsLocal(r.err) {
		l.leases.hostKeyFails = 0
		reason = "utri-local"
		l.event(state.Event{Kind: state.KindUtri, Reason: "acquire-local-error", Detail: r.err.Error()})
		l.alertLimited(planner.NetTCP, "utri-local-error", utriAlertEvery, r.err.Error(), now)
	} else {
		l.leases.hostKeyFails = 0
		l.event(state.Event{Kind: state.KindUtri, Reason: "acquire-failed", Detail: r.err.Error()})
	}
	if tag := l.utriTag(); tag != "" {
		l.view.ObserveAcquire(health.Observation{Path: tag, Net: planner.NetTCP, Class: cls, Reason: reason, At: now, Gen: r.gen, Round: r.round}, now)
	}
}

// utriAcquire takes a lease and waits for readiness off the owner goroutine.
func (l *Loop) utriAcquire(k planner.LeaseKey, now time.Time) {
	var round uint64
	if r := l.view.TCP.Round; r != nil {
		round = r.ID
	}
	gen := l.view.Gen
	ready := l.utri.Acquire(k.C, k.ID)
	if ready == nil {
		l.onUtri(workResult{kind: resUtri, gen: gen, round: round}, now)
		return
	}
	if l.leases.inflight == 0 {
		l.view.Utri.AttemptAt = now
	}
	l.leases.inflight++
	l.running.Add(1)
	go func() {
		var err error
		select {
		case err = <-ready:
		case <-l.runCtx.Done():
			return
		}
		l.post(workResult{cls: clsNone, kind: resUtri, err: err, id: k.ID, gen: gen, round: round})
	}()
}
