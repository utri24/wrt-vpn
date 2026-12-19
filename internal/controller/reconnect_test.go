package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/state"
)

// xray-ts restarts (#35 simplification): a WAN change flags a restart that
// planner.RestartPolicy rate limits; the ctl escalation restarts at once after
// one fresh tailscaled check. Assertions rest on recorded timestamps (the
// fake restarter's start and completion times, the fake Xray's write log),
// never on counts at an assumed time.

type fakeSig struct {
	mu sync.Mutex
	s  string
}

func (f *fakeSig) set(s string) { f.mu.Lock(); f.s = s; f.mu.Unlock() }
func (f *fakeSig) get() string  { f.mu.Lock(); defer f.mu.Unlock(); return f.s }

// restartEnv is ctlLostEnv with a WAN signature wired.
func restartEnv(t *testing.T, o opts) (*env, *fakeRestarter, *fakeSig) {
	t.Helper()
	sig := &fakeSig{s: "addr=A route=wan/G"}
	pre := o.pre
	o.pre = func(e *env) {
		e.l.d.WANSig = sig.get
		if pre != nil {
			pre(e)
		}
	}
	e, rs := ctlLostEnv(t, o)
	return e, rs, sig
}

func (e *env) ctlEvents(substr string) int {
	n := 0
	for _, ev := range e.events(state.KindCtl) {
		if strings.Contains(ev.Reason, substr) {
			n++
		}
	}
	return n
}

func (e *env) restartEvents(reason string) int {
	return e.ctlEvents("xray-ts-restart reason=" + reason + " ")
}

// wanChange flips the WAN signature and runs a reconcile now (a deterministic
// sampling instant).
func (e *env) wanChange(sig *fakeSig, s string) {
	e.t.Helper()
	sig.set(s)
	e.req(OpOnce, nil)
}

// ctlOverrideTimes are the fake times of the ctl override writes.
func (e *env) ctlOverrideTimes() []time.Time {
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	var at []time.Time
	for _, c := range e.xr.ovs {
		if c.bal == "priority-ctl" {
			at = append(at, c.at)
		}
	}
	return at
}

// checkInvariants asserts the ground truth the fakes recorded: after every
// successful override write udp==direct implied tcp==direct in the same Xray
// generation (the fake wipes overrides on a generation change; newLoop also
// asserts it for every test at cleanup), and every wan-change restart started at least
// reconnect_min_gap after the previous attempt completed.
func (e *env) checkInvariants(rs *fakeRestarter) {
	e.t.Helper()
	e.xr.mu.Lock()
	if v := e.xr.violation; len(v) != 0 {
		e.t.Errorf("UDP direct while TCP is not: %v", v)
	}
	e.xr.mu.Unlock()
	var evs []state.Event
	for _, ev := range e.events(state.KindCtl) {
		if strings.HasPrefix(ev.Reason, "xray-ts-restart ") {
			evs = append(evs, ev)
		}
	}
	starts, dones := rs.times(), rs.completions()
	if len(evs) != len(starts) {
		e.t.Fatalf("%d restart events, %d restarter calls", len(evs), len(starts))
	}
	gap := e.l.cfg.Intervals.ReconnectMinGap.D()
	for i := 1; i < len(evs); i++ {
		if strings.HasPrefix(evs[i].Reason, "xray-ts-restart reason=wan-change ") && starts[i].Sub(dones[i-1]) < gap {
			e.t.Errorf("wan-change restart %d started %v after the previous attempt completed, want >= %v", i, starts[i].Sub(dones[i-1]), gap)
		}
	}
}

// lostRotated runs a lost control until the first rotation step is acked and
// returns the ack time.
func lostRotated(e *env) time.Time {
	e.ts.setCtlDown(true)
	e.advance(70 * time.Second)
	return e.ctlAckAt()
}

// Control stays lost: one restart ctl_restart_after after the ack, after one
// fresh check that also sees it down; the dwell counts from completion.
func TestRestart_EscalationRestartsAtRestartAfter(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	e.advanceTo(ack.Add(ra - 5*time.Second))
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restart before ctl_restart_after: %d", n)
	}
	e.advanceTo(ack.Add(ra + 6*time.Second))
	ats := rs.times()
	if len(ats) != 1 || rs.svcs[0] != "xray-ts" {
		t.Fatalf("restarts=%v svcs=%v, want exactly one", ats, rs.svcs)
	}
	if d := ats[0].Sub(ack); d < ra || d > ra+2*time.Second {
		t.Fatalf("restart %v after the ack, want ~%v", d, ra)
	}
	if e.ctlEvents("xray-ts-restart reason=escalation check=disconnected ") != 1 || e.ts.nNow() != 1 {
		t.Fatalf("events=%v checks=%d", e.events(state.KindCtl), e.ts.nNow())
	}
	done := rs.completions()[0]
	dwell := e.l.cfg.Intervals.CtlDwell.D()
	e.advanceTo(done.Add(dwell + 10*time.Second))
	at := e.ctlOverrideTimes()
	if len(at) != 2 || at[1].Before(done.Add(dwell)) {
		t.Fatalf("ctl writes at %v, want the next step no earlier than completion+dwell (%v)", at, done.Add(dwell))
	}
	e.checkInvariants(rs)
}

// The fresh check fails (error or timeout): the restart goes ahead and says why.
func TestRestart_FreshCheckErrorRestarts(t *testing.T) {
	for _, c := range []struct {
		err   error
		check string
	}{{errors.New("boom"), "error"}, {context.DeadlineExceeded, "timeout"}} {
		e, rs, _ := restartEnv(t, opts{})
		e.ts.setNow(c.err, false, false)
		ack := lostRotated(e)
		e.advanceTo(ack.Add(e.l.cfg.Intervals.CtlRestartAfter.D() + 6*time.Second))
		if len(rs.times()) != 1 || e.ctlEvents("xray-ts-restart reason=escalation check="+c.check+" ") != 1 {
			t.Fatalf("%s: restarts=%v events=%v", c.check, rs.times(), e.events(state.KindCtl))
		}
		e.checkInvariants(rs)
	}
}

// The fresh check sees control connected (the cached verdict lags): no
// restart, the skip is logged and the rotation is not frozen.
func TestRestart_FreshCheckConnectedSkips(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	e.ts.setNow(nil, true, true)
	e.advanceTo(ack.Add(ra + 6*time.Second))
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restarted %d times although the fresh check saw control connected", n)
	}
	if e.ctlEvents("restart-skipped ctl-connected step=") != 1 {
		t.Fatalf("events=%v", e.events(state.KindCtl))
	}
	// The cached verdict still says down: the machine keeps rotating.
	e.advance(150 * time.Second)
	if n := len(e.ctlOverrideTimes()); n < 2 {
		t.Fatalf("rotation frozen after a skipped restart: %d ctl writes", n)
	}
	e.checkInvariants(rs)
}

// A WAN restart one second before the escalation is due satisfies the step:
// one restart in total, no fresh check, and the dwell does not shrink.
func TestRestart_WANChangeSatisfiesEscalation(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	e.advanceTo(ack.Add(ra - time.Second))
	e.wanChange(sig, "addr=B route=wan/G")
	e.advanceTo(ack.Add(ra + 10*time.Second))
	if n := len(rs.times()); n != 1 {
		t.Fatalf("restarts=%v, want one", rs.times())
	}
	if e.restartEvents("wan-change") != 1 || e.ctlEvents("restart-satisfied by=wan-change step=") != 1 {
		t.Fatalf("events=%v", e.events(state.KindCtl))
	}
	if e.ts.nNow() != 0 {
		t.Fatal("a satisfied step still ran the fresh check")
	}
	dwell := e.l.cfg.Intervals.CtlDwell.D()
	e.advanceTo(ack.Add(ra + dwell + 10*time.Second))
	if at := e.ctlOverrideTimes(); len(at) != 2 || at[1].Before(ack.Add(ra+dwell)) {
		t.Fatalf("ctl writes at %v, want the next step no earlier than %v", at, ack.Add(ra+dwell))
	}
	e.checkInvariants(rs)
}

// A change flagged inside the gap restarts once, at the reconcile that ends
// the gap, and never again.
func TestRestart_WANChangeInGapRestartsOnceAtExpiry(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	e.advance(10 * time.Second)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restart on the baseline: %d", n)
	}
	e.wanChange(sig, "addr=B route=wan/G")
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=C route=wan/G")
	e.advance(3 * time.Minute)
	ats, dones := rs.times(), rs.completions()
	if len(ats) != 2 {
		t.Fatalf("restarts=%v, want 2 (the change, then the deferred one)", ats)
	}
	gap := e.l.cfg.Intervals.ReconnectMinGap.D()
	if d := ats[1].Sub(dones[0]); d < gap || d > gap+ReconcileEvery+time.Second {
		t.Fatalf("deferred restart %v after the first, want the reconcile that ends the %v gap", d, gap)
	}
	e.checkInvariants(rs)
}

// A WAN attempt that failed leaves the flag; the escalation that then restarts
// successfully satisfies it, so nothing restarts again at the end of the gap.
func TestRestart_EscalationClearsPendingWAN(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	ack := lostRotated(e)
	ra := e.l.cfg.Intervals.CtlRestartAfter.D()
	e.advanceTo(ack.Add(ra - 5*time.Second))
	rs.mu.Lock()
	rs.failN = 1
	rs.mu.Unlock()
	e.wanChange(sig, "addr=B route=wan/G")
	e.advanceTo(ack.Add(ra + 6*time.Second))
	// Past the end of the gap (a retry would be due), before the next step's escalation.
	e.advanceTo(rs.completions()[1].Add(e.l.cfg.Intervals.ReconnectMinGap.D() + 8*time.Second))
	if n := len(rs.times()); n != 2 {
		t.Fatalf("restarts=%v, want the failed WAN attempt and the escalation", rs.times())
	}
	if e.ctlEvents("reason=wan-change xray-ts step=0 ok=false") != 1 || e.ctlEvents("xray-ts-restart reason=escalation check=disconnected xray-ts step=") != 1 {
		t.Fatalf("events=%v", e.events(state.KindCtl))
	}
	e.checkInvariants(rs)
}

// A slow init script: the dwell counts from completion, not from the start.
func TestRestart_SlowRestartDwellFromCompletion(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	rs.mu.Lock()
	rs.delay = 8 * time.Second
	rs.mu.Unlock()
	ack := lostRotated(e)
	e.advanceTo(ack.Add(e.l.cfg.Intervals.CtlRestartAfter.D() + 6*time.Second))
	done := rs.completions()
	if len(done) != 1 || done[0].Sub(rs.times()[0]) != 8*time.Second {
		t.Fatalf("starts=%v dones=%v", rs.times(), done)
	}
	dwell := e.l.cfg.Intervals.CtlDwell.D()
	e.advanceTo(done[0].Add(dwell + 10*time.Second))
	at := e.ctlOverrideTimes()
	if len(at) != 2 || at[1].Before(done[0].Add(dwell)) {
		t.Fatalf("ctl writes at %v, want the next step no earlier than completion+dwell %v", at, done[0].Add(dwell))
	}
	e.checkInvariants(rs)
}

// A broken init script is retried at most once per gap, never per reconcile.
func TestRestart_FailingScriptRetriesOncePerGap(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	rs.mu.Lock()
	rs.failN = -1
	rs.mu.Unlock()
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G")
	begin := e.clk.Now()
	e.advance(4 * time.Minute)
	gap := e.l.cfg.Intervals.ReconnectMinGap.D()
	ats, dones := rs.times(), rs.completions()
	if len(ats) < 4 || len(ats) > int(e.clk.Now().Sub(begin)/gap)+1 {
		t.Fatalf("%d attempts in %v with a %v gap: %v", len(ats), e.clk.Now().Sub(begin), gap, ats)
	}
	for i := 1; i < len(ats); i++ {
		if d := ats[i].Sub(dones[i-1]); d < gap {
			t.Fatalf("attempt %d started %v after the previous completed", i, d)
		}
	}
	e.checkInvariants(rs)
}

// A flapping WAN gives restarts spaced by the gap; the last change is not lost.
func TestRestart_WANFlapRateLimited(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	e.advance(10 * time.Second)
	sigs := []string{"addr=C route=wan/G", "addr=C route=wan/H"}
	for i := 0; i < 24; i++ { // 2 minutes, a change every 5 s
		e.wanChange(sig, sigs[i%2])
		e.advance(5 * time.Second)
	}
	e.advance(40 * time.Second) // the deferred one
	n := len(rs.times())
	if n < 4 {
		t.Fatalf("%d restarts in a 2 min flap with a 30 s gap", n)
	}
	e.advance(2 * time.Minute)
	if len(rs.times()) != n {
		t.Fatal("restart without a change")
	}
	e.checkInvariants(rs)
}

// A WAN change restarts once; the baseline and an unreadable signature are not
// changes.
func TestRestart_WANChangeBaselineAndUnreadable(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{})
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G")
	sig.set("") // unreadable
	e.advance(time.Minute)
	sig.set("addr=B route=wan/G") // back to the last readable value: no change
	e.advance(time.Minute)
	if n := len(rs.times()); n != 1 || e.restartEvents("wan-change") != 1 {
		t.Fatalf("restarts=%v", rs.times())
	}
}

// Shadow never restarts, never writes an override and never runs the fresh
// check; the escalation settles by its dwell alone.
func TestRestart_ShadowDoesNothing(t *testing.T) {
	e, rs, sig := restartEnv(t, opts{shadow: true})
	e.ts.setCtlDown(true)
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G")
	e.advance(5 * time.Minute)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("shadow restarted xray-ts %d times", n)
	}
	if n := e.xr.nOv(); n != 0 {
		t.Fatalf("shadow wrote %d overrides", n)
	}
	if n := e.ts.nNow(); n != 0 {
		t.Fatalf("shadow ran %d fresh checks", n)
	}
	if n := e.ctlEvents("xray-ts-restart") + e.ctlEvents("restart-"); n != 0 {
		t.Fatalf("shadow logged %d restart events", n)
	}
	if n := e.ctlEvents("applied=true"); n < 2 {
		t.Fatalf("shadow rotation frozen after the escalation: %d simulated steps", n)
	}
	e.checkInvariants(rs)
}

// Control recovers by itself before ctl_restart_after: no restart at all.
func TestRestart_SelfRecoveryNeverRestarts(t *testing.T) {
	e, rs, _ := restartEnv(t, opts{})
	ack := lostRotated(e)
	e.advanceTo(ack.Add(e.l.cfg.Intervals.CtlRestartAfter.D() - 10*time.Second))
	e.ts.setCtlDown(false)
	e.advance(10 * time.Minute)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("restarted xray-ts %d times although control reconnected by itself", n)
	}
	e.checkInvariants(rs)
}

// wan_restart=false (mwan3 router: the mwan3.user hook owns WAN restarts): a
// WAN change never restarts xray-ts and never flags one for later, while the
// ctl escalation still restarts.
func TestRestart_WANRestartDisabled(t *testing.T) {
	off := false
	e, rs, sig := restartEnv(t, opts{cfg: func(c *config.Config) { c.WANRestart = &off }})
	e.advance(10 * time.Second)
	e.wanChange(sig, "addr=B route=wan/G")
	e.advance(2 * time.Minute)
	if n := len(rs.times()); n != 0 {
		t.Fatalf("WAN change restarted xray-ts %d times with wan_restart=false: %v", n, rs.times())
	}
	if e.restartEvents("wan-change") != 0 || e.l.restartPol.WANPending() {
		t.Fatalf("WAN restart flagged: events=%v", e.events(state.KindCtl))
	}
	ack := lostRotated(e)
	e.advanceTo(ack.Add(e.l.cfg.Intervals.CtlRestartAfter.D() + 6*time.Second))
	if e.restartEvents("escalation check=disconnected") != 1 || len(rs.times()) != 1 {
		t.Fatalf("escalation restart missing: restarts=%v events=%v", rs.times(), e.events(state.KindCtl))
	}
	e.checkInvariants(rs)
}
