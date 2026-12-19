package planner

import (
	"strings"
	"testing"
	"time"
)

func newCtl(t *testing.T) *CtlMachine {
	t.Helper()
	m, err := NewCtl(mustCfg(t), 30*time.Second, 180*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func overrides(a []Action) []CtlOverride { return of[CtlOverride](a) }

func lost(since time.Time) CtlInput { return CtlInput{Connected: false, Since: since} }

// drive applies a step and acks it at now.
func ack(m *CtlMachine, acts []Action, now time.Time) {
	for _, o := range overrides(acts) {
		m.Acked(o.Step, now)
	}
}

// tickPast walks a step acknowledged at ackedAt through the escalation
// restart (180 s) and the dwell (30 s) and returns the actions of the tick
// that ends the step and its time.
func tickPast(m *CtlMachine, in CtlInput, ackedAt time.Time) ([]Action, time.Time) {
	at := ackedAt.Add(180 * time.Second)
	m.Tick(in, at) // CtlRestart: the dwell starts at once
	now := ackedAt.Add(210 * time.Second)
	return m.Tick(in, now), now
}

func TestCtlRejectsTailnetRotation(t *testing.T) {
	c := mustCfg(t)
	c.CtlRotation = []string{"proxy-welcome", "ts-nano"}
	if _, err := NewCtl(c, 0, 0); err == nil || !strings.Contains(err.Error(), "tailnet") {
		t.Fatalf("%v", err)
	}
}

func TestCtlNeverSelectsTailnetPath(t *testing.T) {
	m := newCtl(t)
	now := t0
	seen := map[string]bool{}
	for _, o := range overrides(m.Start(LastGood{}, "", false)) {
		seen[o.Tag] = true
		m.Acked(o.Step, now)
	}
	for i := 0; i < 40; i++ {
		var acts []Action
		acts, now = tickPast(m, lost(t0), now)
		for _, o := range overrides(acts) {
			seen[o.Tag] = true
			m.Acked(o.Step, now)
		}
	}
	for tag := range seen {
		if tag == "ts-exit" || tag == "ts-nano" {
			t.Fatalf("selected tailnet tag %s", tag)
		}
	}
	if !seen["proxy-welcome"] || !seen["utri-ssh"] || !seen["direct"] {
		t.Fatalf("rotation incomplete: %v", seen)
	}
}

func TestCtlStartupLastGood(t *testing.T) {
	m := newCtl(t)
	if o := overrides(m.Start(LastGood{Tag: "utri-ssh", At: t0}, "", false)); len(o) != 1 || o[0].Tag != "utri-ssh" {
		t.Fatalf("valid last-good must be applied: %v", o)
	}
	m2 := newCtl(t)
	if o := overrides(m2.Start(LastGood{Tag: "ts-nano", At: t0}, "", false)); len(o) != 1 || o[0].Tag != "proxy-welcome" {
		t.Fatalf("invalid last-good must fall back to the first entry: %v", o)
	}
	m3 := newCtl(t)
	if o := overrides(m3.Start(LastGood{}, "", false)); o[0].Tag != "proxy-welcome" {
		t.Fatalf("%v", o)
	}
}

func TestCtlStartupUtriStepWantsLease(t *testing.T) {
	m := newCtl(t)
	if m.WantsUtri() {
		t.Fatal("wants utri before start")
	}
	m.Start(LastGood{Tag: "utri-ssh", At: t0}, "", false)
	if !m.WantsUtri() {
		t.Fatal("pending utri step must want the lease")
	}
	// Moving off the utri step drops the lease once the replacement is acked.
	m.Acked(m.Step, t0)
	acts, _ := tickPast(m, CtlInput{}, t0)
	if len(overrides(acts)) != 1 || overrides(acts)[0].Tag != "direct" {
		t.Fatalf("%v", acts)
	}
	if !m.WantsUtri() {
		t.Fatal("lease dropped before the replacement was acknowledged")
	}
	m.Acked(m.Step, t0.Add(32*time.Second))
	if m.WantsUtri() {
		t.Fatal("lease kept after the replacement ack")
	}
}

func TestCtlConnectedAtStartupDoesNotRotateOrAdvanceLastGood(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(m.Step, t0.Add(time.Second))
	// Control has been connected since before the apply: not attributable.
	if a := m.Tick(CtlInput{Connected: true, Since: t0.Add(-time.Hour)}, t0.Add(2*time.Second)); len(a) != 0 {
		t.Fatalf("%v", a)
	}
	if m.State != CtlOK || m.LastGood.At.After(t0) {
		t.Fatalf("state %v lastgood %v", m.State, m.LastGood)
	}
}

func TestCtlLostThresholdAndRotationDwellFromAck(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	m.Tick(CtlInput{Connected: true, Since: t0.Add(time.Second)}, t0.Add(time.Second))
	if m.State != CtlOK {
		t.Fatal("not OK")
	}
	lostAt := t0.Add(100 * time.Second)
	if a := m.Tick(lost(lostAt), lostAt.Add(time.Second)); len(a) != 0 || m.State != CtlLost {
		t.Fatalf("%v %v", a, m.State)
	}
	if a := m.Tick(lost(lostAt), lostAt.Add(60*time.Second)); len(a) != 0 {
		t.Fatalf("rotated at exactly 60 s: %v", a)
	}
	now := lostAt.Add(61 * time.Second)
	acts := m.Tick(lost(lostAt), now)
	if o := overrides(acts); len(o) != 1 || o[0].Tag != "utri-ssh" {
		t.Fatalf("first rotation step is the one after the current: %v", acts)
	}
	// Dwell has not started: no ack yet, no rotation however long we wait.
	if a := m.Tick(lost(lostAt), now.Add(time.Hour)); len(a) != 0 {
		t.Fatalf("rotated without ack: %v", a)
	}
	ackAt := now.Add(5 * time.Second)
	m.Acked(m.Step, ackAt)
	if a := m.Tick(lost(lostAt), ackAt.Add(179*time.Second)); len(a) != 0 {
		t.Fatalf("restarted before restart_after: %v", a)
	}
	if a := m.Tick(lost(lostAt), ackAt.Add(180*time.Second)); len(of[CtlRestart](a)) != 1 || len(overrides(a)) != 0 {
		t.Fatalf("want exactly one restart at restart_after: %v", a)
	}
	// The dwell is live from the request (no wait state).
	if a := m.Tick(lost(lostAt), ackAt.Add(209*time.Second)); len(a) != 0 {
		t.Fatalf("dwell cut short: %v", a)
	}
	// A restart that completed later only extends it: dwell from completion.
	m.RestartRan(m.Step, ackAt.Add(200*time.Second))
	if a := m.Tick(lost(lostAt), ackAt.Add(229*time.Second)); len(a) != 0 {
		t.Fatalf("dwell cut short: %v", a)
	}
	if o := overrides(m.Tick(lost(lostAt), ackAt.Add(230*time.Second))); len(o) != 1 || o[0].Tag != "direct" {
		t.Fatalf("%v", o)
	}
	if w, ok := m.NextWake(); ok {
		t.Fatalf("wake before ack: %v", w)
	}
}

func TestCtlRefusedStepSkippedAtOnce(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	acts, now := tickPast(m, lost(t0), t0) // -> utri-ssh
	step := overrides(acts)[0].Step
	next := m.Refused(step, now.Add(time.Second))
	if o := overrides(next); len(o) != 1 || o[0].Tag != "direct" {
		t.Fatalf("%v", next)
	}
	if m.WantsUtri() {
		t.Fatal("refused utri step must not keep its lease (proxy-welcome is installed)")
	}
	// A stale refusal is ignored.
	if a := m.Refused(step, now.Add(2*time.Second)); len(a) != 0 {
		t.Fatalf("%v", a)
	}
}

func TestCtlExhaustionDoublingPauseAndAlert(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	now := t0.Add(10 * time.Minute)
	in := lost(t0)
	m.Tick(in, now) // escalation restart
	now = now.Add(31 * time.Second)
	acts := m.Tick(in, now)
	var pauses []time.Duration
	for pass := 0; pass < 6; pass++ {
		// Walk the pass: ack and let every dwell expire.
		for guard := 0; guard < 10 && len(of[Alert](acts)) == 0; guard++ {
			ack(m, acts, now)
			acts, now = tickPast(m, in, now)
		}
		al := of[Alert](acts)
		if len(al) != 1 || al[0].Kind != "ctl-exhausted" {
			t.Fatalf("pass %d: %v", pass, acts)
		}
		w, ok := m.NextWake()
		if !ok {
			t.Fatal("no wake while pausing")
		}
		pauses = append(pauses, w.Sub(now))
		if len(overrides(m.Tick(in, w.Add(-time.Second)))) != 0 {
			t.Fatal("rotated during the pause")
		}
		now = w
		acts = m.Tick(in, now)
		if len(overrides(acts)) != 1 {
			t.Fatalf("pass did not restart: %v", acts)
		}
	}
	want := []time.Duration{60, 120, 240, 480, 600, 600}
	for i, w := range want {
		if pauses[i] != w*time.Second {
			t.Fatalf("pauses %v", pauses)
		}
	}
}

func TestCtlAllStepsRefusedExhaustsImmediately(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome"}, "", false)
	m.Acked(0, t0)
	acts, _ := tickPast(m, lost(t0), t0)
	var alert bool
	for i := 0; i < 5 && !alert; i++ {
		o := overrides(acts)
		if len(o) != 1 {
			t.Fatalf("%v", acts)
		}
		acts = m.Refused(o[0].Step, t0.Add(2*time.Minute))
		alert = len(of[Alert](acts)) == 1
	}
	if !alert {
		t.Fatal("no ctl-exhausted")
	}
}

func TestCtlLastGoodAdvancesOnlyAfterApplyAndPersistsOnChange(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	m.Tick(CtlInput{Connected: true, Since: t0.Add(time.Second)}, t0.Add(time.Second))
	m.Tick(lost(t0.Add(10*time.Second)), t0.Add(11*time.Second))
	now := t0.Add(80 * time.Second)
	acts := m.Tick(lost(t0.Add(10*time.Second)), now) // -> utri-ssh
	m.Acked(overrides(acts)[0].Step, now.Add(time.Second))
	// Connected observation timestamped BEFORE the ack: not attributable.
	if a := m.Tick(CtlInput{Connected: true, Since: now}, now.Add(2*time.Second)); len(of[PersistLastGood](a)) != 0 || m.LastGood.Tag == "utri-ssh" {
		t.Fatalf("last-good advanced on an unattributable observation: %v", a)
	}
	// Lost again, rotate back to the same step, now connect after the ack.
	m2 := newCtl(t)
	m2.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m2.Acked(0, t0)
	m2.Tick(lost(t0), t0)
	acts, now2 := tickPast(m2, lost(t0), t0)
	ackAt := now2.Add(time.Second)
	m2.Acked(overrides(acts)[0].Step, ackAt)
	a := m2.Tick(CtlInput{Connected: true, Since: ackAt.Add(3 * time.Second)}, ackAt.Add(4*time.Second))
	p := of[PersistLastGood](a)
	if len(p) != 1 || p[0].Tag != "utri-ssh" || m2.LastGood.Tag != "utri-ssh" || m2.State != CtlOK {
		t.Fatalf("%v %+v", a, m2.LastGood)
	}
	// Same tag again: no flash write.
	m2.Tick(lost(ackAt.Add(10*time.Second)), ackAt.Add(11*time.Second))
	if m2.State != CtlLost {
		t.Fatal("state")
	}
}

func TestPickLastGoodNewestWins(t *testing.T) {
	flash := LastGood{Tag: "utri-ssh", At: t0}
	tmpfs := LastGood{Tag: "direct", At: t0.Add(time.Minute)}
	if PickLastGood(flash, tmpfs).Tag != "direct" || PickLastGood(tmpfs, flash).Tag != "direct" {
		t.Fatal("newest must win in both argument orders")
	}
	// A failed flash write: tmpfs (newer) is lost on reboot, flash stays.
	if PickLastGood(flash, LastGood{}).Tag != "utri-ssh" {
		t.Fatal("empty record must lose")
	}
}

// F10: the ctl lease follows the installed override, not the pending step.
func TestReview_F10_CtlKeepsLeaseUntilReplacementAcked(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "utri-ssh", At: t0}, "", false)
	m.Acked(m.Step, t0)
	acts, _ := tickPast(m, CtlInput{}, t0)
	o := overrides(acts)
	if len(o) != 1 || o[0].Tag != "direct" {
		t.Fatalf("%v", acts)
	}
	if !m.WantsUtri() {
		t.Fatal("lease dropped before the replacement was acknowledged")
	}
	// Replacement and every later step refused: utri is still installed.
	now := t0.Add(32 * time.Second)
	for i := 0; i < 5; i++ {
		m.Refused(m.Step, now)
		if !m.WantsUtri() || m.Installed.Tag != "utri-ssh" {
			t.Fatalf("lease dropped while utri still installed (%d): %+v", i, m.Installed)
		}
	}
	// Once a non-utri override is acknowledged, the lease goes.
	m2 := newCtl(t)
	m2.Start(LastGood{Tag: "utri-ssh", At: t0}, "", false)
	m2.Acked(m2.Step, t0)
	_, n2 := tickPast(m2, CtlInput{}, t0)
	m2.Acked(m2.Step, n2.Add(time.Second))
	if m2.WantsUtri() {
		t.Fatal("lease not dropped after the replacement ack")
	}
}

// An override found installed at startup keeps the lease until replaced.
func TestCtlAdoptedUtriOverrideKeepsLease(t *testing.T) {
	m := newCtl(t)
	m.Adopt("utri-ssh")
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	if !m.WantsUtri() {
		t.Fatal("adopted utri override must keep the lease until the first ack")
	}
	m.Acked(m.Step, t0)
	if m.WantsUtri() {
		t.Fatal("lease kept after the replacement ack")
	}
}

// R2-F11: a refused later step never forgets the acknowledged install: the
// post-apply recovery on utri still credits utri as last-good.
func TestCtl_R2F11_RefusedStepKeepsInstalledAckForLastGood(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	acts, n1 := tickPast(m, lost(t0), t0) // -> utri-ssh
	ackAt := n1.Add(time.Second)
	m.Acked(overrides(acts)[0].Step, ackAt)
	if !m.WantsUtri() {
		t.Fatal("installed utri override must want the lease")
	}
	acts, n3 := tickPast(m, lost(t0), ackAt) // restart + dwell over -> direct
	now := n3.Add(time.Second)
	if m.WantsUtri() == false {
		t.Fatal("lease dropped while the replacement is only pending")
	}
	for i := 0; i < 5 && len(of[Alert](acts)) == 0; i++ {
		acts = m.Refused(overrides(acts)[0].Step, now) // every later step refused
	}
	if !m.Pausing {
		t.Fatalf("not pausing: %v", acts)
	}
	if !m.WantsUtri() {
		t.Fatal("utri still installed: the lease must stay")
	}
	a := m.Tick(CtlInput{Connected: true, Since: ackAt.Add(time.Minute)}, ackAt.Add(70*time.Second))
	if p := of[PersistLastGood](a); len(p) != 1 || p[0].Tag != "utri-ssh" || m.LastGood.Tag != "utri-ssh" {
		t.Fatalf("last-good must be the installed utri step: %v %+v", a, m.LastGood)
	}
}

// Restart is one per step, skipped when control reconnected meanwhile.
func TestCtlEscalationOncePerStepAndSkippedOnReconnect(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	if w, ok := m.NextWake(); !ok || !w.Equal(t0.Add(180*time.Second)) {
		t.Fatalf("wake %v %v", w, ok)
	}
	// Reconnected by itself before restart_after: never a restart.
	if a := m.Tick(CtlInput{Connected: true, Since: t0.Add(time.Second)}, t0.Add(100*time.Second)); len(of[CtlRestart](a)) != 0 {
		t.Fatalf("%v", a)
	}
	if a := m.Tick(CtlInput{Connected: true, Since: t0.Add(time.Second)}, t0.Add(200*time.Second)); len(a) != 0 {
		t.Fatalf("restart after reconnect: %v", a)
	}
	// Still down: exactly one restart, none on later ticks of the same step.
	m2 := newCtl(t)
	m2.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m2.Acked(0, t0)
	n := 0
	for s := 0; s < 209; s++ {
		n += len(of[CtlRestart](m2.Tick(lost(t0), t0.Add(time.Duration(s)*time.Second))))
	}
	if n != 1 {
		t.Fatalf("restarts=%d, want 1", n)
	}
}

// PA-F4: control recovering while a step is pending cancels it; a late ack of
// the cancelled step is ignored and the installed tag stays.
func TestPA_F4_ConnectedCancelsPendingStep(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	m.Tick(CtlInput{Connected: true, Since: t0.Add(time.Second)}, t0.Add(time.Second))
	m.Tick(lost(t0.Add(10*time.Second)), t0.Add(11*time.Second))
	now := t0.Add(80 * time.Second)
	acts := m.Tick(lost(t0.Add(10*time.Second)), now) // utri-ssh step issued, unanswered
	if len(overrides(acts)) != 1 || m.Pending == nil {
		t.Fatalf("%v", acts)
	}
	step := m.Pending.Step
	acts = m.Tick(CtlInput{Connected: true, Since: now.Add(time.Second)}, now.Add(2*time.Second))
	if m.Pending != nil || m.WantsUtri() {
		t.Fatalf("pending step survived recovery: %+v", m.Pending)
	}
	if c := of[CtlCancelled](acts); len(c) != 1 || c[0].Step != step || c[0].Tag != "utri-ssh" {
		t.Fatalf("cancelling a pending step must be reported: %v", acts)
	}
	if a := m.Acked(step, now.Add(3*time.Second)); len(a) != 0 || m.Installed.Tag != "proxy-welcome" {
		t.Fatalf("late ack installed the cancelled step: %v %+v", a, m.Installed)
	}
}

// H3: started on a working, connected override the machine adopts it: state
// ok, no write, and the owner is told. Without connection, or with an override
// outside the rotation, it applies last-good as before.
func TestCtlStartAdoptsConnectedOverride(t *testing.T) {
	m := newCtl(t)
	acts := m.Start(LastGood{Tag: "utri-ssh", At: t0}, "proxy-welcome", true)
	if a := of[CtlAdopted](acts); len(a) != 1 || a[0].Tag != "proxy-welcome" || len(overrides(acts)) != 0 {
		t.Fatalf("%v", acts)
	}
	if m.State != CtlOK || m.Pending != nil || m.Installed.Tag != "proxy-welcome" || m.Tag() != "proxy-welcome" || m.StateName() != "ok" {
		t.Fatalf("state %v pending %v installed %+v", m.State, m.Pending, m.Installed)
	}
	// An adopted utri override keeps the lease.
	m2 := newCtl(t)
	m2.Start(LastGood{Tag: "utri-ssh", At: t0}, "utri-ssh", true)
	if !m2.WantsUtri() || m2.Step != 1 {
		t.Fatalf("adopted utri: wants=%v step=%d", m2.WantsUtri(), m2.Step)
	}
	// Control lost later rotates on from the adopted step.
	m2.Tick(lost(t0), t0)
	if o := overrides(m2.Tick(lost(t0), t0.Add(CtlLostAfter+time.Second))); len(o) != 1 || o[0].Tag != "direct" {
		t.Fatalf("rotation after adoption: %v", o)
	}
	for _, c := range []struct {
		inst string
		conn bool
		want string
	}{
		{"proxy-welcome", false, "utri-ssh"}, // not connected: last-good
		{"ts-nano", true, "utri-ssh"},        // not a rotation entry
		{"", true, "utri-ssh"},
	} {
		m := newCtl(t)
		acts := m.Start(LastGood{Tag: "utri-ssh", At: t0}, c.inst, c.conn)
		if o := overrides(acts); len(o) != 1 || o[0].Tag != c.want || len(of[CtlAdopted](acts)) != 0 || m.StateName() != "rotating" {
			t.Fatalf("%+v: %v", c, acts)
		}
	}
}

// R3 M1: with no working override (restart wiped it) the first step is a
// mandatory write: a connected control does not cancel it.
func TestCtlStartWithoutOverrideWritesEvenWhenConnected(t *testing.T) {
	m := newCtl(t)
	acts := m.Start(LastGood{}, "", true)
	if len(of[CtlAdopted](acts)) != 0 || len(overrides(acts)) != 1 || !m.MustWrite {
		t.Fatalf("%v must=%v", acts, m.MustWrite)
	}
	acts = m.Tick(CtlInput{Connected: true, Since: t0}, t0.Add(time.Second))
	if len(of[CtlCancelled](acts)) != 0 || m.Pending == nil {
		t.Fatalf("mandatory first step cancelled: %v %+v", acts, m.Pending)
	}
	m.Acked(m.Pending.Step, t0.Add(2*time.Second))
	if m.MustWrite || m.Installed.Tag == "" {
		t.Fatalf("not installed: %+v must=%v", m.Installed, m.MustWrite)
	}
}
