package planner

import (
	"testing"
	"time"
)

// An Xray restart voids the armed escalation deadline: the restart is due
// ctl_restart_after after the REWRITE's ack, never at the old deadline.
func TestCtlXrayChangedReArmsRestartFromRewriteAck(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	ra := 180 * time.Second
	m.XrayChanged(t0.Add(ra - 5*time.Second))
	rw := t0.Add(ra - time.Second)
	m.Rewritten("proxy-welcome", rw)
	if a := m.Tick(lost(t0), t0.Add(ra)); len(a) != 0 {
		t.Fatalf("old deadline fired after an Xray restart: %v", a)
	}
	if a := m.Tick(lost(t0), rw.Add(ra-time.Second)); len(a) != 0 {
		t.Fatalf("restart before rewrite ack + restart_after: %v", a)
	}
	if a := m.Tick(lost(t0), rw.Add(ra)); len(of[CtlRestart](a)) != 1 {
		t.Fatalf("want the restart at rewrite ack + restart_after: %v", a)
	}
}

// XrayChanged also drops the dwell of the step (it counted the old Xray).
func TestCtlXrayChangedClearsPendingDwell(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	m.Tick(lost(t0), t0.Add(180*time.Second)) // restart requested, dwell running
	m.XrayChanged(t0.Add(181 * time.Second))
	if !m.DwellUntil.IsZero() || !m.RestartAt.IsZero() {
		t.Fatalf("dwell=%v restartAt=%v kept across an Xray restart", m.DwellUntil, m.RestartAt)
	}
	if a := m.Tick(lost(t0), t0.Add(215*time.Second)); len(overrides(a)) != 0 {
		t.Fatalf("advanced on the old dwell: %v", a)
	}
}

// A rewrite that is never acknowledged must not hang the step: after
// ctl_restart_after + ctl_dwell the step counts as failed and the machine
// advances; NextWake reports that time.
func TestCtlUnackedRewriteAdvancesWithinBound(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	xc := t0.Add(100 * time.Second)
	m.XrayChanged(xc)
	bound := xc.Add(180*time.Second + 30*time.Second)
	w, ok := m.NextWake()
	if !ok || !w.Equal(bound) {
		t.Fatalf("NextWake=%v,%v want %v", w, ok, bound)
	}
	if a := m.Tick(lost(t0), bound.Add(-time.Second)); len(a) != 0 {
		t.Fatalf("advanced early: %v", a)
	}
	if o := overrides(m.Tick(lost(t0), bound)); len(o) != 1 || o[0].Tag != "utri-ssh" {
		t.Fatalf("did not advance at the bound: %v", o)
	}
}
