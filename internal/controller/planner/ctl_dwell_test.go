package planner

import (
	"testing"
	"time"
)

// The dwell is set when CtlRestart is emitted; RestartRan only extends it.
func TestCtlDwellAtEmitRestartRanOnlyExtends(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	at := t0.Add(180 * time.Second)
	a := m.Tick(lost(t0), at)
	if len(of[CtlRestart](a)) != 1 || !m.DwellUntil.Equal(at.Add(30*time.Second)) {
		t.Fatalf("acts=%v dwell=%v, want CtlRestart and dwell at emit+30 s", a, m.DwellUntil)
	}
	// An earlier completion never shortens it; a stale step is ignored.
	m.RestartRan(m.Step, at.Add(-time.Hour))
	m.RestartRan(m.Step+1, at.Add(time.Hour))
	if !m.DwellUntil.Equal(at.Add(30 * time.Second)) {
		t.Fatalf("dwell changed to %v", m.DwellUntil)
	}
	// A slow restart extends it to completion + dwell.
	done := at.Add(8 * time.Second)
	if r := m.RestartRan(m.Step, done); len(r) != 1 || !m.DwellUntil.Equal(done.Add(30*time.Second)) {
		t.Fatalf("acts=%v dwell=%v", r, m.DwellUntil)
	}
	if a := m.Tick(lost(t0), done.Add(29*time.Second)); len(a) != 0 {
		t.Fatalf("advanced inside the dwell: %v", a)
	}
	if o := overrides(m.Tick(lost(t0), done.Add(30*time.Second))); len(o) != 1 {
		t.Fatalf("no next step after completion+dwell: %v", o)
	}
}

// A skipped restart never calls RestartRan: the rotation still moves on.
func TestCtlSkippedRestartDoesNotFreeze(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	at := t0.Add(180 * time.Second)
	m.Tick(lost(t0), at)
	if o := overrides(m.Tick(lost(t0), at.Add(30*time.Second))); len(o) != 1 {
		t.Fatalf("rotation frozen after a skipped restart: %v", o)
	}
}

func TestCtlXrayChangedClearsAckStamp(t *testing.T) {
	m := newCtl(t)
	m.Start(LastGood{Tag: "proxy-welcome", At: t0}, "", false)
	m.Acked(0, t0)
	m.XrayChanged(t0)
	if !m.Installed.AckedAt.IsZero() {
		t.Fatal("ack stamp kept across an Xray restart")
	}
	m.Rewritten("utri-ssh", t0.Add(time.Minute)) // not the installed tag
	if !m.Installed.AckedAt.IsZero() {
		t.Fatal("stamped for another tag")
	}
	m.Rewritten("proxy-welcome", t0.Add(time.Minute))
	if !m.Installed.AckedAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("not re-stamped: %v", m.Installed.AckedAt)
	}
}
