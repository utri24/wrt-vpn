package planner

import (
	"testing"
	"time"
)

func TestRestartPolicy(t *testing.T) {
	gap := 30 * time.Second
	p := NewRestartPolicy(gap)
	if p.DueWAN(t0) {
		t.Fatal("due without a change")
	}
	p.WANChanged()
	if !p.DueWAN(t0) {
		t.Fatal("first change must be due at once (no previous attempt)")
	}
	// A failed attempt keeps the flag but starts the gap: one retry per gap.
	p.Attempted(t0, false)
	if !p.WANPending() {
		t.Fatal("failure cleared the flag")
	}
	if p.DueWAN(t0.Add(gap - time.Second)) {
		t.Fatal("retried inside the gap")
	}
	if !p.DueWAN(t0.Add(gap)) {
		t.Fatal("not retried when the gap is over")
	}
	// The gap counts from completion: a slow failing attempt.
	p.Attempted(t0.Add(gap+8*time.Second), false)
	if p.DueWAN(t0.Add(gap + 8*time.Second + gap - time.Second)) {
		t.Fatal("gap measured from the start, not the completion")
	}
	// Success clears the flag.
	done := t0.Add(2 * gap)
	p.Attempted(done, true)
	if p.WANPending() || p.DueWAN(done.Add(time.Hour)) {
		t.Fatal("success did not clear the flag")
	}
	// A change right after an attempt waits for its gap.
	p.WANChanged()
	if p.DueWAN(done.Add(gap-time.Second)) || !p.DueWAN(done.Add(gap)) {
		t.Fatal("gap not applied after a successful attempt")
	}
	// An attempt of any reason that succeeds satisfies the pending flag.
	p.Attempted(done.Add(gap), true)
	if p.WANPending() {
		t.Fatal("an escalation restart must satisfy a pending WAN change")
	}
}
