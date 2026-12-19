package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

// Generation-scoped acks: after an Xray restart nothing is acknowledged until
// it is written in the new generation. Both balancers sit in fail-open, TCP's
// direct write is refused and one balancer read keeps failing, the self-check
// fails at first: UDP must never be written direct before TCP is direct in the
// new Xray (the fake Xray records that as ground truth), and nothing is
// written, or reported as refused, before the self-check of the generation.
func TestXrayRestartAcksAreGenerationScoped(t *testing.T) {
	e := adoptEnv(t, "direct", "direct")
	e.advance(30 * time.Second)
	n := e.xr.nOv()
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-tcp:direct": true}
	e.xr.infoErr = map[string]error{"priority-tcp": errors.New("read failed")}
	e.xr.failList = 3 // the self-check of the new generation fails a few times
	e.xr.mu.Unlock()
	e.xr.restart()
	e.host.SetXrayGen("100:77", nil)
	e.advance(40 * time.Second)
	for _, c := range e.xr.ovs[n:] {
		if c.bal == "priority-udp" && c.tag == "direct" && c.ok {
			t.Fatalf("UDP written to direct while TCP was not: %v", e.xr.ovs[n:])
		}
	}
	// TCP's write is allowed again, but TCP's balancer still cannot be read: no
	// read, no write, so TCP is not written and UDP stays held.
	e.xr.mu.Lock()
	delete(e.xr.failTags, "priority-tcp:direct")
	e.xr.mu.Unlock()
	e.advance(20 * time.Second)
	if e.xr.get("priority-tcp") == "direct" || e.xr.get("priority-udp") == "direct" {
		t.Fatalf("TCP unreadable: tcp=%q udp=%q, want nothing written", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	// TCP is readable again: UDP follows.
	e.xr.mu.Lock()
	e.xr.infoErr = nil
	e.xr.mu.Unlock()
	e.advance(10 * time.Second)
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("not rewritten in the new generation: tcp=%q udp=%q", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	e.xr.mu.Lock()
	v := e.xr.violation
	e.xr.mu.Unlock()
	if len(v) != 0 {
		t.Fatalf("ground truth: %v", v)
	}
}

// No write before the self-check of the new generation, and no refusal spam
// for it: the retry is silent until the outbound set is known.
func TestXrayRestartSilentUntilSelfcheck(t *testing.T) {
	e := adoptEnv(t, "direct", "direct")
	e.advance(30 * time.Second)
	n, errs := e.xr.nOv(), len(e.events(state.KindError))
	e.xr.mu.Lock()
	e.xr.failList = 1000
	e.xr.mu.Unlock()
	e.xr.restart()
	e.host.SetXrayGen("100:78", nil)
	e.advance(30 * time.Second)
	if got := e.xr.nOv(); got != n {
		t.Fatalf("wrote %d overrides before the self-check of the new generation", got-n)
	}
	for _, ev := range e.events(state.KindError)[errs:] {
		if ev.Reason == "override" {
			t.Fatalf("refusal event before the self-check: %+v", ev)
		}
	}
}
