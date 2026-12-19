package dnsd

import (
	"strings"
	"testing"
	"time"
)

func TestStartLineStatesTheEffectiveProfile(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	want := "start interval=5 fail_after=10 recover_after=10 rescue_after=30 dwell=60 rescue=allowed rescue_servers=2 tunnel=5053 direct=5055,5056"
	if h.sys.count(want) != 1 || h.sys.count("start interval=") != 1 {
		t.Errorf("%v", h.sys.lines)
	}
	w := newHarness(t, chaosConfig(3)) // the rescue-prohibited profile
	w.start()
	if w.sys.count("rescue=prohibited rescue_servers=0 tunnel=5053,5054 direct=5055,5056") != 1 {
		t.Errorf("%v", w.sys.lines)
	}
}

func TestTierHealthEdgesOncePerChange(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	for i := 0; i < 2; i++ {
		h.pr.setDown(pTunnel)
		h.run(16)
		h.pr.setDown()
		h.run(16)
	}
	if n := h.sys.count("tier=tunnel health=failing providers=0/1"); n != 2 {
		t.Errorf("failing lines %d: %v", n, h.sys.lines)
	}
	if n := h.sys.count("tier=tunnel health=passing providers=1/1"); n != 2 {
		t.Errorf("passing lines %d: %v", n, h.sys.lines)
	}
	if h.sys.count("tier=direct") != 0 {
		t.Errorf("direct never changed: %v", h.sys.lines)
	}
	// A one-round blip is not an edge.
	before := h.sys.count("health=")
	h.pr.setDown(pTunnel)
	h.run(5)
	h.pr.setDown()
	h.run(30)
	if h.sys.count("health=") != before {
		t.Errorf("blip logged: %v", h.sys.lines)
	}
}

func TestReconcileStateEdgesOncePerChange(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(10)
	for i := 0; i < 2; i++ {
		h.hangLocal()
		h.run(70) // one reconcile sees the timeout, no restart yet
		h.local.mu.Lock()
		h.local.hang = false
		h.local.mu.Unlock()
		h.run(70)
	}
	if n := h.sys.count("reconcile state=unresponsive mode="); n != 2 {
		t.Errorf("unresponsive edges %d: %v", n, h.sys.lines)
	}
	if n := h.sys.count("reconcile state=ok mode="); n != 3 { // the first reconcile, then two recoveries
		t.Errorf("ok edges %d: %v", n, h.sys.lines)
	}
	if h.dm.restarts() != 0 {
		t.Errorf("restarted")
	}
}

func TestActuatorLinesOncePerAction(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	if n := h.sys.count("servers written mode=direct servers=127.0.0.1#5055,127.0.0.1#5056"); n != 1 {
		t.Errorf("direct written %d times: %v", n, h.sys.lines)
	}
	if n := h.sys.count("servers written mode=tunnel servers=127.0.0.1#5053"); n != 1 {
		t.Errorf("tunnel written %d times: %v", n, h.sys.lines)
	}
	if n := h.sys.count("via=kill"); n != 2 {
		t.Errorf("reloads %d: %v", n, h.sys.lines)
	}
}

func TestRestartLinesAndRefusals(t *testing.T) {
	h := newHarness(t, nil)
	h.hangLocal()
	h.start()
	h.runStep(540, 5*time.Second) // 45 minutes
	n := h.dm.restarts()
	if n != 3 {
		t.Fatalf("restarts %d", n)
	}
	for i := 1; i <= n; i++ {
		if h.sys.count("restart dnsmasq mode=") < 1 || h.sys.count(" reason=unresponsive n="+string(rune('0'+i))) != 1 {
			t.Errorf("restart %d line: %v", i, h.sys.lines)
		}
	}
	if c := h.sys.count("restart refused reason=cooldown"); c != 2 {
		t.Errorf("cooldown lines %d: %v", c, h.sys.lines)
	}
	if c := h.sys.count("restart refused reason=hourly-limit"); c != 1 {
		t.Errorf("hourly-limit lines %d: %v", c, h.sys.lines)
	}
}

func TestBudgetUnreadableRefusalLoggedOnce(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.upFail = true
	h.rf.mu.Unlock()
	h.hangLocal()
	h.start()
	h.runStep(100, 5*time.Second)
	if c := h.sys.count("restart refused reason=budget-unreadable"); c != 1 {
		t.Errorf("%d lines: %v", c, h.sys.lines)
	}
}

func TestNoClientNamesInNewLines(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.pr.setDown(pTunnel)
	h.run(30)
	for _, l := range h.sys.lines {
		if strings.Contains(l, "example.com") || strings.Contains(l, "localhost") {
			t.Errorf("name in log line %q", l)
		}
	}
}
