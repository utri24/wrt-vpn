package dnsd

import (
	"os"
	"testing"
	"time"
)

func fileGone(p string) bool { _, err := os.Stat(p); return os.IsNotExist(err) }

func TestUnverifiedLineLogsLoadedSetOncePerChange(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.ignoreAll = true; h.dm.loaded = []string{"9.9.9.10#53", "127.0.0.1#5055"} })
	h.start()
	h.runStep(150, 2*time.Second)
	if n := h.sys.count(" loaded="); n != 1 || h.sys.count("unverified mode=direct loaded=127.0.0.1#5055,9.9.9.10#53") != 1 {
		t.Fatalf("want one line with the loaded set, got %d: %v", n, h.sys.lines)
	}
	// No usable dump: loaded=unknown, once, and the mismatch key is not repeated.
	h.dm.set(func() { h.dm.dropDumps = true })
	h.runStep(150, 2*time.Second)
	if h.sys.count("loaded=unknown") != 1 || h.sys.count(" loaded=") != 2 {
		t.Fatalf("want one unknown line: %v", h.sys.lines)
	}
}

func TestRescueProhibitedHoldOneLinePerEpisode(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.RescueAllowed, c.Rescue = false, nil })
	h.toTunnel()
	for ep := 1; ep <= 2; ep++ {
		h.pr.setDown(pTunnel, pDirect, pDirect2)
		h.runStep(60, 5*time.Second)
		if n := h.sys.count("hold mode=tunnel reason=rescue-prohibited"); n != ep {
			t.Fatalf("episode %d: %d hold lines: %v", ep, n, h.sys.lines)
		}
		if h.sys.count("hold-cleared") != ep-1 {
			t.Fatalf("cleared early: %v", h.sys.lines)
		}
		h.pr.setDown()
		h.runStep(6, 5*time.Second)
		if n := h.sys.count("hold-cleared mode=tunnel reason=rescue-prohibited"); n != ep {
			t.Fatalf("episode %d: %d cleared lines: %v", ep, n, h.sys.lines)
		}
	}
}

func TestRescueAllowedHasNoHoldLine(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.runStep(60, 5*time.Second)
	if h.sys.count("hold") != 0 {
		t.Errorf("%v", h.sys.lines)
	}
}

func TestDwellDeferralLoggedOncePerDeferral(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.pr.setDown(pTunnel)
	h.run(20) // tunnel-failed: direct entered
	h.pr.setDown()
	h.run(40) // tunnel passes 10 s, dwell (60 s) not over
	if h.tier() != "direct" || h.sys.count("hold mode=direct reason=dwell") != 1 {
		t.Fatalf("tier %s: %v", h.tier(), h.sys.lines)
	}
	h.run(40)
	if h.tier() != "tunnel" || h.sys.count("reason=dwell") != 1 {
		t.Fatalf("tier %s: %v", h.tier(), h.sys.lines)
	}
	if h.sys.count("hold-cleared") != 0 {
		t.Errorf("dwell has no cleared line: %v", h.sys.lines)
	}
}

func TestRestartRefusedWhenProcessVanishedIsDownNotMultiple(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.zeroAfter = 3 }) // the 4th PID call (the restart re-check) finds no process
	h.hangLocal()
	h.start()
	h.runStep(40, 5*time.Second)
	if h.dm.restarts() != 0 {
		t.Fatalf("restarted a vanished dnsmasq")
	}
	if h.sys.count("alert=multiple-dnsmasq") != 0 || h.sys.count("alert=down") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	if ts, _ := h.files.ReadRestarts(); len(ts) != 0 {
		t.Errorf("refused restart consumed the budget: %v", ts)
	}
}

func TestNonOKStateThatCannotBePublishedRemovesTelemetry(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(70)
	if h.mode() != "tunnel" {
		t.Fatalf("mode %q", h.mode())
	}
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	h.dm.set(func() { h.dm.ignoreAll = true; h.dm.loaded = []string{"127.0.0.1#5055"} })
	h.run(130)
	if !fileGone(h.cfg.ModeFile) || !fileGone(h.cfg.StatusFile) {
		t.Fatalf("stale telemetry left: mode %q", h.mode())
	}
}

func TestOKStateWriteFailureKeepsFiles(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(70)
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	h.run(130)
	if fileGone(h.cfg.ModeFile) {
		t.Fatal("ok state must not remove the files")
	}
}
