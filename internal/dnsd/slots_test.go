package dnsd

import (
	"testing"
	"time"
)

func reloadsSent(h *harness) int {
	n := 0
	h.dm.set(func() {
		for _, r := range h.dm.reloadRecs {
			if r.delivered {
				n++
			}
		}
	})
	return n
}

func reloadAttempts(h *harness) int {
	n := 0
	h.dm.set(func() { n = len(h.dm.reloadRecs) })
	return n
}

func writeAttempts(h *harness) int {
	h.rf.mu.Lock()
	defer h.rf.mu.Unlock()
	return len(h.rf.writes)
}

// A corrective reload is attempted at most once per 60 s, whether its reload
// fails or is lost. After a failed write every attempt is followed by a reload
// attempt (DI15) and is not limited: a wanted change is retried every round.
func TestReapplySlot(t *testing.T) {
	for _, mode := range []string{"reload-error", "write-error"} {
		h := newHarness(t, nil)
		h.start()
		h.run(6)
		h.dm.set(func() { h.dm.loaded = []string{"127.0.0.1#5056"}; h.dm.ignoreAll = true }) // mismatch
		if mode == "reload-error" {
			h.dm.set(func() { h.dm.reloadErr = true })
		} else {
			h.failStorage(true)
		}
		r0, w0 := reloadAttempts(h), writeAttempts(h)
		h.runStep(60, 2*time.Second) // 120 s
		r, w := reloadAttempts(h)-r0, writeAttempts(h)-w0
		switch mode {
		case "reload-error":
			if r < 1 || r > 3 {
				t.Errorf("%s: %d reload attempts in 120 s, want one per 60 s", mode, r)
			}
		case "write-error":
			if w < 10 || r > w {
				t.Errorf("%s: %d reloads, %d write attempts in 120 s; every failed attempt is retried", mode, r, w)
			}
		}
		if h.dm.restarts() != 0 {
			t.Errorf("%s: restarted", mode)
		}
	}
}

// A lasting fault logs once when it starts and once, with the count, when it ends.
func TestLastingFaultsLogOncePerEpisode(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(70)
	h.failStorage(true)
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	h.pr.setDown(pTunnel)
	h.runStep(120, 5*time.Second)
	if n := h.sys.count("servers file write failed err="); n != 1 {
		t.Errorf("write failures logged %d times: %v", n, h.sys.lines)
	}
	if n := h.sys.count("mode file write failed err="); n != 1 {
		t.Errorf("mode failures logged %d times: %v", n, h.sys.lines)
	}
	h.failStorage(false)
	h.rf.mu.Lock()
	h.rf.failTelem = false
	h.rf.mu.Unlock()
	h.runStep(12, 5*time.Second)
	if h.sys.count("servers file write ok after=") != 1 || h.sys.count("mode file write ok after=") != 1 {
		t.Errorf("closing lines: %v", h.sys.lines)
	}
}

// The mode names the tier of the last full write, not the wanted tier, and is
// unverified until a dump after the last write and reload.
func TestModeNamesTheFileTierNotTheWantedTier(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(70)
	if h.mode() != "tunnel" {
		t.Fatalf("mode %q", h.mode())
	}
	h.failStorage(true)
	h.pr.setDown(pTunnel)
	h.run(25) // direct is wanted, its write fails
	if h.mode() != "direct unverified" {
		t.Errorf("file state unknown: want the wanted tier marked unverified, got %q", h.mode())
	}
	st := h.status()
	if st.Pending != "direct" {
		t.Errorf("status %+v", st)
	}
	h.failStorage(false)
	h.run(6)
	if h.mode() != "direct unverified" && h.mode() != "direct" {
		t.Errorf("after the retry: %q", h.mode())
	}
	h.run(70)
	if h.mode() != "direct" {
		t.Errorf("verified after a dump: %q", h.mode())
	}
	if h.status().Pending != "" {
		t.Errorf("pending left: %+v", h.status())
	}
}
