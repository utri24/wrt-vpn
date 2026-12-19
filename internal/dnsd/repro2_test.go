package dnsd

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Regression tests for the Codex round 2 findings on PR #63. Each one failed
// on f1fa484 (before the single actuator).

// DI13: a restart at fractional uptime must survive a respawn of the selector
// inside the same second.
func TestFractionalRestartBudgetSurvivesRespawn(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.upBase += 500 * time.Millisecond
	h.pr.setDown(pTunnel)
	h.setLocal(LocalResult{Kind: LocalTimeout})
	h.start()
	for i := 0; i < 140 && h.dm.restarts() == 0; i++ {
		h.run(1)
	}
	if n := h.dm.restarts(); n != 1 {
		t.Fatalf("before respawn: %d restarts, want 1", n)
	}
	h.respawn()
	h.run(140)
	if n := h.dm.restarts(); n != 1 {
		t.Fatalf("within the original cooldown: %d restarts, want 1", n)
	}
}

// DI12: a replacement that appears while the budget is persisted is not restarted.
type replaceOnBudgetWrite struct {
	*recFiles
	h        *harness
	replaced bool
}

func (f *replaceOnBudgetWrite) WriteRestarts(ts []time.Duration) error {
	if err := f.recFiles.WriteRestarts(ts); err != nil {
		return err
	}
	if !f.replaced {
		f.replaced = true
		f.h.dm.bounce()
		f.h.setLocal(LocalResult{Kind: LocalAnswered, HasA: true})
	}
	return nil
}

func TestReplacementDuringBudgetWriteIsNotRestarted(t *testing.T) {
	h := newHarness(t, nil)
	f := &replaceOnBudgetWrite{recFiles: h.rf, h: h}
	h.d.d.Files = f
	h.pr.setDown(pTunnel)
	h.setLocal(LocalResult{Kind: LocalTimeout})
	h.start()
	h.run(140)
	if !f.replaced || h.dm.restarts() != 0 {
		t.Fatalf("replacement injected=%v, automatic restarts=%d", f.replaced, h.dm.restarts())
	}
}

// DI15: the make-safe rewrite of a cut plaintext file is followed by a reload.
type bounceOnPartialRescue struct {
	*recFiles
	dm *fakeDnsmasq
}

func (f bounceOnPartialRescue) WriteServers(b []byte) error {
	if string(b) != srvRescue {
		return f.recFiles.WriteServers(b)
	}
	if err := f.OSFiles.WriteServers([]byte("server=77.88.8.8\n")); err != nil {
		return err
	}
	f.dm.bounce()
	return os.ErrInvalid
}

func TestMakeSafeReloadsAfterPartialRescueWasLoaded(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Files = bounceOnPartialRescue{recFiles: h.rf, dm: h.dm}
	h.toTunnel()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(31)
	var loaded string
	h.dm.set(func() { loaded = strings.Join(h.dm.loaded, ",") })
	if h.servers() != srvTunnel || loaded != "127.0.0.1#5053" {
		t.Fatalf("servers=%q mode=%q loaded=%q", h.servers(), h.mode(), loaded)
	}
}

// DI7: Prepare invalidates the status file even when removal fails.
func TestPrepareInvalidatesStatusWhenRemovalFails(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(4)
	if st := h.status(); st.Tier != "tunnel" || st.ReconState != "ok" {
		t.Fatalf("initial status: %+v", st)
	}
	h.cancel()
	<-h.done
	h.rf.mu.Lock()
	h.rf.failRemove = true
	h.rf.mu.Unlock()
	if err := Prepare(h.cfg, h.rf); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(h.cfg.StatusFile)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if h.servers() != srvDirect || strings.Contains(string(b), `"recon_state":"ok"`) {
		t.Fatalf("servers=%q mode=%q status=%s", h.servers(), h.mode(), b)
	}
}

// DI6: an unknown file state can never become a mismatch through the
// strict-subset streak.
func TestUnknownFileCannotBecomeMismatch(t *testing.T) {
	h := newHarness(t, nil)
	h.failStorage(true)
	h.start()
	h.run(150)
	if mode, n := h.mode(), h.sys.count("reapply mode="); mode != "tunnel unverified" || n != 0 {
		t.Fatalf("mode=%q corrective attempts=%d", mode, n)
	}
	if n := h.sys.count("state=mismatch"); n != 0 {
		t.Fatalf("an unknown file was classified mismatch %d times: %v", n, h.sys.lines)
	}
}

// DI11: a successful dirty retry of a mismatch rewrite uses up the 60 s slot.
type failFirstTunnelCorrection struct {
	*recFiles
	writes int
}

func (f *failFirstTunnelCorrection) WriteServers(b []byte) error {
	if string(b) == srvTunnel {
		f.writes++
		if f.writes == 2 { // this attempt fails (and is recorded as a failed attempt)
			f.recFiles.mu.Lock()
			f.recFiles.failServers = true
			f.recFiles.mu.Unlock()
			err := f.recFiles.WriteServers(b)
			f.recFiles.mu.Lock()
			f.recFiles.failServers = false
			f.recFiles.mu.Unlock()
			return err
		}
	}
	return f.recFiles.WriteServers(b)
}

// correctiveGaps returns, for every corrective write of the run (a write that
// repeats the last complete write right after a successful attempt), the time
// from the reload before it to the reload it caused.
func correctiveGaps(h *harness) []time.Duration {
	h.rf.mu.Lock()
	writes, ords, oks := append([]string(nil), h.rf.writes...), append([]int(nil), h.rf.writeOrds...), append([]bool(nil), h.rf.writeOK...)
	h.rf.mu.Unlock()
	var reloads []reloadRec
	h.dm.set(func() { reloads = append(reloads, h.dm.reloadRecs...) })
	var gaps []time.Duration
	last, have, prevOK := "", false, false
	for k, w := range writes {
		if have && prevOK && w == last {
			var before, after *reloadRec
			for i := range reloads {
				if reloads[i].ord < ords[k] {
					before = &reloads[i]
				} else if after == nil {
					after = &reloads[i]
				}
			}
			if before != nil && after != nil {
				gaps = append(gaps, after.at.Sub(before.at))
			}
		}
		prevOK = oks[k]
		if oks[k] {
			last, have = w, true
		}
	}
	return gaps
}

func TestMismatchRetryConsumesReloadSlot(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Files = &failFirstTunnelCorrection{recFiles: h.rf}
	h.start()
	h.dm.set(func() { h.dm.ignoreAll = true })
	h.run(250)
	gaps := correctiveGaps(h)
	if len(gaps) < 2 {
		t.Fatalf("the corrective rewrites did not happen: %v (%d writes)", gaps, writeAttempts(h))
	}
	for _, g := range gaps {
		if g < time.Minute {
			t.Fatalf("a corrective reload %v after the reload before it: %v", g, gaps)
		}
	}
}
