package dnsd

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Regression tests for the Codex round 3 findings on PR #63.

// DI14: a failing second startup uptime read must not drop the budget.
type failSecondStartupUptime struct {
	*recFiles
	reads int
}

func (f *failSecondStartupUptime) Uptime() (time.Duration, error) {
	f.reads++
	if f.reads == 2 {
		return 0, os.ErrPermission
	}
	return f.recFiles.Uptime()
}

func TestSecondStartupUptimeReadPreservesBudget(t *testing.T) {
	h := newHarness(t, nil)
	h.seedRestarts(7190)
	h.d.d.Files = &failSecondStartupUptime{recFiles: h.rf}
	h.pr.setDown(pTunnel)
	h.setLocal(LocalResult{Kind: LocalTimeout})
	h.start()
	h.run(140)
	b, err := os.ReadFile(h.cfg.RestartsFile)
	if n := h.dm.restarts(); n != 0 || err != nil || string(b) != "7190.000\n" && string(b) != "7190\n" {
		t.Fatalf("restarts=%d history=%q err=%v", n, b, err)
	}
}

// DI10: a malformed address token in the dump is no foreign upstream.
type malformedAddressLogs struct{ *fakeDnsmasq }

func (l malformedAddressLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	for i, line := range lines {
		lines[i] = strings.ReplaceAll(line, "server 127.0.0.1#5055:", "server not-an-address:")
	}
	return lines, err
}

func TestMalformedDumpAddressIsInert(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = malformedAddressLogs{h.dm}
	h.pr.setDown(pTunnel)
	h.start()
	h.run(70)
	if n := reloadAttempts(h); n != 1 {
		t.Fatalf("got %d reloads, want only the startup reload", n)
	}
	if mode := h.mode(); mode != "direct unverified" {
		t.Fatalf("mode=%q", mode)
	}
}

// DI11 across a respawn (contract: the limiter holds within one selector
// process; a start adds at most one startup reload and one fast plaintext
// correction before the 60 s spacing applies again).
func TestCorrectionsAfterARespawnAreBounded(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.start()
	h.run(35)
	if h.mode() != "rescue" {
		t.Fatalf("before recovery: mode=%q", h.mode())
	}
	h.dm.set(func() { h.dm.ignoreAll = true })
	h.pr.setDown(pTunnel)
	h.run(20)
	h.respawn()
	before := reloadAttempts(h) // the startup reload is inside respawn
	h.run(60)
	if got := reloadAttempts(h) - before; got > 1 {
		t.Fatalf("%d reloads in the first minute after the respawn, want at most one correction", got)
	}
	h.run(300)
	var rs []reloadRec
	h.dm.set(func() { rs = append(rs, h.dm.reloadRecs[before:]...) })
	for i := 1; i < len(rs); i++ {
		if g := rs[i].at.Sub(rs[i-1].at); g < time.Minute {
			t.Fatalf("corrections %v apart after the respawn: %v", g, rs)
		}
	}
}

// Codex's original scenario, kept to show what the contract allows: the
// respawned selector sends its startup reload and at most one correction.
func TestCorrectionAfterRespawnIsAtMostOne(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.start()
	h.run(35)
	h.dm.set(func() { h.dm.ignoreAll = true })
	h.pr.setDown(pTunnel)
	h.run(20)
	before := reloadAttempts(h)
	h.respawn()
	h.run(5)
	if got := reloadAttempts(h) - before; got > 2 {
		t.Fatalf("got %d reloads after respawn, want the startup reload and at most one correction", got)
	}
}
