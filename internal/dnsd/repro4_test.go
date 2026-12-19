package dnsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Regression tests for the Codex round 4 findings on PR #63.

// DI1: Prepare truncates after a failed write.
func TestPrepareClearsRescueAfterOneFailedWrite(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.start()
	h.run(35)
	if h.servers() != srvRescue {
		t.Fatalf("setup: servers=%q", h.servers())
	}
	h.cancel()
	<-h.done
	h.rf.mu.Lock()
	h.rf.failOnce = 1
	h.rf.mu.Unlock()
	_ = Prepare(h.cfg, h.rf)
	h.dm.bounce()
	var loaded []string
	h.dm.set(func() { loaded = append(loaded, h.dm.loaded...) })
	for _, addr := range loaded {
		if strings.HasPrefix(addr, "77.88.") {
			t.Fatalf("new dnsmasq loaded rescue after prepare: %v", loaded)
		}
	}
}

// DI7: a dump without its cache header is incomplete.
type missingCacheHeaderLogs struct{ *fakeDnsmasq }

func (l missingCacheHeaderLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	kept := lines[:0]
	for _, line := range lines {
		if !strings.Contains(line, ": cache size ") {
			kept = append(kept, line)
		}
	}
	return kept, err
}

func TestDumpWithoutCacheHeaderIsUnverified(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel)
	h.d.d.Logs = missingCacheHeaderLogs{h.dm}
	h.start()
	h.run(5)
	if got := h.mode(); got != "direct unverified" {
		t.Fatalf("mode=%q", got)
	}
}

// DI11: the limiter counts from the reload attempt that really happened.
type slowSecondReload struct {
	*fakeDnsmasq
	h     *harness
	calls int
}

func (d *slowSecondReload) Reload(ctx context.Context) error {
	d.calls++
	if d.calls == 2 {
		d.h.clk.Advance(5 * time.Second)
	}
	return d.fakeDnsmasq.Reload(ctx)
}

func TestCorrectionWaitsFromActualReloadAttempt(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.ReconcileIntervalS = 53 })
	h.d.d.Dnsmasq = &slowSecondReload{fakeDnsmasq: h.dm, h: h}
	h.start()
	h.dm.set(func() { h.dm.ignoreReloads = 1 })
	h.run(160)
	gaps := correctiveGaps(h)
	if len(gaps) == 0 {
		t.Fatal("no corrective reload")
	}
	if gaps[0] < time.Minute {
		t.Fatalf("first corrective reload followed the lost reload by %v", gaps[0])
	}
}

// DL6: a repeated rescue address is a configuration error.
func TestRepeatedRescueAddressVerifiesAsOneUpstream(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rescue = []string{"77.88.8.8", "77.88.8.8"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a repeated rescue address passed validation")
	}
}

// DL9: the alert clock runs although uptime is unreadable from the start.
func TestUnverifiedAlertWithUptimeUnreadableFromStart(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.upFail = true
	h.dm.set(func() { h.dm.dropDumps = true })
	h.pr.setDown(pTunnel)
	h.start()
	h.run(240)
	if n := h.sys.count("alert=unverified"); n != 1 {
		t.Fatalf("unverified alerts=%d", n)
	}
}
