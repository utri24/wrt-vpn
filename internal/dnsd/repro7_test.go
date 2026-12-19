package dnsd

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Regression tests for the Codex round 7 findings on PR #63.

// DL6: the verifying reconciliation after a write is not pre-empted by an
// earlier armed periodic one.
func TestEarlyPeriodicReconcileKeepsPlaintextRepairDue(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.ReconcileIntervalS = 63 })
	h.gated = true
	h.installDaemon()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.start()
	h.stepTo(t0.Add(84 * time.Second))
	if got := h.mode(); got != "rescue" {
		t.Fatalf("setup mode = %q, want verified rescue", got)
	}
	h.dm.set(func() { h.dm.ignoreReloads = 1 })
	h.pr.setDown(pTunnel)
	h.stepTo(t0.Add(100 * time.Second))
	if got := h.servers(); got != srvDirect {
		t.Fatalf("rescue exit did not write direct: %q", got)
	}
	var loaded []string
	h.dm.set(func() { loaded = append(loaded, h.dm.loaded...) })
	for _, addr := range loaded {
		if strings.HasPrefix(addr, "77.88.") {
			t.Fatalf("plaintext still loaded after the fast repair window: %v, mode=%q", loaded, h.mode())
		}
	}
}

// DA5: local_dns_addr is not a listener of the profile.
func TestLocalDNSAddrCannotBeAProxyListener(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalDNSAddr = "127.0.0.1:5053"
	if err := cfg.Validate(); err == nil {
		t.Fatal("local_dns_addr on the tunnel listener port was accepted")
	}
	for _, r := range DefaultConfig().Resolvers {
		c := DefaultConfig()
		c.LocalDNSAddr = "127.0.0.1:" + strconv.Itoa(r.Port)
		if c.Validate() == nil {
			t.Errorf("local_dns_addr on the %s listener port %d was accepted", r.Name, r.Port)
		}
	}
}

type tabSeparatedDumpLogs struct{ *fakeDnsmasq }

func (l tabSeparatedDumpLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	for i, line := range lines {
		lines[i] = strings.Replace(line, ": server 127.0.0.1#5053:", ": server\t127.0.0.1#5053:", 1)
	}
	return lines, err
}

// DA4: a server line with a tab after the word is a malformed dump line.
func TestMalformedServerSeparatorCannotAuthorizeCorrection(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = tabSeparatedDumpLogs{h.dm}
	h.start()
	h.run(200)
	if got := h.sys.count("reapply mode=tunnel"); got != 0 {
		t.Fatalf("made %d corrections on malformed server lines", got)
	}
}
