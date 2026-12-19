package dnsd

import (
	"context"
	"strings"
	"testing"
)

// Regression tests for the Codex round 6 findings on PR #63.

type bareServerMarkerLogs struct{ *fakeDnsmasq }

func (l bareServerMarkerLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	for i, line := range lines {
		if j := strings.Index(line, ": server 127.0.0.1#5053:"); j >= 0 {
			lines[i] = line[:j] + ": server"
		}
	}
	return lines, err
}

// DI10: a server line cut to the bare word is malformed, not an empty set.
func TestBareServerMarkerCannotAuthorizeCorrection(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = bareServerMarkerLogs{h.dm}
	h.start()
	h.run(200)
	if n := h.sys.count("reapply mode=tunnel"); n != 0 {
		t.Fatalf("got %d corrections on malformed server lines, want 0", n)
	}
	if m := h.mode(); !strings.HasSuffix(m, "unverified") {
		t.Fatalf("mode=%q", m)
	}
}

type malformedOldestHeaderLogs struct{ *fakeDnsmasq }

func (l malformedOldestHeaderLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	const marker = " dnsmasq[1]: time "
	for i, line := range lines {
		if j := strings.Index(line, marker); j >= 0 {
			lines[i] = line[:j] + marker + "invalid"
			break
		}
	}
	return lines, err
}

// DL6: an old malformed header in the log window does not block a fresh dump.
func TestOldMalformedHeaderDoesNotBlockFreshTunnelDump(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = malformedOldestHeaderLogs{h.dm}
	h.start()
	h.run(30)
	if got := h.mode(); got != "tunnel" {
		t.Fatalf("mode=%q after a healthy tunnel transition", got)
	}
}

// DI6 (new contract): while the file is unknown, mode and status never claim
// ok or mismatch; the suffix is unverified, or down/unresponsive when that is
// dnsmasq's state; status carries pending.
func TestUnknownFileWithDnsmasqDownPublishesDown(t *testing.T) {
	h := newHarness(t, nil)
	h.failStorage(true)
	h.dm.set(func() { h.dm.present = false })
	h.start()
	h.run(4)
	mode, st := h.mode(), h.status()
	if mode != "direct down" || st.ReconState != "down" || st.Pending != "direct" || st.Tier != "direct" {
		t.Fatalf("mode=%q status=%+v", mode, st)
	}
}

// DI1: the control query goes to local dnsmasq.
func TestLocalDNSAddrMustBeLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:53": true, "127.0.0.53:5353": true, "[::1]:53": true, "192.168.1.1:53": false, "8.8.8.8:53": false, "localhost:53": false, "127.0.0.1": false} {
		c := DefaultConfig()
		c.LocalDNSAddr = addr
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("local_dns_addr %q: err=%v, want ok=%v", addr, err, ok)
		}
	}
}
