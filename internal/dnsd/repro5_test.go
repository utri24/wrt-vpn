package dnsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Regression tests for the Codex round 5 findings on PR #63.

type truncatedTCPMarkerLogs struct{ *fakeDnsmasq }

func (l truncatedTCPMarkerLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	const marker = ": child processes for TCP requests"
	for i, line := range lines {
		if j := strings.Index(line, marker); j >= 0 {
			lines[i] = line[:j+len(marker)]
		}
	}
	return lines, err
}

// DI7: a cut TCP-children line does not complete a dump.
func TestTruncatedTCPMarkerCannotVerify(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = truncatedTCPMarkerLogs{h.dm}
	h.start()
	h.run(5)
	if got := h.mode(); got != "direct unverified" {
		t.Fatalf("mode=%q", got)
	}
}

type implicitRescuePortLogs struct{ *fakeDnsmasq }

func (l implicitRescuePortLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	for i, line := range lines {
		line = strings.ReplaceAll(line, "server 77.88.8.8#53:", "server 77.88.8.8:")
		lines[i] = strings.ReplaceAll(line, "server 77.88.8.1#53:", "server 77.88.8.1:")
	}
	return lines, err
}

// DL6: an upstream shown without a port is on port 53.
func TestRescueVerifiesWithImplicitPort53(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Logs = implicitRescuePortLogs{h.dm}
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.start()
	h.run(40)
	if got := h.mode(); got != "rescue" {
		t.Fatalf("mode=%q", got)
	}
}

// DI12: nothing but the command follows the final PID check.
func TestRestartLogLineComesAfterTheCommand(t *testing.T) {
	h := newHarness(t, nil)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	seq := h.seq.get()
	r := -1
	for i, e := range seq {
		if e == "restart" && r < 0 {
			r = i
		}
	}
	if r < 1 || !strings.HasPrefix(seq[r-1], "pid:") {
		t.Fatalf("the PID check must be the event right before the restart: %v", seq[max(0, r-3):r+1])
	}
	for i, l := range h.sys.lines {
		if strings.HasPrefix(l, "restart dnsmasq ") && h.sys.ords[i] <= r {
			t.Fatalf("restart line logged before the command: %v", h.sys.lines)
		}
	}
}
