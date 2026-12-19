package dnsd

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Regression tests for the Codex round 1 findings on PR #63.

// partialRescueFiles fails the rescue write after a complete plaintext line
// reached the file (DI1: the file is the loaded set of the next restart).
type partialRescueFiles struct{ *recFiles }

func (f partialRescueFiles) WriteServers(b []byte) error {
	if string(b) == srvRescue {
		if err := f.recFiles.WriteServers([]byte("server=77.88.8.8\n")); err != nil {
			return err
		}
		return os.ErrInvalid
	}
	return f.recFiles.WriteServers(b)
}

func TestPartialRescueWriteCanBeLoaded(t *testing.T) {
	h := newHarness(t, nil)
	h.d.d.Files = partialRescueFiles{h.rf}
	h.toTunnel()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(31)
	if h.tier() != "tunnel" {
		t.Fatalf("wanted tier = %s", h.tier())
	}
	h.run(30) // the refused rescue is proposed again every round: one episode, one line
	if n := h.sys.count("servers file write failed"); n != 1 {
		t.Fatalf("write failure logged %d times: %v", n, h.sys.lines)
	}
	h.dm.bounce()
	if h.dm.everLoaded("77.88.8.8#53") {
		t.Fatalf("dnsmasq loaded refused rescue, mode=%q servers=%q", h.mode(), h.servers())
	}
}

func TestRuntimeUptimeReadFailureBlocksRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.seedRestarts(100, 200)
	h.start()
	h.rf.mu.Lock()
	h.rf.upFail = true
	h.rf.mu.Unlock()
	h.setLocal(LocalResult{Kind: LocalTimeout})
	h.run(200)
	b, err := os.ReadFile(h.cfg.RestartsFile)
	if h.dm.restarts() != 0 || err != nil || string(b) != "100\n200\n" {
		t.Fatalf("restarts=%d history=%q err=%v", h.dm.restarts(), b, err)
	}
}

type replacingDnsmasq struct {
	*fakeDnsmasq
	local  *fakeLocal
	checks int
}

func (d *replacingDnsmasq) PID(ctx context.Context) (int, int) {
	d.checks++
	if d.checks == 4 {
		d.bounce()
		d.local.mu.Lock()
		d.local.res = LocalResult{Kind: LocalAnswered, HasA: true}
		d.local.mu.Unlock()
	}
	return d.fakeDnsmasq.PID(ctx)
}

func TestTimeoutsDoNotRestartReplacement(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel)
	h.setLocal(LocalResult{Kind: LocalTimeout})
	h.d.d.Dnsmasq = &replacingDnsmasq{fakeDnsmasq: h.dm, local: h.local}
	h.start()
	h.run(140)
	if n := h.dm.restarts(); n != 0 {
		t.Fatalf("restarted healthy replacement %d times", n)
	}
}

type tailCutLogs struct{ *fakeDnsmasq }

func (l tailCutLogs) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	if len(lines) > 0 && strings.Contains(lines[len(lines)-1], ": server ") {
		lines = lines[:len(lines)-1]
	}
	return lines, err
}

func TestStableTruncatedTailIsInert(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel)
	h.d.d.Logs = tailCutLogs{h.dm}
	h.start()
	h.run(4)
	if n := h.sys.count("reapply mode="); n != 0 {
		t.Fatalf("reapplied %d times on a truncated dump", n)
	}
}

func TestPrepareDoesNotLeaveVerifiedTelemetry(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(4)
	if h.mode() != "tunnel" {
		t.Fatalf("initial mode=%q", h.mode())
	}
	h.cancel()
	<-h.done
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	_ = Prepare(h.cfg, h.rf)
	st, _ := os.ReadFile(h.cfg.StatusFile) // missing is fine: it is not an old ok
	if h.servers() == srvDirect && (h.mode() == "tunnel" || strings.Contains(string(st), `"recon_state":"ok"`)) {
		t.Fatalf("old verified telemetry after preparing direct: mode=%q status=%s", h.mode(), st)
	}
}
