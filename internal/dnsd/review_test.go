package dnsd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// More regression tests for the Codex round 1 findings on PR #63 (the
// reproducers themselves are in repro_test.go).

// ---- DI1: a refused rescue write never leaves plaintext for the next start ----

// blockSafeFiles cuts the rescue write after its first line and, while block is
// set, fails every other servers write without touching the file.
type blockSafeFiles struct {
	*recFiles
	block *atomic.Bool
}

func (f blockSafeFiles) WriteServers(b []byte) error {
	if string(b) == srvRescue {
		if err := f.recFiles.WriteServers([]byte("server=77.88.8.8\n")); err != nil {
			return err
		}
		return os.ErrInvalid
	}
	if f.block.Load() {
		f.recFiles.seq.add("servers")
		return os.ErrInvalid
	}
	return f.recFiles.WriteServers(b)
}

func TestRefusedRescueWriteIsMadeSafeAndRetriedEveryRound(t *testing.T) {
	h := newHarness(t, nil)
	var block atomic.Bool
	h.d.d.Files = blockSafeFiles{h.rf, &block}
	h.toTunnel()
	block.Store(true)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(100)                                                 // many rounds: the writes keep failing and are logged once
	if n := h.sys.count("servers file write failed"); n != 2 { // one episode per written set: rescue and tunnel
		t.Fatalf("write failure logged %d times, want once per episode: %v", n, h.sys.lines)
	}
	if n := len(h.sys.lines); n > 40 {
		t.Fatalf("%d log lines for one lasting fault (DL11): %v", n, h.sys.lines)
	}
	if h.dm.everLoaded("77.88.8.8#53") {
		t.Fatalf("a reload loaded the cut rescue file while no write could clean it")
	}
	block.Store(false)
	h.run(10)
	if h.sys.count("servers file write ok after=") < 1 {
		t.Fatalf("no recovery line after storage recovered: %v", h.sys.lines)
	}
	if strings.Contains(h.servers(), "77.88") {
		t.Fatalf("plaintext left in the servers file: %q", h.servers())
	}
	h.dm.bounce()
	if h.dm.everLoaded("77.88.8.8#53") {
		t.Fatalf("dnsmasq loaded the refused rescue set")
	}
}

func TestRefusedRescueWithNoSafeSetEmptiesTheFile(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.failServers, h.rf.failPartial = true, true // every write leaves its first line and fails
	h.rf.mu.Unlock()
	h.start()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(40)
	if strings.Contains(h.servers(), "77.88") {
		t.Fatalf("plaintext left in the servers file: %q", h.servers())
	}
	if h.servers() != "" {
		t.Fatalf("no safe set is known: the file must be empty, got %q", h.servers())
	}
	h.dm.bounce()
	if h.dm.everLoaded("77.88.8.8#53") {
		t.Fatalf("dnsmasq loaded the refused rescue set")
	}
}

// ---- DI14 ----

func TestRuntimeUptimeFailureRefusalLoggedOnce(t *testing.T) {
	h := newHarness(t, nil)
	h.seedRestarts(100, 200)
	h.start()
	h.rf.mu.Lock()
	h.rf.upFail = true
	h.rf.mu.Unlock()
	h.hangLocal()
	h.runStep(120, 5*time.Second) // several rounds of three unresponsive reconciliations
	if n := h.sys.count("restart refused reason=budget-unreadable"); n != 1 {
		t.Fatalf("refusal logged %d times: %v", n, h.sys.lines)
	}
	if h.dm.restarts() != 0 {
		t.Fatalf("restarted without uptime")
	}
}

// ---- DI12 ----

func TestPIDChangeResetsUnresponsiveStreak(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(65) // boot settles; reconciliations are then 60 s apart
	h.hangLocal()
	h.run(125)    // two unresponsive reconciliations of the first process
	h.dm.bounce() // a replacement that does not answer either
	h.run(120)    // two of its own: not three in a row of one process
	if n := h.dm.restarts(); n != 0 {
		t.Fatalf("restarted after %d, the streak must restart with the new PID: %v", n, h.dm.restartAt)
	}
	h.run(70) // its third
	h.dm.mu.Lock()
	n, old := len(h.dm.restartOld), append([]int(nil), h.dm.restartOld...)
	pid := h.dm.pid
	h.dm.mu.Unlock()
	if n != 1 || old[0] != pid-1 {
		t.Fatalf("restarts replaced %v, want one restart of the replacement (current pid %d)", old, pid)
	}
}

// ---- DI10 ----

type toggleTailCut struct {
	*fakeDnsmasq
	on *atomic.Bool
}

func (l toggleTailCut) Lines(ctx context.Context) ([]string, error) {
	lines, err := l.fakeDnsmasq.Lines(ctx)
	if l.on.Load() && len(lines) > 0 && strings.Contains(lines[len(lines)-1], ": server ") {
		lines = lines[:len(lines)-1]
	}
	return lines, err
}

func TestTruncatedDumpNeedsThreeSightingsToReapply(t *testing.T) {
	cases := []struct {
		name    string
		offAt   int // seconds into the run at which the log reads become complete (0: never)
		runFor  int
		reapply int
	}{
		{"one truncated dump", 30, 130, 0},
		{"the same truncated dump twice", 100, 130, 0},
		{"persistent subset, before the third", 0, 100, 0},
		{"persistent subset, at the third", 0, 130, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.pr.setDown(pTunnel) // direct tier: two servers
			var cut atomic.Bool
			cut.Store(true)
			h.d.d.Logs = toggleTailCut{h.dm, &cut}
			h.start()
			if tc.offAt > 0 {
				h.run(tc.offAt)
				cut.Store(false)
			}
			h.run(tc.runFor - tc.offAt)
			if n := h.sys.count("reapply mode="); n != tc.reapply {
				t.Fatalf("%d reapplies, want %d: %v", n, tc.reapply, h.sys.lines)
			}
		})
	}
}

func TestForeignAddressIsAMismatchAtOnce(t *testing.T) {
	h := newHarness(t, nil)
	h.pr.setDown(pTunnel)
	h.start()
	h.run(5) // verified
	h.dm.set(func() { h.dm.loaded = append(h.dm.loaded, "9.9.9.9#53") })
	h.run(65) // the next reconciliation
	if n := h.sys.count("reapply mode="); n != 1 {
		t.Fatalf("%d reapplies, want 1 at the first sighting of an address outside the set: %v", n, h.sys.lines)
	}
}

// ---- DI7 / DI8: prepare ----

func seqIndex(seq []string, prefix string) int {
	for i, e := range seq {
		if strings.HasPrefix(e, prefix) {
			return i
		}
	}
	return -1
}

func TestPrepareInvalidatesTelemetryBeforeTheServersFile(t *testing.T) {
	h := newHarness(t, nil)
	close(h.done) // the daemon is not started
	if err := Prepare(h.cfg, h.rf); err != nil {
		t.Fatal(err)
	}
	seq := h.seq.get()
	if r, w := seqIndex(seq, "remove-telemetry"), seqIndex(seq, "servers"); r < 0 || w < 0 || r > w {
		t.Fatalf("telemetry must be removed before the servers write: %v", seq)
	}
	if h.servers() != srvDirect || h.mode() != "direct unverified" {
		t.Fatalf("servers %q mode %q", h.servers(), h.mode())
	}
}

func TestPrepareFallsBackToDirectUnverifiedWhenRemovalFails(t *testing.T) {
	h := newHarness(t, nil)
	close(h.done) // the daemon is not started
	h.rf.mu.Lock()
	h.rf.failRemove = true
	h.rf.mu.Unlock()
	if err := Prepare(h.cfg, h.rf); err != nil {
		t.Fatal(err)
	}
	seq := h.seq.get()
	if m, w := seqIndex(seq, "mode:direct unverified"), seqIndex(seq, "servers"); m < 0 || w < 0 || m > w {
		t.Fatalf("direct unverified must be written before the servers write: %v", seq)
	}
}

func TestPrepareTelemetryFailureIsNotAnError(t *testing.T) {
	h := newHarness(t, nil)
	close(h.done) // the daemon is not started
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = true, true
	h.rf.mu.Unlock()
	if err := Prepare(h.cfg, h.rf); err != nil {
		t.Fatalf("the service must start: %v", err)
	}
	if h.servers() != srvDirect {
		t.Fatalf("servers %q", h.servers())
	}
}

func TestPrepareServersFailureIsAnErrorAfterInvalidating(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(4)
	h.cancel()
	<-h.done
	h.failStorage(true)
	if err := Prepare(h.cfg, h.rf); err == nil {
		t.Fatal("a failed servers write must be reported")
	}
	if h.mode() == "tunnel" {
		t.Fatalf("old verified mode survived: %q", h.mode())
	}
}

// ---- DI13 / DL11: the budget ----

func TestRestartBudgetStampedWithTheExactUptime(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.upBase = 2*time.Hour + 300*time.Millisecond
	h.hangLocal()
	h.start()
	h.run(140)
	if h.dm.restarts() != 1 {
		t.Fatalf("restarts %d", h.dm.restarts())
	}
	up := h.rf.upBase + h.dm.restartAt[0].Sub(t0)
	b, _ := os.ReadFile(h.cfg.RestartsFile)
	want := fmt.Sprintf("%d.%03d", up.Milliseconds()/1000, up.Milliseconds()%1000)
	if got := strings.TrimSpace(string(b)); got != want {
		t.Fatalf("persisted %q, want %s (the exact uptime at the invocation, never rounded up)", got, want)
	}
}

func TestBudgetWriteFailureLoggedAndAlertedOncePerEpisode(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.failRestart = true
	h.rf.mu.Unlock()
	h.hangLocal()
	h.start()
	h.runStep(120, 5*time.Second) // 10 minutes: three refused restarts
	if n := h.sys.count("restarts file write failed"); n != 1 {
		t.Fatalf("write failure logged %d times: %v", n, h.sys.lines)
	}
	if n := h.sys.count("alert=budget-write-failed"); n != 1 {
		t.Fatalf("alert raised %d times, want once while the failure lasts: %v", n, h.sys.lines)
	}
	h.local.mu.Lock()
	h.local.hang = false
	h.local.mu.Unlock()
	h.run(130)
	if n := h.sys.count("restarts file write failure ended after="); n != 1 {
		t.Fatalf("episode end logged %d times: %v", n, h.sys.lines)
	}
	if h.sys.count("recovered alert=budget-write-failed") != 1 {
		t.Fatalf("alert not recovered: %v", h.sys.lines)
	}
}
