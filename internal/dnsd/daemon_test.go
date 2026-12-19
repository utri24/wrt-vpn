package dnsd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	srvTunnel = "server=127.0.0.1#5053\n"
	srvDirect = "server=127.0.0.1#5055\nserver=127.0.0.1#5056\n"
	srvRescue = "server=77.88.8.8\nserver=77.88.8.1\n"
)

func (h *harness) status() Status {
	h.t.Helper()
	var st Status
	b, err := os.ReadFile(h.cfg.StatusFile)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		h.t.Fatal(err)
	}
	return st
}

// toTunnel starts the daemon and runs until the boot fail-back to tunnel.
func (h *harness) toTunnel() {
	h.start()
	h.run(20)
	if h.tier() != "tunnel" {
		h.t.Fatalf("tier %s, want tunnel", h.tier())
	}
}

func TestBootDirectThenTunnel(t *testing.T) {
	h := newHarness(t, nil)
	os.WriteFile(h.cfg.PrioritySelectedFile, []byte("vpn\n"), 0o644)
	h.start()
	if h.servers() != srvDirect || h.mode() != "direct unverified" {
		t.Fatalf("startup: %q %q", h.servers(), h.mode())
	}
	if h.sys.count("mode=direct from=none reason=start") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	h.run(4) // first reconcile at +2 s verifies the direct servers
	if h.mode() != "direct" {
		t.Errorf("mode after reconcile %q", h.mode())
	}
	h.run(16)
	if h.tier() != "tunnel" || h.servers() != srvTunnel {
		t.Fatalf("tier %s servers %q", h.tier(), h.servers())
	}
	if h.sys.count("mode=tunnel from=direct reason=fail-back") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	h.run(4)
	if h.mode() != "tunnel" {
		t.Errorf("mode %q", h.mode())
	}
	st := h.status()
	if st.Tier != "tunnel" || st.Reason != "fail-back" || st.ReconState != "ok" || st.TunnelEgress != "vpn" ||
		st.LastOKReconcile == "" || st.Version != "test" || st.Restarts != 0 {
		t.Errorf("status %+v", st)
	}
}

func TestTunnelEgressValues(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	if h.status().TunnelEgress != "unknown" {
		t.Error("missing file must be unknown")
	}
	os.WriteFile(h.cfg.PrioritySelectedFile, []byte("direct\n"), 0o644)
	h.run(5)
	if h.status().TunnelEgress != "direct" {
		t.Errorf("%+v", h.status())
	}
}

func TestTunnelDownGoesDirect(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.pr.setDown(pTunnel)
	h.run(20)
	if h.tier() != "direct" || h.servers() != srvDirect {
		t.Fatalf("tier %s servers %q", h.tier(), h.servers())
	}
	if h.sys.count("mode=direct from=tunnel reason=tunnel-failed") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	h.run(4)
	if h.mode() != "direct" {
		t.Errorf("mode %q", h.mode())
	}
}

func TestRescueAndRecovery(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(45)
	if h.tier() != "rescue" || h.servers() != srvRescue {
		t.Fatalf("tier %s servers %q", h.tier(), h.servers())
	}
	h.run(4)
	if h.mode() != "rescue" {
		t.Errorf("rescue must verify against 77.88.8.8#53: mode %q", h.mode())
	}
	h.pr.setDown()
	h.run(20)
	if h.tier() != "tunnel" || h.servers() != srvTunnel {
		t.Fatalf("tier %s servers %q", h.tier(), h.servers())
	}
	if h.sys.count("reason=encrypted-recovered") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
}

func TestRescueProhibitedNeverWritesPlaintext(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.RescueAllowed, c.Rescue = false, nil })
	// Validate forbids a rescue list here; put one back so the test can prove
	// the daemon would never write it.
	h.d.cfg.Rescue = DefaultConfig().Rescue
	h.toTunnel()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.runStep(300, 5*time.Second)
	if h.tier() == "rescue" || h.dm.everLoaded("77.88") || strings.Contains(h.servers(), "77.88") {
		t.Fatalf("plaintext servers appeared: tier %s servers %q", h.tier(), h.servers())
	}
	if h.tier() != "tunnel" {
		t.Errorf("must keep the last encrypted tier, got %s", h.tier())
	}
}

func TestMissedReloadReapplied(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.dm.set(func() { h.dm.ignoreReloads = 1 }) // the tunnel transition's SIGHUP is lost
	h.run(22)
	if h.tier() != "tunnel" {
		t.Fatal(h.tier())
	}
	// The mismatch is seen at once, but no corrective reload goes out within
	// 60 s of the reload that was lost (DI11).
	if h.sys.count("reapply mode=") != 0 || h.mode() != "tunnel mismatch" {
		t.Errorf("mode %q syslog %v", h.mode(), h.sys.lines)
	}
	h.run(60) // the first round 60 s after the lost reload
	if h.sys.count("reapply mode=tunnel state=mismatch") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	h.run(6)
	if h.mode() != "tunnel" || h.dm.restarts() != 0 {
		t.Errorf("mode %q restarts %d", h.mode(), h.dm.restarts())
	}
	if len(h.dm.loaded) != 1 || h.dm.loaded[0] != "127.0.0.1#5053" {
		t.Errorf("loaded %v", h.dm.loaded)
	}
}

func TestMismatchNeverRestartsAlertsPersistent(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.dm.set(func() { h.dm.ignoreAll = true }) // SIGHUP never works
	h.runStep(300, 2*time.Second)
	if h.dm.restarts() != 0 {
		t.Fatalf("a mismatch restarted dnsmasq %d times", h.dm.restarts())
	}
	if h.sys.count("alert=mismatch-persistent") < 1 || h.sys.count("reapply") < 1 || reloadsSent(h) < 4 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	if !strings.HasSuffix(h.mode(), " mismatch") {
		t.Errorf("mode %q", h.mode())
	}
}

func TestStaleDumpOnlyUnverifiedNoRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() {
		h.dm.dropDumps = true
		// A historical, matching dump from long ago.
		pre := "Tue Dec 15 08:00:00 2026 daemon.info dnsmasq[1]: "
		h.dm.log = []string{pre + "time 1", pre + "child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20.",
			pre + "server 127.0.0.1#5055: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms",
			pre + "server 127.0.0.1#5056: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"}
	})
	h.start()
	h.runStep(100, time.Second)
	if h.sys.count("alert=unverified") != 0 {
		t.Fatal("alert before 2 minutes")
	}
	h.runStep(60, 2*time.Second) // ~220 s total
	if h.sys.count("alert=unverified") != 1 {
		t.Errorf("want one throttled alert, syslog %v", h.sys.lines)
	}
	if h.dm.restarts() != 0 || strings.Count(h.mode(), "unverified") != 1 {
		t.Errorf("restarts %d mode %q", h.dm.restarts(), h.mode())
	}
}

func TestPIDChangeMidReconcileUnverified(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.changePID = true })
	h.start()
	h.runStep(100, 2*time.Second)
	if h.dm.restarts() != 0 || h.mode() != "tunnel unverified" {
		t.Errorf("restarts %d mode %q", h.dm.restarts(), h.mode())
	}
}

func TestLocalHangUnresponsiveBoundedRestarts(t *testing.T) {
	h := newHarness(t, nil)
	h.local.mu.Lock()
	h.local.hang = true
	h.local.mu.Unlock()
	h.start()
	h.runStep(540, 5*time.Second) // 45 minutes
	n := h.dm.restarts()
	if n < 2 || n > 3 {
		t.Fatalf("restarts %d, want 2..3 (cooldown 10 min, 3 per hour)", n)
	}
	for i := 1; i < n; i++ {
		if h.dm.restartAt[i].Sub(h.dm.restartAt[i-1]) < 10*time.Minute {
			t.Errorf("restarts %v violate the cooldown", h.dm.restartAt)
		}
	}
	if !strings.HasPrefix(h.mode(), "tunnel unresponsive") && !strings.HasPrefix(h.mode(), "direct unresponsive") {
		t.Errorf("mode %q", h.mode())
	}
	if h.status().Restarts != n {
		t.Errorf("status restarts %d != %d", h.status().Restarts, n)
	}
	if h.sys.count("restart dnsmasq") != n {
		t.Errorf("syslog restarts %d != %d", h.sys.count("restart dnsmasq"), n)
	}
}

func TestDnsmasqAbsentDownNoRestartAlertThrottled(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(30)
	h.dm.set(func() { h.dm.present = false })
	h.runStep(300, 5*time.Second) // 25 minutes
	if h.dm.restarts() != 0 {
		t.Fatalf("restarts %d: procd respawns dnsmasq, never the daemon", h.dm.restarts())
	}
	n := h.sys.count("alert=down")
	if n < 2 || n > 4 {
		t.Errorf("alert lines %d, want throttled to one per 10 min (about 3)", n)
	}
	if !strings.HasSuffix(h.mode(), " down") {
		t.Errorf("mode %q", h.mode())
	}
	h.dm.set(func() { h.dm.present = true })
	h.runStep(30, 5*time.Second)
	if h.sys.count("recovered alert=down") != 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	if h.mode() != "tunnel" {
		t.Errorf("mode %q", h.mode())
	}
}

// DI17: ticks that fall inside a running round coalesce into one follow-up
// round that starts when it ends.
func TestRoundsNeverOverlapAndNeverDropTicks(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.ProbeTimeoutMS = 8000 // longer than interval_s
		c.ReconcileAfterTransitionS = 3600
		c.ReconcileIntervalS = 3600
	})
	h.pr.hang = true
	go func() { _ = h.d.Run(h.ctx); close(h.done) }()
	const probes = 3 * 2
	h.clk.BlockUntilTimers(2) // round + reconcile timers
	h.clk.Advance(5 * time.Second)
	h.clk.BlockUntilTimers(2 + probes) // round 1 launched at t=5
	h.clk.Advance(5 * time.Second)     // tick at t=10 while round 1 is still probing
	h.waitEv("skip")
	h.clk.Advance(3 * time.Second) // t=13: round 1 ends; the queued tick starts round 2 at once
	h.waitEv("round")
	h.clk.BlockUntilTimers(2 + probes) // round 2's probe timers exist at t=13, not t=15
	h.pr.mu.Lock()
	max := h.pr.maxInflight
	h.pr.mu.Unlock()
	if max > probes {
		t.Errorf("max in-flight probes %d > %d: rounds overlapped", max, probes)
	}
}

func TestServersFileWrittenInPlace(t *testing.T) {
	h := newHarness(t, nil)
	if err := os.WriteFile(h.cfg.ServersFile, []byte("# old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(h.cfg.ServersFile)
	h.toTunnel()
	after, err := os.Stat(h.cfg.ServersFile)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("servers file inode changed: %v", err)
	}
	if h.servers() != srvTunnel {
		t.Errorf("servers %q", h.servers())
	}
}

func TestRestartTunnelOnSwitch(t *testing.T) {
	for _, on := range []bool{false, true} {
		h := newHarness(t, func(c *Config) { c.RestartTunnelOnSwitch = on })
		os.WriteFile(h.cfg.PrioritySelectedFile, []byte("vpn\n"), 0o644)
		h.start()
		h.run(10)
		if len(h.tun.calls) != 0 {
			t.Fatalf("on=%v: restart without a change: %v", on, h.tun.calls)
		}
		os.WriteFile(h.cfg.PrioritySelectedFile, []byte("direct\n"), 0o644)
		h.run(5)
		want := 0
		if on {
			want = 1
		}
		if len(h.tun.calls) != want {
			t.Fatalf("on=%v: calls %v", on, h.tun.calls)
		}
		if on && (len(h.tun.calls[0]) != 1 || h.tun.calls[0][0] != "tunnel_google") {
			t.Errorf("names %v", h.tun.calls[0])
		}
		h.run(10)
		if len(h.tun.calls) != want {
			t.Errorf("on=%v: repeated restarts %v", on, h.tun.calls)
		}
		h.cancel()
		<-h.done
	}
}

func TestPrepare(t *testing.T) {
	h := newHarness(t, nil)
	if err := Prepare(h.cfg, h.files); err != nil {
		t.Fatal(err)
	}
	if h.servers() != srvDirect || h.mode() != "direct unverified" {
		t.Errorf("%q %q", h.servers(), h.mode())
	}
	h.done = closedChan()
}

func closedChan() chan struct{} { c := make(chan struct{}); close(c); return c }

func TestWorkerFilesAtomicModeAndStatus(t *testing.T) {
	h := newHarness(t, nil)
	if err := h.files.WriteStatus([]byte("{}\n")); err != nil { // creates the directory
		t.Fatal(err)
	}
	if err := h.files.WriteMode("x"); err != nil {
		t.Fatal(err)
	}
	h.done = closedChan()
}

func TestBoundedTimesOutOnClock(t *testing.T) {
	h := newHarness(t, nil)
	h.done = closedChan()
	res := make(chan bool, 1)
	go func() {
		_, ok := bounded(h.ctx, h.clk, time.Second, func(c context.Context) int {
			<-c.Done()
			return 1
		})
		res <- ok
	}()
	h.clk.BlockUntilTimers(1)
	h.clk.Advance(time.Second)
	if <-res {
		t.Error("expected timeout")
	}
}

func TestEgressOf(t *testing.T) {
	for in, want := range map[string]string{
		"direct": "direct", "direct\n": "direct", " direct ": "direct", "": "unknown", "\n": "unknown",
		"proxy-welcome": "vpn", "proxy-welcome-xhttp": "vpn", "ts-exit": "vpn", "ts-nano": "vpn",
		"utri-ssh": "vpn", "direct-via-x": "vpn",
	} {
		if got := egressOf(in, nil); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	if egressOf("direct", os.ErrNotExist) != "unknown" {
		t.Error("read error must be unknown")
	}
}

func TestHistoricalDumpWithFutureEpochRejected(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() {
		h.dm.dropDumps = true // the clock "stepped back": the old dump's epoch is >= notBefore
		pre := "Tue Dec 15 08:00:00 2026 daemon.info dnsmasq[1]: "
		h.dm.log = []string{pre + "time " + strconv.FormatInt(t0.Unix()+3600, 10),
			pre + "child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20.",
			pre + "server 127.0.0.1#5055: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms",
			pre + "server 127.0.0.1#5056: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"}
	})
	h.start()
	h.run(10)
	if h.mode() != "direct unverified" && h.mode() != "tunnel unverified" {
		t.Errorf("mode %q", h.mode())
	}
}

func TestPartialSnapshotIsUnverifiedNeverOKOrRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.partialFirst = true })
	h.start()
	h.runStep(120, 2*time.Second)
	if !strings.HasSuffix(h.mode(), " unverified") || h.status().LastOKReconcile != "" {
		t.Errorf("mode %q status %+v", h.mode(), h.status())
	}
	if h.dm.restarts() != 0 || h.sys.count("reapply") != 0 {
		t.Errorf("restarts %d reapply %d", h.dm.restarts(), h.sys.count("reapply"))
	}
}

func TestTruncatedPrefixIsUnverifiedNotMismatch(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.headLost = true })
	h.start()
	h.runStep(120, 2*time.Second)
	if strings.Contains(h.mode(), "mismatch") || !strings.HasSuffix(h.mode(), " unverified") {
		t.Errorf("mode %q", h.mode())
	}
	if h.dm.restarts() != 0 || h.sys.count("reapply") != 0 || h.status().Restarts != 0 {
		t.Errorf("acted on weak evidence: restarts %d", h.dm.restarts())
	}
}

func TestTransitionPublishesUnverifiedBeforeServers(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	seq := h.seq.get()
	// Find the last servers write (the tunnel transition) and check what came before it.
	last := -1
	for i, e := range seq {
		if e == "servers" {
			last = i
		}
	}
	if last < 2 || seq[last-2] != "mode:direct unverified" || seq[last-1] != "status" || seq[last+1] != "reload" {
		t.Errorf("order around servers write: %v", seq[max(0, last-3):min(len(seq), last+3)])
	}
}

func TestDirtyServersFileConvergesAfterStorageRecovers(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.rf.mu.Lock()
	h.rf.failServers = true
	h.rf.mu.Unlock()
	h.run(25) // tunnel transition's write fails
	if h.tier() != "tunnel" || h.servers() != srvDirect {
		t.Fatalf("tier %s servers %q", h.tier(), h.servers())
	}
	if h.dm.restarts() != 0 || h.sys.count("alert=write-failed") < 1 {
		t.Errorf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
	h.rf.mu.Lock()
	h.rf.failServers = false
	h.rf.mu.Unlock()
	h.run(10) // the next round retries write + reload without any tier change
	if h.servers() != srvTunnel || h.tier() != "tunnel" {
		t.Fatalf("did not converge: tier %s servers %q", h.tier(), h.servers())
	}
	h.run(70)
	if h.mode() != "tunnel" {
		t.Errorf("mode %q", h.mode())
	}
}

func TestTelemetryWriteFailureRemovesStaleFilesButStillSwitches(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(4)
	if h.mode() != "tunnel" {
		t.Fatalf("mode %q", h.mode())
	}
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	h.pr.setDown(pTunnel)
	h.run(14)
	if h.tier() != "direct" || h.servers() != srvDirect {
		t.Fatalf("transition must still apply: %s %q", h.tier(), h.servers())
	}
	if _, err := os.Stat(h.cfg.ModeFile); !os.IsNotExist(err) {
		t.Errorf("stale mode file kept: %v", err)
	}
	if _, err := os.Stat(h.cfg.StatusFile); !os.IsNotExist(err) {
		t.Errorf("stale status file kept: %v", err)
	}
	if h.sys.count("telemetry write failed") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
}

func TestMultipleDnsmasqUnverifiedAlertNeverActs(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.multi = true })
	h.start()
	h.runStep(100, 2*time.Second)
	for _, c := range h.dm.calls {
		if c == "dump" || c == "restart" {
			t.Fatalf("acted on an ambiguous dnsmasq: %v", h.dm.calls)
		}
	}
	if !strings.HasSuffix(h.mode(), " unverified") || h.sys.count("alert=multiple-dnsmasq") < 1 {
		t.Errorf("mode %q syslog %v", h.mode(), h.sys.lines)
	}
}

func TestRestartBudgetPersistedBeforeRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.local.mu.Lock()
	h.local.hang = true
	h.local.mu.Unlock()
	h.start()
	h.runStep(60, 5*time.Second)
	seq := h.seq.get()
	w, r := -1, -1
	for i, e := range seq {
		if e == "restarts-write" && w < 0 {
			w = i
		}
		if e == "restart" && r < 0 {
			r = i
		}
	}
	if w < 0 || r < 0 || w > r {
		t.Errorf("budget must be persisted before the restart: write=%d restart=%d", w, r)
	}
}

func TestBudgetWriteFailureBlocksRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.failRestart = true
	h.rf.mu.Unlock()
	h.local.mu.Lock()
	h.local.hang = true
	h.local.mu.Unlock()
	h.start()
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() != 0 || h.sys.count("alert=budget-write-failed") < 1 {
		t.Errorf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
}

func (h *harness) seedRestarts(uptimes ...int) {
	h.t.Helper()
	var b strings.Builder
	for _, u := range uptimes {
		b.WriteString(strconv.Itoa(u) + "\n")
	}
	if err := os.MkdirAll(filepath.Dir(h.cfg.RestartsFile), 0o755); err != nil {
		h.t.Fatal(err)
	}
	os.WriteFile(h.cfg.RestartsFile, []byte(b.String()), 0o644)
}

func (h *harness) hangLocal() {
	h.local.mu.Lock()
	h.local.hang = true
	h.local.mu.Unlock()
}

func TestRestartBudgetSurvivesRespawnAndWallClockStep(t *testing.T) {
	h := newHarness(t, nil)
	// Uptime at start is 2h; three restarts 10, 25 and 40 minutes ago. The
	// wall clock (the fake clock) is irrelevant: it could have stepped +2h.
	h.seedRestarts(7200-600, 7200-1500, 7200-2400)
	h.hangLocal()
	h.start()
	h.runStep(100, 5*time.Second)
	if h.dm.restarts() != 0 {
		t.Fatalf("restart despite 3 in the last hour of uptime")
	}
	if h.sys.count("alert=restart-limit") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
}

func TestRestartHistoryClearedAfterReboot(t *testing.T) {
	h := newHarness(t, nil)
	// The entries are from a previous boot: their uptimes exceed the current one.
	h.rf.upBase = 90 * time.Second
	h.seedRestarts(3000, 3100, 3200)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() < 1 {
		t.Fatalf("stale pre-reboot history blocked a restart; syslog %v", h.sys.lines)
	}
}

func TestRestartHistoryDropsEntriesOlderThanAnHourOfUptime(t *testing.T) {
	h := newHarness(t, nil)
	h.seedRestarts(7200-4000, 7200-3900, 7200-3700)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() < 1 {
		t.Fatalf("old entries counted; syslog %v", h.sys.lines)
	}
}

func TestRestartsPersisted(t *testing.T) {
	h := newHarness(t, nil)
	h.local.mu.Lock()
	h.local.hang = true
	h.local.mu.Unlock()
	h.start()
	h.runStep(60, 5*time.Second)
	ts, err := h.files.ReadRestarts()
	if err == nil && len(ts) > 0 && ts[0] < 2*time.Hour {
		t.Errorf("persisted %v: must be boot-relative uptime (>= 2h here), not wall time", ts)
	}
	if err != nil || len(ts) != h.dm.restarts() || len(ts) == 0 {
		t.Errorf("persisted %v err %v, restarts %d", ts, err, h.dm.restarts())
	}
}

func TestRestartRecheckSeesSecondInstance(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.multiAfter = 3 }) // the 4th PID call (the re-check) sees two instances
	h.hangLocal()
	h.start()
	h.runStep(40, 5*time.Second)
	if h.dm.restarts() != 0 || h.sys.count("alert=multiple-dnsmasq") < 1 {
		t.Errorf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
	ts, _ := h.files.ReadRestarts()
	if len(ts) != 0 {
		t.Errorf("refused restart consumed the persisted budget: %v", ts)
	}
}

func TestDirtyGuardBlocksRestartUntilStorageRecovers(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.failServers = true
	h.rf.mu.Unlock()
	h.hangLocal()
	h.start() // the very first write already fails
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() != 0 || h.sys.count("alert=write-failed") < 1 {
		t.Fatalf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
	h.rf.mu.Lock()
	h.rf.failServers = false
	h.rf.mu.Unlock()
	h.runStep(60, 5*time.Second) // retry succeeds; refused attempts gave the budget back
	if h.dm.restarts() < 1 {
		t.Errorf("no restart after recovery; syslog %v", h.sys.lines)
	}
}

func TestRescueRefusedWhenTelemetryFullyUnwritable(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = true, true
	h.rf.mu.Unlock()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(60)
	if h.tier() == "rescue" || h.dm.everLoaded("77.88") || strings.Contains(h.servers(), "77.88") {
		t.Fatalf("entered rescue without telemetry: %s %q", h.tier(), h.servers())
	}
	if h.sys.count("alert=telemetry-unwritable") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = false, false
	h.rf.mu.Unlock()
	h.run(10) // retried next round
	if h.tier() != "rescue" || h.servers() != srvRescue {
		t.Errorf("pending rescue not applied: %s %q", h.tier(), h.servers())
	}
}

func TestEncryptedTierMoveProceedsWhenTelemetryFullyUnwritable(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = true, true
	h.rf.mu.Unlock()
	h.pr.setDown(pTunnel)
	h.run(14)
	if h.tier() != "direct" || h.servers() != srvDirect {
		t.Errorf("encrypted move refused: %s %q", h.tier(), h.servers())
	}
}

func (h *harness) setLocal(r LocalResult) {
	h.local.mu.Lock()
	h.local.res = r
	h.local.mu.Unlock()
}

func TestLocalNXDOMAINNeverCountsAsUnresponsive(t *testing.T) {
	h := newHarness(t, nil)
	h.setLocal(LocalResult{Kind: LocalAnswered, RCode: 3})
	h.start()
	h.runStep(300, 2*time.Second)
	if h.dm.restarts() != 0 {
		t.Fatalf("restarted a responsive dnsmasq %d times", h.dm.restarts())
	}
	if h.sys.count("alert=local-control-bad") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	// An answer without an A record (NODATA) is the same.
	h.setLocal(LocalResult{Kind: LocalAnswered, RCode: 0, HasA: false})
	h.runStep(100, 2*time.Second)
	if h.dm.restarts() != 0 {
		t.Fatal("NODATA restarted dnsmasq")
	}
}

func TestLocalSocketErrorIsUnverifiedNeverRestarts(t *testing.T) {
	h := newHarness(t, nil)
	h.setLocal(LocalResult{Kind: LocalError})
	h.start()
	h.runStep(300, 2*time.Second)
	if h.dm.restarts() != 0 || h.sys.count("alert=local-control-error") < 1 {
		t.Errorf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
	if !strings.HasSuffix(h.mode(), " unverified") {
		t.Errorf("mode %q", h.mode())
	}
}

func TestLocalTimeoutCountsAndRestarts(t *testing.T) {
	h := newHarness(t, nil)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() != 1 {
		t.Errorf("restarts %d, want 1", h.dm.restarts())
	}
}

func TestRestartBudgetFailsClosed(t *testing.T) {
	for name, setup := range map[string]func(h *harness){
		"read error": func(h *harness) { os.MkdirAll(h.cfg.RestartsFile, 0o755) }, // a directory: ReadFile fails
		"malformed line": func(h *harness) {
			os.MkdirAll(filepath.Dir(h.cfg.RestartsFile), 0o755)
			os.WriteFile(h.cfg.RestartsFile, []byte("100\nbogus\n"), 0o644)
		},
	} {
		h := newHarness(t, nil)
		setup(h)
		h.hangLocal()
		h.start()
		h.runStep(100, 5*time.Second)
		if h.dm.restarts() != 0 || h.sys.count("alert=budget-unreadable") < 1 {
			t.Errorf("%s: restarts %d syslog %v", name, h.dm.restarts(), h.sys.lines)
		}
		if b, err := os.ReadFile(h.cfg.RestartsFile); name == "malformed line" && (err != nil || string(b) != "100\nbogus\n") {
			t.Errorf("%s: file overwritten: %q %v", name, b, err)
		}
		h.cancel()
		<-h.done
	}
}

func TestRestartBudgetMissingFileIsEmpty(t *testing.T) {
	h := newHarness(t, nil)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	if h.dm.restarts() != 1 {
		t.Errorf("restarts %d", h.dm.restarts())
	}
}

func TestOSFilesReadRestarts(t *testing.T) {
	h := newHarness(t, nil)
	h.done = closedChan()
	if ts, err := h.files.ReadRestarts(); err != nil || len(ts) != 0 {
		t.Errorf("missing: %v %v", ts, err)
	}
	os.MkdirAll(filepath.Dir(h.cfg.RestartsFile), 0o755)
	os.WriteFile(h.cfg.RestartsFile, []byte("10\n\n20\n"), 0o644)
	if ts, err := h.files.ReadRestarts(); err != nil || len(ts) != 2 {
		t.Errorf("good: %v %v", ts, err)
	}
	os.WriteFile(h.cfg.RestartsFile, []byte("10\nx\n"), 0o644)
	if _, err := h.files.ReadRestarts(); err == nil {
		t.Error("malformed line accepted")
	}
}

func TestRefusedRescueNeverAppliedAfterEncryptedRecovery(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = true, true
	h.rf.mu.Unlock()
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(40)
	if h.tier() != "tunnel" || h.d.policy.Tier().String() != "tunnel" {
		t.Fatalf("refused transition must leave tiers equal: daemon %s policy %s", h.tier(), h.d.policy.Tier())
	}
	// Telemetry and encrypted DNS recover together: rescue must never load.
	h.rf.mu.Lock()
	h.rf.failTelem, h.rf.failRemove = false, false
	h.rf.mu.Unlock()
	h.pr.setDown()
	h.run(30)
	if h.dm.everLoaded("77.88") || h.tier() != "tunnel" {
		t.Errorf("rescue applied after recovery: %s", h.tier())
	}
	if h.d.policy.Tier() != h.d.tier {
		t.Errorf("policy %s daemon %s", h.d.policy.Tier(), h.tier())
	}
}

func (h *harness) failStorage(on bool) {
	h.rf.mu.Lock()
	h.rf.failServers = on
	h.rf.mu.Unlock()
}

func (h *harness) attempts() []string {
	h.rf.mu.Lock()
	defer h.rf.mu.Unlock()
	return append([]string(nil), h.rf.writes...)
}

func TestRescueWriteFailureNeverActivatesPlaintextAfterRecovery(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.failStorage(true)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(40) // rescue is proposed, its write fails
	if h.tier() != "tunnel" || h.d.policy.Tier() != h.d.tier {
		t.Fatalf("refused rescue must leave tiers equal: daemon %s policy %s", h.tier(), h.d.policy.Tier())
	}
	if h.sys.count("alert=write-failed") < 1 {
		t.Errorf("syslog %v", h.sys.lines)
	}
	// Encrypted DNS recovers before storage does.
	h.pr.setDown()
	h.run(12)
	mark := len(h.attempts())
	h.failStorage(false)
	h.run(30)
	for _, w := range h.attempts()[mark:] {
		if strings.Contains(w, "77.88") {
			t.Fatalf("plaintext written after encrypted recovery: %q", w)
		}
	}
	if h.dm.everLoaded("77.88") || h.tier() != "tunnel" {
		t.Errorf("plaintext loaded or tier %s", h.tier())
	}
	// The old (encrypted) tier's servers were rewritten.
	if h.servers() != srvTunnel || len(h.dm.loaded) != 1 || h.dm.loaded[0] != "127.0.0.1#5053" {
		t.Errorf("servers %q loaded %v", h.servers(), h.dm.loaded)
	}
	h.run(70)
	if h.mode() != "tunnel" {
		t.Errorf("mode %q", h.mode())
	}
}

func TestRescueAppliedWhenStorageRecoversWhileEncryptedStillDown(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.failStorage(true)
	h.pr.setDown(pTunnel, pDirect, pDirect2)
	h.run(60)
	if h.tier() != "tunnel" {
		t.Fatalf("tier %s", h.tier())
	}
	h.failStorage(false)
	h.run(6) // the next round
	if h.tier() != "rescue" || h.servers() != srvRescue {
		t.Errorf("rescue not applied: %s %q", h.tier(), h.servers())
	}
	if h.d.policy.Tier() != h.d.tier {
		t.Errorf("policy %s daemon %s", h.d.policy.Tier(), h.tier())
	}
}

func TestUptimeUnreadableDisablesRestartsKeepsFile(t *testing.T) {
	h := newHarness(t, nil)
	h.rf.mu.Lock()
	h.rf.upFail = true
	h.rf.mu.Unlock()
	h.seedRestarts(100, 200)
	h.hangLocal()
	h.start()
	h.runStep(100, 5*time.Second)
	if h.dm.restarts() != 0 || h.sys.count("alert=budget-unreadable") < 1 {
		t.Errorf("restarts %d syslog %v", h.dm.restarts(), h.sys.lines)
	}
	if b, _ := os.ReadFile(h.cfg.RestartsFile); string(b) != "100\n200\n" {
		t.Errorf("restarts file touched: %q", b)
	}
}

func TestAlertKeysAreIndependent(t *testing.T) {
	h := newHarness(t, nil)
	h.setLocal(LocalResult{Kind: LocalAnswered, RCode: 3}) // local-control-bad
	h.dm.set(func() { h.dm.ignoreAll = true })             // mismatch-persistent
	h.start()
	h.runStep(200, 2*time.Second)
	if h.sys.count("alert=local-control-bad") != 1 || h.sys.count("alert=mismatch-persistent") != 1 {
		t.Fatalf("both must be logged once (throttled): %v", h.sys.lines)
	}
	st := h.status()
	if len(st.AlertsActive) != 2 || st.AlertsActive[0] != "local-control-bad" || st.AlertsActive[1] != "mismatch-persistent" {
		t.Errorf("alerts_active %v", st.AlertsActive)
	}
	h.setLocal(LocalResult{Kind: LocalAnswered, HasA: true})
	h.runStep(60, 2*time.Second)
	if h.sys.count("recovered alert=local-control-bad") != 1 || h.sys.count("recovered alert=mismatch-persistent") != 0 {
		t.Errorf("only local-control-bad may recover: %v", h.sys.lines)
	}
	if st := h.status(); len(st.AlertsActive) != 1 || st.AlertsActive[0] != "mismatch-persistent" {
		t.Errorf("alerts_active %v", st.AlertsActive)
	}
}
