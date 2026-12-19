package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/ctlsock"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
)

func TestRunDispatch(t *testing.T) {
	if run(nil) != 2 || run([]string{"bogus"}) != 2 {
		t.Error("usage must exit 2")
	}
	if run([]string{"version"}) != 0 {
		t.Error("version must exit 0")
	}
	if run([]string{"run", "--bogus"}) != 2 {
		t.Error("run bad flag must exit 2")
	}
	if run([]string{"run", "--config", filepath.Join(t.TempDir(), "none.json")}) != 1 {
		t.Error("run with a missing config must exit 1")
	}
}

type fakeCtl struct {
	got []controller.Request
}

func (f *fakeCtl) Submit(r controller.Request) <-chan controller.Response {
	f.got = append(f.got, r)
	ch := make(chan controller.Response, 1)
	data := any(map[string]string{"op": r.Op})
	if r.Op == "status" || r.Op == "once" {
		data = &state.Snapshot{Instance: "inst", Mode: state.ModeVPN,
			Selections: state.Selections{TCP: state.Selection{Selected: "proxy-welcome", Actual: "proxy-welcome"}},
			Paths:      map[string][]state.PathEntry{"tcp": {{Tag: "proxy-welcome", State: "healthy", Class: "ok"}}}}
	}
	ch <- controller.Response{OK: true, Data: data}
	return ch
}

func startDaemon(t *testing.T) (sock string, f *fakeCtl) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "d.sock")
	f = &fakeCtl{}
	ring := state.NewRing(clock.Real(), "inst", 8)
	ring.Add(state.Event{Kind: "switch"})
	srv := ctlsock.New(sock, f, ring)
	l, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock, f
}

func client(op string, args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := clientMain(op, args, &o, &e)
	return c, o.String(), e.String()
}

func TestClientAgainstDaemon(t *testing.T) {
	sock, f := startDaemon(t)
	s := []string{"--socket", sock}
	code, out, _ := client("status", s...)
	if code != 0 || !strings.Contains(out, "source: live") || !strings.Contains(out, "tcp: selected=proxy-welcome") {
		t.Errorf("status: %d %q", code, out)
	}
	code, out, _ = client("status", append(s, "--json")...)
	var v map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v["instance"] != "inst" {
		t.Errorf("status --json: %d %q", code, out)
	}
	if c, _, _ := client("once", s...); c != 0 {
		t.Error("once")
	}
	// flags after the positional argument
	if c, _, e := client("probe", append([]string{"proxy-welcome", "--json", "--net", "udp"}, s...)...); c != 0 {
		t.Errorf("probe: %d %s", c, e)
	}
	if c, _, _ := client("selfcheck", s...); c != 0 {
		t.Error("selfcheck")
	}
	if c, _, _ := client("endpoint-changed", s...); c != 0 {
		t.Error("endpoint-changed")
	}
	ops := map[string]controller.Request{}
	for _, r := range f.got {
		ops[r.Op] = r
	}
	if p := ops["probe"]; p.Args["path"] != "proxy-welcome" || p.Args["net"] != "udp" {
		t.Errorf("probe args %v", p.Args)
	}
	code, out, _ = client("events", append(s, "--since", "inst:0")...)
	var ed ctlsock.EventsData
	if code != 0 || json.Unmarshal([]byte(out), &ed) != nil || len(ed.Events) != 1 || ed.Gap {
		t.Errorf("events: %d %q", code, out)
	}
	if _, ok := ops["events"]; ok {
		t.Error("events reached the controller")
	}
}

func TestMissingDaemon(t *testing.T) {
	dir := t.TempDir()
	s := []string{"--socket", filepath.Join(dir, "none.sock"), "--state-dir", dir}
	for _, op := range []string{"once", "selfcheck", "events"} {
		if c, _, e := client(op, s...); c != 3 || e == "" {
			t.Errorf("%s: exit %d stderr %q, want 3 with message", op, c, e)
		}
	}
	if c, _, e := client("probe", append([]string{"x"}, s...)...); c != 3 || e == "" {
		t.Errorf("probe: %d", c)
	}
	// endpoint-changed must never block an endpoint push.
	if c, _, e := client("endpoint-changed", s...); c != 0 || !strings.Contains(e, "not running") {
		t.Errorf("endpoint-changed: %d %q", c, e)
	}
	// status without a state file
	if c, _, e := client("status", s...); c != 3 || e == "" {
		t.Errorf("status no file: %d %q", c, e)
	}
	// status with a state file: stale-file fallback
	snap, _ := json.Marshal(state.Snapshot{Instance: "old", Mode: state.ModeVPN})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), snap, 0o600); err != nil {
		t.Fatal(err)
	}
	c, out, _ := client("status", s...)
	if c != 3 || !strings.Contains(out, "source: stale-file") || !strings.Contains(out, "instance: old") {
		t.Errorf("status fallback: %d %q", c, out)
	}
	c, out, _ = client("status", append(s, "--json")...)
	var v map[string]any
	if c != 3 || json.Unmarshal([]byte(out), &v) != nil || v["source"] != "stale-file" {
		t.Errorf("status --json fallback: %d %q", c, out)
	}
}

func TestFlagParsing(t *testing.T) {
	for _, tc := range []struct {
		op   string
		args []string
	}{
		{"probe", nil},
		{"probe", []string{"a", "b"}},
		{"probe", []string{"a", "--net", "icmp"}},
		{"status", []string{"extra"}},
		{"events", []string{"--since", "garbage"}},
		{"once", []string{"--nope"}},
	} {
		if c, _, _ := client(tc.op, tc.args...); c != 2 {
			t.Errorf("%s %v: exit %d, want 2", tc.op, tc.args, c)
		}
	}
}

func TestShadowPaths(t *testing.T) {
	tg := resolveTarget(true, "/nonexistent", "", "")
	if tg.sock != "/var/run/wrt-priority-shadow.sock" || tg.stateDir != "/tmp/wrt-priority-shadow" {
		t.Errorf("shadow target %+v", tg)
	}
	tg = resolveTarget(false, "/nonexistent", "", "")
	if tg.sock != "/var/run/wrt-priority.sock" || tg.stateDir != "/tmp/wrt-priority" {
		t.Errorf("default target %+v", tg)
	}
	if tg = resolveTarget(true, "", "/x.sock", "/xdir"); tg.sock != "/x.sock" || tg.stateDir != "/xdir" {
		t.Errorf("override %+v", tg)
	}
	cfg := &config.Config{StateDir: "/tmp/wrt-priority", Socket: "/var/run/wrt-priority.sock"}
	applyShadow(cfg)
	if cfg.StateDir != shadowStateDir || cfg.Socket != shadowSocket {
		t.Errorf("applyShadow %+v", cfg)
	}
	if shadowSyslogTag != state.SyslogTagShadow {
		t.Error("shadow tag drift")
	}
}

func TestConfigSocketForClients(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	b, _ := os.ReadFile("../../internal/config/testdata/lab1.json")
	if len(b) == 0 {
		t.Skip("no fixture")
	}
	os.WriteFile(p, b, 0o600)
	if _, err := config.Load(p); err != nil {
		t.Skip("fixture invalid:", err)
	}
	tg := resolveTarget(false, p, "", "")
	if tg.sock == "" || tg.stateDir == "" {
		t.Errorf("%+v", tg)
	}
}

func TestStandaloneProbeErrors(t *testing.T) {
	if c, _, _ := client("probe", "x", "--standalone", "--config", filepath.Join(t.TempDir(), "none.json")); c != 1 {
		t.Errorf("missing config: exit %d", c)
	}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`{"tailnet_peer":"100.64.0.1","paths":[{"tag":"proxy-welcome","backoff":true,"udp_probe_port":19200},{"tag":"utri-ssh","gate":"utri-socks:127.0.0.1:1088"}],
	 "last_resort":["utri-ssh"],"fail_open":"direct","ctl_rotation":["proxy-welcome","direct"],"targets":["https://meduza.io/"],
	 "utri":{"host":"1.2.3.4","user":"u","port":22,"key":"/k","known_hosts":"/kh"}}`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A11 (cmd level): shadow is isolated by construction.
func TestBuildDepsShadowIsolation(t *testing.T) {
	cfg := testConfig(t)
	applyShadow(cfg)
	if cfg.StateDir != "/tmp/wrt-priority-shadow" || cfg.Socket != "/var/run/wrt-priority-shadow.sock" || shadowSyslogTag != state.SyslogTagShadow {
		t.Errorf("shadow paths/tag: %s %s", cfg.StateDir, cfg.Socket)
	}
	cfg.StateDir = t.TempDir()
	deps, u, err := buildDeps(cfg, true, clock.Real(), rand.New(rand.NewSource(1)), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if deps.XrayW != nil || deps.Utri != nil || u != nil {
		t.Errorf("shadow has writer/utri: %v %v %v", deps.XrayW, deps.Utri, u)
	}
	if pa, ok := deps.Prober.(controller.ProbeAdapter); !ok || pa.Cfg.ProbeInbound.Addr != "127.0.0.1:19150" {
		t.Errorf("shadow prober %+v", deps.Prober)
	}
	if deps.Ring.Instance() != "abc" {
		t.Errorf("ring instance %q", deps.Ring.Instance())
	}
}

func TestBuildDepsActive(t *testing.T) {
	cfg := testConfig(t)
	cfg.StateDir = t.TempDir()
	deps, u, err := buildDeps(cfg, false, clock.Real(), rand.New(rand.NewSource(1)), "abc")
	if err != nil {
		t.Fatal(err)
	}
	if deps.XrayW == nil || deps.Utri == nil || u == nil {
		t.Error("active mode lacks writer or utri manager")
	}
}

func TestSeedAndInstanceIndependent(t *testing.T) {
	if a, b := controller.RandHex(), controller.RandHex(); len(a) != 16 || a == b {
		t.Errorf("instance ids %q %q", a, b)
	}
}

// FIN-F10: the daily check passes only on ClassOK.
func TestFinal_F10_DailyProbeReportsRealOutcome(t *testing.T) {
	submit := func(r controller.Response) func(controller.Request) <-chan controller.Response {
		return func(controller.Request) <-chan controller.Response {
			ch := make(chan controller.Response, 1)
			ch <- r
			return ch
		}
	}
	ctx := context.Background()
	for _, c := range []health.Class{health.ClassPath, health.ClassTarget, health.ClassLocal, health.ClassUnknown} {
		if err := dailyProbeVia(ctx, submit(controller.Response{OK: true, Data: health.Observation{Class: c}})); err == nil {
			t.Fatalf("class %v must fail the daily check", c)
		}
	}
	if err := dailyProbeVia(ctx, submit(controller.Response{OK: true, Data: health.Observation{Class: health.ClassOK}})); err != nil {
		t.Fatal(err)
	}
	if err := dailyProbeVia(ctx, submit(controller.Response{OK: true})); err == nil {
		t.Fatal("missing observation must fail")
	}
	if err := dailyProbeVia(ctx, submit(controller.Response{Err: "x"})); err == nil {
		t.Fatal("error response must fail")
	}
}

// FIN-F8: active wiring loads/persists ctl last-good; shadow never does.
func TestFinal_F8_BuildDepsLastGood(t *testing.T) {
	d := t.TempDir()
	t.Setenv("WRT_CTL_LASTGOOD", filepath.Join(d, "flash", "ctl.lastgood"))
	cfg := testConfig(t)
	cfg.StateDir = filepath.Join(d, "state")
	for _, shadow := range []bool{true, false} {
		deps, _, err := buildDeps(cfg, shadow, clock.Real(), rand.New(rand.NewSource(1)), "x")
		if err != nil {
			t.Fatal(err)
		}
		if shadow != (deps.PersistLastGood == nil) {
			t.Fatalf("shadow=%v persist set=%v", shadow, deps.PersistLastGood != nil)
		}
	}
}

// PA-F11: the owner loop and the daily goroutine never share a *rand.Rand.
func TestPA_F11_SeparateRandSources(t *testing.T) {
	a, b := newRands()
	if a == nil || b == nil || a == b {
		t.Fatal("owner and daily goroutine share one rand source")
	}
}

func TestPrintResultReuseFields(t *testing.T) {
	var b bytes.Buffer
	printResult(&b, "x", "", probe.Result{Egress: netip.MustParseAddr("1.2.3.4"), Reused: true})
	if !strings.Contains(b.String(), `"reused": true`) || !strings.Contains(b.String(), `"num_connects": 0`) {
		t.Fatalf("missing reuse fields: %s", b.String())
	}
	b.Reset()
	printResult(&b, "x", "", probe.Result{})
	if strings.Contains(b.String(), "reused") {
		t.Fatalf("reuse fields without trace: %s", b.String())
	}
}

func TestMemLine(t *testing.T) {
	if memLine(&state.Snapshot{}) != "" {
		t.Fatal("no mem, no line")
	}
	s := &state.Snapshot{Mem: &state.Mem{TotalKB: 128 * 1024, AvailKB: 50 * 1024, MinAvailKB: 30 * 1024, OOMKills: 2, CurlRunning: 3,
		Procs: []state.MemProc{{Name: "xray", PID: 1, RSSKB: 40 * 1024}}}}
	want := "mem: avail=50MB/128MB min_avail=30MB xray=40MB curl=3 oom_kills=2"
	if got := memLine(s); got != want {
		t.Fatalf("%q want %q", got, want)
	}
	s.Mem.Self = &state.MemSelf{Goroutines: 31, HeapAlloc: 2 << 20, HeapInuse: 3 << 20, HeapSys: 7 << 20, StackInuse: 512 << 10, NumGC: 9, FDs: 14, RSSKB: 9000}
	want += " self[g=31 heap=2048K/3072K sys=7168K stack=512K gc=9 fds=14 rss=9000K]"
	if got := memLine(s); got != want {
		t.Fatalf("%q want %q", got, want)
	}
}

func TestPrintStatusCtlMachineLine(t *testing.T) {
	s := &state.Snapshot{CtlMachine: &state.CtlMachine{State: "rotating", Step: 1, Pending: "utri-ssh"}}
	var b strings.Builder
	printStatus(&b, s, "socket")
	var ctl string
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "ctl:") {
			ctl = l
		}
	}
	if !strings.Contains(ctl, "machine=rotating") || !strings.Contains(ctl, "step=1") || !strings.Contains(ctl, "pending=utri-ssh") {
		t.Fatalf("ctl line %q", ctl)
	}
	b.Reset()
	printStatus(&b, &state.Snapshot{}, "socket")
	if strings.Contains(b.String(), "machine=") {
		t.Fatalf("disabled machine printed: %s", b.String())
	}
}
