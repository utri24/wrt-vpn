package controller

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
)

// countLauncher fails the test on any process start or signal.
type countLauncher struct {
	mu           sync.Mutex
	starts, sigs int
}

func (c *countLauncher) Start(string, []string) (utrisocks.Handle, error) {
	c.mu.Lock()
	c.starts++
	c.mu.Unlock()
	return utrisocks.Handle{PID: 1, Done: make(chan struct{})}, nil
}

func (c *countLauncher) SignalGroup(int, syscall.Signal) error {
	c.mu.Lock()
	c.sigs++
	c.mu.Unlock()
	return nil
}

func (c *countLauncher) n() int { c.mu.Lock(); defer c.mu.Unlock(); return c.starts + c.sigs }

type noHost struct{}

func (noHost) EstablishedTo(netip.AddrPort) (int, error) { return 0, nil }

func newManager(t *testing.T, clk clock.Clock, l utrisocks.Launcher, shadow bool) *SessionUtri {
	t.Helper()
	m, err := utrisocks.New(utrisocks.Options{
		Clock: clk, Launcher: l, Host: noHost{}, Shadow: shadow, SocksAddr: "127.0.0.1:1088",
		User: "u", Server: "1.2.3.4", Port: 22, Key: "/k", KnownHosts: "/kh",
		ReadyTimeout: time.Second, StopAfter: time.Minute, DrainMax: time.Minute,
		StateDir: t.TempDir(), ProcRoot: t.TempDir(),
		ReadyCheck: func(string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &SessionUtri{M: m}
}

func waitFile(t *testing.T, path string) []byte {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return b
		}
	}
	t.Fatalf("%s never written", path)
	return nil
}

// A11: a shadow loop with a nil writer, a real publisher in its own dir and a
// real (non-shadow-flagged) utri manager handed in anyway: nothing is written
// to Xray, no ssh is launched or killed, no v1 selection files appear.
func TestShadowIsolation(t *testing.T) {
	dir := t.TempDir()
	cl := &countLauncher{}
	clk := clock.NewFake(t0)
	ring := state.NewRing(clk, "inst-shadow", 512)
	pub := state.NewPublisher(dir, ring, nil)
	ctx, cancel := context.WithCancel(context.Background())
	pdone := make(chan struct{})
	go func() { pub.Run(ctx); close(pdone) }()
	t.Cleanup(func() { cancel(); <-pdone })

	e := newLoopWithUtri(t, opts{shadow: true, pub: pub}, newManager(t, clk, cl, false), ring)
	e.host.SetProc("ssh", true) // the v1 session the passive observer sees
	startLoop(t, e)
	e.advance(6 * time.Second)
	// Everything but utri-ssh fails, so the planner wants the session.
	e.pr.set("proxy-welcome", health.ClassPath)
	e.pr.set("ts-nano", health.ClassPath)
	for i := 0; i < 400 && e.sel("tcp") != "utri-ssh"; i++ {
		e.advance(time.Second)
	}
	e.advance(60 * time.Second)

	if e.l.d.XrayW != nil {
		t.Fatal("shadow kept an XrayWriter")
	}
	if n := e.xr.nOv(); n != 0 {
		t.Fatalf("shadow overrode balancers: %v", e.xr.ovs)
	}
	for _, b := range []string{"priority-tcp", "priority-udp", "priority-ctl"} {
		if tags := e.xr.ovTags(b); len(tags) != 0 {
			t.Errorf("shadow overrode %s: %v", b, tags)
		}
	}
	if cl.n() != 0 {
		t.Errorf("shadow launched or signalled ssh: starts=%d sigs=%d", cl.starts, cl.sigs)
	}
	if st := e.status().Utri.State; st == "" {
		t.Error("shadow utri state missing")
	}
	s := e.status()
	if !s.Shadow || s.Selections.TCP.Selected != "utri-ssh" || s.Selections.TCP.Actual != "" /* no override: unknown, never the principle */ {
		t.Errorf("simulated vs actual not separate: %+v", s.Selections.TCP)
	}
	if len(e.utri.acqs)+len(e.utri.recs) != 0 {
		t.Error("shadow touched the injected utri manager")
	}

	// state.json and events.json: one instance; no v1 files.
	var st struct {
		Instance string `json:"instance"`
		Shadow   bool   `json:"shadow"`
	}
	var ev struct {
		Instance string `json:"instance"`
	}
	if err := json.Unmarshal(waitFile(t, filepath.Join(dir, "state.json")), &st); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(waitFile(t, filepath.Join(dir, "events.json")), &ev); err != nil {
		t.Fatal(err)
	}
	if st.Instance != "inst-shadow" || ev.Instance != st.Instance || !st.Shadow {
		t.Errorf("instance mismatch: state=%+v events=%+v", st, ev)
	}
	for _, f := range []string{"tcp.selected", "udp.selected", "tcp.stats", "udp.stats"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("shadow wrote %s", f)
		}
	}
	for _, l := range e.log.all() {
		if l[:len("wrt-priority-shadow:")] != "wrt-priority-shadow:" {
			t.Errorf("production syslog tag in shadow: %s", l)
		}
	}
}

// A shadow-flagged manager never launches or kills even when asked directly.
func TestShadowManagerNeverLaunches(t *testing.T) {
	cl := &countLauncher{}
	u := newManager(t, clock.NewFake(t0), cl, true)
	if err := u.M.Start(); err != nil {
		t.Fatal(err)
	}
	if ch := u.Acquire("tcp", "x"); ch != nil {
		select {
		case err := <-ch:
			if err == nil {
				t.Error("shadow acquire reported ready")
			}
		case <-time.After(time.Second):
			t.Error("shadow acquire never answered")
		}
	}
	u.Reconcile("utri-ssh", "utri-ssh")
	u.Release("tcp", "x")
	u.M.StopNow()
	u.M.Close()
	if cl.n() != 0 {
		t.Errorf("shadow manager launched/signalled: %d", cl.n())
	}
}

// The shadow probe adapter talks only to the configured probe-in.
func TestShadowProbeUsesProbeIn(t *testing.T) {
	cfg := testCfg(t)
	a := ProbeAdapter{P: probe.NewProber(), Cfg: cfg}
	sp := a.spec(context.Background(), "utri-ssh")
	if sp.ProxyAddr != "127.0.0.1:19150" || sp.User != "probe-utri-ssh" {
		t.Fatalf("probe spec %+v", sp)
	}
	// The loop's liveness dial must target exactly that address.
	var dialed []string
	e := startEnv(t, opts{shadow: true, dial: func(_ context.Context, addr string) error {
		dialed = append(dialed, addr)
		return nil
	}})
	e.advance(10 * time.Second)
	if len(dialed) == 0 {
		t.Fatal("no probe ran")
	}
	for _, d := range dialed {
		if d != cfg.ProbeInbound.Addr {
			t.Errorf("shadow dialed %s, not probe-in", d)
		}
	}
}

func TestInstanceFromRing(t *testing.T) {
	for _, seed := range []int64{1, 2} {
		e := newLoop(t, opts{})
		e.l.d.Rand = rand.New(rand.NewSource(seed))
		startLoop(t, e)
		if got := e.status().Instance; got != "inst" {
			t.Errorf("instance %q, want the ring's", got)
		}
	}
}

func TestReconcileUtriOnceAfterFirstRead(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.override["priority-tcp"] = "utri-ssh"
	}})
	e.advance(30 * time.Second)
	e.utri.mu.Lock()
	defer e.utri.mu.Unlock()
	if len(e.utri.recs) != 1 || e.utri.recs[0][0] != "utri-ssh" {
		t.Fatalf("reconcile calls: %v", e.utri.recs)
	}
}

func TestShadowNoReconcile(t *testing.T) {
	e := startEnv(t, opts{shadow: true})
	e.advance(30 * time.Second)
	if len(e.utri.recs) != 0 {
		t.Errorf("shadow reconciled: %v", e.utri.recs)
	}
}

// passiveUtri.Status is polled on every owner pass; it must scan /proc at most
// once per TTL (the scan was most of the shadow's CPU), yet notice a vanished
// session once the TTL passed.
type countHost struct {
	HostState
	n     int
	alive bool
}

func (h *countHost) ProcAlive(string) (bool, error) { h.n++; return h.alive, nil }

func TestPassiveUtriStatusCached(t *testing.T) {
	clk := clock.NewFake(t0)
	h := &countHost{alive: true}
	p := &passiveUtri{host: h, clk: clk}
	for i := 0; i < 50; i++ {
		if p.Status().State != "ready" {
			t.Fatal("want ready")
		}
	}
	if h.n != 1 {
		t.Fatalf("%d scans within the TTL, want 1", h.n)
	}
	h.alive = false
	clk.Advance(passiveStatusTTL)
	if p.Status().State != "stopped" || h.n != 2 {
		t.Fatalf("state/scans after TTL: %d", h.n)
	}
}
