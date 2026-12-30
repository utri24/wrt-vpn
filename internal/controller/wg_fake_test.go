package controller

import (
	"context"
	"errors"
	"math/rand"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

// wgOpenRec is one open the controller started, of either method: the moment the
// tunnel took a new source port.
type wgOpenRec struct {
	at      time.Time
	port    int
	wanDown bool
}

// wgEnv is env with a wg path on a fake kernel. The path's probes pass while
// the model carries the flow to the hub from a port that is not frozen.
type wgEnv struct {
	*env
	k    *wgfake.Kernel
	wcfg config.WG

	mu        sync.Mutex
	hub       netip.Addr
	frozen    map[int]bool // source ports that pass nothing
	freezeNew bool         // every new flow is frozen
	// frozenBy: flows opened by this method pass nothing (F16).
	frozenBy   map[wgtun.Method]bool
	methods    []wgtun.Method // of every open
	wclk       *wgClock
	wanDown    bool
	openerFail bool // a direct open cannot send its opener
	sig        string
	opens      []wgOpenRec
	unguarded  int // probes of the path started without the guard
	onOwner    int // tunnel operations run on the owner goroutine
	writes     int
	inflight   atomic.Int32
	overlap    atomic.Int32
	openGate   chan struct{} // non-nil: Open blocks on it
	checkGate  chan struct{} // non-nil: Check blocks on it
	held       atomic.Int64
	noAssert   bool   // the chaos harness does its own checks
	after      func() // called after every second of run
}

var wgHub = netip.MustParseAddr("192.0.2.1")

// wgCarrier is a carrier port of the test config.
const wgCarrier = 19300

// withCarrier configures the carrier.
func withCarrier(c *config.Config) { c.WG.CarrierPort = wgCarrier }

// wgClock is the tunnel's clock. Its waits end at once and move only its own
// time (skew, dropped after each open), unless slow: then they are timers of
// the loop's clock and count as held work until they are stopped.
type wgClock struct {
	*clock.Fake
	skew atomic.Int64
	slow atomic.Bool
	held *atomic.Int64
}

func (c *wgClock) Now() time.Time                  { return c.Fake.Now().Add(time.Duration(c.skew.Load())) }
func (c *wgClock) Since(t time.Time) time.Duration { return c.Now().Sub(t) }

func (c *wgClock) NewTimer(d time.Duration) clock.Timer {
	if c.slow.Load() {
		t := c.Fake.NewTimer(d)
		c.held.Add(1)
		return &heldTimer{Timer: t, held: c.held}
	}
	c.skew.Add(int64(d))
	ch := make(chan time.Time, 1)
	ch <- c.Now()
	return firedTimer(ch)
}

type heldTimer struct {
	clock.Timer
	held *atomic.Int64
}

func (t *heldTimer) Stop() bool { t.held.Add(-1); return t.Timer.Stop() }

type firedTimer chan time.Time

func (t firedTimer) C() <-chan time.Time      { return t }
func (t firedTimer) Reset(time.Duration) bool { return false }
func (t firedTimer) Stop() bool               { return false }

func (w *wgEnv) flowWorks() bool {
	port, ep, ok := w.k.Flow()
	method := wgtun.Direct
	if w.k.CarriedPort(port) {
		method = wgtun.Carried
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return ok && !w.wanDown && !w.k.DirectDead && !w.frozen[port] && !w.frozenBy[method] && ep == netip.AddrPortFrom(w.hub, uint16(w.wcfg.EndpointPort))
}

func (w *wgEnv) set(f func()) { w.mu.Lock(); f(); w.mu.Unlock() }

// freeze stops the current flow for good.
func (w *wgEnv) freeze() {
	port, _, ok := w.k.Flow()
	if ok {
		w.set(func() { w.frozen[port] = true })
	}
}

// moveHub rewrites the address file; the hub answers only at the new address.
func (w *wgEnv) moveHub(a string) {
	w.set(func() { w.hub = netip.MustParseAddr(a) })
	if err := os.WriteFile(w.wcfg.EndpointFile, []byte(a+"\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wgEnv) nOpens() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.opens) }

// run advances fake time; a working flow keeps its handshake fresh.
func (w *wgEnv) run(d time.Duration) {
	w.t.Helper()
	for ; d > 0; d -= time.Second {
		if w.flowWorks() {
			w.k.Touch()
		}
		w.advance(time.Second)
		if w.after != nil {
			w.after()
		}
	}
}

// wgRunner is the kernel as the tunnel sees it; it records every open. A
// carried one sends no opener, so the source port is what both methods show.
type wgRunner struct {
	*wgfake.Kernel
	w *wgEnv
}

func (r wgRunner) ExecStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	if name == "wg" && len(args) > 3 && args[0] == "set" && args[2] == "listen-port" {
		port, err := strconv.Atoi(args[3])
		if err != nil {
			r.w.t.Error(err)
		}
		w := r.w
		w.mu.Lock()
		w.opens = append(w.opens, wgOpenRec{at: w.clk.Now(), port: port, wanDown: w.wanDown})
		if w.freezeNew {
			w.frozen[port] = true
		}
		w.mu.Unlock()
	}
	return r.Kernel.ExecStderr(ctx, name, args...)
}

// Send implements wgtun.Opener.
func (w *wgEnv) Send(ctx context.Context, port int, dst netip.AddrPort) error {
	w.mu.Lock()
	fail := w.openerFail
	w.mu.Unlock()
	if fail {
		return errors.New("send failed")
	}
	return w.k.Send(ctx, port, dst)
}

func (w *wgEnv) op(gate *chan struct{}) func() {
	if goid() == w.owner {
		w.set(func() { w.onOwner++ })
	}
	if n := w.inflight.Add(1); n > 1 {
		w.overlap.Store(n)
	}
	w.mu.Lock()
	g := *gate
	w.mu.Unlock()
	if g != nil {
		w.held.Add(1)
		<-g
		w.held.Add(-1)
	}
	return func() { w.inflight.Add(-1) }
}

type wgSpy struct {
	w *wgEnv
	t *wgtun.Tunnel
}

var noGate chan struct{}

func (s wgSpy) Check(ctx context.Context) (wgtun.Status, error) {
	defer s.w.op(&s.w.checkGate)()
	return s.t.Check(ctx)
}

func (s wgSpy) Ensure(ctx context.Context) error {
	defer s.w.op(&noGate)()
	s.w.set(func() { s.w.writes++ })
	return s.t.Ensure(ctx)
}

func (s wgSpy) Open(ctx context.Context, reason string, method wgtun.Method) (wgtun.Flow, error) {
	defer s.w.op(&s.w.openGate)()
	s.w.set(func() { s.w.writes++; s.w.methods = append(s.w.methods, method) })
	defer s.w.wclk.skew.Store(0)
	return s.t.Open(ctx, reason, method)
}

// settleWG waits for quiescence with tunnel jobs and probes parked at gates.
func (w *wgEnv) settleWG() {
	w.settleExcept(func() int64 { return w.held.Load() + w.pr.blocked.Load() })
}

func (w *wgEnv) runGated(d time.Duration) {
	w.t.Helper()
	for ; d > 0; d -= time.Second {
		if w.flowWorks() {
			w.k.Touch()
		}
		w.clk.Advance(time.Second)
		w.settleWG()
	}
}

// newWGEnv builds the environment without starting the loop. o.pre runs before
// the start, with the kernel already there.
func newWGEnv(t *testing.T, o opts, pre func(*wgEnv)) *wgEnv {
	t.Helper()
	dir := t.TempDir()
	wcfg, err := wgfake.Config(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := &wgEnv{wcfg: wcfg, hub: wgHub, frozen: map[int]bool{}, frozenBy: map[wgtun.Method]bool{}, sig: "a"}
	userCfg := o.cfg
	var active *config.WG // wcfg with the changes of o.cfg
	o.cfg = func(c *config.Config) {
		c.Paths = append([]config.Path{{Tag: "wg", Gate: config.GateWG, UDPProbePort: 19254}}, c.Paths...)
		cp := wcfg
		c.WG, active = &cp, &cp
		if userCfg != nil {
			userCfg(c)
		}
	}
	rng := rand.New(rand.NewSource(11))
	userDeps := o.deps
	o.deps = func(e *env, d *Deps) {
		if userDeps != nil {
			userDeps(e, d)
		}
		w.env = e
		k, err := wgfake.New(t.TempDir(), e.clk)
		if err != nil {
			t.Fatal(err)
		}
		w.k = k
		e.xr.outbounds = append(e.xr.outbounds, "wg")
		w.wclk = &wgClock{Fake: e.clk, held: &w.held}
		tun := wgtun.NewTunnel(wgtun.Options{Config: *active, Run: wgRunner{k, w}, Clock: w.wclk, Root: k.Root(), Rand: rng.Intn}, w)
		d.WGR, d.WGW = wgSpy{w, tun}, wgSpy{w, tun}
		d.WGWAN = func(context.Context, string) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.wanDown {
				return errors.New("no response")
			}
			return nil
		}
		d.WANSig = func() string { w.mu.Lock(); defer w.mu.Unlock(); return w.sig }
		e.pr.pass = func(path string) bool {
			if path != "wg" {
				return true
			}
			if !k.Guarded() {
				w.set(func() { w.unguarded++ })
			}
			return w.flowWorks()
		}
	}
	w.env = newLoop(t, o)
	if pre != nil {
		pre(w)
	}
	// Every scenario asserts the contracts of the model and of the jobs.
	t.Cleanup(func() {
		if w.noAssert {
			return
		}
		if v := w.k.Violations(); len(v) != 0 {
			t.Errorf("tunnel contracts: %v", v)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.unguarded != 0 || w.onOwner != 0 || w.overlap.Load() != 0 {
			t.Errorf("probes without guard %d, operations on the owner %d, overlapping operations %d", w.unguarded, w.onOwner, w.overlap.Load())
		}
	})
	return w
}

// startWG starts the loop and runs until the wg path is selected.
func startWG(t *testing.T, o opts, pre func(*wgEnv)) *wgEnv {
	t.Helper()
	w := newWGEnv(t, o, pre)
	startLoop(t, w.env)
	return w
}
