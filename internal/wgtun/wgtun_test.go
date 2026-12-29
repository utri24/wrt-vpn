package wgtun_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

type env struct {
	k   *wgfake.Kernel
	clk *clock.Fake
	// waits is the tunnel's view of clk: its waits pass at once.
	waits *autoClock
	cfg   config.WG
	tun   *wgtun.Tunnel
}

var ctx = context.Background()

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	cfg, err := wgfake.Config(dir)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Unix(1_800_000_000, 0))
	k, err := wgfake.New(filepath.Join(dir, "root"), clk)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CarrierPort = 19300
	e := &env{k: k, clk: clk, waits: &autoClock{Fake: clk}, cfg: cfg}
	e.tun = wgtun.NewTunnel(e.options(), k)
	return e
}

func (e *env) options() wgtun.Options {
	return wgtun.Options{Config: e.cfg, Run: e.k, Clock: e.waits, Root: e.k.Root()}
}

func (e *env) open(t *testing.T) wgtun.Flow {
	t.Helper()
	f, err := e.tun.Open(ctx, "test", wgtun.Direct)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return f
}

func (e *env) check(t *testing.T) wgtun.Status {
	t.Helper()
	s, err := e.tun.Check(ctx)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	return s
}

func (e *env) link() *wgfake.Link { return e.k.Links[e.cfg.Interface] }

func (e *env) clean(t *testing.T) {
	t.Helper()
	if v := e.k.Violations(); len(v) != 0 {
		t.Fatalf("violations: %q", v)
	}
}

// noLeak is W1 seen from outside: marked traffic uses the tunnel or nothing.
func (e *env) noLeak(t *testing.T) {
	t.Helper()
	for _, v6 := range []bool{false, true} {
		if dev, ok := e.k.Egress(v6, wgtun.Mark); ok && dev != e.cfg.Interface {
			t.Fatalf("marked v6=%v packet leaves by %s", v6, dev)
		}
	}
}

func TestOpen(t *testing.T) {
	e := newEnv(t)
	s := e.check(t)
	if s.Tools != wgtun.OK || s.Link != wgtun.Missing || s.Guard != wgtun.Missing || s.Rules != wgtun.Missing || s.Route != wgtun.Missing || s.Complete() {
		t.Fatalf("empty kernel: %+v", s)
	}
	f := e.open(t)
	want := netip.MustParseAddrPort("192.0.2.1:51820")
	if f.Endpoint != want || f.Port < 20000 || f.Port > 60000 || f.Reason != "test" || !f.OpenedAt.Equal(e.clk.Now()) {
		t.Fatalf("flow %+v", f)
	}
	e.clk.Advance(30 * time.Second)
	s = e.check(t)
	if !s.Complete() || s.ListenPort != f.Port || s.Endpoint != want || s.Address != want.Addr() || s.Handshake != 30*time.Second {
		t.Fatalf("status %+v", s)
	}
	l := e.link()
	if l.MTU != 1420 || !slices.Equal(l.Addrs, []string{"198.51.100.2/32"}) || l.Key != e.cfg.PrivateKeyFile || l.Peers[wgfake.PeerKey].Keepalive != 25 {
		t.Fatalf("link %+v", l)
	}
	rp, err := os.ReadFile(filepath.Join(e.k.Root(), "proc/sys/net/ipv4/conf", e.cfg.Interface, "rp_filter"))
	if err != nil || string(rp) != "2\n" {
		t.Fatalf("rp_filter %q %v", rp, err)
	}
	wantRules := []wgfake.Rule{
		{Pref: 901, Mark: wgtun.Mark, Mask: wgtun.Mark},
		{Pref: 900, Mark: wgtun.Mark, Mask: wgtun.Mark, Table: "7870"},
	}
	if !slices.Equal(e.k.Rules4, wantRules) || !slices.Equal(e.k.Rules6, wantRules[:1]) {
		t.Fatalf("rules %+v %+v", e.k.Rules4, e.k.Rules6)
	}
	if dev, ok := e.k.Egress(false, wgtun.Mark); !ok || dev != e.cfg.Interface {
		t.Fatalf("marked egress %q %v", dev, ok)
	}
	if dev, ok := e.k.Egress(false, 0); !ok || dev != wgfake.WAN {
		t.Fatalf("unmarked egress %q %v", dev, ok)
	}
	// The opener precedes the first tunnel datagram.
	if p := e.k.Packets; len(p) != 2 || !p[0].Opener || p[1].Opener || p[0].Port != f.Port {
		t.Fatalf("packets %+v", p)
	}
	for _, c := range e.k.Calls {
		for _, banned := range []string{"dump", "showconf", "show wgvpn private-key"} {
			if strings.Contains(c, banned) {
				t.Fatalf("forbidden command %q", c)
			}
		}
	}
	e.clean(t)
}

func TestReopenUsesNewPortAndNewAddress(t *testing.T) {
	e := newEnv(t)
	seen := map[int]bool{}
	for range 80 {
		f := e.open(t)
		if seen[f.Port] {
			t.Fatalf("port %d repeated", f.Port)
		}
		seen[f.Port] = true
	}
	if err := os.WriteFile(e.cfg.EndpointFile, []byte("203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := e.check(t); s.EndpointMatch != wgtun.Missing || s.Complete() {
		t.Fatalf("stale endpoint: %+v", s)
	}
	f := e.open(t)
	if f.Endpoint.Addr().String() != "203.0.113.7" || e.check(t).EndpointMatch != wgtun.OK {
		t.Fatalf("flow %+v", f)
	}
	e.clean(t)
}

// stutter is a port source that offers every offset twice.
func stutter(n *int) func(int) int {
	return func(int) int { *n++; return (*n - 1) / 2 }
}

func TestPortSelection(t *testing.T) {
	e := newEnv(t)
	n := 0
	o := e.options()
	o.Rand = stutter(&n)
	e.tun = wgtun.NewTunnel(o, e.k)
	if err := e.k.HoldPorts(20000, 20001); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{20002, 20003, 20004} {
		if f := e.open(t); f.Port != want {
			t.Fatalf("port %d, want %d", f.Port, want)
		}
	}
	// A port picked by an Open that then failed counts as used.
	failing := wgtun.NewTunnel(o, openerFunc(func(context.Context, int, netip.AddrPort) error { return wgfake.ErrInjected }))
	n = 10 // offers 20005 first
	if _, err := failing.Open(ctx, "test", wgtun.Direct); err == nil || e.link().Port != 20005 {
		t.Fatalf("%v, port %d", err, e.link().Port)
	}
	n = 10
	if f, err := failing.Open(ctx, "test", wgtun.Direct); err == nil || e.link().Port != 20006 {
		t.Fatalf("%+v %v, port %d", f, err, e.link().Port)
	}
	e.clean(t)
}

// A tunnel made by an earlier process: the port in use is never picked, even
// when the interface is gone by the time of the next Open.
func TestAdoptedPortNotReused(t *testing.T) {
	for _, via := range []string{"check", "open"} {
		e := newEnv(t)
		n := 0
		o := e.options()
		o.Rand = stutter(&n)
		first := wgtun.NewTunnel(o, e.k)
		f, err := first.Open(ctx, "start", wgtun.Direct)
		if err != nil {
			t.Fatal(err)
		}
		n = 0
		restarted := wgtun.NewTunnel(o, e.k)
		if via == "check" {
			if _, err := restarted.Check(ctx); err != nil {
				t.Fatal(err)
			}
			delete(e.k.Links, e.cfg.Interface)
		}
		g, err := restarted.Open(ctx, "start", wgtun.Direct)
		if err != nil || g.Port == f.Port {
			t.Fatalf("%s: %+v then %+v %v", via, f, g, err)
		}
		e.clean(t)
	}
}

type openerFunc func(context.Context, int, netip.AddrPort) error

func (f openerFunc) Send(ctx context.Context, port int, dst netip.AddrPort) error {
	return f(ctx, port, dst)
}

// faultScenarios are the states the fault runs start from.
var faultScenarios = []struct {
	name  string
	setup func(t *testing.T, e *env)
}{
	{"empty", func(*testing.T, *env) {}},
	{"running", func(t *testing.T, e *env) { e.open(t) }},
	{"rules and route gone", func(t *testing.T, e *env) {
		e.open(t)
		e.k.FlushRules()
		delete(e.k.Routes, "7870")
	}},
	{"wrong rules", func(t *testing.T, e *env) {
		e.open(t)
		e.k.Rules4 = []wgfake.Rule{
			{Pref: 900, Mark: wgtun.Mark, Mask: wgtun.Mark, Table: "main"},
			{Pref: 901, Mark: wgtun.Mark, Mask: wgtun.Mark, Table: "main"},
			{Pref: 901, Mark: wgtun.Mark, Mask: wgtun.Mark},
		}
		e.k.Rules6 = []wgfake.Rule{{Pref: 901, Mark: wgtun.Mark, Mask: wgtun.Mark, Table: "main"}}
	}},
	{"guard gone, old address", func(t *testing.T, e *env) {
		e.open(t)
		e.k.RemoveGuard()
		e.link().Addrs = []string{"203.0.113.2/32"}
	}},
}

var failures = []wgfake.Failure{
	{}, {Applied: true}, {Exit: true}, {Applied: true, Exit: true},
}

// faultRun fails every command of op in turn and checks the contracts.
func faultRun(t *testing.T, op func(e *env) error, check func(t *testing.T, e *env, at, down int, wasUp bool, err error)) {
	for _, sc := range faultScenarios {
		t.Run(sc.name, func(t *testing.T) {
			// A clean run tells how many commands there are.
			e := newEnv(t)
			sc.setup(t, e)
			start := len(e.k.Calls)
			if err := op(e); err != nil {
				t.Fatalf("clean run: %v", err)
			}
			calls := e.k.Calls[start:]
			down := slices.Index(calls, "ip link set dev wgvpn down") + 1
			e.clean(t)
			for at := 1; at <= len(calls); at++ {
				for _, f := range failures {
					t.Run(fmt.Sprintf("%d %+v", at, f), func(t *testing.T) {
						e := newEnv(t)
						sc.setup(t, e)
						wasUp := e.link() != nil && e.link().Up
						guarded := e.k.Guarded()
						e.k.FailAt(at, f)
						err := op(e)
						e.clean(t) // W1 at every step, W2 at every datagram
						if guarded || e.k.Guarded() {
							e.noLeak(t)
							e.k.FlushRules()
							e.noLeak(t)
						}
						check(t, e, at, down, wasUp, err)
						e.open(t)
						if s := e.check(t); !s.Complete() {
							t.Fatalf("after recovery: %+v", s)
						}
						e.noLeak(t)
						e.clean(t)
					})
				}
			}
		})
	}
}

func TestOpenFaults(t *testing.T) {
	faultRun(t,
		func(e *env) error { _, err := e.tun.Open(ctx, "test", wgtun.Direct); return err },
		openFaultCheck)
}

// openFaultCheck: an error before step 4 leaves the link as it was, a later one
// leaves it down.
func openFaultCheck(t *testing.T, e *env, at, down int, wasUp bool, err error) {
	if down == 0 {
		t.Fatal("no link down step")
	}
	if err == nil {
		t.Fatalf("command %d failed and Open reported success", at)
	}
	up := e.link() != nil && e.link().Up
	if at < down && up != wasUp {
		t.Fatalf("link up %v, was %v, after an error before step 4", up, wasUp)
	}
	if at >= down && up {
		t.Fatalf("link left up by an error at command %d (down is %d)", at, down)
	}
}

func TestEnsureFaults(t *testing.T) {
	faultRun(t,
		func(e *env) error { return e.tun.Ensure(ctx) },
		func(t *testing.T, e *env, at, _ int, wasUp bool, err error) {
			if err == nil {
				t.Fatalf("command %d failed and Ensure reported success", at)
			}
			if up := e.link() != nil && e.link().Up; up != wasUp {
				t.Fatalf("Ensure changed the link: up %v, was %v", up, wasUp)
			}
		})
}

func TestEnsureRepairsWithoutTouchingTheFlow(t *testing.T) {
	for _, sc := range faultScenarios[1:] {
		t.Run(sc.name, func(t *testing.T) {
			e := newEnv(t)
			sc.setup(t, e)
			port, sent := e.link().Port, len(e.k.Packets)
			if err := e.tun.Ensure(ctx); err != nil {
				t.Fatal(err)
			}
			s := e.check(t)
			if s.Guard != wgtun.OK || s.Rules != wgtun.OK || s.Route != wgtun.OK {
				t.Fatalf("status %+v", s)
			}
			if e.link().Port != port || len(e.k.Packets) != sent {
				t.Fatal("Ensure touched the flow")
			}
			if dev, ok := e.k.Egress(false, wgtun.Mark); !ok || dev != e.cfg.Interface {
				t.Fatalf("marked egress %q %v", dev, ok)
			}
			e.clean(t)
		})
	}
}

func TestEnsureWithoutInterfaceOrWithLinkDown(t *testing.T) {
	e := newEnv(t)
	if err := e.tun.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.check(t); s.Guard != wgtun.OK || s.Rules != wgtun.OK || s.Link != wgtun.Missing {
		t.Fatalf("no interface: %+v", s)
	}
	e.noLeak(t)
	e.open(t)
	e.link().Up = false
	delete(e.k.Routes, "7870")
	if err := e.tun.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.check(t); s.Up != wgtun.Missing || s.Route != wgtun.Missing || e.link().Up {
		t.Fatalf("down: %+v", s)
	}
	e.clean(t)
}

func TestExpiredContextStillTakesTheLinkDown(t *testing.T) {
	e := newEnv(t)
	e.open(t)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tun := wgtun.NewTunnel(e.options(), openerFunc(func(context.Context, int, netip.AddrPort) error {
		cancel()
		return &net.OpError{Op: "write", Addr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:51820")), Err: context.Canceled}
	}))
	_, err := tun.Open(cctx, "test", wgtun.Direct)
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "192.0.2.1") {
		t.Fatalf("err %v", err)
	}
	if e.link().Up {
		t.Fatal("link left up")
	}
}

// stuckLink is a kernel on which the link cannot be taken down.
type stuckLink struct{ *wgfake.Kernel }

func (s stuckLink) ExecStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	if slices.Equal(args, []string{"link", "set", "dev", "wgvpn", "down"}) {
		return nil, nil, 2, nil
	}
	return s.Kernel.ExecStderr(ctx, name, args...)
}

func TestLinkThatCannotBeTakenDownIsReported(t *testing.T) {
	e := newEnv(t)
	e.open(t)
	o := e.options()
	o.Run = stuckLink{e.k}
	if _, err := wgtun.NewTunnel(o, e.k).Open(ctx, "test", wgtun.Direct); !errors.Is(err, wgtun.ErrLinkNotDown) {
		t.Fatalf("err %v", err)
	}
	// A failure with the link taken down does not claim so.
	_, err := wgtun.NewTunnel(e.options(), openerFunc(func(context.Context, int, netip.AddrPort) error {
		return wgfake.ErrInjected
	})).Open(ctx, "test", wgtun.Direct)
	if !errors.Is(err, wgfake.ErrInjected) || errors.Is(err, wgtun.ErrLinkNotDown) || e.link().Up {
		t.Fatalf("err %v", err)
	}
	e.clean(t)
}

// deadlines records how far away the deadline of every command is.
type deadlines struct {
	*wgfake.Kernel
	left []time.Duration
}

func (d *deadlines) ExecStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	at, ok := ctx.Deadline()
	if !ok {
		at = time.Now().Add(time.Hour)
	}
	d.left = append(d.left, time.Until(at))
	return d.Kernel.ExecStderr(ctx, name, args...)
}

func TestDeadlines(t *testing.T) {
	e := newEnv(t)
	d := &deadlines{Kernel: e.k}
	o := e.options()
	o.Run = d
	var openerLeft time.Duration
	tun := wgtun.NewTunnel(o, openerFunc(func(ctx context.Context, _ int, _ netip.AddrPort) error {
		at, _ := ctx.Deadline()
		openerLeft = time.Until(at)
		return wgfake.ErrInjected
	}))
	for name, op := range map[string]func(){
		"open":   func() { _, _ = tun.Open(ctx, "test", wgtun.Direct) },
		"ensure": func() { _ = tun.Ensure(ctx) },
		"check":  func() { _, _ = tun.Check(ctx) },
	} {
		d.left = nil
		op()
		for i, l := range d.left {
			if l <= 0 || l > 5*time.Second {
				t.Fatalf("%s: command %d has %v", name, i, l)
			}
		}
		// The last command of the failed Open belongs to the cleanup.
		if name == "open" && (openerLeft <= 0 || openerLeft > 5*time.Second || d.left[len(d.left)-1] > 5*time.Second) {
			t.Fatalf("opener %v, cleanup %v", openerLeft, d.left[len(d.left)-1])
		}
	}
	// A caller deadline shorter than the budget still applies.
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	d.left = nil
	_, _ = tun.Check(short)
	if len(d.left) == 0 || slices.Max(d.left) > time.Second {
		t.Fatalf("%v", d.left)
	}
}

func TestBadAddressFile(t *testing.T) {
	for _, body := range []string{"", "hub.example.com", "2001:db8::1", "0.0.0.0", "192.0.2.1\n192.0.2.2\n"} {
		e := newEnv(t)
		e.open(t)
		if err := os.WriteFile(e.cfg.EndpointFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		n := len(e.k.Calls)
		if _, err := e.tun.Open(ctx, "test", wgtun.Direct); !errors.Is(err, wgtun.ErrAddressFile) {
			t.Fatalf("%q: %v", body, err)
		}
		if len(e.k.Calls) != n || !e.link().Up {
			t.Fatalf("%q: tunnel touched", body)
		}
		if s := e.check(t); s.AddressFile != wgtun.Missing || s.EndpointMatch != wgtun.Unknown || s.Complete() {
			t.Fatalf("%q: %+v", body, s)
		}
	}
}

func TestUnavailable(t *testing.T) {
	for _, tool := range []string{"ip", "wg", "nft"} {
		e := newEnv(t)
		e.k.MissingTool = tool
		s, err := e.tun.Check(ctx)
		if !errors.Is(err, wgtun.ErrUnavailable) || s.Tools != wgtun.Missing || s.Complete() {
			t.Fatalf("no %s: %+v %v", tool, s, err)
		}
		if _, err := e.tun.Open(ctx, "test", wgtun.Direct); !errors.Is(err, wgtun.ErrUnavailable) {
			t.Fatalf("no %s: open %v", tool, err)
		}
	}
	e := newEnv(t)
	if err := e.k.RemoveModule(); err != nil {
		t.Fatal(err)
	}
	if s, err := e.tun.Check(ctx); !errors.Is(err, wgtun.ErrUnavailable) || s.Tools != wgtun.Missing {
		t.Fatalf("no module: %+v %v", s, err)
	}
	if _, err := e.tun.Open(ctx, "test", wgtun.Direct); !errors.Is(err, wgtun.ErrUnavailable) {
		t.Fatalf("no module: open %v", err)
	}
}

func TestCommandThatCannotRunIsUnknown(t *testing.T) {
	e := newEnv(t)
	e.open(t)
	n := len(e.k.Calls)
	e.check(t)
	total := len(e.k.Calls) - n
	for at := 1; at <= total; at++ {
		calls := len(e.k.Calls)
		e.k.FailAt(at, wgfake.Failure{})
		s, err := e.tun.Check(ctx)
		if err == nil || errors.Is(err, wgtun.ErrUnavailable) || s.Tools != wgtun.Unknown || s.Complete() {
			t.Fatalf("%s: %+v %v", e.k.Calls[calls+at-1], s, err)
		}
		for _, v := range []wgtun.State{s.Link, s.Up, s.Peer, s.Rules, s.Route, s.Guard, s.EndpointMatch} {
			if v == wgtun.Missing {
				t.Fatalf("%s reported as missing: %+v", e.k.Calls[calls+at-1], s)
			}
		}
	}
}

func TestWithoutIPv6(t *testing.T) {
	e := newEnv(t)
	if err := e.k.DisableIPv6(); err != nil {
		t.Fatal(err)
	}
	e.open(t)
	if s := e.check(t); !s.Complete() || len(e.k.Rules6) != 0 {
		t.Fatalf("%+v", s)
	}
	e.noLeak(t)
	e.clean(t)
}

func TestGuardContentVerified(t *testing.T) {
	reformatted := func(s string) string {
		s = strings.ReplaceAll(s, "priority filter", "priority 0")
		return "# listing\n" + strings.ReplaceAll(s, "meta mark & 0x08000000", "meta mark and 0x8000000")
	}
	replace := func(old, new string) func(string) string {
		return func(s string) string { return strings.ReplaceAll(s, old, new) }
	}
	for _, c := range []struct {
		name string
		edit func(string) string
		want wgtun.State
	}{
		{"as installed", replace("", ""), wgtun.OK},
		{"reformatted", reformatted, wgtun.OK},
		{"rule removed", replace(`iifname "wgvpn" ct state new drop`, ""), wgtun.Missing},
		{"other mark", replace("0x08000000", "0x04000000"), wgtun.Missing},
		{"other interface", replace("wgvpn", "other"), wgtun.Missing},
		{"accept first", replace("meta mark", "accept\n meta mark"), wgtun.Missing},
		{"dormant", replace("table inet wrt_wg {", "table inet wrt_wg {\n flags dormant"), wgtun.Missing},
	} {
		e := newEnv(t)
		e.open(t)
		e.k.EditGuardListing(c.edit)
		if s := e.check(t); s.Guard != c.want {
			t.Errorf("%s: guard %v", c.name, s.Guard)
		}
	}
}

func TestObserverCannotWrite(t *testing.T) {
	e := newEnv(t)
	var r wgtun.Reader = wgtun.NewObserver(e.options())
	if _, ok := r.(wgtun.Writer); ok {
		t.Fatal("the read-only instance is a Writer")
	}
	e.open(t)
	e.k.FlushRules()
	n := len(e.k.Calls)
	if _, err := r.Check(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.k.Calls[n:] {
		if !strings.Contains(c, " show") && !strings.Contains(c, " list ") {
			t.Fatalf("Check ran %q", c)
		}
	}
}

// The real opener, over loopback only.
func TestUDPOpener(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback socket: %v", err)
	}
	defer srv.Close()
	free, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	port := free.LocalAddr().(*net.UDPAddr).Port
	free.Close()
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	for range 20 {
		if err := (wgtun.UDPOpener{}).Send(ctx, port, dst); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := srv.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n < 100 || n > 200 || (buf[0] >= 1 && buf[0] <= 4) || int(from.Port()) != port {
			t.Fatalf("len %d first %d from %d", n, buf[0], from.Port())
		}
	}
}

// A rule of another service at our priority is never deleted.
func TestForeignRuleIsKept(t *testing.T) {
	root := t.TempDir()
	k, err := wgfake.New(root, clock.NewFake(time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := wgfake.Config(root)
	if err != nil {
		t.Fatal(err)
	}
	foreign := wgfake.Rule{Pref: cfg.Pref, Mark: 0x100, Mask: 0x3f00, Table: "1"}
	k.Rules4 = append(k.Rules4, foreign)
	tun := wgtun.NewTunnel(wgtun.Options{Config: cfg, Run: k, Root: k.Root()}, k)
	if _, err := tun.Open(t.Context(), "start", wgtun.Direct); err == nil {
		t.Fatal("open succeeded on a taken priority")
	}
	if !slices.Contains(k.Rules4, foreign) {
		t.Fatalf("foreign rule deleted: %+v", k.Rules4)
	}
	if st, _ := tun.Check(t.Context()); st.Rules != wgtun.Missing {
		t.Fatalf("rules %v, want missing", st.Rules)
	}
}
