package wgtun_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

// autoClock is the fake clock for a caller that waits on it: every timer is
// due by the time it is returned. wait runs before time moves; hold keeps it.
type autoClock struct {
	*clock.Fake
	wait func()
	hold bool
}

func (c *autoClock) NewTimer(d time.Duration) clock.Timer {
	t := c.Fake.NewTimer(d)
	if c.wait != nil {
		c.wait()
	}
	if !c.hold {
		c.Advance(d)
	}
	return t
}

var (
	hubEndpoint = netip.MustParseAddrPort("192.0.2.1:51820")
	carrier     = netip.MustParseAddrPort("127.0.0.1:19300")
)

func (e *env) openCarried(c context.Context) (wgtun.Flow, error) {
	return e.tun.Open(c, "test", wgtun.Carried)
}

// calls runs op and returns its commands with the source port as PORT.
func (e *env) calls(t *testing.T, op func() (wgtun.Flow, error)) []string {
	t.Helper()
	start := len(e.k.Calls)
	f, err := op()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range e.k.Calls[start:] {
		out = append(out, strings.ReplaceAll(c, strconv.Itoa(f.Port), "PORT"))
	}
	return out
}

func (e *env) moved() bool {
	return slices.ContainsFunc(e.k.Calls, func(c string) bool {
		return strings.Contains(c, "endpoint "+hubEndpoint.String()+" allowed-ips")
	})
}

// From "link down" on: the steps of the two methods.
func TestOpenCommandOrder(t *testing.T) {
	const set = "wg set wgvpn peer " + wgfake.PeerKey
	head := func(e *env) []string {
		return []string{
			"ip link set dev wgvpn down",
			"wg show wgvpn peers",
			"wg set wgvpn listen-port PORT private-key " + e.cfg.PrivateKeyFile,
		}
	}
	up := []string{"ip link set dev wgvpn up", "ip route replace default dev wgvpn table 7870"}
	for m, tail := range map[wgtun.Method][]string{
		wgtun.Direct: append([]string{"opener PORT", set + " endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25"}, up...),
		wgtun.Carried: append(append([]string{set + " endpoint 127.0.0.1:19300 persistent-keepalive 25"}, up...),
			"wg show wgvpn latest-handshakes",
			set+" endpoint 192.0.2.1:51820 persistent-keepalive 0",
			set+" endpoint 192.0.2.1:51820 persistent-keepalive 25",
			"wg show wgvpn endpoints",
			set+" endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0"), // user data last
	} {
		e := newEnv(t)
		got := e.calls(t, func() (wgtun.Flow, error) { return e.tun.Open(ctx, "test", m) })
		want := append(head(e), tail...)
		if i := slices.Index(got, want[0]); i < 0 || !slices.Equal(got[i:], want) {
			t.Fatalf("%v:\n%s", m, strings.Join(got, "\n"))
		}
		e.clean(t)
	}
}

func TestCarriedOpen(t *testing.T) {
	e := newEnv(t)
	start := e.clk.Now()
	f, err := e.openCarried(ctx)
	if err != nil || f.Endpoint != hubEndpoint || f.OpenedAt.Sub(start) != 500*time.Millisecond {
		t.Fatalf("%+v %v after %v", f, err, f.OpenedAt.Sub(start))
	}
	if s := e.check(t); !s.Complete() || s.ListenPort != f.Port || s.Endpoint != hubEndpoint {
		t.Fatalf("status %+v", s)
	}
	if dst, ok := e.k.TunnelDst(e.cfg.Interface); !ok || dst != hubEndpoint {
		t.Fatalf("tunnel to %v %v", dst, ok)
	}
	// No opener: the handshake to the carrier, then the hub.
	p := e.k.Packets
	opener := slices.ContainsFunc(p, func(q wgfake.Packet) bool { return q.Opener })
	if opener || len(p) < 2 || p[0].Dst != carrier || p[len(p)-1].Dst != hubEndpoint || !e.k.CarriedPort(f.Port) {
		t.Fatalf("packets %+v", p)
	}
	e.clean(t)
}

// Nothing routed into the tunnel leaves before the move is confirmed, even with the ip
// rules gone and an interface prefix that makes a connected route.
func TestCarriedNoDataBeforeMove(t *testing.T) {
	e := newEnv(t)
	e.cfg.Address = "198.51.100.2/24"
	e.tun = wgtun.NewTunnel(e.options(), e.k)
	e.k.CarrierDelay = time.Second
	waits := 0
	e.waits.wait = func() {
		if e.moved() {
			return
		}
		waits++
		e.k.FlushRules()
		if dst, ok := e.k.TunnelDst(e.cfg.Interface); ok {
			t.Fatalf("routed packets go to %v before the move", dst)
		}
		// The last wait is after the move: the hub endpoint, still no data.
		at := carrier
		if waits > 4 {
			at = hubEndpoint
		}
		if p := e.link().Peers[wgfake.PeerKey]; p.AllowedIPs != "" || p.Endpoint != at {
			t.Fatalf("peer %+v", p)
		}
		e.noLeak(t)
	}
	if _, err := e.openCarried(ctx); err != nil || waits != 5 {
		t.Fatalf("%v, %d waits", err, waits)
	}
	e.clean(t)
}

func TestCarriedHandshakeLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dead  bool
		delay time.Duration
		ok    bool
	}{
		{"just in time", false, 7 * time.Second, true},
		{"too late", false, 7*time.Second + time.Millisecond, false},
		{"dead carrier", true, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.k.CarrierDead, e.k.CarrierDelay = tc.dead, tc.delay
			start := e.clk.Now()
			_, err := e.openCarried(ctx)
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, wgtun.ErrNoHandshake) || e.clk.Since(start) != 7*time.Second || e.moved() || e.link().Up {
				t.Fatalf("%v after %v, moved %v, up %v", err, e.clk.Since(start), e.moved(), e.link().Up)
			}
			if strings.Contains(err.Error(), "192.0.2.1") || strings.Contains(err.Error(), wgfake.PeerKey) {
				t.Fatalf("error %q", err)
			}
			e.noHubPacket(t)
			e.noLeak(t)
			e.clean(t)
		})
	}
}

func TestCarriedAddressChangeBeforeMove(t *testing.T) {
	e := newEnv(t)
	e.k.CarrierDelay = time.Second
	e.waits.wait = func() {
		if err := os.WriteFile(e.cfg.EndpointFile, []byte("203.0.113.7\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := e.openCarried(ctx)
	if err == nil || errors.Is(err, wgtun.ErrNoHandshake) || e.moved() || e.link().Up {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "203.0.113.7") || strings.Contains(err.Error(), "192.0.2.1") {
		t.Fatalf("error names an address: %q", err)
	}
	e.noHubPacket(t)
	e.clean(t)
}

func TestCarriedCancelledDuringWait(t *testing.T) {
	e := newEnv(t)
	e.k.CarrierDead = true
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	e.waits.hold, e.waits.wait = true, cancel
	if _, err := e.openCarried(c); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if e.link().Up || e.moved() {
		t.Fatal("link up or moved")
	}
	e.noHubPacket(t)
	e.clean(t)
}

func TestCarriedLateReply(t *testing.T) {
	e := newEnv(t)
	e.k.LateReplies = 1
	got := e.calls(t, func() (wgtun.Flow, error) { return e.openCarried(ctx) })
	// Both commands of the move once more, then the endpoint again, then user data.
	const set = "wg set wgvpn peer " + wgfake.PeerKey
	move := []string{
		set + " endpoint 192.0.2.1:51820 persistent-keepalive 0",
		set + " endpoint 192.0.2.1:51820 persistent-keepalive 25",
		"wg show wgvpn endpoints",
	}
	want := append(append(slices.Clone(move), move...), set+" endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0")
	if !slices.Equal(got[len(got)-7:], want) {
		t.Fatalf("commands:\n%s", strings.Join(got, "\n"))
	}
	if s := e.check(t); !s.Complete() {
		t.Fatalf("%+v", s)
	}
	// A still later one is found by Check, and the next open replaces it.
	e.link().Peers[wgfake.PeerKey].Endpoint = carrier
	if s := e.check(t); s.EndpointMatch != wgtun.Missing || s.Complete() {
		t.Fatalf("%+v", s)
	}
	e.open(t)
	if s := e.check(t); !s.Complete() {
		t.Fatalf("%+v", s)
	}
	e.clean(t)
}

// The hub has inner traffic for the old flow, also between the two commands of
// the move: only a packet sent to the hub with the endpoint set again keeps the
// flow off the carrier.
func TestCarriedMoveWithHubTraffic(t *testing.T) {
	e := newEnv(t)
	e.k.HubSends = true
	if _, err := e.openCarried(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if s := e.check(t); !s.Complete() || s.Endpoint != hubEndpoint {
			t.Fatalf("status %+v", s)
		}
	}
	if p := e.link().Peers[wgfake.PeerKey]; p.Keepalive != 25 {
		t.Fatalf("keepalive %d", p.Keepalive)
	}
	e.clean(t)
}

func TestCarriedNotMoved(t *testing.T) {
	for name, setup := range map[string]func(k *wgfake.Kernel){
		"dead direct route": func(k *wgfake.Kernel) { k.HubSends, k.DirectDead = true, true },
		"two late replies":  func(k *wgfake.Kernel) { k.LateReplies = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			setup(e.k)
			start := e.clk.Now()
			_, err := e.openCarried(ctx)
			if !errors.Is(err, wgtun.ErrNotMoved) || e.clk.Since(start) != time.Second || e.link().Up {
				t.Fatalf("%v after %v, up %v", err, e.clk.Since(start), e.link().Up)
			}
			moves := 0
			for _, c := range e.k.Calls {
				if strings.Contains(c, "persistent-keepalive 0") {
					moves++
				}
			}
			if moves != 2 {
				t.Fatalf("%d moves", moves)
			}
			if strings.Contains(err.Error(), "192.0.2.1") || strings.Contains(err.Error(), wgfake.PeerKey) {
				t.Fatalf("error %q", err)
			}
			e.noLeak(t)
			e.clean(t)
		})
	}
}

// Every command of a move that needs its second try, failing in turn.
func TestCarriedRepeatedMoveFaults(t *testing.T) {
	faultRun(t,
		func(e *env) error {
			e.k.LateReplies = 1
			_, err := e.openCarried(ctx)
			return err
		},
		func(t *testing.T, e *env, at, down int, wasUp bool, err error) {
			e.k.LateReplies = 0
			openFaultCheck(t, e, at, down, wasUp, err)
		})
}

func TestCarriedWithoutCarrier(t *testing.T) {
	e := newEnv(t)
	e.cfg.CarrierPort = 0
	e.tun = wgtun.NewTunnel(e.options(), e.k)
	if _, err := e.openCarried(ctx); err == nil || len(e.k.Calls) != 0 {
		t.Fatalf("%v, %d commands", err, len(e.k.Calls))
	}
}

// A command that fails before the move leaves nothing sent to the hub.
func TestCarriedOpenFaults(t *testing.T) {
	var sent, called int // before the open under test
	faultRun(t,
		func(e *env) error {
			sent, called = len(e.k.Packets), len(e.k.Calls)
			_, err := e.openCarried(ctx)
			return err
		},
		func(t *testing.T, e *env, at, down int, wasUp bool, err error) {
			openFaultCheck(t, e, at, down, wasUp, err)
			e.nothingToHubBeforeMove(t, called, sent)
		})
}

// nothingToHubBeforeMove looks at the carried open that began after the first
// called commands and sent packets: no opener, and unless the move was tried,
// nothing from its port to the hub.
func (e *env) nothingToHubBeforeMove(t *testing.T, called, sent int) {
	t.Helper()
	port, moved := 0, false
	for _, c := range e.k.Calls[called:] {
		f := strings.Fields(c)
		switch {
		case f[0] == "opener":
			t.Fatalf("carried open sent %q", c)
		case len(f) > 4 && f[3] == "listen-port":
			port, _ = strconv.Atoi(f[4])
		case strings.Contains(c, "endpoint "+hubEndpoint.String()):
			moved = true
		}
	}
	for _, p := range e.k.Packets[sent:] {
		if !moved && p.Port == port && p.Dst != carrier {
			t.Fatalf("sent to the hub before the move: %+v", p)
		}
	}
}

// noHubPacket: everything sent so far went to the carrier.
func (e *env) noHubPacket(t *testing.T) {
	t.Helper()
	for _, p := range e.k.Packets {
		if p.Opener || p.Dst != carrier {
			t.Fatalf("sent to the hub: %+v", e.k.Packets)
		}
	}
}

// The model's W2 for carried flows, on a flow made by hand.
func TestFakeCarriedContracts(t *testing.T) {
	const peer = "set wgvpn peer " + wgfake.PeerKey
	wg := func(t *testing.T, e *env, args string) {
		t.Helper()
		if _, code, err := e.k.Exec(ctx, "wg", strings.Fields(args)...); code != 0 || err != nil {
			t.Fatalf("%s: %d %v", args, code, err)
		}
	}
	for _, tc := range []struct {
		name                 string
		opener, dead, noData bool
		want                 string
	}{
		{name: "clean"},
		{name: "opener", opener: true, noData: true, want: "W2: opener from the carried port"},
		{name: "initiation before the move", dead: true, want: "W2: handshake initiation to the hub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			port := e.open(t).Port + 1 // never the port of the direct flow
			e.k.CarrierDead = tc.dead
			if _, _, err := e.k.Exec(ctx, "ip", "link", "set", "dev", "wgvpn", "down"); err != nil {
				t.Fatal(err)
			}
			wg(t, e, peer+" remove")
			wg(t, e, "set wgvpn listen-port "+strconv.Itoa(port)+" private-key "+e.cfg.PrivateKeyFile)
			if tc.opener {
				if err := e.k.Send(ctx, port, hubEndpoint); err != nil {
					t.Fatal(err)
				}
			}
			wg(t, e, peer+" endpoint "+carrier.String()+" persistent-keepalive 25")
			for _, args := range []string{"link set dev wgvpn up", "route replace default dev wgvpn table 7870"} {
				if _, _, err := e.k.Exec(ctx, "ip", strings.Fields(args)...); err != nil {
					t.Fatal(err)
				}
			}
			wg(t, e, peer+" endpoint "+hubEndpoint.String()+" persistent-keepalive 0")
			wg(t, e, peer+" endpoint "+hubEndpoint.String()+" persistent-keepalive 25")
			wg(t, e, peer+" endpoint "+hubEndpoint.String()+" allowed-ips 0.0.0.0/0")
			v := e.k.Violations()
			if tc.want == "" && len(v) != 0 || tc.want != "" && (len(v) == 0 || !strings.HasPrefix(v[0], tc.want)) {
				t.Fatalf("violations %q, want %q", v, tc.want)
			}
			if _, _, ok := e.k.Flow(); ok == tc.noData {
				t.Fatalf("flow carries data: %v", ok)
			}
		})
	}
}

// killed stops the process after left commands: nothing after that runs, the
// cleanup included.
type killed struct {
	*wgfake.Kernel
	left int
}

var errKilled = errors.New("killed")

func (k *killed) alive() bool {
	k.left--
	return k.left >= 0
}

func (k *killed) ExecStderr(c context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	if !k.alive() {
		return nil, nil, -1, errKilled
	}
	return k.Kernel.ExecStderr(c, name, args...)
}

func (k *killed) Send(c context.Context, port int, dst netip.AddrPort) error {
	if !k.alive() {
		return errKilled
	}
	return k.Kernel.Send(c, port, dst)
}

func TestCarriedKilledAtEachStep(t *testing.T) {
	setup := func() (*env, *killed) {
		e := newEnv(t)
		e.open(t)
		// Several polls, and the second set after the move.
		e.k.CarrierDelay, e.k.LateReplies = time.Second, 1
		return e, &killed{Kernel: e.k, left: 1 << 30}
	}
	run := func(e *env, k *killed) error {
		o := e.options()
		o.Run = k
		_, err := wgtun.NewTunnel(o, k).Open(ctx, "test", wgtun.Carried)
		return err
	}
	e, k := setup()
	if err := run(e, k); err != nil {
		t.Fatal(err)
	}
	total := 1<<30 - k.left
	for at := range total {
		for _, next := range []wgtun.Method{wgtun.Direct, wgtun.Carried} {
			e, k := setup()
			before, sent := len(e.k.Calls), len(e.k.Packets)
			k.left = at
			if err := run(e, k); err == nil {
				t.Fatalf("killed after %d commands, open succeeded", at)
			}
			moved := slices.ContainsFunc(e.k.Calls[before:], func(c string) bool {
				return strings.Contains(c, "endpoint "+hubEndpoint.String()+" allowed-ips")
			})
			e.nothingToHubBeforeMove(t, before, sent)
			if dst, ok := e.k.TunnelDst(e.cfg.Interface); ok && dst == carrier && !moved {
				t.Fatalf("killed after %d: routed packets go to the carrier", at)
			}
			// A new process.
			e.k.LateReplies = 0
			e.tun = wgtun.NewTunnel(e.options(), e.k)
			s := e.check(t)
			if p := e.link().Peers[wgfake.PeerKey]; p != nil && p.Endpoint == carrier && s.EndpointMatch != wgtun.Missing {
				t.Fatalf("killed after %d: %+v", at, s)
			}
			if err := e.tun.Ensure(ctx); err != nil {
				t.Fatal(err)
			}
			e.noLeak(t)
			if _, err := e.tun.Open(ctx, "again", next); err != nil {
				t.Fatalf("killed after %d, %v: %v", at, next, err)
			}
			if s := e.check(t); !s.Complete() {
				t.Fatalf("killed after %d, %v: %+v", at, next, s)
			}
			e.clean(t)
		}
	}
}
