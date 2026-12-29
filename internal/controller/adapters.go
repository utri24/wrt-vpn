package controller

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// ProbeAdapter builds probe specs from the config for *probe.Prober.
type ProbeAdapter struct {
	P     *probe.Prober
	Cfg   *config.Config
	WANIP netip.Addr // static fallback when WAN is nil or has no value
	// WAN, when set, is read through on every probe; the zero address means
	// "no WAN comparison" (probe.Classify).
	WAN WANSource
}

// WANSource is the cached direct-WAN egress IP (internal/egress.WAN).
type WANSource interface {
	// EnsureAsync starts a background refresh when due; it never blocks.
	EnsureAsync()
	IP() (netip.Addr, time.Time, bool)
}

func (a ProbeAdapter) wanIP(ctx context.Context) netip.Addr {
	if a.WAN == nil {
		return a.WANIP
	}
	// The refresh runs in its own goroutine so a slow fetch can never eat the
	// fail-open probe budget; the probe reads the cached value only.
	a.WAN.EnsureAsync()
	if ip, _, ok := a.WAN.IP(); ok {
		return ip
	}
	return netip.Addr{}
}

func (a ProbeAdapter) budget() time.Duration {
	return time.Duration(a.Cfg.Intervals.ProbeBudget) * time.Second
}

// spec builds the TCP probe spec: the only proxy address is the configured
// probe-in inbound (never a v1 port).
func (a ProbeAdapter) spec(ctx context.Context, path string) probe.TCPSpec {
	spec := probe.TCPSpec{
		ProxyAddr: a.Cfg.ProbeInbound.Addr,
		User:      a.Cfg.ProbeInbound.UserPrefix + path,
		Password:  a.Cfg.ProbeInbound.Password,
		Budget:    a.budget(), ControlURL: a.Cfg.ControlDest, WANIP: a.wanIP(ctx),
		LocalDNS: a.Cfg.LocalDNS(path),
	}
	for _, t := range a.Cfg.Targets {
		spec.Targets = append(spec.Targets, probe.Target{URL: t.URL, MaxEnd: t.MaxEnd, TraceHost: t.TraceHost})
	}
	return spec
}

// TCP implements Prober.
func (a ProbeAdapter) TCP(ctx context.Context, path string) probe.Result {
	return a.P.TCP(ctx, a.spec(ctx, path))
}

// Speed implements SpeedFetcher: the same inbound and probe user as a probe.
func (a ProbeAdapter) Speed(ctx context.Context, path string) probe.SpeedResult {
	return a.P.Speed(ctx, probe.SpeedSpec{
		ProxyAddr: a.Cfg.ProbeInbound.Addr,
		User:      a.Cfg.ProbeInbound.UserPrefix + path,
		Password:  a.Cfg.ProbeInbound.Password,
		URL:       a.Cfg.Speed.URL, Bytes: a.Cfg.Speed.Bytes,
	})
}

// UDP implements Prober.
func (a ProbeAdapter) UDP(ctx context.Context, _ string, port int) probe.Result {
	return a.P.UDP(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), a.budget())
}

// XrayAdapter adapts *xrayapi.Client to XrayReader and XrayWriter.
type XrayAdapter struct{ C *xrayapi.Client }

// BalancerInfo implements XrayReader.
func (a XrayAdapter) BalancerInfo(ctx context.Context, b string) (xrayapi.BalancerInfo, error) {
	return a.C.GetBalancerInfo(ctx, b)
}

// TestRoute implements XrayReader.
func (a XrayAdapter) TestRoute(ctx context.Context, inbound, user string) (string, error) {
	return a.C.TestRoute(ctx, xrayapi.RoutingContext{InboundTag: inbound, User: user, Network: 2})
}

// SysStats implements XrayReader.
func (a XrayAdapter) SysStats(ctx context.Context) (xrayapi.SysStats, error) {
	return a.C.GetSysStats(ctx)
}

// QueryStats implements XrayReader.
func (a XrayAdapter) QueryStats(ctx context.Context, p string) ([]xrayapi.Stat, error) {
	return a.C.QueryStats(ctx, p, false)
}

// ListOutbounds implements XrayReader.
func (a XrayAdapter) ListOutbounds(ctx context.Context) ([]string, error) {
	return a.C.ListOutbounds(ctx)
}

// Override implements XrayWriter.
func (a XrayAdapter) Override(ctx context.Context, balancer, tag string) error {
	return a.C.OverrideBalancerTarget(ctx, balancer, tag)
}

// TSAdapter adapts *tsapi.Client to Tailscale.
type TSAdapter struct{ C *tsapi.Client }

// Status implements Tailscale.
func (a TSAdapter) Status(ctx context.Context) (tsapi.Status, error) {
	st, err := a.C.Status(ctx)
	if err != nil {
		return tsapi.Status{}, err
	}
	return *st, nil
}

// DiscoPing implements Tailscale.
func (a TSAdapter) DiscoPing(ctx context.Context, ip string) error {
	_, err := a.C.Ping(ctx, ip, "disco")
	return err
}

// ControlHealth implements Tailscale. It reads the client's ControlWatcher
// cache (IPN bus plus a status poll), which never blocks the owner on
// tailscaled. The watcher starts lazily on the first call, so that call (and
// any before the first observation lands) returns tsapi.ErrNoVerdict. The
// watcher's goroutines live until the process ends or
// TSAdapter.C.Watcher().Close().
func (a TSAdapter) ControlHealth(ctx context.Context) (tsapi.ControlHealth, error) {
	return a.C.Watcher().ControlHealth(ctx)
}

// ControlHealthNow implements Tailscale: one fresh status call judged on its
// own (see tsapi.Client.ControlHealthNow).
func (a TSAdapter) ControlHealthNow(ctx context.Context) (tsapi.ControlHealth, error) {
	return a.C.ControlHealthNow(ctx)
}

// NoopUtri is a UtriManager that is always ready and holds no session.
type NoopUtri struct{}

// Acquire implements UtriManager.
func (NoopUtri) Acquire(planner.Consumer, string) <-chan error { return nil }

// Release implements UtriManager.
func (NoopUtri) Release(planner.Consumer, string) {}

// Status implements UtriManager.
func (NoopUtri) Status() UtriStatus { return UtriStatus{State: "ready"} }

// passiveUtri observes the v1 session in shadow mode: it never starts, stops
// or kills anything.
//
// Status is polled on every owner-loop pass and a ProcAlive scan reads
// /proc/<pid>/comm of every process, so the answer is cached briefly (the
// scan was ~60% of the shadow's CPU on MT7621).
type passiveUtri struct {
	host HostState
	clk  clock.Clock
	mu   sync.Mutex
	at   time.Time
	ok   bool
	have bool
}

// passiveStatusTTL bounds how stale passiveUtri.Status may be.
const passiveStatusTTL = 10 * time.Second

func (p *passiveUtri) Acquire(planner.Consumer, string) <-chan error {
	ch := make(chan error, 1)
	if ok, err := p.host.ProcAlive("ssh"); err != nil || !ok {
		ch <- errNoV1Session
	} else {
		ch <- nil
	}
	return ch
}

func (*passiveUtri) Release(planner.Consumer, string) {}

func (p *passiveUtri) Status() UtriStatus {
	now := p.clk.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.have || now.Sub(p.at) >= passiveStatusTTL || now.Before(p.at) {
		ok, err := p.host.ProcAlive("ssh")
		p.ok, p.at, p.have = err == nil && ok, now, true
	}
	if p.ok {
		return UtriStatus{State: "ready"}
	}
	return UtriStatus{State: "stopped"}
}
