package sim

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// ---- world knobs -----------------------------------------------------------

func (w *World) with(f func()) { w.mu.Lock(); f(); w.mu.Unlock() }

// Blackhole makes the transport of the paths fail (TCP and UDP). Probes then
// time out beyond Xray and the control request fails through the same path.
func (w *World) Blackhole(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			w.paths[t].TCPUp, w.paths[t].UDPUp = false, false
		}
	})
}

// Silent makes the paths drop everything silently (TCP and UDP): the local
// Xray still answers the probe's CONNECT, nothing comes back, and the probe
// runs into the shared budget (the real TSPU behaviour, unlike Blackhole's
// definite transport errors).
func (w *World) Silent(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			w.paths[t].TCPUp, w.paths[t].UDPUp, w.paths[t].Silent = false, false, true
		}
	})
}

// Stall makes the paths accept requests and then hang: probes through them are
// SIGKILLed at the budget without any output (unknown, budget-exhausted).
func (w *World) Stall(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			w.paths[t].TCPUp, w.paths[t].UDPUp, w.paths[t].Stall = false, false, true
		}
	})
}

// LeakFlap makes the probes of a path alternate between an egress leak and a
// target timeout whose control works over the leak (a broken kernel route).
func (w *World) LeakFlap(tag string, on bool) { w.with(func() { w.paths[tag].LeakFlap = on }) }

// RouteMissing sets the verdict of the ts-exit kernel route check.
func (w *World) RouteMissing(on bool) { w.with(func() { w.routeMissing = on }) }

// WANDown makes the direct-WAN liveness check fail (the router's own uplink
// is dead). Paths should be made silent separately.
func (w *World) WANDown(on bool) { w.with(func() { w.wanDown = on }) }

// WANChecks counts the direct-WAN checks run.
func (w *World) WANChecks() int { w.mu.Lock(); defer w.mu.Unlock(); return w.wanChecks }

func (w *World) wanCheck(ctx context.Context, _ string) error {
	w.begin()
	defer w.end()
	w.mu.Lock()
	w.wanChecks++
	down := w.wanDown
	w.mu.Unlock()
	w.sleep(ctx, 500*time.Millisecond, false)
	if down {
		return errors.New("wan: no response")
	}
	return nil
}

// UtriHostKeyFail makes ssh exit 255 at once with "Host key verification
// failed" (a rebuilt or intercepted relay).
func (w *World) UtriHostKeyFail(on bool) { w.Launch.setHostKey(on) }

// BlackholeTCP and BlackholeUDP break one protocol only.
func (w *World) BlackholeTCP(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			w.paths[t].TCPUp = false
		}
	})
}

// BlackholeUDP breaks the UDP transport only (probes time out).
func (w *World) BlackholeUDP(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			w.paths[t].UDPUp = false
		}
	})
}

// Heal restores transport, targets, egress and latency of the paths.
func (w *World) Heal(tags ...string) {
	w.with(func() {
		for _, t := range tags {
			*w.paths[t] = PathSim{TCPUp: true, UDPUp: true, TargetOK: true, CoordUp: w.paths[t].CoordUp}
		}
	})
}

// TargetFail makes the targets unreachable through one path while its
// transport works (the control destination still answers).
func (w *World) TargetFail(tag string, down bool) {
	w.with(func() { w.paths[tag].TargetOK = !down })
}

// TargetsDown makes every target unreachable on every path (a destination
// outage); the transports stay healthy.
func (w *World) TargetsDown(down bool) { w.with(func() { w.targetsDown = down }) }

// ControlDown makes the control destination unreachable from every path.
func (w *World) ControlDown(down bool) { w.with(func() { w.controlDown = down }) }

// Leak makes a path's egress identity show the WAN (a routing leak).
func (w *World) Leak(tag string, on bool) { w.with(func() { w.paths[tag].Leak = on }) }

// Slow sets the duration of a passing probe on a path.
func (w *World) Slow(tag string, d time.Duration) { w.with(func() { w.paths[tag].Latency = d }) }

// CoordDown makes tailscaled coordination fail through a path.
func (w *World) CoordDown(tag string, down bool) { w.with(func() { w.paths[tag].CoordUp = !down }) }

// DirectCoordOK sets whether coordination works over the plain WAN.
func (w *World) DirectCoordOK(ok bool) { w.with(func() { w.directCoordOK = ok }) }

// DNSDown makes the router's resolver fail: probes of local_dns paths fail
// like a dead path, and the probe's resolution check fails too.
func (w *World) DNSDown(down bool) { w.with(func() { w.dnsDown = down }) }

// resolve is the probe's Resolve hook.
func (w *World) resolve(context.Context, string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dnsDown {
		return errors.New("lookup: server misbehaving")
	}
	return nil
}

// ProbeConnectDead makes the probe listener accept connections and never
// answer the CONNECT: no inbound evidence, no HTTP response.
func (w *World) ProbeConnectDead(dead bool) { w.with(func() { w.probeConnectDead = dead }) }

// ProbeInboundDown makes the local probe inbound refuse connections.

func (w *World) ProbeInboundDown(down bool) { w.with(func() { w.probeInboundDown = down }) }

// StopTailscaled stops the daemon: the socket errors, the process is gone,
// Tailnet data and coordination fail.
func (w *World) StopTailscaled() {
	w.with(func() { w.ts.running = false })
	w.Host.SetProc("tailscaled", false)
}

// StartTailscaled starts the daemon again.
func (w *World) StartTailscaled() {
	w.with(func() { w.ts.running = true })
	w.Host.SetProc("tailscaled", true)
}

// PeerPresent sets whether the hub peer is in the netmap.
func (w *World) PeerPresent(on bool) { w.with(func() { w.ts.peerPresent = on }) }

// PeerRelayed sets whether the peer is relayed through DERP.
func (w *World) PeerRelayed(on bool) { w.with(func() { w.ts.relay = on }) }

// IdlePeer makes the peer idle: zero LastHandshake. With needDisco the data
// test fails (10 s later) until a disco ping reached tailscaled.
func (w *World) IdlePeer(on, needDisco bool) {
	w.with(func() {
		w.ts.idle, w.ts.idleNeedsDisc = on, needDisco
		if on {
			w.ts.discovered, w.ts.idleSince = false, w.Clk.Now()
		}
	})
}

// LocalAPIDown makes the LocalAPI socket error while tailscaled keeps running.
func (w *World) LocalAPIDown(down bool) { w.with(func() { w.ts.localAPIDown = down }) }

// SetFlows sets the number of open flows to the utri SOCKS listener.
func (w *World) SetFlows(n int) {
	a, _ := netip.ParseAddrPort(w.Cfg.Utri.SocksAddr)
	w.Host.SetEstablished(a, n)
}

// SSHMissing makes starting ssh fail (no binary).
func (w *World) SSHMissing(on bool) { w.Launch.setMissing(on) }

// UtriHostDown makes ssh start but never reach Utri (never ready).
func (w *World) UtriHostDown(on bool) { w.with(func() { w.utriHostDown = on }) }

// SetLat replaces the latencies.
func (w *World) SetLat(f func(*Latencies)) { w.with(func() { f(&w.lat) }) }

// RestartXray restarts the fake Xray: a new generation, empty overrides and an
// API that errors for downFor.
func (w *World) RestartXray(downFor time.Duration) {
	w.mu.Lock()
	w.xr.gen++
	w.xr.pid++
	w.xr.override = map[string]string{}
	w.xr.downUntil = w.Clk.Now().Add(downFor)
	g := w.xr.genString()
	w.mu.Unlock()
	w.Host.SetXrayGen(g, nil)
}

// ---- path model ------------------------------------------------------------

// pathUp reports whether the data plane of tag works now.
func (w *World) pathUp(tag string, udp bool) bool {
	utriReady := false
	if w.isUtri(tag) && w.Mgr != nil {
		utriReady = w.Mgr.Status().State == utrisocks.StateReady
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ps, ok := w.paths[tag]
	if !ok {
		return false
	}
	if (!udp && !ps.TCPUp) || (udp && !ps.UDPUp) {
		return false
	}
	if w.Cfg.IsTailnet(tag) {
		if !w.ts.running || !w.ts.peerPresent {
			return false
		}
		// A just-idled peer still has its WireGuard state for a few seconds
		// (the cached gate may not have seen the change yet).
		if w.ts.idle && w.ts.idleNeedsDisc && !w.ts.discovered && w.Clk.Now().Sub(w.ts.idleSince) >= 10*time.Second {
			return false
		}
	}
	if w.isUtri(tag) && !utriReady {
		return false
	}
	return true
}

func (w *World) mark(key string, d int) {
	w.mu.Lock()
	w.inflight[key] += d
	w.mu.Unlock()
}

func (w *World) record(r ProbeRec) {
	w.mu.Lock()
	w.probes = append(w.probes, r)
	w.mu.Unlock()
}

// UDP implements controller.Prober: the CH TXT query through a path's port.
func (w *World) UDP(ctx context.Context, path string, _ int) probe.Result {
	w.begin()
	defer w.end()
	w.mark("udp/"+path, 1)
	defer w.mark("udp/"+path, -1)
	start := w.Clk.Now()
	w.mu.Lock()
	lat := w.lat
	w.mu.Unlock()
	dur := lat.UDPOK
	if !w.pathUp(path, true) {
		dur = probe.DefaultUDPBudget
	}
	w.sleep(ctx, dur, false)
	res := probe.Result{Class: health.ClassOK, Reason: "ok", Egress: netip.MustParseAddr("198.51.100.20"), Dur: w.Clk.Now().Sub(start)}
	if !w.pathUp(path, true) {
		res = probe.Result{Class: health.ClassUnknown, Reason: planner.UDPTimeoutReason, Dur: w.Clk.Now().Sub(start)}
	}
	w.record(ProbeRec{Net: "udp", Path: path, Start: start, End: w.Clk.Now(), Class: res.Class, Reason: res.Reason})
	return res
}

func (w *World) probeDial(ctx context.Context, _ string) error {
	w.begin()
	defer w.end()
	w.mu.Lock()
	down := w.probeInboundDown
	w.mu.Unlock()
	if down {
		return errors.New("connect: connection refused")
	}
	return nil
}

// ---- xray ------------------------------------------------------------------

type xraySim struct {
	override      map[string]string
	hist          []OvRec
	overrideCalls int
	downUntil     time.Time
	gen, pid      int
}

func (x *xraySim) genString() string { return fmt.Sprintf("%d:%d", x.pid, 90000+x.gen*137) }

var errXrayDown = errors.New("xray api: connection refused")

func (w *World) xrayDown() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Clk.Now().Before(w.xr.downUntil)
}

func (w *World) apiCall(ctx context.Context, owner bool) error {
	w.mu.Lock()
	lat := w.lat.API
	w.mu.Unlock()
	w.sleep(ctx, lat, owner)
	if w.xrayDown() {
		return errXrayDown
	}
	return nil
}

type xrayReader struct{ w *World }

func (x xrayReader) BalancerInfo(ctx context.Context, b string) (xrayapi.BalancerInfo, error) {
	w := x.w
	w.begin()
	defer w.end()
	if err := w.apiCall(ctx, false); err != nil {
		return xrayapi.BalancerInfo{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	principle := w.Cfg.Paths[0].Tag
	switch b {
	case w.Cfg.UDPBalancer:
		principle = w.Cfg.UDPChain()[0]
	case w.Cfg.CtlBalancer:
		principle = w.Cfg.CtlRotation[0]
	}
	return xrayapi.BalancerInfo{Override: w.xr.override[b], Principle: []string{principle}}, nil
}

func (x xrayReader) TestRoute(ctx context.Context, _, user string) (string, error) {
	w := x.w
	w.begin()
	defer w.end()
	if err := w.apiCall(ctx, false); err != nil {
		return "", err
	}
	return strings.TrimPrefix(user, w.Cfg.ProbeInbound.UserPrefix), nil
}

func (x xrayReader) SysStats(context.Context) (xrayapi.SysStats, error) {
	return xrayapi.SysStats{}, nil
}

func (x xrayReader) QueryStats(ctx context.Context, _ string) ([]xrayapi.Stat, error) {
	w := x.w
	w.begin()
	defer w.end()
	if err := w.apiCall(ctx, false); err != nil {
		return nil, err
	}
	return []xrayapi.Stat{{Name: "outbound>>>ts-nano>>>traffic>>>uplink", Value: 7}}, nil
}

func (x xrayReader) ListOutbounds(ctx context.Context) ([]string, error) {
	w := x.w
	w.begin()
	defer w.end()
	if err := w.apiCall(ctx, false); err != nil {
		return nil, err
	}
	out := []string{Direct}
	for _, p := range w.Cfg.Paths {
		out = append(out, p.Tag)
	}
	return out, nil
}

type xrayWriter struct{ w *World }

// Override runs inside the controller's sync job (a worker), like the reads.
func (x xrayWriter) Override(ctx context.Context, bal, tag string) error {
	w := x.w
	w.begin()
	defer w.end()
	w.mu.Lock()
	w.xr.overrideCalls++
	w.mu.Unlock()
	if err := w.apiCall(ctx, false); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.xr.override[bal] = tag
	w.xr.hist = append(w.xr.hist, OvRec{At: w.Clk.Now(), Bal: bal, Tag: tag})
	return nil
}

// ---- tailscaled ------------------------------------------------------------

type tsFake struct{ w *World }

var errTSTimeout = errors.New("tailscaled: request timed out")

// rpc models one LocalAPI call of the given fake latency and its 2 s timeout.
func (w *World) tsRPC(ctx context.Context, lat time.Duration) error {
	if lat > controller.TSRPCTimeout {
		w.sleep(ctx, controller.TSRPCTimeout, false)
		return errTSTimeout
	}
	w.sleep(ctx, lat, false)
	return nil
}

func (w *World) tsErrLocked() error {
	switch {
	case w.ts.localAPIDown:
		return errors.New("dial unix tailscaled.sock: no such file or directory")
	case !w.ts.running:
		return errors.New("dial unix tailscaled.sock: connection refused")
	}
	return nil
}

func (t tsFake) Status(ctx context.Context) (tsapi.Status, error) {
	w := t.w
	w.begin()
	defer w.end()
	w.mu.Lock()
	lat := w.lat.TSStatus
	w.mu.Unlock()
	if err := w.tsRPC(ctx, lat); err != nil {
		return tsapi.Status{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.tsErrLocked(); err != nil {
		return tsapi.Status{}, err
	}
	p := &tsapi.PeerStatus{
		TailscaleIPs: []string{w.Cfg.TailnetPeer}, HostName: "hub", Online: true,
		InNetworkMap: w.ts.peerPresent, CurAddr: "192.0.2.9:41641",
	}
	if w.ts.relay {
		p.CurAddr, p.Relay = "", "fra"
	}
	if !w.ts.idle {
		p.LastHandshake = w.Clk.Now().Add(-5 * time.Second)
	}
	st := tsapi.Status{BackendState: "Running", Peers: map[string]*tsapi.PeerStatus{}}
	if w.ts.peerPresent {
		st.Peers["nodekey"] = p
	}
	return st, nil
}

func (t tsFake) DiscoPing(ctx context.Context, _ string) error {
	w := t.w
	w.begin()
	defer w.end()
	w.mu.Lock()
	lat := w.lat.Disco
	w.mu.Unlock()
	if err := w.tsRPC(ctx, lat); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.tsErrLocked(); err != nil {
		return err
	}
	w.ts.discos = append(w.ts.discos, w.Clk.Now())
	if w.ts.peerPresent {
		w.ts.discovered = true
	}
	return nil
}

// ControlHealth reports the coordination connection: it drops (fast signal)
// 10 s after the route through the current priority-ctl outbound broke and
// returns 3 s after a working route exists.
func (t tsFake) ControlHealth(ctx context.Context) (tsapi.ControlHealth, error) {
	w := t.w
	w.begin()
	defer w.end()
	w.mu.Lock()
	lat := w.lat.TSStatus
	w.mu.Unlock()
	if err := w.tsRPC(ctx, lat); err != nil {
		return tsapi.ControlHealth{}, err
	}
	w.mu.Lock()
	tag := w.effectiveLocked(BalCtl)
	if w.stickyCtl {
		if w.selfDial > 0 && w.ctlConnTag != tag {
			now := w.Clk.Now()
			if w.staleSince.IsZero() {
				w.staleSince = now
			}
			if now.Sub(w.staleSince) >= w.selfDial {
				w.ctlConnTag = tag // tailscaled re-dialled its dead long-poll
			}
		} else {
			w.staleSince = time.Time{}
		}
		tag = w.ctlConnTag
	}
	w.mu.Unlock()
	utriReady := w.Mgr != nil && w.Mgr.Status().State == utrisocks.StateReady
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.tsErrLocked(); err != nil {
		return tsapi.ControlHealth{}, err
	}
	now := w.Clk.Now()
	var cond bool
	switch tag {
	case Direct:
		cond = w.directCoordOK
	default:
		cond = w.paths[tag] != nil && w.paths[tag].CoordUp
		if w.isUtri(tag) {
			cond = cond && utriReady
		}
	}
	if cond != w.ts.cond {
		w.ts.cond, w.ts.condSince = cond, now
	}
	if cond && now.Sub(w.ts.condSince) >= 3*time.Second {
		w.ts.reported = true
	}
	if !cond && now.Sub(w.ts.condSince) >= 10*time.Second {
		w.ts.reported = false
	}
	return tsapi.ControlHealth{Connected: w.ts.reported, Source: "sim", Detail: "sim"}, nil
}

// ControlHealthNow is the same simulated reading (it is never cached).
func (t tsFake) ControlHealthNow(ctx context.Context) (tsapi.ControlHealth, error) {
	return t.ControlHealth(ctx)
}

// ---- utri launcher ---------------------------------------------------------

// StartRec is one ssh start.
type StartRec struct {
	At  time.Time
	PID int
}

// SigRec is one signal to a process group.
type SigRec struct {
	At  time.Time
	PID int
	Sig syscall.Signal
}

// Launcher is the fake ssh launcher behind the real utrisocks.Manager.
type Launcher struct {
	w       *World
	mu      sync.Mutex
	next    int
	missing bool
	hostKey bool
	alive   map[int]chan struct{}
	starts  []StartRec
	sigs    []SigRec
}

func newLauncher(w *World) *Launcher {
	return &Launcher{w: w, next: 200, alive: map[int]chan struct{}{}}
}

func (l *Launcher) setMissing(on bool) { l.mu.Lock(); l.missing = on; l.mu.Unlock() }

func (l *Launcher) setHostKey(on bool) { l.mu.Lock(); l.hostKey = on; l.mu.Unlock() }

// hostKeyStderr is the ssh message of a failed strict host-key check.
const hostKeyStderr = "No ED25519 host key is known for [203.0.113.10]:8080 and you have requested strict checking.\r\nHost key verification failed."

// Start implements utrisocks.Launcher.
func (l *Launcher) Start(string, []string) (utrisocks.Handle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.missing {
		return utrisocks.Handle{}, errors.New("fork/exec /usr/bin/ssh: no such file or directory")
	}
	l.next++
	ch := make(chan struct{})
	now := l.w.Clk.Now()
	if l.hostKey {
		// ssh dies at once with status 255 and the host-key message.
		close(ch)
		l.starts = append(l.starts, StartRec{now, l.next})
		l.w.mu.Lock()
		l.w.activity++
		l.w.mu.Unlock()
		return utrisocks.Handle{PID: l.next, Done: ch, Exit: func() int { return 255 }, Stderr: func() string { return hostKeyStderr }}, nil
	}
	l.alive[l.next] = ch
	l.starts = append(l.starts, StartRec{now, l.next})
	l.w.mu.Lock()
	l.w.sshReadyAt = now.Add(l.w.lat.UtriStart)
	l.w.activity++
	l.w.mu.Unlock()
	return utrisocks.Handle{PID: l.next, Done: ch}, nil
}

// SignalGroup implements utrisocks.Launcher: the process exits on any signal.
func (l *Launcher) SignalGroup(pid int, sig syscall.Signal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sigs = append(l.sigs, SigRec{l.w.Clk.Now(), pid, sig})
	if ch, ok := l.alive[pid]; ok {
		close(ch)
		delete(l.alive, pid)
	}
	l.w.mu.Lock()
	l.w.activity++
	l.w.mu.Unlock()
	return nil
}

// Starts returns every ssh start.
func (l *Launcher) Starts() []StartRec {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]StartRec(nil), l.starts...)
}

// Signals returns every signal sent.
func (l *Launcher) Signals() []SigRec {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]SigRec(nil), l.sigs...)
}

// Alive reports the number of running fake ssh processes.
func (l *Launcher) Alive() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.alive)
}

// exited reports whether a process started by this launcher has exited.
// Unknown PIDs may belong to an adopted process and are not classified here.
func (l *Launcher) exited(pid int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.alive[pid]; ok {
		return false
	}
	for _, start := range l.starts {
		if start.PID == pid {
			return true
		}
	}
	return false
}

// readyCheck is the manager's listener and SOCKS5 greeting probe.
func (w *World) readyCheck(string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.activity++
	if w.utriHostDown || w.Clk.Now().Before(w.sshReadyAt) {
		return errors.New("socks: not ready")
	}
	return nil
}

// ---- syslog ----------------------------------------------------------------

type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) WriteLine(tag, msg string) error {
	l.mu.Lock()
	l.lines = append(l.lines, tag+": "+msg)
	l.mu.Unlock()
	return nil
}

// Lines returns the syslog lines written so far.
func (l *lineLog) Lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

func (w *World) isUtri(tag string) bool {
	for _, p := range w.Cfg.Paths {
		if p.Tag == tag {
			return strings.HasPrefix(p.Gate, config.GateUtriPrefix)
		}
	}
	return false
}

// killAll ends every fake ssh process (test cleanup: releases the manager's
// exit watchers).
func (l *Launcher) killAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for pid, ch := range l.alive {
		close(ch)
		delete(l.alive, pid)
	}
}

// routeSim is the fake ts-exit kernel route check.
type routeSim struct{ w *World }

// Check implements controller.RouteSource.
func (r routeSim) Check(context.Context) egress.RouteVerdict {
	r.w.begin()
	defer r.w.end()
	r.w.mu.Lock()
	missing := r.w.routeMissing
	r.w.mu.Unlock()
	if missing {
		return egress.RouteVerdict{Kind: egress.Missing, Reason: "fwmark rule missing"}
	}
	return egress.RouteVerdict{Kind: egress.OK}
}

// ---- xray-ts restarts ------------------------------------------------------

type restarterSim struct{ w *World }

// Restart models /etc/init.d/xray-ts restart: the coordination connection is
// re-established through the current priority-ctl override.
func (r restarterSim) Restart(_ context.Context, service string) error {
	w := r.w
	w.mu.Lock()
	defer w.mu.Unlock()
	w.restarts = append(w.restarts, w.Clk.Now())
	w.ctlConnTag = w.effectiveLocked(BalCtl)
	return nil
}

// SetWANSig sets the fake WAN address/route fingerprint ("" = unreadable).
func (w *World) SetWANSig(s string) { w.with(func() { w.wanSig = s }) }

func (w *World) wanSigFn() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.wanSig
}

// StickyCtl makes the coordination connection follow the override only at an
// xray-ts restart (the measured G4 behaviour).
func (w *World) StickyCtl() {
	w.with(func() { w.stickyCtl, w.ctlConnTag = true, w.effectiveLocked(BalCtl) })
}

// SelfDial makes a sticky coordination connection re-dial by itself, and so
// follow the current override, d after the override moved (tailscaled's
// dead long-poll timeout). Without it only an xray-ts restart moves it.
func (w *World) SelfDial(d time.Duration) { w.with(func() { w.selfDial = d }) }

// XrayTSRestarts lists the times xray-ts was restarted.
func (w *World) XrayTSRestarts() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.restarts...)
}
