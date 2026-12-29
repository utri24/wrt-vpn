// Package controller is the wrt-priority v2 owner loop (plan sections 2.1 to
// 2.3, task A8). Exactly one goroutine (Loop.Run) owns the planner view, the
// balancer selections and the ctl machine; workers run probes, RPCs and the one
// sync job that reads and writes the Xray balancers (internal/controller/commit),
// and post results back. The owner never calls an Xray balancer RPC itself.
package controller

import (
	"context"
	"math/rand"
	"net/netip"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// Prober runs one probe of a path. ctx carries the overall deadline.
type Prober interface {
	TCP(ctx context.Context, path string) probe.Result
	UDP(ctx context.Context, path string, port int) probe.Result
}

// XrayReader is the read side of the Xray API (safe on any goroutine).
type XrayReader interface {
	BalancerInfo(ctx context.Context, balancer string) (xrayapi.BalancerInfo, error)
	TestRoute(ctx context.Context, inbound, user string) (outbound string, err error)
	SysStats(ctx context.Context) (xrayapi.SysStats, error)
	QueryStats(ctx context.Context, pattern string) ([]xrayapi.Stat, error)
	ListOutbounds(ctx context.Context) ([]string, error)
}

// XrayWriter is the write side. Shadow mode is constructed with a nil
// XrayWriter: isolation is enforced by type, not by flags. Only the sync job
// (commit.Run) calls it, on a worker, one sync at a time.
type XrayWriter interface {
	Override(ctx context.Context, balancer, tag string) error
}

// Tailscale is the tailscaled view. Status feeds the gate cache that the
// reconcile tick refreshes; the failover path never issues this RPC.
type Tailscale interface {
	Status(ctx context.Context) (tsapi.Status, error)
	DiscoPing(ctx context.Context, ip string) error
	ControlHealth(ctx context.Context) (tsapi.ControlHealth, error)
	// ControlHealthNow is one fresh status call judged on its own, not the
	// cached watcher verdict. The owner calls it (2 s timeout) just before an
	// escalation restart.
	ControlHealthNow(ctx context.Context) (tsapi.ControlHealth, error)
}

// HostState backs failed RPCs with process and interface facts (gate 1) and
// gives the Xray generation without an RPC.
type HostState interface {
	ProcAlive(comm string) (bool, error)
	IfaceUp(name string) (bool, error)
	XrayGen() (string, error)
	EstablishedTo(addr netip.AddrPort) (int, error)
	BootID() (string, error)
}

// UtriStatus is the utri-socks session snapshot.
type UtriStatus struct {
	PID       int
	State     string // stopped | starting | ready | draining | stopping
	Leases    int
	OpenFlows int
	// LastEndPlanned: the previous session ended through the manager's own
	// stop (idle timer), not by dying or an outside kill.
	LastEndPlanned bool
}

// UtriManager is the owner's view of the utri-socks session (real impl: G3).
type UtriManager interface {
	// Acquire starts the session if needed; the channel yields nil when it is
	// ready, or the reason it is not. A nil channel means ready now.
	Acquire(c planner.Consumer, id string) <-chan error
	Release(c planner.Consumer, id string)
	Status() UtriStatus
}

// UtriReconciler is implemented by a UtriManager that rebuilds its selection
// leases from the acknowledged tcp and ctl selections (called once by the
// owner after the first complete override read).
type UtriReconciler interface {
	Reconcile(selectedTCP, selectedCtl string)
}

// ServiceRestarter restarts an init service (real impl: hoststate.InitScripts).
// Only the owner goroutine calls it, never in shadow.
type ServiceRestarter interface {
	Restart(ctx context.Context, service string) error
}

// CtlService is the init service whose restart moves the coordination
// connection onto a new priority-ctl override (G4: an override alone never
// moves an established or retrying connection).
const CtlService = "xray-ts"

// RouteSource is the independent kernel route check for ts-exit (internal/
// egress.RouteChecker). It only executes read-only `ip` commands, so shadow
// uses it too.
type RouteSource interface {
	Check(ctx context.Context) egress.RouteVerdict
}

// TSExitTag is the path whose kernel fwmark route is checked every reconcile.
const TSExitTag = "ts-exit"

// Mode selects shadow operation.
type Mode struct{ Shadow bool }

// SpeedFetcher runs one throughput download as the path's probe user.
type SpeedFetcher interface {
	Speed(ctx context.Context, path string) probe.SpeedResult
}

// UplinkState says whether the wired uplink is known to be up.
type UplinkState interface {
	Up(ctx context.Context, iface string) bool
}

// Deps are the loop's collaborators. Everything but XrayW (nil in shadow),
// Pub, Ring, Log, Utri, ProbeDial and the ctl hooks is required.
type Deps struct {
	Clock  clock.Clock
	Prober Prober
	XrayR  XrayReader
	XrayW  XrayWriter
	TS     Tailscale
	Host   HostState
	// WANCheck is the direct-WAN liveness check (a request to url straight out
	// of the WAN device, bypassing Xray). It runs only at a fail-open decision;
	// a failure means the router's own uplink is down, never a path failure.
	// Nil disables the guard. Read-only: shadow runs it too.
	WANCheck func(ctx context.Context, url string) error
	// WGR reads and WGW writes the tunnel of the wg path; they are used only
	// with a wg section. WGW is ignored (forced nil) in shadow mode. Without
	// WGR the path stays rejected.
	WGR wgtun.Reader
	WGW wgtun.Writer
	// WGWAN is the WAN check before a tunnel is opened: not bound to a device,
	// so it goes where the tunnel's own packets go. Nil: not checked.
	WGWAN func(ctx context.Context, url string) error
	// Speed and Uplink serve the throughput check; it runs only with a speed
	// section and both set. Read-only: shadow uses them too.
	Speed  SpeedFetcher
	Uplink UplinkState
	// Route, when set, checks the ts-exit kernel route (nil: not checked).
	Route RouteSource
	Pub   *state.Publisher
	Ring  *state.Ring
	Log   state.LineWriter
	// Rand feeds planner jitter only; the instance id comes from Ring.
	Rand *rand.Rand

	// Utri is ignored in shadow mode (a passive observer is used).
	Utri UtriManager
	// ProbeDial connects to the probe inbound for the liveness check; nil
	// uses a real TCP dial.
	ProbeDial func(ctx context.Context, addr string) error
	// CtlLastGood is the persisted ctl last-good record at start.
	CtlLastGood planner.LastGood
	// Restarter restarts xray-ts after each acknowledged ctl override; nil
	// disables the restart (tests, hosts without the service).
	Restarter ServiceRestarter
	// WANSig returns a fingerprint of the WAN device addresses and the
	// main-table default route; a change restarts xray-ts (rate limited). It
	// must be cheap (it runs every reconcile) and return "" when unreadable
	// (ignored). Nil disables the signal. Read-only: shadow samples it too.
	WANSig func() string
	// Mem observes host memory (read-only, also in shadow); nil disables it.
	Mem MemSource
	// PersistLastGood stores a new last-good record; it is called off the
	// owner goroutine and never in shadow.
	PersistLastGood func(planner.LastGood)
}

// Timing constants.
const (
	ReconcileEvery  = 5 * time.Second
	HeartbeatEvery  = 30 * time.Second
	TSRPCTimeout    = 2 * time.Second
	OverrideTimeout = 3 * time.Second
	RestartTimeout  = 10 * time.Second
	ProxyLiveness   = 500 * time.Millisecond
	WANCheckTimeout = 8 * time.Second // egress.AliveBudget (7 s) plus scheduling
	StatsEvery      = 30 * time.Second
	// ProbeInboundTag is the Xray inbound used by the self-check TestRoute.
	ProbeInboundTag = "probe-in"
)

// ReasonManual marks operator probes: they feed the ledger but never touch
// the planner's cadence bookkeeping.
const ReasonManual planner.ProbeReason = "manual"

// Request ops.
const (
	OpStatus          = "status"
	OpOnce            = "once"
	OpProbe           = "probe"
	OpEndpointChanged = "endpoint-changed"
	OpSelfcheck       = "selfcheck"
	OpWGReopen        = "wg-reopen"
)

// Request is one operator or hook request, answered by the owner.
type Request struct {
	Op    string
	Args  map[string]string
	reply chan Response
}

// Response answers a Request.
type Response struct {
	OK   bool
	Err  string
	Data any
}
