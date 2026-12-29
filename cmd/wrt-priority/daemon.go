package main

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"path/filepath"
	rtdebug "runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/ctlsock"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/hoststate"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/sysmem"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

const (
	defaultXrayConfig = "/etc/xray/config.json"
	rpcTimeout        = 10 * time.Second
)

// applyShadow redirects every externally visible path of a shadow daemon.
// The syslog tag is chosen by the controller from Mode.Shadow
// (state.SyslogTagShadow == shadowSyslogTag).
func applyShadow(cfg *config.Config) {
	cfg.StateDir = shadowStateDir
	cfg.Socket = shadowSocket
}

// setMemLimit applies the default soft memory limit unless GOMEMLIMIT is set.
func setMemLimit() {
	if os.Getenv("GOMEMLIMIT") == "" {
		rtdebug.SetMemoryLimit(defaultMemLimit)
	}
}

func seedRand() int64 {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		return time.Now().UnixNano()
	}
	return int64(binary.LittleEndian.Uint64(b[:]) >> 1)
}

// newRands returns two independently seeded sources: math/rand.Rand is not
// goroutine-safe, so the owner loop (probe jitter) and the daily-probe
// goroutine must never share one (PA-F11).
func newRands() (owner, daily *rand.Rand) {
	return rand.New(rand.NewSource(seedRand())), rand.New(rand.NewSource(seedRand()))
}

func runDaemon(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "config file")
	shadow := fs.Bool("shadow", false, "shadow mode: no Xray writes, separate state dir, socket and syslog tag")
	startProf := cpuProfileFlag(fs)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "wrt-priority run: unexpected arguments")
		return exitUsage
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wrt-priority run:", err)
		return exitFailure
	}
	if *shadow {
		applyShadow(cfg)
	}
	setMemLimit()
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "wrt-priority run:", err)
		return exitFailure
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	defer startProf()()
	if err := serve(ctx, cfg, *shadow, hup()); err != nil {
		fmt.Fprintln(os.Stderr, "wrt-priority run:", err)
		return exitFailure
	}
	return 0
}

func hup() <-chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch
}

const defaultLastGoodFlash = "/etc/wrt-priority/ctl.lastgood"

const v1UtriGlob = "/etc/rc.d/S*utri-socks"

// memSource is the memory observer; its kernel-log cursor lives in the state
// dir (the shadow dir in shadow mode), so restarts do not re-report kills.
func memSource(stateDir string) controller.MemSource {
	return sysmem.NewObserver(stateDir, os.Getpid())
}

// buildDeps wires the real dependencies. The ring carries the one instance
// id. Shadow gets a nil XrayWriter and no utri manager (the controller uses
// its passive observer); only active mode returns a SessionUtri.
func buildDeps(cfg *config.Config, shadow bool, clk clock.Clock, rnd *rand.Rand, instance string) (controller.Deps, *controller.SessionUtri, error) {
	ring := state.NewRing(clk, instance, cfg.RingSize)
	host := hoststate.New(env("WRT_XRAY_CONFIG", defaultXrayConfig))
	xc := controller.XrayAdapter{C: xrayapi.New(cfg.XrayAPI, rpcTimeout)}
	wanDev := env("WRT_WAN_DEV", "wan")
	wan := egress.NewWAN(probe.ExecRunner{}, clk, wanDev)
	deps := controller.Deps{
		// Read-only: shadow samples the fingerprint too but never restarts.
		WANSig:   func() string { return wanSignature(wanDev) },
		Clock:    clk,
		WANCheck: wan.Alive,
		Prober:   controller.ProbeAdapter{P: probe.NewProber(), Cfg: cfg, WAN: wan},
		XrayR:    xc,
		TS:       controller.TSAdapter{C: tsapi.New(cfg.TailscaleSocket, rpcTimeout)},
		Host:     host,
		Pub:      state.NewPublisher(cfg.StateDir, ring, nil),
		Ring:     ring,
		Log:      state.NewSyslogWriter(),
		Rand:     rnd,
		Route:    egress.RouteChecker{Run: probe.ExecRunner{}},
		Mem:      memSource(cfg.StateDir),
	}
	if cfg.Speed != nil {
		deps.Speed = controller.ProbeAdapter{P: probe.NewProber(), Cfg: cfg}
		deps.Uplink = egress.Uplink{Run: probe.ExecRunner{}}
	}
	wgo := wgtun.Options{Run: probe.ExecRunner{}, Clock: clk}
	if cfg.WG != nil {
		wgo.Config = *cfg.WG
		deps.WGWAN = egress.NewWAN(probe.ExecRunner{}, clk, "").Alive
		if shadow {
			deps.WGR = wgtun.NewObserver(wgo)
		}
	}
	if shadow {
		return deps, nil, nil // XrayW, WGW and Utri stay nil: isolation by type
	}
	if cfg.WG != nil {
		t := wgtun.NewTunnel(wgo, wgtun.UDPOpener{})
		deps.WGR, deps.WGW = t, t
	}
	deps.XrayW = xc
	deps.Restarter = hoststate.InitScripts{Dir: "/etc/init.d"}
	lg := &controller.LastGoodStore{Tmp: filepath.Join(cfg.StateDir, "ctl.lastgood"), Flash: env("WRT_CTL_LASTGOOD", defaultLastGoodFlash)}
	deps.CtlLastGood = lg.Load()
	deps.PersistLastGood = lg.Persist
	u, err := controller.NewSessionUtri(cfg.Utri, clk, host, false, cfg.StateDir, v1UtriGlob)
	if err != nil {
		return deps, nil, err
	}
	deps.Utri = u
	return deps, u, nil
}

// serve wires the real dependencies and blocks until ctx ends.
func serve(ctx context.Context, cfg *config.Config, shadow bool, hups <-chan os.Signal) error {
	clk := clock.Real()
	rnd, dailyRnd := newRands()
	deps, utri, err := buildDeps(cfg, shadow, clk, rnd, controller.RandHex())
	if err != nil {
		return err
	}
	pub, ring := deps.Pub, deps.Ring
	if utri != nil {
		if err := utri.M.Start(); err != nil { // adopt-or-kill; refuses while v1 is enabled
			return err
		}
		defer utri.M.Close() // leaves ssh running; init stop kills it
	}
	loop := controller.New(deps, cfg, controller.Mode{Shadow: shadow})

	srv := ctlsock.New(cfg.Socket, loop, ring)
	l, err := srv.Listen()
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run(func() { pub.Run(cctx) })
	run(func() { _ = srv.Serve(cctx, l) })
	if utri != nil {
		run(func() {
			utri.M.RunDaily(cctx, dailyRnd, func(ctx context.Context) error { return dailyProbe(ctx, loop) })
		})
	}
	run(func() {
		for {
			select {
			case <-cctx.Done():
				return
			case <-hups:
				select {
				case <-loop.Submit(controller.Request{Op: controller.OpEndpointChanged}):
				case <-time.After(ctlsock.DefaultTimeout):
				case <-cctx.Done():
				}
			}
		}
	})
	err = loop.Run(cctx)
	cancel()
	wg.Wait()
	return err
}

// dailyProbe submits one utri-ssh probe through the owner, so the result
// lands in the ledger like any other. It succeeds only on ClassOK; any other
// class is an error so RunDaily retries.
func dailyProbe(ctx context.Context, loop *controller.Loop) error {
	return dailyProbeVia(ctx, loop.Submit)
}

func dailyProbeVia(ctx context.Context, submit func(controller.Request) <-chan controller.Response) error {
	select {
	case r := <-submit(controller.Request{Op: controller.OpProbe, Args: map[string]string{"net": "tcp", "path": utrisocks.PathTag}}):
		if !r.OK {
			return errors.New(r.Err)
		}
		switch o := r.Data.(type) {
		case health.Observation:
			if o.Class != health.ClassOK {
				return fmt.Errorf("utri daily probe: class %s: %s", o.Class, o.Reason)
			}
		case *health.Observation:
			if o == nil || o.Class != health.ClassOK {
				return errors.New("utri daily probe: not ok")
			}
		default:
			return errors.New("utri daily probe: no observation")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
