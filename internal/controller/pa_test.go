package controller

import (
	"context"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/state"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// PA-F3: once TCP leaves fail-open, UDP must leave direct in the same pass
// (independent of UDP probe results); a refused UDP write is retried on the
// next reconcile, so UDP never stays direct longer than one reconcile.
func TestPA_F3_UDPLeavesDirectWithTCP(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	e.allPathsDown()
	e.untilDirectAttempt("priority-tcp", 4*time.Minute)
	e.advance(15 * time.Second)
	if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
		t.Fatalf("setup: tcp=%q udp=%q", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	// UDP probes keep failing; TCP recovers. The first UDP write is refused.
	for _, p := range []string{"proxy-welcome", "ts-nano", "utri-ssh"} {
		e.pr.set("udp:"+p, health.ClassPath)
	}
	e.pr.set("proxy-welcome", health.ClassOK)
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{"priority-udp:proxy-welcome": true}
	e.xr.mu.Unlock()
	var directSince time.Time
	for el := time.Duration(0); el < 15*time.Minute; el += time.Second {
		e.advance(time.Second)
		if len(e.xr.ovTags("priority-udp")) > 0 && e.xr.failTagsSet() {
			// first UDP write was refused: clear so the retry can succeed
			for _, tg := range e.xr.ovTags("priority-udp") {
				if tg == "proxy-welcome" {
					e.xr.mu.Lock()
					e.xr.failTags = nil
					e.xr.mu.Unlock()
				}
			}
		}
		tcp, udp := e.xr.get("priority-tcp"), e.xr.get("priority-udp")
		if tcp != "direct" && udp == "direct" {
			if directSince.IsZero() {
				directSince = e.clk.Now()
			}
			if e.clk.Now().Sub(directSince) > ReconcileEvery+time.Second {
				t.Fatalf("UDP direct for %v while TCP is %s", e.clk.Now().Sub(directSince), tcp)
			}
			if el > 14*time.Minute {
				t.Fatal("never left")
			}
		} else {
			directSince = time.Time{}
			if tcp != "direct" && udp != "direct" {
				return
			}
		}
	}
	t.Fatalf("tcp=%q udp=%q", e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
}

// PA-F5: the ctl "connected since" time is the worker's sample time, not the
// owner's handling time, so an observation taken before the override ack is
// never credited to the installed step.
func TestPA_F5_ConnectedSinceIsSampleTime(t *testing.T) {
	e := newLoop(t, opts{})
	e.l.start(context.Background())
	defer e.l.genStop()
	e.l.ctlHealth = ctlLost
	sample := t0.Add(-2 * time.Second)
	e.l.onTS(&tsRes{ctlKnown: true, ctlOK: true, sampledAt: sample}, t0.Add(5*time.Second))
	if !e.l.ctlSince.Equal(sample) {
		t.Fatalf("ctlSince=%v, want the sample time %v", e.l.ctlSince, sample)
	}
}

// PA-F4: control recovers while the utri ctl step waits for the session; the
// step is never written afterwards.
func TestPA_F4_RecoveryCancelsPendingUtriStep(t *testing.T) {
	gu := &gateUtri{gate: make(chan error, 1)}
	e, _ := ctlLostEnv(t, opts{pre: func(e *env) { e.l.utri = gu }})
	e.ts.setCtlDown(true)
	e.advanceLoose(75 * time.Second)
	before := len(e.xr.ovTags("priority-ctl"))
	e.ts.setCtlDown(false)
	e.advanceLoose(12 * time.Second)
	gu.open(nil)
	e.advanceLoose(5 * time.Second)
	e.settle()
	if tags := e.xr.ovTags("priority-ctl"); len(tags) != before {
		t.Fatalf("pending utri step written after recovery: %v", tags)
	}
}

type fakeRoute struct {
	mu sync.Mutex
	v  egress.RouteVerdict
	n  int
}

func (f *fakeRoute) Check(context.Context) egress.RouteVerdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return f.v
}
func (f *fakeRoute) set(v egress.RouteVerdict) { f.mu.Lock(); f.v = v; f.mu.Unlock() }
func (f *fakeRoute) calls() int                { f.mu.Lock(); defer f.mu.Unlock(); return f.n }

func tsExitOpts(fr *fakeRoute, shadow bool) opts {
	return opts{shadow: shadow, cfg: func(c *config.Config) {
		c.Paths = append([]config.Path{{Tag: "ts-exit", Gate: config.GateTailscale, UDPProbePort: 19203}}, c.Paths...)
	}, pre: func(e *env) {
		e.xr.outbounds = append(e.xr.outbounds, "ts-exit")
		e.l.d.Route = fr
		e.xr.override["priority-tcp"], e.xr.override["priority-udp"] = "ts-exit", "ts-exit"
	}}
}

// PA-F2: a Missing kernel route rejects ts-exit; the selection moves away and
// returns once the route is back. Unknown never changes the gate.
func TestPA_F2_MissingRouteRejectsTSExit(t *testing.T) {
	fr := &fakeRoute{v: egress.RouteVerdict{Kind: egress.OK}}
	e := startEnv(t, tsExitOpts(fr, false))
	e.advance(10 * time.Second)
	if e.sel("tcp") != "ts-exit" {
		t.Fatalf("setup: tcp=%q", e.sel("tcp"))
	}
	fr.set(egress.RouteVerdict{Kind: egress.Missing, Reason: "no rule fwmark"})
	e.advance(60 * time.Second)
	if e.sel("tcp") == "ts-exit" || e.xr.get("priority-tcp") == "ts-exit" {
		t.Fatalf("ts-exit kept with the route missing: sel=%q xray=%q", e.sel("tcp"), e.xr.get("priority-tcp"))
	}
	if len(e.events(state.KindError)) == 0 {
		t.Fatal("no verdict-change event")
	}
	fr.set(egress.RouteVerdict{Kind: egress.Unknown, Reason: "exec"})
	e.advance(30 * time.Second)
	if e.sel("tcp") == "ts-exit" {
		t.Fatal("Unknown readmitted ts-exit")
	}
	fr.set(egress.RouteVerdict{Kind: egress.OK})
	// ts-exit is a Tailnet path: it never backs off. While it was rejected,
	// TCP failed over to proxy-welcome (Vision); from Vision, higher paths are
	// re-tested every 600 s plus a 3-pass burst, so fail-back must happen
	// within the ADR §4 Vision->Tailnet bound (<= 12 min), not a fixed 10 min.
	restored := e.clk.Now()
	for i := 0; i < 12 && e.sel("tcp") != "ts-exit"; i++ {
		e.advance(time.Minute)
	}
	if e.sel("tcp") != "ts-exit" {
		t.Fatalf("ts-exit not restored within 12 min (ADR Vision->Tailnet bound): %q after %v", e.sel("tcp"), e.clk.Now().Sub(restored))
	}
}

func TestPA_F2_ShadowRunsCheckReadOnly(t *testing.T) {
	fr := &fakeRoute{v: egress.RouteVerdict{Kind: egress.Missing, Reason: "x"}}
	e := startEnv(t, tsExitOpts(fr, true))
	e.advance(20 * time.Second)
	if fr.calls() == 0 {
		t.Fatal("route check not run in shadow")
	}
	if e.xr.nOv() != 0 {
		t.Fatal("shadow wrote an override")
	}
}
