package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func TestStartupAdoptsAndWritesOverrides(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	if got := e.xr.get("priority-tcp"); got != "proxy-welcome" {
		t.Fatalf("tcp override=%q", got)
	}
	if e.sel("tcp") != "proxy-welcome" {
		t.Fatalf("selected=%s", e.sel("tcp"))
	}
	// R3 M1: Xray has no ctl override (its principle is not a choice, the
	// balancer is random): the machine writes the first step explicitly even
	// though control is connected, and never "adopts" the principle.
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("ctl override=%q: a cold start without an override must write one", got)
	}
	if e.sel("ctl") != "proxy-welcome" {
		t.Fatalf("ctl selected=%q after the write", e.sel("ctl"))
	}
	for _, ev := range e.events(state.KindCtl) {
		if strings.Contains(ev.Reason, "adopted") {
			t.Fatalf("adopted without an override: %s", ev.Reason)
		}
	}
}

// R3 M1: adoption needs a real override that is a rotation entry; it is kept
// (no write) and, being desired, re-applied after an Xray restart.
func TestStartupAdoptsRealCtlOverrideAndReappliesAfterRestart(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.mu.Lock()
		e.xr.override["priority-ctl"] = "proxy-welcome"
		e.xr.mu.Unlock()
	}})
	e.advance(6 * time.Second)
	if n := len(e.xr.ovTags("priority-ctl")); n != 0 {
		t.Fatalf("adopted override rewritten: %v", e.xr.ovTags("priority-ctl"))
	}
	adopted := false
	for _, ev := range e.events(state.KindCtl) {
		adopted = adopted || strings.Contains(ev.Reason, "adopted")
	}
	if !adopted || e.sel("ctl") != "proxy-welcome" {
		t.Fatalf("not adopted: sel=%q", e.sel("ctl"))
	}
	e.xr.restart() // wipes every override; the generation changes
	e.host.SetXrayGen("gen-2", nil)
	e.advance(12 * time.Second)
	if got := e.xr.get("priority-ctl"); got != "proxy-welcome" {
		t.Fatalf("adopted ctl step not re-applied after the restart: %q", got)
	}
}

func (e *env) failover(max time.Duration) {
	e.t.Helper()
	e.pr.set("proxy-welcome", health.ClassPath)
	for el := time.Duration(0); el < max; el += time.Second {
		if e.sel("tcp") != "proxy-welcome" {
			return
		}
		e.advance(time.Second)
	}
	e.t.Fatalf("no failover within %s; selected=%s", max, e.sel("tcp"))
}

func TestOverrideDisagreementCorrected(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	e.xr.mu.Lock()
	e.xr.override["priority-tcp"] = "utri-ssh" // somebody else changed it
	e.xr.mu.Unlock()
	e.advance(11 * time.Second)
	if got := e.xr.get("priority-tcp"); got != "proxy-welcome" {
		t.Fatalf("override-only disagreement not corrected: %q", got)
	}
}

func TestFailoverIntegration(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	start := e.clk.Now()
	e.failover(150 * time.Second)
	e.advance(2 * time.Second)
	if got := e.xr.get("priority-tcp"); got != "ts-nano" {
		t.Fatalf("override=%q want ts-nano", got)
	}
	found := false
	for _, l := range e.log.all() {
		found = found || l == "wrt-priority: tcp proxy-welcome -> ts-nano reason=failover"
	}
	if !found {
		t.Fatalf("switch line missing: %v", e.log.all())
	}
	// I8: reads and writes run in the sync job on a worker, never on the owner.
	e.xr.mu.Lock()
	for _, c := range e.xr.ovs {
		if c.gid == e.owner {
			t.Errorf("Override(%s,%s) ran on the owner goroutine %d", c.bal, c.tag, c.gid)
		}
	}
	for _, g := range e.xr.infoGids {
		if g == e.owner {
			t.Error("BalancerInfo ran on the owner goroutine")
		}
	}
	e.xr.mu.Unlock()
	// The gate reads the cached status: tailscaled RPCs follow the 5 s
	// reconcile tick only, never the failover decisions.
	if max := int(e.clk.Now().Sub(start)/ReconcileEvery) + 3; e.ts.nCalls() > max {
		t.Errorf("tailscale Status calls=%d, want <= %d (reconcile cadence)", e.ts.nCalls(), max)
	}
	if len(e.utri.acqs) == 0 {
		t.Error("utri prewarm lease never taken for the utri candidate")
	}
}

func TestGenChangeReappliesAndReselfchecks(t *testing.T) {
	for _, newGen := range []string{"101:1", "100:2" /* pid reuse, new starttime */} {
		t.Run(newGen, func(t *testing.T) {
			e := startEnv(t, opts{})
			e.advance(6 * time.Second)
			sc := e.xr.scRuns
			e.xr.restart() // a fresh xray has no overrides
			e.host.SetXrayGen(newGen, nil)
			e.advance(5 * time.Second) // detected within one reconcile period
			if e.xr.scRuns <= sc {
				t.Error("self-check not re-run")
			}
			if got := e.xr.get("priority-tcp"); got != "proxy-welcome" {
				t.Errorf("tcp override not re-applied: %q", got)
			}
			if got := e.xr.get("priority-udp"); got != "proxy-welcome" {
				t.Errorf("udp override not re-applied: %q", got)
			}
			if e.status().XrayGen != newGen {
				t.Errorf("snapshot xray_gen=%q", e.status().XrayGen)
			}
		})
	}
}

func TestTestRouteMismatchDisablesPath(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) { e.xr.routes["ts-nano"] = "proxy-welcome" }})
	e.advance(200 * time.Second)
	if st := e.pathState("tcp", "ts-nano"); st != "unavailable" {
		t.Fatalf("ts-nano state=%q want unavailable", st)
	}
	if n := e.pr.count("ts-nano"); n != 0 {
		t.Errorf("disabled path was probed %d times", n)
	}
	if len(e.events(state.KindError)) == 0 {
		t.Error("no path-disabled alert event")
	}
}

func TestTestRouteErrorDisablesProbeButAllowsListedOverride(t *testing.T) {
	e := startEnv(t, opts{})
	e.advance(6 * time.Second)
	e.xr.mu.Lock()
	e.xr.routeErrs = map[string]error{"ts-nano": errors.New("route RPC failed")}
	e.xr.mu.Unlock()
	before := e.pr.count("ts-nano")
	e.xr.restart()
	e.host.SetXrayGen("gen-2", nil)
	e.advance(30 * time.Second)
	if got := e.xr.get("priority-tcp"); got != "proxy-welcome" {
		t.Fatalf("listed override not restored: %q", got)
	}
	if n := e.pr.count("ts-nano"); n != before {
		t.Fatalf("failed route was probed: before=%d after=%d", before, n)
	}
	if st := e.pathState("tcp", "ts-nano"); st != "unavailable" {
		t.Fatalf("failed route state=%q", st)
	}
	found := false
	for _, ev := range e.events(state.KindError) {
		found = found || strings.Contains(ev.Detail, "route RPC failed")
	}
	if !found {
		t.Fatal("missing TestRoute failure event")
	}
	e.xr.mu.Lock()
	delete(e.xr.routeErrs, "ts-nano")
	e.xr.mu.Unlock()
	e.advance(30 * time.Second)
	if e.pathState("tcp", "ts-nano") == "unavailable" {
		t.Fatal("path remains disabled after successful retry")
	}
}

func TestGenChangeDuringRoundDiscards(t *testing.T) {
	for _, mode := range []string{"xray-gen", "endpoint-push"} {
		t.Run(mode, func(t *testing.T) {
			e := startEnv(t, opts{})
			e.advance(6 * time.Second)
			gate := make(chan struct{})
			e.pr.mu.Lock()
			e.pr.gate["ts-nano"] = gate // the candidate test hangs
			e.pr.mu.Unlock()
			started := e.pr.startSignal("ts-nano")
			e.pr.set("proxy-welcome", health.ClassPath)
			e.advanceUntilStarted(started, "ts-nano", 200)
			if mode == "xray-gen" {
				e.host.SetXrayGen("300:1", nil)
				e.clk.Advance(5 * time.Second)
				e.clk.Advance(0)
			} else if r := e.req(OpEndpointChanged, nil); !r.OK {
				t.Fatal(r.Err)
			}
			for i := 0; e.status().Counters.DiscardedStale == 0; i++ {
				if i > 20 {
					t.Fatal("stale result was not discarded")
				}
				e.settleGated() // the owner handles the cancelled probe's result
			}
			for _, tag := range e.xr.ovTags("priority-tcp") {
				if tag != "proxy-welcome" { // re-applying the current desired tag is fine
					t.Errorf("a switch happened on discarded evidence: %v", e.xr.ovTags("priority-tcp"))
				}
			}
			if e.sel("tcp") != "proxy-welcome" {
				t.Errorf("selection moved to %s", e.sel("tcp"))
			}
			close(gate)
		})
	}
}

func TestShadowNeverWrites(t *testing.T) {
	e := startEnv(t, opts{shadow: true})
	if e.l.d.XrayW != nil {
		t.Fatal("shadow Loop kept an XrayWriter")
	}
	e.advance(6 * time.Second)
	e.failover(150 * time.Second)
	e.advance(60 * time.Second)
	if n := e.xr.nOv(); n != 0 {
		t.Fatalf("shadow called Override %d times: %v", n, e.xr.ovs)
	}
	s := e.status()
	if !s.Shadow || s.Selections.TCP.Selected != "ts-nano" || s.Selections.TCP.Actual != "" /* no override: unknown, never the principle */ {
		t.Errorf("simulated vs actual not separated: %+v", s.Selections.TCP)
	}
	if s.Selections.Ctl.Selected == "" {
		t.Error("ctl machine did not simulate")
	}
	lines := e.log.all()
	if len(lines) == 0 {
		t.Fatal("no shadow switch line")
	}
	for _, l := range lines {
		if l[:len("wrt-priority-shadow:")] != "wrt-priority-shadow:" {
			t.Errorf("shadow wrote with the production tag: %s", l)
		}
	}
	if len(e.utri.acqs) != 0 {
		t.Errorf("shadow acquired utri leases: %v", e.utri.acqs)
	}
}

func TestBlockedPublisherDoesNotDelaySwitch(t *testing.T) {
	block := make(chan struct{})
	pub := state.NewPublisher(t.TempDir(), nil, func(string, []byte) error { <-block; return nil })
	ctx, cancel := context.WithCancel(context.Background())
	pdone := make(chan struct{})
	go func() { pub.Run(ctx); close(pdone) }()
	t.Cleanup(func() { close(block); cancel(); <-pdone })

	e := startEnv(t, opts{pub: pub})
	e.advance(6 * time.Second)
	e.failover(150 * time.Second)
	e.advance(2 * time.Second)
	if got := e.xr.get("priority-tcp"); got != "ts-nano" {
		t.Fatalf("switch delayed by a stuck writer: override=%q", got)
	}
	if pub.Dropped() == 0 {
		t.Error("expected dropped snapshots with a stuck writer")
	}
}

func TestProxyLivenessIsLocalAndNeverFailsOpen(t *testing.T) {
	for name, derr := range map[string]error{"refused": errors.New("connection refused"), "stalled": context.DeadlineExceeded} {
		t.Run(name, func(t *testing.T) {
			e := startEnv(t, opts{dial: func(context.Context, string) error { return derr }})
			e.advance(400 * time.Second)
			if n := e.pr.count("proxy-welcome"); n != 0 {
				t.Errorf("curl ran %d times with the probe inbound down", n)
			}
			r := e.req(OpProbe, map[string]string{"path": "proxy-welcome"})
			if !r.OK {
				t.Fatal(r.Err)
			}
			if o := r.Data.(health.Observation); o.Class != health.ClassLocal || o.Reason != "probe-inbound-down" {
				t.Errorf("observation = %v %q", o.Class, o.Reason)
			}
			if got := e.xr.ovTags("priority-tcp"); len(got) != 1 {
				t.Errorf("tcp switched on local failures: %v", got)
			}
			if e.sel("tcp") != "proxy-welcome" {
				t.Errorf("selection moved to %s", e.sel("tcp"))
			}
		})
	}
}

func TestGateBackedByHostState(t *testing.T) {
	e := startEnv(t, opts{})
	e.ts.setErr(errors.New("socket missing"))
	e.advance(6 * time.Second)
	if st := e.pathState("tcp", "ts-nano"); st == "unavailable" {
		t.Fatalf("RPC failure alone rejected the gate (must be Unknown, eligible)")
	}
	e.host.SetProc("tailscaled", false)
	e.advance(6 * time.Second)
	if st := e.pathState("tcp", "ts-nano"); st != "unavailable" {
		t.Fatalf("tailscaled not running: state=%q want unavailable", st)
	}
	e.host.SetProc("tailscaled", true)
	e.host.SetIface("tailscale0", false)
	e.advance(6 * time.Second)
	if st := e.pathState("tcp", "ts-nano"); st != "unavailable" {
		t.Fatalf("tailscale0 down: state=%q want unavailable", st)
	}
	e.host.SetIface("tailscale0", true)
	e.advance(6 * time.Second)
	if st := e.pathState("tcp", "ts-nano"); st == "unavailable" {
		t.Fatalf("host healthy again, gate Unknown must clear Unavailable")
	}
}

func TestHeartbeatAndOwnerTick(t *testing.T) {
	e := newLoop(t, opts{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.l.start(ctx)
	e.l.sched.Cancel("reconcile")
	e.l.dirty = false
	e.clk.Advance(HeartbeatEvery)
	e.l.onTimer()
	if !e.l.dirty {
		t.Fatal("heartbeat did not request a publish")
	}
	if got := e.l.snapshot(e.clk.Now()).OwnerTickAt; !got.Equal(e.clk.Now()) {
		t.Errorf("owner_tick_at=%v want %v", got, e.clk.Now())
	}
}

// ---- direct (owner-in-test) checks ------------------------------------------

func directLoop(t *testing.T, o opts) *env {
	e := newLoop(t, o)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.l.start(ctx)
	e.l.outboundsOK = true
	e.l.outbounds = map[string]bool{"proxy-welcome": true, "ts-nano": true, "utri-ssh": true, "direct": true}
	return e
}

func (e *env) sw(to string) planner.Switch {
	return planner.Switch{Net: "tcp", From: "proxy-welcome", To: to, Reason: planner.SwitchFailover, Gen: e.l.view.Gen}
}

func TestSwitchToTagMissingFromListOutboundsRefused(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome") // UDP confirmed not direct by a read
	e.sync()
	delete(e.l.outbounds, "ts-nano")
	e.l.exec([]planner.Action{planner.CloseRound{Net: "tcp"}, e.sw("ts-nano")}, e.clk.Now())
	e.drain()
	if e.xr.nOv() != 0 || e.l.view.TCP.Selected != "proxy-welcome" {
		t.Fatalf("refused switch applied: ovs=%v sel=%s", e.xr.ovs, e.l.view.TCP.Selected)
	}
	if len(e.utri.rels) != 0 {
		t.Errorf("lease released for a refused switch: %v", e.utri.rels)
	}
	if len(e.events(state.KindError)) == 0 {
		t.Error("refusal not logged")
	}
	e.l.exec([]planner.Action{e.sw("utri-ssh")}, e.clk.Now()) // control: a listed tag goes through
	e.drain()
	if e.xr.get("priority-tcp") != "utri-ssh" {
		t.Fatalf("valid switch not applied: %v", e.xr.ovs)
	}
}

func TestCommitTimeGenerationMismatchPreventsSwitch(t *testing.T) {
	e := directLoop(t, opts{})
	sw := e.sw("ts-nano") // decided under 100:1
	e.host.SetXrayGen("100:9", nil)
	e.l.exec([]planner.Action{sw}, e.clk.Now())
	if e.xr.nOv() != 0 || e.l.view.TCP.Selected != "proxy-welcome" {
		t.Fatalf("switch committed across a generation change: %v", e.xr.ovs)
	}
	if e.l.view.Gen.Xray != "100:9" || !e.l.needSC {
		t.Errorf("planner not told: gen=%s needSC=%v", e.l.view.Gen.Xray, e.l.needSC)
	}
	// Unreadable /proc: refuse to commit blind.
	e.host.SetXrayGen("", errors.New("no /proc"))
	e.l.exec([]planner.Action{e.sw("ts-nano")}, e.clk.Now())
	if e.xr.nOv() != 0 {
		t.Fatal("committed with an unverifiable generation")
	}
}

// S4 (single-flight): a read can never overwrite a newer acknowledged write,
// because no read runs beside a write. Balancer RPC sequences never overlap, and
// a second kickSync during a sync only sets syncAgain.
func TestSync_NoStaleReadOverwrite(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync()
	// Hold the first RPC of the next sync so a second request arrives during it.
	gate := make(chan struct{})
	e.xr.mu.Lock()
	e.xr.gate = gate
	e.xr.mu.Unlock()
	e.l.kickSync(e.clk.Now())
	e.xr.waitGated()
	if !e.l.syncInflight {
		t.Fatal("setup: no sync in flight")
	}
	e.l.commit(e.sw("ts-nano"), e.clk.Now()) // newer want while the sync runs
	e.l.kickSync(e.clk.Now())
	e.l.kickSync(e.clk.Now())
	if !e.l.syncAgain || e.l.running.Load() != 1 {
		t.Fatalf("a request during a sync must only set syncAgain: again=%v running=%d", e.l.syncAgain, e.l.running.Load())
	}
	close(gate)
	e.drain()
	if got := e.xr.get("priority-tcp"); got != "ts-nano" {
		t.Fatalf("the older read overwrote the newer want: real override %q", got)
	}
	if m := e.xr.maxInflight.Load(); m != 1 {
		t.Fatalf("balancer RPCs overlapped: max in flight %d", m)
	}
	if !e.factOf("tcp").Is("ts-nano") || e.l.syncInflight {
		t.Fatalf("fact=%+v inflight=%v", e.factOf("tcp"), e.l.syncInflight)
	}
}

func TestFailedOverrideRetriedOnNextReconcile(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome") // UDP confirmed not direct by a read
	e.l.bals["tcp"].adopted = true
	e.sync()
	e.xr.failOv = 1
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	b := e.l.bals["tcp"]
	if b.fact.Is(b.want) || e.xr.get("priority-tcp") != "proxy-welcome" || len(e.log.all()) != 0 {
		t.Fatalf("failed write state: want=%q fact=%+v override=%q log=%v", b.want, b.fact, e.xr.get("priority-tcp"), e.log.all())
	}
	if e.l.view.TCP.Selected != "ts-nano" {
		t.Fatal("decision must stand")
	}
	e.sync() // the next reconcile
	if e.xr.get("priority-tcp") != "ts-nano" || !b.fact.Is(b.want) {
		t.Fatalf("retry failed: override=%q fact=%+v", e.xr.get("priority-tcp"), b.fact)
	}
	// The failed write changed nothing, so the line names the tag Xray really had.
	if lines := e.log.all(); len(lines) != 1 || lines[0] != "wrt-priority: tcp proxy-welcome -> ts-nano reason=failover" {
		t.Fatalf("switch line after confirmation: %v", lines)
	}
}

func TestEndpointChangedBumpsGenAndResetsBackoff(t *testing.T) {
	e := directLoop(t, opts{})
	p := e.l.view.TCP.Chain[0]
	p.State, p.BackoffLevel = health.Backoff, 3
	reply := make(chan Response, 1)
	e.l.onRequest(Request{Op: OpEndpointChanged, reply: reply})
	e.l.flush()
	if r := <-reply; !r.OK {
		t.Fatal(r.Err)
	}
	if p.State != health.Failed || p.BackoffLevel != 0 || e.l.gen.Endpoint != 2 || e.l.view.Gen.Endpoint != 2 {
		t.Fatalf("state=%v level=%d gen=%+v", p.State, p.BackoffLevel, e.l.gen)
	}
}

func TestWorkerReservationsPreventStarvation(t *testing.T) {
	e := directLoop(t, opts{})
	block := make(chan struct{})
	started := make(chan netClass, 32)
	mk := func(c netClass) job {
		return job{cls: c, kind: resDisco, ctx: context.Background(), run: func(context.Context) workResult {
			started <- c
			<-block
			return workResult{}
		}}
	}
	for i := 0; i < 10; i++ { // a TCP burst
		e.l.submit(mk(clsTCP))
	}
	if r := e.l.pool.running; r[clsTCP] != 3 {
		t.Fatalf("tcp running=%d want 3 (reservation)", r[clsTCP])
	}
	e.l.submit(mk(clsUDP))
	e.l.submit(mk(clsUDP))
	e.l.submit(mk(clsCtl))
	if r := e.l.pool.running; r[clsUDP] != 2 || r[clsCtl] != 1 || r[clsTCP] != 3 {
		t.Fatalf("running=%v want tcp3 udp2 ctl1: burst starved other nets", r)
	}
	close(block)
	for i := 0; i < 13; i++ {
		e.l.handleResult(<-e.l.results)
		e.l.pending.Add(-1)
	}
	if e.l.pool.total() != 0 || len(e.l.pool.queue[clsTCP]) != 0 {
		t.Fatalf("pool did not drain: %v %d", e.l.pool.running, len(e.l.pool.queue[clsTCP]))
	}
}

// Review finding 9: the router check X is stamped with the RPC completion time
// the worker measured, not the (later) owner handling time.
func TestXrayOKStampedWithRPCCompletion(t *testing.T) {
	e := directLoop(t, opts{})
	done := e.clk.Now()
	e.clk.Advance(50 * time.Second) // the owner was busy: it handles the result late
	e.l.syncInflight = true
	e.l.onSync(workResult{gen: e.l.gen, kind: resSync, sync: &commit.Result{
		Gen: e.l.gen.Xray, Facts: map[string]commit.Fact{"tcp": {Kind: commit.None, At: done}}, ReadOKAt: done}}, e.clk.Now())
	if got := e.l.view.XrayOKAt; !got.Equal(done) {
		t.Fatalf("XrayOKAt=%v, want the completion time %v", got, done)
	}
}

// Review finding 4: the ctl machine waits for a sample with known control
// health. ErrNoVerdict at start must not adopt on the placeholder "connected".
func TestCtlWaitsForKnownControlHealth(t *testing.T) {
	e := newLoop(t, opts{})
	e.ts.setCtlErr(tsapi.ErrNoVerdict)
	startLoop(t, e)
	e.advance(20 * time.Second)
	if e.l.ctlStarted {
		t.Fatal("ctl machine started before control health was known")
	}
	if len(e.xr.ovTags("priority-ctl")) != 0 {
		t.Fatalf("ctl acted on the placeholder: ovs=%v", e.xr.ovTags("priority-ctl"))
	}
	// Control health becomes known and disconnected: last-good / first entry is
	// applied, never adopted.
	e.ts.setCtlErr(nil)
	e.ts.setCtlDown(true)
	e.advance(20 * time.Second)
	if !e.l.ctlStarted || len(e.xr.ovTags("priority-ctl")) == 0 {
		t.Fatalf("known disconnected control did not apply a step: started=%v ovs=%v", e.l.ctlStarted, e.xr.ovTags("priority-ctl"))
	}
}

// Control health unknown for more than a minute: start with the non-adopt
// behaviour and say so.
func TestCtlStartsAfterUnknownTimeout(t *testing.T) {
	e := newLoop(t, opts{})
	e.ts.setCtlErr(tsapi.ErrNoVerdict)
	startLoop(t, e)
	e.advance(50 * time.Second)
	if e.l.ctlStarted {
		t.Fatal("started before the 60 s timeout")
	}
	e.advance(30 * time.Second)
	if !e.l.ctlStarted {
		t.Fatalf("not started after the timeout: started=%v", e.l.ctlStarted)
	}
	if len(e.xr.ovTags("priority-ctl")) == 0 {
		t.Fatal("non-adopt start must apply a step")
	}
	found := false
	evs, _, _ := e.ring.Since("inst", 0)
	for _, ev := range evs {
		found = found || ev.Reason == "ctl-health-unknown"
	}
	if !found {
		t.Fatal("no ctl-health-unknown event")
	}
}
