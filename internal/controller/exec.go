package controller

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func dialProbe(ctx context.Context, addr string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

// exec executes one planner batch in order and records each action in the
// view. A batch that contains a Switch is gated first: the Xray generation
// (local /proc read, no RPC) and the endpoint generation are re-checked, and
// a mismatch drops the whole batch (plan S3); a Switch to a tag missing from
// ListOutbounds is refused together with its round close. Afterwards the utri
// lease set is reconciled to the state (syncLeases), so leases never depend on
// which actions ran.
func (l *Loop) exec(acts []planner.Action, now time.Time) {
	// The sync requests of one batch (a TCP and a UDP switch, say) collapse into
	// one sync, so the commit layer orders the real writes of the whole batch.
	outer := l.holdKick
	l.holdKick = true
	l.execBatch(acts, now)
	if !outer {
		l.holdKick = false
		if l.kickWanted {
			l.kickWanted = false
			l.kickSync(now)
		}
	}
	l.syncLeases(now)
}

func (l *Loop) execBatch(acts []planner.Action, now time.Time) {
	var refused map[string]bool
	hasSwitch := false
	for _, a := range acts {
		if _, ok := a.(planner.Switch); ok {
			hasSwitch = true
		}
	}
	if hasSwitch {
		cur := l.gen
		x, ok := l.readGen()
		if !ok {
			// Cannot verify the generation: refuse to commit blind.
			l.refuseOnce("gen-unreadable", "xray generation unreadable; switch deferred")
			return
		}
		delete(l.refused, "gen-unreadable")
		cur.Xray = x
		if !l.view.CommitAllowed(cur) {
			l.setGen(cur, "commit-generation-mismatch", now)
			return
		}
		refused = map[string]bool{}
		for _, a := range acts {
			if s, ok := a.(planner.Switch); ok && (!l.outboundsOK || !l.outbounds[s.To] || !l.valid(s.Net, s.To)) {
				refused[s.Net] = true
				l.refuseOnce("sw:"+s.Net+":"+s.To, "switch refused, tag missing from ListOutbounds or self-check pending: "+s.To)
			}
		}
	}
	for _, a := range acts {
		switch a := a.(type) {
		case planner.ProbeAction:
			l.dispatchProbe(a, now)
		case planner.CloseRound:
			if !refused[a.Net] {
				l.view.Apply(a, now)
			}
		case planner.Switch:
			if refused[a.Net] {
				continue
			}
			l.commit(a, now)
		case planner.CheckWAN:
			l.view.Apply(a, now)
			l.startWANCheck()
		case planner.WANDown:
			l.alertLimited(a.Net, "wan-down", wanDownAlertEvery, a.Detail, now)
		case planner.CtlOverride:
			l.ctlOverride(a, now)
		case planner.CtlRestart:
			l.ctlEscalate(a, now)
		case planner.CtlAdopted:
			// The adopted step becomes wanted so every Xray restart re-applies it.
			if b := l.bals["ctl"]; b.want == "" {
				b.want = a.Tag
			}
			l.view.CtlSelected = a.Tag
			l.event(state.Event{Kind: state.KindCtl, Net: "ctl", To: a.Tag, Reason: "adopted control connected state=ok shadow=" + strconv.FormatBool(l.mode.Shadow)})
		case planner.CtlCancelled:
			if w := l.ctlWait; w != nil && w.Step == a.Step {
				l.ctlWait = nil
			}
			l.ctlStepCancelled(a.Step)
			if t := l.actualTag("ctl"); l.ctl != nil && l.ctl.InRotation(t) {
				l.view.CtlSelected = t
			}
			l.event(state.Event{Kind: state.KindCtl, Net: "ctl", To: a.Tag, Reason: fmt.Sprintf("step=%d cancelled reason=control-connected", a.Step)})
		case planner.Alert:
			if a.Kind == planner.SelectedDownHeldAlert || a.Kind == planner.LocalDownAlert {
				// Repeats on every decision round and every Next: at most once
				// per 10 minutes.
				l.alertLimited(a.Net, a.Kind, heldAlertEvery, a.Detail, now)
			} else if l.alertOnceFor(a) {
				l.alert(a.Net, a.Kind, a.Detail)
			}
		case planner.ScheduleAt:
			key := "plan:" + a.Net + ":" + a.What
			if a.Net == "" {
				key = "ctl"
			}
			l.sched.Add(key, a.At, nil)
		case planner.PersistLastGood:
			if !l.mode.Shadow && l.d.PersistLastGood != nil {
				lg := planner.LastGood{Tag: a.Tag, At: a.At}
				go l.d.PersistLastGood(lg) // off the owner loop
			}
		default: // OpenRound, RestartRound
			l.view.Apply(a, now)
		}
	}
}

// commit applies a switch the gates allowed. Active: the planner state moves
// at once (it is intent), the tag becomes the balancer's want and the sync
// orders and performs the real write; the switch event, counters and syslog
// line come from the read that confirms it (facts.go). Shadow: only the
// simulated selection changes.
func (l *Loop) commit(a planner.Switch, now time.Time) {
	l.view.Apply(a, now)
	b := l.bals[a.Net]
	b.want = a.To
	// A committed switch supersedes adoption (L2): adoption takes over what Xray
	// holds while the controller has decided nothing for the net; after a
	// decision the first read is an ordinary fact.
	b.adopted = true
	if !l.writes() {
		l.recordSwitch(a.Net, a.From, a.To, string(a.Reason))
		return
	}
	l.event(state.Event{Kind: state.KindInfo, Net: a.Net, From: a.From, To: a.To, Reason: "switch-pending:" + string(a.Reason)})
	b.intent = &intent{from: a.From, to: a.To, reason: string(a.Reason), gen: a.Gen}
	l.kickSync(now)
}

// recordSwitch records a switch that took effect (Xray acknowledged the
// override; in shadow, the simulated selection changed): counters, the
// switch / fail-open ring event and the syslog line.
func (l *Loop) recordSwitch(net, from, to, reason string) {
	l.ctr.switches++
	kind := state.KindSwitch
	if to == l.cfg.FailOpen {
		l.ctr.failOpen++
		kind = state.KindFailOpen
	}
	l.event(state.Event{Kind: kind, Net: net, From: from, To: to, Reason: reason})
	_ = l.log.Switch(net, from, to, reason)
}

// dispatchProbe marks the probe in flight and queues its job.
func (l *Loop) dispatchProbe(a planner.ProbeAction, now time.Time) {
	l.probeSeq++
	a.Seq = l.probeSeq
	l.wgDispatched(a)
	l.view.Apply(a, now)
	cls := clsTCP
	if a.Net == planner.NetUDP {
		cls = clsUDP
	}
	if v := l.view.Gate[a.Path]; l.cfg.IsTailnet(a.Path) && v.Kind == tsapi.Unverified && l.d.TS != nil {
		// Disco ping for an unverified peer runs in parallel with the data test.
		l.submit(job{cls: clsCtl, kind: resDisco, ctx: l.genCtx, gen: a.Gen, run: func(ctx context.Context) workResult {
			c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
			defer cancel()
			return workResult{err: l.d.TS.DiscoPing(c, l.cfg.TailnetPeer)}
		}})
	}
	l.submit(job{cls: cls, kind: resProbe, gen: a.Gen, act: a, ctx: l.genCtx, run: func(ctx context.Context) workResult {
		return workResult{obs: l.probeOnce(ctx, a)}
	}})
}

// probeOnce runs on a worker. For TCP it first checks that the local probe
// inbound accepts connections (500 ms): a refusal or stall is the proxy's
// fault, not the path's, so it is ClassLocal and curl never runs.
func (l *Loop) probeOnce(ctx context.Context, a planner.ProbeAction) health.Observation {
	start := l.clk.Now()
	var res probe.Result
	switch a.Net {
	case planner.NetUDP:
		port, _ := l.cfg.UDPPort(a.Path)
		res = l.d.Prober.UDP(ctx, a.Path, port)
	default:
		c, cancel := context.WithTimeout(ctx, ProxyLiveness)
		err := l.d.ProbeDial(c, l.cfg.ProbeInbound.Addr)
		cancel()
		if err != nil {
			res = probe.Result{Class: health.ClassLocal, Reason: "probe-inbound-down"}
		} else {
			res = l.d.Prober.TCP(ctx, a.Path)
		}
	}
	if ctx.Err() != nil && res.Class == health.ClassOK {
		res = probe.Result{Class: health.ClassLocal, Reason: "cancelled"}
	}
	end := l.clk.Now()
	return health.Observation{
		Path: a.Path, Net: a.Net, Class: res.Class, Reason: res.Reason, At: end, Dur: end.Sub(start),
		Bytes: res.Bytes, Egress: res.Egress, Loc: res.Loc, Reused: res.Reused, Inbound: res.Inbound, Gen: a.Gen, Round: a.RoundID,
	}
}

// startWANCheck runs the direct-WAN liveness check off the owner goroutine.
func (l *Loop) startWANCheck() {
	l.submit(job{cls: clsCtl, kind: resWAN, ctx: l.runCtx, run: func(ctx context.Context) workResult {
		if l.d.WANCheck == nil {
			return workResult{}
		}
		c, cancel := context.WithTimeout(ctx, WANCheckTimeout)
		defer cancel()
		return workResult{err: l.d.WANCheck(c, l.cfg.ControlDest)}
	}})
}
