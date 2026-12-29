package controller

import (
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// publish hands a fresh Snapshot to the writer. It never blocks.
func (l *Loop) publish(now time.Time) {
	l.dirty = false
	if l.d.Pub != nil {
		l.d.Pub.Publish(l.snapshot(now))
	}
}

func i64(v int64) *int64 { return &v }

func (l *Loop) pathEntries(ns *planner.NetView, now time.Time) []state.PathEntry {
	maxAge := l.cfg.MaxAge.D()
	out := make([]state.PathEntry, 0, len(ns.Chain))
	for _, p := range ns.Chain {
		e := state.PathEntry{Tag: p.Tag, BackoffLevel: p.BackoffLevel}
		disp := p.Display(now, maxAge)
		switch {
		case strings.HasPrefix(disp, "unknown"):
			e.State = "unknown"
		case disp == "backoff":
			e.State = "failed"
		default:
			e.State = disp
		}
		if !p.BackoffUntil.IsZero() {
			t := p.BackoffUntil
			e.BackoffUntil = &t
		}
		if v, ok := l.view.Gate[p.Tag]; ok {
			e.Gate = v.Kind.String()
		}
		cs := state.CompatStats{C: "?"}
		if last, ok := p.Ledger.Last(); ok {
			at := last.At
			e.Class, e.LastResultAt, e.LastResultAgeS = last.Class.String(), &at, i64(int64(now.Sub(at).Seconds()))
			e.DurationMS, e.Bytes, e.Loc = last.Dur.Milliseconds(), last.Bytes, last.Loc
			if last.Egress.IsValid() {
				e.Egress = last.Egress.String()
			}
			if last.Class == health.ClassOK {
				e.LastSuccessAt = &at
			}
			if p.Ledger.Fresh(now, maxAge) {
				switch {
				case last.Class == health.ClassOK:
					cs.C = "o"
				case health.CountsAsDown(last):
					cs.C = "f"
				}
			}
		}
		cs.SOK, cs.SF = p.Ledger.Streak()
		cs.OKS, cs.Len = p.Ledger.Ratio(now)
		cs.EOKS, cs.ELen = cs.OKS, cs.Len // egress ratio is not tracked separately yet
		e.Compat = cs
		if p.Tag == ns.Selected && !ns.NextActive.IsZero() {
			t := ns.NextActive
			e.NextTestAt = &t
		}
		out = append(out, e)
	}
	return out
}

// snapshot builds the immutable telemetry value; owner_tick_at = now.
func (l *Loop) snapshot(now time.Time) *state.Snapshot {
	sel := func(net string, v string) state.Selection {
		// Selected is the planner's desired tag; Actual is what Xray was read to
		// hold in this generation ("" = unknown), in every mode.
		return state.Selection{Selected: v, Actual: l.actualTag(net)}
	}
	s := &state.Snapshot{
		BootID: l.gen.Boot, Instance: l.instance, XrayGen: l.gen.Xray, OwnerTickAt: now,
		Mode: state.ModeVPN, Shadow: l.mode.Shadow,
		Selections: state.Selections{
			TCP: sel("tcp", l.view.TCP.Selected), UDP: sel("udp", l.view.UDP.Selected), Ctl: sel("ctl", l.view.CtlSelected),
		},
		Paths: map[string][]state.PathEntry{},
	}
	s.Mode = l.forwardingMode()
	if len(l.view.TCP.Chain) > 0 {
		s.Paths["tcp"] = l.pathEntries(&l.view.TCP, now)
	}
	if len(l.view.UDP.Chain) > 0 {
		s.Paths["udp"] = l.pathEntries(&l.view.UDP, now)
	}
	if st := l.ts.status; st != nil {
		s.Tailscale.BackendState = st.BackendState
		s.Tailscale.Path = "unknown"
		if p, ok := st.Peer(l.cfg.TailnetPeer); ok {
			s.Tailscale.Path = "direct"
			if p.CurAddr == "" {
				s.Tailscale.Path = "derp"
			}
			if !p.LastHandshake.IsZero() {
				s.Tailscale.HandshakeAgeS = i64(int64(now.Sub(p.LastHandshake).Seconds()))
			}
		}
	}
	s.Tailscale.ControlHealth = l.ctlHealth.String()
	if l.ctl != nil && l.ctlStarted {
		cm := &state.CtlMachine{State: l.ctl.StateName(), Step: l.ctl.Step}
		if l.ctl.Pending != nil {
			cm.Pending = l.ctl.Pending.Tag
		}
		s.CtlMachine = cm
	}
	us := l.utri.Status()
	s.Utri = state.Utri{PID: us.PID, State: us.State, Leases: us.Leases, OpenFlows: us.OpenFlows}
	c := &s.Counters
	c.Switches, c.FailOpenCount, c.Probes, c.ProbeBytes, c.ProbeErrors = l.ctr.switches, l.ctr.failOpen, l.ctr.probes, l.ctr.probeBytes, l.ctr.probeErrors
	c.DiscardedStale = l.ctr.discarded
	c.FailuresByClass = copyMap(l.ctr.byClass)
	s.Outbound = state.Outbound{XrayGen: l.statsGen, Uplink: copyMap(l.outUp), Down: copyMap(l.outDn)}
	s.Mem = l.memSnapshot()
	s.WG = l.wgSnapshot()
	s.Speed = l.speedSnapshot(now)
	s.Process = state.Process{UptimeS: int64(now.Sub(l.started).Seconds()), RSSKB: l.selfRSSKB()}
	return s
}

func copyMap(m map[string]int64) map[string]int64 {
	if m == nil {
		return nil
	}
	o := make(map[string]int64, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}
