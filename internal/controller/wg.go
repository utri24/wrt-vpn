package controller

// The owner side of the wg path. The owner makes every decision; one tunnel job
// at a time (class clsWG) only reads or acts.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// Deadlines of the tunnel jobs. Check and open include about 1 s of slack
// over the wgtun budgets: a killed command may outlive its deadline a little.
// A carried open has wgtun.CarriedExtra more.
const (
	// Check, Ensure, Check.
	wgCheckTimeout = wgtun.CheckBudget + wgtun.EnsureBudget + wgtun.CheckBudget + time.Second
	// Open, Check.
	wgOpenTimeout   = wgtun.OpenBudget + wgtun.CheckBudget + time.Second
	wgVerifyTimeout = 8 * time.Second
	wgProbeTimeout  = 6 * time.Second
)

// wgGraceKey is the timer of the end of a repair grace.
const wgGraceKey = "wg-grace"

type wgJob uint8

const (
	wgIdle wgJob = iota
	wgCheck
	wgVerify
	wgOpen
)

// wgRes is the outcome of one tunnel job.
type wgRes struct {
	status  wgtun.Status // check, open
	flow    wgtun.Flow   // open
	openErr error
	wanErr  error // verify
	probed  bool  // verify ran a data probe
	probe   health.Observation
}

// wgState is the owner's record of the tunnel.
type wgState struct {
	tag    string
	job    wgJob
	due    bool // a check is wanted
	first  bool // a check has finished
	seen   bool // a check told whether the tunnel is complete
	ready  bool // the last such check found it complete
	status wgtun.Status
	// rejected is why the path is not eligible now ("": it is); reported is
	// the last value written to the event ring.
	rejected, reported string

	policy     planner.WGPolicy
	attempted  netip.Addr // hub address of the last open or the adopted flow
	since      time.Time  // the first definitive check
	openedAt   time.Time
	passedAt   time.Time // last passing verify probe
	port       int
	flowPort   int // of the last successful open; 0 once found on the carrier
	opens      int64
	lastReason string
	lastMethod wgtun.Method // of the last open
	wanSig     string
	wanSeq     uint64 // counts uplink changes; a verify of an older one is void
	verifySeq  uint64
	wanHeld    bool
	noTools    bool
	graceUntil time.Time
	probes     map[string]uint64 // net -> Seq of the path's probe in flight
	retired    map[uint64]bool   // probes of an old flow still to return
}

func newWGState(cfg *config.Config) *wgState {
	for _, p := range cfg.Paths {
		if p.Gate == config.GateWG && cfg.WG != nil {
			return &wgState{tag: p.Tag, probes: map[string]uint64{}, retired: map[uint64]bool{},
				policy: planner.WGPolicy{Carrier: cfg.WG.CarrierPort != 0}}
		}
	}
	return nil
}

// wgStart rejects the path until a check found the tunnel complete. A path
// that is already selected gets the grace of a repair for that first check.
func (l *Loop) wgStart(now time.Time) {
	w := l.wg
	if w == nil {
		return
	}
	w.due = true
	w.rejected = "not checked yet"
	w.reported = w.rejected
	l.view.KernelRejected = map[string]string{w.tag: w.rejected}
	l.view.Repair = &planner.Repair{Tag: w.tag, Until: now.Add(planner.WGGrace)}
	w.graceUntil = l.view.Repair.Until
	l.sched.Add(wgGraceKey, w.graceUntil, nil)
}

// wgTick runs every reconcile: the WAN fingerprint (whatever wan_restart
// says), then the next tunnel job.
func (l *Loop) wgTick(now time.Time) {
	w := l.wg
	if w == nil {
		return
	}
	if l.d.WANSig != nil && l.d.WGW != nil {
		if sig := l.d.WANSig(); sig != "" {
			if w.wanSig != "" && w.wanSig != sig {
				l.wgUplinkChanged(now)
			}
			w.wanSig = sig
		}
	}
	l.wgCheckNow(now)
}

func (l *Loop) wgUplinkChanged(now time.Time) {
	l.wg.wanSeq++
	l.wg.policy.Raise(planner.WGWANChange, now)
}

func (l *Loop) wgCheckNow(now time.Time) {
	if l.wg == nil {
		return
	}
	l.wg.due = true
	l.wgKick(now)
}

// wgProbeReady: the data probe needs a guard and a wg route the current Xray
// generation validated.
func (l *Loop) wgProbeReady() bool {
	return l.wg.status.Guard == wgtun.OK && l.outboundsOK && l.disabled[l.wg.tag] == ""
}

// wgKick starts the next job when none runs: a verify for a due reason goes
// ahead of a wanted check. It then brings the gates up to date.
func (l *Loop) wgKick(now time.Time) {
	w := l.wg
	// On shutdown a job is dropped at once: starting another would not end.
	if w.job == wgIdle && l.d.WGR != nil && l.runCtx.Err() == nil {
		reason, due := planner.WGReason(0), false
		if l.d.WGW != nil {
			reason, due = w.policy.Due(now, l.wgProbeReady())
		}
		switch {
		case due:
			l.wgStartVerify(reason, now)
		case w.due:
			l.wgStartCheck()
		}
	}
	l.wgGates(now)
}

func (l *Loop) wgSubmit(kind wgJob, run func(ctx context.Context) *wgRes) {
	l.wg.job = kind
	l.submit(job{cls: clsWG, kind: resWG, gen: l.gen, ctx: l.runCtx, run: func(ctx context.Context) workResult {
		return workResult{wg: run(ctx)}
	}})
}

func (l *Loop) wgStartCheck() {
	l.wg.due = false
	rd, wr := l.d.WGR, l.d.WGW
	l.wgSubmit(wgCheck, func(ctx context.Context) *wgRes {
		c, cancel := context.WithTimeout(ctx, wgCheckTimeout)
		defer cancel()
		st, _ := rd.Check(c) // what could not be read is Unknown
		if wr != nil && (st.Guard == wgtun.Missing || st.Rules == wgtun.Missing || st.Route == wgtun.Missing) {
			_ = wr.Ensure(c) // the second check tells whether it worked
			st, _ = rd.Check(c)
		}
		return &wgRes{status: st}
	})
}

func (l *Loop) wgStartVerify(reason planner.WGReason, now time.Time) {
	l.wgGrace(now)
	l.wg.verifySeq = l.wg.wanSeq
	wan, url, probeData, genCtx := l.d.WGWAN, l.cfg.ControlDest, reason.NeedsProbe(), l.genCtx
	act := planner.ProbeAction{Net: planner.NetTCP, Path: l.wg.tag, Gen: l.view.Gen}
	l.wgSubmit(wgVerify, func(ctx context.Context) *wgRes {
		ctx, cancel := context.WithTimeout(ctx, wgVerifyTimeout)
		defer cancel()
		res := &wgRes{probed: probeData}
		done := make(chan struct{})
		if probeData {
			go func() {
				defer close(done)
				c, cancel := context.WithTimeout(genCtx, wgProbeTimeout)
				defer cancel()
				res.probe = l.probeOnce(c, act)
			}()
		} else {
			close(done)
		}
		if wan != nil {
			res.wanErr = wan(ctx, url)
		}
		<-done
		return res
	})
}

func (l *Loop) wgStartOpen(reason planner.WGReason, now time.Time) {
	w := l.wg
	w.policy.Started(now)
	method, timeout := w.policy.Method(), wgOpenTimeout
	if method == wgtun.Carried {
		timeout += wgtun.CarriedExtra
	}
	w.lastMethod = method
	w.lastReason = reason.String()
	if w.status.AddressFile == wgtun.OK {
		w.attempted = w.status.Address
	}
	l.wgGrace(now)
	rd, wr := l.d.WGR, l.d.WGW
	l.wgSubmit(wgOpen, func(ctx context.Context) *wgRes {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res := &wgRes{}
		res.flow, res.openErr = wr.Open(c, reason.String(), method)
		res.status, _ = rd.Check(c)
		return res
	})
}

// wgGrace starts the grace of a repair of the selected path, unless one is
// running. It ends WGGrace after the confirmation time, the earlier one when
// both nets are on the path, and is not extended within a round.
func (l *Loop) wgGrace(now time.Time) {
	w := l.wg
	if l.view.Repair != nil {
		return
	}
	selected := false
	var until time.Time
	for _, ns := range []*planner.NetView{&l.view.TCP, &l.view.UDP} {
		if ns.Selected != w.tag {
			continue
		}
		selected = true
		r := ns.Round
		if !ns.DownSince.IsZero() || r != nil && r.Kind == planner.RoundFailover && r.ConfirmDone {
			return // already confirmed down
		}
		var end time.Time
		if r != nil && r.Kind == planner.RoundFailover {
			end = r.ConfirmAt.Add(planner.WGGrace)
		} else if l.wgFailing(ns) {
			end = now.Add(planner.ConfirmDelay + planner.WGGrace) // a round is about to open
		}
		if r != nil && r.OpenedAt.Before(w.graceUntil) && (end.IsZero() || w.graceUntil.Before(end)) {
			end = w.graceUntil
		}
		if !end.IsZero() && (until.IsZero() || end.Before(until)) {
			until = end
		}
	}
	if !selected {
		return
	}
	if until.IsZero() {
		until = now.Add(planner.WGGrace)
	}
	l.view.Repair = &planner.Repair{Tag: w.tag, Until: until}
	w.graceUntil = until
	l.sched.Add(wgGraceKey, until, nil)
}

// wgFailing reports that the newest result of the path on ns is down.
func (l *Loop) wgFailing(ns *planner.NetView) bool {
	for _, p := range ns.Chain {
		if p.Tag == l.wg.tag {
			o, ok := p.Ledger.Latest()
			return ok && health.CountsAsDown(o) && o.Gen.Same(l.gen)
		}
	}
	return false
}

// wgGraceOver: a repair that outlasts its grace counts as a rejection for the
// path's own round too.
func (l *Loop) wgGraceOver(now time.Time) {
	if w := l.wg; w != nil && w.rejected != "" && l.view.Repair != nil && !now.Before(l.view.Repair.Until) {
		l.view.RejectKernel(w.tag, now)
		l.touch()
	}
}

// wgGates derives the path's eligibility from the tunnel state and the job.
func (l *Loop) wgGates(now time.Time) {
	w := l.wg
	if w.first && w.job != wgVerify && w.job != wgOpen {
		l.view.Repair = nil
	}
	lasting := "" // the reason reported: a verify alone is not a change
	switch {
	case w.job == wgOpen:
		lasting = "tunnel reopening"
	case !w.ready && !w.seen:
		lasting = "not checked yet"
	case !w.ready && w.status.Tools == wgtun.Missing:
		lasting = "tunnel tools missing"
	case !w.ready:
		lasting = "tunnel incomplete"
	}
	why := lasting
	if why == "" && w.job == wgVerify {
		why = "tunnel check in progress"
	}
	entered := w.rejected == "" && why != ""
	w.rejected = why
	if why == "" {
		delete(l.view.KernelRejected, w.tag)
	} else {
		if l.view.KernelRejected == nil {
			l.view.KernelRejected = map[string]string{}
		}
		l.view.KernelRejected[w.tag] = why
	}
	if entered {
		l.view.RejectKernel(w.tag, now)
	}
	if lasting != w.reported {
		w.reported = lasting
		ev := state.Event{Kind: state.KindError, Path: w.tag, Reason: "wg-rejected", Detail: lasting}
		if lasting == "" {
			ev = state.Event{Kind: state.KindInfo, Path: w.tag, Reason: "wg-ready"}
		}
		l.event(ev)
		l.touch()
	}
}

// wgRejection is why tag may not be probed now ("" when it may, or when tag is
// not the wg path).
func (l *Loop) wgRejection(tag string) string {
	if l.wg == nil || l.wg.tag != tag {
		return ""
	}
	return l.wg.rejected
}

func (l *Loop) onWG(r workResult, now time.Time) {
	w := l.wg
	kind := w.job
	w.job = wgIdle
	if !r.cancelled && r.wg != nil {
		switch kind {
		case wgCheck:
			w.first = true
			l.wgStatus(r.wg.status, now)
		case wgVerify:
			l.wgVerified(r, now)
		case wgOpen:
			w.first = true
			l.wgOpened(r.wg, now)
		}
	}
	if w.job == wgIdle {
		l.wgKick(now)
	} else {
		l.wgGates(now)
	}
}

// wgStatus applies a check and raises what it shows. A property that could
// not be read changes nothing.
func (l *Loop) wgStatus(st wgtun.Status, now time.Time) {
	w := l.wg
	w.status = st
	switch st.Tools {
	case wgtun.Missing:
		if !w.noTools {
			w.noTools = true
			l.alert("", "wg-unavailable", w.tag+": a tunnel command or the kernel module is missing")
		}
	case wgtun.OK:
		w.noTools = false
		w.policy.ToolsPresent()
	}
	missing := false
	for _, s := range []wgtun.State{st.Tools, st.Link, st.Up, st.Peer, st.AddressFile, st.EndpointMatch, st.Rules, st.Route, st.Guard} {
		missing = missing || s == wgtun.Missing
	}
	if !st.Complete() && !missing {
		return
	}
	w.ready = st.Complete()
	first := !w.seen
	if first {
		w.seen, w.since = true, now
	}
	if st.ListenPort != 0 {
		w.port = st.ListenPort
	}
	if l.d.WGW == nil {
		return
	}
	// The live flow is back on the loopback: evidence against the method that
	// made it, once.
	if w.flowPort != 0 && st.ListenPort == w.flowPort && st.Endpoint.Addr().IsLoopback() {
		w.flowPort = 0
		w.policy.Returned()
	}
	switch {
	case first && w.ready && st.Handshake > 0 && st.Handshake < planner.WGAdoptBelow:
		w.openedAt, w.attempted = now.Add(-st.Handshake), st.Address
	case first:
		if w.opens == 0 { // nothing opened yet
			w.policy.Raise(planner.WGStart, now)
		}
	case st.Link == wgtun.Missing || st.Up == wgtun.Missing || st.Peer == wgtun.Missing ||
		st.EndpointMatch == wgtun.Missing && st.Address == w.attempted:
		w.policy.Raise(planner.WGBroken, now)
	}
	if st.AddressFile == wgtun.OK && w.attempted.IsValid() && st.Address != w.attempted {
		w.policy.Raise(planner.WGAddressChange, now)
	}
	if st.Up == wgtun.OK && st.Peer == wgtun.OK {
		last := w.openedAt
		if w.passedAt.After(last) {
			last = w.passedAt
		}
		if st.Handshake > 0 && now.Add(-st.Handshake).After(last) {
			last = now.Add(-st.Handshake)
		}
		if last.IsZero() {
			last = w.since
		}
		if now.Sub(last) > planner.WGStaleAfter {
			w.policy.Raise(planner.WGStaleHandshake, now)
		}
	}
}

// wgVerified decides after a verify whether to open.
func (l *Loop) wgVerified(r workResult, now time.Time) {
	w := l.wg
	if !r.gen.Same(l.gen) || w.verifySeq != w.wanSeq {
		return // the reason stays; verify again
	}
	if r.wg.wanErr != nil {
		w.policy.Hold(now)
		if !w.wanHeld {
			w.wanHeld = true
			l.event(state.Event{Kind: state.KindError, Path: w.tag, Reason: "wg-wan-down", Detail: "WAN check failed; tunnel not reopened"})
		}
		return
	}
	w.wanHeld = false
	reason, due := w.policy.Due(now, l.wgProbeReady())
	if !due {
		return
	}
	if reason.NeedsProbe() {
		switch {
		case !r.wg.probed:
			return
		case r.wg.probe.Class == health.ClassOK || r.wg.probe.Class == health.ClassTarget:
			w.policy.ProbePassed(now)
			w.passedAt = now
			return
		case r.wg.probe.Class == health.ClassLocal:
			w.policy.Hold(now) // the probe could not judge the tunnel
			return
		}
		w.policy.Confirmed()
	}
	l.wgStartOpen(reason, now)
}

// wgOpened applies the outcome of an open. Probes started before it ended
// belong to the old flow.
func (l *Loop) wgOpened(res *wgRes, now time.Time) {
	w := l.wg
	ok := res.openErr == nil
	w.policy.Finished(now, ok, errors.Is(res.openErr, wgtun.ErrNoTool))
	if errors.Is(res.openErr, wgtun.ErrNoHandshake) || errors.Is(res.openErr, wgtun.ErrNotMoved) {
		w.policy.CarryFailed()
	}
	w.opens++
	port := res.status.ListenPort
	if ok {
		port, w.flowPort = res.flow.Port, res.flow.Port
		w.attempted, w.openedAt, w.passedAt = res.flow.Endpoint.Addr(), res.flow.OpenedAt, time.Time{}
	}
	ev := state.Event{Kind: state.KindInfo, Path: w.tag, Reason: "wg-open",
		Detail: fmt.Sprintf("reason=%s method=%s port=%d ok=%v level=%d", w.lastReason, w.lastMethod, port, ok, w.policy.Level())}
	if !ok {
		ev.Kind = state.KindError
		ev.Detail += " error=" + res.openErr.Error()
	}
	l.event(ev)
	l.wgRetire(now)
	l.wgStatus(res.status, now)
	if ok {
		w.port = port
		l.view.ResetFlow(w.tag, now)
	}
}

// wgRetire releases the probes of the path still in flight.
func (l *Loop) wgRetire(now time.Time) {
	w := l.wg
	for _, net := range []string{planner.NetTCP, planner.NetUDP} {
		seq, ok := w.probes[net]
		if !ok {
			continue
		}
		delete(w.probes, net)
		w.retired[seq] = true
		l.view.Retire(net, w.tag, now)
		l.reply(net+"/"+w.tag, Response{Err: "probe retired: the tunnel was reopened"})
	}
}

// wgDispatched records a probe of the path.
func (l *Loop) wgDispatched(a planner.ProbeAction) {
	if l.wg != nil && a.Path == l.wg.tag {
		l.wg.probes[a.Net] = a.Seq
	}
}

// wgRetired consumes a result of the path and reports whether it is of a
// retired probe.
func (l *Loop) wgRetired(a planner.ProbeAction) bool {
	w := l.wg
	if w == nil || a.Path != w.tag {
		return false
	}
	if w.retired[a.Seq] {
		delete(w.retired, a.Seq)
		return true
	}
	if w.probes[a.Net] == a.Seq {
		delete(w.probes, a.Net)
	}
	return false
}

// wgObserved: a failed TCP probe of the path asks for a new flow.
func (l *Loop) wgObserved(o health.Observation, now time.Time) {
	w := l.wg
	if w == nil || l.d.WGW == nil || o.Path != w.tag || o.Net != planner.NetTCP || w.job == wgOpen || !health.CountsAsDown(o) {
		return
	}
	w.policy.Raise(planner.WGProbeFailure, now)
	l.wgKick(now)
}

func (l *Loop) wgReopen(rq Request, now time.Time) {
	switch {
	case l.wg == nil:
		l.respond(rq.reply, Response{Err: "no wg path in the config"})
	case l.d.WGW == nil:
		l.respond(rq.reply, Response{Err: "shadow mode: the tunnel is not written"})
	default:
		l.wgUplinkChanged(now)
		l.wgKick(now)
		l.iterate(now)
		l.respond(rq.reply, Response{OK: true})
	}
}

func (l *Loop) wgSnapshot() *state.WG {
	w := l.wg
	if w == nil {
		return nil
	}
	s := &state.WG{State: "incomplete", Port: w.port, Opens: w.opens, LastReason: w.lastReason, Level: w.policy.Level()}
	switch {
	case w.job == wgOpen:
		s.State = "opening"
	case w.job == wgVerify:
		s.State = "verifying"
	case !w.seen:
		s.State = "unknown"
	case w.ready:
		s.State = "ready"
	case w.status.Tools == wgtun.Missing:
		s.State = "unavailable"
	}
	if !w.openedAt.IsZero() {
		t := w.openedAt
		s.OpenedAt = &t
		s.Method = w.policy.Flow().String()
	}
	if w.status.Handshake > 0 {
		s.HandshakeAgeS = i64(int64(w.status.Handshake.Seconds()))
	}
	return s
}
