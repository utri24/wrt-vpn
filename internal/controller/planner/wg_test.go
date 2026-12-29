package planner

import (
	"math/rand"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

func TestWGPolicy(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	type step struct {
		s     int
		do    string // raise, due, start, ok, fail, notool, hold, pass, tools
		r     WGReason
		probe bool // due: a data probe is possible
		want  bool // due: something is due (of reason r)
	}
	raise := func(s int, r WGReason) step { return step{s: s, do: "raise", r: r} }
	due := func(s int, r WGReason) step { return step{s: s, do: "due", r: r, probe: true, want: true} }
	wait := func(s int) step { return step{s: s, do: "due", probe: true} }
	op := func(s int, do string) step { return step{s: s, do: do} }
	cases := map[string][]step{
		"nothing pending": {wait(0)},
		"back-off 0/30/60/120/300/900": {
			raise(0, WGBroken), due(0, WGBroken), op(0, "start"), op(0, "fail"),
			raise(1, WGBroken), wait(29), due(30, WGBroken), op(30, "start"), op(30, "fail"),
			raise(31, WGBroken), wait(89), due(90, WGBroken), op(90, "start"), op(90, "fail"),
			raise(91, WGBroken), wait(209), due(210, WGBroken), op(210, "start"), op(210, "fail"),
			raise(211, WGBroken), wait(509), due(510, WGBroken), op(510, "start"), op(510, "fail"),
			raise(511, WGBroken), wait(900), wait(1409), due(1410, WGBroken), op(1410, "start"), op(1410, "fail"),
			// A pending failure keeps the level: still 900 s.
			raise(1411, WGBroken), wait(2100), wait(2309), due(2310, WGBroken),
		},
		"a success counts too": {
			raise(0, WGStart), op(0, "start"), op(0, "ok"),
			raise(1, WGProbeFailure), wait(29), due(30, WGProbeFailure),
		},
		"a change's open counts": {
			raise(0, WGAddressChange), op(0, "start"), op(0, "ok"),
			raise(1, WGBroken), wait(29), due(30, WGBroken),
		},
		"ten quiet minutes start over": {
			raise(0, WGBroken), op(0, "start"), op(0, "fail"),
			raise(30, WGBroken), op(30, "start"), op(30, "ok"),
			raise(630, WGBroken), due(630, WGBroken), op(630, "start"), op(630, "ok"),
			raise(631, WGBroken), wait(659), due(660, WGBroken),
		},
		"a change resets at most once per 30 s": {
			raise(0, WGBroken), op(0, "start"), op(0, "fail"),
			raise(1, WGBroken), wait(2), raise(2, WGWANChange), due(2, WGWANChange), op(2, "start"), op(2, "ok"),
			// Consumed; the next one within 30 s does not reset.
			wait(3), raise(10, WGWANChange), wait(31), due(32, WGWANChange), op(32, "start"), op(32, "ok"),
			raise(33, WGAddressChange), due(33, WGAddressChange),
		},
		"address change reported first": {
			raise(0, WGProbeFailure), raise(0, WGStart), raise(0, WGAddressChange), due(0, WGAddressChange),
		},
		"probe reasons wait for a probe": {
			raise(0, WGProbeFailure), {s: 0, do: "due"}, raise(1, WGBroken),
			{s: 1, do: "due", r: WGBroken, want: true},
		},
		"a passing probe dismisses its reasons only": {
			raise(0, WGProbeFailure), raise(0, WGStaleHandshake), op(1, "pass"), wait(1),
			raise(2, WGProbeFailure), raise(2, WGBroken), op(3, "pass"), due(3, WGBroken),
		},
		"success drops the old flow's failures": {
			raise(0, WGStart), op(0, "start"), raise(1, WGProbeFailure), op(2, "ok"), wait(600),
		},
		"WAN check failed": {
			raise(0, WGBroken), due(0, WGBroken), op(0, "hold"), wait(29), due(30, WGBroken),
			op(30, "start"), op(30, "fail"), raise(31, WGBroken), wait(59), due(60, WGBroken),
		},
		"missing command": {
			raise(0, WGStart), op(0, "start"), op(0, "notool"),
			raise(1, WGBroken), wait(899), raise(899, WGWANChange), wait(899), due(900, WGWANChange),
		},
		"command installed": {
			raise(0, WGStart), op(0, "start"), op(0, "notool"), raise(1, WGBroken), op(5, "tools"), due(30, WGBroken),
		},
	}
	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			var p WGPolicy
			for i, s := range steps {
				now := at(s.s)
				switch s.do {
				case "raise":
					p.Raise(s.r, now)
				case "due":
					r, ok := p.Due(now, s.probe)
					if ok != s.want || ok && r != s.r {
						t.Fatalf("step %d at %ds: due=%v %v, want %v %v (level %d, not before %v)",
							i, s.s, ok, r, s.want, s.r, p.Level(), p.NotBefore().Sub(t0))
					}
				case "start":
					p.Started(now)
				case "ok":
					p.Finished(now, true, false)
				case "fail":
					p.Finished(now, false, false)
				case "notool":
					p.Finished(now, false, true)
				case "hold":
					p.Hold(now)
				case "pass":
					p.ProbePassed(now)
				case "tools":
					p.ToolsPresent()
				}
			}
		})
	}
}

func TestWGMethod(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	const d, c = wgtun.Direct, wgtun.Carried
	cases := map[string]struct {
		steps []string
		next  wgtun.Method
		flow  wgtun.Method
	}{
		"zero value":                        {nil, d, d},
		"confirmed failure of a direct":     {[]string{"start", "ok", "confirm"}, c, d},
		"confirmed again before an open":    {[]string{"start", "ok", "confirm", "confirm"}, c, d},
		"a success changes only the flow":   {[]string{"confirm", "start", "ok"}, c, c},
		"confirmed failure of a carried":    {[]string{"confirm", "start", "ok", "confirm"}, d, c},
		"no handshake":                      {[]string{"confirm", "start", "fail", "nohandshake"}, d, d},
		"no handshake, carried flow before": {[]string{"confirm", "start", "ok", "start", "nohandshake"}, d, c},
		// A local failure leaves the old flow; the next failure of it points
		// to the same method.
		"early local failure":             {[]string{"start", "ok", "confirm", "start", "fail"}, c, d},
		"early local failure, then again": {[]string{"start", "ok", "confirm", "start", "fail", "confirm"}, c, d},
		"no tools":                        {[]string{"confirm", "start", "notool", "tools"}, c, d},
		"address and uplink changes":      {[]string{"confirm", "start", "ok", "address", "uplink", "start"}, c, c},
		"broken":                          {[]string{"confirm", "start", "ok", "broken", "start", "fail"}, c, c},
		"passed probe":                    {[]string{"start", "ok", "pass"}, d, d},
		"hold":                            {[]string{"confirm", "hold"}, c, d},
		"carried flow back on carrier":    {[]string{"confirm", "start", "ok", "returned"}, d, c},
		"direct flow on the carrier":      {[]string{"start", "ok", "confirm", "returned"}, c, d},
	}
	for name, tc := range cases {
		for _, carrier := range []bool{true, false} {
			p := WGPolicy{Carrier: carrier}
			for i, s := range tc.steps {
				now := t0.Add(time.Duration(i) * time.Minute)
				switch s {
				case "start":
					p.Started(now)
				case "ok":
					p.Finished(now, true, false)
				case "fail":
					p.Finished(now, false, false)
				case "notool":
					p.Finished(now, false, true)
				case "tools":
					p.ToolsPresent()
				case "confirm":
					p.Confirmed()
				case "returned":
					p.Returned()
				case "nohandshake":
					p.CarryFailed()
				case "address":
					p.Raise(WGAddressChange, now)
				case "uplink":
					p.Raise(WGWANChange, now)
				case "broken":
					p.Raise(WGBroken, now)
				case "pass":
					p.ProbePassed(now)
				case "hold":
					p.Hold(now)
				default:
					t.Fatalf("unknown step %q", s)
				}
			}
			next, flow := tc.next, tc.flow
			if !carrier {
				next, flow = d, d
			}
			if got := p.Method(); got != next {
				t.Errorf("%s (carrier %v): next %v, want %v", name, carrier, got, next)
			}
			// Without a carrier no confirmation can lead to a carried flow.
			if got := p.Flow(); got != flow {
				t.Errorf("%s (carrier %v): flow %v, want %v", name, carrier, got, flow)
			}
		}
	}
}

// newWG is a harness whose first path, selected on both nets, is a wg path.
func newWG(t *testing.T) *hh {
	t.Helper()
	cfg := mustCfg(t)
	cfg.Paths = append([]config.Path{{Tag: "wg", Gate: config.GateWG, UDPProbePort: 19254}}, cfg.Paths...)
	v := NewView(cfg, health.Gen{Xray: "100", Endpoint: 1}, rand.New(rand.NewSource(1)))
	v.KernelRejected = map[string]string{}
	return &hh{t: t, v: v, now: t0}
}

func (h *hh) reject(tag string) {
	h.v.KernelRejected[tag] = "tunnel incomplete"
	h.v.RejectKernel(tag, h.now)
}

// wgFails opens a failover round on the selected wg path: its probe fails and
// the candidates that were asked pass.
func (h *hh) wgFails() {
	h.step()
	h.tcp("wg", health.ClassPath)
	h.step()
	if h.v.TCP.Round == nil {
		h.t.Fatal("no round")
	}
	h.tcp("ts-exit", health.ClassOK)
}

// During a repair the selected path's round decides nothing; at the end of the
// grace it switches to the passing candidate at once.
func TestWGRepairGrace(t *testing.T) {
	h := newWG(t)
	h.wgFails()
	h.v.Repair = &Repair{Tag: "wg", Until: t0.Add(30 * time.Second)}
	h.reject("wg")
	for _, at := range []time.Duration{1, 15, 29} {
		h.at(at * time.Second)
		acts := h.step()
		if len(switches(acts, NetTCP)) != 0 || len(of[CloseRound](acts)) != 0 || len(probeSet(acts, NetTCP, ReasonConfirm)) != 0 {
			t.Fatalf("decided during the grace at %ds: %v", at, acts)
		}
	}
	h.at(30 * time.Second)
	h.v.RejectKernel("wg", h.now)
	sw := switches(h.step(), NetTCP)
	if len(sw) != 1 || sw[0].To != "ts-exit" {
		t.Fatalf("switches %v", sw)
	}
}

// A rejection during an open round completes its confirmation as down.
func TestWGRejectDuringRound(t *testing.T) {
	h := newWG(t)
	h.wgFails()
	h.at(time.Second)
	h.reject("wg")
	sw := switches(h.step(), NetTCP)
	if len(sw) != 1 || sw[0].To != "ts-exit" {
		t.Fatalf("switches %v", sw)
	}
}

// A held round whose confirmation is re-armed does not wait for a probe of the
// rejected path.
func TestWGRejectedNeedsNoConfirmationProbe(t *testing.T) {
	h := newWG(t)
	h.wgFails()
	h.reject("wg")
	h.v.Apply(RestartRound{Net: NetTCP, ID: h.v.TCP.Round.ID, At: h.now.Add(time.Minute), KeepResults: true}, h.now)
	sw := switches(h.step(), NetTCP)
	if len(sw) != 1 || sw[0].To != "ts-exit" {
		t.Fatalf("switches %v", sw)
	}
}

// A rejection drops the path's burst and no new one starts, so it cannot win
// or be waited for.
func TestWGRejectDuringBurst(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.step()
	h.tcp("wg", health.ClassOK)
	if h.v.TCP.burstFor("wg") == nil {
		t.Fatal("no burst")
	}
	h.reject("wg")
	if h.v.TCP.burstFor("wg") != nil {
		t.Fatal("burst kept")
	}
	h.tcp("wg", health.ClassOK) // a probe that was already in flight
	if h.v.TCP.burstFor("wg") != nil {
		t.Fatal("burst on a rejected path")
	}
}

func TestWGUDPReturnSkipsRejected(t *testing.T) {
	for name, held := range map[string]bool{"rejected": false, "under repair": true} {
		t.Run(name, func(t *testing.T) {
			h := newWG(t)
			h.step()
			h.obs(NetUDP, "wg", health.ClassOK, "")
			h.v.KernelRejected["wg"] = "tunnel reopening"
			if held {
				h.v.Repair = &Repair{Tag: "wg", Until: t0.Add(time.Minute)}
			}
			if got := h.v.udpReturnTarget(&h.v.UDP, h.now); got != "ts-exit" {
				t.Fatalf("return to %s", got)
			}
			// Nothing eligible: the last fallback still avoids the rejected path.
			for _, p := range h.v.UDP.Chain {
				if p.Tag != "wg" {
					p.GateRejected("x")
				}
				p.State = health.Unavailable
			}
			if got := h.v.udpReturnTarget(&h.v.UDP, h.now); got != "ts-exit" {
				t.Fatalf("fallback %s", got)
			}
			// Both paths a kernel check can reject: the next one, which the config
			// guarantees.
			h.v.KernelRejected["ts-exit"] = "x"
			if got := h.v.udpReturnTarget(&h.v.UDP, h.now); got != "ts-nano" {
				t.Fatalf("fallback with ts-exit rejected %s", got)
			}
		})
	}
}

func TestWGNoProbeWhileRejected(t *testing.T) {
	h := newWG(t)
	h.reject("wg")
	for i := 0; i < 200; i++ {
		h.at(time.Duration(i) * 5 * time.Second)
		for _, p := range of[ProbeAction](h.step()) {
			if p.Path == "wg" {
				t.Fatalf("probe %+v", p)
			}
			h.obs(p.Net, p.Path, health.ClassOK, "")
		}
	}
}

func TestWGResetFlow(t *testing.T) {
	h := newWG(t)
	h.wgFails()
	h.at(time.Second)
	h.v.ResetFlow("wg", h.now)
	if _, ok := h.v.TCP.path("wg").Ledger.Latest(); ok {
		t.Fatal("evidence kept")
	}
	if r := h.v.TCP.Round; r.ConfirmDone || !r.ConfirmAt.Equal(h.now) {
		t.Fatalf("round %+v", r)
	}
	if !probeSet(h.step(), NetTCP, ReasonConfirm)["wg"] {
		t.Fatal("no confirmation at once")
	}

	// Unselected: the recovery probe comes early, at most once per gap.
	h = newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.v.TCP.NextRecovery = t0.Add(time.Hour)
	h.v.ResetFlow("wg", h.now)
	if !h.v.TCP.recoveryDue().Equal(t0) {
		t.Fatalf("recovery at %v", h.v.TCP.recoveryDue())
	}
	h.v.TCP.recoverAt = time.Time{} // consumed by the tick
	h.at(30 * time.Second)
	for range 2 { // inside the gap it waits for the end; another one changes nothing
		h.v.ResetFlow("wg", h.now)
		if !h.v.TCP.recoveryDue().Equal(t0.Add(EarlyRecoveryMinGap)) {
			t.Fatalf("second early recovery at %v", h.v.TCP.recoveryDue())
		}
		h.at(40 * time.Second)
	}
	// The gap counts from the postponed one.
	h.at(EarlyRecoveryMinGap + 10*time.Second)
	h.v.TCP.recoverAt = time.Time{}
	h.v.ResetFlow("wg", h.now)
	if !h.v.TCP.recoveryDue().Equal(t0.Add(2 * EarlyRecoveryMinGap)) {
		t.Fatalf("third early recovery at %v", h.v.TCP.recoveryDue())
	}
}

func TestWGRetire(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.step()
	if h.v.TCP.RecoveryOpen == 0 || !h.v.TCP.busy("wg") {
		t.Fatal("no recovery probe")
	}
	open := h.v.TCP.RecoveryOpen
	h.v.Retire(NetTCP, "wg", h.now)
	h.v.Retire(NetTCP, "wg", h.now)
	if h.v.TCP.busy("wg") || h.v.TCP.RecoveryOpen != open-1 {
		t.Fatalf("in flight %v, open %d", h.v.TCP.busy("wg"), h.v.TCP.RecoveryOpen)
	}
}

// Recovery probes of other paths that end after the open must not push the
// early probe of the new flow away.
func TestWGResetFlowKeepsEarlyRecoveryAcrossBatch(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.reject("wg")
	probes := probeSet(h.step(), NetTCP, ReasonRecovery)
	if !probes["ts-exit"] || !probes["ts-nano"] || probes["wg"] {
		t.Fatalf("starting recovery probes: %v", probes)
	}
	h.at(time.Second)
	delete(h.v.KernelRejected, "wg")
	h.v.ResetFlow("wg", h.now)
	h.at(2 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	h.tcp("ts-nano", health.ClassPath)
	if !probeSet(h.step(), NetTCP, ReasonRecovery)["wg"] {
		t.Fatalf("no early probe of wg, next recovery at %v", h.v.TCP.NextRecovery)
	}
}

// The same inside the gap: the postponed request survives the running batch.
func TestWGPostponedRecoveryAcrossBatch(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.v.TCP.LastEarlyRecovery = h.now
	h.reject("wg")
	h.step()
	h.at(30 * time.Second)
	delete(h.v.KernelRejected, "wg")
	h.v.ResetFlow("wg", h.now)
	h.at(31 * time.Second)
	h.tcp("ts-exit", health.ClassPath)
	h.tcp("ts-nano", health.ClassPath)
	if probeSet(h.step(), NetTCP, ReasonRecovery)["wg"] {
		t.Fatal("early probe inside the gap")
	}
	h.at(EarlyRecoveryMinGap)
	if !probeSet(h.step(), NetTCP, ReasonRecovery)["wg"] {
		t.Fatalf("no postponed probe of wg, next recovery at %v", h.v.TCP.NextRecovery)
	}
}

// A switch to another path below wg keeps the postponed request; one to wg
// itself drops it.
func TestWGPostponedRecoveryAcrossSwitch(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "proxy-welcome"
	h.v.TCP.LastEarlyRecovery, h.v.TCP.NextRecovery = h.now, t0.Add(time.Hour)
	h.at(30 * time.Second)
	h.v.ResetFlow("wg", h.now)
	h.at(40 * time.Second)
	h.v.Apply(Switch{Net: NetTCP, From: "proxy-welcome", To: "ts-exit"}, h.now)
	if !h.v.TCP.recoveryDue().Equal(t0.Add(EarlyRecoveryMinGap)) {
		t.Fatalf("recovery at %v", h.v.TCP.recoveryDue())
	}
	h.at(EarlyRecoveryMinGap)
	if !probeSet(h.step(), NetTCP, ReasonRecovery)["wg"] {
		t.Fatal("no postponed probe of wg")
	}
	h.v.TCP.recoverBy(h.now)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "wg"}, h.now)
	if !h.v.TCP.recoverAt.IsZero() {
		t.Fatal("request kept on the first path")
	}
}

// In fail-open the next round comes early in the same way.
func TestWGResetFlowInFailOpen(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = h.v.Cfg.FailOpen
	for _, tc := range []struct{ at, next, want time.Duration }{
		{0, 65 * time.Second, 0},                                  // at once
		{35 * time.Second, 65 * time.Second, EarlyRecoveryMinGap}, // waits for the gap
		{40 * time.Second, 50 * time.Second, 50 * time.Second},    // never later than planned
	} {
		h.at(tc.at)
		h.v.TCP.NextFailOpenRound = t0.Add(tc.next)
		h.v.ResetFlow("wg", h.now)
		if got := h.v.TCP.NextFailOpenRound.Sub(t0); got != tc.want {
			t.Fatalf("reset at %v: round at %v, want %v", tc.at, got, tc.want)
		}
	}
}

// One UDP timeout moves UDP off a wg path that TCP has left and finds down;
// otherwise it takes UDPTimeoutN.
func TestWGUDPTimeoutThreshold(t *testing.T) {
	down := func(class health.Class) func(h *hh) {
		return func(h *hh) { h.tcp("wg", class) }
	}
	state := func(s health.State) func(h *hh) {
		return func(h *hh) { h.v.TCP.path("wg").State = s }
	}
	cases := map[string]struct {
		onWG bool // TCP is still on wg
		tcp  func(h *hh)
		want int
	}{
		"failed, no result":   {false, state(health.Failed), UDPTimeoutN},
		"back-off, no result": {false, state(health.Backoff), UDPTimeoutN},
		"newest is down":      {false, down(health.ClassPath), 1},
		"newest is unknown":   {false, down(health.ClassUnknown), 1},
		"newest is ok":        {false, down(health.ClassOK), UDPTimeoutN},
		"newest is target":    {false, down(health.ClassTarget), UDPTimeoutN},
		"failed, then alive":  {false, func(h *hh) { h.tcp("wg", health.ClassTarget); h.v.TCP.path("wg").State = health.Failed }, UDPTimeoutN},
		"failed, then local":  {false, func(h *hh) { h.tcp("wg", health.ClassPath); h.tcp("wg", health.ClassLocal) }, UDPTimeoutN},
		"no evidence":         {false, func(*hh) {}, UDPTimeoutN},
		"old generation":      {false, func(h *hh) { h.tcp("wg", health.ClassPath); h.v.Gen.Xray = "101" }, UDPTimeoutN},
		"tcp healthy on wg":   {true, down(health.ClassOK), UDPTimeoutN},
		"tcp down, still on":  {true, down(health.ClassPath), 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newWG(t)
			if !tc.onWG {
				h.v.TCP.Selected = "ts-exit"
			}
			tc.tcp(h)
			got := 0
			for n := 1; n <= UDPTimeoutN && got == 0; n++ {
				h.obs(NetUDP, "wg", health.ClassUnknown, UDPTimeoutReason)
				for _, o := range of[OpenRound](h.step()) {
					if o.Net == NetUDP && o.Kind == RoundUDPTimeout {
						got = n
					}
				}
			}
			if got != tc.want {
				t.Fatalf("round after %d timeouts, want %d", got, tc.want)
			}
		})
	}
}

// Another path keeps its threshold, whatever TCP found about it.
func TestWGUDPTimeoutThresholdOtherPath(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected, h.v.UDP.Selected = "ts-nano", "ts-exit"
	h.v.TCP.path("ts-exit").State = health.Failed
	h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	for _, o := range of[OpenRound](h.step()) {
		if o.Net == NetUDP {
			t.Fatalf("round %+v", o)
		}
	}
}

// After UDP left on one timeout it returns only by a whole burst.
func TestWGUDPReturnsByBurstOnly(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "ts-exit"
	h.tcp("wg", health.ClassPath)
	h.obs(NetUDP, "wg", health.ClassUnknown, UDPTimeoutReason)
	h.step()
	h.obs(NetUDP, "ts-exit", health.ClassOK, "")
	if s := switches(h.step(), NetUDP); len(s) != 1 || s[0].To != "ts-exit" {
		t.Fatalf("switches %v", s)
	}
	passes := 0
	for i := 1; i <= 100 && h.v.UDP.Selected != "wg"; i++ {
		h.at(time.Duration(i) * 15 * time.Second)
		for _, p := range of[ProbeAction](h.step()) {
			if p.Net == NetUDP && p.Path == "wg" {
				h.obs(NetUDP, "wg", health.ClassOK, "")
				passes++
			} else {
				h.obs(p.Net, p.Path, health.ClassOK, "")
			}
		}
		h.step()
	}
	if h.v.UDP.Selected != "wg" || passes != h.v.Cfg.FailbackBurst {
		t.Fatalf("udp on %s after %d passes", h.v.UDP.Selected, passes)
	}
}

// A new flow cancels the UDP round its predecessor opened: a candidate's late
// pass does not move UDP off it.
func TestWGResetFlowCancelsUDPRound(t *testing.T) {
	h := newWG(t)
	h.v.TCP.Selected = "ts-exit"
	h.tcp("wg", health.ClassPath)
	h.obs(NetUDP, "wg", health.ClassUnknown, UDPTimeoutReason)
	h.step()
	if r := h.v.UDP.Round; r == nil || r.Kind != RoundUDPTimeout {
		t.Fatalf("round %+v", r)
	}
	h.at(time.Second)
	h.v.ResetFlow("wg", h.now)
	h.obs(NetUDP, "ts-exit", health.ClassOK, "")
	if s := switches(h.step(), NetUDP); len(s) != 0 || h.v.UDP.Selected != "wg" {
		t.Fatalf("switches %v", s)
	}
}
