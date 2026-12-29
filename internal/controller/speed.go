package controller

// The owner side of the throughput check (docs/plans/speed-check.md). The
// owner makes every decision; one job at a time (class clsSpeed) either reads
// Xray's outbound counters (and the uplink state) or runs one download. Before
// each download: a counter read, a wait of speedIdleFor, a second read, and
// the admission conditions checked again on the owner.

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/sched"
	"github.com/utri24/wrt-vpn/internal/state"
)

const (
	speedIdleFor = 5 * time.Second
	// speedBusyBits per second or more in the outbound counters: users are not idle.
	speedBusyBits      = 1e6
	speedUplinkTimeout = 3 * time.Second
	speedAlertEvery    = time.Hour
	speedKey           = "speed" // scheduler key
)

type speedPhase uint8

const (
	speedIdle     speedPhase = iota
	speedFirst               // the first counter read runs
	speedWait                // between the two reads
	speedSecond              // the second read and the uplink check run
	speedDownload            // the download runs
)

// speedSample is one read of Xray's outbound counters.
type speedSample struct {
	bytes map[string]int64
	gen   string
	at    time.Time
	ok    bool
}

// speedRes is the outcome of one job.
type speedRes struct {
	seq    uint64
	sample speedSample // the read; after a download, the third one
	up     bool        // second read: the uplink is up
	skip   string      // why the download was not started ("": it was)
	day    speedDay    // the ledger after the booking
	dl     probe.SpeedResult
}

type speedSwap struct {
	gen  uint64 // endpoint generation
	xray string
	wan  string
	flow int64
}

type speedState struct {
	cfg    config.Speed
	pol    *planner.SpeedPolicy
	ledger speedLedger

	phase  speedPhase
	busy   bool   // a job is out (also a cancelled one)
	seq    uint64 // results of an older one are ignored
	cancel context.CancelFunc
	// The running comparison: download 0 is A, 1 is B, 2 is A again.
	step          int
	a, b          string
	rates         []float64
	downloaded    bool
	first, second speedSample
	waitUntil     time.Time

	wan  string // last WAN fingerprint
	swap speedSwap
	last map[string]state.SpeedRate
	day  speedDay
}

func newSpeedState(cfg *config.Config, d Deps) *speedState {
	if cfg.Speed == nil || d.Speed == nil || d.Uplink == nil {
		return nil
	}
	c := *cfg.Speed
	return &speedState{
		cfg: c, ledger: speedLedger{path: filepath.Join(cfg.StateDir, speedLedgerFile)},
		pol: planner.NewSpeedPolicy(planner.SpeedParams{
			SlowMbit: c.SlowMbit, Ratio: c.Ratio, Confirm: c.Confirm, Hold: c.Hold.D(),
		}),
		last: map[string]state.SpeedRate{},
	}
}

// speedStart puts the first comparison one interval after the start.
func (l *Loop) speedStart(now time.Time) {
	if s := l.speed; s != nil {
		s.day = s.ledger.used(now)
		s.pol.Schedule(now, l.speedInterval())
	}
}

func (l *Loop) speedInterval() time.Duration {
	return sched.Jitter(l.speed.cfg.Interval.D(), l.cfg.Intervals.JitterPct, l.d.Rand)
}

// speedSampleWAN reads the WAN fingerprint. Without one a WAN change would go
// unnoticed, so nothing is measured (speedAdmissible).
func (l *Loop) speedSampleWAN() {
	if l.speed == nil || l.d.WANSig == nil {
		return
	}
	l.speed.wan = l.d.WANSig()
}

func (l *Loop) speedFlow() int64 {
	if l.wg == nil {
		return 0
	}
	return l.wg.opens
}

// speedSwapTick ends a swap at its time, or when what was measured is gone.
// The doubling of the hold is kept.
func (l *Loop) speedSwapTick(now time.Time) {
	s := l.speed
	if s == nil || l.view.TCP.Slow == nil {
		return
	}
	slow := *l.view.TCP.Slow
	why := ""
	switch {
	case !now.Before(slow.Until):
		why = "hold"
	case s.swap.xray != l.gen.Xray || s.swap.gen != l.gen.Endpoint:
		why = "generation"
	case s.swap.wan != s.wan:
		why = "wan"
	case l.wg != nil && slow.Tag == l.wg.tag && s.swap.flow != l.speedFlow():
		why = "tunnel"
	default:
		return
	}
	l.view.EndSlow(now)
	s.pol.Schedule(now, l.speedInterval())
	l.event(state.Event{Kind: state.KindInfo, Net: planner.NetTCP, From: slow.Below, To: slow.Tag, Reason: "speed-swap-end", Detail: why})
	l.touch()
}

// speedSync brings the evidence key up to date and returns the pair. A changed
// key ends the streak and the running comparison.
func (l *Loop) speedSync(now time.Time) (a, b string, ok bool) {
	s := l.speed
	a, b, ok = l.view.SpeedPair(now)
	key := planner.SpeedKey{A: a, B: b, Epoch: l.view.TCP.Epoch,
		Gen: l.view.Gen, WAN: s.wan, Flow: l.speedFlow()}
	if s.pol.SetKey(key) && s.phase != speedIdle {
		l.speedEnd("key-changed", now)
	}
	return a, b, ok
}

// speedAdmissible checks what the owner knows before a download of the pair;
// idleness, the uplink and the budget are checked by the jobs.
func (l *Loop) speedAdmissible(now time.Time) bool {
	a, b, ok := l.speedSync(now)
	if !ok || l.speed.wan == "" || !l.ready || l.view.TCP.Slow != nil || !l.view.TCPSettled(now) {
		return false
	}
	if l.wg != nil && (l.wg.job == wgVerify || l.wg.job == wgOpen) {
		return false
	}
	// Both passed the self-check of the current generation.
	if l.needSC || l.scInflight || !l.outboundsOK {
		return false
	}
	for _, t := range []string{a, b} {
		if !l.outbounds[t] || l.disabled[t] != "" {
			return false
		}
	}
	if x, ok := l.readGen(); !ok || x != l.gen.Xray {
		return false
	}
	// Outside shadow A is also what Xray was read to hold.
	return !l.writes() || l.actualTag(planner.NetTCP) == a
}

// speedStep advances the check. It runs after every planner batch.
func (l *Loop) speedStep(now time.Time) {
	s := l.speed
	if s == nil || l.runCtx.Err() != nil {
		return
	}
	if l.view.TCP.Slow != nil {
		return // nothing is measured while a swap is active
	}
	_, _, pair := l.speedSync(now)
	switch {
	case s.phase != speedIdle && !pair:
		l.speedEnd("no-pair", now)
	case s.phase != speedIdle && l.view.TCP.Round != nil:
		l.speedEnd("round-opened", now)
	case s.phase == speedWait && !s.busy && !now.Before(s.waitUntil):
		s.phase = speedSecond
		iface, up := s.cfg.WANInterface, l.d.Uplink
		l.speedSubmit(func(ctx context.Context) *speedRes {
			res := &speedRes{sample: l.speedCounters(ctx)}
			c, cancel := context.WithTimeout(ctx, speedUplinkTimeout)
			defer cancel()
			res.up = up.Up(c, iface) && c.Err() == nil
			return res
		})
	case s.phase == speedIdle && !s.busy && s.pol.Due(now):
		// What does not hold now is waited for: the comparison stays due.
		if l.speedAdmissible(now) {
			s.a, s.b, _ = l.view.SpeedPair(now)
			s.step, s.rates, s.downloaded = 0, s.rates[:0], false
			l.speedRead()
		}
	}
}

// speedRead starts the idle sample before a download.
func (l *Loop) speedRead() {
	l.speed.phase = speedFirst
	l.speedSubmit(func(ctx context.Context) *speedRes { return &speedRes{sample: l.speedCounters(ctx)} })
}

func (l *Loop) speedSubmit(run func(ctx context.Context) *speedRes) {
	s := l.speed
	s.seq++
	s.busy = true
	seq := s.seq
	ctx, cancel := context.WithCancel(l.genCtx)
	s.cancel = cancel
	l.submit(job{cls: clsSpeed, kind: resSpeed, gen: l.gen, ctx: ctx, run: func(ctx context.Context) workResult {
		defer cancel()
		res := run(ctx)
		res.seq = seq
		return workResult{speed: res}
	}})
}

// speedCounters runs on a worker. No counter at all, or an Xray generation
// that changed or cannot be read, is a failed read.
func (l *Loop) speedCounters(ctx context.Context) speedSample {
	gen, ok := l.readGen()
	c, cancel := context.WithTimeout(ctx, TSRPCTimeout)
	defer cancel()
	stats, err := l.d.XrayR.QueryStats(c, "outbound>>>")
	after, ok2 := l.readGen()
	m := make(map[string]int64, len(stats))
	for _, st := range stats {
		if strings.HasPrefix(st.Name, "outbound>>>") {
			m[st.Name] = st.Value
		}
	}
	return speedSample{bytes: m, gen: gen, at: l.clk.Now(),
		ok: err == nil && ok && ok2 && gen == after && len(m) > 0}
}

// speedMoved is the total of all counters between two reads of one Xray
// process; false when a read failed or a counter went back.
func speedMoved(from, to speedSample) (int64, bool) {
	if !from.ok || !to.ok || from.gen != to.gen {
		return 0, false
	}
	var n int64
	for k, v := range to.bytes {
		n += v - from.bytes[k]
	}
	for k, v := range from.bytes {
		if w, ok := to.bytes[k]; !ok || w < v {
			return 0, false
		}
	}
	return n, true
}

// speedStartDownload books the volume and runs the download on the worker.
func (l *Loop) speedStartDownload() {
	s := l.speed
	s.phase = speedDownload
	s.downloaded = true // a comparison with a started download has its event
	path := s.a
	if s.step == 1 {
		path = s.b
	}
	ledger, fetch, charge, budget := s.ledger, l.d.Speed, s.cfg.Charge(), s.cfg.DailyBytes()
	iface, up, gen := s.cfg.WANInterface, l.d.Uplink, l.gen.Xray
	l.speedSubmit(func(ctx context.Context) *speedRes {
		res := &speedRes{}
		booked := false
		if res.day, booked = ledger.charge(l.clk.Now(), charge, budget); !booked {
			res.skip = "budget"
			return res
		}
		// Right before the start: the uplink again, still the booked day, and
		// the Xray process whose routes were checked.
		c, cancel := context.WithTimeout(ctx, speedUplinkTimeout)
		defer cancel()
		if !up.Up(c, iface) || c.Err() != nil {
			res.skip = "uplink"
			return res
		}
		if l.clk.Now().Format(time.DateOnly) != res.day.Day {
			res.skip = "midnight"
			return res
		}
		if x, ok := l.readGen(); !ok || x != gen || ctx.Err() != nil {
			res.skip = "generation"
			return res
		}
		res.dl = fetch.Speed(ctx, path)
		res.sample = l.speedCounters(ctx)
		return res
	})
}

// speedEnd ends the running comparison: a running job is cancelled, its result
// ignored, and the next comparison is scheduled. why is "" for a complete one.
func (l *Loop) speedEnd(why string, now time.Time) {
	s := l.speed
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.seq++
	s.phase = speedIdle
	s.pol.Schedule(now, l.speedInterval())
	if why != "" && s.downloaded {
		l.speedEvent("void=" + why)
	}
	l.touch()
}

// speedEvent is the one event of a comparison.
func (l *Loop) speedEvent(outcome string) {
	s := l.speed
	d := "below=" + s.b + " mbit="
	for i, r := range s.rates {
		if i > 0 {
			d += "/"
		}
		d += fmt.Sprintf("%.2f", r)
	}
	l.event(state.Event{Kind: state.KindInfo, Net: planner.NetTCP, Path: s.a, Reason: "speed-compare",
		Detail: fmt.Sprintf("%s %s streak=%d", d, outcome, s.pol.Streak())})
}

func (l *Loop) onSpeed(r workResult, now time.Time) {
	s := l.speed
	s.busy = false
	res := r.speed
	if res != nil && res.day.Day != "" {
		s.day = res.day // booked, whatever becomes of the result
	}
	if r.cancelled || res == nil {
		if s.phase != speedIdle {
			l.speedEnd("cancelled", now)
		}
		return
	}
	l.speedSampleWAN()
	l.speedSync(now)
	if res.seq != s.seq || s.phase == speedIdle {
		return
	}
	switch s.phase {
	case speedFirst:
		if !res.sample.ok {
			l.speedEnd("counters", now)
			return
		}
		s.first, s.phase = res.sample, speedWait
		s.waitUntil = res.sample.at.Add(speedIdleFor)
		l.sched.Add(speedKey, s.waitUntil, nil)
	case speedSecond:
		s.second = res.sample
		n, ok := speedMoved(s.first, s.second)
		dt := s.second.at.Sub(s.first.at).Seconds()
		switch {
		case !ok || s.second.gen != l.gen.Xray || dt <= 0 || float64(n)*8/dt >= speedBusyBits:
			l.speedEnd("not-idle", now)
		case !res.up:
			l.speedEnd("uplink", now)
		case !l.speedAdmissible(now):
			if s.phase != speedIdle { // a changed key ended it already
				l.speedEnd("conditions", now)
			}
		default:
			l.speedStartDownload()
		}
	case speedDownload:
		l.speedDownloaded(res, now)
	}
}

// speedVoid says why a download does not count ("" when it does).
func (l *Loop) speedVoid(res *speedRes) string {
	if res.dl.Err != "" {
		return res.dl.Err
	}
	s := l.speed
	n, ok := speedMoved(s.second, res.sample)
	switch {
	case !ok || res.sample.gen != l.gen.Xray:
		return "counters"
	case n < res.dl.Bytes:
		return "not-through-path"
	case (n-res.dl.Bytes)*5 > res.dl.Bytes:
		return "foreign-traffic"
	}
	if _, _, ok := l.view.SpeedPair(l.clk.Now()); !ok {
		return "no-pair"
	}
	return ""
}

func (l *Loop) speedDownloaded(res *speedRes, now time.Time) {
	s := l.speed
	if res.skip != "" {
		s.downloaded = len(s.rates) > 0
		l.speedEnd(res.skip, now)
		return
	}
	// Nothing measured under an Xray process that is gone may count.
	if x, ok := l.readGen(); !ok || x != l.gen.Xray {
		l.speedEnd("generation", now)
		return
	}
	if why := l.speedVoid(res); why != "" {
		l.speedEnd(why, now)
		return
	}
	mbit, path := res.dl.Mbit, s.a
	if s.step == 1 {
		path = s.b
	} else {
		s.pol.MeasuredA(mbit)
	}
	s.rates = append(s.rates, mbit)
	s.last[path] = state.SpeedRate{Mbit: mbit, At: now}
	switch {
	case s.step == 0 && !s.pol.Slow(mbit):
		s.pol.Fine()
		l.speedEvent("fine")
		l.speedEnd("", now)
	case s.step < 2:
		s.step++
		l.speedRead()
	default:
		a, b := max(s.rates[0], s.rates[2]), s.rates[1]
		counted := s.pol.Compare(a, b)
		if s.pol.Slow(a) && s.pol.Slow(b) {
			l.alertLimited(planner.NetTCP, "slow-paths", speedAlertEvery,
				fmt.Sprintf("%s %.2f Mbit/s and %s %.2f Mbit/s are slow", s.a, a, s.b, b), now)
		}
		l.speedEvent(fmt.Sprintf("counted=%v", counted))
		swap := s.pol.SwapDue()
		if swap {
			l.speedSwapStart(now)
		}
		l.speedEnd("", now)
	}
}

// speedSwapStart swaps the pair of the comparison that just counted.
func (l *Loop) speedSwapStart(now time.Time) {
	s := l.speed
	hold := s.pol.Swap()
	s.swap = speedSwap{gen: l.gen.Endpoint, xray: l.gen.Xray, wan: s.wan, flow: l.speedFlow()}
	until := now.Add(hold)
	l.view.SetSlow(planner.Slow{Tag: s.a, Below: s.b, Until: until}, now)
	l.sched.Add(speedKey, until, nil)
	l.event(state.Event{Kind: state.KindInfo, Net: planner.NetTCP, From: s.a, To: s.b, Reason: "speed-swap",
		Detail: "hold=" + hold.String()})
}

func (l *Loop) speedSnapshot(now time.Time) *state.Speed {
	s := l.speed
	if s == nil {
		return nil
	}
	o := &state.Speed{Streak: s.pol.Streak()}
	if s.day.Day >= now.Format(time.DateOnly) {
		o.BudgetUsedBytes = s.day.Bytes
	}
	if len(s.last) > 0 {
		o.Rates = make(map[string]state.SpeedRate, len(s.last))
		for k, v := range s.last {
			o.Rates[k] = v
		}
	}
	if w := l.view.TCP.Slow; w != nil {
		o.Swap = &state.SpeedSwap{Tag: w.Tag, Below: w.Below, Until: w.Until}
	}
	return o
}
