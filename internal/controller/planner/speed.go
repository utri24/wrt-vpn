package planner

import (
	"slices"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// The throughput check (docs/plans/speed-check.md): when to compare the
// selected TCP path A with the path B directly below it, and what a swap of
// the two does to the order.

const (
	// SpeedRepeat is the pause after a comparison that leaves a streak.
	SpeedRepeat = 5 * time.Minute
	// SpeedHoldMax bounds the doubling of the hold.
	SpeedHoldMax = 24 * time.Hour
)

// Slow is an active speed swap: Tag (A) ranks below Below (B) until Until.
type Slow struct {
	Tag, Below string
	Until      time.Time
}

// swapSlow exchanges A and B in order when A stands directly above B; in any
// other case the entry has no effect. With a relayed hub peer the two must
// also be of one tier: a Tailnet path never moves over one that is not, even
// where the relayed-peer rule left the two adjacent. order is never modified.
func (v *View) swapSlow(ns *NetView, order []*health.Path) []*health.Path {
	s := ns.Slow
	if s == nil || ns.Net != NetTCP {
		return order
	}
	for i := 0; i+1 < len(order); i++ {
		if order[i].Tag == s.Tag && order[i+1].Tag == s.Below &&
			(!v.DERPRelay || order[i].Tailnet == order[i+1].Tailnet) {
			out := slices.Clone(order)
			out[i], out[i+1] = out[i+1], out[i]
			return out
		}
	}
	return order
}

// SetSlow installs a swap; B's recovery probe is due at once.
func (v *View) SetSlow(s Slow, now time.Time) {
	v.TCP.Slow = &s
	v.TCP.recoverNow(now)
}

// EndSlow removes the swap; A's recovery probe is due at once.
func (v *View) EndSlow(now time.Time) {
	v.TCP.Slow = nil
	v.TCP.recoverNow(now)
}

// SpeedPair returns the selected TCP path a and the path b directly below it
// in the effective order ("" when there is none). ok: both passed what is
// known of them and b may be measured against a. It never looks further down. A utri-socks path is never b: no
// session is held for a measurement.
func (v *View) SpeedPair(now time.Time) (a, b string, ok bool) {
	ns := &v.TCP
	a = ns.Selected
	order := v.Order(ns)
	for i := 0; i+1 < len(order); i++ {
		if order[i].Tag != a {
			continue
		}
		p := order[i+1]
		_, disabled := v.SelfDisabled[p.Tag]
		_, aDisabled := v.SelfDisabled[a]
		bad := aDisabled || v.rejected(order[i]) || v.isLastResort(a) || v.isLastResort(p.Tag) || v.isUtri(p.Tag) || (p.Tailnet && v.DERPRelay) ||
			disabled || v.rejected(p) || v.misrouted(p, now) ||
			p.State == health.Failed || p.State == health.Backoff && now.Before(p.BackoffUntil) || p.State == health.Unavailable
		return a, p.Tag, !bad
	}
	return a, "", false
}

// TCPSettled reports that no TCP round, burst or tunnel repair is open.
func (v *View) TCPSettled(now time.Time) bool {
	ns := &v.TCP
	for _, b := range ns.Bursts {
		if v.burstLive(ns, b, now) {
			return false
		}
	}
	return ns.Round == nil && v.Repair == nil
}

// SpeedKey is what the evidence of comparisons belongs to.
type SpeedKey struct {
	A, B  string
	Epoch uint64     // TCP selection epoch
	Gen   health.Gen // Xray and endpoint generation
	WAN   string     // WAN fingerprint
	Flow  int64      // tunnel flow number
}

// SpeedParams are the thresholds.
type SpeedParams struct {
	SlowMbit, Ratio float64
	Confirm         int
	Hold            time.Duration
}

// SpeedPolicy counts comparisons and sizes holds. It is pure state: the owner
// feeds it keys, rates and times.
type SpeedPolicy struct {
	p      SpeedParams
	key    SpeedKey
	streak int
	next   time.Time
	holds  map[[2]string]time.Duration // the last hold of a pair
}

// NewSpeedPolicy returns a policy that is due at once.
func NewSpeedPolicy(p SpeedParams) *SpeedPolicy {
	return &SpeedPolicy{p: p, holds: map[[2]string]time.Duration{}}
}

// SetKey records the key of the evidence; a change ends the streak.
func (p *SpeedPolicy) SetKey(k SpeedKey) (changed bool) {
	if k == p.key {
		return false
	}
	p.key, p.streak = k, 0
	return true
}

// Streak is the number of counting comparisons in a row.
func (p *SpeedPolicy) Streak() int { return p.streak }

// Due reports that the next comparison may start.
func (p *SpeedPolicy) Due(now time.Time) bool { return !now.Before(p.next) }

// Schedule sets the next comparison after one ended at now: interval, or
// SpeedRepeat (at most interval) while there is a streak.
func (p *SpeedPolicy) Schedule(now time.Time, interval time.Duration) {
	if p.streak > 0 {
		interval = min(interval, SpeedRepeat)
	}
	p.next = now.Add(interval)
}

// Slow reports a rate below the threshold.
func (p *SpeedPolicy) Slow(mbit float64) bool { return mbit < p.p.SlowMbit }

func (p *SpeedPolicy) pair() [2]string { return [2]string{p.key.A, p.key.B} }

// MeasuredA records a rate of A: at the threshold or more the hold of the pair
// starts over.
func (p *SpeedPolicy) MeasuredA(mbit float64) {
	if !p.Slow(mbit) {
		delete(p.holds, p.pair())
	}
}

// Fine ends the streak: A is not slow.
func (p *SpeedPolicy) Fine() { p.streak = 0 }

// Compare records a complete comparison (a is the better rate of A) and
// reports whether it counts. One that does not ends the streak.
func (p *SpeedPolicy) Compare(a, b float64) bool {
	if p.Slow(b) || b < p.p.Ratio*a {
		p.streak = 0
		return false
	}
	p.streak++
	return true
}

// SwapDue reports that enough comparisons in a row counted.
func (p *SpeedPolicy) SwapDue() bool { return p.streak >= p.p.Confirm }

// Swap takes the streak and returns the hold of this swap: the configured one,
// doubled for each further swap of the same pair, at most SpeedHoldMax.
func (p *SpeedPolicy) Swap() time.Duration {
	d := p.p.Hold
	if last, ok := p.holds[p.pair()]; ok {
		d = 2 * last
	}
	d = min(d, SpeedHoldMax)
	p.holds[p.pair()], p.streak = d, 0
	return d
}
