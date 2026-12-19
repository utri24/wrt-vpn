package health

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
)

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

var testParams = Params{
	MaxAge: 120 * time.Second, FailStreak: 2, FlakyRatio: 60, FlakyMinSamples: 5,
	FlakyMaxAge: 15 * time.Minute, BackoffMin: 10 * time.Minute, BackoffMax: time.Hour,
}

var gen = Gen{Xray: "100", Endpoint: 1}

func ob(c Class, at time.Time) Observation {
	return Observation{Path: "p", Net: "tcp", Class: c, At: at, Gen: gen}
}

func newP(tailnet, backoff bool) *Path { return NewPath("tcp", "p", tailnet, backoff, testParams) }

func TestClassString(t *testing.T) {
	for c, want := range map[Class]string{ClassOK: "ok", ClassPath: "path", ClassTarget: "target", ClassLocal: "local", ClassUnknown: "unknown", 9: "invalid"} {
		if c.String() != want {
			t.Errorf("%d: %s", c, c.String())
		}
	}
}

func TestGenSame(t *testing.T) {
	a := Gen{Boot: "b1", Instance: "i1", Xray: "5", Endpoint: 2}
	cases := []struct {
		b    Gen
		same bool
	}{
		{Gen{Boot: "b2", Instance: "i2", Xray: "5", Endpoint: 2}, true},
		{Gen{Xray: "6", Endpoint: 2}, false},
		{Gen{Xray: "5", Endpoint: 3}, false},
	}
	for i, c := range cases {
		if a.Same(c.b) != c.same {
			t.Errorf("case %d", i)
		}
	}
}

func TestParamsFrom(t *testing.T) {
	c := &config.Config{}
	c.MaxAge = config.Duration(120 * time.Second)
	c.FailStreak, c.FlakyRatio, c.FlakyMinSamples = 2, 60, 5
	c.FlakyMaxAge = config.Duration(15 * time.Minute)
	c.Intervals.BackoffMin = config.Duration(10 * time.Minute)
	c.Intervals.BackoffMax = config.Duration(time.Hour)
	if ParamsFrom(c) != testParams {
		t.Fatalf("%+v", ParamsFrom(c))
	}
}

func TestLedgerSkippedProbesLeaveStateUnchanged(t *testing.T) {
	l := NewLedger(15 * time.Minute)
	l.Add(ob(ClassOK, t0))
	l.Add(ob(ClassPath, t0.Add(time.Minute)))
	s1ok, s1f := l.Streak()
	r1ok, r1n := l.Ratio(t0.Add(2 * time.Minute))
	// time passes, no Add: streak and ratio are unchanged
	s2ok, s2f := l.Streak()
	r2ok, r2n := l.Ratio(t0.Add(3 * time.Minute))
	if s1ok != s2ok || s1f != s2f || r1ok != r2ok || r1n != r2n {
		t.Fatal("changed without Add")
	}
	if s1f != 1 || r1n != 2 || r1ok != 1 {
		t.Fatalf("streak %d/%d ratio %d/%d", s1ok, s1f, r1ok, r1n)
	}
}

func TestLedgerOnlyOKAndDownEnter(t *testing.T) {
	l := NewLedger(time.Hour)
	udpUnknown := ob(ClassUnknown, t0)
	udpUnknown.Net = "udp"
	for _, o := range []Observation{ob(ClassTarget, t0), ob(ClassLocal, t0), udpUnknown, ob(ClassTarget, t0)} {
		l.Add(o)
	}
	if _, ok := l.Last(); ok {
		t.Fatal("Last must be empty")
	}
	if _, n := l.Ratio(t0); n != 0 {
		t.Fatal("ratio entries")
	}
	if l.Count(ClassTarget) != 2 || l.Count(ClassLocal) != 1 || l.Count(ClassUnknown) != 1 || l.Count(ClassOK) != 0 {
		t.Fatal("counters")
	}
	if lat, ok := l.Latest(); !ok || lat.Class != ClassTarget {
		t.Fatalf("Latest %+v %v", lat, ok)
	}
}

// A TCP unknown result (a probe that ended without a verdict) is evidence
// against the path: it enters the ring and extends the fail streak together
// with path results; UDP unknown never does.
func TestTCPUnknownCountsAsDown(t *testing.T) {
	if !CountsAsDown(ob(ClassUnknown, t0)) || !CountsAsDown(ob(ClassPath, t0)) {
		t.Fatal("tcp unknown and path must count as down")
	}
	u := ob(ClassUnknown, t0)
	u.Net = "udp"
	if CountsAsDown(u) || CountsAsDown(ob(ClassTarget, t0)) || CountsAsDown(ob(ClassLocal, t0)) || CountsAsDown(ob(ClassOK, t0)) {
		t.Fatal("udp unknown, target, local and ok must not count as down")
	}
	l := NewLedger(time.Hour)
	l.Add(ob(ClassOK, t0))
	l.Add(ob(ClassUnknown, t0.Add(time.Second)))
	l.Add(ob(ClassPath, t0.Add(2*time.Second)))
	if _, f := l.Streak(); f != 2 {
		t.Fatalf("fail streak %d, want 2", f)
	}
	p := newP(false, true)
	p.Observe(ob(ClassUnknown, t0), gen, t0, true)
	p.Observe(ob(ClassUnknown, t0.Add(time.Second)), gen, t0.Add(time.Second), true)
	if p.State != Failed {
		t.Fatalf("two silent probes: state %s, want failed", p.State)
	}
}

// An egress leak is sticky for max_age; a target-class result does not erase
// it, a pass does.
func TestLeakUntilSticky(t *testing.T) {
	p := newP(true, false)
	leak := ob(ClassPath, t0)
	leak.Reason = EgressLeakReason
	p.Observe(leak, gen, t0, true)
	if !p.Misrouted(t0.Add(testParams.MaxAge-time.Second)) || p.Misrouted(t0.Add(testParams.MaxAge+time.Second)) {
		t.Fatalf("LeakUntil %v", p.LeakUntil)
	}
	p.Observe(ob(ClassTarget, t0.Add(time.Second)), gen, t0.Add(time.Second), true)
	if !p.Misrouted(t0.Add(2 * time.Second)) {
		t.Fatal("a target-class result erased the leak")
	}
	p.Observe(ob(ClassOK, t0.Add(3*time.Second)), gen, t0.Add(3*time.Second), true)
	if p.Misrouted(t0.Add(4 * time.Second)) {
		t.Fatal("a pass must clear the leak")
	}
}

func TestLedgerStreaks(t *testing.T) {
	cases := []struct {
		seq     []Class
		ok, bad int
	}{
		{nil, 0, 0},
		{[]Class{ClassOK, ClassOK, ClassOK}, 3, 0},
		{[]Class{ClassOK, ClassPath, ClassPath}, 0, 2},
		{[]Class{ClassPath, ClassOK}, 1, 0},
		{[]Class{ClassPath, ClassTarget, ClassPath}, 0, 2}, // target is not in the ledger
	}
	for i, c := range cases {
		l := NewLedger(time.Hour)
		for j, k := range c.seq {
			l.Add(ob(k, t0.Add(time.Duration(j)*time.Second)))
		}
		ok, bad := l.Streak()
		if ok != c.ok || bad != c.bad {
			t.Errorf("case %d: %d/%d", i, ok, bad)
		}
	}
}

func TestLedgerRingWraps(t *testing.T) {
	l := NewLedger(24 * time.Hour)
	for i := 0; i < ledgerSize+10; i++ {
		l.Add(ob(ClassPath, t0.Add(time.Duration(i)*time.Second)))
	}
	l.Add(ob(ClassOK, t0.Add(time.Hour)))
	if _, n := l.Ratio(t0.Add(time.Hour)); n != ledgerSize {
		t.Fatalf("n=%d", n)
	}
	if ok, bad := l.Streak(); ok != 1 || bad != 0 {
		t.Fatal("streak after wrap")
	}
}

func TestRatioWindow(t *testing.T) {
	l := NewLedger(15 * time.Minute)
	for i := 0; i < 5; i++ {
		l.Add(ob(ClassPath, t0.Add(time.Duration(i)*time.Minute)))
	}
	l.Add(ob(ClassOK, t0.Add(20*time.Minute)))
	// at +20m the entries at 0..4 min: ages 20..16 min, all outside 15 min.
	if ok, n := l.Ratio(t0.Add(20 * time.Minute)); ok != 1 || n != 1 {
		t.Fatalf("%d/%d", ok, n)
	}
	// at +17m: entries at 2,3,4 min (ages 15,14,13) remain; 0 and 1 dropped.
	// (the +20m ok is in the "future" there and still counts)
	if ok, n := l.Ratio(t0.Add(17 * time.Minute)); ok != 1 || n != 4 {
		t.Fatalf("%d/%d", ok, n)
	}
}

func TestFreshAndStaleSuccessDoesNotQualify(t *testing.T) {
	fc := clock.NewFake(t0)
	p := newP(false, true)
	p.Observe(ob(ClassOK, fc.Now()), gen, fc.Now(), true)
	if !p.Ledger.Fresh(fc.Now(), testParams.MaxAge) || p.State != Healthy {
		t.Fatal("fresh ok")
	}
	fc.Advance(121 * time.Second)
	if p.Ledger.Fresh(fc.Now(), testParams.MaxAge) {
		t.Fatal("stale must not be fresh")
	}
	// A late-delivered stale success must not move the state either.
	q := newP(false, true)
	if !q.Observe(ob(ClassOK, t0), gen, t0.Add(300*time.Second), false) {
		t.Fatal("accepted")
	}
	if q.State != Unknown {
		t.Fatalf("stale ok qualified: %s", q.State)
	}
}

func TestFewerThanMinSamplesCannotDemoteViaRatio(t *testing.T) {
	p := newP(false, false)
	now := t0
	// ok,path,ok,path : 50% but only 4 samples, streak never reaches 2
	for i, c := range []Class{ClassOK, ClassPath, ClassOK, ClassPath} {
		now = t0.Add(time.Duration(i) * time.Minute)
		p.Observe(ob(c, now), gen, now, true)
	}
	if p.State == Failed {
		t.Fatal("demoted on 4 samples")
	}
	// 5th sample (ok): 3/5 = 60%, not below 60
	now = now.Add(time.Minute)
	p.Observe(ob(ClassOK, now), gen, now, true)
	if p.State == Failed {
		t.Fatal("60% must hold")
	}
	// 6th: path fail -> 3/6 = 50% with n>=5 -> Failed via ratio (streak is 1)
	now = now.Add(time.Minute)
	p.Observe(ob(ClassPath, now), gen, now, true)
	if p.State != Failed {
		t.Fatalf("state %s", p.State)
	}
}

func TestTwoPathFailsDemote_OneIsDegraded(t *testing.T) {
	p := newP(false, false)
	p.Observe(ob(ClassOK, t0), gen, t0, true)
	p.Observe(ob(ClassPath, t0.Add(time.Second)), gen, t0.Add(time.Second), true)
	if p.State != Healthy || !p.Degraded {
		t.Fatalf("one fail: %s degraded=%v", p.State, p.Degraded)
	}
	p.Observe(ob(ClassPath, t0.Add(2*time.Second)), gen, t0.Add(2*time.Second), true)
	if p.State != Failed {
		t.Fatalf("two fails: %s", p.State)
	}
	// OK recovers and clears degraded.
	p.Observe(ob(ClassOK, t0.Add(3*time.Second)), gen, t0.Add(3*time.Second), false)
	if p.State != Healthy || p.Degraded {
		t.Fatal("ok must heal")
	}
}

func TestBackoffDoublesAndCaps(t *testing.T) {
	p := newP(false, true)
	now := t0
	// Fail it first (non-active healthy-path rule).
	p.Observe(ob(ClassPath, now), gen, now, false)
	now = now.Add(time.Second)
	p.Observe(ob(ClassPath, now), gen, now, false)
	if p.State != Failed {
		t.Fatalf("want failed, got %s", p.State)
	}
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		now = now.Add(time.Second)
		if !p.Eligible(now) {
			t.Fatalf("step %d: should be eligible", i)
		}
		p.Observe(ob(ClassPath, now), gen, now, false)
		if p.State != Backoff || !p.BackoffUntil.Equal(now.Add(w)) {
			t.Fatalf("step %d: %s until %v want +%v", i, p.State, p.BackoffUntil.Sub(now), w)
		}
		if p.Eligible(now.Add(w - time.Second)) {
			t.Fatalf("step %d: eligible before deadline", i)
		}
		now = now.Add(w) // deadline passes: eligible again
		if !p.Eligible(now) {
			t.Fatalf("step %d: not eligible at deadline", i)
		}
	}
}

func TestBackoffIgnoresResultBeforeDeadline(t *testing.T) {
	p := newP(false, true)
	p.State = Failed
	p.Observe(ob(ClassPath, t0), gen, t0, false)
	until, k := p.BackoffUntil, p.BackoffLevel
	p.Observe(ob(ClassPath, t0.Add(time.Minute)), gen, t0.Add(time.Minute), false)
	if !p.BackoffUntil.Equal(until) || p.BackoffLevel != k {
		t.Fatal("in-flight result extended back-off")
	}
}

func TestBackoffResets(t *testing.T) {
	mk := func() (*Path, time.Time) {
		p := newP(false, true)
		p.State = Failed
		p.Observe(ob(ClassPath, t0), gen, t0, false)
		p.Observe(ob(ClassPath, t0.Add(11*time.Minute)), gen, t0.Add(11*time.Minute), false)
		if p.State != Backoff || p.BackoffLevel != 2 {
			t.Fatalf("setup: %s k=%d", p.State, p.BackoffLevel)
		}
		return p, t0.Add(12 * time.Minute)
	}
	p, now := mk()
	p.Observe(ob(ClassOK, now), gen, now, false)
	if p.State != Healthy || p.BackoffLevel != 0 || !p.BackoffUntil.IsZero() {
		t.Fatalf("ok reset: %s k=%d", p.State, p.BackoffLevel)
	}
	for _, why := range []string{"endpoint-push", "ip-rotation", "sighup"} {
		p, now := mk()
		p.ResetBackoff(why)
		if p.State != Failed || p.BackoffLevel != 0 || !p.Eligible(now) || p.LastReset != why {
			t.Fatalf("%s: %s k=%d", why, p.State, p.BackoffLevel)
		}
		// next recovery fail starts again at 10m
		p.Observe(ob(ClassPath, now), gen, now, false)
		if !p.BackoffUntil.Equal(now.Add(10 * time.Minute)) {
			t.Fatalf("%s: restart %v", why, p.BackoffUntil.Sub(now))
		}
	}
}

func TestBackoffDisabledPaths(t *testing.T) {
	cases := []struct {
		name              string
		tailnet, backoffB bool
	}{
		{"tailnet-with-flag", true, true},
		{"tailnet-no-flag", true, false},
		{"non-tailnet-flag-off", false, false},
	}
	for _, c := range cases {
		p := newP(c.tailnet, c.backoffB)
		p.State = Failed
		for i := 0; i < 5; i++ {
			now := t0.Add(time.Duration(i) * time.Minute)
			p.Observe(ob(ClassPath, now), gen, now, false)
			if p.State == Backoff || !p.Eligible(now) {
				t.Fatalf("%s: backed off", c.name)
			}
		}
	}
}

func TestNonPathClassesChangeNoStateButCount(t *testing.T) {
	for _, c := range []Class{ClassTarget, ClassLocal} {
		for _, st := range []State{Unknown, Healthy, Failed} {
			p := newP(false, true)
			p.State = st
			p.Observe(ob(ClassOK, t0), gen, t0, true) // seed ledger
			p.State = st
			before := *p
			beforeStreakOK, beforeStreakF := p.Ledger.Streak()
			for i := 0; i < 5; i++ {
				p.Observe(ob(c, t0.Add(time.Duration(i)*time.Second)), gen, t0.Add(time.Minute), true)
			}
			okS, fS := p.Ledger.Streak()
			if p.State != before.State || p.Degraded != before.Degraded || p.BackoffLevel != 0 || okS != beforeStreakOK || fS != beforeStreakF {
				t.Fatalf("%s/%s changed state", c, st)
			}
			if p.Ledger.Count(c) != 5 {
				t.Fatalf("%s counter %d", c, p.Ledger.Count(c))
			}
		}
	}
}

func TestStaleGenRejected(t *testing.T) {
	cases := []struct {
		name string
		g    Gen
		acc  bool
	}{
		{"same", Gen{Xray: "100", Endpoint: 1}, true},
		{"identity-differs-only", Gen{Boot: "x", Instance: "y", Xray: "100", Endpoint: 1}, true},
		{"old-xray", Gen{Xray: "99", Endpoint: 1}, false},
		{"old-endpoint", Gen{Xray: "100", Endpoint: 0}, false},
	}
	for _, c := range cases {
		p := newP(false, false)
		o := ob(ClassPath, t0)
		o.Gen = c.g
		if got := p.Observe(o, gen, t0, true); got != c.acc {
			t.Errorf("%s: accepted=%v", c.name, got)
		}
		wantDisc := uint64(0)
		if !c.acc {
			wantDisc = 1
		}
		_, ok := p.Ledger.Last()
		if p.Discarded != wantDisc || ok != c.acc {
			t.Errorf("%s: discarded=%d ledger=%v", c.name, p.Discarded, ok)
		}
	}
}

func TestUnavailableGateCycle(t *testing.T) {
	p := newP(true, false)
	p.Observe(ob(ClassOK, t0), gen, t0, false)
	p.GateRejected("tailscaled stopped")
	if p.State != Unavailable || p.Eligible(t0) || p.UnavailableReason == "" {
		t.Fatal("rejected")
	}
	// a path failure during unavailability does not change the state
	p.Observe(ob(ClassPath, t0.Add(2*time.Second)), gen, t0.Add(3*time.Second), false)
	if p.State != Unavailable {
		t.Fatal("state moved while unavailable")
	}
	// data beats the gate: a fresh pass clears Unavailable
	p.Observe(ob(ClassOK, t0.Add(4*time.Second)), gen, t0.Add(4*time.Second), false)
	if p.State != Healthy || p.UnavailableReason != "" {
		t.Fatalf("fresh pass did not clear unavailable: %s", p.State)
	}
	p.GateRejected("peer absent")
	p.GatePassed()
	if p.State != Unknown || !p.Eligible(t0) || p.UnavailableReason != "" {
		t.Fatalf("passed: %s", p.State)
	}
	if _, ok := p.Ledger.Last(); !ok {
		t.Fatal("ledger must be kept")
	}
	p.GatePassed() // idempotent on non-unavailable
	p.State = Healthy
	p.GatePassed()
	if p.State != Healthy {
		t.Fatal("GatePassed must not touch other states")
	}
}

func TestDisplay(t *testing.T) {
	p := newP(false, false)
	if got := p.Display(t0, testParams.MaxAge); got != "unknown(never)" {
		t.Fatal(got)
	}
	p.Observe(ob(ClassOK, t0), gen, t0, true)
	if got := p.Display(t0.Add(60*time.Second), testParams.MaxAge); got != "healthy" {
		t.Fatal(got)
	}
	if got := p.Display(t0.Add(150*time.Second), testParams.MaxAge); got != "unknown(2m30s)" {
		t.Fatal(got)
	}
	p.GateRejected("x")
	if got := p.Display(t0.Add(150*time.Second), testParams.MaxAge); got != "unavailable" {
		t.Fatal(got)
	}
}

func TestStateString(t *testing.T) {
	for s, w := range map[State]string{Unknown: "unknown", Healthy: "healthy", Failed: "failed", Backoff: "backoff", Unavailable: "unavailable", 9: "invalid"} {
		if s.String() != w {
			t.Errorf("%d", s)
		}
	}
}
