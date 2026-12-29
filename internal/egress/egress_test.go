package egress

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/probe"
)

type call struct {
	name string
	args []string
}

type fakeRun struct {
	mu    sync.Mutex
	calls []call
	// resp maps the joined command line prefix to a response.
	resp map[string]resp
}

type resp struct {
	out  string
	code int
	err  error
}

func (f *fakeRun) Exec(_ context.Context, name string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{name, args})
	line := name + " " + strings.Join(args, " ")
	for k, r := range f.resp {
		if strings.HasPrefix(line, k) {
			return []byte(r.out), r.code, r.err
		}
	}
	return nil, -1, errors.New("no fake response for " + line)
}

func (f *fakeRun) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

const trace = "fl=1\nip=203.0.113.9\nts=1\nloc=NL\nwarp=off\n"

func newWAN(r *fakeRun) (*WAN, *clock.Fake) {
	clk := clock.NewFake(time.Unix(1_800_000_000, 0))
	return NewWAN(r, clk, DefaultWANDev), clk
}

func TestParseTraceIP(t *testing.T) {
	ip, err := ParseTraceIP(trace)
	if err != nil || ip.String() != "203.0.113.9" {
		t.Fatalf("got %v %v", ip, err)
	}
	ip, err = ParseTraceIP("ip=::ffff:198.51.100.1\n")
	if err != nil || ip.String() != "198.51.100.1" {
		t.Fatalf("mapped: %v %v", ip, err)
	}
	for _, bad := range []string{"", "loc=NL\n", "ip=notanip\n", "<html>blocked</html>"} {
		if _, err := ParseTraceIP(bad); !errors.Is(err, ErrNoIP) {
			t.Errorf("%q: err %v", bad, err)
		}
	}
}

func TestWANUsesInterfaceAndTrace(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{"curl": {out: trace}}}
	w, _ := newWAN(r)
	if _, _, ok := w.IP(); ok {
		t.Fatal("ip before fetch")
	}
	if err := w.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	ip, at, ok := w.IP()
	if !ok || ip.String() != "203.0.113.9" || at.IsZero() {
		t.Fatalf("%v %v %v", ip, at, ok)
	}
	args := strings.Join(r.calls[0].args, " ")
	if !strings.Contains(args, "--interface wan") || !strings.HasSuffix(args, TraceURL) {
		t.Fatalf("args %q", args)
	}
}

func TestWANHourlyThrottleAndInvalidate(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{"curl": {out: trace}}}
	w, clk := newWAN(r)
	ctx := context.Background()
	_ = w.Ensure(ctx)
	_ = w.Ensure(ctx)
	clk.Advance(59 * time.Minute)
	_ = w.Ensure(ctx)
	if r.n() != 1 {
		t.Fatalf("calls %d, want 1", r.n())
	}
	clk.Advance(2 * time.Minute)
	_ = w.Ensure(ctx)
	if r.n() != 2 {
		t.Fatalf("after hour: %d", r.n())
	}
	w.Invalidate()
	_ = w.Ensure(ctx)
	if r.n() != 3 {
		t.Fatalf("after invalidate: %d", r.n())
	}
	if f, fl := w.Counters(); f != 3 || fl != 0 {
		t.Fatalf("counters %d %d", f, fl)
	}
}

func TestWANFailureKeepsLastValue(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{"curl": {out: trace}}}
	w, clk := newWAN(r)
	ctx := context.Background()
	_ = w.Ensure(ctx)
	_, at0, _ := w.IP()
	clk.Advance(2 * time.Hour)
	for _, bad := range []resp{{code: 28}, {err: errors.New("exec")}, {out: "garbage"}} {
		r.resp["curl"] = bad
		if err := w.Ensure(ctx); err == nil {
			t.Fatalf("%+v: want error", bad)
		}
		ip, at, ok := w.IP()
		if !ok || ip.String() != "203.0.113.9" || !at.Equal(at0) {
			t.Fatalf("value lost: %v %v %v", ip, at, ok)
		}
		clk.Advance(MaxBackoff)
	}
	if f, fl := w.Counters(); f != 4 || fl != 3 {
		t.Fatalf("counters %d %d", f, fl)
	}
	// Retry throttle: no new curl within RetryInterval after a failure.
	r.resp["curl"] = resp{code: 28}
	_ = w.Ensure(ctx)
	n := r.n()
	_ = w.Ensure(ctx)
	if r.n() != n {
		t.Fatal("retry not throttled")
	}
	// Recovery.
	r.resp["curl"] = resp{out: "ip=198.51.100.7\n"}
	clk.Advance(MaxBackoff)
	if err := w.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if ip, _, _ := w.IP(); ip.String() != "198.51.100.7" {
		t.Fatalf("ip %v", ip)
	}
}

const rulesStd = `0:	from all lookup local
5210:	from all fwmark 0x80000/0xff0000 lookup main
5230:	from all fwmark 0x100000/0xff0000 lookup default
5255:	from all fwmark 0x4000000/0x4000000 lookup 52
5260:	from all lookup 52
5270:	from all lookup main
32766:	from all lookup main
32767:	from all lookup default
`

const rulesWrt4 = `0:	from all lookup local
1310:	from all fwmark 0x4000000/0x4000000 lookup 52
1370:	from all iif lo lookup 100
32766:	from all lookup main
`

const routeGetTS = "1.1.1.1 dev tailscale0 table 52 src 100.64.0.5 uid 0\n    cache\n"

const routeTS = `default dev tailscale0 scope link
100.64.0.0/10 dev tailscale0 scope link
`

func TestVerdict(t *testing.T) {
	m, k := DefaultMark, DefaultMask
	cases := []struct {
		name, rules, routes string
		want                Kind
		reason              string
	}{
		{"ok std", rulesStd, routeTS, OK, ""},
		{"ok lab2", rulesWrt4, routeTS, OK, ""},
		{"ok via", rulesStd, "default via 100.100.100.100 dev tailscale0 metric 1\n", OK, ""},
		{"rule missing", strings.Replace(rulesStd, "5255:	from all fwmark 0x4000000/0x4000000 lookup 52\n", "", 1), routeTS, Missing, "no rule"},
		{"wrong table", strings.Replace(rulesStd, "lookup 52\n5260", "lookup 53\n5260", 1), routeTS, Missing, "no rule"},
		{"wrong mask", strings.Replace(rulesStd, "0x4000000/0x4000000", "0x4000000/0xff000000", 1), routeTS, Missing, "no rule"},
		{"negated", strings.Replace(rulesStd, "from all fwmark 0x4000000", "from all not fwmark 0x4000000", 1), routeTS, Missing, "no rule"},
		{"route missing", rulesStd, "", Missing, "no default route"},
		{"route wrong dev", rulesStd, "default via 192.0.2.1 dev wan\n100.64.0.0/10 dev tailscale0\n", Missing, "no default route"},
		{"blackhole", rulesStd, "blackhole default\n", Missing, "no default route"},
		{"garbled rules", "Segmentation fault\n", routeTS, Unknown, "not recognised"},
		{"empty rules", "", routeTS, Unknown, "not recognised"},
	}
	for _, c := range cases {
		v := Verdict(c.rules, c.routes, m, k, "52")
		if v.Kind != c.want || !strings.Contains(v.Reason, c.reason) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
}

func TestVerdictMarkWithoutMask(t *testing.T) {
	rules := "100:	from all fwmark 0x4000000 lookup 52\n"
	if v := Verdict(rules, routeTS, 0x4000000, 0xffffffff, "52"); v.Kind != OK {
		t.Fatalf("%+v", v)
	}
	if v := Verdict(rules, routeTS, DefaultMark, DefaultMask, "52"); v.Kind != Missing {
		t.Fatalf("%+v", v)
	}
}

func TestRouteCheckerRuns(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{
		"ip rule show":           {out: rulesStd},
		"ip route show table 52": {out: routeTS},
		"ip route get":           {out: routeGetTS},
	}}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != OK {
		t.Fatalf("%+v", v)
	}
	r.resp["ip route show table 52"] = resp{out: "", code: 0}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Missing {
		t.Fatalf("%+v", v)
	}
	boom := errors.New("boom")
	r.resp["ip rule show"] = resp{err: boom}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Unknown || !errors.Is(v.Err, boom) {
		t.Fatalf("%+v", v)
	}
	r.resp["ip rule show"] = resp{code: 2}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Unknown {
		t.Fatalf("%+v", v)
	}
}

func TestSummarize(t *testing.T) {
	ok := probe.Result{Reach: true, Attribution: probe.AttrOK}
	leak := probe.Result{Reach: true, Attribution: probe.AttrLeak}
	unk := probe.Result{Reach: true, Attribution: probe.AttrUnknown}
	noreach := probe.Result{Attribution: probe.AttrOK}
	kOK := &RouteVerdict{Kind: OK}
	kMiss := &RouteVerdict{Kind: Missing}
	kUnk := &RouteVerdict{Kind: Unknown}
	cases := []struct {
		name         string
		r            probe.Result
		in           SummaryInput
		reach        bool
		egress, attr string
	}{
		{"plain ok", ok, SummaryInput{TestRoute: TriYes}, true, EgressOK, AttrVerified},
		{"ts-exit ok", ok, SummaryInput{TestRoute: TriYes, Kernel: kOK}, true, EgressOK, AttrVerified},
		{"ts-exit rule removed", ok, SummaryInput{TestRoute: TriYes, Kernel: kMiss}, true, EgressOK, AttrFailed},
		{"ts-exit kernel unknown", ok, SummaryInput{TestRoute: TriYes, Kernel: kUnk}, true, EgressOK, AttrUnknown},
		{"testroute no", ok, SummaryInput{TestRoute: TriNo}, true, EgressOK, AttrFailed},
		{"testroute unknown", ok, SummaryInput{}, true, EgressOK, AttrUnknown},
		{"leak", leak, SummaryInput{TestRoute: TriYes}, true, EgressLeak, AttrFailed},
		{"trace unknown", unk, SummaryInput{TestRoute: TriYes}, true, EgressUnknown, AttrVerified},
		{"no reach", noreach, SummaryInput{TestRoute: TriYes}, false, EgressUnknown, AttrVerified},
	}
	for _, c := range cases {
		s := Summarize(c.r, c.in)
		if s.Reach != c.reach || s.Egress != c.egress || s.Attribution != c.attr {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
}

// R2-F8: a rule with an ingress/source selector cannot match local traffic;
// the kernel's own answer for a marked local flow is authoritative.
func TestReview2_F8_RuleSelectorsAndRouteGet(t *testing.T) {
	m, k := DefaultMark, DefaultMask
	for _, sel := range []string{"iif wan", "iif lo", "from 192.0.2.0/24", "uidrange 1000-1000"} {
		rules := strings.Replace(rulesStd, "from all fwmark 0x4000000", "from all "+sel+" fwmark 0x4000000", 1)
		rules = strings.Replace(rules, "from all "+sel, "from all "+sel, 1)
		if sel[:4] == "from" {
			rules = strings.Replace(rulesStd, "from all fwmark 0x4000000", sel+" fwmark 0x4000000", 1)
		}
		if v := Verdict(rules, routeTS, m, k, "52"); v.Kind != Missing {
			t.Errorf("%s: %+v", sel, v)
		}
	}
	// shadowed by an earlier catch-all
	sh := strings.Replace(rulesStd, "5255:", "5265:", 1)
	sh = strings.Replace(sh, "0:\tfrom all lookup local\n", "0:\tfrom all lookup local\n5100:\tfrom all lookup main\n", 1)
	if v := Verdict(sh, routeTS, m, k, "52"); v.Kind != Missing {
		t.Errorf("shadowed: %+v", v)
	}
	// ip route get is authoritative
	r := &fakeRun{resp: map[string]resp{
		"ip rule show":           {out: rulesStd},
		"ip route show table 52": {out: routeTS},
		"ip route get":           {out: "1.1.1.1 via 192.0.2.1 dev wan table main src 192.0.2.5 uid 0\n"},
	}}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Missing {
		t.Fatalf("route get via wan: %+v", v)
	}
	r.resp["ip route get"] = resp{out: "1.1.1.1 dev tailscale0 table main src 100.64.0.5\n"}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Missing {
		t.Fatalf("wrong table: %+v", v)
	}
	r.resp["ip route get"] = resp{code: 2}
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != Unknown {
		t.Fatalf("failed route get: %+v", v)
	}
	r.resp["ip route get"] = resp{out: routeGetTS}
	var got []string
	if v := (RouteChecker{Run: r}).Check(context.Background()); v.Kind != OK {
		t.Fatalf("%+v", v)
	}
	for _, c := range r.calls {
		got = append(got, strings.Join(c.args, " "))
	}
	if !strings.Contains(strings.Join(got, "|"), "route get 1.1.1.1 mark 0x4000000") {
		t.Fatalf("calls %v", got)
	}
}

type blockRun struct {
	release chan struct{}
	started chan struct{}
}

func (b *blockRun) Exec(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-b.release
	return []byte(trace), 0, nil
}

// R2-F9: a slow WAN fetch must not delay the probe path.
func TestReview2_F9_AsyncRefreshDoesNotBlock(t *testing.T) {
	b := &blockRun{release: make(chan struct{}), started: make(chan struct{}, 1)}
	clk := clock.NewFake(time.Unix(1_800_000_000, 0))
	w := NewWAN(b, clk, "")
	done := make(chan struct{})
	go func() { w.EnsureAsync(); w.EnsureAsync(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("EnsureAsync blocked on the slow fetch")
	}
	<-b.started
	if _, _, ok := w.IP(); ok {
		t.Fatal("value before fetch finished")
	}
	close(b.release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, _, ok := w.IP(); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("async refresh never completed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f, _ := w.Counters(); f != 1 {
		t.Fatalf("fetches %d", f)
	}
}

// R2-F10: failures back off exponentially and invalidation is rate limited.
func TestReview2_F10_BackoffAndInvalidateGap(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{"curl": {code: 28}}}
	w, clk := newWAN(r)
	ctx := context.Background()
	_ = w.Ensure(ctx) // attempt 1 at t0
	for _, want := range []time.Duration{5, 10, 20, 40, 60, 60} {
		d := want * time.Minute
		n := r.n()
		clk.Advance(d - time.Second)
		_ = w.Ensure(ctx)
		if r.n() != n {
			t.Fatalf("retried before %v", d)
		}
		clk.Advance(time.Second)
		_ = w.Ensure(ctx)
		if r.n() != n+1 {
			t.Fatalf("no retry at %v", d)
		}
	}
	// invalidate: one early refresh per InvalidateGap
	n := r.n()
	w.Invalidate()
	_ = w.Ensure(ctx)
	w.Invalidate()
	clk.Advance(time.Minute)
	w.Invalidate()
	_ = w.Ensure(ctx)
	if r.n() > n+1 {
		t.Fatalf("invalidate bypassed throttle: %d", r.n()-n)
	}
	// success is hourly limited too
	r2 := &fakeRun{resp: map[string]resp{"curl": {out: trace}}}
	w2, clk2 := newWAN(r2)
	_ = w2.Ensure(ctx)
	clk2.Advance(30 * time.Minute)
	w2.Invalidate()
	_ = w2.Ensure(ctx)
	w2.Invalidate()
	clk2.Advance(time.Minute)
	_ = w2.Ensure(ctx)
	if r2.n() != 2 {
		t.Fatalf("calls %d", r2.n())
	}
}

// rulesPR42 is the real `ip rule show` of a lab router with the fail-closed
// rule 5261 (PR #42).
const rulesPR42 = `0:	from all lookup local
5210:	from all fwmark 0x80000/0xff0000 lookup main
5230:	from all fwmark 0x80000/0xff0000 lookup default
5250:	from all fwmark 0x80000/0xff0000 unreachable
5255:	from all to 100.64.0.0/10 lookup 52
5260:	from all fwmark 0x4000000/0x4000000 lookup 52
5261:	from all fwmark 0x4000000/0x4000000 unreachable
5265:	not from all fwmark 0x4000000/0x4000000 goto 32766
5270:	from all lookup 52
32766:	from all lookup main
32767:	from all lookup default
`

const routeGetOKPR42 = "1.1.1.1 dev tailscale0 table 52 src 100.64.0.23 mark 0x4000000 uid 0\n    cache\n"

func TestFailClosedRule5261(t *testing.T) {
	if v := Verdict(rulesPR42, routeTS, DefaultMark, DefaultMask, "52"); v.Kind != OK {
		t.Fatalf("rule parsing with unreachable/goto rules: %+v", v)
	}
	mk := func(rules, tab string, get resp) *fakeRun {
		return &fakeRun{resp: map[string]resp{
			"ip rule show":           {out: rules},
			"ip route show table 52": {out: tab},
			"ip route get":           get,
		}}
	}
	chk := func(r *fakeRun) RouteVerdict { return (RouteChecker{Run: r}).Check(context.Background()) }
	if v := chk(mk(rulesPR42, routeTS, resp{out: routeGetOKPR42})); v.Kind != OK {
		t.Fatalf("healthy PR42 router: %+v", v)
	}
	unreach := resp{out: "RTNETLINK answers: Network is unreachable\n", code: 2}
	// 5260 missing: the marked lookup hits 5261.
	no5260 := strings.Replace(rulesPR42, "5260:\tfrom all fwmark 0x4000000/0x4000000 lookup 52\n", "", 1)
	if v := chk(mk(no5260, routeTS, unreach)); v.Kind != Missing || !strings.Contains(v.Reason, "fail-closed") || !strings.Contains(v.Reason, "no rule") {
		t.Fatalf("5260 missing: %+v", v)
	}
	// 5260 present, table 52 empty.
	if v := chk(mk(rulesPR42, "", unreach)); v.Kind != Missing || !strings.Contains(v.Reason, "fail-closed") || !strings.Contains(v.Reason, "no default route") {
		t.Fatalf("table empty: %+v", v)
	}
	// Exec timeout and a failure without the unreachable text stay Unknown.
	if v := chk(mk(rulesPR42, routeTS, resp{err: context.DeadlineExceeded})); v.Kind != Unknown {
		t.Fatalf("timeout: %+v", v)
	}
	if v := chk(mk(rulesPR42, routeTS, resp{out: "Cannot open netlink socket\n", code: 1})); v.Kind != Unknown {
		t.Fatalf("unrelated failure: %+v", v)
	}
}

// scripted answers the n-th Exec call with the n-th response.
type scripted struct {
	mu    sync.Mutex
	calls [][]string
	resps []resp
}

func (s *scripted) Exec(_ context.Context, name string, args ...string) ([]byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, append([]string{name}, args...))
	r := s.resps[len(s.calls)-1]
	return []byte(r.out), r.code, r.err
}

func TestAliveSecondTargetSavesLossyWAN(t *testing.T) {
	s := &scripted{resps: []resp{{out: "000", code: 28}, {out: "200"}}}
	w, _ := newWAN(&fakeRun{})
	w.run = s
	if err := w.Alive(context.Background(), "https://www.gstatic.com/generate_204"); err != nil {
		t.Fatalf("a passing second attempt must count as alive: %v", err)
	}
	if len(s.calls) != 2 {
		t.Fatalf("want 2 attempts, got %d", len(s.calls))
	}
	line0, line1 := strings.Join(s.calls[0], " "), strings.Join(s.calls[1], " ")
	if !strings.HasSuffix(line0, "https://www.gstatic.com/generate_204") || !strings.HasSuffix(line1, TraceURL) {
		t.Fatalf("targets: %q / %q", line0, line1)
	}
	for _, l := range []string{line0, line1} {
		if !strings.Contains(l, "--connect-timeout 2") || !strings.Contains(l, "--max-time 3") {
			t.Fatalf("timeouts missing: %q", l)
		}
	}
}

func TestAliveFirstSuccessStopsAndBothFailIsDown(t *testing.T) {
	s := &scripted{resps: []resp{{out: "204"}}}
	w, _ := newWAN(&fakeRun{})
	w.run = s
	if err := w.Alive(context.Background(), "u"); err != nil || len(s.calls) != 1 {
		t.Fatalf("err=%v calls=%d", err, len(s.calls))
	}
	s = &scripted{resps: []resp{{out: "000", code: 28}, {out: "000"}}}
	w.run = s
	if err := w.Alive(context.Background(), "u"); err == nil || len(s.calls) != 2 {
		t.Fatalf("both failing must be down: err=%v calls=%d", err, len(s.calls))
	}
}

func TestAliveBudget(t *testing.T) {
	if AliveBudget > 7*time.Second {
		t.Fatalf("worst case %v exceeds 7 s", AliveBudget)
	}
}

func TestWANUnboundDevice(t *testing.T) {
	r := &fakeRun{resp: map[string]resp{"curl": {out: trace}}}
	clk := clock.NewFake(time.Unix(1_800_000_000, 0))
	w := NewWAN(r, clk, "")
	if err := w.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := w.Alive(context.Background(), "https://example.com/"); err != nil {
		t.Fatal(err)
	}
	if r.n() != 2 {
		t.Fatalf("calls %d", r.n())
	}
	for _, c := range r.calls {
		if args := strings.Join(c.args, " "); strings.Contains(args, "--interface") || !strings.Contains(args, "--ipv4") {
			t.Fatalf("args %q", args)
		}
	}
}

// A proxy in the environment must not carry a WAN check: every curl run says
// so, bound to a device or not.
func TestWANIgnoresProxyEnvironment(t *testing.T) {
	for _, dev := range []string{DefaultWANDev, ""} {
		r := &fakeRun{resp: map[string]resp{"curl": {code: 28}}}
		w := NewWAN(r, clock.NewFake(time.Unix(1_800_000_000, 0)), dev)
		_ = w.Alive(context.Background(), "http://example.com/")
		_ = w.Ensure(context.Background())
		if len(r.calls) != 3 { // two liveness targets and the address fetch
			t.Fatalf("dev %q: %d calls", dev, len(r.calls))
		}
		for _, c := range r.calls {
			i := slices.Index(c.args, "--noproxy")
			if i < 0 || i+1 >= len(c.args) || c.args[i+1] != "*" {
				t.Errorf("dev %q: args %q", dev, c.args)
			}
		}
	}
}
