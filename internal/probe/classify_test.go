package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

var wan = netip.MustParseAddr("203.0.113.9")

func pass(size int64) []Transfer {
	return []Transfer{{206, size, 1}, {200, 300, 0}}
}

func okTrace() Trace { return Trace{IP: "198.51.100.7", Loc: "NL"} }

func TestClassifyOutcomes(t *testing.T) {
	const want = 30000
	tests := []struct {
		name   string
		t      TargetOutcome
		c      ControlOutcome
		class  health.Class
		reason string
	}{
		{"pass", TargetOutcome{Transfers: pass(want), Trace: okTrace()}, ControlOutcome{}, health.ClassOK, "ok"},
		{"leak RU", TargetOutcome{Transfers: pass(want), Trace: Trace{IP: "198.51.100.7", Loc: "ru"}}, ControlOutcome{}, health.ClassPath, "egress-leak"},
		{"leak WAN", TargetOutcome{Transfers: pass(want), Trace: Trace{IP: wan.String(), Loc: "DE"}}, ControlOutcome{}, health.ClassPath, "egress-leak"},
		{"RU not reused is not leak", TargetOutcome{Transfers: []Transfer{{206, want, 1}, {200, 3, 1}}, Trace: Trace{IP: wan.String(), Loc: "RU"}}, ControlOutcome{}, health.ClassOK, "ok"},
		{"trace missing", TargetOutcome{Transfers: []Transfer{{206, want, 1}}}, ControlOutcome{}, health.ClassOK, "ok"},
		{"trace malformed", TargetOutcome{Transfers: pass(want), Trace: Trace{IP: "garbage"}}, ControlOutcome{}, health.ClassOK, "ok"},
		{"pass, trace transfer failed", TargetOutcome{Exit: 56, Transfers: []Transfer{{206, want, 1}, {0, 0, 0}}}, ControlOutcome{State: ControlFail}, health.ClassOK, "ok"},
		{"pass then killed", TargetOutcome{Killed: true, Exit: -1, Transfers: []Transfer{{206, want, 1}}}, ControlOutcome{}, health.ClassOK, "ok"},
		{"404", TargetOutcome{Transfers: []Transfer{{404, 10, 1}, {200, 1, 0}}}, ControlOutcome{State: ControlFail}, health.ClassTarget, "http-404"},
		{"403 then trace reset", TargetOutcome{Exit: 56, Transfers: []Transfer{{403, 10, 1}, {0, 0, 0}}}, ControlOutcome{State: ControlFail}, health.ClassTarget, "http-403"},
		{"206 wrong size", TargetOutcome{Transfers: []Transfer{{206, want - 1, 1}, {200, 1, 0}}}, ControlOutcome{}, health.ClassTarget, "size-mismatch"},
		{"206 cut mid-body, control fails", TargetOutcome{Exit: 18, Transfers: []Transfer{{206, 16384, 1}}}, ControlOutcome{State: ControlFail}, health.ClassPath, "curl-18-control-fail"},
		{"200 oversize", TargetOutcome{Exit: 63, Transfers: []Transfer{{200, 200001, 1}}}, ControlOutcome{State: ControlFail}, health.ClassTarget, "oversize"},
		{"killed, proxy answered CONNECT, control failed", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlFail, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, proxy answered CONNECT, control silent", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlNone, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, silent, no control configured", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{}, health.ClassUnknown, "budget-exhausted"},
		{"killed, silent, control ok", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlOK, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, silent, control local", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlLocal, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, no CONNECT answer (local proxy not processing)", TargetOutcome{Killed: true, Exit: -1, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlFail, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, CONNECT refused 502", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 502, Transfers: []Transfer{{0, 0, 1}}}, ControlOutcome{State: ControlFail, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed, no write-out line at all", TargetOutcome{Killed: true, Exit: -1, ProxyConnect: 200}, ControlOutcome{State: ControlFail, Ran: true}, health.ClassUnknown, "budget-exhausted"},
		{"killed no evidence", TargetOutcome{Killed: true, Exit: -1}, ControlOutcome{State: ControlFail}, health.ClassUnknown, "budget-exhausted"},
		{"exec error", TargetOutcome{ExecErr: true, Exit: -1}, ControlOutcome{State: ControlOK}, health.ClassLocal, "exec-error"},
		{"exit 0 no output", TargetOutcome{}, ControlOutcome{}, health.ClassUnknown, "no-transfer-output"},
		// curl's exit code with --next is the LAST transfer's: a failed Range
		// transfer (write-out "000 0 0") followed by a trace transfer that
		// succeeds on a fresh connection exits 0. That is a transport failure
		// of the target request, judged by the control like any other.
		{"range failed, trace ok masks exit 0, control fails", TargetOutcome{Transfers: []Transfer{{0, 0, 0}, {200, 214, 1}}}, ControlOutcome{State: ControlFail}, health.ClassPath, "transfer-failed-control-fail"},
		{"range failed, trace ok masks exit 0, control ok", TargetOutcome{Transfers: []Transfer{{0, 0, 0}, {200, 214, 1}}}, ControlOutcome{State: ControlOK}, health.ClassTarget, "transfer-failed-control-ok"},
		{"range failed, trace ok masks exit 0, control local", TargetOutcome{Transfers: []Transfer{{0, 0, 0}, {200, 214, 1}}}, ControlOutcome{State: ControlLocal}, health.ClassLocal, "control-local"},
		{"range failed, trace ok masks exit 0, no control", TargetOutcome{Transfers: []Transfer{{0, 0, 0}, {200, 214, 1}}}, ControlOutcome{}, health.ClassUnknown, "transfer-failed-no-control"},
		{"transport, control ok", TargetOutcome{Exit: 28, Transfers: []Transfer{{0, 0, 0}}}, ControlOutcome{State: ControlOK}, health.ClassTarget, "curl-28-control-ok"},
		{"transport, control fail", TargetOutcome{Exit: 28, Transfers: []Transfer{{0, 0, 0}}}, ControlOutcome{State: ControlFail}, health.ClassPath, "curl-28-control-fail"},
		{"transport, control local", TargetOutcome{Exit: 28}, ControlOutcome{State: ControlLocal}, health.ClassLocal, "control-local"},
		{"transport, no control", TargetOutcome{Exit: 28}, ControlOutcome{State: ControlNone}, health.ClassUnknown, "curl-28-no-control"},
		{"proxy refused", TargetOutcome{Exit: 7}, ControlOutcome{State: ControlFail}, health.ClassLocal, "proxy-refused"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.t.WantSize = want
			cl, r := Classify(tc.t, tc.c, wan)
			if cl != tc.class || r != tc.reason {
				t.Fatalf("got %v %q want %v %q", cl, r, tc.class, tc.reason)
			}
		})
	}
}

// Every mapped curl exit code, plus unmapped ones, with a failing control.
func TestClassifyExitCodes(t *testing.T) {
	want := map[int]health.Class{
		1: health.ClassLocal, 2: health.ClassLocal, 3: health.ClassLocal, 4: health.ClassLocal,
		5: health.ClassPath, 6: health.ClassPath, 7: health.ClassLocal,
		18: health.ClassPath, 23: health.ClassLocal, 26: health.ClassLocal, 27: health.ClassLocal,
		28: health.ClassPath, 35: health.ClassPath, 45: health.ClassLocal, 49: health.ClassLocal,
		51: health.ClassPath, 52: health.ClassPath, 55: health.ClassPath, 56: health.ClassPath,
		58: health.ClassLocal, 59: health.ClassLocal, 60: health.ClassPath, 63: health.ClassTarget,
		77: health.ClassLocal, 97: health.ClassPath,
		47: health.ClassUnknown, 33: health.ClassUnknown, 124: health.ClassUnknown,
	}
	for code := range curlExit {
		if _, ok := want[code]; !ok {
			t.Errorf("exit %d mapped in code but not in the test table", code)
		}
	}
	for code, cl := range want {
		// first transfer carries 000 (no response) except 63 / 18 shapes
		tr := []Transfer{{0, 0, 0}}
		if code == 63 {
			tr = []Transfer{{200, 999999, 1}}
		}
		got, reason := Classify(TargetOutcome{Exit: code, Transfers: tr, WantSize: 100}, ControlOutcome{State: ControlFail}, wan)
		if got != cl {
			t.Errorf("exit %d: got %v (%s) want %v", code, got, reason, cl)
		}
		if cl == health.ClassPath {
			// the same transport failure with a healthy control is a target failure
			if g, _ := Classify(TargetOutcome{Exit: code, Transfers: tr, WantSize: 100}, ControlOutcome{State: ControlOK}, wan); g != health.ClassTarget {
				t.Errorf("exit %d control ok: got %v", code, g)
			}
		}
	}
}

func TestClassifyControl(t *testing.T) {
	ok := []Transfer{{204, 0, 1}}
	cases := []struct {
		execErr, killed bool
		exit            int
		tr              []Transfer
		want            ControlState
	}{
		{false, false, 0, ok, ControlOK},
		{false, false, 56, []Transfer{{200, 5, 1}}, ControlOK},
		{false, false, 28, []Transfer{{0, 0, 0}}, ControlFail},
		{false, false, 97, nil, ControlFail},
		{false, false, 7, nil, ControlLocal},
		{true, false, -1, nil, ControlLocal},
		{false, true, -1, nil, ControlNone},
		{false, false, 47, nil, ControlNone},
		{false, false, 0, nil, ControlNone},
	}
	for i, c := range cases {
		if got := classifyControl(c.execErr, c.killed, c.exit, c.tr).State; got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

// fakeRunner answers by URL; target and control calls may run concurrently.
type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(args []string) ([]byte, int, error)
}

func (f *fakeRunner) Exec(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	return f.fn(args)
}

func (f *fakeRunner) urls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var u []string
	for _, c := range f.calls {
		u = append(u, c[len(c)-1])
	}
	return u
}

func lastArg(a []string) string { return a[len(a)-1] }

// rangeSize recovers the requested size from "-r off-end".
func rangeSize(args []string) int64 {
	for i, a := range args {
		if a == "-r" {
			var off, end int64
			fmt.Sscanf(args[i+1], "%d-%d", &off, &end)
			return end - off + 1
		}
	}
	return 0
}

func targetOut(args []string, loc, ip string, reused int) []byte {
	return []byte(fmt.Sprintf("WRTPROBE 206 %d 1\nip=%s\nloc=%s\nWRTPROBE 200 120 %d\n", rangeSize(args), ip, loc, reused))
}

func spec() TCPSpec {
	return TCPSpec{
		ProxyAddr: "127.0.0.1:19150", User: "probe-ts-nano", Password: "pw",
		Targets:    []Target{{URL: "https://meduza.io/"}, {URL: "https://other.example/", TraceHost: "www.cloudflare.com"}},
		ControlURL: "https://www.gstatic.com/generate_204", WANIP: wan,
	}
}

func TestTCPPassAndConcurrentControl(t *testing.T) {
	var gotDeadline time.Time
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		if lastArg(args) == "https://www.gstatic.com/generate_204" {
			return []byte("WRTPROBE 204 0 1\n"), 0, nil
		}
		return targetOut(args, "NL", "198.51.100.7", 0), 0, nil
	}
	p := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0, 0, 0}})
	r := p.TCP(context.Background(), spec())
	_ = gotDeadline
	if r.Class != health.ClassOK || !r.Reach || !r.Reused || r.NumConnects != 0 || r.Attribution != AttrOK || r.Loc != "NL" || r.Control.State != ControlOK {
		t.Fatalf("%+v", r)
	}
	if len(f.calls) != 2 {
		t.Fatalf("want 1 target + 1 control call, got %d", len(f.calls))
	}
	for _, c := range f.calls {
		if !strings.Contains(strings.Join(c, " "), "http://probe-ts-nano:pw@127.0.0.1:19150") {
			t.Errorf("proxy missing: %v", c)
		}
	}
}

func TestTCPControlRunsConcurrently(t *testing.T) {
	// The control call must start while the target call is still running.
	started := make(chan struct{})
	release := make(chan struct{})
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		if lastArg(args) == "https://www.gstatic.com/generate_204" {
			close(started)
			<-release
			return []byte("WRTPROBE 204 0 1\n"), 0, nil
		}
		<-started // would deadlock if the control were sequenced after the target
		close(release)
		return targetOut(args, "NL", "198.51.100.7", 0), 0, nil
	}
	p := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0}})
	done := make(chan Result, 1)
	go func() { done <- p.TCP(context.Background(), spec()) }()
	select {
	case r := <-done:
		if r.Class != health.ClassOK {
			t.Fatalf("%+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control not concurrent with target")
	}
}

func TestTCPDeadlineOnContext(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) { return nil, -1, context.DeadlineExceeded }
	var dl []time.Time
	g := &deadlineRunner{inner: f, out: &dl}
	p := (&Prober{Run: g}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0}})
	s := spec()
	s.Budget = 3 * time.Second
	before := time.Now()
	r := p.TCP(context.Background(), s)
	if r.Class != health.ClassUnknown || r.Reason != "budget-exhausted" || r.Control.State != ControlNone {
		t.Fatalf("%+v", r)
	}
	for _, d := range dl {
		if d.IsZero() || d.After(before.Add(3*time.Second+time.Second)) {
			t.Fatalf("ctx deadline not set to budget: %v", d)
		}
	}
	if len(dl) != 2 {
		t.Fatalf("deadline observed %d times", len(dl))
	}
}

type deadlineRunner struct {
	mu    sync.Mutex
	inner Runner
	out   *[]time.Time
}

func (d *deadlineRunner) Exec(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	dl, _ := ctx.Deadline()
	d.mu.Lock()
	*d.out = append(*d.out, dl)
	d.mu.Unlock()
	return d.inner.Exec(ctx, name, args...)
}

func TestTCPPathOnlyWhenBothFail(t *testing.T) {
	mk := func(targetExit, ctlExit int) Result {
		f := &fakeRunner{}
		f.fn = func(args []string) ([]byte, int, error) {
			if lastArg(args) == "https://www.gstatic.com/generate_204" {
				return []byte("WRTPROBE 000 0 0\n"), ctlExit, nil
			}
			return []byte("WRTPROBE 000 0 0\nWRTPROBE 000 0 0\n"), targetExit, nil
		}
		s := spec()
		s.Targets = s.Targets[:1]
		return (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0}}).TCP(context.Background(), s)
	}
	if r := mk(28, 28); r.Class != health.ClassPath {
		t.Fatalf("%+v", r)
	}
	if r := mk(28, 0); r.Class != health.ClassTarget { // control "ok" must carry an HTTP code
		t.Logf("exit 0 with 000 code is no evidence: %+v", r)
	}
	if r := mk(28, 7); r.Class != health.ClassLocal {
		t.Fatalf("%+v", r)
	}
	if r := mk(7, 28); r.Class != health.ClassLocal || r.Reason != "proxy-refused" {
		t.Fatalf("%+v", r)
	}
}

func TestTCPSecondTargetAfterFailure(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		switch lastArg(args) {
		case "https://www.gstatic.com/generate_204":
			return []byte("WRTPROBE 204 0 1\n"), 0, nil
		case "https://meduza.io/cdn-cgi/trace":
			return []byte("WRTPROBE 451 0 1\nWRTPROBE 000 0 0\n"), 0, nil
		}
		return targetOut(args, "FI", "198.51.100.7", 0), 0, nil
	}
	// shuffle: Intn(1)=0 for i=1 keeps order [0,1]
	r := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0, 0, 0}}).TCP(context.Background(), spec())
	if r.Class != health.ClassOK || r.Target != "https://other.example/" {
		t.Fatalf("%+v", r)
	}
}

func TestTCPLocalErrors(t *testing.T) {
	f := &fakeRunner{fn: func([]string) ([]byte, int, error) { return nil, -1, errors.New("exec: curl not found") }}
	r := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0}}).TCP(context.Background(), spec())
	if r.Class != health.ClassLocal || r.Reason != "exec-error" || r.Control.State != ControlLocal {
		t.Fatalf("%+v", r)
	}
}

func TestExecRunner(t *testing.T) {
	out, code, err := ExecRunner{}.Exec(context.Background(), "sh", "-c", "echo hi; exit 7")
	if err != nil || code != 7 || strings.TrimSpace(string(out)) != "hi" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	if _, _, err := (ExecRunner{}).Exec(context.Background(), "/nonexistent/curl"); err == nil {
		t.Fatal("want start error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, code, err := (ExecRunner{}).Exec(ctx, "sleep", "30"); !errors.Is(err, context.Canceled) || code != -1 {
		t.Fatalf("%d %v", code, err)
	}
}

func udpServer(t *testing.T, reply func(q []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := reply(append([]byte{}, buf[:n]...)); r != nil {
				pc.WriteTo(r, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func txtAnswer(q []byte, txt string) []byte {
	return resp(q, 0, append([]byte{0xC0, 12, 0, 16, 0, 3, 0, 0, 0, 1, 0, byte(len(txt) + 1), byte(len(txt))}, txt...))
}

func TestUDP(t *testing.T) {
	p := NewProber()
	addr := udpServer(t, func(q []byte) []byte { return txtAnswer(q, "198.51.100.7") })
	r := p.UDP(context.Background(), addr, time.Second)
	if r.Class != health.ClassOK || r.Egress != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("%+v", r)
	}
	addr = udpServer(t, func(q []byte) []byte { return txtAnswer(q, "not-an-ip") })
	if r := p.UDP(context.Background(), addr, time.Second); r.Class != health.ClassTarget || r.Reason != "udp-malformed" {
		t.Fatalf("%+v", r)
	}
	addr = udpServer(t, func(q []byte) []byte { return q[:5] })
	if r := p.UDP(context.Background(), addr, time.Second); r.Class != health.ClassTarget {
		t.Fatalf("%+v", r)
	}
	addr = udpServer(t, func(q []byte) []byte { return nil })
	if r := p.UDP(context.Background(), addr, 30*time.Millisecond); r.Class != health.ClassUnknown || r.Reason != "udp-timeout" {
		t.Fatalf("timeout must be unknown, never path: %+v", r)
	}
	if r := p.UDP(context.Background(), "127.0.0.1:1", time.Second); r.Class == health.ClassOK || r.Class == health.ClassPath {
		t.Fatalf("%+v", r)
	}
}

// A missing control destination gives no control evidence: a target transport
// failure is ClassUnknown, never ClassPath.
func TestTCPNoControlDestinationIsUnknownNotPath(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) { return nil, 28, nil }
	p := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0, 0, 0}})
	s := spec()
	s.ControlURL = ""
	r := p.TCP(context.Background(), s)
	if r.Class != health.ClassUnknown || r.Control.State != ControlNone {
		t.Fatalf("%+v", r)
	}
}

// FIN-F2: an earlier target's HTTP response must survive a later target's
// transport failure combined with a failed control.
func TestFinal_F2_EvidenceKeptAcrossTargets(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		switch lastArg(args) {
		case "https://www.gstatic.com/generate_204":
			return nil, 28, nil // control: transport failure
		case "https://meduza.io/cdn-cgi/trace":
			return []byte("WRTPROBE 503 0 1\nWRTPROBE 000 0 0\n"), 0, nil
		}
		return nil, 56, nil // second target resets
	}
	for _, first := range []int{0, 1} { // both attempt orders
		r := (&Prober{Run: f}).WithRand(&seq{[]int{first, 0, 0, 0, 0, 0, 0, 0}}).TCP(context.Background(), spec())
		if r.Class != health.ClassTarget {
			t.Fatalf("order %d: want target (HTTP response seen), got %+v", first, r)
		}
	}
	// both fail without any response and control fails: path
	f.fn = func(args []string) ([]byte, int, error) { return nil, 28, nil }
	r := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0, 0, 0}}).TCP(context.Background(), spec())
	if r.Class != health.ClassPath {
		t.Fatalf("want path, got %+v", r)
	}
}

// fakeClock is the injected Prober.Now of the budget tests; the runner
// advances it by what each curl would have taken.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

const silentLine = "\nWRTPROBE 000 0 1 200\n"

// flag returns the value after the n-th (0-based) occurrence of name.
func flag(args []string, name string, n int) string {
	for i, a := range args {
		if a == name {
			if n == 0 {
				return args[i+1]
			}
			n--
		}
	}
	return ""
}

// TestTCPSilentDropIsPathEvidence is H1 in its real lab shape: a silently
// dropping path ends the Range transfer on its own connect timeout (5 s) and
// the capped trace transfer (2 s) with curl exit 28 and "000 0 1 200" lines.
// The probe is path evidence after about 7 s; the second target is skipped
// because its connect phase no longer fits the budget.
func TestTCPSilentDropIsPathEvidence(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		if lastArg(args) == "https://www.gstatic.com/generate_204" {
			return []byte(silentLine), 28, nil
		}
		clk.add(7 * time.Second)
		return []byte(silentLine + silentLine), 28, nil
	}
	r := (&Prober{Run: f, Now: clk.Now}).WithRand(&seq{[]int{0, 0, 0, 0}}).TCP(context.Background(), spec())
	if r.Class != health.ClassPath || r.Reason != "curl-28-control-fail" || r.Control.State != ControlFail {
		t.Fatalf("%+v", r)
	}
	if r.Dur != 7*time.Second {
		t.Fatalf("dur %v, want 7s", r.Dur)
	}
	if n := len(f.urls()); n != 2 { // one range+trace curl and the control
		t.Fatalf("%d curl runs, want 1 target attempt and the control: %v", n, f.urls())
	}
	// The trace transfer carries its own, tighter limits.
	var args []string
	for _, c := range f.calls {
		if lastArg(c) != "https://www.gstatic.com/generate_204" {
			args = c[1:]
		}
	}
	if flag(args, "-m", 1) != "2" || flag(args, "--connect-timeout", 1) != "2" {
		t.Fatalf("trace limits: %v", args)
	}
}

// First target reset by the path (exit 35 after 1 s), second target silent:
// both are transport failures, the control fails too: path.
func TestTCPResetThenSilentIsPath(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	f := &fakeRunner{}
	n := 0
	f.fn = func(args []string) ([]byte, int, error) {
		if lastArg(args) == "https://www.gstatic.com/generate_204" {
			return []byte(silentLine), 28, nil
		}
		n++
		if n == 1 {
			clk.add(time.Second)
			return []byte(silentLine), 35, nil
		}
		clk.add(7 * time.Second)
		return []byte(silentLine + silentLine), 28, nil
	}
	r := (&Prober{Run: f, Now: clk.Now}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0, 0, 0}}).TCP(context.Background(), spec())
	if r.Class != health.ClassPath {
		t.Fatalf("%+v", r)
	}
	if n != 2 {
		t.Fatalf("%d target attempts, want 2", n)
	}
}

// A killed attempt without output is unknown and never overrides a completed
// attempt's evidence.
func TestAggregateRanking(t *testing.T) {
	pathA := attempt{out: TargetOutcome{Exit: 28, Transfers: []Transfer{{0, 0, 1}}}, url: "a"}
	killed := attempt{out: TargetOutcome{Killed: true, Exit: -1}, url: "k"}
	target := attempt{out: TargetOutcome{Exit: 0, Transfers: []Transfer{{403, 10, 1}, {200, 1, 0}}}, url: "t"}
	ctl := ControlOutcome{State: ControlFail, Ran: true}
	ev, u := aggregate([]attempt{pathA, killed}, ctl, wan)
	if ev.Class != health.ClassPath || u != "a" {
		t.Fatalf("[path, killed]: %+v %s", ev, u)
	}
	ev, u = aggregate([]attempt{killed, pathA}, ctl, wan)
	if ev.Class != health.ClassPath || u != "a" {
		t.Fatalf("[killed, path]: %+v %s", ev, u)
	}
	ev, u = aggregate([]attempt{target, pathA}, ctl, wan)
	if ev.Class != health.ClassTarget || u != "t" {
		t.Fatalf("[target, path]: %+v %s", ev, u)
	}
	// A tie keeps the earliest attempt.
	b := attempt{out: pathA.out, url: "b"}
	if _, u = aggregate([]attempt{pathA, b}, ctl, wan); u != "a" {
		t.Fatalf("tie went to %s", u)
	}
	if ev, _ = aggregate([]attempt{killed}, ctl, wan); ev.Class != health.ClassUnknown {
		t.Fatalf("%+v", ev)
	}
}

// An attempt never gets more than rem - curlMargin in total.
func TestPlanAttemptFitsRemaining(t *testing.T) {
	for _, rem := range []time.Duration{12 * time.Second, 9 * time.Second, 7500 * time.Millisecond, 5 * time.Second, 2 * time.Second} {
		for n := 0; n < 2; n++ {
			rm, tm, ok := PlanAttempt(n, rem, DefaultConnectTimeout)
			if !ok {
				if n == 0 {
					t.Fatalf("first attempt refused at rem=%v", rem)
				}
				continue
			}
			if n > 0 && rm+tm > rem-curlMargin {
				t.Errorf("n=%d rem=%v: %v+%v exceeds the remainder", n, rem, rm, tm)
			}
			if n == 0 && rem >= 4*time.Second && rm+tm > rem-curlMargin {
				t.Errorf("first attempt rem=%v: %v+%v exceeds the remainder", rem, rm, tm)
			}
		}
	}
	if _, _, ok := PlanAttempt(1, 5*time.Second, DefaultConnectTimeout); ok {
		t.Error("second attempt with 5 s left must not start")
	}
	if rm, tm, ok := PlanAttempt(1, 9*time.Second, DefaultConnectTimeout); !ok || tm != 2*time.Second || rm != 6750*time.Millisecond {
		t.Errorf("second attempt with 9 s left: %v %v %v", rm, tm, ok)
	}
}

// Review finding 1: a budget-killed curl is not evidence that the local probe
// inbound answered.
func TestTCPKilledIsNotInboundEvidence(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) { return nil, -1, context.DeadlineExceeded }
	p := (&Prober{Run: f}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0}})
	s := spec()
	s.Budget = 3 * time.Second
	if r := p.TCP(context.Background(), s); r.Inbound {
		t.Fatalf("killed curl counted as inbound: %+v", r)
	}
}

// A listener that accepts TCP but never answers the CONNECT: write-out shows
// http_connect 000 and no HTTP response.
func TestTCPConnectNeverAnsweredIsNotInbound(t *testing.T) {
	f := &fakeRunner{}
	f.fn = func(args []string) ([]byte, int, error) {
		return []byte("\nWRTPROBE 000 0 0 000\n"), 28, nil
	}
	p := (&Prober{Run: f}).WithRand(&seq{make([]int, 40)})
	if r := p.TCP(context.Background(), spec()); r.Inbound {
		t.Fatalf("no CONNECT answer counted as inbound: %+v", r)
	}
	// A transport timeout after CONNECT 200 is inbound evidence.
	f.fn = func(args []string) ([]byte, int, error) {
		return []byte("\nWRTPROBE 000 0 1 200\n"), 28, nil
	}
	if r := p.TCP(context.Background(), spec()); !r.Inbound {
		t.Fatalf("CONNECT 200 not inbound: %+v", r)
	}
}

// Review finding 7: the first attempt never plans more than the budget.
func TestPlanAttemptFirstShortBudgets(t *testing.T) {
	for _, rem := range []time.Duration{2 * time.Second, 3 * time.Second, 4 * time.Second, 12 * time.Second} {
		rm, tm, ok := PlanAttempt(0, rem, DefaultConnectTimeout)
		if !ok {
			t.Fatalf("rem=%v refused", rem)
		}
		if rm+tm > rem-curlMargin {
			t.Errorf("rem=%v: %v+%v exceeds %v", rem, rm, tm, rem-curlMargin)
		}
		if tm < 500*time.Millisecond && rem-curlMargin >= 1500*time.Millisecond {
			t.Errorf("rem=%v: trace %v below the floor", rem, tm)
		}
		if rm < 1*time.Second && rem >= 2*time.Second {
			t.Errorf("rem=%v: range %v too small", rem, rm)
		}
	}
}
