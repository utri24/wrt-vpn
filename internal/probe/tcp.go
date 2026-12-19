package probe

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	neturl "net/url"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// Defaults for TCPSpec.
const (
	DefaultBudget         = 12 * time.Second
	DefaultConnectTimeout = 5 * time.Second
	DefaultMaxFilesize    = 200000
	// curlMargin makes curl's own -m fire slightly before the context kill, so
	// a timeout is reported as exit 28 (transport evidence), not as a kill.
	curlMargin = 250 * time.Millisecond
	minAttempt = time.Second
	minTrace   = 500 * time.Millisecond
)

// Target is one blocked HTTPS target. TraceHost, when set, is the host whose
// /cdn-cgi/trace is fetched on the same connection (targets not behind
// Cloudflare); default is the target's own host.
// MaxEnd is the exclusive bound for the last requested byte (the asset size);
// 0 means RangeLimit.
type Target struct {
	URL, TraceHost string
	MaxEnd         int
}

// TCPSpec describes one TCP probe of one path.
type TCPSpec struct {
	// ProxyAddr is the local HTTP proxy "host:port". With User set it is the
	// v2 authenticated probe-in (http://probe-<tag>:<pw>@127.0.0.1:19150);
	// without, a v1 per-port inbound (http://127.0.0.1:<port>).
	ProxyAddr, User, Password string
	Targets                   []Target
	ControlURL                string // different provider than the targets
	Budget                    time.Duration
	ConnectTimeout            time.Duration
	MaxFilesize               int64
	WANIP                     netip.Addr // router WAN egress, for leak detection
	// LocalDNS: the path's outbound resolves names with the router's
	// resolver. A verdict that counts against the path is then re-checked
	// against local resolution of the deciding target's host (checkLocalDNS).
	LocalDNS bool
}

// Result is one probe verdict. Reach, Egress and Control are kept apart so
// reachability is never confused with attribution (G2).
type Result struct {
	Class       health.Class
	Reason      string
	Reach       bool  // target 206 with the exact size
	Code        int   // HTTP code of the Range transfer
	Bytes       int64 // bytes of the Range transfer
	Egress      netip.Addr
	Loc, Warp   string
	Reused      bool   // trace was fetched on the Range connection
	NumConnects int    // trace transfer's num_connects (valid when Egress is set)
	Attribution string // AttrOK, AttrUnknown, AttrLeak ("" if no reach)
	Control     ControlOutcome
	// Inbound: the local probe inbound answered some request of this probe
	// (CONNECT 200 or an HTTP response), whatever the verdict.
	Inbound    bool
	Target     string // URL of the deciding attempt
	Dur        time.Duration
	ControlDur time.Duration
}

// Prober runs probes through a Runner. Safe for concurrent use.
type Prober struct {
	Run  Runner
	Curl string // curl binary (default "curl")
	Now  func() time.Time
	// Resolve resolves a probe host with the router's resolver for the
	// LocalDNS check; nil means net.DefaultResolver.LookupHost.
	Resolve func(ctx context.Context, host string) error
	// After is the timer of the LocalDNS bound; nil means time.After.
	After func(time.Duration) <-chan time.Time
	mu    sync.Mutex
	rng   Rand
	rngOK bool
}

// NewProber returns a Prober using os/exec and a time-seeded RNG.
func NewProber() *Prober {
	return &Prober{Run: ExecRunner{}, Now: time.Now, rng: rand.New(rand.NewSource(time.Now().UnixNano())), rngOK: true}
}

// WithRand sets the (locked) random source and returns p.
func (p *Prober) WithRand(r Rand) *Prober { p.rng, p.rngOK = r, true; return p }

func (p *Prober) intn(n int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.rngOK {
		p.rng, p.rngOK = rand.New(rand.NewSource(time.Now().UnixNano())), true
	}
	return p.rng.Intn(n)
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Prober) curl() string {
	if p.Curl != "" {
		return p.Curl
	}
	return "curl"
}

func (p *Prober) runner() Runner {
	if p.Run != nil {
		return p.Run
	}
	return ExecRunner{}
}

func (p *Prober) newRange(maxEnd int) Range {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.rngOK {
		p.rng, p.rngOK = rand.New(rand.NewSource(time.Now().UnixNano())), true
	}
	return NewRange(p.rng, maxEnd)
}

// TCP runs the target request(s) and the independent control request
// concurrently through the same proxy under ONE deadline (spec.Budget,
// default 12 s) enforced on the context, then classifies.
func (p *Prober) TCP(ctx context.Context, spec TCPSpec) Result {
	if spec.Budget <= 0 {
		spec.Budget = DefaultBudget
	}
	if spec.ConnectTimeout <= 0 {
		spec.ConnectTimeout = DefaultConnectTimeout
	}
	if spec.MaxFilesize <= 0 {
		spec.MaxFilesize = DefaultMaxFilesize
	}
	ctx0 := ctx
	start := p.now()
	// The budget arithmetic runs on the injected clock; the context timeout
	// is only a hard stop.
	deadline := start.Add(spec.Budget)
	ctx, cancel := context.WithTimeout(ctx, spec.Budget)
	defer cancel()

	var wg sync.WaitGroup
	var ctl ControlOutcome
	var ctlDur time.Duration
	wg.Add(1)
	go func() {
		defer wg.Done()
		s := p.now()
		ctl = p.control(ctx, spec, deadline)
		ctlDur = p.now().Sub(s)
	}()

	attempts := p.targets(ctx, spec, deadline)
	wg.Wait()
	ev, url := aggregate(attempts, ctl, spec.WANIP)
	inbound := ctl.Inbound
	for _, a := range attempts {
		inbound = inbound || a.out.Inbound
	}
	res := Result{
		Inbound: inbound,
		Class:   ev.Class, Reason: ev.Reason, Reach: ev.ReachPass, Code: ev.Code, Bytes: ev.Bytes,
		Egress: ev.Egress, Loc: ev.Loc, Warp: ev.Warp, Reused: ev.Reused, NumConnects: ev.NumConnects, Attribution: ev.Attribution,
		Control: ctl, Target: url, Dur: p.now().Sub(start), ControlDur: ctlDur,
	}
	// Dur is final before the check: it measures the probe, and the check
	// has its own bound outside the probe budget.
	if spec.LocalDNS {
		res = p.checkLocalDNS(ctx0, res)
	}
	return res
}

// LocalDNSReason is the Result.Reason of a probe failure explained by the
// router's own resolver failing on the probe name.
const LocalDNSReason = "local-dns"

// LocalDNSTimeout bounds the one resolution of the LocalDNS check. It runs in
// its own context, outside the probe budget.
const LocalDNSTimeout = 2 * time.Second

// checkLocalDNS turns a verdict that counts against a locally resolving path
// into class local when the router cannot resolve the deciding target's host.
// An egress leak is evidence about the path and is never rewritten; an IP
// literal needs no resolver. Every other field of r is kept as measured.
func (p *Prober) checkLocalDNS(ctx context.Context, r Result) Result {
	if !health.CountsAsDown(health.Observation{Net: health.NetTCP, Class: r.Class}) {
		return r
	}
	if r.Class == health.ClassPath && r.Reason == health.EgressLeakReason {
		return r
	}
	u, err := neturl.Parse(r.Target)
	if err != nil || u.Hostname() == "" {
		return r
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		return r
	}
	// Detached from the probe context, whose budget has usually just run out.
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), LocalDNSTimeout)
	defer cancel()
	resolve := p.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) error {
			_, err := net.DefaultResolver.LookupHost(ctx, h)
			return err
		}
	}
	after := p.After
	if after == nil {
		after = time.After
	}
	done := make(chan error, 1)
	go func() { done <- resolve(c, host) }()
	select {
	case err = <-done:
	case <-after(LocalDNSTimeout):
		err = context.DeadlineExceeded
	}
	if err != nil {
		r.Class, r.Reason = health.ClassLocal, LocalDNSReason
	}
	return r
}

type attempt struct {
	out TargetOutcome
	url string
}

// Aggregate keeps evidence across target attempts. The attempts are ranked
// ok 0 < target 1 < path 2 < local 3 < unknown (including killed) 4; the
// lowest rank wins and a tie keeps the earliest attempt, so a killed or a
// later weaker attempt never overrides a completed one.
func aggregate(as []attempt, ctl ControlOutcome, wan netip.Addr) (evaluation, string) {
	if len(as) == 0 {
		return evaluate(TargetOutcome{ExecErr: true}, ctl, wan), ""
	}
	var best evaluation
	var url string
	bestR := -1
	for _, a := range as {
		ev := evaluate(a.out, ctl, wan)
		if r := evidenceRank(ev); bestR < 0 || r < bestR {
			best, url, bestR = ev, a.url, r
		}
	}
	return best, url
}

func evidenceRank(ev evaluation) int {
	switch {
	case ev.ReachPass || ev.Class == health.ClassOK:
		return 0
	case ev.Class == health.ClassTarget:
		return 1
	case ev.Class == health.ClassPath:
		return 2
	case ev.Class == health.ClassLocal:
		return 3
	}
	return 4
}

// targets tries the targets in random order until one reaches and returns
// every attempt made.
func (p *Prober) targets(ctx context.Context, spec TCPSpec, deadline time.Time) []attempt {
	order := make([]int, len(spec.Targets))
	for i := range order {
		order[i] = i
	}
	for i := len(order) - 1; i > 0; i-- { // Fisher-Yates
		j := p.intn(i + 1)
		order[i], order[j] = order[j], order[i]
	}
	var all []attempt
	for n, idx := range order {
		rem := deadline.Sub(p.now())
		rangeMax, traceMax, ok := PlanAttempt(n, rem, spec.ConnectTimeout)
		if !ok || (n > 0 && ctx.Err() != nil) {
			break
		}
		tg := spec.Targets[idx]
		rg := p.newRange(tg.MaxEnd)
		o := CurlOptions{
			ProxyAddr: spec.ProxyAddr, User: spec.User, Password: spec.Password,
			URL: tg.URL, Range: rg, MaxFilesize: spec.MaxFilesize,
			ConnectTimeout: spec.ConnectTimeout, MaxTime: rangeMax,
			TraceConnectTimeout: min(spec.ConnectTimeout, traceMax), TraceMaxTime: traceMax,
			TraceHost: tg.TraceHost,
		}
		all = append(all, attempt{out: TargetOutcome{WantSize: int64(rg.Size())}, url: tg.URL})
		last := &all[len(all)-1].out
		args, err := CurlArgs(o)
		if err != nil {
			last.ExecErr = true
			break
		}
		out, code, err := p.runner().Exec(ctx, p.curl(), args...)
		last.Exit = code
		switch {
		case err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)):
			last.Killed = true
		case err != nil:
			last.ExecErr = true
		}
		if res, perr := ParseCurlOutput(string(out)); perr == nil || len(res.Transfers) > 0 {
			last.Transfers, last.Trace = res.Transfers, res.Trace
			last.Inbound = res.Inbound()
			if len(res.ProxyConnect) > 0 {
				last.ProxyConnect = res.ProxyConnect[0]
			}
		}
		if last.ExecErr || last.Killed || evaluate(*last, ControlOutcome{}, spec.WANIP).ReachPass {
			break
		}
	}
	return all
}

// traceCap bounds the trace transfer: it only attributes the egress.
const traceCap = 2 * time.Second

// PlanAttempt budgets attempt n (0-based) with rem left of the probe budget:
// the -m of the Range transfer and of the trace transfer, and whether the
// attempt may start at all. curl applies -m and --connect-timeout per
// transfer, so the sum of both transfers (a silent Range transfer waits one
// connect timeout, the trace transfer up to traceMax) must fit in rem minus
// the margin; a later attempt that cannot complete its connect phase is never
// started (it would only be SIGKILLed, with no write-out).
func PlanAttempt(n int, rem, connect time.Duration) (rangeMax, traceMax time.Duration, ok bool) {
	avail := rem - curlMargin
	traceMax = traceCap
	if n > 0 && avail < connect+traceMax {
		return 0, 0, false
	}
	if n == 0 && avail > 0 && minAttempt+traceMax > avail {
		// Short budget: shrink the trace transfer first (not below
		// minTrace), then the Range transfer, so the sum never exceeds avail.
		traceMax = max(avail-minAttempt, minTrace)
		rangeMax = avail - traceMax
		if rangeMax < minTrace {
			rangeMax, traceMax = avail/2, avail/2
		}
		return rangeMax, traceMax, true
	}
	return max(avail-traceMax, minAttempt), traceMax, true
}

func (p *Prober) control(ctx context.Context, spec TCPSpec, deadline time.Time) ControlOutcome {
	if spec.ControlURL == "" {
		return ControlOutcome{State: ControlNone}
	}
	rem := deadline.Sub(p.now())
	args := []string{"-sS", "-x", proxyURL(spec.ProxyAddr, spec.User, spec.Password),
		"--connect-timeout", secs(spec.ConnectTimeout), "-m", secs(max(rem-curlMargin, minAttempt)),
		"-o", "/dev/null", "-w", writeOut, spec.ControlURL}
	out, code, err := p.runner().Exec(ctx, p.curl(), args...)
	killed := err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled))
	res, _ := ParseCurlOutput(string(out))
	c := classifyControl(err != nil && !killed, killed, code, res.Transfers)
	// Inbound only from an observed CONNECT 200 or HTTP response; a killed
	// curl proves nothing about the local inbound.
	c.Inbound = res.Inbound()
	return c
}
