package sim

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/probe"
)

// The TCP probe is the real probe.Prober (attempt loop, PlanAttempt, the
// classification and Aggregate) running on the fake clock against a model of
// curl behind the local Xray probe inbound. The model reads the real argument
// list (per-transfer --connect-timeout and -m) and obeys the real rules:
//
//   - a transfer that gets no answer ends after min(connect timeout, -m) with
//     the write-out line "000 0 1 200" (Xray answered the CONNECT, nothing came
//     back) and curl's exit code 28;
//   - with --next the exit code is the last transfer's, and each transfer has
//     its own limits;
//   - the budget context SIGKILLs curl: a process that would still be running
//     at the kill instant prints nothing and reports a kill.

type callKey struct{}

// tcpCall is the per-probe state the curl model needs.
type tcpCall struct {
	release func() // ends the entry-to-first-curl activity count (idempotent)
	path    string
	killAt  time.Time
	flapN   int // LeakFlap: the draw of this probe
}

// TCP implements controller.Prober: it runs the real Prober through the curl
// model. Fake calls account themselves in the curl model (one per curl); the
// probe itself counts as active from entry to its first curl.
func (w *World) TCP(ctx context.Context, path string) probe.Result {
	w.mark("tcp/"+path, 1)
	defer w.mark("tcp/"+path, -1)
	// Between the start stamp and the first Exec Settle would otherwise see an
	// idle world, and a test could advance fake time past the probe's kill
	// instant (a spurious budget-exhausted under CPU starvation). The count
	// must not outlive that gap: a probe parked in a curl is not active.
	w.begin()
	release := sync.OnceFunc(w.end)
	defer release()
	start := w.Clk.Now()
	call := &tcpCall{release: release, path: path, killAt: start.Add(time.Duration(w.Cfg.Intervals.ProbeBudget) * time.Second)}
	w.mu.Lock()
	if w.paths[path].LeakFlap {
		call.flapN = w.flaps[path]
		w.flaps[path]++
	}
	w.mu.Unlock()
	res := w.adapter.TCP(context.WithValue(ctx, callKey{}, call), path)
	w.record(ProbeRec{Net: "tcp", Path: path, Start: start, End: w.Clk.Now(), Class: res.Class, Reason: res.Reason})
	return res
}

type curlRunner struct{ w *World }

type step struct {
	dur  time.Duration
	line string
	body string
	rc   int
}

type seg struct {
	connect, max time.Duration
	url          string
	rangeSize    int
	trace        bool
}

func parseSecs(s string) time.Duration {
	f, _ := strconv.ParseFloat(s, 64)
	return time.Duration(f * float64(time.Second))
}

func parseSegs(args []string) []seg {
	var segs []seg
	cur := seg{}
	flush := func() { segs = append(segs, cur); cur = seg{} }
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--next":
			flush()
		case "--connect-timeout":
			i++
			cur.connect = parseSecs(args[i])
		case "-m":
			i++
			cur.max = parseSecs(args[i])
		case "-r":
			i++
			var a, b int
			fmt.Sscanf(args[i], "%d-%d", &a, &b)
			cur.rangeSize = b - a + 1
		case "-x", "--max-filesize", "-o", "-w":
			i++
		case "-sS":
		default:
			cur.url = args[i]
		}
	}
	flush()
	if len(segs) > 1 {
		segs[len(segs)-1].trace = true
	}
	return segs
}

// Exec implements probe.Runner.
func (r curlRunner) Exec(ctx context.Context, _ string, args ...string) ([]byte, int, error) {
	w := r.w
	w.begin()
	defer w.end()
	call, _ := ctx.Value(callKey{}).(*tcpCall)
	if call != nil && call.release != nil {
		call.release() // this curl is counted from here on
	}
	segs := parseSegs(args)
	isControl := len(segs) == 1 && segs[0].url == w.Cfg.ControlDest

	var steps []step
	t := w.Clk.Now()
	rangeOK := false
	for _, sg := range segs {
		up := w.pathUp(call.path, false)
		w.mu.Lock()
		if w.dnsDown && w.Cfg.LocalDNS(call.path) {
			up = false // freedom cannot resolve the probe name
		}
		ps := *w.paths[call.path]
		lat, cdown, tdown, wan := w.lat.ProbeOK, w.controlDown, w.targetsDown, w.wanIP
		dead := w.probeConnectDead
		w.mu.Unlock()
		if ps.Latency > 0 {
			lat = ps.Latency
		}
		okTarget := up && ps.TargetOK && !tdown
		leak := ps.Leak
		if ps.LeakFlap {
			if call.flapN%2 == 0 {
				up, okTarget, leak = true, true, true
			} else {
				up, okTarget = true, false
			}
		}
		silent := min(sg.connect, sg.max)
		if sg.connect == 0 || sg.max == 0 {
			silent = max(sg.connect, sg.max)
		}
		if ps.Stall && !(up && okTarget) && sg.max > 0 {
			// The path answered the CONNECT and then went quiet: curl waits for
			// its own -m (not the connect timeout) and prints the write-out.
			silent = sg.max
		}
		var s step
		switch {
		case dead:
			s = step{dur: silent, line: "WRTPROBE 000 0 0 000", rc: 28}
		case isControl:
			if up && !cdown {
				s = step{dur: 300 * time.Millisecond, line: "WRTPROBE 200 1000 1 200", rc: 0}
			} else {
				s = step{dur: silent, line: "WRTPROBE 000 0 1 200", rc: 28}
			}
		case !sg.trace:
			rangeOK = okTarget
			if okTarget && (sg.max == 0 || lat < sg.max) {
				s = step{dur: lat, line: fmt.Sprintf("WRTPROBE 206 %d 1 200", sg.rangeSize)}
			} else {
				s = step{dur: silent, line: "WRTPROBE 000 0 1 200", rc: 28}
			}
		default:
			if rangeOK && (sg.max == 0 || 200*time.Millisecond < sg.max) {
				egress, loc := netip.MustParseAddr("198.51.100."+fmt.Sprint(10+len(call.path))), "NL"
				if leak {
					egress, loc = wan, "RU"
				}
				s = step{line: "WRTPROBE 200 300 0 200", body: fmt.Sprintf("ip=%s\nloc=%s\n", egress, loc)}
			} else {
				s = step{dur: silent, line: "WRTPROBE 000 0 1 200", rc: 28}
			}
		}
		if call != nil && !t.Add(s.dur).Before(call.killAt) {
			// The budget context kills curl before this transfer ends: the
			// write-out of the transfers that already completed stays (the
			// real runner returns whatever stdout was produced).
			w.sleep(ctx, call.killAt.Sub(w.Clk.Now()), false)
			return []byte(render(steps)), -1, context.DeadlineExceeded
		}
		w.sleep(ctx, s.dur, false)
		t = t.Add(s.dur)
		steps = append(steps, s)
	}
	return []byte(render(steps)), steps[len(steps)-1].rc, nil
}

func render(steps []step) string {
	var out strings.Builder
	for _, s := range steps {
		out.WriteString(s.body)
		out.WriteString("\n" + s.line + "\n")
	}
	return out.String()
}
