package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// worstLat is the worst-case cost of every injectable latency that still fits
// inside its RPC timeout: 1 s per Xray call (the owner blocks on Override),
// 1 s per tailscaled call, 2 s for a disco ping, 5 s for ssh to become ready.
func worstLat() *Latencies {
	l := DefaultLatencies()
	l.API, l.TSStatus, l.Disco = time.Second, time.Second, 2*time.Second
	return &l
}

// steady builds a worst-jitter world with worst-case latencies, starts it and
// lets it run two minutes so every path has a fresh pass.
func steady(t *testing.T, o Options) *World {
	t.Helper()
	o.WorstJitter = true
	if o.Lat == nil {
		o.Lat = worstLat()
	}
	w := New(t, o)
	w.Start()
	w.Advance(2 * time.Minute)
	return w
}

func (w *World) passes(net, path string) int {
	n := 0
	for _, p := range w.Probes() {
		if p.Net == net && p.Path == path && p.Class == health.ClassOK {
			n++
		}
	}
	return n
}

func (w *World) fails(net, path string) int {
	return w.ProbeCount(net, path) - w.passes(net, path)
}

// lastPassEnd is the end of the newest passing probe of net/path.
func (w *World) lastPassEnd(net, path string) time.Time {
	var at time.Time
	for _, p := range w.Probes() {
		if p.Net == net && p.Path == path && p.Class == health.ClassOK && p.End.After(at) {
			at = p.End
		}
	}
	return at
}

// untilProbe advances until one more probe of net/path has finished.
func (w *World) untilProbe(net, path string, max time.Duration) {
	w.T.Helper()
	n := w.ProbeCount(net, path)
	if _, ok := w.Until(max, func() bool { return w.ProbeCount(net, path) > n }); !ok {
		w.T.Fatalf("no %s probe of %s within %s", net, path, max)
	}
}

// untilPass advances until one more passing probe of net/path has finished.
func (w *World) untilPass(net, path string, max time.Duration) {
	w.T.Helper()
	n := w.passes(net, path)
	if _, ok := w.Until(max, func() bool { return w.passes(net, path) > n }); !ok {
		w.T.Fatalf("no passing %s probe of %s within %s", net, path, max)
	}
}

func (w *World) mustSel(net, want string) {
	w.T.Helper()
	if got := w.Sel(net); got != want {
		w.T.Fatalf("%s selected %q, want %q (t=%v tcp ov=%v)", net, got, want, w.Elapsed(), w.OvTags(BalTCP))
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// neverDirect fails when any balancer was ever told to use direct.
func (w *World) neverDirect(what string) {
	w.T.Helper()
	for _, b := range []string{BalTCP, BalUDP} {
		if contains(w.OvTags(b), Direct) {
			w.T.Fatalf("%s: %s was set to direct (t=%v): %v", what, b, w.Elapsed(), w.OvHistory(b))
		}
	}
	if n := len(w.Events(state.KindFailOpen)); n != 0 {
		w.T.Fatalf("%s: %d fail-open events", what, n)
	}
}

// errorReasons lists the Reason of every error event (alerts).
func (w *World) errorReasons() []string {
	var out []string
	for _, e := range w.Events(state.KindError) {
		out = append(out, e.Reason)
	}
	return out
}

func (w *World) probeClasses(path string) map[string]int {
	m := map[string]int{}
	for _, e := range w.Events(state.KindProbe) {
		if e.Path == path {
			m[e.Class]++
		}
	}
	return m
}

func within(t *testing.T, what string, got, max time.Duration) {
	t.Helper()
	t.Logf("%s: %v (limit %v)", what, got, max)
	if got > max {
		t.Fatalf("%s took %v, limit %v", what, got, max)
	}
}

const controllerEndpointChanged = "endpoint-changed"

const controllerOpProbe = "probe"
