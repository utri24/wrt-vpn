// Package egress holds the egress-semantics helpers of wrt-priority v2 (G2):
// a cached WAN egress IP, the kernel route check for ts-exit and the
// reach/egress/attribution summary.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/probe"
)

// Defaults for WAN.
const (
	TraceURL        = "https://www.cloudflare.com/cdn-cgi/trace"
	DefaultWANDev   = "wan"
	RefreshInterval = time.Hour
	// RetryInterval is the first backoff after a failed fetch; it doubles per
	// consecutive failure up to MaxBackoff so a dead WAN does not turn every
	// probe into a curl run.
	RetryInterval = 5 * time.Minute
	MaxBackoff    = time.Hour
	// InvalidateGap is the minimum spacing of invalidation-triggered refreshes.
	InvalidateGap = 10 * time.Minute
	fetchTimeout  = 8 * time.Second
)

// WAN caches the router's direct-WAN egress IP. The fetch goes straight out
// of the WAN device (curl --interface), never through Xray. With an empty
// device it is not bound and follows the router's own IPv4 routing (mwan3
// included). Safe for concurrent use.
type WAN struct {
	run     probe.Runner
	clk     clock.Clock
	dev     string
	curl    string
	mu      sync.Mutex
	ip      netip.Addr
	at      time.Time // time of the last good value
	next    time.Time // earliest time of the next attempt (any outcome)
	lastInv time.Time
	force   bool
	consec  uint
	fails   uint64
	fetch   uint64
	busy    bool
}

// NewWAN builds a cache. An empty dev means do not bind to a device (and use
// IPv4); the usual device is DefaultWANDev.
func NewWAN(run probe.Runner, clk clock.Clock, dev string) *WAN {
	return &WAN{run: run, clk: clk, dev: dev, curl: "curl"}
}

// IP returns the last good WAN egress IP and when it was fetched.
func (w *WAN) IP() (netip.Addr, time.Time, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ip, w.at, w.ip.IsValid()
}

// Invalidate forces the next Ensure to refetch (endpoint change, WAN event).
// The old value stays readable until a fetch succeeds.
// At most one early refresh is granted per InvalidateGap.
func (w *WAN) Invalidate() {
	w.mu.Lock()
	now := w.clk.Now()
	if w.lastInv.IsZero() || now.Sub(w.lastInv) >= InvalidateGap {
		w.lastInv = now
		w.force = true
		w.next = time.Time{}
	}
	w.mu.Unlock()
}

// EnsureAsync refreshes in a background goroutine and returns immediately;
// the probe path only reads the cached value (never blocks on the fetch).
func (w *WAN) EnsureAsync() {
	w.mu.Lock()
	if !w.dueLocked() {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	go func() { _ = w.Ensure(context.Background()) }()
}

func (w *WAN) dueLocked() bool {
	now := w.clk.Now()
	due := w.force || !w.ip.IsValid() || now.Sub(w.at) >= RefreshInterval
	return due && !w.busy && !now.Before(w.next)
}

// Counters returns the number of fetch attempts and failures (probe overhead).
func (w *WAN) Counters() (fetches, failures uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fetch, w.fails
}

// Ensure refreshes the cache when it is older than RefreshInterval or was
// invalidated. It returns nil when no fetch was needed or the fetch worked;
// on failure the previous value is kept and the error is returned.
func (w *WAN) Ensure(ctx context.Context) error {
	w.mu.Lock()
	if !w.dueLocked() {
		w.mu.Unlock()
		return nil
	}
	w.busy = true
	w.fetch++
	w.mu.Unlock()

	ip, err := w.fetchIP(ctx)

	w.mu.Lock()
	defer w.mu.Unlock()
	w.busy = false
	// Every attempt, successful or not, is rate limited.
	if err != nil {
		w.fails++
		w.consec++
		b := RetryInterval
		for i := uint(1); i < w.consec && b < MaxBackoff; i++ {
			b *= 2
		}
		if b > MaxBackoff {
			b = MaxBackoff
		}
		w.next = w.clk.Now().Add(b)
		return err
	}
	w.consec = 0
	w.ip, w.at, w.force = ip, w.clk.Now(), false
	w.next = w.at.Add(RefreshInterval)
	return nil
}

// Direct-WAN liveness check budget: two attempts of at most aliveMaxTime
// each (so the worst case is 2*aliveMaxTime plus process slack, AliveBudget).
// The short connect timeout makes a lost SYN retransmit-or-fail quickly; a
// lossy but alive WAN passes on the second attempt or the second target.
const (
	aliveConnectTimeout = 2 * time.Second
	aliveMaxTime        = 3 * time.Second
	aliveAttemptSlack   = time.Second
	// AliveBudget is the worst-case duration of Alive; the controller's worker
	// timeout must exceed it.
	AliveBudget = 2*aliveMaxTime + aliveAttemptSlack
)

// curlArgs prefixes args with the device binding, if there is a device.
func (w *WAN) curlArgs(args ...string) []string {
	// --noproxy: a proxy from the environment would answer for the WAN.
	out := []string{"-sS", "--noproxy", "*"}
	if w.dev != "" {
		out = append(out, "--interface", w.dev)
	} else {
		out = append(out, "--ipv4")
	}
	return append(out, args...)
}

// Alive checks that the WAN device reaches the Internet: up to two attempts
// straight out of the WAN device, never through Xray, the first to url (the
// unblocked control destination) and the second to the Cloudflare trace. Any
// HTTP response from either is success. It is not cached and not rate
// limited: the controller calls it only at a fail-open decision.
func (w *WAN) Alive(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, AliveBudget)
	defer cancel()
	var last error
	for _, target := range []string{url, TraceURL} {
		if err := w.aliveOnce(ctx, target); err == nil {
			return nil
		} else {
			last = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return last
}

func (w *WAN) aliveOnce(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, aliveMaxTime+aliveAttemptSlack)
	defer cancel()
	out, code, err := w.run.Exec(ctx, w.curl, w.curlArgs(
		"--connect-timeout", fmt.Sprint(int(aliveConnectTimeout/time.Second)),
		"--max-time", fmt.Sprint(int(aliveMaxTime/time.Second)),
		"-o", "/dev/null", "-w", "%{http_code}", url)...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("egress: wan liveness curl exit %d", code)
	}
	if strings.TrimSpace(string(out)) == "000" {
		return errors.New("egress: wan liveness: no HTTP response")
	}
	return nil
}

// ErrNoIP is returned when the trace carries no valid ip= line.
var ErrNoIP = errors.New("egress: trace has no valid ip")

func (w *WAN) fetchIP(ctx context.Context) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	out, code, err := w.run.Exec(ctx, w.curl, w.curlArgs(
		"--max-time", "6", "--max-filesize", "4096", TraceURL)...)
	if err != nil {
		return netip.Addr{}, err
	}
	if code != 0 {
		return netip.Addr{}, fmt.Errorf("egress: curl exit %d", code)
	}
	return ParseTraceIP(string(out))
}

// ParseTraceIP extracts the ip= value of a Cloudflare trace body.
func ParseTraceIP(body string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(probe.ParseTrace(body).IP))
	if err != nil {
		return netip.Addr{}, ErrNoIP
	}
	return ip.Unmap(), nil
}
