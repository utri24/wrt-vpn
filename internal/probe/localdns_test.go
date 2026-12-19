package probe

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// ldRun is the curl model of one LocalDNS case.
var ldT0 = time.Unix(1e9, 0)

func ldNow() time.Time { return ldT0 }

type ldRun func(args []string) ([]byte, int, error)

func ldPath(args []string) ([]byte, int, error) {
	if lastArg(args) == "https://www.gstatic.com/generate_204" {
		return []byte("WRTPROBE 000 0 0\n"), 28, nil
	}
	return []byte("WRTPROBE 000 0 0\nWRTPROBE 000 0 0\n"), 28, nil
}

func ldPass(args []string) ([]byte, int, error) {
	if lastArg(args) == "https://www.gstatic.com/generate_204" {
		return []byte("WRTPROBE 204 0 1\n"), 0, nil
	}
	return targetOut(args, "NL", "198.51.100.7", 0), 0, nil
}

func ldTargetClass(args []string) ([]byte, int, error) {
	if lastArg(args) == "https://www.gstatic.com/generate_204" {
		return []byte("WRTPROBE 204 0 1\n"), 0, nil
	}
	return []byte("WRTPROBE 451 0 1\nWRTPROBE 000 0 0\n"), 0, nil
}

func ldLeak(args []string) ([]byte, int, error) {
	if lastArg(args) == "https://www.gstatic.com/generate_204" {
		return []byte("WRTPROBE 204 0 1\n"), 0, nil
	}
	return targetOut(args, "RU", "198.51.100.7", 0), 0, nil
}

func TestLocalDNSClassification(t *testing.T) {
	failing := errors.New("no such host")
	cases := []struct {
		name      string
		run       ldRun
		target    string
		noControl bool
		localDNS  bool
		resolve   error
		wantCall  bool
		wantClass health.Class
		wantWhy   string // "" keeps the measured reason
	}{
		{name: "off, path, resolver failing", run: ldPath, resolve: failing, wantClass: health.ClassPath},
		{name: "off, unknown", run: ldPath, noControl: true, resolve: failing, wantClass: health.ClassUnknown},
		{name: "off, pass", run: ldPass, resolve: failing, wantClass: health.ClassOK},
		{name: "off, target", run: ldTargetClass, resolve: failing, wantClass: health.ClassTarget},
		{name: "off, leak", run: ldLeak, resolve: failing, wantClass: health.ClassPath, wantWhy: "egress-leak"},
		{name: "on, path, resolver fails", run: ldPath, localDNS: true, resolve: failing, wantCall: true, wantClass: health.ClassLocal, wantWhy: LocalDNSReason},
		{name: "on, path, resolver ok", run: ldPath, localDNS: true, wantCall: true, wantClass: health.ClassPath},
		{name: "on, unknown counted as down, resolver fails", run: ldPath, noControl: true, localDNS: true, resolve: failing, wantCall: true, wantClass: health.ClassLocal, wantWhy: LocalDNSReason},
		{name: "on, unknown, resolver ok", run: ldPath, noControl: true, localDNS: true, wantCall: true, wantClass: health.ClassUnknown},
		{name: "on, pass", run: ldPass, localDNS: true, resolve: failing, wantClass: health.ClassOK},
		{name: "on, target class", run: ldTargetClass, localDNS: true, resolve: failing, wantClass: health.ClassTarget},
		{name: "on, egress leak", run: ldLeak, localDNS: true, resolve: failing, wantClass: health.ClassPath, wantWhy: "egress-leak"},
		{name: "on, IPv4 literal", run: ldPath, target: "https://192.0.2.1/", localDNS: true, resolve: failing, wantClass: health.ClassPath},
		{name: "on, IPv6 literal", run: ldPath, target: "https://[2001:db8::1]/", localDNS: true, resolve: failing, wantClass: health.ClassPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			var gotHost string
			f := &fakeRunner{fn: tc.run}
			p := (&Prober{Run: f, Now: ldNow, Resolve: func(_ context.Context, h string) error {
				if !tc.wantCall {
					t.Errorf("resolver called for %q, want no call", h)
				}
				calls.Add(1)
				gotHost = h
				return tc.resolve
			}}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0}})
			s := spec()
			s.Targets = s.Targets[:1]
			if tc.target != "" {
				s.Targets = []Target{{URL: tc.target}}
			}
			if tc.noControl {
				s.ControlURL = ""
			}
			s.LocalDNS = tc.localDNS
			// Baseline: the original probe verdict, LocalDNS disabled on a
			// copy of the spec; the resolver must never be reached.
			bs := s
			bs.LocalDNS = false
			base := (&Prober{Run: &fakeRunner{fn: tc.run}, Now: ldNow, Resolve: func(_ context.Context, h string) error {
				t.Errorf("baseline resolver called for %q", h)
				return errors.New("unexpected")
			}}).WithRand(&seq{[]int{0, 0, 0, 0, 0, 0}}).TCP(context.Background(), bs)
			r := p.TCP(context.Background(), s)
			if (calls.Load() == 1) != tc.wantCall || calls.Load() > 1 {
				t.Fatalf("resolver calls %d, want call=%v", calls.Load(), tc.wantCall)
			}
			if tc.wantCall && gotHost != "meduza.io" {
				t.Fatalf("resolved %q", gotHost)
			}
			if r.Class != tc.wantClass {
				t.Fatalf("class %s/%s, want %s", r.Class, r.Reason, tc.wantClass)
			}
			want := base
			if tc.wantWhy == LocalDNSReason {
				want.Class, want.Reason = health.ClassLocal, LocalDNSReason
			}
			if r != want {
				t.Fatalf("fields changed beyond class and reason:\n got %+v\nwant %+v", r, want)
			}
			if tc.wantWhy != "" && r.Reason != tc.wantWhy {
				t.Fatalf("reason %q, want %q", r.Reason, tc.wantWhy)
			}
		})
	}
}

// A killed probe (the budget ran out, no output) is the unknown that counts
// as down; the check still runs after the budget context is gone, and in a
// context detached from a parent that is already cancelled or expired.
func TestLocalDNSAfterBudgetKill(t *testing.T) {
	parents := map[string]func() (context.Context, context.CancelFunc){
		"live": func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
		"cancelled": func() (context.Context, context.CancelFunc) {
			c, cancel := context.WithCancel(context.Background())
			cancel()
			return c, cancel
		},
		"deadline passed": func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		},
	}
	for pname, mk := range parents {
		for _, resolveErr := range []error{errors.New("servfail"), nil} {
			t.Run(pname+"/err="+fmt.Sprint(resolveErr), func(t *testing.T) {
				f := &fakeRunner{fn: func([]string) ([]byte, int, error) { return nil, -1, context.DeadlineExceeded }}
				var calls int
				var ctxErr error
				var hasDL bool
				var rem time.Duration
				p := (&Prober{Run: f, Resolve: func(ctx context.Context, _ string) error {
					calls++
					ctxErr = ctx.Err()
					var dl time.Time
					dl, hasDL = ctx.Deadline()
					rem = time.Until(dl)
					return resolveErr
				}}).WithRand(&seq{[]int{0, 0, 0, 0}})
				s := spec()
				s.Targets, s.Budget, s.LocalDNS = s.Targets[:1], 3*time.Second, true
				parent, cancel := mk()
				defer cancel()
				r := p.TCP(parent, s)
				if calls != 1 {
					t.Fatalf("resolver calls %d, want 1", calls)
				}
				if ctxErr != nil {
					t.Fatalf("resolver ctx already done: %v", ctxErr)
				}
				if !hasDL || rem <= 0 || rem > LocalDNSTimeout {
					t.Fatalf("resolver ctx deadline present=%v remaining %v, want within %v", hasDL, rem, LocalDNSTimeout)
				}
				if resolveErr != nil {
					if r.Class != health.ClassLocal || r.Reason != LocalDNSReason {
						t.Fatalf("%+v", r)
					}
				} else if r.Class != health.ClassUnknown || r.Reason == LocalDNSReason {
					t.Fatalf("resolver ok must leave the verdict unchanged: %+v", r)
				}
			})
		}
	}
}

// With two targets the check resolves the host of the deciding attempt (the
// one Result.Target names), once, not the first target tried. The first
// attempt yields no output (unknown, rank 4) and the second a path verdict
// (rank 2), so the second wins. Resolving the wrong name flips the class.
func TestLocalDNSResolvesDecidingTarget(t *testing.T) {
	run := func(args []string) ([]byte, int, error) {
		if strings.Contains(strings.Join(args, " "), "meduza.io") {
			return nil, 0, nil // exit 0, no write-out: unknown
		}
		return ldPath(args)
	}
	failing := errors.New("no such host")
	cases := []struct {
		name      string
		bad       string // the host the resolver fails on
		wantClass health.Class
	}{
		{"deciding host fails", "other.example", health.ClassLocal},
		{"first host fails, deciding resolves", "meduza.io", health.ClassPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hosts []string
			p := (&Prober{Run: &fakeRunner{fn: run}, Now: ldNow, Resolve: func(_ context.Context, h string) error {
				hosts = append(hosts, h)
				if h == tc.bad {
					return failing
				}
				return nil
			}}).WithRand(&seq{[]int{1, 0, 0, 0, 0, 0, 0, 0}}) // 1: keep target order [meduza, other]
			s := spec()
			s.LocalDNS = true
			r := p.TCP(context.Background(), s)
			if r.Target != "https://other.example/" {
				t.Fatalf("deciding target %q, want the second attempt", r.Target)
			}
			if len(hosts) != 1 || hosts[0] != "other.example" {
				t.Fatalf("resolved %v, want exactly [other.example]", hosts)
			}
			if r.Class != tc.wantClass {
				t.Fatalf("class %s/%s, want %s", r.Class, r.Reason, tc.wantClass)
			}
		})
	}
}

// A resolver that never answers is bounded by LocalDNSTimeout, on the
// injected timer (no real wait), and gives local.
func TestLocalDNSBlockingResolverIsBounded(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	var asked []time.Duration
	var dl time.Time
	started := make(chan struct{})
	fired := make(chan time.Time)
	p := (&Prober{
		Run: &fakeRunner{fn: ldPath}, Now: ldNow,
		Resolve: func(ctx context.Context, _ string) error {
			dl, _ = ctx.Deadline()
			close(started)
			<-block
			return nil
		},
		// The timer fires only once the resolver is stuck, never before.
		After: func(d time.Duration) <-chan time.Time {
			asked = append(asked, d)
			go func() { <-started; fired <- ldT0 }()
			return fired
		},
	}).WithRand(&seq{[]int{0, 0, 0, 0}})
	s := spec()
	s.Targets, s.LocalDNS = s.Targets[:1], true
	r := p.TCP(context.Background(), s)
	if r.Class != health.ClassLocal || r.Reason != LocalDNSReason {
		t.Fatalf("%+v", r)
	}
	if len(asked) != 1 || asked[0] != 2*time.Second {
		t.Fatalf("bound %v, want one 2s timer", asked)
	}
	if rem := time.Until(dl); dl.IsZero() || rem <= 0 || rem > 2*time.Second {
		t.Fatalf("resolver context deadline %v away, want within 2s", rem)
	}
}
