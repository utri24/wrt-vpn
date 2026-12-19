package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/state"
)

// localDNSExit marks ts-exit (a freedom outbound resolving with the router's
// resolver) as local_dns, like the fleet templates do.
func localDNSExit(c *config.Config) {
	for i := range c.Paths {
		if c.Paths[i].Tag == TsExit {
			c.Paths[i].LocalDNS = true
		}
	}
}

// probeReasons counts the probe events of path by class/reason.
func (w *World) probeReasons(path string) map[string]int {
	m := map[string]int{}
	for _, e := range w.Events(state.KindProbe) {
		if e.Path == path {
			m[e.Class+"/"+e.Reason]++
		}
	}
	return m
}

// TestLocalDNSOutageHoldsTsExit (#84): the selected local_dns path fails its
// probes only because the router's resolver is down. Well past the failover
// threshold there is no switch, no fail-open and no restart; the failures are
// counted as class local. After DNS returns the path passes again.
func TestLocalDNSOutageHoldsTsExit(t *testing.T) {
	w := steady(t, Options{TsExit: true, Tune: localDNSExit})
	w.mustSel("tcp", TsExit)
	ovBefore := len(w.OvHistory(BalTCP))
	restarts := len(w.XrayTSRestarts())
	localBefore := w.Snap().Counters.FailuresByClass["local"]
	t0 := w.Now()

	w.DNSDown(true)
	w.Advance(6 * time.Minute) // the issue's failover came after 45 s

	if got := w.Sel("tcp"); got != TsExit {
		t.Fatalf("selection moved to %s during a DNS-only outage; history %v", got, w.OvHistory(BalTCP))
	}
	if n := len(w.OvHistory(BalTCP)); n != ovBefore {
		t.Fatalf("balancer override changed %d times: %v", n-ovBefore, w.OvHistory(BalTCP))
	}
	if w.Snap().Mode == state.ModeFailOpen || w.Effective(BalTCP) == Direct {
		t.Fatalf("fail-open on local evidence: mode %q", w.Snap().Mode)
	}
	if n := len(w.XrayTSRestarts()) - restarts; n != 0 {
		t.Fatalf("%d restarts during a DNS-only outage", n)
	}
	rs := w.probeReasons(TsExit)
	if rs["local/local-dns"] < 3 {
		t.Fatalf("want repeated local/local-dns probes, got %v", rs)
	}
	if rs["path/curl-28-control-fail"] != 0 || rs["unknown/budget-exhausted"] != 0 {
		t.Fatalf("path-class results during a DNS-only outage: %v", rs)
	}
	if got := w.Snap().Counters.FailuresByClass["local"] - localBefore; got < 3 {
		t.Fatalf("failures_by_class[local] grew by %d, want the local-dns probes counted", got)
	}
	if c := w.Snap().Counters.FailuresByClass["path"]; c != 0 {
		t.Fatalf("failures_by_class[path]=%d", c)
	}

	w.DNSDown(false)
	passes := w.passes("tcp", TsExit)
	if _, ok := w.Until(3*time.Minute, func() bool { return w.passes("tcp", TsExit) > passes }); !ok {
		t.Fatal("ts-exit never passed after DNS returned")
	}
	w.mustSel("tcp", TsExit)
	if n := len(w.OvHistory(BalTCP)); n != ovBefore {
		t.Fatalf("override changed across the outage: %v (outage began %v)", w.OvHistory(BalTCP), t0)
	}
}

// With a healthy resolver a dead local_dns path fails over as before.
func TestLocalDNSResolverOKStillFailsOver(t *testing.T) {
	w := steady(t, Options{TsExit: true, Tune: localDNSExit})
	w.mustSel("tcp", TsExit)
	w.Silent(TsExit)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Sel("tcp") != TsExit }); !ok {
		t.Fatalf("no failover from a dead ts-exit: %v probes %v", w.OvHistory(BalTCP), w.probeReasons(TsExit))
	}
	if rs := w.probeReasons(TsExit); rs["local/local-dns"] != 0 {
		t.Fatalf("local-dns with a healthy resolver: %v", rs)
	}
}

// A path that resolves remotely (local_dns false) keeps failing over when it
// dies, even while the router's resolver is also down.
func TestRemoteResolvingPathFailsOverDuringDNSOutage(t *testing.T) {
	w := steady(t, Options{TsExit: true, Tune: localDNSExit})
	w.Silent(TsExit)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Sel("tcp") == TsNano }); !ok {
		t.Fatalf("setup: no failover to ts-nano: %v", w.OvHistory(BalTCP))
	}
	w.DNSDown(true)
	w.Silent(TsNano)
	if _, ok := w.Until(200*time.Second, func() bool { return w.Sel("tcp") != TsNano }); !ok {
		t.Fatalf("ts-nano (local_dns false) held during a DNS outage: %v probes %v", w.OvHistory(BalTCP), w.probeReasons(TsNano))
	}
	if rs := w.probeReasons(TsNano); rs["local/local-dns"] != 0 {
		t.Fatalf("local-dns on a remote-resolving path: %v", rs)
	}
}
