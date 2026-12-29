package planner

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
)

func speedPolicy() *SpeedPolicy {
	p := NewSpeedPolicy(SpeedParams{SlowMbit: 5, Ratio: 2, Confirm: 3, Hold: time.Hour})
	p.SetKey(SpeedKey{A: "a", B: "b"})
	return p
}

func TestSpeedCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b float64
		want bool
	}{
		{1, 5, true}, {2.5, 5, true}, {1, 4.9, false}, {2.6, 5, false},
		{6, 12, true}, {6, 11, false}, {0, 5, true}, {0, 0, false},
	} {
		if got := speedPolicy().Compare(tc.a, tc.b); got != tc.want {
			t.Errorf("a=%v b=%v: %v", tc.a, tc.b, got)
		}
	}
}

func TestSpeedStreak(t *testing.T) {
	p := speedPolicy()
	step := func(what string, streak int, due bool) {
		t.Helper()
		if p.Streak() != streak || p.SwapDue() != due {
			t.Fatalf("%s: streak %d swap %v", what, p.Streak(), p.SwapDue())
		}
	}
	p.Compare(1, 20)
	p.Compare(1, 20)
	step("two", 2, false)
	p.Compare(1, 2)
	step("one that does not count", 0, false)
	p.Compare(1, 20)
	p.Fine()
	step("A fine", 0, false)
	p.Compare(1, 20)
	if p.SetKey(SpeedKey{A: "a", B: "b"}) {
		t.Fatal("same key reported as changed")
	}
	step("same key", 1, false)
	for _, k := range []SpeedKey{
		{A: "a", B: "c"}, {A: "a", B: "b", Epoch: 1}, {A: "a", B: "b", Gen: health.Gen{Xray: "2"}},
		{A: "a", B: "b", Gen: health.Gen{Endpoint: 2}}, {A: "a", B: "b", WAN: "x"}, {A: "a", B: "b", Flow: 1},
	} {
		p.SetKey(SpeedKey{A: "a", B: "b"})
		p.Compare(1, 20)
		if !p.SetKey(k) || p.Streak() != 0 {
			t.Fatalf("key %+v kept the streak", k)
		}
	}
	p.Compare(1, 20)
	p.Compare(1, 20)
	p.Compare(1, 20)
	step("three", 3, true)
}

func TestSpeedSchedule(t *testing.T) {
	p := speedPolicy()
	if !p.Due(t0) {
		t.Fatal("a new policy is due")
	}
	p.Schedule(t0, 30*time.Minute)
	if p.Due(t0.Add(30*time.Minute-time.Second)) || !p.Due(t0.Add(30*time.Minute)) {
		t.Fatal("interval")
	}
	p.Compare(1, 20)
	p.Schedule(t0, 30*time.Minute)
	if p.Due(t0.Add(SpeedRepeat-time.Second)) || !p.Due(t0.Add(SpeedRepeat)) {
		t.Fatal("repeat after a counting comparison")
	}
}

// Three swap-and-return cycles with steady rates, then the resets.
func TestSpeedHoldCycles(t *testing.T) {
	p := speedPolicy()
	now := t0
	cycle := func() time.Duration {
		for !p.SwapDue() {
			now = now.Add(30 * time.Minute)
			p.MeasuredA(1)
			p.Compare(1, 20)
			p.Schedule(now, 30*time.Minute)
		}
		d := p.Swap()
		if p.Streak() != 0 {
			t.Fatal("streak kept by the swap")
		}
		// Return: the selection changed, so the key does too.
		p.SetKey(SpeedKey{A: "a", B: "b", Epoch: uint64(now.Unix())})
		now = now.Add(d)
		return d
	}
	for i, want := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if d := cycle(); d != want {
			t.Fatalf("cycle %d: hold %v, want %v", i, d, want)
		}
	}
	// Another pair starts at the configured hold.
	p.SetKey(SpeedKey{A: "c", B: "d"})
	if d := cycle(); d != time.Hour {
		t.Fatalf("other pair %v", d)
	}
	// A slow measurement keeps the doubling, a fine one resets it.
	p.SetKey(SpeedKey{A: "a", B: "b"})
	p.MeasuredA(4.9)
	if d := cycle(); d != 24*time.Hour {
		t.Fatalf("after a slow A %v", d)
	}
	p.SetKey(SpeedKey{A: "a", B: "b"})
	p.MeasuredA(5)
	if d := cycle(); d != time.Hour {
		t.Fatalf("after a fine A %v", d)
	}
}

func orderTags(v *View, ns *NetView) string {
	var s []string
	for _, p := range v.Order(ns) {
		s = append(s, p.Tag)
	}
	return strings.Join(s, " ")
}

// The chain of the helpers: ts-exit, ts-nano (both Tailnet), proxy-welcome,
// utri-ssh (last resort).
func TestSpeedOrder(t *testing.T) {
	const config = "ts-exit ts-nano proxy-welcome utri-ssh"
	const relayed = "proxy-welcome ts-exit ts-nano utri-ssh"
	for _, tc := range []struct {
		tag, below     string
		direct, derped string
	}{
		{"ts-exit", "ts-nano", "ts-nano ts-exit proxy-welcome utri-ssh", "proxy-welcome ts-nano ts-exit utri-ssh"},
		{"ts-nano", "proxy-welcome", "ts-exit proxy-welcome ts-nano utri-ssh", relayed}, // no longer adjacent
		// Adjacent only through the relayed-peer rule: the tiers win.
		{"proxy-welcome", "ts-exit", config, relayed},
		{"ts-exit", "proxy-welcome", config, relayed}, // never adjacent
	} {
		h := newH(t)
		h.v.SetSlow(Slow{Tag: tc.tag, Below: tc.below, Until: t0.Add(time.Hour)}, t0)
		if got := orderTags(h.v, &h.v.TCP); got != tc.direct {
			t.Errorf("%s/%s: %s", tc.tag, tc.below, got)
		}
		h.v.DERPRelay = true
		if got := orderTags(h.v, &h.v.TCP); got != tc.derped {
			t.Errorf("%s/%s relayed: %s", tc.tag, tc.below, got)
		}
		if got := orderTags(h.v, &h.v.UDP); got != "proxy-welcome ts-exit ts-nano" {
			t.Errorf("udp %s", got)
		}
		h.v.DERPRelay = false
		h.v.EndSlow(t0)
		if got := orderTags(h.v, &h.v.TCP); got != config {
			t.Errorf("after the end: %s", got)
		}
		var chain []string
		for _, p := range h.v.TCP.Chain {
			chain = append(chain, p.Tag)
		}
		if strings.Join(chain, " ") != config {
			t.Fatalf("chain modified: %v", chain)
		}
	}
}

func TestSpeedSlowRecovery(t *testing.T) {
	h := newH(t)
	h.v.TCP.NextRecovery = t0.Add(time.Hour)
	h.v.SetSlow(Slow{Tag: "ts-exit", Below: "ts-nano"}, t0)
	if h.v.TCP.NextRecovery != t0 || !h.v.TCP.recoverAt.IsZero() {
		t.Fatal("B's recovery probe is not due at once")
	}
	var probes []string
	for _, a := range h.step() {
		if p, ok := a.(ProbeAction); ok && p.Net == NetTCP && p.Reason == ReasonRecovery {
			probes = append(probes, p.Path)
		}
	}
	if strings.Join(probes, " ") != "ts-nano" {
		t.Fatalf("recovery probes %v", probes)
	}
	// A tick is running: the next one follows it.
	h.v.EndSlow(t0)
	if h.v.TCP.recoverAt.IsZero() {
		t.Fatal("recoverAt not set")
	}
}

func TestSpeedPair(t *testing.T) {
	for name, tc := range map[string]struct {
		selected string
		do       func(v *View)
		b        string
		ok       bool
	}{
		"next":            {"ts-exit", func(*View) {}, "ts-nano", true},
		"last resort":     {"proxy-welcome", func(*View) {}, "utri-ssh", false},
		"nothing below":   {"utri-ssh", func(*View) {}, "", false},
		"fail-open":       {"direct", func(*View) {}, "", false},
		"relayed":         {"proxy-welcome", func(v *View) { v.DERPRelay = true }, "ts-exit", false},
		"relayed tailnet": {"ts-exit", func(v *View) { v.DERPRelay = true }, "ts-nano", false},
		"rejected":        {"ts-exit", func(v *View) { v.Gate["ts-nano"] = tsapi.Verdict{Kind: tsapi.Rejected} }, "ts-nano", false},
		"kernel":          {"ts-exit", func(v *View) { v.KernelRejected = map[string]string{"ts-nano": "x"} }, "ts-nano", false},
		"selfcheck":       {"ts-exit", func(v *View) { v.SelfDisabled["ts-nano"] = "x" }, "ts-nano", false},
		"failed":          {"ts-nano", func(v *View) { v.TCP.path("proxy-welcome").State = health.Failed }, "proxy-welcome", false},
		"back-off": {"ts-nano", func(v *View) {
			p := v.TCP.path("proxy-welcome")
			p.State, p.BackoffUntil = health.Backoff, t0.Add(time.Second)
		}, "proxy-welcome", false},
		"back-off over": {"ts-nano", func(v *View) {
			p := v.TCP.path("proxy-welcome")
			p.State, p.BackoffUntil = health.Backoff, t0
		}, "proxy-welcome", true},
		"leak": {"ts-nano", func(v *View) { v.TCP.path("proxy-welcome").LeakUntil = t0.Add(time.Minute) }, "proxy-welcome", false},
	} {
		h := newH(t)
		h.v.TCP.Selected = tc.selected
		tc.do(h.v)
		if a, b, ok := h.v.SpeedPair(t0); a != tc.selected || b != tc.b || ok != tc.ok {
			t.Errorf("%s: %s %s %v", name, a, b, ok)
		}
	}
}
