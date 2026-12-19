package dnspolicy

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

// step is a run of 1-second rounds from..to (inclusive) with fixed results.
type step struct {
	from, to       int
	tunnel, direct bool
}

type event struct {
	sec    int
	tier   Tier
	reason string
}

// play feeds the steps and returns every transition.
func play(p *Policy, steps ...step) []event {
	var ev []event
	for _, s := range steps {
		for sec := s.from; sec <= s.to; sec++ {
			tier, changed, reason := p.Observe(Round{At: at(sec), TunnelPass: s.tunnel, DirectPass: s.direct})
			if changed {
				ev = append(ev, event{sec, tier, reason})
			}
		}
	}
	return ev
}

func same(a, b []event) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTierString(t *testing.T) {
	for tier, want := range map[Tier]string{Tunnel: "tunnel", Direct: "direct", Rescue: "rescue", Tier(9): "unknown"} {
		if tier.String() != want {
			t.Errorf("%d: %s", tier, tier)
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	c := DefaultConfig()
	if c.FailAfter != 10*time.Second || c.RecoverAfter != 10*time.Second ||
		c.RescueAfter != 30*time.Second || c.Dwell != 60*time.Second || !c.RescueAllowed {
		t.Fatalf("%+v", c)
	}
}

func TestNewStartsDirectBoot(t *testing.T) {
	p := New(DefaultConfig(), t0)
	if p.Tier() != Direct || !p.Since().Equal(t0) {
		t.Fatalf("%v %v", p.Tier(), p.Since())
	}
}

func TestTransitions(t *testing.T) {
	tests := []struct {
		name  string
		cfg   func(*Config)
		steps []step
		want  []event
		final Tier
	}{
		{
			name:  "boot fail-back without dwell after RecoverAfter of tunnel passes",
			steps: []step{{1, 20, true, true}},
			want:  []event{{11, Tunnel, "fail-back"}},
			final: Tunnel,
		},
		{
			name:  "boot with tunnel down stays direct",
			steps: []step{{1, 25, false, true}},
			final: Direct,
		},
		{
			name: "tunnel failure moves to direct only after FailAfter",
			steps: []step{
				{1, 11, true, true},   // boot fail-back at 11
				{12, 30, false, true}, // last tunnel pass at 11
			},
			want:  []event{{11, Tunnel, "fail-back"}, {21, Direct, "tunnel-failed"}},
			final: Direct,
		},
		{
			name: "dwell enforced after a failure-driven move",
			steps: []step{
				{1, 11, true, true},
				{12, 21, false, true}, // direct at 21
				{22, 80, true, true},  // tunnel healthy again, dwell runs to 81
			},
			want:  []event{{11, Tunnel, "fail-back"}, {21, Direct, "tunnel-failed"}},
			final: Direct,
		},
		{
			name: "fail-back happens once dwell has elapsed",
			steps: []step{
				{1, 11, true, true},
				{12, 21, false, true},
				{22, 81, true, true},
			},
			want:  []event{{11, Tunnel, "fail-back"}, {21, Direct, "tunnel-failed"}, {81, Tunnel, "fail-back"}},
			final: Tunnel,
		},
		{
			name: "dead direct escaped without dwell",
			steps: []step{
				{1, 11, false, true},  // direct stays
				{12, 40, true, false}, // direct dies; tunnel passes
			},
			// Direct last passed at 11, so it is failing at 21 and tunnel passes.
			want:  []event{{21, Tunnel, "direct-failed"}},
			final: Tunnel,
		},
		{
			name:  "rescue entry exactly RescueAfter after last encrypted pass",
			steps: []step{{1, 5, true, true}, {6, 40, false, false}},
			// boot fail-back? tunnel streak 1..5 is only 4s, no. Last pass 5 -> rescue at 35.
			want:  []event{{35, Rescue, "encrypted-down"}},
			final: Rescue,
		},
		{
			name:  "rescue entry from boot counts start as last pass",
			steps: []step{{1, 40, false, false}},
			want:  []event{{30, Rescue, "encrypted-down"}},
			final: Rescue,
		},
		{
			name:  "rescue exit to tunnel when tunnel passes in the exit round",
			steps: []step{{1, 30, false, false}, {31, 41, true, true}},
			want:  []event{{30, Rescue, "encrypted-down"}, {41, Tunnel, "encrypted-recovered"}},
			final: Tunnel,
		},
		{
			name:  "rescue exit to direct when only direct passes",
			steps: []step{{1, 30, false, false}, {31, 41, false, true}},
			want:  []event{{30, Rescue, "encrypted-down"}, {41, Direct, "encrypted-recovered"}},
			final: Direct,
		},
		{
			name:  "rescue not left before RecoverAfter",
			steps: []step{{1, 30, false, false}, {31, 39, true, true}},
			want:  []event{{30, Rescue, "encrypted-down"}},
			final: Rescue,
		},
		{
			name:  "rescue prohibited never enters rescue and keeps last encrypted tier (direct)",
			cfg:   func(c *Config) { c.RescueAllowed = false },
			steps: []step{{1, 300, false, false}},
			final: Direct,
		},
		{
			name: "rescue prohibited keeps tunnel when both fail",
			cfg:  func(c *Config) { c.RescueAllowed = false },
			steps: []step{
				{1, 11, true, true},
				{12, 300, false, false},
			},
			want:  []event{{11, Tunnel, "fail-back"}},
			final: Tunnel,
		},
		{
			name: "rescue prohibited tunnel failing with direct down stays on tunnel",
			cfg:  func(c *Config) { c.RescueAllowed = false },
			steps: []step{
				{1, 11, true, true},
				{12, 100, false, false},
				{101, 110, false, true}, // direct recovers: tunnel failing, direct passes
			},
			want:  []event{{11, Tunnel, "fail-back"}, {101, Direct, "tunnel-failed"}},
			final: Direct,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			p := New(cfg, t0)
			got := play(p, tc.steps...)
			if !same(got, tc.want) {
				t.Fatalf("events\n got %v\nwant %v", got, tc.want)
			}
			if p.Tier() != tc.final {
				t.Fatalf("final %v want %v", p.Tier(), tc.final)
			}
		})
	}
}

func TestRescueExitOnAlternatingPasses(t *testing.T) {
	p := New(DefaultConfig(), t0)
	play(p, step{1, 30, false, false})
	if p.Tier() != Rescue {
		t.Fatal("not in rescue")
	}
	// Tunnel and direct pass on alternating seconds: each round has one
	// encrypted pass, so the any-encrypted streak is unbroken.
	var ev []event
	for sec := 31; sec <= 45; sec++ {
		tun := sec%2 == 1
		tier, changed, reason := p.Observe(Round{At: at(sec), TunnelPass: tun, DirectPass: !tun})
		if changed {
			ev = append(ev, event{sec, tier, reason})
		}
	}
	// streak starts at 31; 41 is 10s later and odd => tunnel passes.
	want := []event{{41, Tunnel, "encrypted-recovered"}}
	if !same(ev, want) {
		t.Fatalf("got %v want %v", ev, want)
	}
}

func TestRescueExitPicksDirectOnEvenRound(t *testing.T) {
	p := New(DefaultConfig(), t0)
	play(p, step{1, 30, false, false})
	var ev []event
	for sec := 32; sec <= 50; sec++ { // streak starts at 32 (even => direct passes)
		tun := sec%2 == 1
		tier, changed, reason := p.Observe(Round{At: at(sec), TunnelPass: tun, DirectPass: !tun})
		if changed {
			ev = append(ev, event{sec, tier, reason})
		}
	}
	want := []event{{42, Direct, "encrypted-recovered"}}
	if !same(ev, want) {
		t.Fatalf("got %v want %v", ev, want)
	}
}

func TestRescueStreakResetByFullFailure(t *testing.T) {
	p := New(DefaultConfig(), t0)
	play(p, step{1, 30, false, false}, step{31, 39, true, true}, step{40, 40, false, false})
	if ev := play(p, step{41, 49, true, true}); len(ev) != 0 || p.Tier() != Rescue {
		t.Fatalf("left rescue early: %v %v", ev, p.Tier())
	}
	if ev := play(p, step{50, 51, true, true}); len(ev) != 1 || ev[0].tier != Tunnel {
		t.Fatalf("expected recovery: %v", ev)
	}
}

func TestAlternatingPassFailNeverMovesOnSingleSample(t *testing.T) {
	cases := []struct {
		name    string
		prelude []step
		alt     func(sec int) (bool, bool)
		tier    Tier
	}{
		{"tunnel flaps while on tunnel", []step{{1, 11, true, true}},
			func(s int) (bool, bool) { return s%2 == 0, true }, Tunnel},
		{"tunnel flaps while on direct", nil,
			func(s int) (bool, bool) { return s%2 == 0, true }, Direct},
		{"direct flaps while on direct with tunnel down", nil,
			func(s int) (bool, bool) { return false, s%2 == 0 }, Direct},
		{"both flap on tunnel", []step{{1, 11, true, true}},
			func(s int) (bool, bool) { return s%2 == 0, s%2 == 1 }, Tunnel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := New(DefaultConfig(), t0)
			play(p, tc.prelude...)
			start := p.Tier()
			base := 12
			for sec := base; sec < base+300; sec++ {
				tun, dir := tc.alt(sec)
				if _, changed, reason := p.Observe(Round{At: at(sec), TunnelPass: tun, DirectPass: dir}); changed {
					t.Fatalf("moved at %d: %s", sec, reason)
				}
			}
			if p.Tier() != start {
				t.Fatalf("tier %v", p.Tier())
			}
		})
	}
}

func TestSingleFailedSampleDoesNotLeaveTunnel(t *testing.T) {
	p := New(DefaultConfig(), t0)
	play(p, step{1, 11, true, true})
	if ev := play(p, step{12, 12, false, true}, step{13, 60, true, true}); len(ev) != 0 {
		t.Fatalf("%v", ev)
	}
}

func TestSinceTracksEntry(t *testing.T) {
	p := New(DefaultConfig(), t0)
	play(p, step{1, 11, true, true})
	if !p.Since().Equal(at(11)) {
		t.Fatalf("since %v", p.Since())
	}
}

func TestBootEndsAtFirstTransition(t *testing.T) {
	// After the first move boot is over, so dwell applies even to a move that
	// began at boot.
	p := New(DefaultConfig(), t0)
	play(p, step{1, 11, true, true}) // boot fail-back to tunnel at 11
	play(p, step{12, 21, false, true})
	if p.Tier() != Direct {
		t.Fatal("expected direct")
	}
	if ev := play(p, step{22, 70, true, true}); len(ev) != 0 {
		t.Fatalf("fail-back before dwell: %v", ev)
	}
}

func TestEvaluateWithoutCommitReproposesOnlyWhileConditionsHold(t *testing.T) {
	p := New(DefaultConfig(), at(0))
	var proposed []int
	for sec := 1; sec <= 40; sec++ {
		to, changed, reason := p.Evaluate(Round{At: at(sec)})
		if changed {
			if to != Rescue || reason != "encrypted-down" {
				t.Fatalf("%d: %v %s", sec, to, reason)
			}
			proposed = append(proposed, sec)
		}
	}
	if len(proposed) == 0 || p.Tier() != Direct {
		t.Fatalf("proposed %v tier %v", proposed, p.Tier())
	}
	// Encrypted DNS recovers: the uncommitted rescue is not proposed again.
	if _, changed, _ := p.Evaluate(Round{At: at(41), DirectPass: true}); changed {
		t.Error("rescue re-proposed after an encrypted pass")
	}
	if p.Tier() != Direct {
		t.Errorf("tier %v", p.Tier())
	}
}

func TestCommitSetsTierSinceAndClearsBoot(t *testing.T) {
	p := New(DefaultConfig(), at(0))
	p.Commit(Tunnel, at(15))
	if p.Tier() != Tunnel || !p.Since().Equal(at(15)) || p.boot {
		t.Errorf("%v %v %v", p.Tier(), p.Since(), p.boot)
	}
}
