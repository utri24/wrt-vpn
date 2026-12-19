package dnspolicy

import "testing"

func TestHoldRescueProhibited(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RescueAllowed = false
	p := New(cfg, at(0))
	holds := map[int]string{}
	for sec := 1; sec <= 40; sec++ {
		p.Observe(Round{At: at(sec)})
		holds[sec] = p.Hold()
	}
	if holds[29] != "" || holds[31] != HoldRescueProhibited || holds[40] != HoldRescueProhibited {
		t.Errorf("rescue-prohibited holds %v", holds)
	}
	p.Observe(Round{At: at(41), DirectPass: true})
	if p.Hold() != "" {
		t.Errorf("hold must clear on an encrypted pass: %q", p.Hold())
	}
}

func TestHoldDwell(t *testing.T) {
	q := New(DefaultConfig(), at(0))
	for sec := 1; sec <= 12; sec++ {
		q.Observe(Round{At: at(sec), TunnelPass: true, DirectPass: true})
	}
	if q.Tier() != Tunnel || q.Hold() != "" {
		t.Fatalf("tier %v hold %q", q.Tier(), q.Hold())
	}
	for sec := 13; sec <= 25; sec++ {
		q.Observe(Round{At: at(sec), DirectPass: true})
	}
	if q.Tier() != Direct {
		t.Fatalf("tier %v", q.Tier())
	}
	for sec := 26; sec <= 50; sec++ {
		q.Observe(Round{At: at(sec), TunnelPass: true, DirectPass: true})
	}
	if q.Tier() != Direct || q.Hold() != HoldDwell {
		t.Errorf("tier %v hold %q", q.Tier(), q.Hold())
	}
}
