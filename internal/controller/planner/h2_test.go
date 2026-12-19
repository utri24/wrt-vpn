package planner

import (
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// openFailoverRound drives ts-exit (selected) into a failover round with every
// other path dead, then delivers the later ts-exit probe result cls/reason.
func failOpenRound(t *testing.T, prep func(h *hh), cls health.Class, reason string) (*hh, []Action) {
	t.Helper()
	h := newH(t)
	h.v.Utri.State = UtriReady
	prep(h)
	h.step() // the round opens, candidates are probed
	h.tcp("ts-nano", health.ClassPath)
	h.tcp("proxy-welcome", health.ClassPath)
	h.tcp("utri-ssh", health.ClassPath)
	h.at(15 * time.Second)
	h.step() // confirmation probe of the selected path
	h.at(16 * time.Second)
	h.obs(NetTCP, "ts-exit", cls, reason)
	for i := 0; i < 4; i++ { // the decision may take a step or two
		h.step()
		h.at(16*time.Second + time.Duration(i+1)*time.Second)
	}
	return h, h.all
}

// TestH2_KernelRejectedPathCountsAsPathEvidence: the kernel route check
// failed for the selected ts-exit; a later target-class probe on it (control
// works over the leak) must not block fail-open.
func TestH2_KernelRejectedPathCountsAsPathEvidence(t *testing.T) {
	_, acts := failOpenRound(t, func(h *hh) {
		h.v.KernelRejected = map[string]string{"ts-exit": "fwmark rule missing"}
		h.tcp("ts-exit", health.ClassPath)
	}, health.ClassTarget, "curl-28-control-ok")
	if s := switches(acts, NetTCP); len(s) != 1 || s[0].To != "direct" || s[0].Reason != SwitchFailOpen {
		t.Fatalf("no fail-open with a kernel-rejected selected path: %v", acts)
	}
}

// TestH2_RecentLeakCountsAsPathEvidence: no kernel verdict, but the newest
// path result of ts-exit is an egress leak; the alternating target-class
// result does not erase it.
func TestH2_RecentLeakCountsAsPathEvidence(t *testing.T) {
	_, acts := failOpenRound(t, func(h *hh) {
		h.obs(NetTCP, "ts-exit", health.ClassPath, EgressLeakReason)
	}, health.ClassTarget, "curl-28-control-ok")
	if s := switches(acts, NetTCP); len(s) != 1 || s[0].To != "direct" {
		t.Fatalf("no fail-open with a leaking selected path: %v", acts)
	}
}

// TestH2_PlainTargetResultStillBlocks: without a leak or kernel verdict a
// target-class result on the selected path keeps blocking fail-open.
func TestH2_PlainTargetResultStillBlocks(t *testing.T) {
	_, acts := failOpenRound(t, func(h *hh) {
		h.obs(NetTCP, "ts-exit", health.ClassPath, "curl-28-control-fail")
	}, health.ClassTarget, "curl-28-control-ok")
	if s := switches(acts, NetTCP); len(s) != 0 {
		t.Fatalf("failed open despite a target-class result: %v", acts)
	}
}

// TestH2_SelectedDownHeldAlert: a persistently blocked fail-open with the
// selected path down asks for selected-down-held after 120 s (with every
// member's verdict in the detail), and only then.
func TestH2_SelectedDownHeldAlert(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.obs(NetTCP, "ts-exit", health.ClassPath, "curl-28-control-fail")
	var alerts []Alert
	for at := time.Duration(0); at <= 300*time.Second; at += 5 * time.Second {
		h.at(at)
		acts := h.step()
		for _, a := range of[Alert](acts) {
			if a.Kind == SelectedDownHeldAlert {
				alerts = append(alerts, a)
				if at <= 120*time.Second {
					t.Fatalf("alert after only %v", at)
				}
			}
		}
		for _, p := range of[ProbeAction](acts) {
			switch p.Path {
			case "proxy-welcome":
				h.obs(NetTCP, p.Path, health.ClassTarget, "http-503")
			default:
				h.obs(NetTCP, p.Path, health.ClassPath, "curl-28-control-fail")
			}
		}
	}
	if len(alerts) == 0 {
		t.Fatal("no sustained alert after 300 s of blocked fail-open")
	}
	if d := alerts[0].Detail; !strings.Contains(d, "proxy-welcome=alive(") || !strings.Contains(d, "ts-exit=down(") {
		t.Fatalf("detail lacks per-member verdicts: %q", d)
	}
}

// TestDERPDemoteSwitchReason: the switch away from a Tailnet selection
// because the peer is relayed is a demotion, not a fail-back.
func TestDERPDemoteSwitchReason(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	h.v.SetPeer(true, false, h.now) // relayed: Tailnet ranks below Vision
	h.v.TCP.NextRecovery = h.now
	h.step() // recovery probes of the higher-ranked paths
	h.tcp("proxy-welcome", health.ClassOK)
	var got []Switch
	for i := 0; i < 6 && len(got) == 0; i++ {
		h.at(time.Duration(i+1) * 15 * time.Second)
		h.tcp("proxy-welcome", health.ClassOK)
		got = switches(h.step(), NetTCP)
	}
	if len(got) != 1 || got[0].To != "proxy-welcome" || got[0].Reason != SwitchDERPDemote {
		t.Fatalf("want a derp-demote switch to proxy-welcome, got %v", got)
	}
}
