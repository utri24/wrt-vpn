package planner

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

var (
	keySel     = LeaseKey{ConsumerTCP, "tcp:sel"}
	keyCtl     = LeaseKey{ConsumerCtl, "ctl"}
	keyPrewarm = LeaseKey{ConsumerPrewarm, "tcp:prewarm"}
	keyProbe   = LeaseKey{ConsumerProbe, "tcp:probe"}
)

// R2-F4: a flaky round that ends because the selected path recovered must
// not leave its prewarm lease behind. The lease set is derived from the
// state, so there is no release to forget.
func TestLeases_R2F4_FlakyRecoveryDropsPrewarm(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	flakyActive(h)
	h.step() // flaky round opens
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("no prewarm lease while the round has a utri candidate")
	}
	for _, tg := range []string{"ts-nano", "proxy-welcome", "utri-ssh"} {
		h.tcp(tg, health.ClassPath)
	}
	h.step()
	h.at(30 * time.Second)
	h.step()
	h.tcp("ts-exit", health.ClassOK)
	h.step() // closes the round: recovered
	if h.v.TCP.Round != nil {
		t.Fatal("round not closed")
	}
	if got := Leases(h.v, false, false); len(got) != 0 {
		t.Fatalf("lease left behind after the round closed: %v", got)
	}
}

// R2-F2: the lease set does not depend on the session state: a ready session
// that exits leaves the prewarm lease desired, so the owner re-acquires it.
func TestLeases_R2F2_PrewarmSurvivesSessionLoss(t *testing.T) {
	h := newH(t)
	h.v.Apply(Switch{Net: NetTCP, From: "ts-exit", To: "direct", Reason: SwitchFailOpen}, h.now)
	h.v.Utri.State = UtriReady
	h.at(20 * time.Second)
	h.step() // fail-open round
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("no prewarm lease in a fail-open round")
	}
	h.v.Utri.State = UtriNone // ssh exited
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("prewarm lease dropped when the session exited")
	}
	h.step() // no round-close: waiting for utri
	h.at(40 * time.Second)
	h.step()
	if !Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("prewarm lease dropped while waiting for utri")
	}
}

func TestLeases_Derivation(t *testing.T) {
	h := newH(t)
	if got := Leases(h.v, false, false); len(got) != 0 {
		t.Fatalf("steady non-utri: %v", got)
	}
	if got := Leases(h.v, true, false); len(got) != 1 || !got[keyCtl] {
		t.Fatalf("ctl: %v", got)
	}
	if !Leases(h.v, false, true)[keySel] {
		t.Fatal("tcp:sel must follow the override Xray actually runs")
	}
	h.v.TCP.Selected = "utri-ssh"
	if !Leases(h.v, false, false)[keySel] {
		t.Fatal("tcp:sel must follow the selection")
	}
	if Leases(h.v, false, false)[keyPrewarm] {
		t.Fatal("prewarm for the selected path")
	}
	h.v.TCP.Selected = "ts-exit"
	h.v.TCP.Inflight["utri-ssh"] = inflight{Reason: ReasonRecovery}
	if !Leases(h.v, false, false)[keyProbe] {
		t.Fatal("probe in flight must hold a lease")
	}
}

// R2-F3: a generation change drops the UDP timeout round and its authority:
// a switch needs three timeouts counted in the new epoch.
func TestUDPTimeoutRoundDoesNotSurviveGenerationChange_R2F3(t *testing.T) {
	h := newH(t)
	h.v.Utri.State = UtriReady
	for i := 0; i < UDPTimeoutN; i++ {
		h.now = h.now.Add(time.Second)
		h.obs(NetUDP, "ts-exit", health.ClassUnknown, UDPTimeoutReason)
	}
	h.step()
	if h.v.UDP.Round == nil || h.v.UDP.Round.Kind != RoundUDPTimeout {
		t.Fatalf("setup: no udp-timeout round: %+v", h.v.UDP.Round)
	}
	h.v.SetGen(health.Gen{Xray: "100", Endpoint: 2}, h.now)
	if h.v.UDP.Round != nil {
		t.Fatalf("udp round survived the generation change: %+v", h.v.UDP.Round)
	}
	// Fallback paths pass in the new generation: still no UDP switch.
	for i := 0; i < 3; i++ {
		h.now = h.now.Add(20 * time.Second)
		acts := h.step()
		for _, tg := range []string{"ts-nano", "proxy-welcome"} {
			h.obs(NetUDP, tg, health.ClassOK, "")
		}
		if s := switches(acts, NetUDP); len(s) != 0 {
			t.Fatalf("udp switched on evidence of the old epoch: %v", s)
		}
	}
	if s := switches(h.step(), NetUDP); len(s) != 0 {
		t.Fatalf("udp switched without a timeout in the new epoch: %v", s)
	}
}
