package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// A retry of an unconfirmed override verifies the live Xray generation. Xray
// restarts between a sync's build and the owner handling its result; the old
// decision must not be written into the new Xray before the generation change
// is processed.
func TestDirtyRetryVerifiesLiveGeneration(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync() // facts: confirmed proxy-welcome
	e.xr.failOv = 1
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	b := e.l.bals["tcp"]
	if b.want != "ts-nano" || b.fact.Is(b.want) {
		t.Fatalf("setup: write should have failed and left the want unconfirmed: want=%q fact=%+v", b.want, b.fact)
	}
	before := e.xr.nOv()
	e.xr.restart()
	e.host.SetXrayGen("100:9", nil) // new Xray; the cached generation is still old
	e.sync()
	if n := e.xr.nOv(); n != before {
		t.Fatalf("old decision written into the restarted Xray: %v", e.xr.ovs)
	}
	// The decision was made under the old generation and Xray never confirmed
	// it: it is dropped (selection and want return to the tag it left).
	if e.l.gen.Xray != "100:9" || e.l.outboundsOK || b.want != "proxy-welcome" || b.fact.Confirmed() || e.l.view.TCP.Selected != "proxy-welcome" {
		t.Fatalf("generation change not processed: gen=%s outboundsOK=%v want=%q sel=%q fact=%+v", e.l.gen.Xray, e.l.outboundsOK, b.want, e.l.view.TCP.Selected, b.fact)
	}
	if len(e.events(state.KindError)) == 0 {
		t.Fatal("stale decision dropped without an event")
	}
}

// Unreadable generation: the retry writes nothing and the want stays.
func TestDirtyRetryUnreadableGenerationDefers(t *testing.T) {
	e := directLoop(t, opts{})
	e.setXray("proxy-welcome", "proxy-welcome")
	e.l.bals["tcp"].adopted = true
	e.sync()
	e.xr.failOv = 1
	e.l.commit(e.sw("ts-nano"), e.clk.Now())
	e.drain()
	n := e.xr.nOv()
	e.host.SetXrayGen("", errors.New("no /proc"))
	e.sync()
	if e.xr.nOv() != n || e.l.bals["tcp"].want != "ts-nano" || e.xr.get("priority-tcp") != "proxy-welcome" {
		t.Fatalf("wrote or dropped the want with an unverifiable generation: ovs=%v", e.xr.ovs)
	}
}

func adoptEnv(t *testing.T, tcp, udp string) *env {
	return startEnv(t, opts{pre: func(e *env) {
		e.xr.mu.Lock()
		e.xr.override["priority-tcp"] = tcp
		e.xr.override["priority-udp"] = udp
		e.xr.mu.Unlock()
		for _, p := range []string{"proxy-welcome", "ts-nano", "utri-ssh"} {
			e.pr.set(p, health.ClassPath) // every VPN path is down
		}
	}})
}

// Restart adoption: Xray already has TCP in fail-open and UDP on a VPN path
// that is down. The adopted TCP fail-open starts an episode, so UDP follows
// TCP into direct.
func TestAdoptTCPFailOpenLetsUDPFollow(t *testing.T) {
	e := adoptEnv(t, "direct", "proxy-welcome")
	e.advance(90 * time.Second)
	if e.sel("tcp") != "direct" {
		t.Fatalf("tcp=%s", e.sel("tcp"))
	}
	if got := e.sel("udp"); got != "direct" {
		t.Fatalf("udp=%s: UDP did not follow the adopted TCP fail-open", got)
	}
}

// Both already direct: no spurious switches, recovery probing proceeds.
func TestAdoptBothFailOpenNoSwitchesRecoveryProbes(t *testing.T) {
	e := adoptEnv(t, "direct", "direct")
	e.advance(90 * time.Second)
	if n := len(e.events(state.KindSwitch)); n != 0 {
		t.Fatalf("spurious switches after adopting fail-open: %v", e.events(state.KindSwitch))
	}
	if e.sel("tcp") != "direct" || e.sel("udp") != "direct" {
		t.Fatalf("tcp=%s udp=%s", e.sel("tcp"), e.sel("udp"))
	}
	if e.pr.count("proxy-welcome") == 0 {
		t.Fatal("fail-open recovery probing never ran")
	}
}

// R2-1: after an Xray restart the re-apply path writes every dirty balancer.
// UDP may enter fail-open only once TCP's fail-open write was acknowledged,
// whatever the map order of the balancers.
func TestReapplyNeverWritesUDPDirectBeforeTCP(t *testing.T) {
	for i := 0; i < 30; i++ {
		e := adoptEnv(t, "direct", "direct")
		e.advance(30 * time.Second)
		n := e.xr.nOv()
		e.xr.mu.Lock()
		e.xr.failTags = map[string]bool{"priority-tcp:direct": true}
		e.xr.mu.Unlock()
		e.xr.restart()
		e.host.SetXrayGen("100:77", nil)
		e.advance(12 * time.Second)
		for _, c := range e.xr.ovs[n:] {
			if c.bal == "priority-udp" && c.tag == "direct" {
				t.Fatalf("iteration %d: UDP written to direct while TCP fail-open was not acknowledged: %v", i, e.xr.ovs[n:])
			}
		}
		e.xr.mu.Lock()
		delete(e.xr.failTags, "priority-tcp:direct")
		e.xr.mu.Unlock()
		e.advance(12 * time.Second)
		if e.xr.get("priority-tcp") != "direct" || e.xr.get("priority-udp") != "direct" {
			t.Fatalf("iteration %d: not reapplied once TCP recovered: tcp=%q udp=%q", i, e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
		}
		var seq []string
		for _, c := range e.xr.ovs[n:] {
			if c.tag == "direct" && c.bal != "priority-ctl" {
				seq = append(seq, c.bal)
			}
		}
		if len(seq) == 0 || seq[len(seq)-1] != "priority-udp" {
			t.Fatalf("iteration %d: order %v, UDP must come last", i, seq)
		}
	}
}
