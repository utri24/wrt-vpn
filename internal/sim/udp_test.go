package sim

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/state"
)

// TestUDPNeverSelectsUtriSSH: with TCP on utri-ssh and every UDP path dead,
// the UDP balancer holds: it never takes utri-ssh and never goes direct
// (TCP is not in fail-open).
func TestUDPNeverSelectsUtriSSH(t *testing.T) {
	w := steady(t, Options{})
	w.Blackhole(TsNano, Vision) // TCP and UDP of both
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Utri }); !ok {
		t.Fatalf("no TCP failover to utri: %v", w.OvTags(BalTCP))
	}
	w.Advance(20 * time.Minute)
	w.mustSel("tcp", Utri)
	for _, tag := range w.OvTags(BalUDP) {
		if tag == Utri || tag == Direct {
			t.Fatalf("UDP took %s: %v", tag, w.OvHistory(BalUDP))
		}
	}
	for _, p := range w.Probes() {
		if p.Net == "udp" && p.Path == Utri {
			t.Fatal("a UDP probe of utri-ssh was sent")
		}
	}
}

// TestUDPFollowsTCPIntoAndOutOfFailOpen: UDP goes direct only because TCP did
// (even with healthy UDP paths) and is back on a VPN path once TCP left
// fail-open; it is never direct outside a TCP fail-open episode.
func TestUDPFollowsTCPIntoAndOutOfFailOpen(t *testing.T) {
	directOnlyInTCPEpisode := func(t *testing.T, w *World) {
		t.Helper()
		var tcpIn, tcpOut time.Time
		for _, r := range w.OvHistory(BalTCP) {
			if r.Tag == Direct && tcpIn.IsZero() {
				tcpIn = r.At
			} else if r.Tag != Direct && !tcpIn.IsZero() && tcpOut.IsZero() {
				tcpOut = r.At
			}
		}
		for _, r := range w.OvHistory(BalUDP) {
			if r.Tag == Direct && (r.At.Before(tcpIn) || !tcpOut.IsZero() && r.At.After(tcpOut)) {
				t.Fatalf("UDP went direct at %v outside the TCP episode [%v, %v]", r.At.Sub(Start), tcpIn.Sub(Start), tcpOut.Sub(Start))
			}
		}
	}
	t.Run("udp-paths-healthy", func(t *testing.T) {
		w := steady(t, Options{})
		w.BlackholeTCP(TsNano, Vision, Utri)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no TCP fail-open: %v", w.OvTags(BalTCP))
		}
		if !contains(func() []string { w.Advance(30 * time.Second); return w.OvTags(BalUDP) }(), Direct) {
			t.Fatalf("UDP did not follow TCP into fail-open: %v", w.OvTags(BalUDP))
		}
		w.Advance(3 * time.Minute)
		w.mustSel("tcp", Direct)
		w.Heal(TsNano)
		if _, ok := w.Until(2*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
			t.Fatalf("TCP did not leave fail-open: %v", w.OvTags(BalTCP))
		}
		w.Advance(30 * time.Second)
		if w.Effective(BalUDP) == Direct {
			t.Fatalf("UDP still direct after TCP left: %v", w.OvTags(BalUDP))
		}
		w.Advance(10 * time.Minute)
		directOnlyInTCPEpisode(t, w)
		for _, tag := range w.OvTags(BalUDP) {
			if tag == Utri {
				t.Fatal("UDP took utri-ssh")
			}
		}
	})
	t.Run("udp-paths-dead-held-until-tcp-leaves", func(t *testing.T) {
		w := steady(t, Options{})
		w.Blackhole(TsNano, Vision, Utri)
		if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
			t.Fatalf("no TCP fail-open: %v", w.OvTags(BalTCP))
		}
		w.Advance(10 * time.Minute)
		if w.Effective(BalUDP) != Direct {
			t.Fatalf("UDP left fail-open while every UDP path is dead: %v", w.OvHistory(BalUDP))
		}
		w.Heal(TsNano)
		w.BlackholeUDP(TsNano) // TCP recovers, UDP stays dead
		if _, ok := w.Until(5*time.Minute, func() bool { return w.Effective(BalTCP) == TsNano }); !ok {
			t.Fatalf("TCP did not leave fail-open: %v", w.OvTags(BalTCP))
		}
		if _, ok := w.Until(30*time.Second, func() bool { return w.Effective(BalUDP) != Direct }); !ok {
			t.Fatalf("UDP did not follow TCP out of fail-open: %v", w.OvTags(BalUDP))
		}
		directOnlyInTCPEpisode(t, w)
	})
}

// TestUDPOnlyBlackholeSwitchesVPNToVPN: UDP dies on the active path while TCP
// is healthy. Three consecutive UDP timeouts open a UDP candidate round; UDP
// moves to the other VPN path, never to direct, and TCP is not touched.
func TestUDPOnlyBlackholeSwitchesVPNToVPN(t *testing.T) {
	w := steady(t, Options{})
	w.BlackholeUDP(TsNano)
	if _, ok := w.Until(8*time.Minute, func() bool { return w.Effective(BalUDP) == Vision }); !ok {
		t.Fatalf("UDP did not switch to Vision: %v", w.OvHistory(BalUDP))
	}
	w.Advance(5 * time.Minute)
	w.mustSel("tcp", TsNano)
	if n := len(w.OvHistory(BalTCP)); n != 1 {
		t.Fatalf("TCP was touched by a UDP-only outage: %v", w.OvHistory(BalTCP))
	}
	w.neverDirect("UDP-only blackhole")

	// Both UDP paths dead: hold, never direct.
	w.BlackholeUDP(Vision)
	w.Advance(20 * time.Minute)
	w.neverDirect("UDP dead on every path")
	w.mustSel("tcp", TsNano)
	if n := len(w.Events(state.KindFailOpen)); n != 0 {
		t.Fatalf("fail-open events: %d", n)
	}
}

// PA-F3: UDP in Xray is never direct for longer than one reconcile interval
// while TCP's actual override is a VPN path, even when every UDP probe fails.
func TestPA_F3_UDPNeverDirectWhileTCPOnVPN(t *testing.T) {
	w := steady(t, Options{})
	w.BlackholeTCP(TsNano, Vision, Utri)
	if _, ok := w.Until(150*time.Second, func() bool { return w.Effective(BalTCP) == Direct }); !ok {
		t.Fatalf("no TCP fail-open: %v", w.OvTags(BalTCP))
	}
	w.Advance(30 * time.Second)
	w.BlackholeUDP(TsNano, Vision) // UDP probes keep failing
	w.Heal(Vision)
	w.BlackholeUDP(Vision)
	var since time.Time
	for el := time.Duration(0); el < 15*time.Minute; el += time.Second {
		w.Advance(time.Second)
		if w.Effective(BalTCP) != Direct && w.Effective(BalUDP) == Direct {
			if since.IsZero() {
				since = w.Now()
			}
			if d := w.Now().Sub(since); d > controller.ReconcileEvery {
				t.Fatalf("UDP direct for %v while TCP is %s", d, w.Effective(BalTCP))
			}
		} else {
			since = time.Time{}
		}
	}
	if w.Effective(BalTCP) == Direct {
		t.Fatal("TCP never left fail-open")
	}
}
