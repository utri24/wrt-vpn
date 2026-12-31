package controller

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// The wg path with a carrier: which method each open uses.

func startCarried(t *testing.T, pre func(*wgEnv)) *wgEnv {
	t.Helper()
	return startWG(t, opts{cfg: withCarrier}, pre)
}

func (w *wgEnv) opened() []wgtun.Method {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]wgtun.Method(nil), w.methods...)
}

func (w *wgEnv) wantOpens(want ...wgtun.Method) {
	w.t.Helper()
	got := w.opened()
	if len(got) != len(want) {
		w.t.Fatalf("opens %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			w.t.Fatalf("opens %v, want %v", got, want)
		}
	}
}

func (w *wgEnv) onWGPath() bool {
	return w.flowWorks() && w.sel("tcp") == "wg" && w.sel("udp") == "wg"
}

func TestWGDirectFrozen(t *testing.T) {
	w := startCarried(t, func(w *wgEnv) { w.frozenBy[wgtun.Direct] = true })
	w.runUntil(2*time.Minute, "a carried flow", w.onWGPath) // the postponed early recovery probe
	w.wantOpens(wgtun.Direct, wgtun.Carried)
	evs := wgEvents(w.env, "wg-open")
	if !strings.Contains(evs[0].Detail, "method=direct") || !strings.Contains(evs[1].Detail, "method=carried") {
		t.Fatalf("events %+v", evs)
	}
	if s := w.status().WG; s.Method != "carried" || s.State != "ready" {
		t.Fatalf("wg %+v", s)
	}
	// After an uplink change the method used last is tried first.
	w.run(40 * time.Second)
	w.set(func() { w.sig = "b" })
	w.run(10 * time.Second)
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Carried)
}

func TestWGCarriedFrozen(t *testing.T) {
	w := startCarried(t, func(w *wgEnv) { w.frozenBy[wgtun.Carried] = true })
	w.run(120 * time.Second)
	w.wantOpens(wgtun.Direct)
	w.freeze()
	w.runUntil(5*time.Minute, "a direct flow again", func() bool { return len(w.opened()) == 3 && w.flowWorks() })
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Direct)
	if s := w.status().WG; s.Method != "direct" {
		t.Fatalf("wg %+v", s)
	}
}

func TestWGBothMethodsFrozen(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.set(func() { w.frozenBy[wgtun.Direct], w.frozenBy[wgtun.Carried] = true, true })
	w.run(5 * time.Minute)
	switches := w.switches()
	w.run(40 * time.Minute)
	if w.sel("tcp") != "proxy-welcome" || w.sel("udp") != "proxy-welcome" || w.switches() != switches {
		t.Fatalf("tcp=%s udp=%s switches %d->%d", w.sel("tcp"), w.sel("udp"), switches, w.switches())
	}
	got := w.opened()
	for i := 1; i < len(got); i++ {
		if got[i] == got[i-1] {
			t.Fatalf("methods do not alternate: %v", got)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.opens) < 6 {
		t.Fatalf("opens %d", len(w.opens))
	}
	for i, min := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute} {
		if gap := w.opens[i+2].at.Sub(w.opens[i+1].at); gap < min {
			t.Errorf("gap %d: %v, want at least %v", i, gap, min)
		}
	}
}

// An adopted flow counts as direct.
func TestWGAdoptedFlowCountsAsDirect(t *testing.T) {
	w := startCarried(t, func(w *wgEnv) {
		tun := wgtun.NewTunnel(wgtun.Options{Config: w.wcfg, Run: w.k, Clock: w.clk, Root: w.k.Root()}, w.k)
		if _, err := tun.Open(t.Context(), "earlier", wgtun.Direct); err != nil {
			t.Fatal(err)
		}
	})
	w.run(90 * time.Second)
	w.freeze()
	w.runUntil(5*time.Minute, "a new flow", func() bool { return len(w.opened()) == 1 && w.flowWorks() })
	w.wantOpens(wgtun.Carried)
}

// carriedAfter runs until a carried open waits for its handshake, with the
// waits on the loop's clock and the open held for hold before that.
func (w *wgEnv) carriedAfter(hold time.Duration, during func()) {
	w.t.Helper()
	release := make(chan struct{})
	w.set(func() { w.openGate = release })
	w.freeze()
	for i := 0; w.held.Load() == 0; i++ {
		if i > 120 {
			w.t.Fatal("no open")
		}
		w.runGated(time.Second)
	}
	w.runGated(hold)
	w.wclk.slow.Store(true)
	w.set(func() { w.openGate = nil })
	close(release)
	w.settleWG()
	if w.held.Load() != 1 {
		w.t.Fatalf("held %d, want the open waiting", w.held.Load())
	}
	during()
}

// The grace of the repair ends while the carried open waits: failover goes on,
// and wg returns by its normal recovery.
func TestWGGraceExpiresDuringWait(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.k.CarrierDead = true
	w.carriedAfter(26*time.Second, func() {
		for i := 0; w.sel("tcp") == "wg"; i++ {
			if i > 5 {
				t.Fatal("no switch during the wait")
			}
			w.runGated(time.Second)
		}
		if s := w.status().WG; s.State != "opening" || w.sel("tcp") != "proxy-welcome" {
			t.Fatalf("wg %+v tcp %s", s, w.sel("tcp"))
		}
	})
	w.runGated(10 * time.Second)
	w.wclk.slow.Store(false)
	w.settle()
	if evs := wgEvents(w.env, "wg-open"); !strings.Contains(evs[len(evs)-1].Detail, wgtun.ErrNoHandshake.Error()) {
		t.Fatalf("events %+v", evs)
	}
	w.runUntil(17*time.Minute, "return", w.onWGPath)
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Direct)
}

// An endpoint push during a carried open: it ends without a handshake, and the
// new address is opened directly.
func TestWGEndpointPushDuringCarriedOpen(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.k.CarrierDead = true
	w.carriedAfter(0, func() {
		w.moveHub("192.0.2.7")
		w.req(OpEndpointChanged, nil)
		w.runGated(10 * time.Second)
	})
	w.wclk.slow.Store(false)
	w.settle()
	w.runUntil(2*time.Minute, "the new address", w.flowWorks)
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Direct)
	if s := w.status().WG; s.LastReason != "address-change" || s.Method != "direct" {
		t.Fatalf("wg %+v", s)
	}
}

// The hub sends inner traffic all the time: the moved flow still stays.
func TestWGCarriedWithHubTraffic(t *testing.T) {
	w := startCarried(t, func(w *wgEnv) { w.k.HubSends, w.frozenBy[wgtun.Direct] = true, true })
	w.runUntil(2*time.Minute, "a carried flow", w.onWGPath)
	w.run(5 * time.Minute)
	w.wantOpens(wgtun.Direct, wgtun.Carried)
}

// With the direct route dead a carried flow cannot move: the next open is
// direct again.
func TestWGDirectRouteDead(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.k.HubSends, w.k.DirectDead = true, true
	w.runUntil(10*time.Minute, "three opens", func() bool { return len(w.opened()) >= 4 })
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Direct, wgtun.Carried)
	var notMoved bool
	for _, ev := range wgEvents(w.env, "wg-open") {
		notMoved = notMoved || strings.Contains(ev.Detail, wgtun.ErrNotMoved.Error())
	}
	if !notMoved || w.sel("tcp") == "wg" || w.sel("udp") == "wg" {
		t.Fatalf("not moved %v, tcp %s udp %s", notMoved, w.sel("tcp"), w.sel("udp"))
	}
}

// A carried flow found back on the carrier is replaced by a direct one.
func TestWGLateLoopbackFoundByCheck(t *testing.T) {
	w := startCarried(t, func(w *wgEnv) { w.frozenBy[wgtun.Direct] = true })
	w.runUntil(2*time.Minute, "a carried flow", w.onWGPath)
	w.run(40 * time.Second)
	w.set(func() { delete(w.frozenBy, wgtun.Direct) })
	w.k.ToCarrier(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), wgCarrier))
	w.runUntil(2*time.Minute, "a direct flow", func() bool { return len(w.opened()) == 3 && w.flowWorks() })
	w.wantOpens(wgtun.Direct, wgtun.Carried, wgtun.Direct)
	if s := w.status().WG; s.LastReason != "broken" || s.Method != "direct" {
		t.Fatalf("wg %+v", s)
	}
}

// Once TCP has left a frozen tunnel, UDP follows after one timeout and stays
// away while the tunnel stays frozen.
func TestWGUDPFollowsTCPOffFrozenTunnel(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.set(func() { w.frozenBy[wgtun.Direct], w.frozenBy[wgtun.Carried] = true, true })
	w.runUntil(5*time.Minute, "tcp off wg", func() bool { return w.sel("tcp") != "wg" })
	w.runUntil(30*time.Second, "udp off wg", func() bool { return w.sel("udp") != "wg" })
	for range 40 * 60 {
		w.run(time.Second)
		if w.sel("udp") == "wg" || w.sel("tcp") == "wg" {
			t.Fatalf("back on the frozen tunnel: tcp %s udp %s", w.sel("tcp"), w.sel("udp"))
		}
	}
}

// Recovery within the bound of W6 when the first method does not work.
func TestWGRecoversWithinTwoRounds(t *testing.T) {
	w := startCarried(t, nil)
	w.run(120 * time.Second)
	w.set(func() { w.frozenBy[wgtun.Direct], w.frozenBy[wgtun.Carried] = true, true })
	w.run(20 * time.Minute)
	c := &chaos{t: t, e: w.env}
	w.set(func() { delete(w.frozenBy, wgtun.Carried) })
	bound := c.w6Bound(w.status())
	w.runUntil(bound, "a working flow", w.flowWorks)
}
