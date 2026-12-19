package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
)

// wantSnap asserts the published selections and mode.
func (e *env) wantSnap(t *testing.T, mode, selTCP, actTCP, actUDP string) {
	t.Helper()
	s := e.status()
	if s.Mode != mode || s.Selections.TCP.Selected != selTCP || s.Selections.TCP.Actual != actTCP || s.Selections.UDP.Actual != actUDP {
		t.Fatalf("snapshot mode=%s tcp=%+v udp=%+v; want mode=%s tcp selected=%s actual=%s udp actual=%s",
			s.Mode, s.Selections.TCP, s.Selections.UDP, mode, selTCP, actTCP, actUDP)
	}
}

// Strict fail-open invariant, leaving direction (#35, review round 4): UDP
// is direct only while TCP is confirmed direct, so on the way out UDP leaves
// first and TCP only after UDP's write succeeded. The fake Xray checks
// "udp actual == direct implies tcp actual == direct" after every successful
// write (see newLoop's cleanup); these tests also assert the recorded write
// order.

var vpnTags = []string{"proxy-welcome", "ts-nano", "utri-ssh"}

func (e *env) vpnUp() {
	for _, p := range vpnTags {
		e.pr.set(p, health.ClassOK)
	}
}

// writeIdx returns the indices (in the fake Xray's write log) of successful
// writes of bal to a non-direct tag, starting at from.
func (e *env) nonDirectWrites(bal string, from int) []int {
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	var idx []int
	for i := from; i < len(e.xr.ovs); i++ {
		if c := e.xr.ovs[i]; c.bal == bal && c.ok && c.tag != "direct" {
			idx = append(idx, i)
		}
	}
	return idx
}

func (e *env) attempts(bal string, from int, direct bool) int {
	e.xr.mu.Lock()
	defer e.xr.mu.Unlock()
	n := 0
	for i := from; i < len(e.xr.ovs); i++ {
		if c := e.xr.ovs[i]; c.bal == bal && (c.tag == "direct") == direct {
			n++
		}
	}
	return n
}

// Both direct, the paths recover, UDP's write to every VPN target fails: TCP
// is never written away from direct while UDP is direct; once UDP's failure
// clears UDP is written first, then TCP.
func TestLeaveFailOpen_UDPWriteFailureHoldsTCPDirect(t *testing.T) {
	e := adoptEnv(t, "direct", "direct")
	e.advance(10 * time.Second)
	e.xr.mu.Lock()
	e.xr.failTags = map[string]bool{}
	for _, tag := range vpnTags {
		e.xr.failTags["priority-udp:"+tag] = true
	}
	n := len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.vpnUp()
	e.advance(4 * time.Minute)
	if got := e.attempts("priority-udp", n, false); got == 0 {
		t.Fatal("setup: no UDP recovery write was attempted (test would be vacuous)")
	}
	if idx := e.nonDirectWrites("priority-tcp", n); len(idx) != 0 {
		t.Fatalf("TCP written away from direct while UDP is direct: log indices %v", idx)
	}
	if got := e.xr.get("priority-tcp"); got != "direct" {
		t.Fatalf("tcp=%q", got)
	}
	// Held recovery: the planner wants a VPN path, Xray still forwards direct,
	// and the snapshot must say so (fleet-watch keeps the fail_open alert).
	if sel := e.sel("tcp"); sel == "direct" {
		t.Fatalf("setup: planner did not select a VPN path (%s)", sel)
	}
	// UDP's refused writes changed nothing: the read-back still shows direct.
	e.wantSnap(t, state.ModeFailOpen, e.sel("tcp"), "direct", "direct")
	if n := len(e.events(state.KindSwitch)); n != 0 {
		t.Fatalf("%d switch events while no override was acknowledged", n)
	}
	// The failure clears: UDP first, then TCP.
	e.xr.mu.Lock()
	e.xr.failTags = nil
	n = len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.advance(30 * time.Second)
	u, c := e.nonDirectWrites("priority-udp", n), e.nonDirectWrites("priority-tcp", n)
	if len(u) == 0 || len(c) == 0 {
		t.Fatalf("recovery incomplete: udp writes %v tcp writes %v; tcp=%q udp=%q", u, c, e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	if u[0] > c[0] {
		t.Fatalf("TCP left direct (log %d) before UDP (log %d)", c[0], u[0])
	}
	e.wantSnap(t, state.ModeVPN, e.sel("tcp"), e.sel("tcp"), e.sel("udp"))
	if len(e.events(state.KindSwitch)) == 0 {
		t.Fatal("no acknowledged switch event after recovery")
	}
}

// Unknown UDP state is not confirmed non-direct: the controller restarts with
// both overrides direct, UDP reads and writes fail, TCP's VPN path recovers.
// TCP must stay direct (held, snapshot fail-open, actual of UDP unknown); once
// UDP is readable and writable again UDP is written first, then TCP.
func TestLeaveFailOpen_UnknownUDPHoldsTCPDirect(t *testing.T) {
	e := startEnv(t, opts{pre: func(e *env) {
		e.xr.mu.Lock()
		e.xr.override["priority-tcp"] = "direct"
		e.xr.override["priority-udp"] = "direct"
		e.xr.infoErr = map[string]error{"priority-udp": errors.New("read failed")}
		e.xr.failTags = map[string]bool{}
		for _, tag := range append([]string{"direct"}, vpnTags...) {
			e.xr.failTags["priority-udp:"+tag] = true
		}
		e.xr.mu.Unlock()
		for _, p := range vpnTags {
			e.pr.set(p, health.ClassPath)
		}
	}})
	e.advance(10 * time.Second)
	e.xr.mu.Lock()
	n := len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.vpnUp()
	e.advance(4 * time.Minute)
	if sel := e.sel("tcp"); sel == "direct" {
		t.Fatalf("setup: TCP recovery was not decided (%s)", sel)
	}
	if idx := e.nonDirectWrites("priority-tcp", n); len(idx) != 0 {
		t.Fatalf("TCP written away from direct while UDP is unknown: log indices %v", idx)
	}
	e.wantSnap(t, state.ModeFailOpen, e.sel("tcp"), "direct", "")
	// UDP becomes readable and writable.
	e.xr.mu.Lock()
	e.xr.infoErr, e.xr.failTags = nil, nil
	n = len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.advance(60 * time.Second)
	u, c := e.nonDirectWrites("priority-udp", n), e.nonDirectWrites("priority-tcp", n)
	if len(u) == 0 || len(c) == 0 {
		t.Fatalf("recovery incomplete: udp %v tcp %v tcp=%q udp=%q", u, c, e.xr.get("priority-tcp"), e.xr.get("priority-udp"))
	}
	if u[0] > c[0] {
		t.Fatalf("TCP left direct (log %d) before UDP (log %d)", c[0], u[0])
	}
	e.wantSnap(t, state.ModeVPN, e.sel("tcp"), e.sel("tcp"), e.sel("udp"))
}

// The normal recovery: both leave direct in one pass, UDP then TCP.
func TestLeaveFailOpen_UDPThenTCPInOnePass(t *testing.T) {
	e := adoptEnv(t, "direct", "direct")
	e.advance(10 * time.Second)
	e.xr.mu.Lock()
	n := len(e.xr.ovs)
	e.xr.mu.Unlock()
	e.vpnUp()
	e.advance(2 * time.Minute)
	u, c := e.nonDirectWrites("priority-udp", n), e.nonDirectWrites("priority-tcp", n)
	if len(u) == 0 || len(c) == 0 {
		t.Fatalf("no recovery: udp %v tcp %v", u, c)
	}
	if u[0] > c[0] {
		t.Fatalf("UDP (log %d) written after TCP (log %d)", u[0], c[0])
	}
	e.xr.mu.Lock()
	ua, ca := e.xr.ovs[u[0]].at, e.xr.ovs[c[0]].at
	e.xr.mu.Unlock()
	if !ua.Equal(ca) {
		t.Fatalf("not one pass: udp at %v, tcp at %v", ua, ca)
	}
}
