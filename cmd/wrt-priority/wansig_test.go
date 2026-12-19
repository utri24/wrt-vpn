package main

import (
	"net"
	"strings"
	"testing"
)

const procRouteA = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
	"wan\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
	"lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"

func TestWANFingerprint(t *testing.T) {
	a := []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.2"), Mask: net.CIDRMask(24, 32)}}
	base := wanFingerprint(a, procRouteA)
	if !strings.Contains(base, "route=wan/0101A8C0") {
		t.Fatalf("default route not parsed: %s", base)
	}
	if wanFingerprint(a, procRouteA) != base {
		t.Fatal("not stable")
	}
	b := []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.3"), Mask: net.CIDRMask(24, 32)}}
	if wanFingerprint(b, procRouteA) == base {
		t.Fatal("address change not seen")
	}
	if wanFingerprint(a, strings.Replace(procRouteA, "0101A8C0", "0201A8C0", 1)) == base {
		t.Fatal("gateway change not seen")
	}
	if wanFingerprint(a, strings.Replace(procRouteA, "lan\t0001A8C0", "lan\t0002A8C0", 1)) != base {
		t.Fatal("non-default route changed the fingerprint")
	}
}
