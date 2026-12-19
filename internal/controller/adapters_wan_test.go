package controller

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

type fakeWAN struct {
	ip       netip.Addr
	ok       bool
	ensured  int
	ensureOK error
}

func (f *fakeWAN) EnsureAsync() { f.ensured++ }
func (f *fakeWAN) IP() (netip.Addr, time.Time, bool) {
	return f.ip, time.Time{}, f.ok
}

func TestProbeAdapterWANIP(t *testing.T) {
	ctx := context.Background()
	static := netip.MustParseAddr("192.0.2.1")
	if got := (ProbeAdapter{WANIP: static}).wanIP(ctx); got != static {
		t.Fatalf("fallback %v", got)
	}
	f := &fakeWAN{ip: netip.MustParseAddr("203.0.113.9"), ok: true}
	a := ProbeAdapter{WAN: f, WANIP: static}
	if got := a.wanIP(ctx); got != f.ip || f.ensured != 1 {
		t.Fatalf("read-through %v %d", got, f.ensured)
	}
	f.ip = netip.MustParseAddr("203.0.113.10") // change is picked up on the next probe
	if got := a.wanIP(ctx); got != f.ip {
		t.Fatalf("not read through: %v", got)
	}
	f.ok, f.ensureOK = false, errors.New("x")
	if got := a.wanIP(ctx); got.IsValid() {
		t.Fatalf("unknown must be zero, got %v", got)
	}
}
