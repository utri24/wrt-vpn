package wgtun_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/utri24/wrt-vpn/internal/wgtun"
	"github.com/utri24/wrt-vpn/internal/wgtun/wgfake"
)

// A device that holds the configured name and is not WireGuard.
func foreignDevice() *wgfake.Link {
	return &wgfake.Link{Type: "bridge", Up: true, MTU: 1500, Addrs: []string{"192.0.2.77/24"}}
}

func (e *env) rpFilter(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.k.Root(), "proc/sys/net/ipv4/conf", e.cfg.Interface, "rp_filter"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

func TestForeignDeviceIsNotTouched(t *testing.T) {
	for name, op := range map[string]func(e *env) error{
		"open":   func(e *env) error { _, err := e.tun.Open(ctx, "test", wgtun.Direct); return err },
		"ensure": func(e *env) error { return e.tun.Ensure(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			if err := e.k.AddDevice(e.cfg.Interface, foreignDevice()); err != nil {
				t.Fatal(err)
			}
			if err := op(e); !errors.Is(err, wgtun.ErrForeignDevice) {
				t.Fatalf("error %v", err)
			}
			if got := e.link(); !reflect.DeepEqual(got, &wgfake.Link{Type: "bridge", Up: true, MTU: 1500,
				Addrs: []string{"192.0.2.77/24"}, Peers: map[string]*wgfake.Peer{}}) {
				t.Fatalf("device changed: %+v", got)
			}
			// The guard's input chain and the route would act on the device too.
			if rp := e.rpFilter(t); rp != "" || e.k.Guarded() || len(e.k.Rules4) != 0 || e.k.Routes["7870"] != "" {
				t.Fatalf("rp_filter %q guarded %v rules %v routes %v", rp, e.k.Guarded(), e.k.Rules4, e.k.Routes)
			}
			s := e.check(t)
			if s.Complete() || s.Link != wgtun.Missing || s.Peer != wgtun.Missing {
				t.Fatalf("status %+v", s)
			}
		})
	}
}

// A tunnel that was complete stays reported as incomplete once another device
// takes its name, whatever is left of the route and the rules.
func TestForeignDeviceAfterOpen(t *testing.T) {
	e := newEnv(t)
	e.open(t)
	if err := e.k.AddDevice(e.cfg.Interface, foreignDevice()); err != nil {
		t.Fatal(err)
	}
	if s := e.check(t); s.Complete() || s.Link != wgtun.Missing {
		t.Fatalf("status %+v", s)
	}
}

// The name changes hands while an Open runs: the cleanup leaves it alone.
func TestForeignDeviceInCleanup(t *testing.T) {
	e := newEnv(t)
	tun := wgtun.NewTunnel(e.options(), openerFunc(func(context.Context, int, netip.AddrPort) error {
		if err := e.k.AddDevice(e.cfg.Interface, foreignDevice()); err != nil {
			t.Fatal(err)
		}
		return wgfake.ErrInjected
	}))
	if _, err := tun.Open(ctx, "test", wgtun.Direct); err == nil {
		t.Fatal("no error")
	}
	if !e.link().Up {
		t.Fatal("the cleanup took a foreign device down")
	}
}
