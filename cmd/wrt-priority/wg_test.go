package main

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

const wgCfg = `{"tailnet_peer":"100.64.0.1","paths":[
 {"tag":"wg","gate":"wg","udp_probe_port":19254},{"tag":"proxy-welcome","backoff":true,"udp_probe_port":19200},{"tag":"utri-ssh","gate":"utri-socks:127.0.0.1:1088"}],
 "last_resort":["utri-ssh"],"fail_open":"direct","ctl_rotation":["proxy-welcome","direct"],"targets":["https://meduza.io/"],
 "wg":{"address":"198.51.100.2/32","peer_public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","endpoint_port":51820},
 "utri":{"host":"203.0.113.10","user":"u","port":22,"key":"/k","known_hosts":"/kh"}}`

type noGuard struct{}

func (noGuard) Check(context.Context) (wgtun.Status, error) {
	return wgtun.Status{Guard: wgtun.Missing}, errors.New("no table")
}

// A marked probe without the guard would use the WAN.
func TestStandaloneProbeNeedsGuard(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(wgCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	old := wgReader
	wgReader = func(config.WG) wgtun.Reader { return noGuard{} }
	t.Cleanup(func() { wgReader = old })
	for _, net := range []string{"tcp", "udp"} {
		c, out, errw := client("probe", "wg", "--standalone", "--net", net, "--config", p)
		if c != 1 || out != "" || !strings.Contains(errw, "guard is missing") {
			t.Errorf("%s: exit %d, out %q, err %q", net, c, out, errw)
		}
	}
}

func TestBuildDepsTunnel(t *testing.T) {
	for _, shadow := range []bool{true, false} {
		cfg, err := config.Parse([]byte(wgCfg))
		if err != nil {
			t.Fatal(err)
		}
		cfg.StateDir = t.TempDir()
		deps, _, err := buildDeps(cfg, shadow, clock.Real(), rand.New(rand.NewSource(1)), "abc")
		if err != nil {
			t.Fatal(err)
		}
		if deps.WGR == nil || deps.WGWAN == nil || (deps.WGW == nil) != shadow {
			t.Errorf("shadow=%v: reader %v writer %v", shadow, deps.WGR, deps.WGW)
		}
		if _, writes := deps.WGR.(wgtun.Writer); writes == shadow {
			t.Errorf("shadow=%v: reader can write: %v", shadow, writes)
		}
	}
	plain := testConfig(t)
	plain.StateDir = t.TempDir()
	deps, _, err := buildDeps(plain, false, clock.Real(), rand.New(rand.NewSource(1)), "abc")
	if err != nil || deps.WGR != nil || deps.WGW != nil || deps.WGWAN != nil {
		t.Errorf("tunnel without a wg section: %v", err)
	}
}
