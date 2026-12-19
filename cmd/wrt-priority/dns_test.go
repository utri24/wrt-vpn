package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/utri24/wrt-vpn/internal/dnsd"
)

func writeDNSConfig(t *testing.T) (string, dnsd.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := dnsd.DefaultConfig()
	cfg.ServersFile = filepath.Join(dir, "servers")
	cfg.ModeFile = filepath.Join(dir, "mode")
	cfg.StatusFile = filepath.Join(dir, "run", "status.json")
	b, _ := json.Marshal(cfg)
	p := filepath.Join(dir, "wrt-dns.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p, cfg
}

func TestDNSDispatch(t *testing.T) {
	p, cfg := writeDNSConfig(t)
	if run([]string{"dns"}) != 2 || run([]string{"dns", "bogus"}) != 2 || run([]string{"dns", "run", "--bogus"}) != 2 {
		t.Error("usage errors must exit 2")
	}
	if run([]string{"dns", "check-config", "--config", p}) != 0 {
		t.Error("check-config on a valid file")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"bogus":1}`), 0o644)
	if run([]string{"dns", "check-config", "--config", bad}) != 1 {
		t.Error("unknown key must fail")
	}
	if run([]string{"dns", "prepare", "--config", p}) != 0 {
		t.Fatal("prepare")
	}
	s, _ := os.ReadFile(cfg.ServersFile)
	m, _ := os.ReadFile(cfg.ModeFile)
	if string(s) != "server=127.0.0.1#5055\nserver=127.0.0.1#5056\n" || string(m) != "direct unverified\n" {
		t.Errorf("prepare wrote %q %q", s, m)
	}
}

func TestDNSStatus(t *testing.T) {
	_, cfg := writeDNSConfig(t)
	var out bytes.Buffer
	if dnsStatus(cfg, false, &out) != exitNoDaemon {
		t.Error("no files must report no daemon")
	}
	os.WriteFile(cfg.ModeFile, []byte("tunnel\n"), 0o644)
	os.MkdirAll(filepath.Dir(cfg.StatusFile), 0o755)
	os.WriteFile(cfg.StatusFile, []byte("{\"tier\":\"tunnel\"}\n"), 0o644)
	if dnsStatus(cfg, false, &out) != 0 || !strings.Contains(out.String(), "mode: tunnel") || !strings.Contains(out.String(), `"tier"`) {
		t.Errorf("status %q", out.String())
	}
	out.Reset()
	if dnsStatus(cfg, true, &out) != 0 || out.String() != "{\"tier\":\"tunnel\"}\n" {
		t.Errorf("json %q", out.String())
	}
}

func TestDNSResolvers(t *testing.T) {
	_, cfg := writeDNSConfig(t)
	var out bytes.Buffer
	if dnsResolvers(cfg, &out) != 0 {
		t.Fatal("exit")
	}
	want := "tunnel_google\ttunnel\t5053\thttps://8.8.8.8/dns-query\thttp://127.0.0.1:1081\n" +
		"direct_google\tdirect\t5055\thttps://8.8.8.8/dns-query\t-\n" +
		"direct_cloudflare\tdirect\t5056\thttps://1.1.1.1/dns-query\t-\n"
	if out.String() != want {
		t.Errorf("got %q", out.String())
	}
	p, _ := writeDNSConfig(t)
	if run([]string{"dns", "resolvers", "--config", p}) != 0 {
		t.Error("subcommand exit")
	}
}
