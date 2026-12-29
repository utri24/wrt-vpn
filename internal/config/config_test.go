package config

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const base = `{
  "tailnet_peer": "100.64.0.1",
  "paths": [
    {"tag": "ts-nano", "gate": "tailscale", "udp_probe_port": 19201},
    {"tag": "proxy-welcome", "backoff": true, "udp_probe_port": 19200},
    {"tag": "utri-ssh", "gate": "utri-socks:127.0.0.1:1088"}
  ],
  "last_resort": ["utri-ssh"],
  "fail_open": "direct",
  "ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"],
  "targets": ["https://meduza.io/"],
  "utri": {"host": "h", "user": "u", "port": 22, "key": "k", "known_hosts": "kh"}
}`

func mustParse(t *testing.T, s string) *Config {
	t.Helper()
	c, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

func TestDefaults(t *testing.T) {
	c := mustParse(t, base)
	checks := map[string]bool{
		"xray_api":     c.XrayAPI == "127.0.0.1:19090",
		"state_dir":    c.StateDir == "/tmp/wrt-priority",
		"socket":       c.Socket == "/var/run/wrt-priority.sock",
		"max_parallel": c.MaxParallel == 6 && c.ReserveTCP == 3 && c.ReserveUDP == 2 && c.ReserveCtl == 1,
		"max_age":      c.MaxAge.D() == 120*time.Second,
		"fail_streak":  c.FailStreak == 2,
		"flaky":        c.FlakyRatio == 60 && c.FlakyMinSamples == 5 && c.FlakyMaxAge.D() == 15*time.Minute,
		"failback":     c.FailbackBurst == 3 && c.FailbackSpacing.D() == 15*time.Second,
		"utri":         c.Utri.SocksAddr == "127.0.0.1:1088" && c.Utri.ReadyTimeout.D() == 10*time.Second && c.Utri.StopAfter.D() == 600*time.Second && c.Utri.DrainMax.D() == 120*time.Second,
		"control":      c.ControlDest == "https://www.gstatic.com/generate_204",
		"heartbeat":    c.HeartbeatDeadline.D() == 180*time.Second,
		"ring":         c.RingSize == 512,
		"balancers":    c.TCPBalancer == "priority-tcp" && c.UDPBalancer == "priority-udp" && c.CtlBalancer == "priority-ctl",
		"probe":        c.ProbeInbound.Addr == "127.0.0.1:19150" && c.ProbeInbound.UserPrefix == "probe-",
		"intervals":    c.Intervals.Active.D() == time.Minute && c.Intervals.Fast.D() == 15*time.Second && c.Intervals.BackoffMax.D() == time.Hour && c.Intervals.JitterPct == 10 && c.Intervals.ProbeBudget == 12,
	}
	for k, ok := range checks {
		if !ok {
			t.Errorf("default %s wrong", k)
		}
	}
}

func TestDurationsParsed(t *testing.T) {
	s := strings.Replace(base, `"targets"`, `"max_age": 30, "intervals": {"active": 5, "utri_stop_after": 42}, "targets"`, 1)
	c := mustParse(t, s)
	if c.MaxAge.D() != 30*time.Second || c.Intervals.Active.D() != 5*time.Second {
		t.Fatalf("got %v %v", c.MaxAge, c.Intervals.Active)
	}
	if c.Utri.StopAfter.D() != 42*time.Second {
		t.Fatalf("utri stop_after alias: %v", c.Utri.StopAfter)
	}
	for _, bad := range []string{`"30"`, `1.5`, `true`} {
		_, err := Parse([]byte(strings.Replace(base, `"targets"`, `"max_age": `+bad+`, "targets"`, 1)))
		if err == nil {
			t.Errorf("max_age %s accepted", bad)
		}
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	for _, s := range []string{
		strings.Replace(base, `"targets"`, `"bogus": 1, "targets"`, 1),
		strings.Replace(base, `"host": "h"`, `"host": "h", "nope": 1`, 1),
	} {
		_, err := Parse([]byte(s))
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("want unknown field error, got %v", err)
		}
	}
	if _, err := Parse([]byte(base + "{}")); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestValidation(t *testing.T) {
	cases := []struct {
		name string
		json string
		want string
	}{
		{"duplicate tag", strings.Replace(base, `"proxy-welcome", "backoff": true, "udp_probe_port": 19200`, `"ts-nano", "udp_probe_port": 19200`, 1), "paths[1].tag"},
		{"no paths", `{"tailnet_peer":"100.64.0.1","paths":[],"fail_open":"direct","ctl_rotation":["direct"],"targets":["https://meduza.io/"]}`, "paths"},
		{"bad gate", strings.Replace(base, `"gate": "tailscale"`, `"gate": "wireguard"`, 1), "paths[0].gate"},
		{"bad utri gate", strings.Replace(base, `utri-socks:127.0.0.1:1088`, `utri-socks:nohostport`, 1), "paths[2].gate"},
		{"utri gate mismatch", strings.Replace(base, `utri-socks:127.0.0.1:1088`, `utri-socks:127.0.0.1:1099`, 1), "utri.socks_addr"},
		{"utri udp port", strings.Replace(base, `"gate": "utri-socks:127.0.0.1:1088"`, `"gate": "utri-socks:127.0.0.1:1088", "udp_probe_port": 19300`, 1), "paths[2].udp_probe_port"},
		{"missing udp port", strings.Replace(base, `, "backoff": true, "udp_probe_port": 19200`, ``, 1), "paths[1].udp_probe_port"},
		{"dup udp port", strings.Replace(base, `19200`, `19201`, 1), "paths[1].udp_probe_port"},
		{"udp port is probe port", strings.Replace(base, `19200`, `19150`, 1), "paths[1].udp_probe_port"},
		{"last_resort unknown", strings.Replace(base, `"last_resort": ["utri-ssh"]`, `"last_resort": ["nope"]`, 1), "last_resort[0]"},
		{"fail_open empty", strings.Replace(base, `"fail_open": "direct",`, ``, 1), "fail_open"},
		{"fail_open in paths", strings.Replace(base, `"fail_open": "direct"`, `"fail_open": "utri-ssh"`, 1), "fail_open"},
		{"ctl_rotation unknown", strings.Replace(base, `"proxy-welcome", "utri-ssh", "direct"`, `"proxy-welcome", "zzz", "direct"`, 1), "ctl_rotation[1]"},
		{"ctl_rotation tailnet", strings.Replace(base, `"proxy-welcome", "utri-ssh", "direct"`, `"ts-nano", "direct"`, 1), "ctl_rotation[0]"},
		{"ctl_rotation empty", strings.Replace(base, `"ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"]`, `"ctl_rotation": []`, 1), "ctl_rotation"},
		{"tailnet_peer missing", strings.Replace(base, `"tailnet_peer": "100.64.0.1",`, ``, 1), "tailnet_peer"},
		{"targets empty", strings.Replace(base, `"targets": ["https://meduza.io/"]`, `"targets": []`, 1), "targets"},
		{"target http", strings.Replace(base, `https://meduza.io/`, `http://meduza.io/`, 1), "targets[0]"},
		{"control dest", strings.Replace(base, `"targets"`, `"control_destination": "ftp://x", "targets"`, 1), "control_destination"},
		{"interval negative", strings.Replace(base, `"targets"`, `"intervals": {"fast": -1}, "targets"`, 1), "intervals.fast"},
		{"jitter high", strings.Replace(base, `"targets"`, `"intervals": {"jitter_pct": 51}, "targets"`, 1), "intervals.jitter_pct"},
		{"jitter negative", strings.Replace(base, `"targets"`, `"intervals": {"jitter_pct": -1}, "targets"`, 1), "intervals.jitter_pct"},
		{"backoff order", strings.Replace(base, `"targets"`, `"intervals": {"backoff_min": 900, "backoff_max": 800}, "targets"`, 1), "intervals.backoff_min"},
		{"probe addr not loopback", strings.Replace(base, `"targets"`, `"probe_inbound": {"addr": "0.0.0.0:19150"}, "targets"`, 1), "probe_inbound.addr"},
		{"utri host missing", strings.Replace(base, `"host": "h", `, ``, 1), "utri.host"},
		{"flaky ratio", strings.Replace(base, `"targets"`, `"flaky_ratio": 101, "targets"`, 1), "flaky_ratio"},
		{"max_parallel negative", strings.Replace(base, `"targets"`, `"max_parallel": -1, "targets"`, 1), "max_parallel"},
		{"reserve sum", strings.Replace(base, `"targets"`, `"max_parallel": 4, "targets"`, 1), "reserve_tcp+reserve_udp+reserve_ctl"},
		{"reserve negative", strings.Replace(base, `"targets"`, `"reserve_udp": -1, "targets"`, 1), "reserve_tcp"},
		{"balancer names", strings.Replace(base, `"targets"`, `"ctl_balancer": "priority-tcp", "targets"`, 1), "balancer"},
		{"stop_after conflict", strings.Replace(strings.Replace(base, `"targets"`, `"intervals": {"utri_stop_after": 5}, "targets"`, 1), `"host": "h"`, `"stop_after": 9, "host": "h"`, 1), "utri_stop_after"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestChains(t *testing.T) {
	c := mustParse(t, base)
	if got, want := c.TCPChain(), []string{"ts-nano", "proxy-welcome", "utri-ssh"}; !reflect.DeepEqual(got, want) {
		t.Errorf("TCPChain %v", got)
	}
	if got, want := c.UDPChain(), []string{"ts-nano", "proxy-welcome"}; !reflect.DeepEqual(got, want) {
		t.Errorf("UDPChain %v", got)
	}
	if !c.IsTailnet("ts-nano") || c.IsTailnet("proxy-welcome") || c.IsTailnet("utri-ssh") || c.IsTailnet("zzz") {
		t.Error("IsTailnet")
	}
	if p, ok := c.UDPPort("proxy-welcome"); !ok || p != 19200 {
		t.Errorf("UDPPort %d %v", p, ok)
	}
	if _, ok := c.UDPPort("utri-ssh"); ok {
		t.Error("utri has no UDP port")
	}
	if _, ok := c.UDPPort("zzz"); ok {
		t.Error("unknown tag")
	}
}

func TestGolden(t *testing.T) {
	for name, udp := range map[string]map[string]int{
		"lab1.json": {"proxy-welcome": 19200, "ts-nano": 19201},
		"lab2.json": {"proxy-welcome": 19201, "ts-nano": 19202},
	} {
		c, err := Load(filepath.Join("testdata", name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, want := c.TCPChain(), []string{"ts-nano", "proxy-welcome", "utri-ssh"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s chain %v", name, got)
		}
		for tag, port := range udp {
			if p, ok := c.UDPPort(tag); !ok || p != port {
				t.Errorf("%s %s udp port %d", name, tag, p)
			}
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); !os.IsNotExist(err) {
		t.Fatalf("got %v", err)
	}
}

func TestTargetsBothForms(t *testing.T) {
	s := strings.Replace(base, `"targets": ["https://meduza.io/"]`, `"targets": ["https://meduza.io/", {"url": "https://novayagazeta.eu/a.png", "max_end": 276000, "trace_host": "www.cloudflare.com"}, {"url": "https://x.example/"}]`, 1)
	c := mustParse(t, s)
	want := []Target{
		{URL: "https://meduza.io/", MaxEnd: 400000},
		{URL: "https://novayagazeta.eu/a.png", MaxEnd: 276000, TraceHost: "www.cloudflare.com"},
		{URL: "https://x.example/", MaxEnd: 400000},
	}
	if !reflect.DeepEqual(c.Targets, want) {
		t.Fatalf("%+v", c.Targets)
	}
}

func TestTargetMaxEndValidation(t *testing.T) {
	for _, tc := range []struct{ name, tgt, want string }{
		{"too small", `{"url": "https://a.example/", "max_end": 98303}`, "targets[0].max_end"},
		{"zero", `{"url": "https://a.example/", "max_end": 0}`, "targets[0].max_end"},
		{"unknown key", `{"url": "https://a.example/", "bogus": 1}`, "target must be"},
		{"object http", `{"url": "http://a.example/"}`, "targets[0]"},
	} {
		_, err := Parse([]byte(strings.Replace(base, `"https://meduza.io/"`, tc.tgt, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
	}
	mustParse(t, strings.Replace(base, `"https://meduza.io/"`, `{"url": "https://a.example/", "max_end": 98304}`, 1))
}

// local_dns is optional, defaults to false and is allowed on any path.
func TestLocalDNS(t *testing.T) {
	c := mustParse(t, base)
	for _, p := range c.Paths {
		if p.LocalDNS || c.LocalDNS(p.Tag) {
			t.Fatalf("%s: local_dns must default to false", p.Tag)
		}
	}
	for _, tag := range []string{"ts-nano", "proxy-welcome", "utri-ssh"} {
		old := `"tag": "` + tag + `"`
		if !strings.Contains(base, old) {
			t.Fatalf("base has no %s", tag)
		}
		d := mustParse(t, strings.Replace(base, old, old+`, "local_dns": true`, 1))
		if !d.LocalDNS(tag) || d.LocalDNS("nope") {
			t.Fatalf("%s: local_dns not read", tag)
		}
	}
}

func TestCtlRotationDefaultsToVPNPathsOnly(t *testing.T) {
	c := mustParse(t, strings.Replace(base, `  "ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"],`+"\n", "", 1))
	if got := strings.Join(c.CtlRotation, ","); got != "proxy-welcome,utri-ssh" {
		t.Fatalf("default ctl_rotation %q", got)
	}
	if c.Intervals.ReconnectMinGap.D() != 30*time.Second {
		t.Fatalf("reconnect_min_gap default %v", c.Intervals.ReconnectMinGap.D())
	}
	if c.Intervals.CtlRestartAfter.D() != 30*time.Second {
		t.Fatalf("ctl_restart_after %v", c.Intervals.CtlRestartAfter.D())
	}
	// direct stays accepted when configured.
	if d := mustParse(t, base); d.CtlRotation[2] != "direct" {
		t.Fatalf("%v", d.CtlRotation)
	}
}

// wan_restart (default true) lets a mwan3 router hand WAN-triggered xray-ts
// restarts to its /etc/mwan3.user hook.
func TestWANRestart(t *testing.T) {
	if !mustParse(t, base).WANRestartEnabled() {
		t.Fatal("old config without wan_restart must keep WAN restarts on")
	}
	on := mustParse(t, strings.Replace(base, `"targets"`, `"wan_restart": true, "targets"`, 1))
	if !on.WANRestartEnabled() {
		t.Fatal("wan_restart=true parsed as off")
	}
	off := mustParse(t, strings.Replace(base, `"targets"`, `"wan_restart": false, "targets"`, 1))
	if off.WANRestartEnabled() {
		t.Fatal("wan_restart=false parsed as on")
	}
	if _, err := Parse([]byte(strings.Replace(base, `"targets"`, `"wan_restart": "no", "targets"`, 1))); err == nil {
		t.Fatal("non-bool wan_restart accepted")
	}
}

// The golden wrt-priority.json rendered by tooling/bundle must stay loadable by the
// controller (the bundle builder and the controller share this contract).
func TestBundleGoldenLoads(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "tooling", "bundle", "testdata", "golden", "files", "etc", "wrt-priority.json"))
	if err != nil {
		t.Fatalf("golden bundle config does not load: %v", err)
	}
	if len(c.Paths) != 4 || c.Paths[0].Tag != "ts-exit" {
		t.Fatalf("unexpected paths: %+v", c.Paths)
	}
}

func TestBundleWGGoldenLoads(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "tooling", "bundle", "testdata", "golden-wg", "files", "etc", "wrt-priority.json"))
	if err != nil {
		t.Fatalf("golden wg bundle config does not load: %v", err)
	}
	if c.WG == nil || c.Paths[0].Gate != GateWG || c.TCPChain()[0] != "wg" {
		t.Fatalf("unexpected wg config: %+v %+v", c.WG, c.Paths)
	}
}

const wgKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func wgConfig(path, section string) string {
	s := base
	if path != "" {
		s = strings.Replace(s, `"paths": [`, `"paths": [`+path+`,`, 1)
	}
	if section != "" {
		s = strings.Replace(s, `"targets"`, `"wg": `+section+`, "targets"`, 1)
	}
	return s
}

const (
	wgPath    = `{"tag": "wg", "gate": "wg", "local_dns": true, "udp_probe_port": 19254}`
	wgSection = `{"address": "198.51.100.2/32", "peer_public_key": "` + wgKey + `", "endpoint_port": 51820}`
)

func TestWGDefaults(t *testing.T) {
	c := mustParse(t, wgConfig(wgPath, wgSection))
	want := WG{Interface: "wgvpn", Address: "198.51.100.2/32", PeerPublicKey: wgKey,
		PrivateKeyFile: "/etc/wrt-wg/key", EndpointFile: "/etc/wrt-endpoint/address",
		EndpointPort: 51820, MTU: 1420, Table: 7870, Pref: 900}
	if c.WG == nil || *c.WG != want {
		t.Fatalf("wg %+v", c.WG)
	}
	if got := c.TCPChain()[0]; got != "wg" {
		t.Fatalf("first path %q", got)
	}
	if mustParse(t, base).WG != nil {
		t.Fatal("wg section appeared in a config without one")
	}
}

func TestWGValidation(t *testing.T) {
	with := func(old, new string) string {
		if !strings.Contains(wgSection, old) {
			t.Fatalf("bad case %q", old)
		}
		return wgConfig(wgPath, strings.Replace(wgSection, old, new, 1))
	}
	add := func(kv string) string { return with(`{`, `{`+kv+`, `) }
	for _, ok := range []string{
		add(`"mtu": 1280`), add(`"pref": 32764`), add(`"pref": 1`), add(`"table": 1000`),
		add(`"interface": "wg_hub-0"`), add(`"interface": "abcdefghij12345"`),
		add(`"carrier_port": 0`), add(`"carrier_port": 1024`), add(`"carrier_port": 19999`),
	} {
		mustParse(t, ok)
	}
	type bad struct{ name, cfg, field string }
	cases := []bad{
		{"gate without section", wgConfig(wgPath, ""), "wg:"},
		{"section without gate", wgConfig("", wgSection), "wg:"},
		{"two wg paths", wgConfig(wgPath+`,{"tag":"wg2","gate":"wg","udp_probe_port":19255}`, wgSection), ".gate"},
		{"no udp port", wgConfig(`{"tag": "wg", "gate": "wg"}`, wgSection), "udp_probe_port"},
		{"in ctl_rotation", strings.Replace(wgConfig(wgPath, wgSection), `"ctl_rotation": [`, `"ctl_rotation": ["wg",`, 1), "ctl_rotation[0]"},
		{"no address", with(`"address": "198.51.100.2/32", `, ""), "wg.address"},
		{"address without prefix", with("/32", ""), "wg.address"},
		{"ipv6 address", with("198.51.100.2/32", "2001:db8::2/128"), "wg.address"},
		{"no key", with(wgKey, ""), "peer_public_key"},
		{"short key", with(wgKey, "AAECAwQF"), "peer_public_key"},
		{"not base64", with(wgKey, "!!!"), "peer_public_key"},
		{"no port", with(`, "endpoint_port": 51820`, ""), "endpoint_port"},
		{"port range", with("51820", "65536"), "endpoint_port"},
		{"mtu low", add(`"mtu": 1279`), "wg.mtu"},
		{"mtu high", add(`"mtu": 1421`), "wg.mtu"},
		{"pref high", add(`"pref": 32765`), "wg.pref"},
		{"pref negative", add(`"pref": -1`), "wg.pref"},
		{"unknown key", add(`"bogus": 1`), "bogus"},
		{"carrier low", add(`"carrier_port": 1023`), "wg.carrier_port"},
		{"carrier in the source ports", add(`"carrier_port": 20000`), "wg.carrier_port"},
		{"carrier negative", add(`"carrier_port": -1`), "wg.carrier_port"},
	}
	// UDP probe ports of the config (the inbounds: the test below).
	for _, v := range []string{"19200", "19254"} {
		cases = append(cases, bad{"carrier on " + v, add(`"carrier_port": ` + v), "wg.carrier_port"})
	}
	for _, v := range []string{"-1", "52", "100", "253", "254", "255"} {
		cases = append(cases, bad{"table " + v, add(`"table": ` + v), "wg.table"})
	}
	for _, v := range []string{"wan", "lan", "tailscale0", "a b", "a/b", "-x", "..", "abcdefghij123456"} {
		cases = append(cases, bad{"interface " + v, add(`"interface": "` + v + `"`), "wg.interface"})
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c.cfg)); err == nil || !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.field)
		}
	}
}

func TestWGCarrierPortCollidesWithInbounds(t *testing.T) {
	c := mustParse(t, wgConfig(wgPath, wgSection))
	for _, addr := range []string{c.ProbeInbound.Addr, c.XrayAPI, c.Utri.SocksAddr} {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		c.WG.CarrierPort, _ = strconv.Atoi(p)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "wg.carrier_port") {
			t.Errorf("port %s: %v", p, err)
		}
	}
}

// UDP needs a path no kernel check can reject.
func TestWGNeedsAnotherUDPPath(t *testing.T) {
	c, err := Parse([]byte(wgConfig(wgPath, wgSection)))
	if err != nil {
		t.Fatal(err)
	}
	c.Paths = []Path{c.Paths[0], {Tag: "ts-exit", UDPProbePort: 19252}, {Tag: "vision", UDPProbePort: 19250}}
	c.LastResort, c.CtlRotation = nil, []string{"vision"}
	if err := c.Validate(); err != nil {
		t.Fatalf("with vision: %v", err)
	}
	c.Paths, c.CtlRotation = c.Paths[:2], []string{c.FailOpen}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "udp_probe_port besides ts-exit") {
		t.Fatalf("only wg and ts-exit: %v", err)
	}
}

func TestSpeedSection(t *testing.T) {
	base := `"fail_open":"direct","ctl_rotation":["a"],"paths":[{"tag":"a","udp_probe_port":19200}],"targets":["https://example.com/"]`
	c, err := Parse([]byte(`{` + base + `}`))
	if err != nil || c.Speed != nil {
		t.Fatalf("no section: %v %+v", err, c.Speed)
	}
	c, err = Parse([]byte(`{` + base + `,"speed":{"url":"https://example.com/f"}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Speed{URL: "https://example.com/f", Bytes: 4 << 20, Interval: Duration(30 * time.Minute), SlowMbit: 5, Ratio: 2,
		Confirm: 3, Hold: Duration(time.Hour), DailyMB: 300, WANInterface: "wan"}
	if *c.Speed != want {
		t.Fatalf("defaults %+v", *c.Speed)
	}
	// 13 MB hold three downloads of 4 MB plus 5 %, 12 MB do not.
	for body, ok := range map[string]bool{
		`"daily_mb":13`: true, `"daily_mb":12`: false, `"ratio":1.5`: true, `"ratio":3`: true, `"ratio":1`: false,
		`"ratio":0.5`: false, `"bytes":1000`: false, `"bytes":100000000`: false, `"interval":60`: false,
		`"hold":90000`: false, `"slow_mbit":-1`: false, `"confirm":-1`: false, `"wan_interface":"a b"`: false,
		`"wan_interface":"wwan"`: true, `"other":1`: false,
	} {
		_, err := Parse([]byte(`{` + base + `,"speed":{"url":"https://example.com/f",` + body + `}}`))
		if (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
	for _, u := range []string{``, `http://example.com/f`, `https://`, `https://u:p@example.com/f`} {
		if _, err := Parse([]byte(`{` + base + `,"speed":{"url":"` + u + `"}}`)); err == nil {
			t.Errorf("url %q accepted", u)
		}
	}
}
