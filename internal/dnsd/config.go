// Package dnsd is the fleet DNS policy daemon: it probes the encrypted DNS
// resolvers, picks the tier (tunnel, direct, rescue), renders the dnsmasq
// servers file and verifies, from dnsmasq's own SIGUSR1 dump, that the
// running process loaded what was written. See
// docs/fleet-dns-adr-20261216.md.
package dnsd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/utri24/wrt-vpn/internal/dnswire"
)

// Resolver is one https-dns-proxy instance.
type Resolver struct {
	Name string `json:"name"`
	Mode string `json:"mode"` // "tunnel" or "direct"
	Port int    `json:"port"`
	URL  string `json:"url"`
}

// Config is /etc/wrt-dns.json.
type Config struct {
	Proxy                     string     `json:"proxy"`
	Resolvers                 []Resolver `json:"resolvers"`
	Rescue                    []string   `json:"rescue"`
	RescueAllowed             bool       `json:"rescue_allowed"`
	ProbeNames                []string   `json:"probe_names"`
	ProbeTimeoutMS            int        `json:"probe_timeout_ms"`
	IntervalS                 int        `json:"interval_s"`
	FailAfterS                int        `json:"fail_after_s"`
	RecoverAfterS             int        `json:"recover_after_s"`
	RescueAfterS              int        `json:"rescue_after_s"`
	DwellS                    int        `json:"dwell_s"`
	ReconcileAfterTransitionS int        `json:"reconcile_after_transition_s"`
	ReconcileIntervalS        int        `json:"reconcile_interval_s"`
	DumpWaitMS                int        `json:"dump_wait_ms"`
	DumpSettleMS              int        `json:"dump_settle_ms"`
	LocalDNSAddr              string     `json:"local_dns_addr"`
	LocalControlName          string     `json:"local_control_name"`
	ServersFile               string     `json:"servers_file"`
	ModeFile                  string     `json:"mode_file"`
	StatusFile                string     `json:"status_file"`
	RestartsFile              string     `json:"restarts_file"`
	PrioritySelectedFile      string     `json:"priority_selected_file"`
	RestartTunnelOnSwitch     bool       `json:"restart_tunnel_on_switch"`
}

// DefaultConfig returns the code defaults. They equal
// tooling/templates/wrt-dns/wrt-dns.json except restart_tunnel_on_switch,
// which the fleet templates turn on and the code leaves off.
func DefaultConfig() Config {
	return Config{
		Proxy: "http://127.0.0.1:1081",
		Resolvers: []Resolver{
			{Name: "tunnel_google", Mode: "tunnel", Port: 5053, URL: "https://8.8.8.8/dns-query"},
			{Name: "direct_google", Mode: "direct", Port: 5055, URL: "https://8.8.8.8/dns-query"},
			{Name: "direct_cloudflare", Mode: "direct", Port: 5056, URL: "https://1.1.1.1/dns-query"},
		},
		Rescue:                    []string{"77.88.8.8", "77.88.8.1"},
		RescueAllowed:             true,
		ProbeNames:                []string{".", "example.com"},
		ProbeTimeoutMS:            2000,
		IntervalS:                 5,
		FailAfterS:                10,
		RecoverAfterS:             10,
		RescueAfterS:              30,
		DwellS:                    60,
		ReconcileAfterTransitionS: 2,
		ReconcileIntervalS:        60,
		DumpWaitMS:                1000,
		DumpSettleMS:              500,
		LocalDNSAddr:              "127.0.0.1:53",
		LocalControlName:          "localhost",
		ServersFile:               "/tmp/encrypted-dns.servers",
		ModeFile:                  "/tmp/encrypted-dns.mode",
		StatusFile:                "/tmp/wrt-dns/status.json",
		RestartsFile:              "/tmp/wrt-dns/restarts",
		PrioritySelectedFile:      "/tmp/wrt-priority/tcp.selected",
	}
}

// ParseConfig decodes JSON over the defaults; unknown keys are an error.
func ParseConfig(data []byte) (Config, error) {
	c := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("wrt-dns config: %w", err)
	}
	if dec.More() {
		return Config{}, errors.New("wrt-dns config: trailing data")
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// LoadConfig reads and validates path.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseConfig(data)
}

var nameRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

func ipv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// Validate checks the invariants the daemon and the init script rely on.
func (c Config) Validate() error {
	var tun, dir int
	names := map[string]bool{}
	ports := map[int]bool{}
	for _, r := range c.Resolvers {
		switch r.Mode {
		case "tunnel":
			tun++
		case "direct":
			dir++
		default:
			return fmt.Errorf("wrt-dns config: resolver %q: mode must be tunnel or direct", r.Name)
		}
		if !nameRe.MatchString(r.Name) || r.Name == "policy" || names[r.Name] {
			return fmt.Errorf("wrt-dns config: resolver name %q invalid, reserved or duplicate (use [a-z0-9_]+, not policy)", r.Name)
		}
		names[r.Name] = true
		if r.Port < 1024 || r.Port > 65535 || ports[r.Port] {
			return fmt.Errorf("wrt-dns config: resolver %q: port %d out of range or duplicate", r.Name, r.Port)
		}
		ports[r.Port] = true
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme != "https" || !ipv4(u.Hostname()) {
			return fmt.Errorf("wrt-dns config: resolver %q: url must be https://<IPv4 literal>/...", r.Name)
		}
	}
	if tun == 0 || dir == 0 {
		return errors.New("wrt-dns config: need at least one tunnel and one direct resolver")
	}
	if tun > 0 && c.Proxy == "" {
		return errors.New("wrt-dns config: proxy required for tunnel resolvers")
	}
	if err := c.validateRescue(); err != nil {
		return err
	}
	if len(c.ProbeNames) == 0 {
		return errors.New("wrt-dns config: probe_names empty")
	}
	for _, n := range append(append([]string(nil), c.ProbeNames...), c.LocalControlName) {
		if _, err := dnswire.BuildQuery(0, n, dnswire.TypeA, dnswire.ClassINET); err != nil {
			return fmt.Errorf("wrt-dns config: name %q: %w", n, err)
		}
	}
	host, port, err := net.SplitHostPort(c.LocalDNSAddr)
	ip, perr := netip.ParseAddr(host)
	if err != nil || perr != nil || !ip.IsLoopback() {
		return fmt.Errorf("wrt-dns config: local_dns_addr %q must be <loopback IP literal>:<port> (the control query goes to local dnsmasq)", c.LocalDNSAddr)
	}
	if pn, err := strconv.Atoi(port); err != nil || pn < 1 || pn > 65535 {
		return fmt.Errorf("wrt-dns config: local_dns_addr %q: bad port", c.LocalDNSAddr)
	} else if ports[pn] {
		return fmt.Errorf("wrt-dns config: local_dns_addr %q: port %d is a DoH listener (the control query must reach dnsmasq, not a proxy)", c.LocalDNSAddr, pn)
	}
	for k, v := range map[string]int{
		"probe_timeout_ms": c.ProbeTimeoutMS, "interval_s": c.IntervalS, "fail_after_s": c.FailAfterS,
		"recover_after_s": c.RecoverAfterS, "rescue_after_s": c.RescueAfterS, "dwell_s": c.DwellS,
		"reconcile_after_transition_s": c.ReconcileAfterTransitionS, "reconcile_interval_s": c.ReconcileIntervalS,
		"dump_wait_ms": c.DumpWaitMS, "dump_settle_ms": c.DumpSettleMS,
	} {
		if v <= 0 {
			return fmt.Errorf("wrt-dns config: %s must be > 0", k)
		}
	}
	for k, v := range map[string]string{
		"local_dns_addr": c.LocalDNSAddr, "local_control_name": c.LocalControlName, "servers_file": c.ServersFile,
		"mode_file": c.ModeFile, "status_file": c.StatusFile, "restarts_file": c.RestartsFile, "priority_selected_file": c.PrioritySelectedFile,
	} {
		if v == "" {
			return fmt.Errorf("wrt-dns config: %s empty", k)
		}
	}
	return nil
}

// validateRescue enforces what the mechanism needs (owner decision
// 2026-12-17: a rescue resolver may be any address, as the last resort to
// reach the control servers). An entry is an IPv4 literal that is not loopback,
// unspecified, multicast or broadcast: the loaded set must stay disjoint from
// the encrypted tiers' loopback listeners so that it identifies the tier (ADR
// section 4), and those addresses cannot be upstreams anyway.
func (c Config) validateRescue() error {
	if !c.RescueAllowed && len(c.Rescue) > 0 {
		return errors.New("wrt-dns config: rescue_allowed=false needs an empty rescue list")
	}
	if c.RescueAllowed && len(c.Rescue) == 0 {
		return errors.New("wrt-dns config: rescue_allowed needs rescue addresses")
	}
	seen := map[string]bool{}
	for _, ip := range c.Rescue {
		if seen[ip] {
			return fmt.Errorf("wrt-dns config: rescue %q is listed twice (a dump shows an upstream once)", ip)
		}
		seen[ip] = true
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			return fmt.Errorf("wrt-dns config: rescue %q is not an IPv4 literal", ip)
		}
		if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fmt.Errorf("wrt-dns config: rescue %q is loopback, unspecified, multicast or broadcast", ip)
		}
	}
	return nil
}

func sec(n int) time.Duration { return time.Duration(n) * time.Second }
func ms(n int) time.Duration  { return time.Duration(n) * time.Millisecond }

// ResolversOf returns the resolvers with the given mode.
func (c Config) ResolversOf(mode string) []Resolver {
	var out []Resolver
	for _, r := range c.Resolvers {
		if r.Mode == mode {
			out = append(out, r)
		}
	}
	return out
}
