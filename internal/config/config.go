// Package config loads and validates the wrt-priority v2 controller
// configuration (/etc/wrt-priority.json, ADR §9).
//
// Durations are integer seconds in JSON and time.Duration-based in Go.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that is encoded in JSON as integer seconds.
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalJSON accepts a non-negative integer number of seconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("duration must be integer seconds, got %s", b)
	}
	*d = Duration(time.Duration(n) * time.Second)
	return nil
}

// MarshalJSON encodes the duration as integer seconds.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(int64(time.Duration(d) / time.Second))
}

// Target limits.
const (
	// DefaultTargetMaxEnd is the max_end of a legacy string target.
	DefaultTargetMaxEnd = 400000
	// MinTargetMaxEnd must fit the largest probe range (96 KiB).
	MinTargetMaxEnd = 96 << 10
)

// Target is one probe target: an https URL plus the exclusive bound for the
// last requested byte (the asset size). It is decoded from either a string
// URL (legacy, MaxEnd = DefaultTargetMaxEnd) or an object
// {"url", "max_end", "trace_host"}.
type Target struct {
	URL       string `json:"url"`
	MaxEnd    int    `json:"max_end"`
	TraceHost string `json:"trace_host"`
}

// UnmarshalJSON accepts a string URL or an object.
func (t *Target) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = Target{URL: s, MaxEnd: DefaultTargetMaxEnd}
		return nil
	}
	type plain Target
	p := plain{MaxEnd: DefaultTargetMaxEnd}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("target must be a URL string or an object: %w", err)
	}
	*t = Target(p)
	return nil
}

// Gate prefixes and kinds.
const (
	GateTailscale  = "tailscale"
	GateUtriPrefix = "utri-socks:"
	GateWG         = "wg"
)

// ProbeInbound is the Xray loopback inbound used for probes.
type ProbeInbound struct {
	Addr       string `json:"addr"`
	UserPrefix string `json:"user_prefix"`
	Password   string `json:"password"`
}

// Path is one egress path (an Xray outbound tag).
type Path struct {
	Tag          string `json:"tag"`
	Gate         string `json:"gate,omitempty"`
	Backoff      bool   `json:"backoff,omitempty"`
	UDPProbePort int    `json:"udp_probe_port,omitempty"`
	// LocalDNS marks a path whose Xray outbound resolves destination names
	// with the router's own resolver (a `freedom` outbound, e.g. ts-exit).
	// A TCP probe of such a path that fails while the router cannot resolve
	// the probe name is a local DNS fault, not a path failure (class local,
	// reason local-dns). Default false: no resolution check.
	LocalDNS bool `json:"local_dns,omitempty"`
}

// Intervals are the controller cadences. Zero values take defaults.
type Intervals struct {
	Active             Duration `json:"active"`
	Fast               Duration `json:"fast"`
	RecoveryVision     Duration `json:"recovery_vision"`
	RecoveryLastResort Duration `json:"recovery_last_resort"`
	RecoveryTsNano     Duration `json:"recovery_ts_nano"`
	FailOpenFastFor    Duration `json:"fail_open_fast_for"`
	BackoffMin         Duration `json:"backoff_min"`
	BackoffMax         Duration `json:"backoff_max"`
	JitterPct          int      `json:"jitter_pct"` // 0 means default (10)
	ProbeBudget        int      `json:"probe_budget"`
	UtriStopAfter      Duration `json:"utri_stop_after"` // alias of utri.stop_after
	// CtlDwell is how long a priority-ctl rotation step holds after the
	// escalation restart of xray-ts (G4: 30 s).
	CtlDwell Duration `json:"ctl_dwell"`
	// CtlRestartAfter is how long control may stay down after an acknowledged
	// override before xray-ts is restarted once (default 30 s; lab1 trial: a silent
	// upstream hang is never closed by tailscaled, so only the restart helps; was 180 s: tailscaled's
	// map-poll timeout ~150 s plus margin).
	CtlRestartAfter Duration `json:"ctl_restart_after"`
	// ReconnectMinGap is the minimum gap, from the completion of the last
	// xray-ts restart attempt to the start of a wan-change restart (a flagged
	// change waits for it, never dropped). The ctl escalation ignores it.
	ReconnectMinGap Duration `json:"reconnect_min_gap"`
}

// Utri configures the utri-socks ssh session manager.
type Utri struct {
	SocksAddr    string   `json:"socks_addr"`
	Host         string   `json:"host"`
	User         string   `json:"user"`
	Key          string   `json:"key"`
	KnownHosts   string   `json:"known_hosts"`
	Port         int      `json:"port"`
	ReadyTimeout Duration `json:"ready_timeout"`
	StopAfter    Duration `json:"stop_after"`
	DrainMax     Duration `json:"drain_max"`
}

// WG configures the kernel WireGuard tunnel behind the path with gate "wg".
type WG struct {
	Interface     string `json:"interface"`
	Address       string `json:"address"` // IPv4 prefix of the tunnel interface
	PeerPublicKey string `json:"peer_public_key"`
	// PrivateKeyFile is handed to `wg` by path; the key is never read here.
	PrivateKeyFile string `json:"private_key_file"`
	EndpointFile   string `json:"endpoint_file"` // holds the hub IPv4 address
	EndpointPort   int    `json:"endpoint_port"`
	MTU            int    `json:"mtu"`
	Table          int    `json:"table"`
	// Pref is the first of two consecutive ip rule priorities.
	Pref int `json:"pref"`
	// CarrierPort is a loopback UDP inbound that forwards to the hub
	// endpoint; 0: the tunnel is only opened directly.
	CarrierPort int `json:"carrier_port,omitempty"`
}

// Speed configures the optional throughput check of the selected TCP path
// (docs/plans/speed-check.md). Zero values take defaults. 1 MB is 1<<20 bytes.
type Speed struct {
	URL   string `json:"url"`   // https, fetched through the probe inbound
	Bytes int64  `json:"bytes"` // size of one download
	// Interval is the pause between comparisons while none counts.
	Interval Duration `json:"interval"`
	SlowMbit float64  `json:"slow_mbit"`
	Ratio    float64  `json:"ratio"`
	Confirm  int      `json:"confirm"` // counting comparisons before a swap
	Hold     Duration `json:"hold"`    // first swap; doubles up to 24 h
	DailyMB  int      `json:"daily_mb"`
	// WANInterface is the netifd interface of the wired uplink.
	WANInterface string `json:"wan_interface"`
}

// Charge is what one download costs the daily budget: Bytes plus 5 %.
func (s *Speed) Charge() int64 { return s.Bytes + (s.Bytes+19)/20 }

// DailyBytes is the daily budget in bytes.
func (s *Speed) DailyBytes() int64 { return int64(s.DailyMB) << 20 }

func (s *Speed) validate() error {
	// The URL is not echoed in errors.
	if u, err := url.Parse(s.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("speed.url: must be an https URL without credentials")
	}
	if s.Bytes < 1<<20 || s.Bytes > 64<<20 {
		return fmt.Errorf("speed.bytes: %d not in [%d,%d]", s.Bytes, 1<<20, 64<<20)
	}
	if v := s.Interval.D(); v < 5*time.Minute || v > 24*time.Hour {
		return errors.New("speed.interval: not in [300,86400] seconds")
	}
	if !(s.SlowMbit > 0 && s.SlowMbit <= 1000) {
		return fmt.Errorf("speed.slow_mbit: %v not in (0,1000]", s.SlowMbit)
	}
	if !(s.Ratio > 1 && s.Ratio <= 100) {
		return fmt.Errorf("speed.ratio: %v not in (1,100]", s.Ratio)
	}
	if s.Confirm < 1 || s.Confirm > 20 {
		return fmt.Errorf("speed.confirm: %d not in [1,20]", s.Confirm)
	}
	if v := s.Hold.D(); v < 5*time.Minute || v > 24*time.Hour {
		return errors.New("speed.hold: not in [300,86400] seconds")
	}
	if s.DailyMB < 1 || s.DailyMB > 1<<20 || s.DailyBytes() < 3*s.Charge() {
		return fmt.Errorf("speed.daily_mb: %d must hold one comparison of three downloads", s.DailyMB)
	}
	n := s.WANInterface
	ok := n != "" && len(n) <= 32
	for _, r := range n {
		ok = ok && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}
	if !ok {
		return fmt.Errorf("speed.wan_interface: %q is not an interface name", n)
	}
	return nil
}

// Config is the controller configuration.
type Config struct {
	XrayAPI         string `json:"xray_api"`
	TailscaleSocket string `json:"tailscale_socket"`
	// TailscaleBin is DEPRECATED and ignored: #48 used the tailscale CLI for
	// `debug break-tcp-conns`, which did not bring control back; the
	// controller now restarts xray-ts instead. The key stays accepted because
	// deployed configs contain it.
	TailscaleBin string       `json:"tailscale_bin"`
	TailnetPeer  string       `json:"tailnet_peer"`
	ProbeInbound ProbeInbound `json:"probe_inbound"`
	Paths        []Path       `json:"paths"`
	LastResort   []string     `json:"last_resort"`
	FailOpen     string       `json:"fail_open"`
	TCPBalancer  string       `json:"tcp_balancer"`
	UDPBalancer  string       `json:"udp_balancer"`
	CtlBalancer  string       `json:"ctl_balancer"`
	CtlRotation  []string     `json:"ctl_rotation"`
	Targets      []Target     `json:"targets"`
	Intervals    Intervals    `json:"intervals"`

	StateDir          string   `json:"state_dir"`
	Socket            string   `json:"socket"`
	MaxParallel       int      `json:"max_parallel"`
	ReserveTCP        int      `json:"reserve_tcp"`
	ReserveUDP        int      `json:"reserve_udp"`
	ReserveCtl        int      `json:"reserve_ctl"`
	MaxAge            Duration `json:"max_age"`
	FailStreak        int      `json:"fail_streak"`
	FlakyRatio        int      `json:"flaky_ratio"`
	FlakyMinSamples   int      `json:"flaky_min_samples"`
	FlakyMaxAge       Duration `json:"flaky_max_age"`
	FailbackBurst     int      `json:"failback_burst"`
	FailbackSpacing   Duration `json:"failback_spacing"`
	Utri              Utri     `json:"utri"`
	WG                *WG      `json:"wg,omitempty"`
	Speed             *Speed   `json:"speed,omitempty"`
	ControlDest       string   `json:"control_destination"`
	HeartbeatDeadline Duration `json:"heartbeat_deadline"`
	RingSize          int      `json:"ring_size"`
	// WANRestart (default true) enables the WAN-triggered xray-ts restart. A
	// mwan3 router sets it false: its /etc/mwan3.user hook owns WAN-triggered
	// restarts (it sees policy switches that v2's main-table fingerprint
	// misses). The ctl escalation restart is unaffected.
	WANRestart *bool `json:"wan_restart"`
}

// WANRestartEnabled reports whether v2 may restart xray-ts on a WAN change.
func (c *Config) WANRestartEnabled() bool { return c.WANRestart == nil || *c.WANRestart }

const sec = Duration(time.Second)

// ApplyDefaults fills unset (zero) fields with defaults.
func (c *Config) ApplyDefaults() {
	s := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	i := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	d := func(p *Duration, v time.Duration) {
		if *p == 0 {
			*p = Duration(v)
		}
	}
	s(&c.XrayAPI, "127.0.0.1:19090")
	s(&c.TailscaleSocket, "/var/run/tailscale/tailscaled.sock")
	s(&c.ProbeInbound.Addr, "127.0.0.1:19150")
	s(&c.ProbeInbound.UserPrefix, "probe-")
	s(&c.ProbeInbound.Password, "probe")
	s(&c.TCPBalancer, "priority-tcp")
	s(&c.UDPBalancer, "priority-udp")
	s(&c.CtlBalancer, "priority-ctl")
	s(&c.StateDir, "/tmp/wrt-priority")
	s(&c.Socket, "/var/run/wrt-priority.sock")
	i(&c.MaxParallel, 6)
	i(&c.ReserveTCP, 3)
	i(&c.ReserveUDP, 2)
	i(&c.ReserveCtl, 1)
	d(&c.MaxAge, 120*time.Second)
	i(&c.FailStreak, 2)
	i(&c.FlakyRatio, 60)
	i(&c.FlakyMinSamples, 5)
	d(&c.FlakyMaxAge, 15*time.Minute)
	i(&c.FailbackBurst, 3)
	d(&c.FailbackSpacing, 15*time.Second)
	d(&c.HeartbeatDeadline, 180*time.Second)
	i(&c.RingSize, 512)
	if c.CtlRotation == nil { // absent key; an explicit [] stays invalid
		// The Tailscale control plane is blocked in Russia: VPN paths only.
		// "direct" stays allowed when configured (last position recommended).
		c.CtlRotation = []string{"proxy-welcome", "utri-ssh"}
	}

	iv := &c.Intervals
	d(&iv.Active, 60*time.Second)
	d(&iv.Fast, 15*time.Second)
	d(&iv.RecoveryVision, 600*time.Second)
	d(&iv.RecoveryLastResort, 120*time.Second)
	d(&iv.RecoveryTsNano, 120*time.Second)
	d(&iv.FailOpenFastFor, 300*time.Second)
	d(&iv.BackoffMin, 600*time.Second)
	d(&iv.BackoffMax, 3600*time.Second)
	i(&iv.JitterPct, 10)
	i(&iv.ProbeBudget, 12)
	d(&iv.CtlDwell, 30*time.Second)
	d(&iv.CtlRestartAfter, 30*time.Second)
	d(&iv.ReconnectMinGap, 30*time.Second)

	// A different provider than the (Cloudflare-fronted) targets.
	s(&c.ControlDest, "https://www.gstatic.com/generate_204")

	u := &c.Utri
	s(&u.SocksAddr, "127.0.0.1:1088")
	d(&u.ReadyTimeout, 10*time.Second)
	// intervals.utri_stop_after (ADR §9 spelling) and utri.stop_after are aliases.
	switch {
	case u.StopAfter == 0 && iv.UtriStopAfter != 0:
		u.StopAfter = iv.UtriStopAfter
	case u.StopAfter == 0:
		u.StopAfter = 600 * sec
	}
	if iv.UtriStopAfter == 0 {
		iv.UtriStopAfter = u.StopAfter
	}
	d(&u.DrainMax, 120*time.Second)

	if w := c.WG; w != nil {
		s(&w.Interface, "wgvpn")
		s(&w.PrivateKeyFile, "/etc/wrt-wg/key")
		s(&w.EndpointFile, "/etc/wrt-endpoint/address")
		i(&w.MTU, 1420)
		i(&w.Table, 7870)
		i(&w.Pref, 900)
	}

	if v := c.Speed; v != nil {
		if v.Bytes == 0 {
			v.Bytes = 4 << 20
		}
		d(&v.Interval, 30*time.Minute)
		if v.SlowMbit == 0 {
			v.SlowMbit = 5
		}
		if v.Ratio == 0 {
			v.Ratio = 2
		}
		i(&v.Confirm, 3)
		d(&v.Hold, time.Hour)
		i(&v.DailyMB, 300)
		s(&v.WANInterface, "wan")
	}
}

// Load reads path, strictly decodes it, applies defaults and validates.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse is Load for in-memory JSON.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: decode: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config: decode: trailing data after JSON object")
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func isUtriGate(g string) bool { return strings.HasPrefix(g, GateUtriPrefix) }

func loopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if _, err := validPort(port); err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("host %q is not loopback", host)
	}
	return nil
}

func validPort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

// Validate checks the configuration (after defaults) and returns the first
// error found; the message names the offending field.
func (c *Config) Validate() error {
	// Paths.
	if len(c.Paths) == 0 {
		return errors.New("paths: at least one path required")
	}
	tags := map[string]*Path{}
	ports := map[int]string{}
	probePort := -1
	if _, p, err := net.SplitHostPort(c.ProbeInbound.Addr); err == nil {
		probePort, _ = strconv.Atoi(p)
	}
	hasTailnet, hasUtri := false, false
	wgTag := ""
	for k := range c.Paths {
		p := &c.Paths[k]
		if p.Tag == "" {
			return fmt.Errorf("paths[%d].tag: empty", k)
		}
		if _, dup := tags[p.Tag]; dup {
			return fmt.Errorf("paths[%d].tag: duplicate tag %q", k, p.Tag)
		}
		tags[p.Tag] = p
		switch {
		case p.Gate == "":
		case p.Gate == GateTailscale:
			hasTailnet = true
		case p.Gate == GateWG:
			if wgTag != "" {
				return fmt.Errorf("paths[%d].gate: only one %q path allowed, %q already has it", k, GateWG, wgTag)
			}
			wgTag = p.Tag
		case isUtriGate(p.Gate):
			hasUtri = true
			addr := strings.TrimPrefix(p.Gate, GateUtriPrefix)
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return fmt.Errorf("paths[%d].gate: %q has bad host:port: %v", k, p.Gate, err)
			}
			if addr != c.Utri.SocksAddr {
				return fmt.Errorf("paths[%d].gate: %q does not match utri.socks_addr %q", k, p.Gate, c.Utri.SocksAddr)
			}
		default:
			return fmt.Errorf("paths[%d].gate: %q must be \"\", %q, %q or %q<host:port>", k, p.Gate, GateTailscale, GateWG, GateUtriPrefix)
		}
		if isUtriGate(p.Gate) {
			if p.UDPProbePort != 0 {
				return fmt.Errorf("paths[%d].udp_probe_port: utri-socks path %q cannot be in the UDP chain", k, p.Tag)
			}
			continue
		}
		if p.UDPProbePort == 0 {
			return fmt.Errorf("paths[%d].udp_probe_port: path %q needs an explicit udp_probe_port", k, p.Tag)
		}
		if p.UDPProbePort < 1 || p.UDPProbePort > 65535 {
			return fmt.Errorf("paths[%d].udp_probe_port: %d out of range", k, p.UDPProbePort)
		}
		if o, dup := ports[p.UDPProbePort]; dup {
			return fmt.Errorf("paths[%d].udp_probe_port: %d already used by %q", k, p.UDPProbePort, o)
		}
		if p.UDPProbePort == probePort {
			return fmt.Errorf("paths[%d].udp_probe_port: %d collides with probe_inbound.addr", k, p.UDPProbePort)
		}
		ports[p.UDPProbePort] = p.Tag
	}

	// wg.
	switch {
	case wgTag != "" && c.WG == nil:
		return fmt.Errorf("wg: required by path %q (gate %q)", wgTag, GateWG)
	case wgTag == "" && c.WG != nil:
		return fmt.Errorf("wg: set but no path has gate %q", GateWG)
	case c.WG != nil:
		if err := c.WG.validate(); err != nil {
			return err
		}
		if n := c.WG.CarrierPort; n != 0 {
			used := ports[n] != ""
			for _, addr := range []string{c.ProbeInbound.Addr, c.XrayAPI, c.Utri.SocksAddr} {
				_, p, err := net.SplitHostPort(addr)
				used = used || err == nil && p == strconv.Itoa(n)
			}
			if used {
				return fmt.Errorf("wg.carrier_port: %d is already used by the config", n)
			}
		}
		// UDP must follow TCP off fail_open. A kernel check can reject wg and
		// ts-exit; without another UDP path only a rejected one would be left.
		other := false
		for _, p := range c.Paths {
			other = other || p.UDPProbePort != 0 && p.Gate != GateWG && p.Tag != "ts-exit"
		}
		if !other {
			return fmt.Errorf("wg: path %q needs another path with udp_probe_port besides ts-exit", wgTag)
		}
	}

	if c.Speed != nil {
		if err := c.Speed.validate(); err != nil {
			return err
		}
	}

	// last_resort.
	seen := map[string]bool{}
	for k, t := range c.LastResort {
		if _, ok := tags[t]; !ok {
			return fmt.Errorf("last_resort[%d]: unknown path tag %q", k, t)
		}
		if seen[t] {
			return fmt.Errorf("last_resort[%d]: duplicate %q", k, t)
		}
		seen[t] = true
	}

	// fail_open.
	if c.FailOpen == "" {
		return errors.New("fail_open: required")
	}
	if _, in := tags[c.FailOpen]; in {
		return fmt.Errorf("fail_open: %q must not be listed in paths", c.FailOpen)
	}

	// Balancers.
	if c.TCPBalancer == c.UDPBalancer || c.TCPBalancer == c.CtlBalancer || c.UDPBalancer == c.CtlBalancer {
		return errors.New("tcp_balancer/udp_balancer/ctl_balancer: names must be distinct")
	}

	// ctl_rotation.
	if len(c.CtlRotation) == 0 {
		return errors.New("ctl_rotation: at least one entry required")
	}
	seen = map[string]bool{}
	for k, t := range c.CtlRotation {
		if seen[t] {
			return fmt.Errorf("ctl_rotation[%d]: duplicate %q", k, t)
		}
		seen[t] = true
		if t == c.FailOpen {
			continue
		}
		p, ok := tags[t]
		if !ok {
			return fmt.Errorf("ctl_rotation[%d]: %q is neither a path tag nor fail_open", k, t)
		}
		if p.Gate == GateTailscale {
			return fmt.Errorf("ctl_rotation[%d]: tailnet path %q cannot carry its own coordination", k, t)
		}
		if p.Gate == GateWG {
			return fmt.Errorf("ctl_rotation[%d]: %q path %q cannot be in the rotation", k, GateWG, t)
		}
	}

	// Tailnet.
	if hasTailnet {
		if _, err := netip.ParseAddr(c.TailnetPeer); err != nil {
			return fmt.Errorf("tailnet_peer: %q is not an IP address (required with tailscale-gated paths)", c.TailnetPeer)
		}
	}

	// Targets.
	if len(c.Targets) == 0 {
		return errors.New("targets: at least one target required")
	}
	for k, t := range c.Targets {
		u, err := url.Parse(t.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("targets[%d]: %q must be an https URL", k, t.URL)
		}
		if t.MaxEnd < MinTargetMaxEnd {
			return fmt.Errorf("targets[%d].max_end: %d must be >= %d (largest range)", k, t.MaxEnd, MinTargetMaxEnd)
		}
	}
	if c.ControlDest != "" {
		u, err := url.Parse(c.ControlDest)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("control_destination: %q must be an http(s) URL", c.ControlDest)
		}
	}

	// Probe inbound.
	if err := loopbackAddr(c.ProbeInbound.Addr); err != nil {
		return fmt.Errorf("probe_inbound.addr: %q: %v", c.ProbeInbound.Addr, err)
	}
	if err := loopbackAddr(c.XrayAPI); err != nil {
		return fmt.Errorf("xray_api: %q: %v", c.XrayAPI, err)
	}

	// Intervals.
	iv := c.Intervals
	for _, f := range []struct {
		name string
		v    Duration
	}{
		{"intervals.active", iv.Active}, {"intervals.fast", iv.Fast},
		{"intervals.recovery_vision", iv.RecoveryVision},
		{"intervals.recovery_last_resort", iv.RecoveryLastResort},
		{"intervals.recovery_ts_nano", iv.RecoveryTsNano},
		{"intervals.fail_open_fast_for", iv.FailOpenFastFor},
		{"intervals.backoff_min", iv.BackoffMin}, {"intervals.backoff_max", iv.BackoffMax},
		{"intervals.utri_stop_after", iv.UtriStopAfter}, {"intervals.ctl_dwell", iv.CtlDwell},
		{"intervals.ctl_restart_after", iv.CtlRestartAfter},
		{"intervals.reconnect_min_gap", iv.ReconnectMinGap},
		{"max_age", c.MaxAge}, {"flaky_max_age", c.FlakyMaxAge},
		{"failback_spacing", c.FailbackSpacing}, {"heartbeat_deadline", c.HeartbeatDeadline},
		{"utri.ready_timeout", c.Utri.ReadyTimeout}, {"utri.stop_after", c.Utri.StopAfter},
		{"utri.drain_max", c.Utri.DrainMax},
	} {
		if f.v <= 0 {
			return fmt.Errorf("%s: must be positive seconds", f.name)
		}
	}
	if iv.ProbeBudget <= 0 {
		return errors.New("intervals.probe_budget: must be positive")
	}
	if iv.JitterPct < 0 || iv.JitterPct > 50 {
		return fmt.Errorf("intervals.jitter_pct: %d not in [0,50]", iv.JitterPct)
	}
	if iv.BackoffMin > iv.BackoffMax {
		return errors.New("intervals.backoff_min: must be <= backoff_max")
	}
	if iv.UtriStopAfter != c.Utri.StopAfter {
		return errors.New("intervals.utri_stop_after: conflicts with utri.stop_after")
	}

	// Scalars.
	for _, f := range []struct {
		name string
		v    int
	}{
		{"max_parallel", c.MaxParallel}, {"fail_streak", c.FailStreak},
		{"flaky_min_samples", c.FlakyMinSamples}, {"failback_burst", c.FailbackBurst},
		{"ring_size", c.RingSize},
	} {
		if f.v <= 0 {
			return fmt.Errorf("%s: must be positive", f.name)
		}
	}
	if c.ReserveTCP < 0 || c.ReserveUDP < 0 || c.ReserveCtl < 0 {
		return errors.New("reserve_tcp/reserve_udp/reserve_ctl: must not be negative")
	}
	if sum := c.ReserveTCP + c.ReserveUDP + c.ReserveCtl; sum > c.MaxParallel {
		return fmt.Errorf("reserve_tcp+reserve_udp+reserve_ctl: %d exceeds max_parallel %d", sum, c.MaxParallel)
	}
	if c.FlakyRatio < 1 || c.FlakyRatio > 100 {
		return fmt.Errorf("flaky_ratio: %d not in [1,100]", c.FlakyRatio)
	}

	// Utri.
	if err := loopbackAddr(c.Utri.SocksAddr); err != nil {
		return fmt.Errorf("utri.socks_addr: %q: %v", c.Utri.SocksAddr, err)
	}
	if hasUtri {
		u := c.Utri
		if u.Host == "" || u.User == "" || u.Key == "" || u.KnownHosts == "" {
			return errors.New("utri.host/user/key/known_hosts: required when a utri-socks path exists")
		}
		if u.Port < 1 || u.Port > 65535 {
			return fmt.Errorf("utri.port: %d out of range", u.Port)
		}
	}
	return nil
}

// reservedTables are the kernel's own tables, Tailscale's and ts-exit's.
var reservedTables = map[int]bool{0: true, 52: true, 100: true, 253: true, 254: true, 255: true}

func (w *WG) validate() error {
	if !validIfName(w.Interface) {
		return fmt.Errorf("wg.interface: %q is not a usable interface name", w.Interface)
	}
	if p, err := netip.ParsePrefix(w.Address); err != nil || !p.Addr().Is4() {
		return fmt.Errorf("wg.address: %q must be an IPv4 prefix", w.Address)
	}
	// The value is not echoed: a key pasted here by mistake may be private.
	if k, err := base64.StdEncoding.Strict().DecodeString(w.PeerPublicKey); err != nil || len(k) != 32 {
		return errors.New("wg.peer_public_key: must be 32 bytes in base64")
	}
	if w.PrivateKeyFile == "" || w.EndpointFile == "" {
		return errors.New("wg.private_key_file/endpoint_file: required")
	}
	if w.EndpointPort < 1 || w.EndpointPort > 65535 {
		return fmt.Errorf("wg.endpoint_port: %d out of range", w.EndpointPort)
	}
	// Below the tunnel's source ports (wgtun picks 20000 to 60000).
	if w.CarrierPort != 0 && (w.CarrierPort < 1024 || w.CarrierPort > 19999) {
		return fmt.Errorf("wg.carrier_port: %d not in [1024,19999]", w.CarrierPort)
	}
	if w.MTU < 1280 || w.MTU > 1420 {
		return fmt.Errorf("wg.mtu: %d not in [1280,1420]", w.MTU)
	}
	if w.Table < 0 || reservedTables[w.Table] {
		return fmt.Errorf("wg.table: %d is reserved or out of range", w.Table)
	}
	if w.Pref < 1 || w.Pref > 32764 {
		return fmt.Errorf("wg.pref: %d not in [1,32764]", w.Pref)
	}
	return nil
}

func validIfName(s string) bool {
	switch s {
	case "", "wan", "lan", "tailscale0":
		return false
	}
	// A leading "-" would read as an option on a command line.
	if len(s) > 15 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// TCPChain returns all path tags in config order.
func (c *Config) TCPChain() []string {
	out := make([]string, 0, len(c.Paths))
	for _, p := range c.Paths {
		out = append(out, p.Tag)
	}
	return out
}

// UDPChain returns the tags of paths with a udp_probe_port, in config order.
func (c *Config) UDPChain() []string {
	var out []string
	for _, p := range c.Paths {
		if p.UDPProbePort != 0 {
			out = append(out, p.Tag)
		}
	}
	return out
}

// IsTailnet reports whether tag is a tailscale-gated path.
func (c *Config) IsTailnet(tag string) bool {
	for _, p := range c.Paths {
		if p.Tag == tag {
			return p.Gate == GateTailscale
		}
	}
	return false
}

// UDPPort returns the UDP probe port of tag, if it has one.
func (c *Config) UDPPort(tag string) (int, bool) {
	for _, p := range c.Paths {
		if p.Tag == tag && p.UDPProbePort != 0 {
			return p.UDPProbePort, true
		}
	}
	return 0, false
}

// LocalDNS reports whether the path's outbound resolves names with the
// router's resolver (path key local_dns).
func (c *Config) LocalDNS(tag string) bool {
	for _, p := range c.Paths {
		if p.Tag == tag {
			return p.LocalDNS
		}
	}
	return false
}
