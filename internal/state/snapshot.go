// Package state is the controller's telemetry: the immutable Snapshot the
// owner publishes, the latest-wins Publisher with its atomic file writer, the
// bounded event Ring, the syslog switch-line formatter and the Xray byte
// counter baseline helper.
//
// The owner goroutine never blocks on anything in this package: Publish is a
// non-blocking latest-wins hand-off, and every disk write happens on the
// writer goroutine.
package state

import (
	"fmt"
	"strings"
	"time"
)

// SchemaVersion is the state.json and events.json schema version.
const SchemaVersion = 1

// HeartbeatDeadlineS is the fixed deadline after OwnerTickAt past which
// monitoring must treat the controller as stalled.
const HeartbeatDeadlineS = 180

// Modes.
const (
	ModeVPN      = "vpn"
	ModeFailOpen = "fail-open"
	// ModeUnknown: forwarding state not yet confirmed in this process (TCP
	// override unreadable since start). Consumers keep their previous verdict.
	ModeUnknown = "unknown"
)

// Snapshot is the value the owner publishes. The owner must not mutate a
// Snapshot (or its maps and slices) after handing it to Publish.
type Snapshot struct {
	V        int    `json:"v"`
	BootID   string `json:"boot_id"`
	Instance string `json:"instance"`
	XrayGen  string `json:"xray_gen"`
	// OwnerTickAt is when the owner loop last ran. It is the only heartbeat
	// source: the writer never stamps it, so a stalled owner stays stale even
	// while the writer keeps rewriting the file.
	OwnerTickAt        time.Time `json:"owner_tick_at"`
	HeartbeatDeadlineS int       `json:"heartbeat_deadline_s"`

	Mode   string `json:"mode"`
	Shadow bool   `json:"shadow"`

	Selections Selections `json:"selections"`
	// Paths holds the per-net path entries in config order, keyed by net
	// ("tcp", "udp", "ctl").
	Paths map[string][]PathEntry `json:"paths"`

	Tailscale Tailscale `json:"tailscale"`
	Utri      Utri      `json:"utri"`
	// CtlMachine is the priority-ctl machine (ok, lost, rotating, pausing) and
	// its pending rotation step; nil when the machine is disabled.
	CtlMachine *CtlMachine `json:"ctl_machine,omitempty"`
	Counters   Counters    `json:"counters"`
	Outbound   Outbound    `json:"outbound"`
	Process    Process     `json:"process"`
	// Mem is the host memory view, nil until the first sample (and when the
	// controller has no memory source).
	Mem *Mem `json:"mem,omitempty"`
	// WG is the tunnel of the wg path, nil when the config has none.
	WG *WG `json:"wg,omitempty"`
	// Speed is the throughput check, nil when the config has none.
	Speed *Speed `json:"speed,omitempty"`
}

// Speed is the telemetry of the throughput check. It carries no URL and no
// address.
type Speed struct {
	// Rates are the last valid download of each path tag.
	Rates  map[string]SpeedRate `json:"rates,omitempty"`
	Streak int                  `json:"streak"`
	// BudgetUsedBytes is what is charged to the current day.
	BudgetUsedBytes int64      `json:"budget_used_bytes"`
	Swap            *SpeedSwap `json:"swap,omitempty"`
}

// SpeedRate is one measured rate.
type SpeedRate struct {
	Mbit float64   `json:"mbit"`
	At   time.Time `json:"at"`
}

// SpeedSwap is an active swap: Tag ranks below Below until Until.
type SpeedSwap struct {
	Tag   string    `json:"tag"`
	Below string    `json:"below"`
	Until time.Time `json:"until"`
}

// WG is the telemetry of the tunnel. It carries no address and no key.
type WG struct {
	// State is unknown, ready, incomplete, unavailable (a command or the
	// kernel module is missing), verifying or opening.
	State    string     `json:"state"`
	Port     int        `json:"port,omitempty"`
	OpenedAt *time.Time `json:"opened_at,omitempty"`
	// HandshakeAgeS is from the last check; absent: no handshake.
	HandshakeAgeS *int64 `json:"handshake_age_s,omitempty"`
	Opens         int64  `json:"opens"`
	LastReason    string `json:"last_reason,omitempty"`
	// Level counts the opens the back-off remembers.
	Level int `json:"level"`
	// Method made the flow opened at OpenedAt: direct or carried.
	Method string `json:"method,omitempty"`
}

// CtlMachine is the telemetry of the priority-ctl rotation machine.
type CtlMachine struct {
	State string `json:"state"`
	// Pending is the rotation tag of the step issued and not yet answered,
	// empty when none.
	Pending string `json:"pending,omitempty"`
	Step    int    `json:"step"`
}

// Selection is one net's choice. Selected is the planner's desired tag (the
// simulated one in shadow mode); Actual is the override the controller read
// from Xray in the current generation (a written value counts only once read
// back). Actual is "" while unknown (startup, after an Xray restart, failed
// reads, a write in flight); consumers
// must not treat unknown as a mismatch or as agreement.
type Selection struct {
	Selected string `json:"selected"`
	Actual   string `json:"actual"`
}

// Selections are the per-net selections.
type Selections struct {
	TCP Selection `json:"tcp"`
	UDP Selection `json:"udp"`
	Ctl Selection `json:"ctl"`
}

// Net returns the selection for a net name.
func (s Selections) Net(net string) Selection {
	switch net {
	case "tcp":
		return s.TCP
	case "udp":
		return s.UDP
	case "ctl":
		return s.Ctl
	}
	return Selection{}
}

// PathEntry is the per-path view for one net.
type PathEntry struct {
	Tag   string `json:"tag"`
	State string `json:"state"` // healthy | failed | unknown | unavailable
	// Class is the class of the last result (ok|path|target|local|unknown),
	// empty when the path was never probed.
	Class          string     `json:"class,omitempty"`
	LastResultAt   *time.Time `json:"last_result_at,omitempty"`
	LastResultAgeS *int64     `json:"last_result_age_s,omitempty"`
	DurationMS     int64      `json:"duration_ms,omitempty"`
	Bytes          int64      `json:"bytes,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	NextTestAt     *time.Time `json:"next_test_at,omitempty"`
	BackoffUntil   *time.Time `json:"backoff_until,omitempty"`
	BackoffLevel   int        `json:"backoff_level,omitempty"`
	Gate           string     `json:"gate,omitempty"`
	Egress         string     `json:"egress,omitempty"`
	Loc            string     `json:"loc,omitempty"`

	// Compat feeds the tcp.stats / udp.stats lines.
	Compat CompatStats `json:"compat"`
}

// CompatStats are the legacy stats fields `c sok sf oks len eoks elen`.
// C is "o" (ok), "f" (failed) or "?" (no fresh result); empty means "?".
type CompatStats struct {
	C    string `json:"c"`
	SOK  int    `json:"sok"`
	SF   int    `json:"sf"`
	OKS  int    `json:"oks"`
	Len  int    `json:"len"`
	EOKS int    `json:"eoks"`
	ELen int    `json:"elen"`
}

// Line renders one stats line for tag: exactly 8 space-separated fields. A
// path with no fresh result (or never probed) renders `tag ? 0 0 0 0 0 0`.
func (c CompatStats) Line(tag string) string {
	switch c.C {
	case "o", "f":
		return fmt.Sprintf("%s %s %d %d %d %d %d %d", tag, c.C, c.SOK, c.SF, c.OKS, c.Len, c.EOKS, c.ELen)
	}
	return tag + " ? 0 0 0 0 0 0"
}

// Tailscale is the tailscaled view.
type Tailscale struct {
	Path          string `json:"path,omitempty"` // direct | derp | unknown
	HandshakeAgeS *int64 `json:"handshake_age_s,omitempty"`
	ControlHealth string `json:"control_health,omitempty"`
	BackendState  string `json:"backend_state,omitempty"`
}

// Utri is the utri-ssh launcher status.
type Utri struct {
	PID       int    `json:"pid,omitempty"`
	State     string `json:"state,omitempty"`
	Leases    int    `json:"leases"`
	OpenFlows int    `json:"open_flows"`
}

// Counters are monotonic per instance.
type Counters struct {
	Switches         int64            `json:"switches"`
	FailuresByClass  map[string]int64 `json:"failures_by_class,omitempty"`
	TimeOnPathS      map[string]int64 `json:"time_on_path_s,omitempty"`
	FailOpenCount    int64            `json:"fail_open_count"`
	FailOpenDurS     int64            `json:"fail_open_duration_s"`
	Probes           int64            `json:"probes"`
	ProbeBytes       int64            `json:"probe_bytes"`
	ProbeErrors      int64            `json:"probe_errors"`
	DiscardedStale   int64            `json:"discarded_stale"`
	DroppedSnapshots int64            `json:"dropped_snapshots"`
	RingOverflow     int64            `json:"ring_overflow"`
}

// Outbound is the cumulative Xray outbound byte counters. They are only
// comparable within one XrayGen; probe bytes are reported separately in
// Counters.ProbeBytes.
type Outbound struct {
	XrayGen string           `json:"xray_gen"`
	Uplink  map[string]int64 `json:"uplink,omitempty"`
	Down    map[string]int64 `json:"downlink,omitempty"`
}

// Process is the controller's own resource use.
type Process struct {
	UptimeS int64   `json:"uptime_s"`
	RSSKB   int64   `json:"rss_kb"`
	CPUPct  float64 `json:"cpu_pct"`
}

// MemProc is one watched process (xray, xray-ts, tailscaled, wrt-priority).
type MemProc struct {
	Name  string `json:"name"`
	PID   int    `json:"pid"`
	RSSKB int64  `json:"rss_kb"`
}

// Mem is the memory object of state.json: the latest sample and the extremes
// since the controller started.
type Mem struct {
	TotalKB     int64     `json:"total_kb"`
	AvailKB     int64     `json:"avail_kb"`
	SwapTotalKB int64     `json:"swap_total_kb"`
	SwapFreeKB  int64     `json:"swap_free_kb"`
	At          time.Time `json:"at"`
	Procs       []MemProc `json:"procs"`
	// MinAvailKB is the lowest MemAvailable sampled since start; PeakRSSKB the
	// highest VmRSS per process name.
	MinAvailKB int64            `json:"min_avail_kb"`
	PeakRSSKB  map[string]int64 `json:"peak_rss_kb,omitempty"`
	// OOMKills counts kernel OOM kills seen since start.
	OOMKills int64 `json:"oom_kills"`
	// CurlRunning is the number of probe curl children running now.
	CurlRunning int `json:"curl_running"`
	// Self is the daemon's own Go runtime and process stats (additive; nil
	// when not sampled), for the memory-leak soak.
	Self *MemSelf `json:"self,omitempty"`
}

// MemSelf is a sample of the daemon's own runtime: goroutines, Go heap and
// stack bytes, GC count, open file descriptors and process RSS. FDs and RSSKB
// are 0 when /proc is unreadable.
type MemSelf struct {
	Goroutines int    `json:"goroutines"`
	HeapAlloc  uint64 `json:"heap_alloc"`
	HeapInuse  uint64 `json:"heap_inuse"`
	HeapSys    uint64 `json:"heap_sys"`
	StackInuse uint64 `json:"stack_inuse"`
	NumGC      uint32 `json:"num_gc"`
	FDs        int    `json:"fds"`
	RSSKB      int64  `json:"rss_kb"`
}

// HeartbeatFresh reports whether the owner tick is within the deadline at now.
func (s *Snapshot) HeartbeatFresh(now time.Time) bool {
	if s == nil || s.OwnerTickAt.IsZero() {
		return false
	}
	d := s.HeartbeatDeadlineS
	if d <= 0 {
		d = HeartbeatDeadlineS
	}
	return now.Sub(s.OwnerTickAt) <= time.Duration(d)*time.Second
}

// normalized returns a shallow copy with schema defaults filled in.
func (s Snapshot) normalized() Snapshot {
	s.V = SchemaVersion
	if s.HeartbeatDeadlineS == 0 {
		s.HeartbeatDeadlineS = HeartbeatDeadlineS
	}
	if s.Mode == "" {
		s.Mode = ModeVPN
	}
	return s
}

// statsLines renders the stats file body for a net, or "" when it has no paths.
func (s *Snapshot) statsLines(net string) string {
	var b strings.Builder
	for _, p := range s.Paths[net] {
		b.WriteString(p.Compat.Line(p.Tag))
		b.WriteByte('\n')
	}
	return b.String()
}
