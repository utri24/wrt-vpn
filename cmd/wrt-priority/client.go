package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/ctlsock"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// target is where a client command looks for the daemon.
type target struct{ sock, stateDir string }

// resolveTarget picks the socket and state dir: explicit flags win, shadow
// uses the fixed shadow paths, otherwise the config (best effort) or the
// defaults.
func resolveTarget(shadow bool, cfgPath, sock, dir string) target {
	t := target{sock: "/var/run/wrt-priority.sock", stateDir: "/tmp/wrt-priority"}
	if shadow {
		t = target{sock: shadowSocket, stateDir: shadowStateDir}
	} else if c, err := config.Load(cfgPath); err == nil {
		t = target{sock: c.Socket, stateDir: c.StateDir}
	}
	if sock != "" {
		t.sock = sock
	}
	if dir != "" {
		t.stateDir = dir
	}
	return t
}

type clientFlags struct {
	fs      *flag.FlagSet
	shadow  *bool
	cfg     *string
	sock    *string
	dir     *string
	timeout *time.Duration
	json    *bool
}

func newFlags(name string) *clientFlags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return &clientFlags{
		fs:      fs,
		shadow:  fs.Bool("shadow", false, "talk to the shadow daemon"),
		cfg:     fs.String("config", defaultConfig, "config file (socket and state dir)"),
		sock:    fs.String("socket", "", "socket path override"),
		dir:     fs.String("state-dir", "", "state dir override"),
		timeout: fs.Duration("timeout", 0, "client timeout (default per op)"),
		json:    fs.Bool("json", false, "machine-readable output"),
	}
}

// parse accepts flags before and after positional arguments.
func (c *clientFlags) parse(args []string) (pos []string, err error) {
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, err
		}
		if c.fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, c.fs.Arg(0))
		args = c.fs.Args()[1:]
	}
}

func (c *clientFlags) target() target { return resolveTarget(*c.shadow, *c.cfg, *c.sock, *c.dir) }

func runClient(op string, args []string) int {
	return clientMain(op, args, os.Stdout, os.Stderr)
}

func clientMain(op string, args []string, out, errw io.Writer) int {
	cf := newFlags(op)
	var since, netName *string
	var standalone *bool
	switch op {
	case "events":
		since = cf.fs.String("since", "", "cursor <instance>:<seq>")
	case "probe":
		netName = cf.fs.String("net", "tcp", "tcp or udp")
		standalone = cf.fs.Bool("standalone", false, "run a one-off probe without the daemon")
	}
	pos, err := cf.parse(args)
	if err != nil {
		return exitUsage
	}
	want := 0
	if op == "probe" {
		want = 1
	}
	if len(pos) != want {
		fmt.Fprintf(errw, "wrt-priority %s: want %d positional argument(s), got %d\n", op, want, len(pos))
		return exitUsage
	}
	t := cf.target()
	req := ctlsock.Request{Op: op}
	switch op {
	case "events":
		if _, _, err := ctlsock.ParseSince(*since); err != nil {
			fmt.Fprintln(errw, "wrt-priority events:", err)
			return exitUsage
		}
		req.Args = map[string]string{"since": *since}
	case "probe":
		if *netName != "tcp" && *netName != "udp" {
			fmt.Fprintln(errw, "wrt-priority probe: --net must be tcp or udp")
			return exitUsage
		}
		if *standalone {
			return standaloneProbe(pos[0], *netName, *cf.cfg, *cf.timeout, out, errw)
		}
		req.Args = map[string]string{"path": pos[0], "net": *netName}
	}
	to := *cf.timeout
	if to == 0 {
		to = ctlsock.OpTimeout(op) + 2*time.Second
	}
	resp, err := ctlsock.Call(t.sock, req, to)
	if err != nil {
		if errors.Is(err, ctlsock.ErrNoDaemon) {
			return noDaemon(op, t, *cf.json, err, out, errw)
		}
		fmt.Fprintf(errw, "wrt-priority %s: %v\n", op, err)
		return exitFailure
	}
	if !resp.OK {
		fmt.Fprintf(errw, "wrt-priority %s: %s\n", op, resp.Err)
		return exitFailure
	}
	return render(op, resp.Data, *cf.json, "live", out)
}

// noDaemon implements the missing-daemon behaviour of plan section 2.9.
func noDaemon(op string, t target, asJSON bool, cause error, out, errw io.Writer) int {
	switch op {
	case "endpoint-changed":
		// Never block an endpoint push.
		fmt.Fprintln(errw, endpointChangedM)
		return 0
	case "status":
		fmt.Fprintf(errw, "wrt-priority status: %v\n", cause)
		file := filepath.Join(t.stateDir, "state.json")
		b, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(errw, "wrt-priority status: no state file: %v\n", err)
			return exitNoDaemon
		}
		label := "stale-file"
		if fi, err := os.Stat(file); err == nil {
			label = fmt.Sprintf("stale-file (age %ds)", int(time.Since(fi.ModTime()).Seconds()))
		}
		render(op, b, asJSON, label, out)
		return exitNoDaemon
	}
	fmt.Fprintf(errw, "wrt-priority %s: %v\n", op, cause)
	return exitNoDaemon
}

func render(op string, data json.RawMessage, asJSON bool, source string, out io.Writer) int {
	if op == "status" || op == "once" {
		if asJSON {
			if source != "live" {
				wrapped, _ := json.Marshal(map[string]any{"source": "stale-file", "state": data})
				data = wrapped
			}
			return pretty(out, data)
		}
		var s state.Snapshot
		if err := json.Unmarshal(data, &s); err != nil {
			fmt.Fprintln(out, "source:", source)
			return pretty(out, data)
		}
		printStatus(out, &s, source)
		return 0
	}
	if len(data) == 0 {
		fmt.Fprintln(out, "ok")
		return 0
	}
	return pretty(out, data)
}

func pretty(out io.Writer, data []byte) int {
	var v any
	if json.Unmarshal(data, &v) != nil {
		fmt.Fprintln(out, string(data))
		return 0
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(out, string(b))
	return 0
}

func printStatus(out io.Writer, s *state.Snapshot, source string) {
	fmt.Fprintf(out, "source: %s\n", source)
	fmt.Fprintf(out, "instance: %s shadow=%v mode=%s xray_gen=%s\n", s.Instance, s.Shadow, s.Mode, s.XrayGen)
	fmt.Fprintf(out, "owner_tick_at: %s\n", s.OwnerTickAt.Format(time.RFC3339))
	if line := memLine(s); line != "" {
		fmt.Fprintln(out, line)
	}
	for _, net := range []string{"tcp", "udp", "ctl"} {
		sel := s.Selections.Net(net)
		fmt.Fprintf(out, "%s: selected=%s actual=%s%s\n", net, sel.Selected, sel.Actual, ctlMachineText(net, s))
		for _, p := range s.Paths[net] {
			fmt.Fprintf(out, "  %-24s %-11s class=%s\n", p.Tag, p.State, p.Class)
		}
	}
}

// ctlMachineText is the priority-ctl machine suffix of the ctl status line
// (state, rotation step, pending tag); empty for other nets and when the
// machine is disabled.
func ctlMachineText(net string, s *state.Snapshot) string {
	if net != "ctl" || s.CtlMachine == nil {
		return ""
	}
	pending := s.CtlMachine.Pending
	if pending == "" {
		pending = "-"
	}
	return fmt.Sprintf(" machine=%s step=%d pending=%s", s.CtlMachine.State, s.CtlMachine.Step, pending)
}

// wgReader is the read-only view of the tunnel (a variable for tests).
var wgReader = func(c config.WG) wgtun.Reader {
	return wgtun.NewObserver(wgtun.Options{Config: c, Run: probe.ExecRunner{}})
}

// standaloneProbe runs one probe without the daemon (used by fleet-watch when
// the daemon is down): through the configured probe-in inbound, user
// <prefix><tag>, exactly as the daemon does.
func standaloneProbe(tag, net, cfgPath string, timeout time.Duration, out, errw io.Writer) int {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(errw, "wrt-priority probe --standalone:", err)
		return exitFailure
	}
	known := false
	for _, p := range cfg.Paths {
		known = known || p.Tag == tag
	}
	if !known {
		fmt.Fprintf(errw, "wrt-priority probe --standalone: unknown path %q\n", tag)
		return exitFailure
	}
	if timeout == 0 {
		timeout = time.Duration(cfg.Intervals.ProbeBudget)*time.Second + 8*time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// A marked packet without the guard would leave by the WAN.
	for _, p := range cfg.Paths {
		if p.Tag != tag || p.Gate != config.GateWG {
			continue
		}
		st, err := wgReader(*cfg.WG).Check(ctx)
		if st.Guard != wgtun.OK {
			fmt.Fprintf(errw, "wrt-priority probe --standalone: %q: guard is %s, not probing", tag, st.Guard)
			if err != nil {
				fmt.Fprintf(errw, " (%v)", err)
			}
			fmt.Fprintln(errw)
			return exitFailure
		}
	}
	ad := controller.ProbeAdapter{P: probe.NewProber(), Cfg: cfg}
	// Standalone runs have no daemon WAN cache: fetch the WAN egress IP once,
	// synchronously (bounded by ctx), so an egress leak is caught by IP as well
	// as by loc. Failure leaves WANIP zero (no IP comparison), as before.
	if net != "udp" {
		w := egress.NewWAN(probe.ExecRunner{}, clock.Real(), env("WRT_WAN_DEV", "wan"))
		if err := w.Ensure(ctx); err == nil {
			if ip, _, ok := w.IP(); ok {
				ad.WANIP = ip
			}
		}
	}
	var r probe.Result
	if net == "udp" {
		port, ok := cfg.UDPPort(tag)
		if !ok {
			fmt.Fprintf(errw, "wrt-priority probe --standalone: %q has no udp_probe_port\n", tag)
			return exitFailure
		}
		r = ad.UDP(ctx, tag, port)
	} else {
		r = ad.TCP(ctx, tag)
	}
	return printResult(out, tag, net, r)
}

type probeJSON struct {
	Source      string `json:"source"`
	Path        string `json:"path"`
	Net         string `json:"net"`
	Class       string `json:"class"`
	Reason      string `json:"reason"`
	Reach       bool   `json:"reach"`
	Code        int    `json:"code"`
	Bytes       int64  `json:"bytes"`
	Egress      string `json:"egress,omitempty"`
	Loc         string `json:"loc,omitempty"`
	Warp        string `json:"warp,omitempty"`
	Reused      *bool  `json:"reused,omitempty"`
	NumConnects *int   `json:"num_connects,omitempty"`
	Attribution string `json:"attribution,omitempty"`
	Target      string `json:"target,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

func printResult(out io.Writer, tag, net string, r probe.Result) int {
	j := probeJSON{Source: "standalone", Path: tag, Net: net, Class: r.Class.String(), Reason: r.Reason,
		Reach: r.Reach, Code: r.Code, Bytes: r.Bytes, Loc: r.Loc, Warp: r.Warp,
		Attribution: r.Attribution, Target: r.Target, DurationMS: r.Dur.Milliseconds()}
	if r.Egress != (netip.Addr{}) {
		j.Egress = r.Egress.String()
		reused, nc := r.Reused, r.NumConnects
		j.Reused, j.NumConnects = &reused, &nc
	}
	b, _ := json.MarshalIndent(j, "", "  ")
	fmt.Fprintln(out, string(b))
	return 0
}

// memLine is the one-line memory summary of status ("" before the first
// sample or when the daemon has no memory source).
func memLine(s *state.Snapshot) string {
	m := s.Mem
	if m == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "mem: avail=%dMB/%dMB min_avail=%dMB", m.AvailKB/1024, m.TotalKB/1024, m.MinAvailKB/1024)
	if m.SwapTotalKB > 0 {
		fmt.Fprintf(&b, " swap_free=%dMB", m.SwapFreeKB/1024)
	}
	for _, p := range m.Procs {
		fmt.Fprintf(&b, " %s=%dMB", p.Name, p.RSSKB/1024)
	}
	fmt.Fprintf(&b, " curl=%d oom_kills=%d", m.CurlRunning, m.OOMKills)
	if x := m.Self; x != nil {
		fmt.Fprintf(&b, " self[g=%d heap=%dK/%dK sys=%dK stack=%dK gc=%d fds=%d rss=%dK]",
			x.Goroutines, x.HeapAlloc>>10, x.HeapInuse>>10, x.HeapSys>>10, x.StackInuse>>10, x.NumGC, x.FDs, x.RSSKB)
	}
	return b.String()
}
