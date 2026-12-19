package dnsd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/dnswire"
	"github.com/utri24/wrt-vpn/internal/state"
)

// cmdTimeout bounds every external command in real time.
const cmdTimeout = 10 * time.Second

// SOAProber is the real Prober: an SOA query answered by a local proxy.
type SOAProber struct{}

// Probe passes when the answer carries an SOA record.
func (SOAProber) Probe(ctx context.Context, addr, name string) bool {
	r, err := dnswire.Exchange(ctx, addr, name, dnswire.TypeSOA, dnswire.ClassINET)
	return err == nil && dnswire.HasType(r.Answers, dnswire.TypeSOA)
}

// QueryLocal is the real LocalDNS: an A query for a name dnsmasq answers
// itself (localhost), so no upstream is involved.
type QueryLocal struct{ Addr, Name string }

// Check reports a matching response (any RCode) as Answered, an expired
// deadline as Timeout and everything else as Error.
func (q QueryLocal) Check(ctx context.Context) LocalResult {
	r, err := dnswire.Exchange(ctx, q.Addr, q.Name, dnswire.TypeA, dnswire.ClassINET)
	switch {
	case err == nil:
		return LocalResult{Kind: LocalAnswered, RCode: r.RCode, HasA: dnswire.HasType(r.Answers, dnswire.TypeA)}
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return LocalResult{Kind: LocalTimeout}
	}
	return LocalResult{Kind: LocalError}
}

// ubusInstance is one procd instance in "ubus call service list".
type ubusInstance struct {
	Running bool `json:"running"`
	PID     int  `json:"pid"`
}

func ubusInstances(ctx context.Context, service string) (map[string]ubusInstance, error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ubus", "call", "service", "list", fmt.Sprintf(`{"name":%q}`, service)).Output()
	if err != nil {
		return nil, err
	}
	var v map[string]struct {
		Instances map[string]ubusInstance `json:"instances"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return nil, err
	}
	return v[service].Instances, nil
}

// UbusDnsmasq is the real Dnsmasq controller for OpenWrt.
type UbusDnsmasq struct {
	mu  sync.Mutex
	pid int
	via string
}

// LastReload reports how the last successful Reload was sent.
func (u *UbusDnsmasq) LastReload() (int, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.pid, u.via
}

func (u *UbusDnsmasq) sent(pid int, via string) {
	u.mu.Lock()
	u.pid, u.via = pid, via
	u.mu.Unlock()
}

// running lists the PIDs of running dnsmasq procd instances.
func (*UbusDnsmasq) running(ctx context.Context) []int {
	inst, err := ubusInstances(ctx, "dnsmasq")
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(inst))
	for n := range inst {
		names = append(names, n)
	}
	sort.Strings(names)
	var pids []int
	for _, n := range names {
		if in := inst[n]; in.Running && in.PID > 0 {
			pids = append(pids, in.PID)
		}
	}
	return pids
}

// PID returns the PID of the running instance and how many instances run.
// The ubus pid is the ujail wrapper's host PID, which is what we signal;
// ujail forwards signals to dnsmasq.
func (u *UbusDnsmasq) PID(ctx context.Context) (int, int) {
	pids := u.running(ctx)
	if len(pids) == 0 {
		return 0, 0
	}
	return pids[0], len(pids)
}

// Reload sends SIGHUP to the ujail PID (the same PID used for SIGUSR1). Only
// when no instance is known does it fall back to procd's signal call, whose
// exit status proves nothing. With several instances it refuses to act.
func (u *UbusDnsmasq) Reload(ctx context.Context) error {
	switch pids := u.running(ctx); len(pids) {
	case 1:
		err := syscall.Kill(pids[0], syscall.SIGHUP)
		if err == nil {
			u.sent(pids[0], "kill")
		}
		return err
	case 0:
		ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
		defer cancel()
		err := exec.CommandContext(ctx, "ubus", "call", "service", "signal", `{"name":"dnsmasq","signal":1}`).Run()
		if err == nil {
			u.sent(0, "ubus")
		}
		return err
	default:
		return errors.New("multiple dnsmasq instances")
	}
}

// Dump sends SIGUSR1 to the PID.
func (*UbusDnsmasq) Dump(pid int) error { return syscall.Kill(pid, syscall.SIGUSR1) }

// Restart runs the init script.
func (*UbusDnsmasq) Restart(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/etc/init.d/dnsmasq", "restart").Run()
}

// Logread reads the system log with logread.
type Logread struct{}

// Lines returns the last 400 lines.
func (Logread) Lines(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "logread", "-l", "400").Output()
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(out), "\n"), "\n"), nil
}

// OSFiles is the real Files.
type OSFiles struct{ Cfg Config }

var _ Files = OSFiles{}

// ReadSelected reads priority_selected_file.
func (f OSFiles) ReadSelected() (string, error) {
	b, err := os.ReadFile(f.Cfg.PrioritySelectedFile)
	return string(b), err
}

// WriteServers rewrites the servers file in place (O_TRUNC, never rename):
// dnsmasq's ujail bind-mounts the inode.
func (f OSFiles) WriteServers(data []byte) error {
	fh, err := os.OpenFile(f.Cfg.ServersFile, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, werr := fh.Write(data)
	return errors.Join(werr, fh.Close())
}

// RemoveTelemetry deletes the mode and status files (no free inode needed), so
// a monitor sees "missing" rather than stale data.
func (f OSFiles) RemoveTelemetry() (mode, status error) {
	rm := func(p string) error {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return rm(f.Cfg.ModeFile), rm(f.Cfg.StatusFile)
}

// WriteMode writes the mode file atomically.
func (f OSFiles) WriteMode(s string) error {
	return state.AtomicWrite(f.Cfg.ModeFile, []byte(s+"\n"))
}

// WriteStatus writes the status file atomically.
func (f OSFiles) WriteStatus(data []byte) error {
	if err := os.MkdirAll(filepath.Dir(f.Cfg.StatusFile), 0o755); err != nil {
		return err
	}
	return state.AtomicWrite(f.Cfg.StatusFile, data)
}

// ReadRestarts loads the persisted restart uptimes (seconds since boot with
// optional milliseconds, one per line); a missing file is empty.
func (f OSFiles) ReadRestarts() ([]time.Duration, error) {
	b, err := os.ReadFile(f.Cfg.RestartsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []time.Duration
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		whole, frac, _ := strings.Cut(l, ".")
		n, err := strconv.ParseInt(whole, 10, 64)
		m, merr := int64(0), error(nil)
		if frac != "" {
			m, merr = strconv.ParseInt((frac + "000")[:3], 10, 64)
		}
		if err != nil || merr != nil || n < 0 || m < 0 || len(frac) > 3 {
			return nil, fmt.Errorf("malformed restarts line %q", l)
		}
		out = append(out, time.Duration(n)*time.Second+time.Duration(m)*time.Millisecond)
	}
	return out, nil
}

// WriteRestarts persists the restart uptimes exactly, one per line, as
// seconds with three decimals: rounding up would put the entry in the future
// and the loader drops those (DI13).
func (f OSFiles) WriteRestarts(ts []time.Duration) error {
	var b strings.Builder
	for _, t := range ts {
		ms := t.Milliseconds()
		fmt.Fprintf(&b, "%d.%03d\n", ms/1000, ms%1000)
	}
	if err := os.MkdirAll(filepath.Dir(f.Cfg.RestartsFile), 0o755); err != nil {
		return err
	}
	return state.AtomicWrite(f.Cfg.RestartsFile, []byte(b.String()))
}

// Uptime reads the first field of /proc/uptime.
func (f OSFiles) Uptime() (time.Duration, error) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(v * float64(time.Second)), nil
}

// ProcdTunnels is the real TunnelRestarter: it SIGTERMs the named instances
// of the wrt-dns procd service; procd respawns them.
type ProcdTunnels struct{}

// RestartTunnels signals each named running instance.
func (ProcdTunnels) RestartTunnels(ctx context.Context, names []string) error {
	inst, err := ubusInstances(ctx, "wrt-dns")
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		if in, ok := inst[n]; ok && in.Running && in.PID > 0 {
			errs = append(errs, syscall.Kill(in.PID, syscall.SIGTERM))
		}
	}
	return errors.Join(errs...)
}

// RealDeps wires the OpenWrt implementations around clk.
func RealDeps(cfg Config, clk clock.Clock, version string) Deps {
	return Deps{
		Clock: clk, Prober: SOAProber{}, Local: QueryLocal{cfg.LocalDNSAddr, cfg.LocalControlName},
		Dnsmasq: &UbusDnsmasq{}, Logs: Logread{}, Files: OSFiles{cfg},
		Syslog: state.NewSyslogWriter(), Tunnels: ProcdTunnels{}, Version: version,
	}
}
