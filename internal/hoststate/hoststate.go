// Package hoststate reads local process, interface and socket facts from
// /proc and /sys. It backs failed tailscaled RPCs (release gate 1), gives the
// controller the Xray generation (pid + start time) without any RPC, and
// counts established TCP flows for the utri drain.
//
// The root directory is injectable so the parsers run on fixture trees.
// Socket addresses in /proc/net/tcp are host-endian hex words; this package
// assumes a little-endian host (mipsle, arm64 and amd64 targets).
package hoststate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Host reads host state below Root ("" or "/" for the real system).
type Host struct {
	Root string
	// XrayConfig is the config path that identifies the production xray
	// process in /proc/<pid>/cmdline.
	XrayConfig string
}

// New returns a Host for the real system.
func New(xrayConfig string) *Host { return &Host{Root: "/", XrayConfig: xrayConfig} }

func (h *Host) path(p ...string) string { return filepath.Join(append([]string{h.Root}, p...)...) }

func (h *Host) pids() ([]string, error) {
	ents, err := os.ReadDir(h.path("proc"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// commLen is the kernel's comm truncation (TASK_COMM_LEN - 1).
const commLen = 15

// ProcAlive reports whether a process whose comm equals comm (truncated to
// the kernel's 15 characters) exists.
func (h *Host) ProcAlive(comm string) (bool, error) {
	if len(comm) > commLen {
		comm = comm[:commLen]
	}
	pids, err := h.pids()
	if err != nil {
		return false, err
	}
	for _, pid := range pids {
		b, err := os.ReadFile(h.path("proc", pid, "comm"))
		if err != nil {
			continue // exited meanwhile
		}
		if strings.TrimSpace(string(b)) == comm {
			return true, nil
		}
	}
	return false, nil
}

// IfaceUp reports whether the interface exists and is administratively up
// and not operationally down. A missing interface is (false, nil). Tunnel
// devices report operstate "unknown", which counts as up.
func (h *Host) IfaceUp(name string) (bool, error) {
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return false, fmt.Errorf("hoststate: bad interface name %q", name)
	}
	dir := h.path("sys", "class", "net", name)
	fl, err := os.ReadFile(filepath.Join(dir, "flags"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(string(fl)), "0x"), 16, 32)
	if err != nil {
		return false, fmt.Errorf("hoststate: %s flags: %w", name, err)
	}
	if v&0x1 == 0 { // IFF_UP
		return false, nil
	}
	if op, err := os.ReadFile(filepath.Join(dir, "operstate")); err == nil {
		switch strings.TrimSpace(string(op)) {
		case "down", "lowerlayerdown", "notpresent":
			return false, nil
		}
	}
	return true, nil
}

// BootID returns /proc/sys/kernel/random/boot_id.
func (h *Host) BootID() (string, error) {
	b, err := os.ReadFile(h.path("proc", "sys", "kernel", "random", "boot_id"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// XrayGen returns "pid:starttime" of the xray process started with the
// configured config path: the Xray generation (a pid reuse has a new
// starttime). It does one /proc scan and no RPC.
func (h *Host) XrayGen() (string, error) {
	if h.XrayConfig == "" {
		return "", errors.New("hoststate: xray config path not set")
	}
	pids, err := h.pids()
	if err != nil {
		return "", err
	}
	for _, pid := range pids {
		cmd, err := os.ReadFile(h.path("proc", pid, "cmdline"))
		if err != nil || !cmdlineIsXray(cmd, h.XrayConfig) {
			continue
		}
		st, err := os.ReadFile(h.path("proc", pid, "stat"))
		if err != nil {
			continue
		}
		ticks, err := ParseStatStart(string(st))
		if err != nil {
			return "", err
		}
		return pid + ":" + strconv.FormatUint(ticks, 10), nil
	}
	return "", errors.New("hoststate: xray process not found")
}

// cmdlineIsXray reports an argv whose program is named xray* and that holds
// config as an argument (separate or after "=").
func cmdlineIsXray(cmdline []byte, config string) bool {
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	if len(args) == 0 || !strings.HasPrefix(filepath.Base(args[0]), "xray") {
		return false
	}
	for _, a := range args[1:] {
		if a == config || strings.HasSuffix(a, "="+config) {
			return true
		}
	}
	return false
}

// ParseStatStart returns field 22 (starttime, clock ticks since boot) of a
// /proc/<pid>/stat line. The comm field may contain spaces and parentheses,
// so parsing starts after the LAST ')'.
func ParseStatStart(stat string) (uint64, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("hoststate: malformed stat: no ')'")
	}
	f := strings.Fields(stat[i+1:])
	// f[0] is field 3 (state); starttime is field 22, so f[19].
	if len(f) < 20 {
		return 0, errors.New("hoststate: malformed stat: too few fields")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// EstablishedTo counts ESTABLISHED TCP connections whose remote address is
// addr (the flows into a local listener, seen from the client side), from
// /proc/net/tcp and /proc/net/tcp6.
func (h *Host) EstablishedTo(addr netip.AddrPort) (int, error) {
	total, found := 0, false
	var firstErr error
	for _, name := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(h.path("proc", "net", name))
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		found = true
		n, err := CountEstablished(b, addr)
		if err != nil {
			return 0, err
		}
		total += n
	}
	if !found {
		if firstErr == nil {
			firstErr = errors.New("hoststate: /proc/net/tcp not found")
		}
		return 0, firstErr
	}
	return total, nil
}

// CountEstablished counts state-01 rows of a /proc/net/tcp{,6} table whose
// remote address equals addr (IPv4-mapped IPv6 matches the IPv4 form).
func CountEstablished(table []byte, addr netip.AddrPort) (int, error) {
	want := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	sc := bufio.NewScanner(bytes.NewReader(table))
	n := 0
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		if f[3] != "01" {
			continue
		}
		rem, err := parseSockAddr(f[2])
		if err != nil {
			return 0, err
		}
		if rem == want {
			n++
		}
	}
	return n, sc.Err()
}

// parseSockAddr decodes "0100007F:0438" (IPv4) or the 32-hex-digit IPv6 form;
// each 32-bit address word is little-endian on the supported hosts.
func parseSockAddr(s string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("hoststate: bad socket address %q", s)
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("hoststate: bad port in %q", s)
	}
	if len(host) != 8 && len(host) != 32 {
		return netip.AddrPort{}, fmt.Errorf("hoststate: bad address in %q", s)
	}
	var raw [16]byte
	words := len(host) / 8
	for w := 0; w < words; w++ {
		v, err := strconv.ParseUint(host[w*8:w*8+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("hoststate: bad address in %q", s)
		}
		raw[w*4], raw[w*4+1], raw[w*4+2], raw[w*4+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	var a netip.Addr
	if words == 1 {
		a = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	} else {
		a = netip.AddrFrom16(raw).Unmap()
	}
	return netip.AddrPortFrom(a, uint16(p)), nil
}

// InitScripts restarts services through their init.d scripts
// (`<Dir>/<name> restart`). It implements controller.ServiceRestarter.
type InitScripts struct{ Dir string }

// Restart runs the init script and returns its combined output on failure.
func (s InitScripts) Restart(ctx context.Context, service string) error {
	dir := s.Dir
	if dir == "" {
		dir = "/etc/init.d"
	}
	out, err := exec.CommandContext(ctx, filepath.Join(dir, service), "restart").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s restart: %w: %s", service, err, bytes.TrimSpace(out))
	}
	return nil
}
