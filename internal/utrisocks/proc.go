package utrisocks

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/utri24/wrt-vpn/internal/hoststate"
)

type procInfo struct {
	pid   int
	pgid  int
	start uint64
	exe   string
	hash  string
	args  []string
}

// statPgrp returns the process group id (field 5) from /proc/<pid>/stat.
func statPgrp(stat string) (int, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, fmt.Errorf("utrisocks: malformed stat")
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 3 {
		return 0, fmt.Errorf("utrisocks: malformed stat")
	}
	return strconv.Atoi(f[2])
}

func readProc(root string, pid int) (procInfo, error) {
	d := filepath.Join(root, strconv.Itoa(pid))
	st, err := os.ReadFile(filepath.Join(d, "stat"))
	if err != nil {
		return procInfo{}, err
	}
	start, err := hoststate.ParseStatStart(string(st))
	if err != nil {
		return procInfo{}, err
	}
	p := procInfo{pid: pid, start: start}
	p.pgid, _ = statPgrp(string(st))
	if cl, err := os.ReadFile(filepath.Join(d, "cmdline")); err == nil {
		h := sha256.Sum256(cl)
		p.hash = hex.EncodeToString(h[:8])
		p.args = strings.Split(strings.TrimRight(string(cl), "\x00"), "\x00")
	}
	p.exe, _ = os.Readlink(filepath.Join(d, "exe"))
	return p, nil
}

// scan finds ssh processes with -D <socks addr> and user@host.
func (m *Manager) scan() []procInfo {
	ents, err := os.ReadDir(m.o.ProcRoot)
	if err != nil {
		return nil
	}
	var out []procInfo
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, err := readProc(m.o.ProcRoot, pid)
		if err != nil || len(p.args) == 0 || filepath.Base(p.args[0]) != "ssh" {
			continue
		}
		if m.matches(p.args) {
			out = append(out, p)
		}
	}
	return out
}

func (m *Manager) matches(args []string) bool {
	var d, t bool
	for i, a := range args[1:] {
		if a == m.target() {
			t = true
		}
		if a == "-D"+m.o.SocksAddr || (a == "-D" && i+2 < len(args) && args[i+2] == m.o.SocksAddr) {
			d = true
		}
	}
	return d && t
}

type pidRec struct {
	pid   int
	start uint64
	exe   string
	hash  string
}

// The first token of the file is the bare pid (the procd init reads it).
func writePidfile(path string, r pidRec) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf("%d %d %s %s\n", r.pid, r.start, orDash(r.hash), r.exe)), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func readPidfile(path string) (*pidRec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := strings.SplitN(strings.TrimSpace(string(b)), " ", 4)
	if len(f) < 4 {
		return nil, fmt.Errorf("utrisocks: short pidfile")
	}
	pid, e1 := strconv.Atoi(f[0])
	st, e2 := strconv.ParseUint(f[1], 10, 64)
	if e1 != nil || e2 != nil {
		return nil, fmt.Errorf("utrisocks: bad pidfile")
	}
	h := f[2]
	if h == "-" {
		h = ""
	}
	return &pidRec{pid, st, f[3], h}, nil
}

// ExecLauncher is the real Launcher: own process group, no Pdeathsig.
type ExecLauncher struct{}

// Start implements Launcher.
func (ExecLauncher) Start(path string, args []string) (Handle, error) {
	cmd := exec.Command(path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	tail := &tailBuffer{}
	cmd.Stderr = tail
	if err := cmd.Start(); err != nil {
		return Handle{}, err
	}
	done := make(chan struct{})
	var code atomic.Int32
	go func() {
		_ = cmd.Wait()
		code.Store(int32(cmd.ProcessState.ExitCode()))
		close(done)
	}()
	return Handle{PID: cmd.Process.Pid, Done: done, Exit: func() int { return int(code.Load()) }, Stderr: tail.String}, nil
}

// SignalGroup implements Launcher.
func (ExecLauncher) SignalGroup(pid int, sig syscall.Signal) error {
	return syscall.Kill(-pid, sig)
}

// SignalPID signals exactly one process (strays that do not lead a group).
func (ExecLauncher) SignalPID(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}
