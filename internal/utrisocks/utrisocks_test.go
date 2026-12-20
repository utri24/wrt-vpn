package utrisocks

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

type fakeLauncher struct {
	mu      sync.Mutex
	next    int
	err     error
	starts  int
	signals []string
	alive   map[int]chan struct{}
	root    string
	ignore  map[syscall.Signal]bool // signals the process ignores
	code    int                     // exit status reported through Handle.Exit
	stderr  string                  // stderr tail reported through Handle.Stderr
}

func newLauncher(root string) *fakeLauncher {
	return &fakeLauncher{next: 100, alive: map[int]chan struct{}{}, root: root, ignore: map[syscall.Signal]bool{}}
}

func (f *fakeLauncher) Start(path string, args []string) (Handle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Handle{}, f.err
	}
	f.next++
	f.starts++
	pid := f.next
	ch := make(chan struct{})
	f.alive[pid] = ch
	writeProc(f.root, pid, 5000+uint64(pid), "/usr/bin/ssh", append([]string{"ssh"}, args...))
	return Handle{PID: pid, Done: ch, Exit: func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.code },
		Stderr: func() string { f.mu.Lock(); defer f.mu.Unlock(); return f.stderr }}, nil
}

func (f *fakeLauncher) SignalGroup(pid int, sig syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signals = append(f.signals, fmt.Sprintf("%d:%d", pid, sig))
	if f.ignore[sig] {
		return nil
	}
	if ch, ok := f.alive[pid]; ok {
		close(ch)
		delete(f.alive, pid)
	}
	os.RemoveAll(filepath.Join(f.root, fmt.Sprint(pid)))
	return nil
}

func (f *fakeLauncher) sigs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.signals...)
}

func (f *fakeLauncher) startCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.starts }

func writeProc(root string, pid int, start uint64, exe string, args []string) {
	d := filepath.Join(root, fmt.Sprint(pid))
	os.MkdirAll(d, 0o755)
	pg := pid
	if v, ok := pgOverride.Load(pid); ok {
		pg = v.(int)
	}
	stat := fmt.Sprintf("%d (ssh) S 1 %d 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, pg, start)
	os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644)
	os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644)
	os.Remove(filepath.Join(d, "exe"))
	os.Symlink(exe, filepath.Join(d, "exe"))
}

// pgOverride maps pid to a process group id other than the pid itself.
var pgOverride sync.Map

// SignalPID signals one process only.
func (f *fakeLauncher) SignalPID(pid int, sig syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signals = append(f.signals, fmt.Sprintf("pid%d:%d", pid, sig))
	if f.ignore[sig] {
		return nil
	}
	if ch, ok := f.alive[pid]; ok {
		close(ch)
		delete(f.alive, pid)
	}
	os.RemoveAll(filepath.Join(f.root, fmt.Sprint(pid)))
	return nil
}

type fakeHost struct {
	mu sync.Mutex
	n  int
}

func (h *fakeHost) EstablishedTo(netip.AddrPort) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n, nil
}
func (h *fakeHost) set(n int) { h.mu.Lock(); h.n = n; h.mu.Unlock() }

type env struct {
	t    *testing.T
	clk  *clock.Fake
	l    *fakeLauncher
	host *fakeHost
	m    *Manager
	root string
	dir  string
	rdy  *bool
	mu   sync.Mutex
	okc  bool
}

func newEnv(t *testing.T, mut func(*Options)) *env {
	e := &env{t: t, clk: clock.NewFake(time.Unix(1e9, 0)), host: &fakeHost{}, okc: true}
	e.root, e.dir = t.TempDir(), t.TempDir()
	e.l = newLauncher(e.root)
	o := Options{Clock: e.clk, Launcher: e.l, Host: e.host, SocksAddr: "127.0.0.1:1089", User: "r-socks", Server: "1.2.3.4",
		Port: 22, Key: "/k", KnownHosts: "/kh", ReadyTimeout: 10 * time.Second, StopAfter: 600 * time.Second,
		DrainMax: 120 * time.Second, StateDir: e.dir, ProcRoot: e.root,
		ReadyCheck: func(string) error {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.okc {
				return nil
			}
			return errors.New("no listener")
		}}
	if mut != nil {
		mut(&o)
	}
	m, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	e.m = m
	t.Cleanup(func() { m.Close(); e.clk.Advance(time.Hour); m.wg.Wait() })
	return e
}

func (e *env) setReady(ok bool) { e.mu.Lock(); e.okc = ok; e.mu.Unlock() }

// settle lets goroutines run and fires timers by advancing d in small steps.
func (e *env) advance(d time.Duration) {
	for d > 0 {
		step := 200 * time.Millisecond
		if d > 20*time.Second {
			step = time.Second
		}
		if d > 1000*time.Second {
			step = 5 * time.Minute
		}
		if step > d {
			step = d
		}
		time.Sleep(time.Millisecond)
		e.clk.Advance(step)
		d -= step
	}
	time.Sleep(5 * time.Millisecond)
}

func (e *env) waitState(want string) {
	e.t.Helper()
	for i := 0; i < 400; i++ {
		if e.m.Status().State == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatalf("state %s, want %s", e.m.Status().State, want)
}

func (e *env) acquireReady(c Consumer, id string) {
	e.t.Helper()
	ch := e.m.Acquire(c, id)
	if ch == nil {
		return
	}
	for i := 0; i < 400; i++ {
		select {
		case err := <-ch:
			if err != nil {
				e.t.Fatal(err)
			}
			return
		default:
		}
		e.advance(200 * time.Millisecond)
	}
	e.t.Fatal("never ready")
}

func TestCountedLeases(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "tcp:sel")
	e.acquireReady(Ctl, "ctl")
	e.m.Release(TCP, "tcp:sel")
	e.advance(700 * time.Second)
	if st := e.m.Status(); st.State != StateReady || st.Leases != 1 {
		t.Fatalf("%+v", st)
	}
	e.acquireReady(Daily, "daily") // overlapping
	e.m.Release(Ctl, "ctl")
	e.advance(700 * time.Second)
	if e.m.Status().State != StateReady {
		t.Fatal("daily lease must keep session")
	}
	e.m.Release(Daily, "daily")
	e.advance(601 * time.Second)
	e.waitState(StateNone)
	if e.l.startCount() != 1 {
		t.Fatal("one launch expected")
	}
}

func TestPidfileFormat(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	b, _ := os.ReadFile(filepath.Join(e.dir, "utri.pid"))
	first := strings.Fields(string(b))[0]
	if first != fmt.Sprint(e.m.Status().PID) {
		t.Fatalf("pidfile %q", b)
	}
}

func TestBoundedDrainAndTermKill(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	e.host.set(3)
	e.l.ignore[syscall.SIGTERM] = true
	e.m.Release(TCP, "x")
	e.advance(601 * time.Second)
	e.waitState(StateDraining)
	e.advance(100 * time.Second)
	if len(e.l.sigs()) != 0 {
		t.Fatal("signalled before drain_max")
	}
	e.advance(20 * time.Second)
	e.waitState(StateStopping)
	if s := e.l.sigs(); len(s) != 1 || !strings.HasSuffix(s[0], fmt.Sprintf(":%d", syscall.SIGTERM)) {
		t.Fatalf("%v", s)
	}
	e.advance(5 * time.Second)
	e.waitState(StateNone)
	if s := e.l.sigs(); len(s) != 2 || !strings.HasSuffix(s[1], fmt.Sprintf(":%d", syscall.SIGKILL)) {
		t.Fatalf("%v", s)
	}
}

func TestDrainEndsWhenFlowsClose(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	e.host.set(2)
	e.m.Release(TCP, "x")
	e.advance(601 * time.Second)
	e.waitState(StateDraining)
	e.host.set(0)
	e.advance(2 * time.Second)
	e.waitState(StateNone)
}

func TestReacquireDuringDrain(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	e.host.set(1)
	e.m.Release(TCP, "x")
	e.advance(601 * time.Second)
	e.waitState(StateDraining)
	if ch := e.m.Acquire(Ctl, "ctl"); ch != nil {
		t.Fatal("drain reacquire is ready now")
	}
	e.host.set(0)
	e.advance(200 * time.Second)
	if st := e.m.Status(); st.State != StateReady || st.Leases != 1 {
		t.Fatalf("%+v", st)
	}
	if e.l.startCount() != 1 || len(e.l.sigs()) != 0 {
		t.Fatal("no restart expected")
	}
}

func TestReacquireAfterTermNoDuplicate(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	e.l.ignore[syscall.SIGTERM] = true
	e.m.Release(TCP, "x")
	e.advance(601 * time.Second)
	e.waitState(StateStopping)
	ch := e.m.Acquire(TCP, "x")
	if ch == nil {
		t.Fatal("must wait")
	}
	if e.l.startCount() != 1 {
		t.Fatal("second process while first alive")
	}
	e.advance(5 * time.Second) // KILL -> exit -> relaunch
	for i := 0; i < 100; i++ {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatal(err)
			}
			if e.l.startCount() != 2 {
				t.Fatalf("starts %d", e.l.startCount())
			}
			return
		default:
			e.advance(200 * time.Millisecond)
		}
	}
	t.Fatal("not relaunched")
}

func TestReadyTimeout(t *testing.T) {
	e := newEnv(t, nil)
	e.setReady(false)
	ch := e.m.Acquire(TCP, "x")
	var err error
	for i := 0; i < 100 && err == nil; i++ {
		select {
		case err = <-ch:
		default:
			e.advance(200 * time.Millisecond)
		}
	}
	if !errors.Is(err, ErrReadyTimeout) {
		t.Fatalf("err %v", err)
	}
	e.waitState(StateNone)
	if e.l.startCount() != 1 {
		t.Fatal("must not relaunch by itself")
	}
}

func TestLaunchError(t *testing.T) {
	e := newEnv(t, nil)
	e.l.err = errors.New("no such file")
	err := <-e.m.Acquire(TCP, "x")
	if err == nil || !strings.Contains(err.Error(), "launch") {
		t.Fatal(err)
	}
}

func TestUnexpectedExit(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(TCP, "x")
	pid := e.m.Status().PID
	e.l.SignalGroup(pid, syscall.SIGKILL)
	e.waitState(StateNone)
	e.acquireReady(TCP, "x") // relaunch on demand
	if e.l.startCount() != 2 {
		t.Fatal("expected relaunch")
	}
}

func (e *env) plantSSH(pid int, start uint64) {
	args := append([]string{"ssh"}, e.m.Args()...)
	writeProc(e.root, pid, start, "/usr/bin/ssh", args)
}

func (e *env) plantPidfile(pid int, start uint64) {
	p, _ := readProc(e.root, pid)
	writePidfile(filepath.Join(e.dir, "utri.pid"), pidRec{pid, start, p.exe, p.hash})
}

func TestAdoptAndReconcileBlocksIdle(t *testing.T) {
	e := newEnv(t, nil)
	// The fake /proc stat reports parent PID 1: the prior owner is gone.
	e.plantSSH(900, 77)
	e.plantPidfile(900, 77)
	if err := e.m.Start(); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Second)
	if st := e.m.Status(); st.PID != 900 || st.State != StateReady {
		t.Fatalf("%+v", st)
	}
	e.advance(700 * time.Second) // no idle timer before Reconcile
	if e.m.Status().State != StateReady {
		t.Fatal("idle stop before reconcile")
	}
	e.m.Reconcile("utri-ssh", "")
	e.advance(700 * time.Second)
	if st := e.m.Status(); st.State != StateReady || st.Leases != 1 {
		t.Fatalf("%+v", st)
	}
	if e.l.startCount() != 0 {
		t.Fatal("adopted, not launched")
	}
}

func TestAdoptedWithoutSelectionsStopsAfterIdle(t *testing.T) {
	e := newEnv(t, nil)
	e.plantSSH(900, 77)
	e.plantPidfile(900, 77)
	e.m.Start()
	e.advance(time.Second)
	e.m.Reconcile("", "")
	e.advance(601 * time.Second)
	if s := e.l.sigs(); len(s) == 0 || s[0] != fmt.Sprintf("900:%d", syscall.SIGTERM) {
		t.Fatalf("%v", s)
	}
}

func TestAdoptedExitDetected(t *testing.T) {
	e := newEnv(t, nil)
	e.plantSSH(900, 77)
	e.plantPidfile(900, 77)
	e.m.Start()
	e.advance(time.Second)
	e.m.Reconcile("utri-ssh", "")
	os.RemoveAll(filepath.Join(e.root, "900"))
	e.advance(2 * time.Second)
	e.waitState(StateNone)
}

func TestStrayKilled(t *testing.T) {
	e := newEnv(t, nil)
	e.plantSSH(900, 77)
	e.plantPidfile(900, 78) // starttime mismatch: pid reuse / foreign
	e.l.alive[900] = make(chan struct{})
	if err := e.m.Start(); err != nil {
		t.Fatal(err)
	}
	if s := e.l.sigs(); len(s) == 0 || s[0] != fmt.Sprintf("900:%d", syscall.SIGTERM) {
		t.Fatalf("%v", s)
	}
	if e.m.Status().State != StateNone {
		t.Fatal("stray must not be adopted")
	}
}

func TestV1EnabledRefuses(t *testing.T) {
	glob := filepath.Join(t.TempDir(), "S*utri-socks")
	e := newEnv(t, func(o *Options) { o.V1Glob = glob })
	os.WriteFile(strings.Replace(glob, "S*", "S99", 1), nil, 0o644)
	e.plantSSH(900, 77)
	if err := e.m.Start(); !errors.Is(err, ErrV1Enabled) {
		t.Fatalf("%v", err)
	}
	if len(e.l.sigs()) != 0 {
		t.Fatal("must not kill v1")
	}
	if err := <-e.m.Acquire(TCP, "x"); !errors.Is(err, ErrV1Enabled) {
		t.Fatalf("%v", err)
	}
	if e.l.startCount() != 0 {
		t.Fatal("must not launch")
	}
}

func TestShadowPassive(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Shadow = true })
	if err := <-e.m.Acquire(TCP, "x"); !errors.Is(err, ErrShadow) {
		t.Fatalf("%v", err)
	}
	e.plantSSH(900, 77)
	if err := e.m.Start(); err != nil {
		t.Fatal(err)
	}
	if err := <-e.m.Acquire(TCP, "x"); err != nil {
		t.Fatal(err)
	}
	e.m.Release(TCP, "x")
	e.m.Reconcile("utri-ssh", "utri-ssh")
	e.advance(2000 * time.Second)
	if st := e.m.Status(); st.State != StateReady || st.PID != 900 {
		t.Fatalf("%+v", st)
	}
	if e.l.startCount() != 0 || len(e.l.sigs()) != 0 {
		t.Fatal("shadow mutated")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "utri.pid")); err == nil {
		t.Fatal("shadow wrote pidfile")
	}
}

func TestDailyDoesNotStopHeldSession(t *testing.T) {
	e := newEnv(t, nil)
	e.acquireReady(Ctl, "ctl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan struct{}, 4)
	go e.m.RunDaily(ctx, rand.New(rand.NewSource(1)), func(context.Context) error { ran <- struct{}{}; return nil })
	e.advance(DailyPeriod + DailyJitter)
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("daily did not run")
	}
	time.Sleep(10 * time.Millisecond)
	if st := e.m.Status(); st.State != StateReady || st.Leases != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestDailyRetry(t *testing.T) {
	e := newEnv(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := make(chan struct{}, 8)
	go e.m.RunDaily(ctx, rand.New(rand.NewSource(1)), func(context.Context) error {
		n <- struct{}{}
		if len(n) < 2 {
			return errors.New("probe failed")
		}
		return nil
	})
	e.advance(DailyPeriod + DailyJitter)
	e.advance(DailyRetry + time.Minute)
	time.Sleep(20 * time.Millisecond)
	if len(n) != 2 {
		t.Fatalf("runs %d", len(n))
	}
}

func TestAcquireErrorTyping(t *testing.T) {
	t.Run("launch-error-local", func(t *testing.T) {
		e := newEnv(t, nil)
		e.l.err = errors.New("fork/exec /usr/bin/ssh: no such file or directory")
		if err := <-e.m.Acquire(TCP, "x"); !IsLocal(err) {
			t.Fatalf("not local: %v", err)
		}
	})
	t.Run("key-missing-local", func(t *testing.T) {
		e := newEnv(t, func(o *Options) {
			o.KeyCheck = func(string) error { return os.ErrNotExist }
		})
		err := <-e.m.Acquire(TCP, "x")
		if !IsLocal(err) || e.l.startCount() != 0 {
			t.Fatalf("err %v starts %d", err, e.l.startCount())
		}
	})
	t.Run("pidfile-error-local", func(t *testing.T) {
		e := newEnv(t, func(o *Options) {
			f := filepath.Join(t.TempDir(), "file")
			os.WriteFile(f, nil, 0o644)
			o.StateDir = filepath.Join(f, "sub") // a file in the path: MkdirAll fails
		})
		err := <-e.m.Acquire(TCP, "x")
		if !IsLocal(err) {
			t.Fatalf("not local: %v", err)
		}
		e.waitState(StateNone)
	})
	t.Run("v1-enabled-local", func(t *testing.T) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "S99utri-socks"), nil, 0o644)
		e := newEnv(t, func(o *Options) { o.V1Glob = filepath.Join(dir, "S*utri-socks") })
		err := <-e.m.Acquire(TCP, "x")
		if !IsLocal(err) || !errors.Is(err, ErrV1Enabled) {
			t.Fatalf("err %v", err)
		}
	})
	exit := func(t *testing.T, code int) error {
		e := newEnv(t, nil)
		e.setReady(false)
		e.l.mu.Lock()
		e.l.code = code
		e.l.mu.Unlock()
		ch := e.m.Acquire(TCP, "x")
		e.waitState(StateStarting)
		e.l.SignalGroup(e.m.Status().PID, syscall.SIGKILL)
		return <-ch
	}
	t.Run("exit-255-remote", func(t *testing.T) {
		if err := exit(t, 255); IsLocal(err) || !errors.Is(err, ErrExited) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("exit-255-host-key", func(t *testing.T) {
		// M2: still remote (path) evidence, but told apart as a host-key failure.
		e := newEnv(t, nil)
		e.setReady(false)
		e.l.mu.Lock()
		e.l.code = 255
		e.l.stderr = "No ED25519 host key is known for [203.0.113.10]:8080 and you have requested strict checking.\nHost key verification failed."
		e.l.mu.Unlock()
		ch := e.m.Acquire(TCP, "x")
		e.waitState(StateStarting)
		e.l.SignalGroup(e.m.Status().PID, syscall.SIGKILL)
		err := <-ch
		if IsLocal(err) || !IsHostKey(err) || !errors.Is(err, ErrExited) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("known-hosts-missing-local", func(t *testing.T) {
		e := newEnv(t, func(o *Options) {
			o.KnownHosts = "/nonexistent/known_hosts"
			o.KnownHostsCheck = CheckReadableFile
		})
		err := <-e.m.Acquire(TCP, "x")
		if !IsLocal(err) || IsHostKey(err) || e.l.startCount() != 0 {
			t.Fatalf("err %v starts %d", err, e.l.startCount())
		}
	})
	t.Run("exit-1-local", func(t *testing.T) {
		if err := exit(t, 1); !IsLocal(err) || !errors.Is(err, ErrExited) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("ready-timeout-remote", func(t *testing.T) {
		e := newEnv(t, nil)
		e.setReady(false)
		ch := e.m.Acquire(TCP, "x")
		var err error
		for i := 0; i < 100 && err == nil; i++ {
			select {
			case err = <-ch:
			default:
				e.advance(200 * time.Millisecond)
			}
		}
		if IsLocal(err) || !errors.Is(err, ErrReadyTimeout) {
			t.Fatalf("err %v", err)
		}
	})
}

// R2-F5: the init stop hook must parse the multi-field pidfile the manager writes.
func TestReview2_F5_InitStopParsesPidfile(t *testing.T) {
	h := newInitHarness(t)
	h.fakeProc("ssh", 12345, []string{"ssh", "-4NT", "-D", "127.0.0.1:1088", "u@h"})
	h.run()
	select {
	case <-h.exited:
	case <-time.After(8 * time.Second):
		t.Fatal("init stop did not terminate the process")
	}
	if _, err := os.Stat(h.pf); err == nil {
		t.Fatal("pidfile not removed")
	}
	// a pidfile whose first field is not a pid must not signal anything
	os.WriteFile(h.pf, []byte("junk 1 - x\n"), 0o644)
	h.run()
}

// PA-F8: the init stop hook must not signal a recycled pid.
func TestPA_F8_InitStopRefusesRecycledPid(t *testing.T) {
	cases := []struct {
		name  string
		comm  string
		start uint64 // /proc starttime (pidfile has 12345)
		args  []string
	}{
		{"starttime-differs", "ssh", 99999, []string{"ssh", "-D", "127.0.0.1:1088", "u@h"}},
		{"not-ssh", "sleep", 12345, []string{"sleep", "60"}},
		{"other-ssh-no-D", "ssh", 12345, []string{"ssh", "-N", "-R", "2401:localhost:22", "m@h"}},
		{"other-D-addr", "ssh", 12345, []string{"ssh", "-D", "127.0.0.1:9999", "u@h"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newInitHarness(t)
			h.fakeProc(c.comm, c.start, c.args)
			h.run()
			select {
			case <-h.exited:
				t.Fatal("unrelated process was signalled")
			case <-time.After(300 * time.Millisecond):
			}
			if _, err := os.Stat(h.pf); err == nil {
				t.Fatal("stale pidfile kept")
			}
		})
	}
	// -D<addr> in one argument is also ours.
	h := newInitHarness(t)
	h.fakeProc("ssh", 12345, []string{"ssh", "-D127.0.0.1:1088", "u@h"})
	h.run()
	select {
	case <-h.exited:
	case <-time.After(8 * time.Second):
		t.Fatal("own ssh not stopped")
	}
}

type initHarness struct {
	t              *testing.T
	pf, conf, root string
	pid            int
	script         string
	exited         chan struct{}
}

func newInitHarness(t *testing.T) *initHarness {
	src, err := os.ReadFile("../../tooling/templates/wrt-priority-v2/wrt-priority2.init")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	i := strings.Index(text, "_stop_log() {")
	if i < 0 {
		t.Fatal("no stop hook")
	}
	dir := t.TempDir()
	h := &initHarness{t: t, root: filepath.Join(dir, "proc"), pf: filepath.Join(dir, "utri.pid"), conf: filepath.Join(dir, "cfg.json"), exited: make(chan struct{})}
	os.WriteFile(h.conf, []byte(`{"utri": {"socks_addr": "127.0.0.1:1088", "host": "x"}}`), 0o644)
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait(); close(h.exited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	h.pid = cmd.Process.Pid
	h.script = fmt.Sprintf("UTRI_PIDFILE=%q\nPROC_ROOT=%q\nCONF=%q\n%s\nstop_service\n", h.pf, h.root, h.conf, text[i:])
	return h
}

// fakeProc plants /proc/<pid> files and a pidfile with starttime 12345.
func (h *initHarness) fakeProc(comm string, start uint64, args []string) {
	d := filepath.Join(h.root, fmt.Sprint(h.pid))
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
	stat := fmt.Sprintf("%d (%s) S 1 %d 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", h.pid, comm, h.pid, start)
	os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644)
	os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644)
	if err := writePidfile(h.pf, pidRec{h.pid, 12345, "abcd", "/usr/bin/ssh"}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *initHarness) run() {
	if out, err := exec.Command("sh", "-c", h.script).CombinedOutput(); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
}

func TestInitRestartPreservesSession(t *testing.T) {
	h := newInitHarness(t)
	h.fakeProc("ssh", 12345, []string{"ssh", "-D", "127.0.0.1:1088", "u@h"})
	h.script = "action=restart\n" + h.script
	h.run()
	if _, err := os.Stat(h.pf); err != nil {
		t.Fatalf("restart removed adoption pidfile: %v", err)
	}
	select {
	case <-h.exited:
		t.Fatal("restart killed session")
	default:
	}
}

// R2-F6: an adopted session is not ready until the listener answers.
func TestReview2_F6_AdoptionRequiresReadiness(t *testing.T) {
	e := newEnv(t, nil)
	e.setReady(false)
	e.plantSSH(900, 77)
	e.plantPidfile(900, 77)
	if err := e.m.Start(); err != nil {
		t.Fatal(err)
	}
	e.advance(5 * time.Second)
	if st := e.m.Status(); st.State == StateReady {
		t.Fatalf("ready without listener: %+v", st)
	}
	e.advance(20 * time.Second) // past ReadyTimeout
	e.waitState(StateNone)
	if s := e.l.sigs(); len(s) == 0 || s[0] != fmt.Sprintf("900:%d", syscall.SIGTERM) {
		t.Fatalf("%v", s)
	}
	e.setReady(true)
	e.acquireReady(TCP, "x")
	if e.l.startCount() != 1 {
		t.Fatal("expected relaunch on next acquire")
	}
}

// R2-F7: a stray that does not lead a process group is signalled directly,
// and a survivor is reported.
func TestReview2_F7_StrayNotGroupLeader(t *testing.T) {
	e := newEnv(t, nil)
	pgOverride.Store(900, 1)
	defer pgOverride.Delete(900)
	e.plantSSH(900, 77)
	e.l.alive[900] = make(chan struct{})
	if err := e.m.Start(); err != nil {
		t.Fatal(err)
	}
	for _, s := range e.l.sigs() {
		if strings.HasPrefix(s, "900:") {
			t.Fatalf("group signal for non-leader: %v", e.l.sigs())
		}
	}
	if _, err := readProc(e.root, 900); err == nil {
		t.Fatal("stray still present")
	}
}

func TestReview2_F7_StraySurvivorIsError(t *testing.T) {
	e := newEnv(t, nil)
	e.l.ignore[syscall.SIGTERM] = true
	e.l.ignore[syscall.SIGKILL] = true
	e.plantSSH(900, 77)
	if err := e.m.Start(); err == nil {
		t.Fatal("expected error for surviving stray")
	}
}

// FIN-F9: v1 refusal must not depend on a visible ssh process.
func TestFinal_F9_V1RefusalWithoutProcess(t *testing.T) {
	glob := filepath.Join(t.TempDir(), "S*utri-socks")
	e := newEnv(t, func(o *Options) { o.V1Glob = glob })
	os.WriteFile(strings.Replace(glob, "S*", "S99", 1), nil, 0o644)
	if err := e.m.Start(); !errors.Is(err, ErrV1Enabled) {
		t.Fatalf("init entry, no process: %v", err)
	}
	running := true
	e2 := newEnv(t, func(o *Options) {
		o.V1Glob = filepath.Join(t.TempDir(), "S*utri-socks")
		o.V1Running = func() bool { return running }
	})
	if err := e2.m.Start(); !errors.Is(err, ErrV1Enabled) {
		t.Fatalf("procd running, no process: %v", err)
	}
	running = false
	if err := e2.m.Start(); err != nil {
		t.Fatal(err)
	}
}

func TestArgsNonDefaultPortKeepsHostKeyAlias(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Port = 8080 })
	a := strings.Join(e.m.Args(), " ")
	for _, want := range []string{"-p 8080", "HostKeyAlias=1.2.3.4", "StrictHostKeyChecking=yes"} {
		if !strings.Contains(a, want) {
			t.Fatalf("args lack %q: %s", want, a)
		}
	}
}

func TestPA_F7_ExecLauncherCapturesStderr(t *testing.T) {
	h, err := ExecLauncher{}.Start("/bin/sh", []string{"-c", "echo 'Address already in use' >&2; exit 255"})
	if err != nil {
		t.Fatal(err)
	}
	<-h.Done
	if h.Exit() != 255 || !SSHStderrLocal(h.Stderr()) {
		t.Fatalf("exit %d stderr %q", h.Exit(), h.Stderr())
	}
}
