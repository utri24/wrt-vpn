// Package utrisocks is the utri-socks ssh session manager (plan section 2.7,
// task G3): counted leases, bounded drain, TERM then KILL on the process
// group, adopt-or-kill after a controller restart. ssh runs in its own
// process group with no parent-death signal, so a controller crash does not
// cut flows.
package utrisocks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

// Consumer is a lease holder.
type Consumer string

// Consumers.
const (
	TCP     Consumer = "tcp"
	Ctl     Consumer = "ctl"
	Probe   Consumer = "probe"
	Daily   Consumer = "daily"
	Prewarm Consumer = "prewarm"
)

// PathTag is the balancer outbound tag that needs the session.
const PathTag = "utri-ssh"

// Lease ids the planner uses for the selection leases (Reconcile rebuilds them).
const (
	TCPSelID = "tcp:sel"
	CtlID    = "ctl"
)

// Session states.
const (
	StateNone     = "none"
	StateStarting = "starting"
	StateReady    = "ready"
	StateDraining = "draining"
	StateStopping = "stopping"
)

// Timing.
const (
	KillAfter    = 5 * time.Second
	drainPoll    = time.Second
	readyPoll    = 200 * time.Millisecond
	adoptedPoll  = time.Second
	greetTimeout = time.Second
)

// Errors.
var (
	ErrReadyTimeout = errors.New("utri-socks: not ready in time")
	ErrExited       = errors.New("utri-socks: ssh exited")
	ErrV1Enabled    = errors.New("utri-socks: v1 procd service is enabled; refusing to start (stop and disable it first)")
	ErrShadow       = errors.New("utri-socks: shadow mode: no v1 session observed")
	ErrClosed       = errors.New("utri-socks: closed")
	// ErrLocal marks an acquire failure that happened on this host before
	// any evidence about the Utri path existed (ssh binary or key missing,
	// permission, refused start, pidfile write error). It is not a path
	// failure: errors.Is(err, ErrLocal) selects it. Everything else that
	// fails an acquisition (ssh exits 255 = connection or authentication
	// failure, ready timeout with the process alive) is remote evidence.
	ErrLocal = errors.New("utri-socks: local error")
	// ErrHostKey marks an ssh exit caused by host-key verification ("Host key
	// verification failed"): a changed or unknown server key. It stays path
	// evidence (interception or a rebuilt relay) but is told apart so the
	// owner can back off and alert; errors.Is(err, ErrHostKey) selects it.
	ErrHostKey = errors.New("utri-socks: host key verification failed")
)

// IsHostKey reports whether err is a host-key verification failure.
func IsHostKey(err error) bool { return errors.Is(err, ErrHostKey) }

// IsLocal reports whether err is a local (non-path) acquire failure.
func IsLocal(err error) bool { return errors.Is(err, ErrLocal) }

func local(err error) error { return fmt.Errorf("%w: %w", ErrLocal, err) }

// SSHRemoteExit is ssh's exit status for connection and authentication
// failures; any other positive status from the starting session is local
// (usage, configuration or exec failure).
const SSHRemoteExit = 255

// Handle is a started process. Done is closed when it exits.
type Handle struct {
	PID  int
	Done <-chan struct{}
	// Exit returns the exit status once Done is closed (-1 when killed by a
	// signal). Nil means unknown, which is treated as remote evidence.
	Exit func() int
	// Stderr returns a bounded tail of the child's stderr (nil when not
	// captured). It classifies exit 255, which is ambiguous.
	Stderr func() string
}

// Launcher starts ssh and signals its process group.
type Launcher interface {
	Start(path string, args []string) (Handle, error)
	// SignalGroup sends sig to the process group led by pid.
	SignalGroup(pid int, sig syscall.Signal) error
}

// Host is the part of hoststate the manager uses.
type Host interface {
	EstablishedTo(addr netip.AddrPort) (int, error)
}

// Options configure a Manager.
type Options struct {
	Clock    clock.Clock
	Launcher Launcher
	Host     Host
	Shadow   bool

	SocksAddr    string
	User, Server string // account and host: user@host
	Port         int
	Key          string
	KnownHosts   string
	SSHPath      string // default /usr/bin/ssh
	ReadyTimeout time.Duration
	StopAfter    time.Duration
	DrainMax     time.Duration

	StateDir string // pidfile <StateDir>/utri.pid
	ProcRoot string // default /proc
	// V1Glob is a glob (e.g. /etc/rc.d/S*utri-socks) matching the enabled v1
	// procd service; empty disables the check.
	V1Glob string
	// V1Running reports whether the v1 procd service is running; nil uses
	// ubus (only consulted when V1Glob is set).
	V1Running func() bool
	// ReadyCheck probes the listener and SOCKS5 greeting; default dials.
	ReadyCheck func(addr string) error
	// KeyCheck verifies the identity file before launch; an error is a local
	// failure. Nil skips the check.
	KeyCheck func(path string) error
	// KnownHostsCheck verifies the known_hosts file before launch (missing or
	// unreadable is a local failure, never evidence about the path). Nil
	// skips the check; the real launcher always checks the file.
	KnownHostsCheck func(path string) error
	Log             func(format string, args ...any)
}

type lease struct {
	c  Consumer
	id string
}

type waiter struct{ ch chan error }

// Status is a snapshot.
type Status struct {
	PID       int
	State     string
	Leases    int
	OpenFlows int
	Since     time.Time
	// LastEndPlanned is true when the previous session ended because the
	// manager itself stopped it (idle timer, StopNow); false when it died on
	// its own or was killed from outside. Cleared at the next launch.
	LastEndPlanned bool
}

// Manager is safe for concurrent use.
type Manager struct {
	o    Options
	addr netip.AddrPort

	mu          sync.Mutex
	state       string
	since       time.Time
	pid         int
	done        <-chan struct{}
	leases      map[lease]struct{}
	waiters     []chan error
	bg          chan struct{} // cancels the current timer activity (idle/drain)
	rdy         chan struct{} // cancels the readiness goroutine
	noRelaunch  bool
	lastPlanned bool // the last session ended through stop() (planned), not by itself
	awaiting    bool // adopted, leases not yet rebuilt
	closed      bool
	wg          sync.WaitGroup
}

// New returns a Manager. Call Start before use.
func New(o Options) (*Manager, error) {
	if o.SSHPath == "" {
		o.SSHPath = "/usr/bin/ssh"
	}
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	if o.ReadyCheck == nil {
		o.ReadyCheck = socksGreeting
	}
	ap, err := netip.ParseAddrPort(o.SocksAddr)
	if err != nil {
		return nil, fmt.Errorf("utrisocks: socks addr: %w", err)
	}
	m := &Manager{o: o, addr: ap, state: StateNone, since: o.Clock.Now(), leases: map[lease]struct{}{}}
	return m, nil
}

func (m *Manager) target() string { return m.o.User + "@" + m.o.Server }

func (m *Manager) pidfile() string { return filepath.Join(m.o.StateDir, "utri.pid") }

// Args builds the ssh command line (the v1 option set).
func (m *Manager) Args() []string {
	a := []string{"-F", "/dev/null", "-4NT"}
	if m.o.Port != 0 && m.o.Port != 22 {
		a = append(a, "-p", fmt.Sprint(m.o.Port))
	}
	a = append(a, "-i", m.o.Key,
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ExitOnForwardFailure=yes",
		"-o", "UserKnownHostsFile="+m.o.KnownHosts,
		"-o", "HostKeyAlias="+m.o.Server, // a bare-host known_hosts entry matches any relay port
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlgorithms=ssh-ed25519",
		"-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
		"-D", m.o.SocksAddr, m.target())
	return a
}

// Start performs adopt-or-kill. In shadow mode it does nothing.
func (m *Manager) Start() error {
	if m.o.Shadow {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v1Enabled() { // independent of any visible ssh process
		return ErrV1Enabled
	}
	procs := m.scan()
	if len(procs) == 0 {
		return nil
	}
	pf, _ := readPidfile(m.pidfile())
	var adopted bool
	var firstErr error
	for _, p := range procs {
		if !adopted && pf != nil && pf.pid == p.pid && pf.start == p.start && pf.exe == p.exe && pf.hash == p.hash {
			m.adopt(p)
			adopted = true
			continue
		}
		m.o.Log("utri-socks: killing stray ssh pid %d", p.pid)
		if err := m.kill(p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) v1Enabled() bool {
	if m.o.V1Glob == "" {
		return false
	}
	if g, _ := filepath.Glob(m.o.V1Glob); len(g) > 0 {
		return true
	}
	if m.o.V1Running != nil {
		return m.o.V1Running()
	}
	return v1ProcdRunning()
}

// v1ProcdRunning asks procd whether the v1 utri-socks service has a running
// instance; any error (no ubus) means not running.
func v1ProcdRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ubus", "call", "service", "list", `{"name":"utri-socks"}`).Output()
	if err != nil {
		return false
	}
	var v map[string]struct {
		Instances map[string]struct {
			Running bool `json:"running"`
		} `json:"instances"`
	}
	if json.Unmarshal(out, &v) != nil {
		return false
	}
	for _, svc := range v {
		for _, in := range svc.Instances {
			if in.Running {
				return true
			}
		}
	}
	return false
}

// pidSignaler is implemented by launchers that can signal a single process.
type pidSignaler interface {
	SignalPID(pid int, sig syscall.Signal) error
}

// signalStray signals the process itself, and its group only when it leads one.
func (m *Manager) signalStray(p procInfo, sig syscall.Signal) {
	if p.pgid == p.pid {
		_ = m.o.Launcher.SignalGroup(p.pid, sig)
		return
	}
	if ps, ok := m.o.Launcher.(pidSignaler); ok {
		_ = ps.SignalPID(p.pid, sig)
	}
}

func (m *Manager) strayGone(p procInfo) bool {
	cur, err := readProc(m.o.ProcRoot, p.pid)
	return err != nil || cur.start != p.start
}

// kill terminates a stray: TERM, then KILL, and confirms the exit.
func (m *Manager) kill(p procInfo) error {
	m.signalStray(p, syscall.SIGTERM)
	for i := 0; i < 10; i++ {
		if m.strayGone(p) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	m.signalStray(p, syscall.SIGKILL)
	for i := 0; i < 20; i++ {
		if m.strayGone(p) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("utrisocks: stray ssh pid %d survived TERM and KILL", p.pid)
}

func (m *Manager) adopt(p procInfo) {
	done := make(chan struct{})
	m.pid, m.done = p.pid, done
	// Not ready until the listener is bound and answers a SOCKS5 greeting;
	// a failing check kills the session like a fresh launch would.
	m.setState(StateStarting)
	m.awaiting = true
	m.wg.Add(1)
	go m.poll(p, done)
	m.watch(p.pid, done, nil, nil)
	rdy := make(chan struct{})
	m.rdy = rdy
	m.wg.Add(1)
	go m.awaitReady(p.pid, rdy)
	m.o.Log("utri-socks: adopted pid %d", p.pid)
}

// poll observes a non-child process by pid and starttime.
func (m *Manager) poll(p procInfo, done chan struct{}) {
	defer m.wg.Done()
	t := m.o.Clock.NewTimer(adoptedPoll)
	defer t.Stop()
	for {
		<-t.C()
		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if closed {
			return
		}
		cur, err := readProc(m.o.ProcRoot, p.pid)
		if err != nil || cur.start != p.start {
			close(done)
			return
		}
		t.Reset(adoptedPoll)
	}
}

func (m *Manager) setState(s string) { m.state = s; m.since = m.o.Clock.Now() }

// Acquire takes a lease. The channel yields nil when ready; nil channel means
// ready now.
func (m *Manager) Acquire(c Consumer, id string) <-chan error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.o.Shadow {
		ch := make(chan error, 1)
		if len(m.scan()) > 0 {
			ch <- nil
		} else {
			ch <- ErrShadow
		}
		return ch
	}
	if m.closed {
		ch := make(chan error, 1)
		ch <- ErrClosed
		return ch
	}
	m.leases[lease{c, id}] = struct{}{}
	m.cancelBG()
	switch m.state {
	case StateReady:
		return nil
	case StateDraining:
		m.setState(StateReady)
		return nil
	case StateNone:
		if err := m.launch(); err != nil {
			ch := make(chan error, 1)
			ch <- err
			return ch
		}
	}
	ch := make(chan error, 1)
	m.waiters = append(m.waiters, ch)
	return ch
}

// Release drops a lease; the last one starts the stop timer.
func (m *Manager) Release(c Consumer, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.o.Shadow {
		return
	}
	delete(m.leases, lease{c, id})
	m.maybeIdle()
}

// Reconcile rebuilds the selection leases from the acknowledged selections
// (after adoption, before any idle timer may run).
func (m *Manager) Reconcile(selectedTCP, selectedCtl string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.o.Shadow {
		return
	}
	if selectedTCP == PathTag {
		m.leases[lease{TCP, TCPSelID}] = struct{}{}
	}
	if selectedCtl == PathTag {
		m.leases[lease{Ctl, CtlID}] = struct{}{}
	}
	m.awaiting = false
	m.maybeIdle()
}

func (m *Manager) maybeIdle() {
	if len(m.leases) != 0 || m.awaiting || m.state != StateReady || m.bg != nil {
		return
	}
	m.startBG(m.o.StopAfter, func() { m.beginDrain() })
}

// startBG runs fn after d unless cancelled. fn runs under m.mu.
func (m *Manager) startBG(d time.Duration, fn func()) {
	cancel := make(chan struct{})
	m.bg = cancel
	t := m.o.Clock.NewTimer(d)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer t.Stop()
		select {
		case <-cancel:
		case <-t.C():
			m.mu.Lock()
			defer m.mu.Unlock()
			select {
			case <-cancel:
			default:
				m.bg = nil
				fn()
			}
		}
	}()
}

func (m *Manager) cancelBG() {
	if m.bg != nil {
		close(m.bg)
		m.bg = nil
	}
}

func (m *Manager) beginDrain() {
	if m.state != StateReady || len(m.leases) != 0 {
		return
	}
	m.setState(StateDraining)
	deadline := m.o.Clock.Now().Add(m.o.DrainMax)
	var step func()
	step = func() {
		if m.state != StateDraining || len(m.leases) != 0 {
			return
		}
		n, err := m.o.Host.EstablishedTo(m.addr)
		if (err == nil && n == 0) || !m.o.Clock.Now().Before(deadline) {
			m.stop()
			return
		}
		m.startBG(drainPoll, step)
	}
	step()
}

// stop begins TERM/KILL escalation; relaunch waits for confirmed exit.
func (m *Manager) stop() {
	m.setState(StateStopping)
	pid, done := m.pid, m.done
	go func() {
		_ = m.o.Launcher.SignalGroup(pid, syscall.SIGTERM)
		t := m.o.Clock.NewTimer(KillAfter)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C():
				_ = m.o.Launcher.SignalGroup(pid, syscall.SIGKILL)
				t.Reset(KillAfter)
			}
		}
	}()
}

// launch starts ssh. Caller holds m.mu and state is none.
func (m *Manager) launch() error {
	m.lastPlanned = false
	if m.v1Enabled() {
		return local(ErrV1Enabled)
	}
	if _, real := m.o.Launcher.(ExecLauncher); real && m.o.Key != "" {
		if err := CheckKeyFile(m.o.Key); err != nil {
			return local(fmt.Errorf("utri-socks: identity file: %w", err))
		}
	}
	if m.o.KeyCheck != nil && m.o.Key != "" {
		if err := m.o.KeyCheck(m.o.Key); err != nil {
			return local(fmt.Errorf("utri-socks: identity file: %w", err))
		}
	}
	if _, real := m.o.Launcher.(ExecLauncher); real && m.o.KnownHosts != "" {
		if err := CheckReadableFile(m.o.KnownHosts); err != nil {
			return local(fmt.Errorf("utri-socks: known_hosts file: %w", err))
		}
	}
	if m.o.KnownHostsCheck != nil && m.o.KnownHosts != "" {
		if err := m.o.KnownHostsCheck(m.o.KnownHosts); err != nil {
			return local(fmt.Errorf("utri-socks: known_hosts file: %w", err))
		}
	}
	args := m.Args()
	h, err := m.o.Launcher.Start(m.o.SSHPath, args)
	if err != nil {
		return local(fmt.Errorf("utri-socks: launch: %w", err))
	}
	rec := pidRec{pid: h.PID}
	if p, err := readProc(m.o.ProcRoot, h.PID); err == nil {
		rec = pidRec{h.PID, p.start, p.exe, p.hash}
	}
	if err := writePidfile(m.pidfile(), rec); err != nil {
		// Without a pidfile the session could not be adopted or killed
		// after a controller restart: do not keep it.
		_ = m.o.Launcher.SignalGroup(h.PID, syscall.SIGKILL)
		return local(fmt.Errorf("utri-socks: pidfile: %w", err))
	}
	m.pid, m.done = h.PID, h.Done
	m.setState(StateStarting)
	m.watch(h.PID, h.Done, h.Exit, h.Stderr)
	rdy := make(chan struct{})
	m.rdy = rdy
	m.wg.Add(1)
	go m.awaitReady(h.PID, rdy)
	return nil
}

// watch handles process exit.
func (m *Manager) watch(pid int, done <-chan struct{}, exit func() int, stderr func() string) {
	go func() {
		<-done
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.pid != pid {
			return
		}
		prev := m.state
		m.lastPlanned = prev == StateStopping // only stop() enters stopping
		m.pid, m.done = 0, nil
		m.cancelBG()
		if m.rdy != nil {
			close(m.rdy)
			m.rdy = nil
		}
		os.Remove(m.pidfile())
		m.setState(StateNone)
		nr := m.noRelaunch
		m.noRelaunch = false
		if prev == StateStopping && len(m.leases) > 0 && !m.closed && !nr {
			if err := m.launch(); err != nil {
				m.failWaiters(err)
			}
			return
		}
		err := error(ErrExited)
		if exit != nil {
			// An early exit with a status other than 255 is local. 255 is
			// ambiguous (connection failure, but also local forward bind,
			// key load and config errors): classify it by ssh's stderr.
			if c := exit(); prev == StateStarting && c > 0 {
				tail := ""
				if stderr != nil {
					tail = stderr()
				}
				switch {
				case c != SSHRemoteExit:
					err = local(fmt.Errorf("%w (status %d)%s", ErrExited, c, tailNote(tail)))
				case SSHStderrLocal(tail):
					err = local(fmt.Errorf("%w (status 255, local cause)%s", ErrExited, tailNote(tail)))
				case SSHStderrHostKey(tail):
					err = fmt.Errorf("%w: %w (status 255)%s", ErrHostKey, ErrExited, tailNote(tail))
				case tail != "":
					err = fmt.Errorf("%w (status 255)%s", ErrExited, tailNote(tail))
				}
			}
		}
		m.failWaiters(err)
	}()
}

func (m *Manager) failWaiters(err error) {
	for _, w := range m.waiters {
		w <- err
	}
	m.waiters = nil
}

func (m *Manager) awaitReady(pid int, cancel chan struct{}) {
	defer m.wg.Done()
	timeout := m.o.Clock.NewTimer(m.o.ReadyTimeout)
	defer timeout.Stop()
	poll := m.o.Clock.NewTimer(0)
	defer poll.Stop()
	for {
		select {
		case <-cancel:
			return
		case <-timeout.C():
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.pid != pid || m.state != StateStarting {
				return
			}
			m.rdy = nil
			m.failWaiters(ErrReadyTimeout)
			m.noRelaunch = true
			m.stop() // relaunch (if still wanted) happens after confirmed exit
			return
		case <-poll.C():
			if m.o.ReadyCheck(m.o.SocksAddr) == nil {
				m.mu.Lock()
				defer m.mu.Unlock()
				select {
				case <-cancel:
					return
				default:
				}
				if m.pid != pid || m.state != StateStarting {
					return
				}
				m.rdy = nil
				m.setState(StateReady)
				for _, w := range m.waiters {
					w <- nil
				}
				m.waiters = nil
				m.maybeIdle()
				return
			}
			poll.Reset(readyPoll)
		}
	}
}

// Status returns a snapshot.
func (m *Manager) Status() Status {
	m.mu.Lock()
	st := Status{PID: m.pid, State: m.state, Leases: len(m.leases), Since: m.since, LastEndPlanned: m.lastPlanned}
	m.mu.Unlock()
	if m.o.Shadow {
		if ps := m.scan(); len(ps) > 0 {
			st.PID, st.State = ps[0].pid, StateReady
		}
	}
	if st.PID != 0 && m.o.Host != nil {
		if n, err := m.o.Host.EstablishedTo(m.addr); err == nil {
			st.OpenFlows = n
		}
	}
	return st
}

// Close stops background goroutines. It does not stop ssh: a controller exit
// must not cut flows.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.cancelBG()
	if m.rdy != nil {
		close(m.rdy)
		m.rdy = nil
	}
	m.mu.Unlock()
}

// StopNow terminates the session immediately (init stop path, tests).
func (m *Manager) StopNow() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pid != 0 && m.state != StateStopping {
		m.cancelBG()
		m.leases = map[lease]struct{}{}
		m.stop()
	}
}

func socksGreeting(addr string) error {
	c, err := net.DialTimeout("tcp", addr, greetTimeout)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(greetTimeout))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var b [2]byte
	if _, err := readFull(c, b[:]); err != nil {
		return err
	}
	if b[0] != 5 || b[1] != 0 {
		return errors.New("bad socks5 greeting reply")
	}
	return nil
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := c.Read(b[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
