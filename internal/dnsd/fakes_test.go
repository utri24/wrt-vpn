package dnsd

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/dnspolicy"
)

var t0 = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// fakeDnsmasq models dnsmasq: it loads the servers file on SIGHUP, writes a
// SIGUSR1 dump to a fake log, and can misbehave.
type fakeDnsmasq struct {
	mu          sync.Mutex
	clk         clock.Clock
	serversPath string
	dumpWait    time.Duration

	present       bool
	multi         bool // two running instances
	multiAfter    int  // two instances once this many PID calls were made
	zeroAfter     int  // no process once this many PID calls were made
	reloadErr     bool // SIGHUP delivery fails: nothing is loaded and an error is returned
	pidCalls      int
	pid           int
	loaded        []string
	extra         []string // upstreams dnsmasq adds from its own config, whatever the servers file holds
	history       [][]string
	ignoreReloads int  // ignore this many SIGHUPs
	ignoreAll     bool // ignore every SIGHUP
	dropDumps     bool
	changePID     bool // SIGUSR1 handling "restarts" dnsmasq (new PID)
	log           []string
	dumpAt        time.Time
	calls         []string
	restartAt     []time.Time
	violations    int // Lines read before dump_wait elapsed
	linesCalls    int
	partialFirst  bool // the first read after a dump is cut short (last line missing)
	headLost      bool // reads never show the time and cache lines of a dump
	readsSince    int
	seq           *seqRec

	// chaos hooks and ground-truth records
	linesErr    bool          // log reads fail
	tailLost    bool          // every log read lacks the last server line of the newest dump
	junk        func() bool   // the servers file holds a cut write (set by the harness)
	historyJunk []bool        // per loaded set: it was read from a cut file
	pidOrds     []int         // seq ordinal of every PID change (bounce, restart, PID change while dumping)
	restartOld  []int         // the PID each restart replaced
	restartErr  bool          // the restart fails (and changes nothing)
	wallSkew    time.Duration // added to the epoch of every dump written
	dumpRecs    []dumpRec
	reloadRecs  []reloadRec
}

// dumpRec is what one SIGUSR1 dump really contained.
type dumpRec struct {
	ord        int
	pid        int
	set        []string
	pidChanged bool // dnsmasq "restarted" while handling the signal
	instances  int
	cut        bool       // the reads of this dump were truncated or headless
	tail       bool       // the reads lacked the last server line, every time
	readSets   [][]string // the server addresses each of those reads showed for this dump
	reads      []string   // a hash of what each of the daemon's two post-signal reads returned ("ERR" for a failed read)
}

// newestDumpServers is what a reader of lines sees as the upstreams of the
// newest dump: the server lines after the last TCP-children line.
func newestDumpServers(lines []string) []string {
	start := -1
	for i, l := range lines {
		if strings.Contains(l, "child processes for TCP requests") {
			start = i
		}
	}
	var out []string
	for _, l := range lines[start+1:] {
		if _, rest, ok := strings.Cut(l, ": server "); ok {
			addr, _, _ := strings.Cut(rest, ":")
			out = append(out, addr)
		}
	}
	return out
}

// readSet is the upstream set the daemon's reads showed (both reads are equal
// when credited).
func (d dumpRec) readSet() []string {
	if len(d.readSets) == 0 {
		return nil
	}
	return d.readSets[0]
}

// credited: the daemon's two post-signal reads both succeeded and returned the
// same lines, the condition under which it accepts the dump as evidence.
func (d dumpRec) credited() bool {
	return len(d.reads) == 2 && d.reads[0] != "ERR" && d.reads[0] == d.reads[1]
}

// reloadRec is one SIGHUP the daemon sent.
type reloadRec struct {
	ord       int
	at        time.Time
	delivered bool
}

// seqRec records the order of side effects across the fakes.
type seqRec struct {
	mu  sync.Mutex
	l   []string
	at  []time.Time
	clk clock.Clock
}

func (r *seqRec) add(s string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.l = append(r.l, s)
	if r.clk != nil {
		r.at = append(r.at, r.clk.Now())
	}
	r.mu.Unlock()
}

// n is the number of recorded events: the ordinal the next event will get.
func (r *seqRec) n() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.l)
}

func (r *seqRec) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.l...)
}

// recFiles wraps OSFiles, recording writes and optionally failing the servers file.
type recFiles struct {
	OSFiles
	seq             *seqRec
	mu              sync.Mutex
	failServers     bool
	failOnce        int  // the next servers writes fail once each, then writes work
	failOncePartial bool // ... leaving their first line in the file
	failPartial     bool // with failServers: the failing write first leaves its first line in the (truncated) file
	failTelem       bool
	failRestart     bool
	failRemove      bool
	upFail          bool
	writes          []string      // every attempted servers write
	writeOrds       []int         // seq ordinal of each attempt
	writeOK         []bool        // whether the attempt succeeded
	pubs            []pubRec      // every attempt to publish or remove telemetry
	junk            bool          // a failed write left the file cut (empty or after its first line)
	afterFail       func()        // runs once after the next failed servers write (dnsmasq bounced between the write and the next round)
	upBase          time.Duration // uptime at t0; the uptime then follows the fake clock
	clk             clock.Clock
}

func (f *recFiles) Uptime() (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upFail {
		return 0, errors.New("no /proc/uptime")
	}
	return f.upBase + f.clk.Now().Sub(t0), nil
}

func (f *recFiles) WriteServers(b []byte) error {
	ord := f.seq.n()
	f.seq.add("servers")
	f.mu.Lock()
	f.writes = append(f.writes, string(b))
	f.writeOrds = append(f.writeOrds, ord)
	fail := f.failServers || f.failOnce > 0
	f.writeOK = append(f.writeOK, !fail)
	partial := f.failPartial || (f.failOnce > 0 && f.failOncePartial)
	if f.failOnce > 0 {
		f.failOnce--
	}
	f.mu.Unlock()
	if fail {
		if partial {
			// The write truncated the file and got one line out before failing.
			first := string(b)
			if i := strings.Index(first, "\n"); i >= 0 {
				first = first[:i+1]
			}
			_ = f.OSFiles.WriteServers([]byte(first))
			f.mu.Lock()
			f.junk = true
			f.mu.Unlock()
		}
		f.mu.Lock()
		hook := f.afterFail
		f.afterFail = nil
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		return errors.New("disk full")
	}
	f.mu.Lock()
	f.junk = false
	f.mu.Unlock()
	return f.OSFiles.WriteServers(b)
}

// isJunk: the file holds what a failed write left behind.
func (f *recFiles) isJunk() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.junk
}
func (f *recFiles) flag(p *bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *p
}

// pubRec is one attempt to publish (mode, status) or remove telemetry.
type pubRec struct {
	ord  int
	kind string // "mode", "status", "remove"
	ok   bool
}

func (f *recFiles) notePub(ord int, kind string, ok bool) {
	f.mu.Lock()
	f.pubs = append(f.pubs, pubRec{ord, kind, ok})
	f.mu.Unlock()
}

// okPubs is the number of successful publications and removals so far.
func (f *recFiles) okPubs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.pubs {
		if p.ok {
			n++
		}
	}
	return n
}

// lastPubOrd is the ordinal of the last successful write of the given kind
// ("mode" or "status"; -1: none).
func (f *recFiles) lastPubOrd(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.pubs) - 1; i >= 0; i-- {
		if f.pubs[i].ok && f.pubs[i].kind == kind {
			return f.pubs[i].ord
		}
	}
	return -1
}

func (f *recFiles) WriteMode(s string) error {
	ord := f.seq.n()
	f.seq.add("mode:" + s)
	if f.flag(&f.failTelem) {
		f.notePub(ord, "mode", false)
		return errors.New("disk full")
	}
	f.notePub(ord, "mode", true)
	return f.OSFiles.WriteMode(s)
}

func (f *recFiles) WriteStatus(b []byte) error {
	ord := f.seq.n()
	f.seq.add("status")
	if f.flag(&f.failTelem) {
		f.notePub(ord, "status", false)
		return errors.New("disk full")
	}
	f.notePub(ord, "status", true)
	return f.OSFiles.WriteStatus(b)
}

func (f *recFiles) RemoveTelemetry() (error, error) {
	ord := f.seq.n()
	f.seq.add("remove-telemetry")
	if f.flag(&f.failRemove) {
		f.notePub(ord, "remove", false)
		return errors.New("read-only"), errors.New("read-only")
	}
	f.notePub(ord, "remove", true)
	return f.OSFiles.RemoveTelemetry()
}

func (f *recFiles) WriteRestarts(ts []time.Duration) error {
	f.seq.add("restarts-write")
	if f.flag(&f.failRestart) {
		return errors.New("disk full")
	}
	return f.OSFiles.WriteRestarts(ts)
}

func newFakeDnsmasq(clk clock.Clock, path string, dumpWait time.Duration) *fakeDnsmasq {
	return &fakeDnsmasq{clk: clk, serversPath: path, dumpWait: dumpWait, present: true, pid: 100}
}

func (f *fakeDnsmasq) load() {
	b, _ := os.ReadFile(f.serversPath)
	var keys []string
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "server="); ok {
			if !strings.Contains(v, "#") {
				v += "#53"
			}
			keys = append(keys, v)
		}
	}
	keys = append(keys, f.extra...)
	f.loaded = keys
	f.history = append(f.history, keys)
	f.historyJunk = append(f.historyJunk, f.junk != nil && f.junk())
}

func (f *fakeDnsmasq) PID(context.Context) (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pidCalls++
	pid, n := f.pid, 1
	switch {
	case !f.present:
		pid, n = 0, 0
	case f.zeroAfter > 0 && f.pidCalls > f.zeroAfter:
		pid, n = 0, 0
	case f.multi || (f.multiAfter > 0 && f.pidCalls > f.multiAfter):
		n = 2
	}
	f.seq.add(fmt.Sprintf("pid:%d:%d", pid, n))
	return pid, n
}

func (f *fakeDnsmasq) Reload(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "reload")
	ord := f.seq.n()
	f.seq.add("reload")
	f.reloadRecs = append(f.reloadRecs, reloadRec{ord: ord, at: f.clk.Now(), delivered: !f.reloadErr})
	switch {
	case f.reloadErr:
		return errors.New("kill: no such process")
	case f.ignoreAll:
	case f.ignoreReloads > 0:
		f.ignoreReloads--
	default:
		f.load()
	}
	return nil // the exit status proves nothing
}

func (f *fakeDnsmasq) Dump(pid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "dump")
	f.seq.add("dump")
	if !f.present || pid != f.pid {
		return errors.New("no such process")
	}
	if !f.dropDumps {
		now := f.clk.Now()
		f.dumpAt = now
		f.readsSince = 0
		pre := now.Format("Mon Jan 2 15:04:05 2006") + " daemon.info dnsmasq[1]: "
		inst := 1
		if f.multi || (f.multiAfter > 0 && f.pidCalls > f.multiAfter) {
			inst = 2
		}
		f.dumpRecs = append(f.dumpRecs, dumpRec{ord: f.seq.n() - 1, pid: f.pid, set: append([]string(nil), f.loaded...),
			pidChanged: f.changePID, instances: inst, cut: f.partialFirst || f.headLost || f.tailLost, tail: f.tailLost})
		f.log = append(f.log,
			pre+"time "+strconv.FormatInt(now.Add(f.wallSkew).Unix(), 10),
			pre+"cache size 1000, 0/10 cache insertions re-used unexpired cache entries.",
			now.Format("Mon Jan 2 15:04:05 2006")+" daemon.info dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.1.5 aa:bb phone",
			pre+"child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20.")
		for _, k := range f.loaded {
			f.log = append(f.log, pre+"server "+k+": queries sent 5, retried 0, failed 0, nxdomain replies 0, avg. latency 10ms")
		}
	}
	if f.changePID {
		f.pid++
		f.pidOrds = append(f.pidOrds, f.seq.n())
		f.seq.add("pid-change")
	}
	return nil
}

func (f *fakeDnsmasq) Restart(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "restart")
	f.seq.add("restart")
	f.restartAt = append(f.restartAt, f.clk.Now())
	f.restartOld = append(f.restartOld, f.pid)
	if f.restartErr {
		return errors.New("init: restart failed")
	}
	f.pidOrds = append(f.pidOrds, f.seq.n())
	f.seq.add("pid-change")
	f.pid++
	f.present = true
	f.load()
	return nil
}

func (f *fakeDnsmasq) Lines(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.linesCalls++
	post := !f.dumpAt.IsZero() && f.readsSince < 2 && len(f.dumpRecs) > 0
	if f.linesErr {
		if post {
			f.dumpRecs[len(f.dumpRecs)-1].reads = append(f.dumpRecs[len(f.dumpRecs)-1].reads, "ERR")
			f.dumpRecs[len(f.dumpRecs)-1].readSets = append(f.dumpRecs[len(f.dumpRecs)-1].readSets, nil)
			f.readsSince++
		}
		return nil, errors.New("logread failed")
	}
	if !f.dumpAt.IsZero() && f.clk.Now().Before(f.dumpAt.Add(f.dumpWait)) {
		f.violations++
	}
	out := append([]string(nil), f.log...)
	if f.partialFirst && f.readsSince == 0 && !f.dumpAt.IsZero() && len(out) > 0 {
		out = out[:len(out)-1]
	}
	if f.tailLost {
		if n := len(out); n > 0 && strings.Contains(out[n-1], ": server ") {
			out = out[:n-1]
		}
	}
	if f.headLost {
		var kept []string
		for _, l := range out {
			if !strings.Contains(l, "dnsmasq[1]: time ") && !strings.Contains(l, "cache size") {
				kept = append(kept, l)
			}
		}
		out = kept
	}
	if post {
		f.dumpRecs[len(f.dumpRecs)-1].readSets = append(f.dumpRecs[len(f.dumpRecs)-1].readSets, newestDumpServers(out))
		f.dumpRecs[len(f.dumpRecs)-1].reads = append(f.dumpRecs[len(f.dumpRecs)-1].reads, fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(out, "\n")))))
	}
	f.readsSince++
	return out, nil
}

// LastReload mirrors UbusDnsmasq: how the last SIGHUP was sent.
func (f *fakeDnsmasq) LastReload() (int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pid, "kill"
}

// bounce models dnsmasq restarted by something else (procd, an operator): a
// new PID that reads the servers file.
func (f *fakeDnsmasq) bounce() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pidOrds = append(f.pidOrds, f.seq.n())
	f.seq.add("pid-change")
	f.pid++
	f.present = true
	f.load()
}

func (f *fakeDnsmasq) set(fn func()) {
	f.mu.Lock()
	fn()
	f.mu.Unlock()
}

func (f *fakeDnsmasq) restarts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.restartAt)
}

func (f *fakeDnsmasq) everLoaded(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.history {
		for _, k := range h {
			if strings.Contains(k, sub) {
				return true
			}
		}
	}
	return false
}

// fakeProber answers per resolver port; hang makes it block until cancelled.
// gate holds calls a test parks on purpose: each waits for its context (the
// daemon's own timeout on the fake clock). Only the harness driver advances
// the clock; it learns from the gate how many calls are parked and which
// deadlines it has passed.
type gate struct {
	mu  sync.Mutex
	seq int64
	dl  map[int64]time.Time
}

func (g *gate) park(until time.Time) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dl == nil {
		g.dl = map[int64]time.Time{}
	}
	g.seq++
	g.dl[g.seq] = until
	return g.seq
}

func (g *gate) unpark(id int64) {
	g.mu.Lock()
	delete(g.dl, id)
	g.mu.Unlock()
}

func (g *gate) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.dl)
}

// due counts parked calls whose deadline is not after now: their timers fired
// and the daemon has not yet consumed them.
func (g *gate) due(now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, t := range g.dl {
		if !t.After(now) {
			n++
		}
	}
	return n
}

type fakeProber struct {
	mu          sync.Mutex
	down        map[int]bool
	hang        bool
	inflight    int
	maxInflight int
	calls       int
	park        chan<- time.Duration
	parkFor     time.Duration
	badNames    map[string]bool // probe names that always fail
	gated       bool            // a hung probe parks in g until the driver advances time past its timeout
	g           gate
	clk         clock.Clock
	timeout     time.Duration
}

func (p *fakeProber) Probe(ctx context.Context, addr, name string) bool {
	port, _ := strconv.Atoi(addr[strings.LastIndex(addr, ":")+1:])
	p.mu.Lock()
	p.calls++
	p.inflight++
	if p.inflight > p.maxInflight {
		p.maxInflight = p.inflight
	}
	hang, down, bad := p.hang, p.down[port], p.badNames[name]
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.inflight--; p.mu.Unlock() }()
	if hang {
		if p.gated {
			id := p.g.park(p.clk.Now().Add(p.timeout))
			<-ctx.Done()
			p.g.unpark(id)
			return false
		}
		<-ctx.Done()
		return false
	}
	return !down && !bad
}

func (p *fakeProber) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *fakeProber) inflightCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inflight
}

func (p *fakeProber) setDown(ports ...int) {
	p.mu.Lock()
	p.down = map[int]bool{}
	for _, x := range ports {
		p.down[x] = true
	}
	p.mu.Unlock()
}

type fakeLocal struct {
	mu    sync.Mutex
	kinds []LocalKind // every result returned, in order
	res   LocalResult
	hang  bool
	park  chan<- time.Duration
	d     time.Duration
	clk   clock.Clock
	gated bool // a hung check parks in g until the driver advances time past its timeout
	g     gate
	seq   *seqRec
}

func (l *fakeLocal) Check(ctx context.Context) LocalResult {
	l.mu.Lock()
	hang, res := l.hang, l.res
	l.mu.Unlock()
	if hang {
		if l.gated {
			id := l.g.park(l.clk.Now().Add(l.d))
			<-ctx.Done()
			l.g.unpark(id)
		} else {
			select {
			case l.park <- l.d:
			default:
			}
		}
		<-ctx.Done()
		l.mu.Lock()
		l.kinds = append(l.kinds, LocalTimeout)
		l.mu.Unlock()
		l.seq.add("local:T")
		return LocalResult{Kind: LocalTimeout}
	}
	l.mu.Lock()
	l.kinds = append(l.kinds, res.Kind)
	l.mu.Unlock()
	l.seq.add(fmt.Sprintf("local:%d", res.Kind))
	return res
}

type fakeSyslog struct {
	mu    sync.Mutex
	lines []string
	ords  []int // seq ordinal of each line
	ats   []time.Time
	seq   *seqRec
}

func (s *fakeSyslog) WriteLine(tag, msg string) error {
	if tag != SyslogTag {
		return fmt.Errorf("tag %q", tag)
	}
	ord := s.seq.n()
	s.mu.Lock()
	s.lines = append(s.lines, msg)
	s.ords = append(s.ords, ord)
	if s.seq != nil && s.seq.clk != nil {
		s.ats = append(s.ats, s.seq.clk.Now())
	}
	s.mu.Unlock()
	return nil
}

func (s *fakeSyslog) count(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

type fakeTunnels struct {
	mu    sync.Mutex
	calls [][]string
}

func (f *fakeTunnels) RestartTunnels(_ context.Context, names []string) error {
	f.mu.Lock()
	f.calls = append(f.calls, names)
	f.mu.Unlock()
	return nil
}

// settleParked is settle for a harness whose fakes park hung calls (gated):
// only this driver advances the clock. Parked calls count as expected work, and
// after every Advance it waits until the daemon has consumed the timers that
// fired.
func (h *harness) settleParked() {
	deadline := time.Now().Add(20 * time.Second)
	for {
		w := make(chan struct{})
		select {
		case h.d.syncCh <- w:
		case <-h.ctx.Done():
			return
		}
	wait:
		for {
			select {
			case <-h.park: // hook messages are not needed: the driver reads TimerBlocked
				continue
			case <-w:
				break wait
			default:
			}
			h.pokeDaemon()
			runtime.Gosched()
			if time.Now().After(deadline) {
				h.t.Fatalf("daemon did not settle (probes parked %d, local parked %d, clock pending %d, %s)", h.pr.g.count(), h.local.g.count(), h.clk.Pending(), h.tc.describe())
			}
		}
		if !h.tc.waitBlocked() {
			return
		}
		// A reconcile waits for a timer: fire the next one.
		if !h.fire(h.clk.Now().Add(24 * time.Hour)) {
			h.t.Fatalf("a reconcile waits on a timer but none is pending")
		}
		h.adv = append(h.adv, fmt.Sprintf("timer-wait fire -> %v", h.clk.Now().Sub(t0)))
	}
}

// fire fires the next timer due by limit and tells the daemon.
func (h *harness) fire(limit time.Time) bool {
	return h.tc.fire(limit)
}

// stepTo moves the clock to target firing one timer at a time (earliest
// deadline first, ties in arming order) and settling after each, so the daemon
// reacts to every timer at the instant it fires and never sees two timers at
// once or a half-advanced clock. Settling can move the clock past target (a
// reconcile's dump waits).
func (h *harness) stepTo(target time.Time) {
	for i := 0; ; i++ {
		if h.fire(target) {
			h.adv = append(h.adv, fmt.Sprintf("fire -> %v", h.clk.Now().Sub(t0)))
			h.settle()
		} else if now := h.clk.Now(); now.Before(target) {
			h.adv = append(h.adv, fmt.Sprintf("move %v -> %v", now.Sub(t0), target.Sub(t0)))
			h.clk.Advance(target.Sub(now)) // no timer is due before target: none fires
		} else {
			return
		}
		if i > 1000000 {
			h.t.Fatalf("stepTo does not converge")
		}
	}
}

type harness struct {
	gated  bool
	tc     *trackClock // the daemon's clock when gated
	adv    []string    // every clock advance of the driver (for the trace hash)
	t      *testing.T
	clk    *clock.Fake
	cfg    Config
	files  OSFiles
	rf     *recFiles
	seq    *seqRec
	dm     *fakeDnsmasq
	pr     *fakeProber
	local  *fakeLocal
	sys    *fakeSyslog
	tun    *fakeTunnels
	d      *Daemon
	ctx    context.Context
	cancel context.CancelFunc
	park   chan time.Duration
	ev     chan string
	done   chan struct{}
}

func testConfig(dir string) Config {
	c := DefaultConfig()
	c.ServersFile = dir + "/servers"
	c.ModeFile = dir + "/mode"
	c.StatusFile = dir + "/run/status.json"
	c.PrioritySelectedFile = dir + "/selected"
	c.DumpWaitMS = 100
	c.DumpSettleMS = 100
	c.RestartsFile = dir + "/run/restarts"
	return c
}

// newHarness builds the daemon but does not start it.
func newHarness(t *testing.T, mut func(*Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg := testConfig(dir)
	if mut != nil {
		mut(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(t0)
	h := &harness{t: t, clk: clk, cfg: cfg, files: OSFiles{cfg}, park: make(chan time.Duration, 64), ev: make(chan string, 8192), done: make(chan struct{})}
	h.seq = &seqRec{clk: clk}
	h.rf = &recFiles{OSFiles: h.files, seq: h.seq, clk: clk, upBase: 2 * time.Hour}
	h.dm = newFakeDnsmasq(clk, cfg.ServersFile, ms(cfg.DumpWaitMS))
	h.dm.seq = h.seq
	h.dm.junk = h.rf.isJunk
	h.pr = &fakeProber{park: h.park}
	h.local = &fakeLocal{res: LocalResult{Kind: LocalAnswered, HasA: true}, park: h.park, d: ms(cfg.ProbeTimeoutMS), seq: h.seq}
	h.sys = &fakeSyslog{seq: h.seq}
	h.tun = &fakeTunnels{}
	h.installDaemon()
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		h.cancel()
		<-h.done
		if h.dm.violations != 0 {
			t.Errorf("dnsmasq log read %d times before dump_wait elapsed", h.dm.violations)
		}
	})
	return h
}

// start runs the daemon and waits for the startup transition to finish.
func (h *harness) start() {
	go func() { _ = h.d.Run(h.ctx); close(h.done) }()
	h.settle()
}

// settle waits until the daemon is idle, advancing the clock whenever a
// helper goroutine parks on a clock timer (dump wait, hung call).
func (h *harness) settle() {
	if h.gated {
		h.settleParked()
		return
	}
	fin := make(chan struct{})
	go func() { h.d.Sync(h.ctx); close(fin) }()
	for {
		select {
		case d := <-h.park:
			h.clk.Advance(d)
		case <-fin:
			return
		case <-time.After(10 * time.Second): // real-time guard only
			h.t.Fatalf("daemon did not settle (hang %v, local hang %v, clock pending %d)", h.pr.hang, h.local.hang, h.clk.Pending())
		}
	}
}

// run advances n seconds in 1-second steps.
func (h *harness) run(n int) { h.runStep(n, time.Second) }

func (h *harness) runStep(n int, step time.Duration) {
	for i := 0; i < n; i++ {
		h.clk.Advance(step)
		h.settle()
	}
}

func (h *harness) servers() string {
	b, _ := os.ReadFile(h.cfg.ServersFile)
	return string(b)
}

func (h *harness) mode() string {
	b, _ := os.ReadFile(h.cfg.ModeFile)
	return strings.TrimSpace(string(b))
}

func (h *harness) tier() string { return h.d.tier.String() }

func (h *harness) waitEv(name string) {
	h.t.Helper()
	for {
		select {
		case e := <-h.ev:
			if e == name {
				return
			}
		case <-time.After(5 * time.Second):
			h.t.Fatalf("event %q not seen", name)
		}
	}
}

const (
	pTunnel  = 5053
	pDirect  = 5055
	pDirect2 = 5056
)

var _ = dnspolicy.Tunnel
