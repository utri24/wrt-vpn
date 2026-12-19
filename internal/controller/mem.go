package controller

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/sysmem"
)

// MemSource is the read-only memory observer (real impl: sysmem.Observer).
// It is called off the owner goroutine, one call at a time.
type MemSource interface {
	Meminfo() (sysmem.Meminfo, error)
	ProcList() ([]sysmem.Proc, error)
	OOMKills() ([]sysmem.OOMKill, error)
}

// Memory observation constants.
const (
	MemEvery = 60 * time.Second
	// MemLowFloorKB is the absolute floor of the low-memory threshold; the
	// threshold is max(floor, 10% of MemTotal).
	MemLowFloorKB = 16 * 1024
	// MemLowSamples consecutive low samples raise mem-low.
	MemLowSamples = 3
	// MemLowEvery limits mem-low events while memory stays low.
	MemLowEvery = 30 * time.Minute
)

// Memory event reasons.
const (
	ReasonOOMKill = "oom-kill"
	ReasonMemLow  = "mem-low"
	ReasonMemOK   = "mem-ok"
)

type memRes struct {
	info     sysmem.Meminfo
	infoErr  error
	procs    []sysmem.Proc
	procsErr error
	kills    []sysmem.OOMKill
	killErr  error
	self     state.MemSelf
}

// memState is the owner's memory record.
type memState struct {
	have        bool
	at          time.Time
	info        sysmem.Meminfo
	procs       []state.MemProc
	minAvailKB  int64
	peakRSS     map[string]int64
	oomKills    int64
	self        state.MemSelf
	lowCount    int
	lowAlerted  bool // a mem-low event is open (mem-ok pending)
	lowAt       time.Time
	kmsgErrSeen bool
}

// memThresholdKB is the low-memory threshold for a host with total kB.
func memThresholdKB(total int64) int64 {
	t := total / 10
	if t < MemLowFloorKB {
		t = MemLowFloorKB
	}
	return t
}

// startMem samples memory on a worker (the /proc scan and the kernel log read
// are cheap but are file reads, so they stay off the owner goroutine).
func (l *Loop) startMem() {
	if l.d.Mem == nil || l.memInflight {
		return
	}
	l.memInflight = true
	l.submit(job{cls: clsCtl, kind: resMem, gen: l.gen, ctx: l.runCtx, run: func(context.Context) workResult {
		m := &memRes{}
		m.info, m.infoErr = l.d.Mem.Meminfo()
		m.procs, m.procsErr = l.d.Mem.ProcList()
		m.kills, m.killErr = l.d.Mem.OOMKills()
		m.self = readSelf()
		return workResult{mem: m}
	}})
}

func (l *Loop) onMem(r *memRes, now time.Time) {
	m := &l.memst
	if r.killErr != nil && !m.kmsgErrSeen {
		m.kmsgErrSeen = true
		l.syslog("memory observer: kernel log unavailable: " + r.killErr.Error())
	}
	for _, k := range r.kills {
		m.oomKills++
		l.event(state.Event{Kind: state.KindError, Reason: ReasonOOMKill,
			Detail: fmt.Sprintf("proc=%s pid=%d anon_rss_kb=%d", k.Comm, k.PID, k.AnonRSSKB)})
	}
	if r.procsErr == nil {
		if m.peakRSS == nil {
			m.peakRSS = map[string]int64{}
		}
		m.procs = m.procs[:0:0]
		for _, p := range r.procs {
			m.procs = append(m.procs, state.MemProc{Name: p.Name, PID: p.PID, RSSKB: p.RSSKB})
			if p.RSSKB > m.peakRSS[p.Name] {
				m.peakRSS[p.Name] = p.RSSKB
			}
		}
	}
	if r.infoErr != nil {
		return
	}
	if !m.have || r.info.AvailKB < m.minAvailKB {
		m.minAvailKB = r.info.AvailKB
	}
	m.have, m.at, m.info, m.self = true, now, r.info, r.self
	l.memLevel(r.info, now)
}

// memLevel applies the low-memory hysteresis: MemLowSamples consecutive low
// samples raise mem-low (at most once per MemLowEvery); the first healthy
// sample after a raised mem-low reports mem-ok.
func (l *Loop) memLevel(info sysmem.Meminfo, now time.Time) {
	m := &l.memst
	thr := memThresholdKB(info.TotalKB)
	if info.AvailKB >= thr {
		m.lowCount = 0
		if m.lowAlerted {
			m.lowAlerted = false
			l.event(state.Event{Kind: state.KindInfo, Reason: ReasonMemOK,
				Detail: fmt.Sprintf("avail_kb=%d total_kb=%d threshold_kb=%d", info.AvailKB, info.TotalKB, thr)})
		}
		return
	}
	m.lowCount++
	if m.lowCount < MemLowSamples || (m.lowAlerted && now.Sub(m.lowAt) < MemLowEvery) {
		return
	}
	m.lowAlerted, m.lowAt = true, now
	l.event(state.Event{Kind: state.KindError, Reason: ReasonMemLow,
		Detail: fmt.Sprintf("avail_kb=%d total_kb=%d threshold_kb=%d top=%s", info.AvailKB, info.TotalKB, thr, l.topRSS())})
}

// topRSS renders the three largest processes of the last scan.
func (l *Loop) topRSS() string {
	ps := append([]state.MemProc(nil), l.memst.procs...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].RSSKB > ps[j].RSSKB })
	if len(ps) > 3 {
		ps = ps[:3]
	}
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s:%d", p.Name, p.RSSKB)
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func (l *Loop) syslog(msg string) {
	if l.d.Log != nil {
		_ = l.d.Log.WriteLine(l.log.Tag(), msg)
	}
}

// memSnapshot is the immutable mem object for state.json (nil before the
// first sample).
func (l *Loop) memSnapshot() *state.Mem {
	m := &l.memst
	if !m.have {
		return nil
	}
	self := m.self
	return &state.Mem{
		Self:    &self,
		TotalKB: m.info.TotalKB, AvailKB: m.info.AvailKB,
		SwapTotalKB: m.info.SwapTotalKB, SwapFreeKB: m.info.SwapFreeKB,
		At: m.at, Procs: m.procs, MinAvailKB: m.minAvailKB,
		PeakRSSKB: copyMap(m.peakRSS), OOMKills: m.oomKills,
		CurlRunning: l.curlRunning,
	}
}

// selfRSSKB is the controller's own RSS from the last scan.
func (l *Loop) selfRSSKB() int64 {
	for _, p := range l.memst.procs {
		if p.Name == l.selfName() {
			return p.RSSKB
		}
	}
	return 0
}

func (l *Loop) selfName() string { return "wrt-priority" }

// readSelf samples the daemon's own runtime. ReadMemStats stops the world, but
// the heap is small and it runs once per mem tick. FDs and RSSKB stay 0 when
// /proc is unreadable.
func readSelf() state.MemSelf {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s := state.MemSelf{
		Goroutines: runtime.NumGoroutine(),
		HeapAlloc:  ms.HeapAlloc, HeapInuse: ms.HeapInuse, HeapSys: ms.HeapSys,
		StackInuse: ms.StackInuse, NumGC: ms.NumGC,
	}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		s.FDs = len(ents)
	}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if f := strings.Fields(ln); len(f) >= 2 && f[0] == "VmRSS:" {
				s.RSSKB, _ = strconv.ParseInt(f[1], 10, 64)
				break
			}
		}
	}
	return s
}
