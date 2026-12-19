package controller

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/state"
	"github.com/utri24/wrt-vpn/internal/sysmem"
)

type fakeMem struct {
	mu      sync.Mutex
	info    sysmem.Meminfo
	procs   []sysmem.Proc
	kills   []sysmem.OOMKill
	killErr error
	calls   int
}

func (f *fakeMem) Meminfo() (sysmem.Meminfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.info, nil
}
func (f *fakeMem) ProcList() ([]sysmem.Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.procs, nil
}
func (f *fakeMem) OOMKills() ([]sysmem.OOMKill, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.kills
	f.kills = nil
	return k, f.killErr
}
func (f *fakeMem) set(avail int64) {
	f.mu.Lock()
	f.info = sysmem.Meminfo{TotalKB: 128000, AvailKB: avail}
	f.mu.Unlock()
}

func memEnv(t *testing.T, shadow bool, fm *fakeMem) *env {
	return startEnv(t, opts{shadow: shadow, pre: func(e *env) { e.l.d.Mem = fm }})
}

func reasons(e *env, kind, reason string) []state.Event {
	var out []state.Event
	for _, ev := range e.events(kind) {
		if ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

func TestMemSnapshotAndPeaks(t *testing.T) {
	fm := &fakeMem{procs: []sysmem.Proc{{Name: "xray", PID: 10, RSSKB: 30000}, {Name: "wrt-priority", PID: 5, RSSKB: 9000}}}
	fm.set(60000)
	e := memEnv(t, false, fm)
	s := e.status()
	if s.Mem == nil || s.Mem.AvailKB != 60000 || s.Mem.TotalKB != 128000 || len(s.Mem.Procs) != 2 {
		t.Fatalf("%+v", s.Mem)
	}
	if s.Process.RSSKB != 9000 {
		t.Fatalf("self rss %d", s.Process.RSSKB)
	}
	if x := s.Mem.Self; x == nil || x.Goroutines < 1 || x.HeapAlloc == 0 || x.HeapInuse == 0 || x.HeapSys == 0 || x.StackInuse == 0 {
		t.Fatalf("self runtime stats missing: %+v", x)
	}
	fm.set(40000)
	fm.mu.Lock()
	fm.procs = []sysmem.Proc{{Name: "xray", PID: 10, RSSKB: 20000}}
	fm.mu.Unlock()
	e.advance(MemEvery)
	fm.set(55000)
	e.advance(MemEvery)
	m := e.status().Mem
	if m.AvailKB != 55000 || m.MinAvailKB != 40000 || m.PeakRSSKB["xray"] != 30000 || m.PeakRSSKB["wrt-priority"] != 9000 {
		t.Fatalf("%+v", m)
	}
	if len(e.events(state.KindError)) != 0 {
		t.Fatalf("unexpected errors %+v", e.events(state.KindError))
	}
}

func TestMemOOMKillEvent(t *testing.T) {
	fm := &fakeMem{}
	fm.set(60000)
	e := memEnv(t, false, fm)
	fm.mu.Lock()
	fm.kills = []sysmem.OOMKill{{Seq: 1, PID: 4321, Comm: "tailscaled", AnonRSSKB: 110000}}
	fm.mu.Unlock()
	e.advance(MemEvery)
	evs := reasons(e, state.KindError, ReasonOOMKill)
	if len(evs) != 1 || evs[0].Detail != "proc=tailscaled pid=4321 anon_rss_kb=110000" {
		t.Fatalf("%+v", evs)
	}
	if e.status().Mem.OOMKills != 1 {
		t.Fatal("counter")
	}
	e.advance(MemEvery)
	if len(reasons(e, state.KindError, ReasonOOMKill)) != 1 {
		t.Fatal("repeated")
	}
}

func TestMemLowHysteresisAndRateLimit(t *testing.T) {
	fm := &fakeMem{}
	fm.set(10000) // threshold is max(16384, 12800) = 16384
	e := memEnv(t, false, fm)
	// sample 1 happened at start; two more lows are needed
	e.advance(MemEvery)
	if n := len(reasons(e, state.KindError, ReasonMemLow)); n != 0 {
		t.Fatalf("raised after 2 samples: %d", n)
	}
	e.advance(MemEvery)
	if n := len(reasons(e, state.KindError, ReasonMemLow)); n != 1 {
		t.Fatalf("want 1 after 3 samples, got %d", n)
	}
	if d := reasons(e, state.KindError, ReasonMemLow)[0].Detail; !strings.Contains(d, "avail_kb=10000") || !strings.Contains(d, "threshold_kb=16384") {
		t.Fatal(d)
	}
	e.advance(20 * time.Minute) // still low, inside the 30 min window
	if n := len(reasons(e, state.KindError, ReasonMemLow)); n != 1 {
		t.Fatalf("rate limit: %d", n)
	}
	e.advance(11 * time.Minute)
	if n := len(reasons(e, state.KindError, ReasonMemLow)); n != 2 {
		t.Fatalf("want re-raise after 30 min, got %d", n)
	}
	// a single healthy sample resets; recovery reports mem-ok once
	fm.set(50000)
	e.advance(MemEvery)
	if n := len(reasons(e, state.KindInfo, ReasonMemOK)); n != 1 {
		t.Fatalf("mem-ok: %d", n)
	}
	e.advance(MemEvery)
	if n := len(reasons(e, state.KindInfo, ReasonMemOK)); n != 1 {
		t.Fatalf("mem-ok repeated: %d", n)
	}
	// a blip of two low samples never alerts
	fm.set(1000)
	e.advance(2 * MemEvery)
	fm.set(50000)
	e.advance(MemEvery)
	if n := len(reasons(e, state.KindError, ReasonMemLow)); n != 2 {
		t.Fatalf("blip alerted: %d", n)
	}
	if n := len(reasons(e, state.KindInfo, ReasonMemOK)); n != 1 {
		t.Fatalf("mem-ok without mem-low: %d", n)
	}
}

func TestMemThresholdScalesWithTotal(t *testing.T) {
	if memThresholdKB(128000) != 16384 || memThresholdKB(243000) != 24300 {
		t.Fatal(memThresholdKB(128000), memThresholdKB(243000))
	}
}

func TestMemKmsgErrorLoggedOnce(t *testing.T) {
	fm := &fakeMem{killErr: errors.New("open /dev/kmsg: denied")}
	fm.set(60000)
	e := memEnv(t, false, fm)
	e.advance(2 * MemEvery)
	n := 0
	for _, l := range e.log.all() {
		if strings.Contains(l, "kernel log unavailable") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("logged %d times", n)
	}
}

func TestMemShadowReadOnly(t *testing.T) {
	fm := &fakeMem{kills: []sysmem.OOMKill{{Seq: 1, PID: 9, Comm: "xray", AnonRSSKB: 50000}}}
	fm.set(60000)
	e := memEnv(t, true, fm)
	e.advance(MemEvery)
	if len(reasons(e, state.KindError, ReasonOOMKill)) != 1 {
		t.Fatal("shadow must report oom-kill")
	}
	s := e.status()
	if !s.Shadow || s.Mem == nil || s.Mem.AvailKB != 60000 {
		t.Fatalf("%+v", s.Mem)
	}
	if e.l.d.XrayW != nil {
		t.Fatal("shadow has a writer")
	}
}

func TestMemDisabledWithoutSource(t *testing.T) {
	e := startEnv(t, opts{})
	if e.status().Mem != nil {
		t.Fatal("mem without source")
	}
}

func TestMemCurlRunningCount(t *testing.T) {
	fm := &fakeMem{}
	fm.set(60000)
	e := memEnv(t, false, fm)
	e.advance(6 * time.Second)
	gate := make(chan struct{})
	e.pr.mu.Lock()
	e.pr.gate["ts-nano"] = gate
	e.pr.mu.Unlock()
	started := e.pr.startSignal("ts-nano")
	e.pr.set("proxy-welcome", health.ClassPath)
	e.advanceUntilStarted(started, "ts-nano", 200)
	if n := e.status().Mem.CurlRunning; n < 1 {
		t.Fatalf("curl_running=%d with a probe in flight", n)
	}
	close(gate)
	e.advance(time.Second)
	if n := e.status().Mem.CurlRunning; n != 0 {
		t.Fatalf("curl_running=%d after probes ended", n)
	}
}

func TestReadSelf(t *testing.T) {
	x := readSelf()
	if x.Goroutines < 1 || x.HeapAlloc == 0 || x.HeapSys < x.HeapInuse {
		t.Fatalf("%+v", x)
	}
	if _, err := os.Stat("/proc/self/fd"); err == nil && (x.FDs < 3 || x.RSSKB == 0) {
		t.Fatalf("fds/rss not read on a /proc host: %+v", x)
	}
}
