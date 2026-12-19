package state

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func tp(t time.Time) *time.Time { return &t }
func ip(i int64) *int64         { return &i }

func sample(shadow bool) *Snapshot {
	return &Snapshot{
		BootID: "boot-1", Instance: "00112233aabbccdd", XrayGen: "4242:98765",
		OwnerTickAt: t0, Mode: ModeVPN, Shadow: shadow,
		Selections: Selections{
			TCP: Selection{Selected: "ts-nano", Actual: "ts-nano"},
			UDP: Selection{Selected: "proxy-welcome", Actual: "proxy-welcome"},
			Ctl: Selection{Selected: "proxy-welcome", Actual: "proxy-welcome"},
		},
		Paths: map[string][]PathEntry{
			"tcp": {
				{Tag: "proxy-welcome", State: "failed", Class: "path", LastResultAt: tp(t0.Add(-30 * time.Second)),
					LastResultAgeS: ip(30), DurationMS: 8000, BackoffUntil: tp(t0.Add(10 * time.Minute)), BackoffLevel: 1,
					Compat: CompatStats{C: "f", SOK: 0, SF: 3, OKS: 2, Len: 8, EOKS: 2, ELen: 7}},
				{Tag: "ts-nano", State: "healthy", Class: "ok", LastResultAt: tp(t0.Add(-20 * time.Second)),
					LastResultAgeS: ip(20), DurationMS: 900, Bytes: 590000, LastSuccessAt: tp(t0.Add(-20 * time.Second)),
					NextTestAt: tp(t0.Add(40 * time.Second)), Gate: "ok", Egress: "203.0.113.7", Loc: "NL",
					Compat: CompatStats{C: "o", SOK: 5, SF: 0, OKS: 8, Len: 8, EOKS: 8, ELen: 8}},
				{Tag: "utri-ssh", State: "unknown"},
			},
			"udp": {{Tag: "proxy-welcome", State: "healthy", Class: "ok", Compat: CompatStats{C: "o", SOK: 1, OKS: 1, Len: 1, EOKS: 1, ELen: 1}}},
		},
		Tailscale: Tailscale{Path: "direct", HandshakeAgeS: ip(12), ControlHealth: "ok", BackendState: "Running"},
		Utri:      Utri{PID: 0, State: "stopped"},
		Counters:  Counters{Switches: 2, FailuresByClass: map[string]int64{"path": 3}, Probes: 40, ProbeBytes: 1 << 20},
		Outbound:  Outbound{XrayGen: "4242:98765", Uplink: map[string]int64{"ts-nano": 100}, Down: map[string]int64{"ts-nano": 5000}},
		Process:   Process{UptimeS: 3600, RSSKB: 9000, CPUPct: 0.4},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch:\n got: %q\nwant: %q", name, got, want)
	}
}

// An unknown actual (empty) must not rewrite the compat selected files: a
// desired tag is not forwarding (Codex round 6, B2).
func TestSelectedFileKeptWhileActualUnknown(t *testing.T) {
	dir := t.TempDir()
	p := NewPublisher(dir, nil, nil)
	known := sample(false)
	known.Selections.TCP = Selection{Selected: "ts-nano", Actual: "proxy-welcome"}
	p.writeOne(known)
	unknown := sample(false)
	unknown.Selections.TCP = Selection{Selected: "utri-ssh", Actual: ""}
	p.writeOne(unknown)
	b, err := os.ReadFile(filepath.Join(dir, "tcp.selected"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "proxy-welcome\n" {
		t.Fatalf("tcp.selected = %q, want the last confirmed tag kept", b)
	}
}

func runPub(t *testing.T, p *Publisher) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func TestGoldenFiles(t *testing.T) {
	dir := t.TempDir()
	p := NewPublisher(dir, NewRing(clock.NewFake(t0), "00112233aabbccdd", 0), nil)
	p.Publish(sample(false))
	stop := runPub(t, p)
	stop() // Run drains the pending slot on cancel
	for _, n := range []string{"tcp.stats", "udp.stats", "tcp.selected", "udp.selected", "state.json"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		golden(t, n, b)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "tcp.stats"))
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if n := len(strings.Fields(l)); n != 8 {
			t.Fatalf("stats line %q has %d fields", l, n)
		}
	}
	var s Snapshot
	raw, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if err := json.Unmarshal(raw, &s); err != nil || s.V != 1 || s.HeartbeatDeadlineS != 180 || s.XrayGen != "4242:98765" {
		t.Fatalf("state.json decode: %v %+v", err, s)
	}
}

func TestShadowWritesNoCompatFiles(t *testing.T) {
	dir := t.TempDir()
	p := NewPublisher(dir, NewRing(nil, "i", 0), nil)
	p.Publish(sample(true))
	runPub(t, p)()
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "events.json,state.json" {
		t.Fatalf("files: %v", names)
	}
}

func TestBlockedWriterNeverBlocksPublisher(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var once sync.Once
	blocked := func(string, []byte) error {
		once.Do(func() { started <- struct{}{} })
		<-release
		return nil
	}
	p := NewPublisher(t.TempDir(), nil, blocked)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	p.Publish(sample(false))
	<-started // writer is now stuck inside a write
	fin := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			p.Publish(sample(false))
		}
		close(fin)
	}()
	select {
	case <-fin:
	case <-time.After(5 * time.Second):
		t.Fatal("Publish blocked")
	}
	if d := p.Dropped(); d != 999 {
		t.Fatalf("dropped = %d, want 999", d)
	}
	cancel()
	close(release)
	<-done
}

func TestHeartbeatFromOwnerTick(t *testing.T) {
	dir := t.TempDir()
	p := NewPublisher(dir, nil, nil)
	s := sample(false)
	s.OwnerTickAt = t0
	// The writer keeps writing the same (stale) owner tick much later.
	for i := 0; i < 3; i++ {
		p.writeOne(s)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	var got Snapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.OwnerTickAt.Equal(t0) {
		t.Fatalf("writer altered owner_tick_at: %v", got.OwnerTickAt)
	}
	if !got.HeartbeatFresh(t0.Add(179 * time.Second)) {
		t.Fatal("should be fresh inside deadline")
	}
	if got.HeartbeatFresh(t0.Add(181 * time.Second)) {
		t.Fatal("stale owner tick must stay stale though the writer wrote again")
	}
	var zero *Snapshot
	if zero.HeartbeatFresh(t0) {
		t.Fatal("nil snapshot is not fresh")
	}
}

func TestRingOverflowGapInstance(t *testing.T) {
	clk := clock.NewFake(t0)
	r := NewRing(clk, "inst-A", 4)
	for i := 0; i < 6; i++ {
		ev := r.Add(Event{Kind: KindProbe, Net: "tcp"})
		if ev.Seq != uint64(i+1) || ev.At.IsZero() {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
	if r.Overflow() != 2 {
		t.Fatalf("overflow %d", r.Overflow())
	}
	evs, gap, first := r.Since("inst-A", 5)
	if gap || first != 3 || len(evs) != 1 || evs[0].Seq != 6 {
		t.Fatalf("caught up: %v %v %d", evs, gap, first)
	}
	evs, gap, _ = r.Since("inst-A", 2) // 2+1 == firstSeq: no loss
	if gap || len(evs) != 4 {
		t.Fatalf("edge: gap=%v n=%d", gap, len(evs))
	}
	evs, gap, _ = r.Since("inst-A", 1) // event 2 lost
	if !gap || len(evs) != 4 {
		t.Fatalf("gap: gap=%v n=%d", gap, len(evs))
	}
	evs, gap, _ = r.Since("inst-B", 6) // other instance resets cursor
	if !gap || len(evs) != 4 {
		t.Fatalf("instance: gap=%v n=%d", gap, len(evs))
	}
	if evs, gap, first := NewRing(clk, "x", 0).Since("x", 0); gap || len(evs) != 0 || first != 0 {
		t.Fatal("empty ring")
	}
}

func TestEventsJSONReportsOverflow(t *testing.T) {
	dir := t.TempDir()
	r := NewRing(nil, "inst", 2)
	for i := 0; i < 5; i++ {
		r.Add(Event{Kind: KindError})
	}
	p := NewPublisher(dir, r, nil)
	p.writeOne(sample(true))
	var ef eventsFile
	raw, _ := os.ReadFile(filepath.Join(dir, "events.json"))
	if err := json.Unmarshal(raw, &ef); err != nil || ef.FirstSeq != 4 || ef.LastSeq != 5 || ef.Overflow != 3 || ef.Instance != "inst" {
		t.Fatalf("%v %+v", err, ef)
	}
	var s Snapshot
	raw, _ = os.ReadFile(filepath.Join(dir, "state.json"))
	_ = json.Unmarshal(raw, &s)
	if s.Counters.RingOverflow != 3 {
		t.Fatalf("ring_overflow %d", s.Counters.RingOverflow)
	}
}

func TestAtomicWriteNoPartialNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := AtomicWrite(path, []byte("old\n")); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(path, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "new\n" {
		t.Fatalf("got %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
	// A failing write (missing dir) leaves nothing behind and keeps old content.
	if err := AtomicWrite(filepath.Join(dir, "nodir", "x"), []byte("x")); err == nil {
		t.Fatal("expected error")
	}
	// Rename failure (target is a directory) cleans its temp file.
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(filepath.Join(dir, "d"), []byte("x")); err == nil {
		t.Fatal("expected rename error")
	}
	ents, _ = os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp left: %s", e.Name())
		}
	}
}

func TestWriteErrorsCountedAndLoopContinues(t *testing.T) {
	p := NewPublisher(filepath.Join(t.TempDir(), "missing"), nil, nil)
	p.writeOne(sample(false))
	if p.WriteErrors() == 0 || p.Writes() != 0 {
		t.Fatalf("errs=%d writes=%d", p.WriteErrors(), p.Writes())
	}
}

func TestStatsLinesNeverProbed(t *testing.T) {
	s := &Snapshot{Paths: map[string][]PathEntry{"tcp": {{Tag: "a"}, {Tag: "b", Compat: CompatStats{C: "?"}}}}}
	if got := s.statsLines("tcp"); got != "a ? 0 0 0 0 0 0\nb ? 0 0 0 0 0 0\n" {
		t.Fatalf("%q", got)
	}
}

type fakeLW struct{ tag, msg string }

func (f *fakeLW) WriteLine(tag, msg string) error { f.tag, f.msg = tag, msg; return nil }

func TestSyslogSwitchLine(t *testing.T) {
	w := &fakeLW{}
	l := SwitchLogger{W: w}
	if err := l.Switch("tcp", "proxy-welcome", "direct", "fail-open"); err != nil {
		t.Fatal(err)
	}
	if w.tag != "wrt-priority" || w.msg != "tcp proxy-welcome -> direct reason=fail-open" {
		t.Fatalf("%q %q", w.tag, w.msg)
	}
	l.Shadow = true
	_ = l.Switch("udp", "direct", "proxy-welcome", "fail-open-recover")
	if w.tag != "wrt-priority-shadow" || w.msg != "udp direct -> proxy-welcome reason=fail-open-recover" {
		t.Fatalf("%q %q", w.tag, w.msg)
	}
	if got := FormatSwitch("tcp", "a", "b", "two words"); got != "tcp a -> b reason=two-words" {
		t.Fatal(got)
	}
	golden(t, "syslog.lines", []byte(
		"wrt-priority: "+FormatSwitch("tcp", "proxy-welcome", "ts-nano", "failover")+"\n"+
			"wrt-priority: "+FormatSwitch("udp", "ts-nano", "proxy-welcome", "failback")+"\n"+
			"wrt-priority: "+FormatSwitch("tcp", "proxy-welcome", "direct", "fail-open")+"\n"+
			"wrt-priority-shadow: "+FormatSwitch("tcp", "proxy-welcome", "ts-nano", "failover")+"\n"))
}

func TestDeltasResetOnNewGen(t *testing.T) {
	prev := map[string]int64{"a": 100, "b": 50}
	cur := map[string]int64{"a": 150, "b": 50, "c": 7}
	d := Deltas(prev, cur, "1:1", "1:1")
	if d["a"] != 50 || d["b"] != 0 || d["c"] != 0 {
		t.Fatalf("same gen: %v", d)
	}
	d = Deltas(prev, map[string]int64{"a": 10, "b": 3}, "1:1", "2:9")
	if d["a"] != 0 || d["b"] != 0 {
		t.Fatalf("new gen must baseline: %v", d)
	}
	d = Deltas(prev, map[string]int64{"a": 10}, "1:1", "1:1") // counter went backwards
	if d["a"] != 0 {
		t.Fatalf("negative delta: %v", d)
	}
}
