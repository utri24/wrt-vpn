package dnsd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests of the single actuator, the one publication function and the fixed
// order of the restart path (the design behind round 3).

// The restart path has one order: budget persisted, then the PID read for the
// last time, then the command, with nothing in between (DI12).
func TestRestartPathOrder(t *testing.T) {
	h := newHarness(t, nil)
	h.hangLocal()
	h.start()
	h.runStep(60, 5*time.Second)
	seq := h.seq.get()
	r := -1
	for i, e := range seq {
		if e == "restart" && r < 0 {
			r = i
		}
	}
	if r < 2 {
		t.Fatalf("no restart: %v", seq)
	}
	if !strings.HasPrefix(seq[r-1], "pid:") || seq[r-2] != "restarts-write" {
		t.Fatalf("want restarts-write, pid, restart; got %v", seq[r-3:r+1])
	}
}

func TestOSFilesRestartsKeepMilliseconds(t *testing.T) {
	h := newHarness(t, nil)
	h.done = closedChan()
	want := []time.Duration{7200*time.Second + 500*time.Millisecond, 7300 * time.Second, 7301*time.Second + 7*time.Millisecond}
	if err := h.files.WriteRestarts(want); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(h.cfg.RestartsFile)
	if string(b) != "7200.500\n7300.000\n7301.007\n" {
		t.Fatalf("file %q", b)
	}
	got, err := h.files.ReadRestarts()
	if err != nil || len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("read back %v %v", got, err)
	}
	for _, bad := range []string{"1.2345\n", "-1\n", "1.x\n", ".5\n"} {
		os.WriteFile(h.cfg.RestartsFile, []byte(bad), 0o644)
		if _, err := h.files.ReadRestarts(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	os.WriteFile(h.cfg.RestartsFile, []byte("5\n"), 0o644) // the old whole-second format still loads
	if got, err := h.files.ReadRestarts(); err != nil || len(got) != 1 || got[0] != 5*time.Second {
		t.Fatalf("whole seconds: %v %v", got, err)
	}
}

// InvalidateTelemetry removes both files; one whose removal fails is
// overwritten with its unverified form; only a file it can neither remove nor
// overwrite is reported.
func TestInvalidateTelemetry(t *testing.T) {
	h := newHarness(t, nil)
	h.done = closedChan()
	os.MkdirAll(filepath.Dir(h.cfg.StatusFile), 0o755)
	os.WriteFile(h.cfg.ModeFile, []byte("tunnel\n"), 0o644)
	os.WriteFile(h.cfg.StatusFile, []byte(`{"recon_state":"ok"}`), 0o644)
	if err := InvalidateTelemetry(h.rf, "direct unverified", []byte(`{"recon_state":"unverified"}`)); err != nil {
		t.Fatal(err)
	}
	if fileGone(h.cfg.ModeFile) != true || fileGone(h.cfg.StatusFile) != true {
		t.Fatalf("both files must be removed")
	}
	os.WriteFile(h.cfg.ModeFile, []byte("tunnel\n"), 0o644)
	os.WriteFile(h.cfg.StatusFile, []byte(`{"recon_state":"ok"}`), 0o644)
	h.rf.mu.Lock()
	h.rf.failRemove = true
	h.rf.mu.Unlock()
	if err := InvalidateTelemetry(h.rf, "direct unverified", []byte(`{"recon_state":"unverified"}`)); err != nil {
		t.Fatalf("overwritten files are not an error: %v", err)
	}
	if m, _ := os.ReadFile(h.cfg.ModeFile); string(m) != "direct unverified\n" {
		t.Fatalf("mode %q", m)
	}
	if st, _ := os.ReadFile(h.cfg.StatusFile); !strings.Contains(string(st), "unverified") {
		t.Fatalf("status %s", st)
	}
	h.rf.mu.Lock()
	h.rf.failTelem = true
	h.rf.mu.Unlock()
	if err := InvalidateTelemetry(h.rf, "direct unverified", nil); err == nil {
		t.Fatal("files that stay as they were must be reported")
	}
}

// A reload is sent iff the file is known afterwards (DI15): while every write
// fails dnsmasq is not signalled and keeps the (still working) set it has.
func TestNoReloadWhileTheFileIsUnknown(t *testing.T) {
	h := newHarness(t, nil)
	h.toTunnel()
	h.run(70)
	if h.mode() != "tunnel" {
		t.Fatalf("mode %q", h.mode())
	}
	reloads0, writes0 := reloadAttempts(h), writeAttempts(h)
	h.failStorage(true)
	h.pr.setDown(pTunnel)
	h.runStep(20, 5*time.Second) // direct is wanted, every write fails
	if r := reloadAttempts(h) - reloads0; r != 0 {
		t.Fatalf("%d SIGHUPs while every write failed", r)
	}
	if w := writeAttempts(h) - writes0; w < 10 {
		t.Fatalf("only %d write attempts in 20 rounds: the write is retried every round", w)
	}
	var loaded []string
	h.dm.set(func() { loaded = append(loaded, h.dm.loaded...) })
	if len(loaded) != 1 || loaded[0] != "127.0.0.1#5053" {
		t.Fatalf("dnsmasq's set changed: %v", loaded)
	}
	st := h.status()
	if h.mode() != "direct unverified" || st.Pending != "direct" || !slices.Contains(st.AlertsActive, "write-failed") {
		t.Fatalf("mode %q status %+v", h.mode(), st)
	}
	if n := h.sys.count("servers file write failed"); n != 1 {
		t.Fatalf("write failure logged %d times", n)
	}
	h.failStorage(false)
	w1, r1 := writeAttempts(h), reloadAttempts(h)
	h.runStep(2, 5*time.Second)
	if w, r := writeAttempts(h)-w1, reloadAttempts(h)-r1; w != 1 || r != 1 {
		t.Fatalf("after recovery: %d writes, %d reloads, want one each", w, r)
	}
	h.run(70)
	if h.mode() != "direct" {
		t.Fatalf("not verified after the retry: %q", h.mode())
	}
}

// A plaintext upstream that dnsmasq's own config adds survives every reload.
// The fast correction of plaintext fires once; after it, corrections are 60 s
// apart like any other.
func TestPersistentForeignUpstreamIsCorrectedOncePerMinute(t *testing.T) {
	h := newHarness(t, nil)
	h.dm.set(func() { h.dm.extra = []string{"1.1.1.1#53"} })
	h.toTunnel()
	h.run(580)
	gaps := correctiveGaps(h)
	if len(gaps) < 5 {
		t.Fatalf("only %d corrections in 10 minutes: %v", len(gaps), gaps)
	}
	for _, g := range gaps[1:] { // the first is the fast correction after the tunnel write's reload
		if g < time.Minute {
			t.Fatalf("corrective reload %v after the reload before it: %v", g, gaps)
		}
	}
	if n := reloadAttempts(h); n > 12 {
		t.Fatalf("%d reloads in 10 minutes", n)
	}
	if h.mode() != "tunnel mismatch" || h.sys.count("alert=mismatch-persistent") < 1 {
		t.Fatalf("mode %q: %v", h.mode(), h.sys.lines)
	}
	if n := h.sys.count("reapply mode="); n > 2 {
		t.Fatalf("reapply logged %d times", n)
	}
	if h.dm.restarts() != 0 {
		t.Fatal("restarted")
	}
}
