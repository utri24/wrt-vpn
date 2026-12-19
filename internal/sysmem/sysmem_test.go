package sysmem

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const meminfoFixture = `MemTotal:         127816 kB
MemFree:           20480 kB
MemAvailable:      52000 kB
Buffers:            1000 kB
Cached:            30000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
`

func TestReadMeminfo(t *testing.T) {
	m, err := ReadMeminfo(strings.NewReader(meminfoFixture))
	if err != nil {
		t.Fatal(err)
	}
	if m != (Meminfo{TotalKB: 127816, AvailKB: 52000}) {
		t.Fatalf("%+v", m)
	}
	m, err = ReadMeminfo(strings.NewReader("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 7 kB\nSwapTotal: 8 kB\nSwapFree: 4 kB\n"))
	if err != nil || m.AvailKB != 22 || m.SwapFreeKB != 4 {
		t.Fatalf("fallback %+v %v", m, err)
	}
	if _, err := ReadMeminfo(strings.NewReader("junk\n")); err == nil {
		t.Fatal("want error without MemTotal")
	}
}

func mkproc(t *testing.T, root string, pid, rss int, comm, cmdline string) {
	t.Helper()
	d := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	status := "Name:\t" + comm + "\nVmRSS:\t" + strconv.Itoa(rss) + " kB\nThreads:\t3\n"
	for f, c := range map[string]string{"comm": comm + "\n", "status": status, "cmdline": cmdline} {
		if err := os.WriteFile(filepath.Join(d, f), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProcScan(t *testing.T) {
	root := t.TempDir()
	mkproc(t, root, 100, 40000, "xray", "/usr/bin/xray\x00run\x00-config\x00/etc/xray/config.json\x00")
	mkproc(t, root, 101, 16000, "xray", "/usr/bin/xray\x00run\x00-config\x00/etc/xray-ts/config.json\x00")
	mkproc(t, root, 200, 90000, "tailscaled", "/usr/sbin/tailscaled\x00")
	mkproc(t, root, 300, 9000, "wrt-priority", "wrt-priority\x00run\x00")
	mkproc(t, root, 400, 1000, "sshd", "sshd\x00")
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := (&ProcScanner{Root: root, Self: 300}).Scan()
	if err != nil {
		t.Fatal(err)
	}
	want := []Proc{
		{"xray", 100, "xray", 40000}, {"xray-ts", 101, "xray", 16000},
		{"tailscaled", 200, "tailscaled", 90000}, {"wrt-priority", 300, "wrt-priority", 9000},
	}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: %+v want %+v", i, got[i], want[i])
		}
	}
}

type fakeKmsg struct {
	recs   []any // []byte or error
	seeked bool
	closed bool
}

func (f *fakeKmsg) ReadRecord() ([]byte, error) {
	if len(f.recs) == 0 {
		return nil, syscall.EAGAIN
	}
	r := f.recs[0]
	f.recs = f.recs[1:]
	if err, ok := r.(error); ok {
		return nil, err
	}
	return []byte(r.(string)), nil
}
func (f *fakeKmsg) SeekEnd() error { f.seeked = true; return nil }
func (f *fakeKmsg) Close() error   { f.closed = true; return nil }

const (
	recKilled = "6,1234,5678901,-;Out of memory: Killed process 4321 (tailscaled) total-vm:180000kB, anon-rss:110000kB, file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:120kB oom_score_adj:0\n SUBSYSTEM=x\n"
	recTask   = "6,1230,5678000,-;oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/,task=tailscaled,pid=4321,uid=0\n"
	recNoise  = "6,1235,5678902,-;br-lan: port 1 entered forwarding state\n"
)

func newKmsg(f *fakeKmsg, path string) *KmsgOOM {
	return &KmsgOOM{Open: func() (RecordReader, error) { return f, nil }, StatePath: path}
}

func TestKmsgOOMParseAndDedupe(t *testing.T) {
	f := &fakeKmsg{recs: []any{recNoise, recTask, syscall.EPIPE, recKilled, "garbage"}}
	k := newKmsg(f, "")
	// no persisted seq: first open seeks to end, records read afterwards are new
	got, err := k.Poll()
	if err != nil || !f.seeked {
		t.Fatalf("err=%v seeked=%v", err, f.seeked)
	}
	if len(got) != 1 || got[0] != (OOMKill{Seq: 1234, PID: 4321, Comm: "tailscaled", AnonRSSKB: 110000}) {
		t.Fatalf("%+v", got)
	}
	f.recs = []any{recKilled}
	if got, _ := k.Poll(); len(got) != 0 {
		t.Fatalf("duplicate reported: %+v", got)
	}
}

func TestKmsgOOMSummaryOnly(t *testing.T) {
	f := &fakeKmsg{recs: []any{recTask}}
	got, err := newKmsg(f, "").Poll()
	if err != nil || len(got) != 1 || got[0].AnonRSSKB != -1 || got[0].Comm != "tailscaled" || got[0].PID != 4321 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestKmsgOOMPersistedSeq(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kmsg.seq")
	if err := os.WriteFile(path, []byte("1234\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// already-handled kill (seq 1234) is skipped; a newer one is reported; no seek
	newer := strings.Replace(strings.Replace(recKilled, "1234", "1300", 1), "4321 (tailscaled)", "77 (xray)", 1)
	f := &fakeKmsg{recs: []any{recKilled, recNoise, newer}}
	got, err := newKmsg(f, path).Poll()
	if err != nil || f.seeked {
		t.Fatalf("err=%v seeked=%v", err, f.seeked)
	}
	if len(got) != 1 || got[0].PID != 77 || got[0].Comm != "xray" || got[0].Seq != 1300 {
		t.Fatalf("%+v", got)
	}
	b, _ := os.ReadFile(path)
	if strings.TrimSpace(string(b)) != "1300" {
		t.Fatalf("persisted %q", b)
	}
	// a restart re-reads the whole ring but reports nothing again
	f2 := &fakeKmsg{recs: []any{recKilled, recNoise, newer}}
	if got, _ := newKmsg(f2, path).Poll(); len(got) != 0 {
		t.Fatalf("re-reported after restart: %+v", got)
	}
}

func TestKmsgOOMOpenFailureOnce(t *testing.T) {
	k := &KmsgOOM{Open: func() (RecordReader, error) { return nil, errors.New("no /dev/kmsg") }}
	if _, err := k.Poll(); err == nil {
		t.Fatal("want first error")
	}
	if got, err := k.Poll(); got != nil || err != nil {
		t.Fatalf("second poll must be silent: %v %v", got, err)
	}
}

func TestKmsgOOMReadError(t *testing.T) {
	f := &fakeKmsg{recs: []any{errors.New("boom")}}
	k := newKmsg(f, "")
	if _, err := k.Poll(); err == nil || !f.closed {
		t.Fatalf("err=%v closed=%v", err, f.closed)
	}
}

func TestKmsgOOMMalformedLines(t *testing.T) {
	bad := []string{
		"6,10,1,-;Out of memory: Killed process 4321 (tailscal\n",
		"6,11,1,-;Out of memory: Killed process\n",
		"6,12,1,-;Out of memory: Killed process 4321 (xray) total-vm:1kB, anon-rss:\n",
		"6,13,1,-;Out of memory: Killed process 4321 (xray) total-vm:1kB, file-rss:5kB\n",
		"6,14,1,-;Out of memory: Killed process abc (xray) total-vm:1kB, anon-rss:5kB\n",
		"6,15,1,-;Out of memory: Killed process 99999999999999999999 (xray) total-vm:1kB, anon-rss:5kB\n",
		"6,16,1,-;oom-kill:constraint=CONSTRAINT_NONE,task=xray,pid=x,uid=0\n",
		"6,17,1,-;oom-kill:constraint=CONSTRAINT_NONE,task=xray\n",
		"6,18,1,-;oom-kill:\n",
		"6,19,1,-;\n",
		"nosemicolon",
	}
	recs := make([]any, len(bad))
	for i, b := range bad {
		recs[i] = b
	}
	got, err := newKmsg(&fakeKmsg{recs: recs}, "").Poll()
	if err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}
