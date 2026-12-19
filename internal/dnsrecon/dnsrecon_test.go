package dnsrecon

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func keys(d Dump) []string {
	var k []string
	for a := range d.Servers {
		k = append(k, a)
	}
	return k
}

func TestParseDump(t *testing.T) {
	const e1, e0 = 1797440821, 1797440761
	tests := []struct {
		file      string
		notBefore int64
		wantErr   error
		epoch     int64
		servers   int
	}{
		{"single_server.log", 0, nil, e1, 1},
		{"two_servers.log", e1, nil, e1, 2},
		{"interleaved.log", 0, nil, e1, 2},
		{"old_match_new_mismatch.log", e0, nil, e1, 1},
		{"old_only.log", e1, ErrNoFreshDump, 0, 0},
		{"old_only.log", e0, nil, e0, 1},
		{"no_marker.log", 0, ErrIncomplete, 0, 0},
		{"head_lost.log", 0, ErrNoFreshDump, 0, 0},
		{"malformed_server.log", 0, ErrIncomplete, 0, 0},
		{"single_server.log", e1 + 1, ErrNoFreshDump, 0, 0},
	}
	for _, tc := range tests {
		d, err := parseDump(fixture(t, tc.file), tc.notBefore)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s nb=%d: err=%v want %v", tc.file, tc.notBefore, err, tc.wantErr)
			continue
		}
		if err == nil && (d.Epoch != tc.epoch || len(d.Servers) != tc.servers) {
			t.Errorf("%s: got epoch %d servers %v", tc.file, d.Epoch, keys(d))
		}
		if err != nil && (d.Epoch != 0 || d.Servers != nil) {
			t.Errorf("%s: dump returned alongside error", tc.file)
		}
	}
}

func TestParseDumpValues(t *testing.T) {
	d, err := parseDump(fixture(t, "single_server.log"), 0)
	if err != nil {
		t.Fatal(err)
	}
	want := ServerStats{Sent: 17399, Retried: 1402, Failed: 375, NXDomain: 3}
	if d.Servers["127.0.0.1#5300"] != want {
		t.Fatalf("got %+v", d.Servers)
	}
}

func TestParseDumpNewestMismatchWins(t *testing.T) {
	d, err := parseDump(fixture(t, "old_match_new_mismatch.log"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Servers["127.0.0.1#5300"]; !ok || len(d.Servers) != 1 {
		t.Fatalf("got %v", keys(d))
	}
}

func TestParseDumpIgnoresDHCPOnly(t *testing.T) {
	lines := []string{"Wed Dec 16 20:07:01 2026 daemon.info dnsmasq-dhcp[1]: time 1797440821"}
	if _, err := parseDump(lines, 0); !errors.Is(err, ErrNoFreshDump) {
		t.Fatalf("err=%v", err)
	}
}

func TestParseDumpDuplicateServerIncomplete(t *testing.T) {
	l := fixture(t, "single_server.log")
	l = append(l, l[len(l)-1])
	if _, err := parseDump(l, 0); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err=%v", err)
	}
}

func TestParseDumpEmptyServerListOK(t *testing.T) {
	l := fixture(t, "single_server.log")
	d, err := parseDump(l[:len(l)-1], 0)
	if err != nil || len(d.Servers) != 0 {
		t.Fatalf("d=%v err=%v", d, err)
	}
}

func dumpOf(addrs ...string) Dump {
	d := Dump{Servers: map[string]ServerStats{}}
	for _, a := range addrs {
		d.Servers[a] = ServerStats{}
	}
	return d
}

func TestClassify(t *testing.T) {
	good := Observation{ProcessPresent: true, PIDBefore: 7, PIDAfter: 7, LocalDNSOK: true,
		Dump: dumpOf("127.0.0.1#5053", "127.0.0.1#5054"), Expected: []string{"127.0.0.1#5054", "127.0.0.1#5053"}}
	mod := func(f func(*Observation)) Observation { o := good; f(&o); return o }
	tests := []struct {
		name string
		o    Observation
		want State
	}{
		{"ok", good, StateOK},
		{"down", mod(func(o *Observation) { o.ProcessPresent = false }), StateDown},
		{"down beats dns", mod(func(o *Observation) { o.ProcessPresent = false; o.LocalDNSOK = false }), StateDown},
		{"unresponsive", mod(func(o *Observation) { o.LocalDNSOK = false; o.LocalTimeout = true }), StateUnresponsive},
		{"local error is unverified", mod(func(o *Observation) { o.LocalDNSOK = false }), StateUnverified},
		{"pid change", mod(func(o *Observation) { o.PIDAfter = 8 }), StateUnverified},
		{"no fresh dump", mod(func(o *Observation) { o.DumpErr = ErrNoFreshDump; o.Dump = Dump{} }), StateUnverified},
		{"truncated", mod(func(o *Observation) { o.DumpErr = ErrIncomplete; o.Dump = Dump{} }), StateUnverified},
		{"extra upstream", mod(func(o *Observation) { o.Dump = dumpOf("127.0.0.1#5053", "127.0.0.1#5054", "1.1.1.1#53") }), StateMismatch},
		{"missing upstream is only a possible truncation", mod(func(o *Observation) { o.Dump = dumpOf("127.0.0.1#5053") }), StateUnverified},
		{"empty dump is a strict subset", mod(func(o *Observation) { o.Dump = Dump{Epoch: 1, Servers: map[string]ServerStats{}} }), StateUnverified},
		{"subset plus a foreign address is a mismatch", mod(func(o *Observation) { o.Dump = dumpOf("127.0.0.1#5053", "9.9.9.9#53") }), StateMismatch},
		{"swapped upstream", mod(func(o *Observation) { o.Dump = dumpOf("127.0.0.1#5053", "9.9.9.9#53") }), StateMismatch},
		{"empty both", mod(func(o *Observation) { o.Dump = Dump{}; o.Expected = nil }), StateOK},
	}
	for _, tc := range tests {
		if got := Classify(tc.o); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
}

// Historical matching dump with no fresh one classifies unverified end to end.
func TestClassifyHistoricalDumpUnverified(t *testing.T) {
	d, err := parseDump(fixture(t, "old_only.log"), 1797440821)
	o := Observation{ProcessPresent: true, PIDBefore: 1, PIDAfter: 1, LocalDNSOK: true,
		Dump: d, DumpErr: err, Expected: []string{"127.0.0.1#5053"}}
	if got := Classify(o); got != StateUnverified {
		t.Fatalf("got %s", got)
	}
}

var t0 = time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)

func at(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

func TestEscalatorMismatchAlertsAfterThreeAndNeverRestarts(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	if a := e.Next(StateMismatch, at(0)); a.Restart || a.Alert != "" {
		t.Fatalf("1st: %+v", a)
	}
	if a := e.Next(StateMismatch, at(30)); a.Restart || a.Alert != "" {
		t.Fatalf("2nd: %+v", a)
	}
	a := e.Next(StateMismatch, at(61))
	if a.Restart || a.Alert != "mismatch-persistent" {
		t.Fatalf("3rd: %+v", a)
	}
	for i := 0; i < 50; i++ {
		if a := e.Next(StateMismatch, at(100+i*60)); a.Restart {
			t.Fatal("mismatch must never restart")
		}
	}
}

func TestEscalatorCooldownAndHourLimit(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	restartAt := func(s int) Action {
		var out Action
		for i := 0; i < 3; i++ {
			a := e.Next(StateUnresponsive, at(s+i))
			if a.Restart {
				out.Restart = true
			}
			if a.Alert != "" {
				out.Alert = a.Alert
			}
		}
		return out
	}
	if a := restartAt(0); !a.Restart {
		t.Fatalf("first: %+v", a)
	}
	// Within cooldown (10m): blocked with alert.
	if a := restartAt(300); a.Restart || a.Alert != "restart-limit" {
		t.Fatalf("cooldown: %+v", a)
	}
	if a := restartAt(700); !a.Restart {
		t.Fatalf("after cooldown: %+v", a)
	}
	if a := restartAt(1400); !a.Restart {
		t.Fatalf("third: %+v", a)
	}
	// Fourth within the rolling hour: blocked although cooldown passed.
	if a := restartAt(2100); a.Restart || a.Alert != "restart-limit" {
		t.Fatalf("hourly: %+v", a)
	}
	// First restart (t=2) leaves the window after 3602s.
	if a := restartAt(3605); !a.Restart {
		t.Fatalf("window rolled: %+v", a)
	}
}

func TestEscalatorUnresponsiveThreshold(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	for i := 0; i < 2; i++ {
		if a := e.Next(StateUnresponsive, at(i)); a != (Action{}) {
			t.Fatalf("round %d: %+v", i, a)
		}
	}
	if a := e.Next(StateUnresponsive, at(2)); !a.Restart {
		t.Fatalf("3rd: %+v", a)
	}
}

func TestEscalatorUnverifiedNeverActs(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	if a := e.Next(StateUnverified, at(0)); a != (Action{}) {
		t.Fatalf("start: %+v", a)
	}
	if a := e.Next(StateUnverified, at(119)); a != (Action{}) {
		t.Fatalf("119s: %+v", a)
	}
	if a := e.Next(StateUnverified, at(120)); a.Alert != "unverified" {
		t.Fatalf("120s: %+v", a)
	}
	for i := 0; i < 500; i++ {
		a := e.Next(StateUnverified, at(120+i*60))
		if a.Restart {
			t.Fatalf("round %d: %+v", i, a)
		}
		if a.Alert != "unverified" {
			t.Fatalf("round %d alert %q", i, a.Alert)
		}
	}
}

func TestEscalatorUnverifiedTimerResets(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	e.Next(StateUnverified, at(0))
	e.Next(StateOK, at(100))
	if a := e.Next(StateUnverified, at(130)); a.Alert != "" {
		t.Fatalf("timer should restart: %+v", a)
	}
}

func TestEscalatorDownNeverRestarts(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	for i := 0; i < 50; i++ {
		a := e.Next(StateDown, at(i*60))
		if a.Alert != "down" || a.Restart {
			t.Fatalf("round %d: %+v", i, a)
		}
	}
}

func TestEscalatorOKResetsCounters(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	e.Next(StateMismatch, at(0))
	e.Next(StateMismatch, at(61))
	e.Next(StateOK, at(122))
	// Counter restarted: two more mismatches must not restart.
	if a := e.Next(StateMismatch, at(200)); a.Restart {
		t.Fatalf("%+v", a)
	}
	if a := e.Next(StateMismatch, at(300)); a.Restart {
		t.Fatalf("%+v", a)
	}
	e.Next(StateUnresponsive, at(400))
	e.Next(StateUnresponsive, at(401))
	e.Next(StateOK, at(402))
	if a := e.Next(StateUnresponsive, at(403)); a.Restart {
		t.Fatalf("%+v", a)
	}
}

func TestEscalatorInterleavedStateBreaksConsecutive(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	e.Next(StateUnresponsive, at(0))
	e.Next(StateUnresponsive, at(1))
	e.Next(StateUnverified, at(2))
	if a := e.Next(StateUnresponsive, at(3)); a.Restart {
		t.Fatalf("%+v", a)
	}
}

// Healthy local DNS with dump failures for many intervals: alert, no restart.
func TestEscalatorPersistentDumpFailureNoRestart(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	var alerts int
	for i := 0; i < 200; i++ {
		d, err := parseDump(fixture(t, "head_lost.log"), 1797440821)
		o := Observation{ProcessPresent: true, PIDBefore: 3, PIDAfter: 3, LocalDNSOK: true,
			Dump: d, DumpErr: err, Expected: []string{"127.0.0.1#5053", "127.0.0.1#5054"}}
		a := e.Next(Classify(o), at(i*60))
		if a.Restart {
			t.Fatalf("round %d: %+v", i, a)
		}
		if a.Alert == "unverified" {
			alerts++
		}
	}
	if alerts == 0 {
		t.Fatal("no alert raised")
	}
}

func TestDefaultEscalation(t *testing.T) {
	want := EscalationConfig{10 * time.Minute, 2 * time.Minute, 3, 3, 3}
	if got := DefaultEscalation(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestParseFreshDumpRejectsHistoricalEvenWithNewEpoch(t *testing.T) {
	old := fixture(t, "single_server.log") // epoch 1797440821
	// The clock stepped back: notBefore is below the old dump's epoch, but the
	// same raw lines were already in the pre-snapshot.
	if _, err := ParseFreshDump(old, old, 1797440000); !errors.Is(err, ErrNoFreshDump) {
		t.Errorf("err=%v, want ErrNoFreshDump", err)
	}
	// A new dump appended after the pre-snapshot is accepted.
	pfx := "Wed Dec 16 20:09:01 2026 daemon.info dnsmasq[1]: "
	post := append(append([]string(nil), old...), pfx+"time 1797440941",
		pfx+"cache size 1000, 0/10 cache insertions re-used unexpired cache entries.",
		pfx+"child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20.",
		pfx+"server 127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms",
		pfx+"server 127.0.0.1#5054: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms")
	d, err := ParseFreshDump(old, post, 0)
	if err != nil || len(d.Servers) != 2 {
		t.Errorf("new dump: %v %v", d, err)
	}
}

func TestParseFreshDumpAmbiguousDuplicateTimeLine(t *testing.T) {
	l := fixture(t, "single_server.log")
	post := append(append([]string(nil), l...), l...)
	if _, err := ParseFreshDump(nil, post, 0); !errors.Is(err, ErrIncomplete) {
		t.Errorf("err=%v, want ErrIncomplete", err)
	}
}

func TestEscalatorRestartHistoryRoundTrip(t *testing.T) {
	cfg := DefaultEscalation()
	e := NewEscalator(cfg)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	e.LoadRestarts([]time.Time{now.Add(-50 * time.Minute), now.Add(-30 * time.Minute), now.Add(-20 * time.Minute)})
	for i := 0; i < cfg.UnresponsiveRestartAfter; i++ {
		a := e.Next(StateUnresponsive, now)
		if a.Restart {
			t.Fatal("restart despite 3 in the last hour")
		}
		if i == cfg.UnresponsiveRestartAfter-1 && a.Alert != "restart-limit" {
			t.Errorf("alert %q", a.Alert)
		}
	}
	if got := e.Restarts(now.Add(35 * time.Minute)); len(got) != 1 {
		t.Errorf("restarts %v", got)
	}
}

func TestParseDumpInterleavedBetweenServerRows(t *testing.T) {
	p := "Wed Dec 16 20:07:01 2026 daemon.info dnsmasq[1]: "
	head := []string{p + "time 1797440821", p + "cache size 1000, 0/10 cache insertions re-used unexpired cache entries.", p + "child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20."}
	s1 := p + "server 127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	s2 := p + "server 127.0.0.1#5054: queries sent 2, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	noise := p + "read /etc/hosts - 12 names"
	for name, rows := range map[string][]string{
		"noise between": {s1, noise, s2},
		"noise first":   {noise, s1, s2},
		"noise last":    {s1, s2, noise},
	} {
		d, err := parseDump(append(append([]string(nil), head...), rows...), 0)
		if err != nil || len(d.Servers) != 2 {
			t.Errorf("%s: %v %v", name, d, err)
		}
	}
	bad := append(append([]string(nil), head...), s1, p+"server 127.0.0.1#5054: queries sent x", s2)
	if _, err := parseDump(bad, 0); !errors.Is(err, ErrIncomplete) {
		t.Errorf("malformed row: %v", err)
	}
	// A later dump's rows do not leak into the chosen one.
	two := append(append(append([]string(nil), head...), s1), p+"time 1797440999", head[1], head[2], s2)
	d, err := parseDump(two, 0)
	if err != nil || len(d.Servers) != 1 || d.Epoch != 1797440999 {
		t.Errorf("two dumps: %v %v", d, err)
	}
}

func TestEscalatorRestartsDisabled(t *testing.T) {
	e := NewEscalator(DefaultEscalation())
	e.DisableRestarts()
	var last Action
	for i := 0; i < 10; i++ {
		last = e.Next(StateUnresponsive, at(i))
		if last.Restart {
			t.Fatal("restart despite disabled budget")
		}
	}
	if last.Alert != "budget-unreadable" {
		t.Errorf("alert %q", last.Alert)
	}
}

func TestServerAddressTokens(t *testing.T) {
	ok := []string{"127.0.0.1#5053", "77.88.8.8#53", "8.8.8.8", "::1#53", "2001:db8::1#853", "fe80::1%eth0#53"}
	bad := []string{"not-an-address", "127.0.0.1#", "127.0.0.1#0", "127.0.0.1#65536", "127.0.0.1#x", "999.1.1.1#53", "127.0.0.1@eth0#53", "#53", "1.2.3#53"}
	line := func(a string) []string {
		return []string{
			"Dec 16 12:00:00 r daemon.info dnsmasq[1]: time 1000",
			"Dec 16 12:00:00 r daemon.info dnsmasq[1]: cache size 1000, 0/10 cache insertions re-used unexpired cache entries.",
			"Dec 16 12:00:00 r daemon.info dnsmasq[1]: child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20.",
			"Dec 16 12:00:00 r daemon.info dnsmasq[1]: server " + a + ": queries sent 5, retried 0, failed 0, nxdomain replies 0, avg. latency 10ms",
		}
	}
	for _, a := range ok {
		if _, err := parseDump(line(a), 0); err != nil {
			t.Errorf("%q rejected: %v", a, err)
		}
	}
	for _, a := range bad {
		if _, err := parseDump(line(a), 0); err == nil {
			t.Errorf("%q accepted", a)
		}
	}
}

func TestDumpNeedsItsCacheSection(t *testing.T) {
	p := "Wed Dec 16 20:07:01 2026 daemon.info dnsmasq[1]: "
	srv := p + "server 127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	tcp := p + "child processes for TCP requests: in use 0, highest since last SIGUSR1 0, max allowed 20."
	if _, err := parseDump([]string{p + "time 100", tcp, srv}, 0); !errors.Is(err, ErrIncomplete) {
		t.Errorf("no cache line: %v", err)
	}
	if _, err := parseDump([]string{p + "time 100", p + "cache size 1000, 0/1 cache insertions re-used unexpired cache entries.", tcp, srv}, 0); err != nil {
		t.Errorf("with cache line: %v", err)
	}
}

// parseDump is ParseFreshDump without a pre-snapshot.
func parseDump(lines []string, notBefore int64) (Dump, error) {
	return ParseFreshDump(nil, lines, notBefore)
}

func TestStructuralLinesMatchInFull(t *testing.T) {
	p := "Wed Dec 16 20:07:01 2026 daemon.info dnsmasq[1]: "
	srv := p + "server 127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	cache := p + "cache size 1000, 0/1 cache insertions re-used unexpired cache entries."
	tcpNew := p + "child processes for TCP requests: in use 0, highest since last SIGUSR1 14, max allowed 20."
	tcpOld := p + "child processes for TCP requests: 0, max. 20"
	ok := [][]string{{p + "time 100", cache, tcpNew, srv}, {p + "time 100", cache, tcpOld, srv}, {p + "time 100", cache, tcpOld + ".", srv}}
	for i, l := range ok {
		if _, err := parseDump(l, 0); err != nil {
			t.Errorf("complete form %d rejected: %v", i, err)
		}
	}
	bad := map[string][]string{
		"cut tcp marker":     {p + "time 100", cache, p + "child processes for TCP requests", srv},
		"cut tcp after use":  {p + "time 100", cache, p + "child processes for TCP requests: in use 0", srv},
		"cut tcp mid-phrase": {p + "time 100", cache, p + "child processes for TCP requests: in use 0, highest since", srv},
		"cut cache line":     {p + "time 100", p + "cache size 1000, 0/1 cache insert", tcpNew, srv},
		"cut cache numbers":  {p + "time 100", p + "cache size 1000,", tcpNew, srv},
		"time not digits":    {p + "time 10x", cache, tcpNew, srv},
		"time with sign":     {p + "time -5", cache, tcpNew, srv},
	}
	for name, l := range bad {
		if _, err := parseDump(l, 0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// unrelated interleaved dnsmasq messages stay ignored
	if _, err := parseDump([]string{p + "time 100", cache, p + "queries forwarded 5, queries answered locally 6", tcpNew, srv}, 0); err != nil {
		t.Errorf("interleaved message: %v", err)
	}
}

func TestBareServerAddressIsPort53(t *testing.T) {
	p := "Wed Dec 16 20:07:01 2026 daemon.info dnsmasq[1]: "
	cache := p + "cache size 1000, 0/1 cache insertions re-used unexpired cache entries."
	tcp := p + "child processes for TCP requests: in use 0, highest since last SIGUSR1 14, max allowed 20."
	row := func(a string) string {
		return p + "server " + a + ": queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	}
	d, err := parseDump([]string{p + "time 100", cache, tcp, row("77.88.8.8"), row("77.88.8.1#53")}, 0)
	if err != nil || len(d.Servers) != 2 {
		t.Fatalf("%v %v", d, err)
	}
	for _, k := range []string{"77.88.8.8#53", "77.88.8.1#53"} {
		if _, ok := d.Servers[k]; !ok {
			t.Errorf("missing %s in %v", k, d.Servers)
		}
	}
	if _, err := parseDump([]string{p + "time 100", cache, tcp, row("77.88.8.8"), row("77.88.8.8#53")}, 0); err == nil {
		t.Error("a duplicate after normalisation must be malformed")
	}
}

func TestClosedDumpLineRule(t *testing.T) {
	p := "Wed Dec 16 20:07:01 2026 daemon.info dnsmasq[1]: "
	cache := p + "cache size 1000, 0/1 cache insertions re-used unexpired cache entries."
	tcp := p + "child processes for TCP requests: in use 0, highest since last SIGUSR1 14, max allowed 20."
	srv := p + "server 127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"
	good := []string{p + "time 100", cache, tcp, srv}
	cases := []struct {
		name  string
		lines []string
		err   error
	}{
		{"bare server word", []string{p + "time 100", cache, tcp, p + "server"}, ErrIncomplete},
		{"server plus garbage", []string{p + "time 100", cache, tcp, p + "server xyz"}, ErrIncomplete},
		{"server with a tab", []string{p + "time 100", cache, tcp, p + "server\t127.0.0.1#5053: queries sent 1, retried 0, failed 0, nxdomain replies 0, avg. latency 1ms"}, ErrIncomplete},
		{"server before the TCP line", []string{p + "time 100", cache, srv, tcp}, ErrIncomplete},
		{"old bad time before a good dump", append([]string{p + "time invalid"}, good...), nil},
		{"old bad time after an older dump", append([]string{p + "time 50", cache, tcp, srv, p + "time 5x"}, good...), nil},
		{"bad time after the chosen one", append(append([]string(nil), good...), p+"time 1x"), ErrIncomplete},
		{"unrelated first words", []string{p + "time 100", cache, p + "queries forwarded 1", p + "pool memory in use 4", tcp, srv}, nil},
	}
	for _, c := range cases {
		if _, err := parseDump(c.lines, 0); !errors.Is(err, c.err) {
			t.Errorf("%s: err=%v want %v", c.name, err, c.err)
		}
	}
}
