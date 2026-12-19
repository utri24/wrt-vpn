package probe

import (
	"context"
	"encoding/binary"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBuildDNSQuery(t *testing.T) {
	q := BuildDNSQuery(0xabcd, "example.com")
	want := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if !reflect.DeepEqual(q, want) {
		t.Fatalf("% x", q)
	}
	c := BuildChaosTXTQuery(1, "whoami.cloudflare.")
	if c[len(c)-4] != 0 || c[len(c)-3] != 16 || c[len(c)-2] != 0 || c[len(c)-1] != 3 {
		t.Fatalf("qtype/qclass % x", c[len(c)-4:])
	}
}

func resp(q []byte, rcode byte, answers ...[]byte) []byte {
	m := append([]byte{}, q...)
	m[2] |= 0x80
	m[3] |= rcode
	binary.BigEndian.PutUint16(m[6:], uint16(len(answers)))
	for _, a := range answers {
		m = append(m, a...)
	}
	return m
}

func answer(typ, class uint16, rdata []byte) []byte {
	b := []byte{0xC0, 0x0C}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, class)
	b = append(b, 0, 0, 0, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func TestCountARecords(t *testing.T) {
	q := BuildDNSQuery(7, "a.b")
	m := resp(q, 0, answer(1, 1, []byte{1, 2, 3, 4}), answer(5, 1, []byte{1, 0}), answer(1, 1, []byte{5, 6, 7, 8}))
	if n, err := CountARecords(m, 7); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	for name, tc := range map[string]struct {
		m  []byte
		id uint16
	}{
		"id":       {m, 8},
		"nxdomain": {resp(q, 3), 7},
		"query":    {q, 7},
		"short":    {m[:5], 7},
		"trunc rr": {m[:len(m)-2], 7},
	} {
		if _, err := CountARecords(tc.m, tc.id); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseWhoami(t *testing.T) {
	q := BuildChaosTXTQuery(9, "whoami.cloudflare")
	ip := "203.0.113.7"
	m := resp(q, 0, answer(16, 3, append([]byte{byte(len(ip))}, ip...)))
	got, err := ParseWhoami(m, 9)
	if err != nil || got != ip {
		t.Fatalf("%q %v", got, err)
	}
	// Multiple character-strings are joined.
	m = resp(q, 0, answer(16, 3, []byte{3, '1', '.', '2', 2, '.', '3'}))
	if got, _ := ParseWhoami(m, 9); got != "1.2.3" {
		t.Fatalf("%q", got)
	}
	if _, err := ParseWhoami(resp(q, 0), 9); err == nil {
		t.Error("want no TXT")
	}
	if _, err := ParseWhoami(resp(q, 0, answer(16, 3, []byte{9, 'a'})), 9); err == nil {
		t.Error("want bad txt")
	}
	if _, err := ParseWhoami(resp(q, 5), 9); err == nil {
		t.Error("want rcode error")
	}
}

type seq struct{ vals []int }

func (s *seq) Intn(n int) int {
	v := min(s.vals[0], n-1)
	s.vals = s.vals[1:]
	return v
}

func TestNewRangeBounds(t *testing.T) {
	r := NewRange(&seq{[]int{0, 0}}, 0)
	if r.Size() != MinRangeSize || r.Off != 0 || r.String() != "0-24575" {
		t.Fatalf("%+v", r)
	}
	r = NewRange(&seq{[]int{1 << 30, 1 << 30}}, 0)
	if r.Size() != MaxRangeSize || r.End != RangeLimit-2 {
		t.Fatalf("%+v", r)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		r := NewRange(rng, 0)
		if r.Size() < MinRangeSize || r.Size() > MaxRangeSize || r.Off < 0 || r.End >= RangeLimit {
			t.Fatalf("out of bounds %+v", r)
		}
	}
}

func TestNewRangePerTargetMaxEnd(t *testing.T) {
	for _, maxEnd := range []int{MaxRangeSize, MaxRangeSize + 1, 150000, 276000, RangeLimit} {
		rng := rand.New(rand.NewSource(int64(maxEnd)))
		for i := 0; i < 20000; i++ {
			r := NewRange(rng, maxEnd)
			if r.Size() < MinRangeSize || r.Size() > MaxRangeSize || r.Off < 0 || r.End >= maxEnd {
				t.Fatalf("maxEnd %d: out of bounds %+v", maxEnd, r)
			}
		}
	}
}

func TestCurlArgs(t *testing.T) {
	a, err := CurlArgs(CurlOptions{
		ProxyAddr: "127.0.0.1:19150", User: "probe-ts-nano", Password: "probe",
		URL: "https://meduza.io/", Range: Range{1000, 25999}, MaxFilesize: 200000,
		ConnectTimeout: 5 * time.Second, MaxTime: 9750 * time.Millisecond,
		TraceConnectTimeout: 2 * time.Second, TraceMaxTime: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(a, " ")
	for _, want := range []string{
		"-x http://probe-ts-nano:probe@127.0.0.1:19150", "-r 1000-25999", "--max-filesize 200000",
		"--connect-timeout 5", "-m 9.75", "--next", "https://meduza.io/cdn-cgi/trace", "-o /dev/null",
	} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q in %s", want, j)
		}
	}
	// Each transfer carries its own limits: Range 5 s / 9.75 s, trace 2 s / 2 s.
	next := strings.Index(j, "--next")
	if !strings.Contains(j[:next], "--connect-timeout 5") || !strings.Contains(j[:next], "-m 9.75") ||
		!strings.Contains(j[next:], "--connect-timeout 2") || !strings.Contains(j[next:], "-m 2 ") {
		t.Errorf("per-transfer limits: %s", j)
	}
	if strings.Count(j, "%{http_code} %{size_download} %{num_connects}") != 2 {
		t.Errorf("want 2 write-outs: %s", j)
	}
	if a[len(a)-1] != "https://meduza.io/cdn-cgi/trace" || strings.Count(j, "-r ") != 1 {
		t.Errorf("trace transfer must be last and not ranged: %s", j)
	}
	b, _ := CurlArgs(CurlOptions{ProxyAddr: "x:1", URL: "https://a.example/p", TraceHost: "cloudflare.com", Range: Range{0, 9}})
	if !strings.Contains(strings.Join(b, " "), "https://cloudflare.com/cdn-cgi/trace") || strings.Contains(strings.Join(b, " "), "@") {
		t.Errorf("%v", b)
	}
	if _, err := CurlArgs(CurlOptions{ProxyAddr: "x:1", URL: "nonsense"}); err == nil {
		t.Error("want bad url error")
	}
	if _, err := CurlArgs(CurlOptions{URL: "https://a/"}); err == nil {
		t.Error("want empty proxy error")
	}
}

func TestParseCurlOutput(t *testing.T) {
	out := "\nWRTPROBE 206 40000 1\n" +
		"fl=1f1\nip=203.0.113.7\nts=1.2\nloc=NL\nwarp=on\n\nWRTPROBE 200 300 0\n"
	r, err := ParseCurlOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Transfers) != 2 || r.Transfers[0] != (Transfer{206, 40000, 1}) || r.Transfers[1].NumConnects != 0 {
		t.Fatalf("%+v", r.Transfers)
	}
	if r.Trace != (Trace{IP: "203.0.113.7", Loc: "NL", Warp: "on"}) {
		t.Fatalf("%+v", r.Trace)
	}
	for _, bad := range []string{"WRTPROBE 1 2\n", "WRTPROBE x 1 1\n", "WRTPROBE 200 y 1\n", "WRTPROBE 200 1 z\n"} {
		if _, err := ParseCurlOutput(bad); err == nil {
			t.Errorf("want error for %q", bad)
		}
	}
	if r, err := ParseCurlOutput(""); err != nil || len(r.Transfers) != 0 {
		t.Errorf("empty %+v %v", r, err)
	}
}

// fixedRand returns scripted values clamped into [0, n).
type fixedRand struct{ vals []int }

func (f *fixedRand) Intn(n int) int {
	if n <= 0 {
		panic("Intn of non-positive n")
	}
	v := f.vals[0]
	if len(f.vals) > 1 {
		f.vals = f.vals[1:]
	}
	if v >= n {
		v = n - 1
	}
	return v
}

// PA-F6: max_end at the minimum with a maximal size draw must not panic.
func TestPA_F6_RangeBoundaries(t *testing.T) {
	for _, maxEnd := range []int{MaxRangeSize, MaxRangeSize + 1} {
		for _, sizeDraw := range []int{0, MaxRangeSize - MinRangeSize, 1 << 30} {
			for _, offDraw := range []int{0, 1 << 30} {
				r := NewRange(&fixedRand{vals: []int{sizeDraw, offDraw}}, maxEnd)
				if r.Size() < MinRangeSize || r.Size() > MaxRangeSize || r.Off < 0 || r.End >= maxEnd {
					t.Fatalf("maxEnd %d draws %d/%d: %+v", maxEnd, sizeDraw, offDraw, r)
				}
			}
		}
	}
	if r := NewRange(&fixedRand{vals: []int{1 << 30}}, MaxRangeSize); r.Size() != MaxRangeSize || r.Off != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestParseCurlOutputProxyConnect(t *testing.T) {
	r, err := ParseCurlOutput("\nWRTPROBE 000 0 1 200\n\nWRTPROBE 206 5 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ProxyConnect) != 2 || r.ProxyConnect[0] != 200 || r.ProxyConnect[1] != 0 {
		t.Fatalf("%v", r.ProxyConnect)
	}
	if _, err := ParseCurlOutput("WRTPROBE 200 1 1 x\n"); err == nil {
		t.Error("want error for a bad http_connect")
	}
	args, _ := CurlArgs(CurlOptions{ProxyAddr: "127.0.0.1:1", URL: "https://a/", Range: Range{}})
	if !strings.Contains(strings.Join(args, " "), "%{http_connect}") {
		t.Error("write-out lacks http_connect")
	}
}

func TestExecRunnerStderr(t *testing.T) {
	out, errb, code, err := ExecRunner{}.ExecStderr(context.Background(), "/bin/sh", "-c", "echo o; echo 'Network is unreachable' >&2; exit 2")
	if err != nil || code != 2 || strings.TrimSpace(string(out)) != "o" || !strings.Contains(string(errb), "unreachable") {
		t.Fatalf("%q %q %d %v", out, errb, code, err)
	}
}
