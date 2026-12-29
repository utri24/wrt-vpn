package probe

import (
	"context"
	"io"
	"slices"
	"testing"
	"time"
)

type streamFake struct {
	Runner
	run  func(ctx context.Context, out io.Writer) (int, error)
	args []string
}

func (s *streamFake) Stream(ctx context.Context, out io.Writer, _ string, args ...string) (int, error) {
	s.args = args
	return s.run(ctx, out)
}

func TestSpeed(t *testing.T) {
	const limit = 1 << 20
	for name, tc := range map[string]struct {
		chunks int // 64 KiB each, one per second
		code   int
		want   SpeedResult
	}{
		"complete":            {chunks: 16, want: SpeedResult{Bytes: limit}},
		"server sends more":   {chunks: 100, want: SpeedResult{Bytes: limit}},
		"time limit":          {chunks: 8, code: 28, want: SpeedResult{Bytes: 512 << 10}},
		"under 256 KB":        {chunks: 3, code: 28, want: SpeedResult{Bytes: 192 << 10, Err: "short"}},
		"error":               {chunks: 8, code: 56, want: SpeedResult{Bytes: 512 << 10, Err: "curl-exit-56"}},
		"smaller file":        {chunks: 8, want: SpeedResult{Bytes: 512 << 10}},
		"nothing but refused": {code: 22, want: SpeedResult{Err: "curl-exit-22"}},
	} {
		now := time.Unix(0, 0)
		run := &streamFake{}
		run.run = func(ctx context.Context, out io.Writer) (int, error) {
			for range tc.chunks {
				now = now.Add(time.Second)
				if _, err := out.Write(make([]byte, 64<<10)); err != nil {
					if ctx.Err() == nil {
						t.Errorf("%s: not stopped at the limit", name)
					}
					return -1, ctx.Err()
				}
			}
			return tc.code, nil
		}
		p := &Prober{Run: run, Now: func() time.Time { return now }}
		got := p.Speed(t.Context(), SpeedSpec{ProxyAddr: "127.0.0.1:19150", User: "probe-a", Password: "x", URL: "https://example.com/f", Bytes: limit})
		if tc.want.Err == "" {
			// 64 KiB a second after the first four chunks.
			tc.want.Mbit = 64 * 1024 * 8 / 1e6
		}
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
		for _, a := range []string{"http://probe-a:x@127.0.0.1:19150", "0-1048575", "10"} {
			if !slices.Contains(run.args, a) {
				t.Errorf("%s: no %q in %v", name, a, run.args)
			}
		}
	}
}

func TestSpeedCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	run := &streamFake{run: func(c context.Context, out io.Writer) (int, error) {
		_, _ = out.Write(make([]byte, 512<<10))
		cancel()
		return -1, context.Canceled
	}}
	got := (&Prober{Run: run}).Speed(ctx, SpeedSpec{ProxyAddr: "127.0.0.1:1", URL: "https://example.com/f", Bytes: 1 << 20})
	if got.Err != "cancelled" || got.Mbit != 0 {
		t.Fatalf("%+v", got)
	}
}

// The real runner stops a process that writes past the limit.
func TestExecStreamStops(t *testing.T) {
	c, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	m := &speedMeter{limit: 1 << 20, now: time.Now, stop: cancel}
	if _, err := (ExecRunner{}).Stream(c, m, "cat", "/dev/zero"); err == nil || m.total != 1<<20 {
		t.Fatalf("total %d err %v", m.total, err)
	}
}
