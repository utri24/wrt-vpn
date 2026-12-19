package sim

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

type execRes struct {
	out string
	rc  int
	err error
}

// runCurl runs the curl model for one argument list on the fake clock.
func runCurl(t *testing.T, w *World, killIn time.Duration, args ...string) execRes {
	t.Helper()
	call := &tcpCall{path: TsNano, killAt: w.Clk.Now().Add(killIn)}
	ctx := context.WithValue(context.Background(), callKey{}, call)
	done := make(chan execRes, 1)
	go func() {
		out, rc, err := curlRunner{w}.Exec(ctx, "curl", args...)
		done <- execRes{string(out), rc, err}
	}()
	// Wait until Exec has read the fake clock and parked on its first fake
	// wait: a new goroutine is runnable from `go` until it parks, so this
	// neither sleeps nor guesses. The real-time guard only fails the test.
	for guard := time.Now().Add(10 * time.Second); clock.OtherGoroutinesRunnable(); runtime.Gosched() {
		if time.Now().After(guard) {
			t.Fatal("curl model never parked")
		}
	}
	for i := 0; i < 60; i++ {
		select {
		case r := <-done:
			return r
		default:
		}
		w.Advance(time.Second)
	}
	t.Fatal("curl model did not finish")
	return execRes{}
}

func rangeArgs(m string) []string {
	return []string{"-sS", "-x", "http://p", "--connect-timeout", "5", "-m", m, "-r", "0-24575", "-o", "/dev/null", "-w", "x", "https://meduza.io/"}
}

// Review finding 8: a transfer that hits its own -m never reports 206/exit 0.
func TestCurlModelTransferTimeoutIsNot206(t *testing.T) {
	w := steady(t, Options{})
	w.Slow(TsNano, 10*time.Second)
	r := runCurl(t, w, 30*time.Second, rangeArgs("3")...)
	if r.err != nil || r.rc != 28 || strings.Contains(r.out, "206") || !strings.Contains(r.out, "WRTPROBE 000 0 1 200") {
		t.Fatalf("%+v", r)
	}
}

// A kill during a later segment keeps the write-out of the completed one.
func TestCurlModelKilledLaterSegmentKeepsEarlierWriteOut(t *testing.T) {
	w := steady(t, Options{})
	w.Slow(TsNano, 500*time.Millisecond)
	args := append(rangeArgs("3"), "--next", "-sS", "--connect-timeout", "2", "-m", "3", "-r", "0-24575", "-o", "/dev/null", "-w", "x", "https://other.example/", "--next", "-sS", "-m", "2", "-o", "-", "-w", "x", "https://other.example/cdn-cgi/trace")
	r := runCurl(t, w, 700*time.Millisecond, args...)
	if r.err != context.DeadlineExceeded || !strings.Contains(r.out, "WRTPROBE 206") {
		t.Fatalf("%+v", r)
	}
}
