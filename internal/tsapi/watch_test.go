package tsapi

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func notifyFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "notify-"+name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// fakeTS is a fake tailscaled: a status document and a controllable bus.
type fakeTS struct {
	t      *testing.T
	mu     sync.Mutex
	status string
	busErr int // when non-zero, the bus replies with this HTTP status
	conns  chan chan string
	masks  chan string
}

func newFakeTS(t *testing.T) (*fakeTS, *Client) {
	f := &fakeTS{t: t, conns: make(chan chan string, 16), masks: make(chan string, 16)}
	f.status = loadStatusRaw(t, "lab1")
	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		s := f.status
		f.mu.Unlock()
		if s == "" {
			http.Error(w, "down", 500)
			return
		}
		w.Write([]byte(s))
	})
	mux.HandleFunc("/localapi/v0/watch-ipn-bus", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Tailscale") != "localapi" {
			http.Error(w, "forbidden", 403)
			return
		}
		f.mu.Lock()
		code := f.busErr
		f.mu.Unlock()
		if code != 0 {
			http.Error(w, "nope", code)
			return
		}
		f.masks <- r.URL.Query().Get("mask")
		ch := make(chan string, 16)
		f.conns <- ch
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		for {
			select {
			case line, ok := <-ch:
				if !ok {
					return
				}
				w.Write([]byte(line + "\n"))
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	return f, fakeSock(t, mux)
}

func loadStatusRaw(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join("testdata", "status-"+name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fakeTS) setStatus(s string) { f.mu.Lock(); f.status = s; f.mu.Unlock() }
func (f *fakeTS) setBusErr(c int)    { f.mu.Lock(); f.busErr = c; f.mu.Unlock() }

func (f *fakeTS) nextConn() chan string {
	select {
	case c := <-f.conns:
		return c
	case <-time.After(5 * time.Second):
		f.t.Fatal("no bus connection")
		return nil
	}
}

func TestWatchHealthDecodes(t *testing.T) {
	f, c := newFakeTS(t)
	ch, err := c.WatchHealth(context.Background(), DefaultWatchMask)
	if err != nil {
		t.Fatal(err)
	}
	if m := <-f.masks; m != "130" {
		t.Fatalf("mask %q", m)
	}
	conn := f.nextConn()
	conn <- notifyFixture(t, "healthy")
	conn <- `{"Version":"x","Engine":{"RBytes":1}}` // neither state nor health: dropped
	conn <- notifyFixture(t, "maptimeout")
	ev := <-ch
	if ev.State != "Running" || ev.Health == nil || len(ev.Health.Warnings) != 0 {
		t.Fatalf("%+v", ev)
	}
	ev = <-ch
	w, ok := ev.Health.Has(CodeMapResponseTimeout)
	if !ok || ev.State != "" || w.BrokenSince.Format(time.RFC3339) != "2026-12-15T10:00:05Z" {
		t.Fatalf("%+v", ev)
	}
	conn <- `{"State": garbage SECRETTOKEN`
	if _, open := <-ch; open {
		t.Fatal("stream should end on an undecodable line")
	}
}

func TestWatchHealthAPIErrorAndClose(t *testing.T) {
	f, c := newFakeTS(t)
	f.setBusErr(403)
	_, err := c.WatchHealth(context.Background(), DefaultWatchMask)
	if ae, ok := err.(*APIError); !ok || ae.Status != 403 || strings.Contains(err.Error(), "nope") {
		t.Fatalf("%v", err)
	}
	f.setBusErr(0)
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := c.WatchHealth(ctx, DefaultWatchMask)
	if err != nil {
		t.Fatal(err)
	}
	f.nextConn()
	cancel()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("unexpected event")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("channel not closed after cancel")
	}
}

func TestReadLineLimit(t *testing.T) {
	br := newReader(strings.Repeat("a", 100) + "\nrest")
	l, err := readLine(br, 10)
	if err == nil || len(l) != 0 {
		t.Fatalf("%q %v", l, err)
	}
	br = newReader("abc\nrest")
	if l, err := readLine(br, 10); err != nil || string(l) != "abc" {
		t.Fatalf("%q %v", l, err)
	}
	if l, err := readLine(br, 10); err == nil || string(l) != "rest" {
		t.Fatalf("%q %v", l, err)
	}
}

// ---- watcher ----

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	f        *fakeTS
	clk      *fakeClock
	w        *ControlWatcher
	pollTick chan struct{}
	backoffs chan time.Duration
}

const testPoll = 10 * time.Second

func newHarness(t *testing.T, busErr ...int) *harness {
	f, c := newFakeTS(t)
	if len(busErr) > 0 {
		f.setBusErr(busErr[0])
	}
	h := &harness{f: f, clk: &fakeClock{t: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)},
		pollTick: make(chan struct{}), backoffs: make(chan time.Duration, 64)}
	h.w = NewControlWatcher(c, WatcherConfig{
		PollInterval: testPoll, Now: h.clk.now,
		Wait: func(ctx context.Context, d time.Duration) bool {
			if d == testPoll {
				select {
				case <-h.pollTick:
					return true
				case <-ctx.Done():
					return false
				}
			}
			select {
			case h.backoffs <- d:
				return true
			case <-ctx.Done():
				return false
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	h.w.Start(ctx)
	t.Cleanup(func() { cancel(); h.w.Close() })
	return h
}

// await returns the first verdict satisfying pred, re-evaluating after every
// watcher update.
func (h *harness) await(t *testing.T, what string, pred func(ControlHealth, error) bool) ControlHealth {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		ch, err := h.w.ControlHealth(context.Background())
		if pred(ch, err) {
			return ch
		}
		select {
		case <-h.w.changed:
		case <-deadline:
			t.Fatalf("timeout waiting for %s (last %+v, %v)", what, ch, err)
		}
	}
}

func (h *harness) tick() { h.pollTick <- struct{}{} }

func connected(want bool, src string) func(ControlHealth, error) bool {
	return func(c ControlHealth, err error) bool {
		return err == nil && c.Connected == want && c.Source == src
	}
}

func TestWatcherBusTransitions(t *testing.T) {
	h := newHarness(t)
	t0 := h.clk.now()
	conn := h.f.nextConn()
	conn <- notifyFixture(t, "healthy")
	c := h.await(t, "bus connected", connected(true, SourceBus))
	if !c.Since.Equal(t0) {
		t.Fatalf("since %v", c.Since)
	}

	// A visible warnable appears: Since is the warnable's BrokenSince.
	h.clk.advance(8*time.Minute + 5*time.Second)
	conn <- notifyFixture(t, "notinmappoll")
	c = h.await(t, "bus disconnected", connected(false, SourceBus))
	if c.Detail != "warnable not-in-map-poll" || c.Since.Format(time.RFC3339) != "2026-12-15T10:00:00Z" {
		t.Fatalf("%+v", c)
	}

	// Recovery: Since restarts at the observation time.
	h.clk.advance(time.Minute)
	recovered := h.clk.now()
	conn <- notifyFixture(t, "healthy")
	c = h.await(t, "recovered", connected(true, SourceBus))
	if !c.Since.Equal(recovered) {
		t.Fatalf("since %v want %v", c.Since, recovered)
	}

	// A non-Running backend is a disconnect.
	conn <- `{"State":2}`
	conn <- `{"Health":{"Warnings":null}}`
	c = h.await(t, "needs login", func(c ControlHealth, err error) bool { return err == nil && !c.Connected })
	if c.Detail != "backend state NeedsLogin" {
		t.Fatalf("%+v", c)
	}
}

func TestWatcherSelfOnlineIsFastSignal(t *testing.T) {
	h := newHarness(t)
	conn := h.f.nextConn()
	conn <- notifyFixture(t, "healthy")
	h.await(t, "connected", connected(true, SourceBus))

	// The bus stays healthy (the warnable is not visible yet) but the poll
	// sees Self.Online=false.
	h.clk.advance(30 * time.Second)
	off := `{"BackendState":"Running","Self":{"Online":false,"HostName":"lab"}}`
	h.f.setStatus(off)
	h.tick()
	c := h.await(t, "self offline", connected(false, SourceBus))
	if c.Detail != "self not in map poll" || !c.Since.Equal(h.clk.now()) {
		t.Fatalf("%+v", c)
	}
}

func TestWatcherReconnectAfterStreamDrop(t *testing.T) {
	h := newHarness(t)
	conn := h.f.nextConn()
	conn <- notifyFixture(t, "healthy")
	h.await(t, "bus", connected(true, SourceBus))

	close(conn) // tailscaled drops the stream
	h.await(t, "fallback to status", connected(true, SourceStatus))
	if d := <-h.backoffs; d != time.Second {
		t.Fatalf("backoff %v", d)
	}
	conn = h.f.nextConn() // reconnected
	if m := <-h.f.masks; m != "130" {
		t.Fatal(m)
	}
	conn <- notifyFixture(t, "maptimeout")
	c := h.await(t, "bus again", connected(false, SourceBus))
	if c.Detail != "warnable mapresponse-timeout" {
		t.Fatalf("%+v", c)
	}
	// A stream that delivered events resets the back-off.
	close(conn)
	h.await(t, "status again", func(c ControlHealth, err error) bool { return err == nil && c.Source == SourceStatus })
	if d := <-h.backoffs; d != time.Second {
		t.Fatalf("backoff after a productive stream: %v", d)
	}
}

func TestWatcherFallbackToStatusWhenBusUnavailable(t *testing.T) {
	h := newHarness(t, 404)
	// status says healthy
	h.await(t, "status", connected(true, SourceStatus))
	var got []time.Duration
	for len(got) < 7 {
		got = append(got, <-h.backoffs)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("backoffs %v", got)
		}
	}

	// status.Health carries the warnable: disconnected, via status.
	h.f.setStatus(loadStatusRaw(t, "notinmap"))
	h.clk.advance(9 * time.Minute)
	h.tick()
	c := h.await(t, "status disconnected", connected(false, SourceStatus))
	if c.Detail != "warnable not-in-map-poll" {
		t.Fatalf("%+v", c)
	}
}

func TestWatcherStaleWhenTailscaledUnreachable(t *testing.T) {
	h := newHarness(t, 500)
	h.await(t, "status", connected(true, SourceStatus))

	h.f.setStatus("") // status now fails
	h.tick()
	h.clk.advance(4 * testPoll) // the last good poll ages out
	h.await(t, "stale poll drops verdict", func(c ControlHealth, err error) bool { return err == ErrNoVerdict })
}

// A failed poll must not erase a previous negative poll: the bus alone says
// connected, so erasing it would flip the verdict to connected.
func TestWatcherFailedPollKeepsNegativePoll(t *testing.T) {
	h := newHarness(t)
	conn := h.f.nextConn()
	conn <- notifyFixture(t, "healthy")
	h.await(t, "connected", connected(true, SourceBus))

	h.f.setStatus(`{"BackendState":"Running","Self":{"Online":false,"HostName":"lab"}}`)
	h.tick()
	h.await(t, "poll disconnected", connected(false, SourceBus))

	h.f.setStatus("") // the next poll fails
	h.clk.advance(testPoll)
	h.tick()
	h.clk.advance(testPoll)
	c, err := h.w.ControlHealth(context.Background())
	if err != nil || c.Connected {
		t.Fatalf("failed poll erased the negative poll: %+v %v", c, err)
	}
	h.clk.advance(2 * testPoll) // ages out (3 intervals after the good poll)
	c, err = h.w.ControlHealth(context.Background())
	if err != nil || !c.Connected {
		t.Fatalf("negative poll did not age out: %+v %v", c, err)
	}
}

// ControlHealthNow judges one status call alone.
func TestClientControlHealthNow(t *testing.T) {
	f, c := newFakeTS(t)
	for status, want := range map[string]bool{
		`{"BackendState":"Running","Self":{"Online":true,"HostName":"lab"}}`:  true,
		`{"BackendState":"Running","Self":{"Online":false,"HostName":"lab"}}`: false,
		`{"BackendState":"NeedsLogin"}`:                                       false,
	} {
		f.setStatus(status)
		h, err := c.ControlHealthNow(context.Background())
		if err != nil || h.Connected != want {
			t.Fatalf("%s: %+v %v, want connected=%v", status, h, err, want)
		}
	}
	f.setStatus("")
	if _, err := c.ControlHealthNow(context.Background()); err == nil {
		t.Fatal("failing status must return an error")
	}
}

func TestWatcherNoVerdictBeforeFirstObservation(t *testing.T) {
	f, c := newFakeTS(t)
	f.setStatus("")
	f.setBusErr(500)
	w := NewControlWatcher(c, WatcherConfig{Wait: func(ctx context.Context, d time.Duration) bool { <-ctx.Done(); return false }})
	defer w.Close()
	if _, err := w.ControlHealth(context.Background()); err != ErrNoVerdict { // also lazily starts it
		t.Fatalf("%v", err)
	}
}

func TestClientWatcherIsSingleton(t *testing.T) {
	c := New("/nonexistent/sock", time.Second)
	if c.Watcher() != c.Watcher() {
		t.Fatal("not a singleton")
	}
}

func newReader(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), 16) }
