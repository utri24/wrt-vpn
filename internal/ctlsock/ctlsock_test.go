package ctlsock

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/state"
)

type fakeCtl struct {
	mu       sync.Mutex
	got      []controller.Request
	inflight atomic.Int32
	maxSeen  atomic.Int32
	delay    time.Duration
	hang     bool
	resp     func(controller.Request) controller.Response
}

func (f *fakeCtl) Submit(r controller.Request) <-chan controller.Response {
	ch := make(chan controller.Response, 1)
	f.mu.Lock()
	f.got = append(f.got, r)
	f.mu.Unlock()
	if f.hang {
		return ch
	}
	n := f.inflight.Add(1)
	for {
		m := f.maxSeen.Load()
		if n <= m || f.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	go func() {
		time.Sleep(f.delay)
		f.inflight.Add(-1)
		if f.resp != nil {
			ch <- f.resp(r)
			return
		}
		ch <- controller.Response{OK: true, Data: map[string]string{"op": r.Op}}
	}()
	return ch
}

func start(t *testing.T, ctl Controller, ring Events) (string, *Server, context.CancelFunc) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "c.sock")
	s := New(sock, ctl, ring)
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock, s, cancel
}

func TestRoundTripAllOps(t *testing.T) {
	ring := state.NewRing(clock.Real(), "inst1", 8)
	ring.Add(state.Event{Kind: "x"})
	ring.Add(state.Event{Kind: "y"})
	f := &fakeCtl{}
	sock, _, _ := start(t, f, ring)
	for _, op := range []string{OpStatus, OpOnce, OpProbe, OpSelfcheck, OpEndpointChanged} {
		r, err := Call(sock, Request{Op: op, Args: map[string]string{"path": "p"}}, 2*time.Second)
		if err != nil || !r.OK {
			t.Fatalf("%s: %v %+v", op, err, r)
		}
		var d map[string]string
		if err := json.Unmarshal(r.Data, &d); err != nil || d["op"] != op {
			t.Errorf("%s: data %s", op, r.Data)
		}
	}
	if len(f.got) != 5 || f.got[2].Args["path"] != "p" {
		t.Fatalf("submitted %+v", f.got)
	}
	// events: answered from the ring, not forwarded.
	r, err := Call(sock, Request{Op: OpEvents, Args: map[string]string{"since": "inst1:1"}}, time.Second)
	if err != nil || !r.OK {
		t.Fatal(err, r)
	}
	var ed EventsData
	json.Unmarshal(r.Data, &ed)
	if ed.Instance != "inst1" || len(ed.Events) != 1 || ed.Events[0].Seq != 2 || ed.Gap || ed.FirstSeq != 1 {
		t.Errorf("events: %+v", ed)
	}
	r, _ = Call(sock, Request{Op: OpEvents, Args: map[string]string{"since": "other:5"}}, time.Second)
	json.Unmarshal(r.Data, &ed)
	if !ed.Gap || len(ed.Events) != 2 {
		t.Errorf("instance change: %+v", ed)
	}
	r, _ = Call(sock, Request{Op: OpEvents, Args: map[string]string{"since": "bad"}}, time.Second)
	if r.OK || r.Err == "" {
		t.Errorf("bad since accepted: %+v", r)
	}
	if len(f.got) != 5 {
		t.Error("events must not reach the controller")
	}
}

func TestUnknownOpAndErrPassthrough(t *testing.T) {
	f := &fakeCtl{resp: func(controller.Request) controller.Response { return controller.Response{Err: "unknown path"} }}
	sock, _, _ := start(t, f, nil)
	r, err := Call(sock, Request{Op: "nope"}, time.Second)
	if err != nil || r.OK || r.Err == "" {
		t.Errorf("%v %+v", err, r)
	}
	r, _ = Call(sock, Request{Op: OpProbe}, time.Second)
	if r.OK || r.Err != "unknown path" {
		t.Errorf("%+v", r)
	}
	r, _ = Call(sock, Request{Op: OpEvents}, time.Second)
	if r.OK {
		t.Error("events without ring must fail")
	}
}

func TestOnceProbeSerialized(t *testing.T) {
	f := &fakeCtl{delay: 20 * time.Millisecond}
	sock, _, _ := start(t, f, nil)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		op := OpOnce
		if i%2 == 1 {
			op = OpProbe
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := Call(sock, Request{Op: op}, 5*time.Second); err != nil || !r.OK {
				t.Error(err, r)
			}
		}()
	}
	wg.Wait()
	if m := f.maxSeen.Load(); m != 1 {
		t.Errorf("once/probe interleaved: %d concurrent in the controller", m)
	}
}

func TestControllerTimeout(t *testing.T) {
	f := &fakeCtl{hang: true}
	s := New("", f, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := s.Dispatch(ctx, Request{Op: OpStatus})
	if r.OK || r.Err == "" {
		t.Errorf("%+v", r)
	}
	if OpTimeout(OpProbe) != 20*time.Second || OpTimeout(OpOnce) != 5*time.Second {
		t.Error("timeouts")
	}
}

func TestSocketMode0600(t *testing.T) {
	sock, _, _ := start(t, &fakeCtl{}, nil)
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestStaleSocketRemovedLiveKept(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s.sock")
	// Stale: a socket file with no listener.
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatal("stale file not left behind")
	}
	s1 := New(sock, &fakeCtl{}, nil)
	l1, err := s1.Listen()
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	// Live: second server must refuse and leave the socket alone.
	go func() {
		for {
			c, err := l1.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, err := New(sock, &fakeCtl{}, nil).Listen(); err == nil {
		t.Fatal("took over a live socket")
	}
	if c, err := net.Dial("unix", sock); err != nil {
		t.Errorf("live socket damaged: %v", err)
	} else {
		c.Close()
	}
	l1.Close()
	// A regular file is never removed.
	reg := filepath.Join(dir, "reg")
	os.WriteFile(reg, []byte("x"), 0o600)
	if _, err := New(reg, &fakeCtl{}, nil).Listen(); err == nil {
		t.Error("removed a regular file")
	}
}

func TestCallMissingDaemon(t *testing.T) {
	_, err := Call(filepath.Join(t.TempDir(), "none.sock"), Request{Op: OpStatus}, time.Second)
	if !errors.Is(err, ErrNoDaemon) {
		t.Errorf("missing: %v", err)
	}
	// Stale socket file: connection refused.
	sock := filepath.Join(t.TempDir(), "s")
	l, _ := net.Listen("unix", sock)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := Call(sock, Request{Op: OpStatus}, time.Second); !errors.Is(err, ErrNoDaemon) {
		t.Errorf("stale: %v", err)
	}
}

func TestParseSince(t *testing.T) {
	i, s, err := ParseSince("ab12:77")
	if err != nil || i != "ab12" || s != 77 {
		t.Error(i, s, err)
	}
	if i, s, err := ParseSince(""); err != nil || i != "" || s != 0 {
		t.Error(i, s, err)
	}
	for _, bad := range []string{"x", "a:b", "a:-1"} {
		if _, _, err := ParseSince(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMalformedRequest(t *testing.T) {
	sock, _, _ := start(t, &fakeCtl{}, nil)
	c, _ := net.Dial("unix", sock)
	defer c.Close()
	c.Write([]byte("not json\n"))
	var r Response
	json.NewDecoder(c).Decode(&r)
	if r.OK || r.Err == "" {
		t.Errorf("%+v", r)
	}
}
