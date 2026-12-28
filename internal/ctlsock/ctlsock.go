// Package ctlsock is the wrt-priority control socket (plan section 2.9, task
// A10): one JSON request and one JSON response per connection, each
// newline-terminated, over a mode-0600 unix socket.
//
// Every op except "events" is forwarded to the controller owner through
// Submit. "events" is answered from the event ring (read-only, any
// goroutine). once and probe are serialized at the server so two operators
// can never interleave switches.
package ctlsock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller"
	"github.com/utri24/wrt-vpn/internal/state"
)

// Ops.
const (
	OpStatus          = controller.OpStatus
	OpEvents          = "events"
	OpOnce            = controller.OpOnce
	OpProbe           = controller.OpProbe
	OpSelfcheck       = controller.OpSelfcheck
	OpEndpointChanged = controller.OpEndpointChanged
	OpWGReopen        = controller.OpWGReopen
)

// Timeouts per op.
const (
	ProbeTimeout   = 20 * time.Second
	DefaultTimeout = 5 * time.Second
	maxRequest     = 64 << 10
)

// Request is the wire request.
type Request struct {
	Op   string            `json:"op"`
	Args map[string]string `json:"args,omitempty"`
}

// Response is the wire response. Data is raw JSON so clients can decode it
// into whatever they need.
type Response struct {
	OK   bool            `json:"ok"`
	Err  string          `json:"err,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// EventsData is the data of an "events" answer.
type EventsData struct {
	Instance string        `json:"instance"`
	Events   []state.Event `json:"events"`
	Gap      bool          `json:"gap"`
	FirstSeq uint64        `json:"first_seq"`
}

// Controller is the owner-side API (implemented by *controller.Loop).
type Controller interface {
	Submit(controller.Request) <-chan controller.Response
}

// Events is the read side of the event ring (implemented by *state.Ring).
type Events interface {
	Instance() string
	Since(instance string, seq uint64) (events []state.Event, gap bool, firstSeq uint64)
}

// OpTimeout returns the server-side wait for op.
func OpTimeout(op string) time.Duration {
	if op == OpProbe {
		return ProbeTimeout
	}
	return DefaultTimeout
}

// ParseSince parses "<instance>:<seq>". The instance may be empty, which
// never matches and so yields the whole ring with gap=true.
func ParseSince(s string) (instance string, seq uint64, err error) {
	if s == "" {
		return "", 0, nil
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, fmt.Errorf("since %q: want <instance>:<seq>", s)
	}
	seq, err = strconv.ParseUint(s[i+1:], 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("since %q: bad seq", s)
	}
	return s[:i], seq, nil
}

// Server serves the control socket.
type Server struct {
	Path string
	Ctl  Controller
	Ring Events

	// serial serializes once and probe (capacity 1).
	serial chan struct{}
}

// New returns a Server.
func New(path string, ctl Controller, ring Events) *Server {
	return &Server{Path: path, Ctl: ctl, Ring: ring, serial: make(chan struct{}, 1)}
}

// Listen prepares the socket. A leftover socket file is removed only when no
// live listener answers on it.
func (s *Server) Listen() (net.Listener, error) {
	if fi, err := os.Lstat(s.Path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", s.Path)
		}
		if c, derr := net.DialTimeout("unix", s.Path, time.Second); derr == nil {
			c.Close()
			return nil, fmt.Errorf("%s: another daemon is listening", s.Path)
		}
		if err := os.Remove(s.Path); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o177) // never visible with looser bits
	l, err := net.Listen("unix", s.Path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.Path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Serve accepts connections on l until ctx is cancelled, then closes l (which
// also unlinks the socket file) and waits for in-flight handlers.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); l.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); s.handle(ctx, c) }()
	}
}

// ListenAndServe is Listen followed by Serve.
func (s *Server) ListenAndServe(ctx context.Context) error {
	l, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(ctx, l)
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(DefaultTimeout))
	line, err := bufio.NewReaderSize(io.LimitReader(c, maxRequest), 4096).ReadBytes('\n')
	if err != nil && (err != io.EOF || len(line) == 0) {
		s.write(c, Response{Err: "read request: " + err.Error()}, DefaultTimeout)
		return
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		s.write(c, Response{Err: "bad request: " + err.Error()}, DefaultTimeout)
		return
	}
	s.write(c, s.Dispatch(ctx, req), DefaultTimeout)
}

func (s *Server) write(c net.Conn, r Response, d time.Duration) {
	b, err := json.Marshal(r)
	if err != nil {
		b, _ = json.Marshal(Response{Err: "encode: " + err.Error()})
	}
	_ = c.SetWriteDeadline(time.Now().Add(d))
	_, _ = c.Write(append(b, '\n'))
}

// Dispatch answers one request.
func (s *Server) Dispatch(ctx context.Context, req Request) Response {
	switch req.Op {
	case OpEvents:
		return s.events(req)
	case OpStatus, OpOnce, OpProbe, OpSelfcheck, OpEndpointChanged, OpWGReopen:
	default:
		return Response{Err: fmt.Sprintf("unknown op %q", req.Op)}
	}
	timeout := OpTimeout(req.Op)
	tm := time.NewTimer(timeout)
	defer tm.Stop()
	if req.Op == OpOnce || req.Op == OpProbe {
		select {
		case s.serial <- struct{}{}:
			defer func() { <-s.serial }()
		case <-tm.C:
			return Response{Err: "timeout waiting for another once/probe request"}
		case <-ctx.Done():
			return Response{Err: "shutting down"}
		}
	}
	ch := s.Ctl.Submit(controller.Request{Op: req.Op, Args: req.Args})
	select {
	case r := <-ch:
		return convert(r)
	case <-tm.C:
		return Response{Err: fmt.Sprintf("timeout after %s waiting for controller", timeout)}
	case <-ctx.Done():
		return Response{Err: "shutting down"}
	}
}

func convert(r controller.Response) Response {
	out := Response{OK: r.OK, Err: r.Err}
	if r.Data != nil {
		b, err := json.Marshal(r.Data)
		if err != nil {
			return Response{Err: "encode data: " + err.Error()}
		}
		out.Data = b
	}
	if !out.OK && out.Err == "" {
		out.Err = "request failed"
	}
	return out
}

func (s *Server) events(req Request) Response {
	if s.Ring == nil {
		return Response{Err: "no event ring"}
	}
	inst, seq, err := ParseSince(req.Args["since"])
	if err != nil {
		return Response{Err: err.Error()}
	}
	evs, gap, first := s.Ring.Since(inst, seq)
	if evs == nil {
		evs = []state.Event{}
	}
	b, _ := json.Marshal(EventsData{Instance: s.Ring.Instance(), Events: evs, Gap: gap, FirstSeq: first})
	return Response{OK: true, Data: b}
}

// ErrNoDaemon is returned by Call when nothing is listening on the socket.
var ErrNoDaemon = errors.New("wrt-priority daemon not running")

// Call sends req to the daemon at sock and waits up to timeout for the
// answer. A missing socket or refused connection yields an error wrapping
// ErrNoDaemon. A non-OK response is returned as data, not as an error.
func Call(sock string, req Request, timeout time.Duration) (Response, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("unix", sock)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOTSOCK) {
			return Response{}, fmt.Errorf("%w: %s", ErrNoDaemon, sock)
		}
		return Response{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return Response{}, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && (err != io.EOF || len(line) == 0) {
		return Response{}, fmt.Errorf("read response: %w", err)
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil {
		return Response{}, fmt.Errorf("bad response: %w", err)
	}
	return r, nil
}
