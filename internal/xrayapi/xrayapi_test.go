package xrayapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	m := []byte("hello")
	f := Frame(m)
	if len(f) != 10 || f[0] != 0 || f[4] != 5 {
		t.Fatalf("bad frame % x", f)
	}
	got, err := Unframe(f)
	if err != nil || !bytes.Equal(got, m) {
		t.Fatalf("unframe: %q %v", got, err)
	}
	if g, err := Unframe(Frame(nil)); err != nil || len(g) != 0 {
		t.Fatalf("empty: %v %v", g, err)
	}
}

func TestUnframeErrors(t *testing.T) {
	for name, b := range map[string][]byte{
		"short":      {0, 0, 0},
		"compressed": {1, 0, 0, 0, 0},
		"truncated":  {0, 0, 0, 0, 9, 'x'},
	} {
		if _, err := Unframe(b); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParsePBErrors(t *testing.T) {
	for name, b := range map[string][]byte{
		"bad tag":     {0x80},
		"bad varint":  {0x08, 0x80},
		"bad length":  {0x0a, 0x05, 'a'},
		"short fix64": {0x09, 1, 2},
		"short fix32": {0x0d, 1},
		"wire 3":      {0x0b},
	} {
		if _, err := parsePB(b); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if fs, err := parsePB([]byte{0x09, 1, 2, 3, 4, 5, 6, 7, 8, 0x0d, 1, 2, 3, 4}); err != nil || len(fs) != 2 {
		t.Errorf("fixed skip: %v %v", fs, err)
	}
}

func TestRequestEncodings(t *testing.T) {
	if got := encodeGetBalancerInfoReq("priority-tcp"); !bytes.Equal(got, append([]byte{0x0a, 12}, "priority-tcp"...)) {
		t.Errorf("getbalancerinfo % x", got)
	}
	want := append(append([]byte{0x0a, 1, 'b', 0x12, 1}, 't'), []byte{}...)
	if got := encodeOverrideReq("b", "t"); !bytes.Equal(got, want) {
		t.Errorf("override % x", got)
	}
	// Empty target clears the override: field 2 omitted.
	if got := encodeOverrideReq("b", ""); !bytes.Equal(got, []byte{0x0a, 1, 'b'}) {
		t.Errorf("override clear % x", got)
	}
	if got := encodeQueryStatsReq("outbound>>>", true); !bytes.Equal(got, append(append([]byte{0x0a, 11}, "outbound>>>"...), 0x10, 1)) {
		t.Errorf("querystats % x", got)
	}
}

func TestRoutingContextRoundTrip(t *testing.T) {
	in := RoutingContext{
		InboundTag: "probe-in", Network: 2, SourceIPs: [][]byte{{1, 2, 3, 4}},
		TargetIPs: [][]byte{{8, 8, 8, 8}}, SourcePort: 1000, TargetPort: 443,
		TargetDomain: "meduza.io", Protocol: "tls", User: "probe-ts-nano", OutboundTag: "ts-nano",
	}
	out, err := decodeRoutingContext(encodeRoutingContext(in))
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("roundtrip: %+v %v", out, err)
	}
}

func TestTestRouteRequestLayout(t *testing.T) {
	b := encodeTestRouteReq(RoutingContext{InboundTag: "probe-in", User: "u"}, []string{"outboundTag"}, true)
	fs, err := parsePB(b)
	if err != nil || len(fs) != 3 {
		t.Fatalf("%v %v", fs, err)
	}
	if fs[0].Num != 1 || fs[1].Num != 2 || string(fs[1].Bytes) != "outboundTag" || fs[2].Num != 3 || fs[2].Varint != 1 {
		t.Fatalf("layout %+v", fs)
	}
	rc, _ := decodeRoutingContext(fs[0].Bytes)
	if rc.InboundTag != "probe-in" || rc.User != "u" {
		t.Fatalf("inner %+v", rc)
	}
}

func TestDecodeBalancerInfo(t *testing.T) {
	// Response{balancer=1:{override=5:{target=2:"ts-nano"}, principle_target=6:{tag=1: a, b}}}
	ov := appendString(nil, 2, "ts-nano")
	pt := appendString(appendString(nil, 1, "proxy-welcome"), 1, "ts-nano")
	bm := appendBytes(appendBytes(nil, 5, ov), 6, pt)
	bi, err := decodeGetBalancerInfoResp(appendBytes(nil, 1, bm))
	if err != nil {
		t.Fatal(err)
	}
	if bi.Override != "ts-nano" || !reflect.DeepEqual(bi.Principle, []string{"proxy-welcome", "ts-nano"}) {
		t.Fatalf("%+v", bi)
	}
	if bi, err := decodeGetBalancerInfoResp(nil); err != nil || bi.Override != "" {
		t.Fatalf("empty %+v %v", bi, err)
	}
	if _, err := decodeGetBalancerInfoResp([]byte{0x0a, 5}); err == nil {
		t.Fatal("want error on truncated")
	}
}

func TestDecodeSysStats(t *testing.T) {
	b := appendUvarint(nil, 1, 17)
	b = appendUvarint(b, 3, 1<<33)
	b = appendUvarint(b, 10, 4242)
	s, err := decodeSysStats(b)
	if err != nil || s.NumGoroutine != 17 || s.Alloc != 1<<33 || s.Uptime != 4242 {
		t.Fatalf("%+v %v", s, err)
	}
}

func statMsg(name string, v uint64) []byte {
	return appendBytes(nil, 1, appendUvarint(appendString(nil, 1, name), 2, v))
}

func TestDecodeQueryStats(t *testing.T) {
	b := append(statMsg("outbound>>>ts-nano>>>traffic>>>uplink", 100), statMsg("outbound>>>x>>>traffic>>>downlink", 5)...)
	st, err := decodeQueryStatsResp(b)
	if err != nil || len(st) != 2 || st[0].Value != 100 || st[1].Name != "outbound>>>x>>>traffic>>>downlink" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestDecodeListOutbounds(t *testing.T) {
	cfg := func(tag string) []byte {
		return appendBytes(nil, 1, append(appendString(nil, 1, tag), appendBytes(nil, 3, []byte("x"))...))
	}
	tags, err := decodeListOutbounds(append(cfg("direct"), cfg("ts-nano")...))
	if err != nil || !reflect.DeepEqual(tags, []string{"direct", "ts-nano"}) {
		t.Fatalf("%v %v", tags, err)
	}
}

// ---- fake h2c gRPC server ----

type fake struct {
	// path -> handler returning (response message, grpc-status, grpc-message)
	handlers map[string]func(req []byte) ([]byte, int, string)
	seen     map[string][]byte
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	msg, _ := Unframe(body)
	if f.seen != nil {
		f.seen[r.URL.Path] = msg
	}
	h, ok := f.handlers[r.URL.Path]
	if !ok {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
		w.Header().Set("Grpc-Message", "unknown service")
		return
	}
	resp, code, gm := h(msg)
	w.Header().Set("Content-Type", "application/grpc")
	if code != 0 && resp == nil {
		// Trailers-only response.
		w.Header().Set("Grpc-Status", itoa(code))
		w.Header().Set("Grpc-Message", gm)
		return
	}
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(200)
	w.Write(Frame(resp))
	w.Header().Set("Grpc-Status", itoa(code))
	w.Header().Set("Grpc-Message", gm)
}

func itoa(n int) string { return strconv.Itoa(n) }

func startFake(t *testing.T, f *fake) *Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(f)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	c := New(strings.TrimPrefix(srv.URL, "http://"), 2*time.Second)
	t.Cleanup(c.Close)
	return c
}

func TestFakeServerEndToEnd(t *testing.T) {
	ov := appendString(nil, 2, "ts-nano")
	pt := appendString(nil, 1, "proxy-welcome")
	bal := appendBytes(nil, 1, appendBytes(appendBytes(nil, 5, ov), 6, pt))
	f := &fake{seen: map[string][]byte{}, handlers: map[string]func([]byte) ([]byte, int, string){
		routingSvc + "GetBalancerInfo":        func([]byte) ([]byte, int, string) { return bal, 0, "" },
		routingSvc + "OverrideBalancerTarget": func([]byte) ([]byte, int, string) { return []byte{}, 0, "" },
		routingSvc + "TestRoute": func(req []byte) ([]byte, int, string) {
			return encodeRoutingContext(RoutingContext{OutboundTag: "ts-nano"}), 0, ""
		},
		statsSvc + "GetSysStats": func([]byte) ([]byte, int, string) { return appendUvarint(nil, 10, 99), 0, "" },
		statsSvc + "QueryStats":  func([]byte) ([]byte, int, string) { return statMsg("a>>>b", 7), 0, "" },
		handlerSvc + "ListOutbounds": func([]byte) ([]byte, int, string) {
			return appendBytes(nil, 1, appendString(nil, 1, "direct")), 0, ""
		},
	}}
	c := startFake(t, f)
	ctx := context.Background()

	bi, err := c.GetBalancerInfo(ctx, "priority-tcp")
	if err != nil || bi.Override != "ts-nano" || len(bi.Principle) != 1 {
		t.Fatalf("bi %+v %v", bi, err)
	}
	if !bytes.Equal(f.seen[routingSvc+"GetBalancerInfo"], encodeGetBalancerInfoReq("priority-tcp")) {
		t.Error("request mismatch")
	}
	if err := c.OverrideBalancerTarget(ctx, "priority-tcp", "direct"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.seen[routingSvc+"OverrideBalancerTarget"], encodeOverrideReq("priority-tcp", "direct")) {
		t.Error("override request mismatch")
	}
	tag, err := c.TestRoute(ctx, RoutingContext{InboundTag: "probe-in", User: "probe-ts-nano"})
	if err != nil || tag != "ts-nano" {
		t.Fatalf("testroute %q %v", tag, err)
	}
	rc, _ := parsePB(f.seen[routingSvc+"TestRoute"])
	if len(rc) == 0 || rc[0].Num != 1 {
		t.Error("testroute request layout")
	}
	ss, err := c.GetSysStats(ctx)
	if err != nil || ss.Uptime != 99 {
		t.Fatalf("sys %+v %v", ss, err)
	}
	st, err := c.QueryStats(ctx, "a", false)
	if err != nil || len(st) != 1 || st[0].Value != 7 {
		t.Fatalf("stats %+v %v", st, err)
	}
	ob, err := c.ListOutbounds(ctx)
	if err != nil || !reflect.DeepEqual(ob, []string{"direct"}) {
		t.Fatalf("outbounds %v %v", ob, err)
	}
}

func TestTrailersOnlyError(t *testing.T) {
	f := &fake{handlers: map[string]func([]byte) ([]byte, int, string){
		routingSvc + "GetBalancerInfo": func([]byte) ([]byte, int, string) { return nil, 5, "balancer not found" },
	}}
	c := startFake(t, f)
	_, err := c.GetBalancerInfo(context.Background(), "nope")
	var ge *GRPCError
	if !errors.As(err, &ge) || ge.Code != 5 || ge.Message != "balancer not found" {
		t.Fatalf("err %v", err)
	}
	if IsTransport(err) {
		t.Error("grpc error must not be transport")
	}
}

func TestNonZeroStatusInTrailers(t *testing.T) {
	f := &fake{handlers: map[string]func([]byte) ([]byte, int, string){
		routingSvc + "OverrideBalancerTarget": func([]byte) ([]byte, int, string) { return []byte{}, 13, "boom" },
	}}
	c := startFake(t, f)
	err := c.OverrideBalancerTarget(context.Background(), "b", "t")
	var ge *GRPCError
	if !errors.As(err, &ge) || ge.Code != 13 {
		t.Fatalf("err %v", err)
	}
}

func TestUnimplementedService(t *testing.T) {
	c := startFake(t, &fake{handlers: nil})
	_, err := c.GetSysStats(context.Background())
	var ge *GRPCError
	if !errors.As(err, &ge) || ge.Code != 12 {
		t.Fatalf("err %v", err)
	}
}

func TestTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	defer close(block)
	c := New(strings.TrimPrefix(srv.URL, "http://"), 100*time.Millisecond)
	defer c.Close()
	t0 := time.Now()
	_, err := c.GetBalancerInfo(context.Background(), "x")
	if !IsTransport(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if time.Since(t0) > 2*time.Second {
		t.Error("timeout not honoured")
	}
}

func TestContextCancel(t *testing.T) {
	c := startFake(t, &fake{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.GetSysStats(ctx); !IsTransport(err) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestConnectionRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	c := New(addr, time.Second)
	if _, err := c.GetSysStats(context.Background()); !IsTransport(err) {
		t.Fatalf("err %v", err)
	}
}

func TestHTTPStatusNot200(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	c := New(strings.TrimPrefix(srv.URL, "http://"), time.Second)
	if _, err := c.GetSysStats(context.Background()); !IsTransport(err) {
		t.Fatalf("err %v", err)
	}
}

func TestMissingGRPCStatus(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(Frame(nil)) }))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	c := New(strings.TrimPrefix(srv.URL, "http://"), time.Second)
	if _, err := c.GetSysStats(context.Background()); !IsTransport(err) {
		t.Fatalf("err %v", err)
	}
}
