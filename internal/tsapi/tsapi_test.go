package tsapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const statusJSON = `{
 "Version":"1.96.4","BackendState":"Running","Health":["a warning"],
 "Self":{"Online":true,"TailscaleIPs":["100.64.0.9","fd7a::9"],"HostName":"lab1"},
 "Peer":{
  "nodekey:aaa":{"HostName":"hub","TailscaleIPs":["100.64.0.1"],"Online":true,"InNetworkMap":true,
    "CurAddr":"1.2.3.4:41641","Relay":"fra","LastHandshake":"2026-12-15T10:00:00Z","RxBytes":10,"TxBytes":20,"Extra":1},
  "nodekey:bbb":{"HostName":"other","TailscaleIPs":["100.64.0.2"],"Online":false,
    "LastHandshake":"0001-01-01T00:00:00Z"}
 }}`

func fakeSock(t *testing.T, h http.Handler) *Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	c := New(sock, 2*time.Second)
	t.Cleanup(c.Close)
	return c
}

func TestStatusAndPeer(t *testing.T) {
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Tailscale") != "localapi" || r.Host != "local-tailscaled.sock" {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path != "/localapi/v0/status" || r.URL.Query().Get("peers") != "true" || r.Method != "GET" {
			http.Error(w, "bad", 400)
			return
		}
		w.Write([]byte(statusJSON))
	}))
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.BackendState != "Running" || len(st.Health) != 1 || !st.Self.Online || len(st.Self.TailscaleIPs) != 2 || len(st.Peers) != 2 {
		t.Fatalf("%+v", st)
	}
	p := st.Peers["nodekey:aaa"]
	if p.CurAddr != "1.2.3.4:41641" || p.Relay != "fra" || p.RxBytes != 10 || p.TxBytes != 20 || !p.InNetworkMap ||
		p.LastHandshake.Year() != 2026 {
		t.Fatalf("%+v", p)
	}
	got, err := c.Peer(context.Background(), "100.64.0.1")
	if err != nil || got.HostName != "hub" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := c.Peer(context.Background(), "100.1.1.1"); err == nil {
		t.Fatal("want not found")
	}
	if p, ok := st.Peer("100.64.0.2"); !ok || p.Online || !p.LastHandshake.IsZero() && p.LastHandshake.Year() != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestPing(t *testing.T) {
	var gotQ string
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/localapi/v0/ping" {
			http.Error(w, "bad", 400)
			return
		}
		gotQ = r.URL.RawQuery
		w.Write([]byte(`{"IP":"100.64.0.1","NodeIP":"100.64.0.1","NodeName":"hub","LatencySeconds":0.0123,"Endpoint":"1.2.3.4:41641"}`))
	}))
	r, err := c.Ping(context.Background(), "100.64.0.1", "disco")
	if err != nil {
		t.Fatal(err)
	}
	if gotQ != "ip=100.64.0.1&type=disco" {
		t.Errorf("query %q", gotQ)
	}
	if !r.Direct() || r.Latency() != 12300*time.Microsecond || r.Err != "" {
		t.Fatalf("%+v", r)
	}
}

func TestPingErrInBody(t *testing.T) {
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Err":"timeout waiting for disco pong","DERPRegionID":1,"DERPRegionCode":"fra"}`))
	}))
	r, err := c.Ping(context.Background(), "100.1.1.1", "disco")
	if err != nil || r.Err == "" || r.Direct() {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestAPIError(t *testing.T) {
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "access denied", 403)
	}))
	_, err := c.Status(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 403 || ae.Body != "access denied" {
		t.Fatalf("%v", err)
	}
}

func TestBadJSONDoesNotLeakBody(t *testing.T) {
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"Self": SECRETTOKEN`)) }))
	_, err := c.Status(context.Background())
	if err == nil || contains(err.Error(), "SECRETTOKEN") {
		t.Fatalf("%v", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestTimeout(t *testing.T) {
	block := make(chan struct{})
	c := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer close(block)
	c.timeout = 100 * time.Millisecond
	if _, err := c.Status(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}

func TestNoSocket(t *testing.T) {
	c := New("/nonexistent/sock", time.Second)
	if _, err := c.Status(context.Background()); err == nil {
		t.Fatal("want error")
	}
}
