package tsapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const nanoIP = "100.64.0.1"

func loadFixture(t *testing.T, name string) Status {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "status-"+name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestDecodeCapturedFixture(t *testing.T) {
	st := loadFixture(t, "lab1")
	if st.BackendState != "Running" || len(st.Health) != 0 || st.Self == nil || !st.Self.Online || st.Self.HostName == "" || len(st.Peers) != 14 {
		t.Fatalf("%+v", st)
	}
	p, ok := st.Peer(nanoIP)
	if !ok || p.HostName != "hub" || !p.InNetworkMap || p.CurAddr == "" || p.LastHandshake.IsZero() || p.RxBytes == 0 {
		t.Fatalf("%+v", p)
	}
	var relayed int
	for _, q := range st.Peers {
		if q.CurAddr == "" && q.Relay != "" {
			relayed++
		}
	}
	if relayed == 0 {
		t.Fatal("fixture has no relayed peer")
	}
}

func TestFixturesHaveNoKeyMaterial(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.json")
	if len(files) < 8 {
		t.Fatalf("fixtures: %v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		s := strings.ToLower(string(b))
		for _, bad := range []string{"discokey", "machinekey", "publickey", "tskey", "authurl"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %s", f, bad)
			}
		}
	}
}

func TestGateVerdictFixtures(t *testing.T) {
	base := loadFixture(t, "lab1")
	hs := base.Peers["nodekey:fake09"].LastHandshake
	cases := []struct {
		fixture string
		ip      string
		want    Kind
	}{
		{"lab1", nanoIP, Eligible},
		{"relayed", nanoIP, Eligible},
		{"idle", nanoIP, Unverified},
		{"absent", nanoIP, Rejected},
		{"lab1", "100.64.9.9", Rejected},
		{"needslogin", nanoIP, Rejected},
		{"notinmap", nanoIP, Eligible}, // control health is a separate signal
		{"otherwarn", nanoIP, Eligible},
	}
	for _, c := range cases {
		v := GateVerdict(loadFixture(t, c.fixture), nil, c.ip)
		if v.Kind != c.want || v.Reason == "" {
			t.Errorf("%s %s: %v %q, want %v", c.fixture, c.ip, v.Kind, v.Reason, c.want)
		}
		if v.Usable() != (c.want == Eligible || c.want == Unverified) {
			t.Errorf("%s: Usable mismatch", c.fixture)
		}
	}
	if v := GateVerdict(Status{}, errors.New("boom"), nanoIP); v.Kind != Unknown || v.Usable() {
		t.Errorf("error: %+v", v)
	}
	// Peer Online must not matter.
	st := loadFixture(t, "lab1")
	st.Peers["nodekey:fake09"].Online = false
	if v := GateVerdict(st, nil, nanoIP); v.Kind != Eligible {
		t.Errorf("offline flag gated: %+v", v)
	}
	if v := GateVerdictAt(base, nil, nanoIP, hs.Add(3*time.Minute), 5*time.Minute); v.Kind != Eligible {
		t.Errorf("fresh: %+v", v)
	}
	if v := GateVerdictAt(base, nil, nanoIP, hs.Add(10*time.Minute), 5*time.Minute); v.Kind != Unverified || v.Reason != "stale handshake" {
		t.Errorf("stale: %+v", v)
	}
	if Kind(99).String() != "unknown" || Eligible.String() != "eligible" || Unverified.String() != "unverified" || Rejected.String() != "rejected" {
		t.Error("String")
	}
}

func TestControlHealthFixtures(t *testing.T) {
	cases := []struct {
		fixture string
		want    bool
		detail  string
	}{
		{"lab1", true, "no control warnable"},
		{"relayed", true, ""},
		{"otherwarn", true, ""},
		{"needslogin", false, "backend state NeedsLogin"},
		{"notinmap", false, "warnable not-in-map-poll"},
		{"maptimeout", false, "warnable mapresponse-timeout"},
	}
	for _, c := range cases {
		b, err := os.ReadFile(filepath.Join("testdata", "status-"+c.fixture+".json"))
		if err != nil {
			t.Fatal(err)
		}
		cl := fakeSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(b) }))
		h, err := cl.ControlHealth(context.Background())
		if err != nil || h.Connected != c.want || h.Source != "status.Health" || (c.detail != "" && h.Detail != c.detail) {
			t.Errorf("%s: %+v %v", c.fixture, h, err)
		}
	}
}

func TestErrorPathsNeverLeakBody(t *testing.T) {
	const secret = "SECRETTOKEN"
	handlers := map[string]http.HandlerFunc{
		"500":       func(w http.ResponseWriter, r *http.Request) { http.Error(w, secret, 500) },
		"malformed": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"Self": ` + secret)) },
		"wrongtype": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"BackendState": "` + secret + `", "Health": 5}`))
		},
	}
	for name, h := range handlers {
		cl := fakeSock(t, h)
		_, err := cl.ControlHealth(context.Background())
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", name, err)
		}
		if v := GateVerdict(Status{}, err, nanoIP); v.Kind != Unknown || strings.Contains(v.Reason, secret) {
			t.Errorf("%s: %+v", name, v)
		}
	}
	var ae *APIError
	_, err := New("/nonexistent/sock", time.Second).ControlHealth(context.Background())
	if err == nil || errors.As(err, &ae) {
		t.Errorf("socket missing: %v", err)
	}
}
