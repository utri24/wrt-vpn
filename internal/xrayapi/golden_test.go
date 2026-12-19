package xrayapi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Goldens captured from Xray 26.11.9 on lab1; see testdata/xray-26.11.9/README.md.
func golden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "xray-26.11.9", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func goldenClient(t *testing.T, path, name string) *Client {
	msg := golden(t, name)
	return startFake(t, &fake{handlers: map[string]func([]byte) ([]byte, int, string){
		path: func([]byte) ([]byte, int, string) { return msg, 0, "" },
	}})
}

func TestGolden_BalancerInfoTCP(t *testing.T) {
	c := goldenClient(t, routingSvc+"GetBalancerInfo", "getbalancerinfo-priority-tcp.pb")
	bi, err := c.GetBalancerInfo(context.Background(), "priority-tcp")
	if err != nil {
		t.Fatal(err)
	}
	if bi.Override != "" || !reflect.DeepEqual(bi.Principle, []string{"proxy-welcome"}) {
		t.Fatalf("%+v", bi)
	}
}

func TestGolden_BalancerInfoCtl(t *testing.T) {
	c := goldenClient(t, routingSvc+"GetBalancerInfo", "getbalancerinfo-priority-ctl.pb")
	bi, err := c.GetBalancerInfo(context.Background(), "priority-ctl")
	if err != nil {
		t.Fatal(err)
	}
	if bi.Override != "" || !reflect.DeepEqual(bi.Principle, []string{"direct", "proxy-welcome", "utri-ssh"}) {
		t.Fatalf("%+v", bi)
	}
}

func TestGolden_TestRoute(t *testing.T) {
	for file, want := range map[string]string{
		"testroute-probe-ts-exit.pb": "ts-exit",
		"testroute-unknown-user.pb":  "blocked",
	} {
		c := goldenClient(t, routingSvc+"TestRoute", file)
		got, err := c.TestRoute(context.Background(), RoutingContext{InboundTag: "probe-in"})
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", file, got, err, want)
		}
	}
}

func TestGolden_SysStats(t *testing.T) {
	c := goldenClient(t, statsSvc+"GetSysStats", "getsysstats.pb")
	s, err := c.GetSysStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Uptime != 353 || s.NumGoroutine != 48 || s.NumGC != 12 || s.Alloc == 0 || s.Sys == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestGolden_QueryStats(t *testing.T) {
	c := goldenClient(t, statsSvc+"QueryStats", "querystats-outbound.pb")
	st, err := c.QueryStats(context.Background(), "outbound", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 14 {
		t.Fatalf("got %d stats", len(st))
	}
	m := map[string]int64{}
	for _, s := range st {
		m[s.Name] = s.Value
	}
	if v, ok := m["outbound>>>proxy-welcome>>>traffic>>>downlink"]; !ok || v != 411676 {
		t.Errorf("proxy-welcome downlink %d %v", v, ok)
	}
	// Zero counters are sent without field 2 and must still be listed.
	if v, ok := m["outbound>>>direct>>>traffic>>>uplink"]; !ok || v != 0 {
		t.Errorf("direct uplink %d %v", v, ok)
	}
	for k := range m {
		if !strings.HasPrefix(k, "outbound>>>") {
			t.Errorf("unexpected %q", k)
		}
	}
}

func TestGolden_ListOutbounds(t *testing.T) {
	c := goldenClient(t, handlerSvc+"ListOutbounds", "listoutbounds.synthetic.pb")
	tags, err := c.ListOutbounds(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"proxy-welcome", "direct", "dns-out", "blocked", "utri-ssh", "ts-nano", "ts-exit"}
	if !reflect.DeepEqual(tags, want) {
		t.Fatalf("%v", tags)
	}
}

func TestGolden_ErrorStatus(t *testing.T) {
	txt := strings.TrimSpace(string(golden(t, "getbalancerinfo-unknown-error.txt")))
	if txt != "error code=2 msg=app/router: cannot find tag" {
		t.Fatal(txt)
	}
	// Xray answers a trailers-only response with this status/message.
	c := startFake(t, &fake{handlers: map[string]func([]byte) ([]byte, int, string){
		routingSvc + "GetBalancerInfo": func([]byte) ([]byte, int, string) { return nil, 2, "app/router: cannot find tag" },
	}})
	_, err := c.GetBalancerInfo(context.Background(), "no-such-balancer")
	var ge *GRPCError
	if !errors.As(err, &ge) || ge.Code != 2 || ge.Message != "app/router: cannot find tag" {
		t.Fatalf("%v", err)
	}
}
