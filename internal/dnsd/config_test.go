package dnsd

import (
	"github.com/utri24/wrt-vpn/internal/dnspolicy"
	"strings"
	"testing"
)

func TestParseConfigDefaultsAndOverride(t *testing.T) {
	c, err := ParseConfig([]byte(`{"interval_s": 7, "rescue_allowed": false, "rescue": []}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.IntervalS != 7 || c.RescueAllowed || c.FailAfterS != 10 || len(c.Resolvers) != 3 || c.ServersFile != "/tmp/encrypted-dns.servers" {
		t.Errorf("%+v", c)
	}
}

func TestParseConfigRejects(t *testing.T) {
	res := `"resolvers":[{"name":"t","mode":"tunnel","port":5053,"url":"https://8.8.8.8/dns-query"},{"name":"d","mode":"direct","port":5055,"url":"https://1.1.1.1/dns-query"}]`
	if _, err := ParseConfig([]byte("{" + res + "}")); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	cases := map[string]string{
		"unknown key":    `{"bogus":1}`,
		"no direct":      `{"resolvers":[{"name":"t","mode":"tunnel","port":5053,"url":"https://8.8.8.8/x"}]}`,
		"no tunnel":      `{"resolvers":[{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"low port":       `{"resolvers":[{"name":"t","mode":"tunnel","port":53,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"dup port":       `{"resolvers":[{"name":"t","mode":"tunnel","port":5055,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"hostname url":   `{"resolvers":[{"name":"t","mode":"tunnel","port":5053,"url":"https://dns.google/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"http url":       `{"resolvers":[{"name":"t","mode":"tunnel","port":5053,"url":"http://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"bad mode":       `{"resolvers":[{"name":"t","mode":"x","port":5053,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"bad rescue":     `{"rescue":["dns.yandex.ru"]}`,
		"zero threshold": `{"fail_after_s":0}`,
		"empty path":     `{"mode_file":""}`,
		"trailing":       `{} {}`,
		"reserved name":  `{"resolvers":[{"name":"policy","mode":"tunnel","port":5053,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"upper name":     `{"resolvers":[{"name":"Tun","mode":"tunnel","port":5053,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"dash name":      `{"resolvers":[{"name":"t-1","mode":"tunnel","port":5053,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://8.8.8.8/x"}]}`,
		"bad probe name": `{"probe_names":["invalid..name"]}`,
		"long label":     `{"probe_names":["` + strings.Repeat("a", 64) + `.example"]}`,
		"bad control":    `{"local_control_name":"bad..name"}`,
		"hostname addr":  `{"local_dns_addr":"localhost:53"}`,
		"no port":        `{"local_dns_addr":"127.0.0.1"}`,
		"port zero":      `{"local_dns_addr":"127.0.0.1:0"}`,
		"port too big":   `{"local_dns_addr":"127.0.0.1:65536"}`,
		"no proxy":       `{"proxy":""}`,
	}
	for name, js := range cases {
		if _, err := ParseConfig([]byte(js)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderServers(t *testing.T) {
	c := DefaultConfig()
	if got := string(c.RenderServers(dnspolicy.Rescue)); !strings.Contains(got, "server=77.88.8.8\n") || strings.Contains(got, "#") {
		t.Errorf("rescue %q", got)
	}
	if k := c.Keys(dnspolicy.Rescue); k[0] != "77.88.8.8#53" {
		t.Errorf("keys %v", k)
	}
}

func TestParseConfigAcceptsNamesAndAddrs(t *testing.T) {
	for _, js := range []string{
		`{"probe_names":[".","example.com","a-b.example."]}`,
		`{"local_dns_addr":"127.0.0.1:5353"}`,
		`{"local_dns_addr":"[::1]:53"}`,
	} {
		if _, err := ParseConfig([]byte(js)); err != nil {
			t.Errorf("%s: %v", js, err)
		}
	}
}

func TestRescueRules(t *testing.T) {
	res := `"resolvers":[{"name":"t","mode":"tunnel","port":5053,"url":"https://8.8.8.8/x"},{"name":"d","mode":"direct","port":5055,"url":"https://9.9.9.10/x"}],`
	bad := map[string]string{
		"loopback":         `"rescue":["127.0.0.1"]`,
		"loopback other":   `"rescue":["127.1.2.3"]`,
		"multicast":        `"rescue":["224.0.0.1"]`,
		"unspecified":      `"rescue":["0.0.0.0"]`,
		"broadcast":        `"rescue":["255.255.255.255"]`,
		"ipv6":             `"rescue":["2a02:6b8::feed:0ff"]`,
		"hostname":         `"rescue":["dns.example"]`,
		"second entry bad": `"rescue":["77.88.8.8","224.1.1.1"]`,
		"prohibited+list":  `"rescue_allowed":false,"rescue":["77.88.8.8"]`,
		"allowed+empty":    `"rescue":[]`,
	}
	for name, js := range bad {
		if _, err := ParseConfig([]byte("{" + res + js + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Any other IPv4 is a valid last-resort resolver (owner decision 2026-12-17).
	for _, js := range []string{
		`"rescue":["77.88.8.8","77.88.8.1"]`, `"rescue":["1.1.1.1"]`, `"rescue":["8.8.8.8"]`,
		`"rescue":["192.168.1.1"]`, `"rescue":["10.0.0.1"]`, `"rescue":["100.64.0.1"]`, `"rescue":["9.9.9.10"]`,
		`"rescue_allowed":false,"rescue":[]`,
	} {
		if _, err := ParseConfig([]byte("{" + res + js + "}")); err != nil {
			t.Errorf("%s: %v", js, err)
		}
	}
}

func TestFleetTemplatesValidate(t *testing.T) {
	for _, f := range []string{"../../tooling/templates/wrt-dns/wrt-dns.json", "testdata/rescue-prohibited.json"} {
		if _, err := LoadConfig(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
