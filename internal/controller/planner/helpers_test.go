package planner

import (
	"math/rand"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/health"
)

const cfgJSON = `{
  "tailnet_peer": "100.64.0.1",
  "paths": [
    {"tag": "ts-exit",       "gate": "tailscale", "udp_probe_port": 19201},
    {"tag": "ts-nano",       "gate": "tailscale", "udp_probe_port": 19202},
    {"tag": "proxy-welcome", "backoff": true,     "udp_probe_port": 19200},
    {"tag": "utri-ssh",      "gate": "utri-socks:127.0.0.1:1088"}
  ],
  "last_resort": ["utri-ssh"],
  "fail_open": "direct",
  "ctl_rotation": ["proxy-welcome", "utri-ssh", "direct"],
  "targets": ["https://meduza.io/"],
  "utri": {"host": "203.0.113.10", "user": "u", "port": 8080, "key": "/k", "known_hosts": "/kh"}
}`

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func mustCfg(t testing.TB) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// maxSource makes rand.Float64 return just below 1: worst-case positive jitter.
type maxSource struct{}

func (maxSource) Int63() int64 { return 1<<63 - 1<<10 }
func (maxSource) Seed(_ int64) {}

type hh struct {
	t   *testing.T
	v   *View
	now time.Time
	all []Action // every action returned by step so far
}

func newH(t *testing.T) *hh {
	t.Helper()
	v := NewView(mustCfg(t), health.Gen{Xray: "100", Endpoint: 1}, rand.New(rand.NewSource(1)))
	return &hh{t: t, v: v, now: t0}
}

func (h *hh) at(d time.Duration) { h.now = t0.Add(d) }

// step runs Next and applies every returned action.
func (h *hh) step() []Action {
	acts := Next(*h.v, h.now)
	for _, a := range acts {
		h.v.Apply(a, h.now)
	}
	h.all = append(h.all, acts...)
	return acts
}

// obs delivers a result the way the worker pool does: stamped with the round
// ID of the dispatch it completes (the in-flight entry), else the open round.
func (h *hh) obs(net, tag string, c health.Class, reason string) bool {
	ns := h.v.net(net)
	var rid uint64
	if in, ok := ns.Inflight[tag]; ok {
		rid = in.Round
	} else if ns.Round != nil {
		rid = ns.Round.ID
	}
	return h.obsRound(net, tag, c, reason, rid)
}

func (h *hh) obsRound(net, tag string, c health.Class, reason string, rid uint64) bool {
	return h.v.Observe(health.Observation{Path: tag, Net: net, Class: c, Reason: reason, At: h.now, Gen: h.v.Gen, Round: rid}, h.now)
}

func (h *hh) tcp(tag string, c health.Class) { h.obs(NetTCP, tag, c, "") }

func of[T Action](acts []Action) []T {
	var out []T
	for _, a := range acts {
		if x, ok := a.(T); ok {
			out = append(out, x)
		}
	}
	return out
}

func probeSet(acts []Action, net string, reason ProbeReason) map[string]bool {
	m := map[string]bool{}
	for _, p := range of[ProbeAction](acts) {
		if p.Net == net && p.Reason == reason {
			m[p.Path] = true
		}
	}
	return m
}

func switches(acts []Action, net string) []Switch {
	var out []Switch
	for _, s := range of[Switch](acts) {
		if s.Net == net {
			out = append(out, s)
		}
	}
	return out
}

func (h *hh) setBackoff(net, tag string) {
	p := h.v.net(net).path(tag)
	p.State, p.BackoffUntil = health.Backoff, h.now.Add(10*time.Minute)
}
