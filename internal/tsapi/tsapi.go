// Package tsapi is a minimal tailscaled LocalAPI client over its unix socket.
// Field names follow Tailscale v1.96.4 (ipn/ipnstate/ipnstate.go, ipn/localapi/localapi.go).
// It never logs or returns raw JSON bodies.
package tsapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const host = "local-tailscaled.sock"

// Self is the local node as reported by status.
type Self struct {
	Online       bool
	TailscaleIPs []string
	HostName     string
}

// PeerStatus is the subset of ipnstate.PeerStatus used by the controller.
type PeerStatus struct {
	TailscaleIPs  []string
	HostName      string
	Online        bool
	InNetworkMap  bool
	CurAddr       string // direct endpoint ip:port, empty when relayed
	Relay         string // DERP region code
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Status is the subset of ipnstate.Status used by the controller.
type Status struct {
	BackendState string
	Health       []string
	Self         *Self
	Peers        map[string]*PeerStatus // keyed by node key
}

// UnmarshalJSON maps the LocalAPI "Peer" key onto Peers.
func (s *Status) UnmarshalJSON(b []byte) error {
	var raw struct {
		BackendState string
		Health       []string
		Self         *Self
		Peer         map[string]*PeerStatus
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*s = Status{BackendState: raw.BackendState, Health: raw.Health, Self: raw.Self, Peers: raw.Peer}
	return nil
}

// Peer returns the peer that owns the Tailscale IP ip.
func (s *Status) Peer(ip string) (*PeerStatus, bool) {
	for _, p := range s.Peers {
		if p == nil {
			continue
		}
		for _, a := range p.TailscaleIPs {
			if a == ip {
				return p, true
			}
		}
	}
	return nil, false
}

// PingResult is ipnstate.PingResult.
type PingResult struct {
	IP             string
	NodeIP         string
	NodeName       string
	Err            string
	LatencySeconds float64
	Endpoint       string // direct path ip:port, empty when relayed
	PeerRelay      string
	DERPRegionID   int
	DERPRegionCode string
}

// Latency returns the measured round-trip time.
func (p *PingResult) Latency() time.Duration {
	return time.Duration(p.LatencySeconds * float64(time.Second))
}

// Direct reports whether the ping travelled a direct (non-DERP) path.
func (p *PingResult) Direct() bool { return p.Endpoint != "" && p.DERPRegionID == 0 }

// APIError is a non-200 LocalAPI reply.
type APIError struct {
	Status int
	Body   string // truncated error text
}

func (e *APIError) Error() string {
	// Body is deliberately not part of the message: it is remote-controlled
	// text that must not reach logs. Callers may inspect the field.
	return fmt.Sprintf("tailscaled localapi status %d", e.Status)
}

// Client talks to tailscaled's LocalAPI.
type Client struct {
	hc      *http.Client
	timeout time.Duration

	wOnce   sync.Once
	watcher *ControlWatcher
}

// Watcher returns the client's ControlWatcher, creating it on first use with
// default settings. It is not started until its first ControlHealth call (or
// an explicit Start). Close on the Client does not stop it; call
// Watcher().Close().
func (c *Client) Watcher() *ControlWatcher {
	c.wOnce.Do(func() { c.watcher = NewControlWatcher(c, WatcherConfig{}) })
	return c.watcher
}

// New returns a client for the unix socket at sock. timeout bounds each call.
func New(sock string, timeout time.Duration) *Client {
	return &Client{
		timeout: timeout,
		hc: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		}},
	}
}

// Close releases idle connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

func (c *Client) do(ctx context.Context, method, path string, q url.Values, out any) error {
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	u := "http://" + host + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Sec-Tailscale", "localapi") // CSRF guard
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return &APIError{Status: resp.StatusCode, Body: msg}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("tailscaled localapi: decode: %w", err)
	}
	return nil
}

// Status returns GET /localapi/v0/status?peers=true.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var st Status
	if err := c.do(ctx, "GET", "/localapi/v0/status", url.Values{"peers": {"true"}}, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Peer fetches status and returns the peer with the given Tailscale IP.
func (c *Client) Peer(ctx context.Context, ip string) (*PeerStatus, error) {
	st, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	p, ok := st.Peer(ip)
	if !ok {
		return nil, fmt.Errorf("peer %s not found", ip)
	}
	return p, nil
}

// Ping runs POST /localapi/v0/ping?ip=<ip>&type=<kind> (kind: "disco", "TSMP",
// "ICMP", "peerapi"). A tailscaled-reported ping failure comes back in
// PingResult.Err with a nil error.
func (c *Client) Ping(ctx context.Context, ip, kind string) (*PingResult, error) {
	var r PingResult
	if err := c.do(ctx, "POST", "/localapi/v0/ping", url.Values{"ip": {ip}, "type": {kind}}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Warnable texts from Tailscale v1.96.4 health/warnings.go (matched as
// substrings of Status.Health entries; the second one has a duration suffix).
const (
	// notInMapPollWarnable (code "not-in-map-poll"), TimeToVisible 8 minutes.
	warnNotInMapPoll = "Unable to connect to the Tailscale coordination server to synchronize the state of your tailnet."
	// mapResponseTimeoutWarnable (code "mapresponse-timeout"), no TimeToVisible delay.
	warnMapResponseTimeout = "hasn't received a network map from the coordination server"
)

// ControlHealth is the controller's view of tailscaled's control-plane
// connectivity.
type ControlHealth struct {
	Connected bool
	Source    string    // SourceBus ("ipn-bus") or SourceStatus ("status.Health")
	Since     time.Time // when the current verdict started; zero from Client.ControlHealth
	Detail    string    // short, fixed text; never raw LocalAPI output
}

// ControlHealth reports control-plane connectivity from the status document
// only. Limitation: status.Health carries the not-in-map-poll warnable only
// after its TimeToVisible of 8 minutes, so this signal cannot meet a 60 s
// trigger. The IPN bus does not help either (health.State filters the same
// warnables), see ControlWatcher, which adds the faster Self.Online poll and
// is what the controller uses. This one-shot method stays as the stateless
// status-only check. Self.Online and peer Online are not used here.
func (c *Client) ControlHealth(ctx context.Context) (ControlHealth, error) {
	st, err := c.Status(ctx)
	if err != nil {
		return ControlHealth{}, err
	}
	return controlHealthFromStatus(st), nil
}

// ControlHealthNow is one fresh status call judged on its own: the control
// warnables of status.Health plus Self.Online (false means tailscaled's map
// poll is down). Unlike ControlWatcher it keeps no state, so a lagging bus
// cannot mask what this call saw.
func (c *Client) ControlHealthNow(ctx context.Context) (ControlHealth, error) {
	st, err := c.Status(ctx)
	if err != nil {
		return ControlHealth{}, err
	}
	h := controlHealthFromStatus(st)
	if h.Connected && st.Self != nil && !st.Self.Online {
		h.Connected, h.Detail = false, "self not in map poll"
	}
	return h, nil
}

func controlHealthFromStatus(st *Status) ControlHealth {
	const src = "status.Health"
	if st.BackendState != "Running" {
		return ControlHealth{Source: src, Detail: "backend state " + st.BackendState}
	}
	for _, h := range st.Health {
		switch {
		case strings.Contains(h, warnNotInMapPoll):
			return ControlHealth{Source: src, Detail: "warnable not-in-map-poll"}
		case strings.Contains(h, warnMapResponseTimeout):
			return ControlHealth{Source: src, Detail: "warnable mapresponse-timeout"}
		}
	}
	return ControlHealth{Connected: true, Source: src, Detail: "no control warnable"}
}

// Kind classifies a gate decision.
type Kind int

const (
	// Unknown: the API failed. The caller decides using host state (process
	// and interface liveness) per release gate 1; this package never guesses.
	Unknown Kind = iota
	// Eligible: backend Running, peer in the netmap, recent handshake.
	Eligible
	// Unverified: still eligible, but there is no (recent) handshake evidence,
	// for example an idle peer.
	Unverified
	// Rejected: backend not Running, or the peer is absent from the netmap.
	Rejected
)

func (k Kind) String() string {
	switch k {
	case Eligible:
		return "eligible"
	case Unverified:
		return "unverified"
	case Rejected:
		return "rejected"
	}
	return "unknown"
}

// Verdict is the result of the Tailnet gate for one peer.
type Verdict struct {
	Kind   Kind
	Reason string
}

// Usable reports whether the path may stay a candidate (Eligible or Unverified).
func (v Verdict) Usable() bool { return v.Kind == Eligible || v.Kind == Unverified }

// GateVerdict is the pure Tailnet gate over a status snapshot and the error
// from fetching it. Peer Online is never used. A zero LastHandshake gives
// Unverified. Use GateVerdictAt to also treat a stale handshake as Unverified.
func GateVerdict(st Status, err error, peerIP string) Verdict {
	return GateVerdictAt(st, err, peerIP, time.Time{}, 0)
}

// GateVerdictAt is GateVerdict plus staleness: when now is non-zero and
// maxAge > 0, a handshake older than maxAge is Unverified.
func GateVerdictAt(st Status, err error, peerIP string, now time.Time, maxAge time.Duration) Verdict {
	if err != nil {
		return Verdict{Unknown, "status unavailable"}
	}
	if st.BackendState != "Running" {
		return Verdict{Rejected, "backend state " + st.BackendState}
	}
	p, ok := st.Peer(peerIP)
	if !ok {
		return Verdict{Rejected, "peer absent from status"}
	}
	if !p.InNetworkMap {
		return Verdict{Rejected, "peer not in network map"}
	}
	if p.LastHandshake.IsZero() {
		return Verdict{Unverified, "no handshake"}
	}
	if !now.IsZero() && maxAge > 0 && now.Sub(p.LastHandshake) > maxAge {
		return Verdict{Unverified, "stale handshake"}
	}
	return Verdict{Eligible, "handshake ok"}
}
