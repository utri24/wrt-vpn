// Package xrayapi is a stdlib-only minimal gRPC (h2c) client for the Xray API
// (RoutingService, StatsService, HandlerService) with hand-encoded protobuf.
package xrayapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	routingSvc = "/xray.app.router.command.RoutingService/"
	statsSvc   = "/xray.app.stats.command.StatsService/"
	handlerSvc = "/xray.app.proxyman.command.HandlerService/"

	maxResponse = 1 << 20
)

// TransportError is a failure below gRPC: dial, HTTP/2, timeout, bad framing,
// or a non-200 HTTP status.
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return "xrayapi transport: " + e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

// GRPCError is a well-formed gRPC response with a non-zero grpc-status.
type GRPCError struct {
	Code    int
	Message string
}

func (e *GRPCError) Error() string {
	return fmt.Sprintf("xrayapi grpc-status %d: %s", e.Code, e.Message)
}

// IsTransport reports whether err is a transport-level failure.
func IsTransport(err error) bool {
	var t *TransportError
	return errors.As(err, &t)
}

// Client talks to the Xray API over cleartext HTTP/2.
type Client struct {
	addr    string
	timeout time.Duration
	hc      *http.Client
}

// New returns a client for host:port. timeout bounds each call (in addition to
// any deadline on the call's context).
func New(addr string, timeout time.Duration) *Client {
	tr := &http.Transport{DisableCompression: true}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetUnencryptedHTTP2(true)
	return &Client{addr: addr, timeout: timeout, hc: &http.Client{Transport: tr}}
}

// Close releases idle connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

func (c *Client) call(ctx context.Context, path string, req []byte) ([]byte, error) {
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	r, err := http.NewRequestWithContext(ctx, "POST", "http://"+c.addr+path, bytes.NewReader(Frame(req)))
	if err != nil {
		return nil, &TransportError{err}
	}
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("TE", "trailers")
	resp, err := c.hc.Do(r)
	if err != nil {
		return nil, &TransportError{err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, &TransportError{err}
	}
	if resp.StatusCode != 200 {
		return nil, &TransportError{fmt.Errorf("http status %d", resp.StatusCode)}
	}
	// Trailers are populated after the body is read; trailers-only responses
	// carry grpc-status in the headers.
	st, msg := resp.Trailer.Get("Grpc-Status"), resp.Trailer.Get("Grpc-Message")
	if st == "" {
		st, msg = resp.Header.Get("Grpc-Status"), resp.Header.Get("Grpc-Message")
	}
	if st == "" {
		return nil, &TransportError{errors.New("missing grpc-status")}
	}
	code, err := strconv.Atoi(st)
	if err != nil {
		return nil, &TransportError{fmt.Errorf("bad grpc-status %q", st)}
	}
	if code != 0 {
		return nil, &GRPCError{Code: code, Message: msg}
	}
	if len(body) == 0 {
		return nil, nil
	}
	m, err := Unframe(body)
	if err != nil {
		return nil, &TransportError{err}
	}
	return m, nil
}

// GetBalancerInfo returns the override and current principle targets.
func (c *Client) GetBalancerInfo(ctx context.Context, tag string) (BalancerInfo, error) {
	m, err := c.call(ctx, routingSvc+"GetBalancerInfo", encodeGetBalancerInfoReq(tag))
	if err != nil {
		return BalancerInfo{}, err
	}
	return decodeGetBalancerInfoResp(m)
}

// OverrideBalancerTarget sets the balancer override ("" clears it).
func (c *Client) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	_, err := c.call(ctx, routingSvc+"OverrideBalancerTarget", encodeOverrideReq(balancer, target))
	return err
}

// TestRoute asks Xray which outbound tag the routing rules choose for rc.
func (c *Client) TestRoute(ctx context.Context, rc RoutingContext) (string, error) {
	m, err := c.call(ctx, routingSvc+"TestRoute", encodeTestRouteReq(rc, nil, false))
	if err != nil {
		return "", err
	}
	out, err := decodeRoutingContext(m)
	if err != nil {
		return "", err
	}
	return out.OutboundTag, nil
}

// GetSysStats returns runtime stats; Uptime identifies the Xray generation.
func (c *Client) GetSysStats(ctx context.Context) (SysStats, error) {
	m, err := c.call(ctx, statsSvc+"GetSysStats", nil)
	if err != nil {
		return SysStats{}, err
	}
	return decodeSysStats(m)
}

// QueryStats returns counters matching pattern; reset zeroes them when true.
func (c *Client) QueryStats(ctx context.Context, pattern string, reset bool) ([]Stat, error) {
	m, err := c.call(ctx, statsSvc+"QueryStats", encodeQueryStatsReq(pattern, reset))
	if err != nil {
		return nil, err
	}
	return decodeQueryStatsResp(m)
}

// ListOutbounds returns the tags of the running outbound handlers.
func (c *Client) ListOutbounds(ctx context.Context) ([]string, error) {
	m, err := c.call(ctx, handlerSvc+"ListOutbounds", nil)
	if err != nil {
		return nil, err
	}
	return decodeListOutbounds(m)
}
