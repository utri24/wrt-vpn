package xrayapi

import (
	"context"
	"fmt"
	"strconv"
)

// RawRequest builds the gRPC path and request message for a method name, for
// the dev-only `debug xray-dump` golden capture helper.
//
//	GetBalancerInfo <tag> | TestRoute <inbound> [user] | GetSysStats |
//	QueryStats <pattern> | ListOutbounds | OverrideBalancerTarget <b> <target>
func RawRequest(method string, args []string) (string, []byte, error) {
	need := func(n int) error {
		if len(args) < n {
			return fmt.Errorf("%s needs %d args", method, n)
		}
		return nil
	}
	switch method {
	case "GetBalancerInfo":
		if err := need(1); err != nil {
			return "", nil, err
		}
		return routingSvc + method, encodeGetBalancerInfoReq(args[0]), nil
	case "OverrideBalancerTarget":
		if err := need(2); err != nil {
			return "", nil, err
		}
		return routingSvc + method, encodeOverrideReq(args[0], args[1]), nil
	case "TestRoute":
		if err := need(1); err != nil {
			return "", nil, err
		}
		rc := RoutingContext{InboundTag: args[0]}
		if len(args) > 1 {
			rc.User = args[1]
		}
		return routingSvc + method, encodeTestRouteReq(rc, nil, false), nil
	case "GetSysStats":
		return statsSvc + method, nil, nil
	case "QueryStats":
		if err := need(1); err != nil {
			return "", nil, err
		}
		reset := len(args) > 1 && func() bool { b, _ := strconv.ParseBool(args[1]); return b }()
		return statsSvc + method, encodeQueryStatsReq(args[0], reset), nil
	case "ListOutbounds":
		return handlerSvc + method, nil, nil
	}
	return "", nil, fmt.Errorf("unknown method %q", method)
}

// Raw performs one call and returns the undecoded response message.
func (c *Client) Raw(ctx context.Context, path string, req []byte) ([]byte, error) {
	return c.call(ctx, path, req)
}
