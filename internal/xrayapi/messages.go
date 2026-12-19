package xrayapi

// Field numbers come from Xray-core v26.11.9:
//   app/router/command/command.proto
//   app/stats/command/command.proto
//   app/proxyman/command/command.proto, core/config.proto

// BalancerInfo is the decoded GetBalancerInfoResponse.
type BalancerInfo struct {
	Override  string
	Principle []string
}

func encodeGetBalancerInfoReq(tag string) []byte { return appendString(nil, 1, tag) }

func encodeOverrideReq(balancer, target string) []byte {
	return appendString(appendString(nil, 1, balancer), 2, target)
}

// decodeGetBalancerInfoResp: Response{balancer=1: BalancerMsg{override=5:{target=2},
// principle_target=6:{tag=1 repeated}}}.
func decodeGetBalancerInfoResp(b []byte) (BalancerInfo, error) {
	var bi BalancerInfo
	top, err := parsePB(b)
	if err != nil {
		return bi, err
	}
	for _, f := range top {
		if f.Num != 1 || f.Wire != 2 {
			continue
		}
		bm, err := parsePB(f.Bytes)
		if err != nil {
			return bi, err
		}
		for _, g := range bm {
			if g.Wire != 2 {
				continue
			}
			sub, err := parsePB(g.Bytes)
			if err != nil {
				return bi, err
			}
			for _, h := range sub {
				switch {
				case g.Num == 5 && h.Num == 2:
					bi.Override = string(h.Bytes)
				case g.Num == 6 && h.Num == 1:
					bi.Principle = append(bi.Principle, string(h.Bytes))
				}
			}
		}
	}
	return bi, nil
}

// RoutingContext mirrors xray.app.router.command.RoutingContext.
type RoutingContext struct {
	InboundTag   string   // 1
	Network      uint32   // 2 (xray.common.net.Network enum)
	SourceIPs    [][]byte // 3
	TargetIPs    [][]byte // 4
	SourcePort   uint32   // 5
	TargetPort   uint32   // 6
	TargetDomain string   // 7
	Protocol     string   // 8
	User         string   // 9
	OutboundTag  string   // 12 (set in responses)
}

func encodeRoutingContext(c RoutingContext) []byte {
	var b []byte
	b = appendString(b, 1, c.InboundTag)
	b = appendUvarint(b, 2, uint64(c.Network))
	for _, ip := range c.SourceIPs {
		b = appendBytes(b, 3, ip)
	}
	for _, ip := range c.TargetIPs {
		b = appendBytes(b, 4, ip)
	}
	b = appendUvarint(b, 5, uint64(c.SourcePort))
	b = appendUvarint(b, 6, uint64(c.TargetPort))
	b = appendString(b, 7, c.TargetDomain)
	b = appendString(b, 8, c.Protocol)
	b = appendString(b, 9, c.User)
	b = appendString(b, 12, c.OutboundTag)
	return b
}

func decodeRoutingContext(b []byte) (RoutingContext, error) {
	var c RoutingContext
	fs, err := parsePB(b)
	if err != nil {
		return c, err
	}
	for _, f := range fs {
		switch {
		case f.Num == 1 && f.Wire == 2:
			c.InboundTag = string(f.Bytes)
		case f.Num == 2 && f.Wire == 0:
			c.Network = uint32(f.Varint)
		case f.Num == 3 && f.Wire == 2:
			c.SourceIPs = append(c.SourceIPs, append([]byte(nil), f.Bytes...))
		case f.Num == 4 && f.Wire == 2:
			c.TargetIPs = append(c.TargetIPs, append([]byte(nil), f.Bytes...))
		case f.Num == 5 && f.Wire == 0:
			c.SourcePort = uint32(f.Varint)
		case f.Num == 6 && f.Wire == 0:
			c.TargetPort = uint32(f.Varint)
		case f.Num == 7 && f.Wire == 2:
			c.TargetDomain = string(f.Bytes)
		case f.Num == 8 && f.Wire == 2:
			c.Protocol = string(f.Bytes)
		case f.Num == 9 && f.Wire == 2:
			c.User = string(f.Bytes)
		case f.Num == 12 && f.Wire == 2:
			c.OutboundTag = string(f.Bytes)
		}
	}
	return c, nil
}

// TestRouteRequest{RoutingContext=1, FieldSelectors=2, PublishResult=3}.
func encodeTestRouteReq(c RoutingContext, selectors []string, publish bool) []byte {
	var b []byte
	b = appendMessage(b, 1, encodeRoutingContext(c))
	for _, s := range selectors {
		b = appendBytes(b, 2, []byte(s))
	}
	return appendBool(b, 3, publish)
}

// SysStats is the subset of SysStatsResponse the controller cares about.
type SysStats struct {
	NumGoroutine uint32 // 1
	NumGC        uint32 // 2
	Alloc        uint64 // 3
	Sys          uint64 // 5
	Uptime       uint32 // 10, seconds
}

func decodeSysStats(b []byte) (SysStats, error) {
	var s SysStats
	fs, err := parsePB(b)
	if err != nil {
		return s, err
	}
	for _, f := range fs {
		if f.Wire != 0 {
			continue
		}
		switch f.Num {
		case 1:
			s.NumGoroutine = uint32(f.Varint)
		case 2:
			s.NumGC = uint32(f.Varint)
		case 3:
			s.Alloc = f.Varint
		case 5:
			s.Sys = f.Varint
		case 10:
			s.Uptime = uint32(f.Varint)
		}
	}
	return s, nil
}

// Stat is one StatsService counter.
type Stat struct {
	Name  string // 1
	Value int64  // 2
}

func encodeQueryStatsReq(pattern string, reset bool) []byte {
	return appendBool(appendString(nil, 1, pattern), 2, reset)
}

// decodeQueryStatsResp: QueryStatsResponse{stat=1 repeated Stat}.
func decodeQueryStatsResp(b []byte) ([]Stat, error) {
	fs, err := parsePB(b)
	if err != nil {
		return nil, err
	}
	var out []Stat
	for _, f := range fs {
		if f.Num != 1 || f.Wire != 2 {
			continue
		}
		sf, err := parsePB(f.Bytes)
		if err != nil {
			return nil, err
		}
		var s Stat
		for _, g := range sf {
			switch {
			case g.Num == 1 && g.Wire == 2:
				s.Name = string(g.Bytes)
			case g.Num == 2 && g.Wire == 0:
				s.Value = int64(g.Varint)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// decodeListOutbounds: ListOutboundsResponse{outbounds=1 repeated OutboundHandlerConfig{tag=1}}.
func decodeListOutbounds(b []byte) ([]string, error) {
	fs, err := parsePB(b)
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, f := range fs {
		if f.Num != 1 || f.Wire != 2 {
			continue
		}
		sf, err := parsePB(f.Bytes)
		if err != nil {
			return nil, err
		}
		for _, g := range sf {
			if g.Num == 1 && g.Wire == 2 {
				tags = append(tags, string(g.Bytes))
			}
		}
	}
	return tags, nil
}
