package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// DefaultUDPBudget is the UDP probe timeout (ADR section 5).
const DefaultUDPBudget = 5 * time.Second

// UDP sends an in-process whoami.cloudflare CH TXT query to addr (the per-tag
// dokodemo-door inbound that forwards to 1.1.1.1:53) and returns the egress
// IP of the UDP flow.
//
//   - valid answer: ClassOK with Egress set;
//   - malformed answer (bad id/rcode/TXT, not an IP): ClassTarget;
//   - timeout: ClassUnknown "udp-timeout". UDP has no independent control
//     destination, so a UDP timeout never claims path failure (plan section
//     2.3, review resolution 4); it cannot trigger fail-open;
//   - dial/write error or ICMP refusal from the local inbound: ClassLocal.
func (p *Prober) UDP(ctx context.Context, addr string, budget time.Duration) Result {
	if budget <= 0 {
		budget = DefaultUDPBudget
	}
	start := p.now()
	done := func(c health.Class, reason string, ip netip.Addr) Result {
		return Result{Class: c, Reason: reason, Egress: ip, Target: addr, Dur: p.now().Sub(start)}
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return done(health.ClassLocal, "udp-dial", netip.Addr{})
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	// Close on cancellation so a canceled ctx also aborts the read.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	id := uint16(p.intn(1 << 16))
	if _, err := conn.Write(BuildChaosTXTQuery(id, "whoami.cloudflare")); err != nil {
		return done(health.ClassLocal, "udp-write", netip.Addr{})
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return done(health.ClassUnknown, "udp-timeout", netip.Addr{})
		}
		return done(health.ClassLocal, "udp-refused", netip.Addr{})
	}
	txt, err := ParseWhoami(buf[:n], id)
	if err != nil {
		return done(health.ClassTarget, "udp-malformed", netip.Addr{})
	}
	ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(txt), `"`))
	if err != nil {
		return done(health.ClassTarget, "udp-malformed", netip.Addr{})
	}
	return done(health.ClassOK, "ok", ip.Unmap())
}
