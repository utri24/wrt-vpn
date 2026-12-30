package wgtun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Flow ports and keepalive.
const (
	minPort     = 20000
	maxPort     = 60000
	portHistory = 64
	portTries   = 1000
	keepalive   = "25"
)

// Waits of a carried Open.
const (
	handshakeWait = 7 * time.Second
	handshakePoll = 250 * time.Millisecond
	moveSettle    = 500 * time.Millisecond
)

// Tunnel is the Observer plus the writing operations. Its methods must not
// run concurrently.
type Tunnel struct {
	*Observer
	opener Opener
	rand   func(n int) int
	used   []int // the last portHistory flow ports
}

var (
	_ Reader = (*Observer)(nil)
	_ Reader = (*Tunnel)(nil)
	_ Writer = (*Tunnel)(nil)
)

// NewTunnel builds a Reader and Writer.
func NewTunnel(o Options, opener Opener) *Tunnel {
	if o.Rand == nil {
		o.Rand = rand.IntN
	}
	return &Tunnel{Observer: NewObserver(o), opener: opener, rand: o.Rand}
}

// Check implements Reader. The port in use counts as used, so that a later
// Open cannot pick it, also when the tunnel was made by an earlier process.
func (t *Tunnel) Check(ctx context.Context) (Status, error) {
	s, err := t.Observer.Check(ctx)
	t.remember(s.ListenPort)
	return s, err
}

// Ensure implements Writer: it installs the guard and the rules again and, if
// the interface is up, its route. It does not touch the peer, the port or the
// link state. With a foreign device under the name it changes nothing: the
// guard's input chain and the route would act on that device.
func (t *Tunnel) Ensure(ctx context.Context) error {
	if err := t.ours(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, EnsureBudget)
	defer cancel()
	if err := t.ensureGuardAndRules(ctx); err != nil {
		return err
	}
	exists, up, err := t.linkState(ctx)
	if err != nil || !exists {
		return err
	}
	if err := t.looseReversePath(); err != nil {
		return err
	}
	if !up { // a route needs an up link; only Open raises it
		return nil
	}
	return t.replaceRoute(ctx)
}

// Open implements Writer: it makes a new flow from a new source port. A direct
// one has its opener sent before the peer exists. A carried one has no opener:
// nothing goes from its port to the hub before the handshake through the carrier
// has completed. It gets no allowed IPs before the move, so no routed packet
// goes through the carrier. An error
// before the link is taken down leaves the link as it was; any later error
// leaves it down. A foreign device under the name is never written.
func (t *Tunnel) Open(ctx context.Context, reason string, method Method) (Flow, error) {
	budget := OpenBudget - cleanupBudget
	if method == Carried {
		if t.cfg.CarrierPort == 0 {
			return Flow{}, errors.New("wgtun: no carrier port configured")
		}
		budget += CarriedExtra
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// 1. The hub address.
	addr, err := t.hubAddress()
	if err != nil {
		return Flow{}, err
	}
	dst := netip.AddrPortFrom(addr, uint16(t.cfg.EndpointPort))
	if err := t.ours(); err != nil {
		return Flow{}, err
	}
	// 2. Guard, then rules.
	if err := t.ensureGuardAndRules(ctx); err != nil {
		return Flow{}, err
	}
	// 3. The interface.
	if err := t.ensureInterface(ctx); err != nil {
		return Flow{}, err
	}
	current, err := t.listenPort(ctx)
	if err != nil {
		return Flow{}, err
	}
	t.remember(current)

	port, err := t.bringUp(ctx, dst, method)
	if err != nil {
		return Flow{}, errors.Join(err, t.takeDown())
	}
	return Flow{Port: port, Endpoint: dst, OpenedAt: t.clk.Now(), Reason: reason}, nil
}

// takeDown leaves the link down after a failed Open and reads the state back.
// It does not use Open's context, whose end may be the reason for the failure.
func (t *Tunnel) takeDown() error {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupBudget)
	defer cancel()
	if err := t.ours(); errors.Is(err, ErrForeignDevice) {
		return nil // our link is gone; this one is not ours to take down
	} else if err != nil {
		return errors.Join(ErrLinkNotDown, err)
	}
	// Whether it worked is read back, not taken from the exit status.
	_, derr := t.output(ctx, "link down", "ip", "link", "set", "dev", t.cfg.Interface, "down")
	exists, up, err := t.linkState(ctx)
	if err != nil || exists && up {
		return errors.Join(ErrLinkNotDown, derr, err)
	}
	return nil
}

// bringUp is steps 4 to 9 of Open, and 10 to 13 of a carried one. The link is
// down until step 9 and has no peer until step 8. A direct open has sent its
// opener by then, so no tunnel packet can precede it; the peer of a carried one
// names only the carrier until the move.
func (t *Tunnel) bringUp(ctx context.Context, dst netip.AddrPort, method Method) (int, error) {
	dev := t.cfg.Interface
	// 4. Link down, no peers.
	if _, err := t.output(ctx, "link down", "ip", "link", "set", "dev", dev, "down"); err != nil {
		return 0, err
	}
	keys, err := t.peers(ctx)
	if err != nil {
		return 0, err
	}
	for _, k := range keys {
		if _, err := t.output(ctx, "wg remove peer", "wg", "set", dev, "peer", k, "remove"); err != nil {
			return 0, err
		}
	}
	// 5. A fresh port.
	port, err := t.pickPort()
	if err != nil {
		return 0, err
	}
	// 6. Port and key.
	if _, err := t.output(ctx, "wg set port and key", "wg", "set", dev,
		"listen-port", strconv.Itoa(port), "private-key", t.cfg.PrivateKeyFile); err != nil {
		return 0, err
	}
	// 7. The opener, of a direct open only: a lab test showed that a flow which
	// had one carried nothing after the move.
	if method != Carried {
		if err := t.sendOpener(ctx, port, dst); err != nil {
			return 0, err
		}
	}
	// 8. The peer. A carried one gets the carrier's endpoint and no allowed
	// IPs; keepalive starts its handshake.
	peer := []string{"set", dev, "peer", t.cfg.PeerPublicKey, "endpoint", dst.String(), "allowed-ips", "0.0.0.0/0"}
	if method == Carried {
		carrier := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(t.cfg.CarrierPort))
		peer = []string{"set", dev, "peer", t.cfg.PeerPublicKey, "endpoint", carrier.String()}
	}
	if _, err := t.output(ctx, "wg set peer", "wg", append(peer, "persistent-keepalive", keepalive)...); err != nil {
		return 0, err
	}
	// 9. Link up and route.
	if _, err := t.output(ctx, "link up", "ip", "link", "set", "dev", dev, "up"); err != nil {
		return 0, err
	}
	if err := t.replaceRoute(ctx); err != nil || method != Carried {
		return port, err
	}
	return port, t.move(ctx, dst)
}

// sendOpener is step 7 of a direct Open.
func (t *Tunnel) sendOpener(ctx context.Context, port int, dst netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	if err := t.opener.Send(ctx, port, dst); err != nil {
		return fmt.Errorf("wgtun: opener: %w", withoutAddress(err))
	}
	return nil
}

// move is steps 10 to 13 of a carried Open: wait for the handshake, then give
// the peer the hub endpoint and its allowed IPs, and check that it stays.
func (t *Tunnel) move(ctx context.Context, dst netip.AddrPort) error {
	dev, key := t.cfg.Interface, t.cfg.PeerPublicKey
	// 10. The handshake. The context keeps a slow command inside the window.
	wctx, cancel := context.WithTimeout(ctx, handshakeWait)
	defer cancel()
	for end := t.clk.Now().Add(handshakeWait); ; {
		hs, err := t.peerValue(wctx, "latest-handshakes")
		if err != nil {
			return err // a stalled command says nothing about the carrier
		}
		if n, err := strconv.ParseInt(hs, 10, 64); err == nil && n > 0 {
			break
		}
		if !t.clk.Now().Before(end) {
			return ErrNoHandshake
		}
		if err := t.sleep(wctx, handshakePoll); err != nil {
			if ctx.Err() == nil {
				return ErrNoHandshake
			}
			return err
		}
	}
	// 11. The hub, if it is still the one of step 1.
	addr, err := t.hubAddress()
	if err != nil {
		return err
	}
	if addr != dst.Addr() {
		return errors.New("wgtun: hub address changed during the open")
	}
	set := func(op string, args ...string) error {
		_, err := t.output(ctx, op, "wg", append([]string{"set", dev, "peer", key, "endpoint", dst.String()}, args...)...)
		return err
	}
	for try := 1; ; try++ {
		// A keepalive changed from 0 is sent at once, so the hub learns the new
		// address; until then it answers through the carrier, and the endpoint
		// follows. The kernel applies the endpoint of a command first.
		if err := set("wg set move", "persistent-keepalive", "0"); err != nil {
			return err
		}
		if err := set("wg set keepalive", "persistent-keepalive", keepalive); err != nil {
			return err
		}
		// 12. The endpoint must still be off the loopback a little later.
		if err := t.sleep(ctx, moveSettle); err != nil {
			return err
		}
		ep, err := t.peerValue(ctx, "endpoints")
		if err != nil {
			return err
		}
		if a, err := netip.ParseAddrPort(ep); err != nil || !a.Addr().IsLoopback() {
			break
		}
		if try == 2 {
			return ErrNotMoved
		}
	}
	// 13. Only now may routed packets enter the tunnel.
	return set("wg set allowed-ips", "allowed-ips", "0.0.0.0/0")
}

// sleep waits on the injected clock.
func (t *Tunnel) sleep(ctx context.Context, d time.Duration) error {
	timer := t.clk.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("wgtun: wait: %w", ctx.Err())
	case <-timer.C():
		return nil
	}
}

func (t *Tunnel) ensureGuardAndRules(ctx context.Context) error {
	if err := t.installGuard(ctx); err != nil {
		return err
	}
	for _, w := range t.wantRules() {
		if err := t.ensureRule(ctx, w); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tunnel) replaceRoute(ctx context.Context) error {
	_, err := t.output(ctx, "route replace", "ip", "route", "replace", "default",
		"dev", t.cfg.Interface, "table", strconv.Itoa(t.cfg.Table))
	return err
}

// ensureInterface creates the interface if needed and sets its address, MTU
// and reverse path filter.
func (t *Tunnel) ensureInterface(ctx context.Context) error {
	dev := t.cfg.Interface
	exists, _, err := t.linkState(ctx)
	if err != nil {
		return err
	}
	if !exists {
		_, errOut, code, err := t.exec(ctx, "ip", "link", "add", "dev", dev, "type", "wireguard")
		if err != nil {
			return err
		}
		if code != 0 {
			l := strings.ToLower(errOut)
			if strings.Contains(l, "not supported") || strings.Contains(l, "unknown device type") {
				return fmt.Errorf("%w: kernel module", ErrUnavailable)
			}
			return fmt.Errorf("wgtun: link add: exit %d", code)
		}
	}
	if err := t.ensureAddress(ctx); err != nil {
		return err
	}
	if _, err := t.output(ctx, "link mtu", "ip", "link", "set", "dev", dev, "mtu", strconv.Itoa(t.cfg.MTU)); err != nil {
		return err
	}
	return t.looseReversePath()
}

// ensureAddress leaves the configured prefix as the only IPv4 address.
func (t *Tunnel) ensureAddress(ctx context.Context) error {
	dev := t.cfg.Interface
	want, err := netip.ParsePrefix(t.cfg.Address)
	if err != nil {
		return fmt.Errorf("wgtun: address: %w", err)
	}
	out, err := t.output(ctx, "address show", "ip", "address", "show", "dev", dev)
	if err != nil {
		return err
	}
	var have []netip.Prefix
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "inet" {
			p, _ := netip.ParsePrefix(f[1]) // unparsed counts as different
			have = append(have, p)
		}
	}
	if len(have) == 1 && have[0] == want {
		return nil
	}
	if len(have) != 0 {
		if _, err := t.output(ctx, "address flush", "ip", "-4", "address", "flush", "dev", dev); err != nil {
			return err
		}
	}
	_, err = t.output(ctx, "address add", "ip", "address", "add", t.cfg.Address, "dev", dev)
	return err
}

// looseReversePath: replies from the tunnel carry no mark.
func (t *Tunnel) looseReversePath() error {
	p := t.path("proc/sys/net/ipv4/conf/" + t.cfg.Interface + "/rp_filter")
	if err := os.WriteFile(p, []byte("2\n"), 0o644); err != nil {
		return fmt.Errorf("wgtun: rp_filter: %w", err)
	}
	return nil
}

func (t *Tunnel) remember(port int) {
	if port == 0 {
		return
	}
	// The newest use goes last, so that it is forgotten last.
	if i := slices.Index(t.used, port); i >= 0 {
		t.used = slices.Delete(t.used, i, i+1)
	}
	t.used = append(t.used, port)
	if len(t.used) > portHistory {
		t.used = t.used[1:]
	}
}

// pickPort returns a random port that no UDP socket holds and that was not
// used recently. It counts as used from here on, whatever happens next.
func (t *Tunnel) pickPort() (int, error) {
	busy := map[int]bool{}
	for _, f := range []string{"proc/net/udp", "proc/net/udp6"} {
		b, err := os.ReadFile(t.path(f))
		if errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(f, "6") {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("wgtun: udp ports: %w", err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			_, hex, _ := strings.Cut(fields[1], ":")
			if n, err := strconv.ParseUint(hex, 16, 16); err == nil {
				busy[int(n)] = true
			}
		}
	}
	for range portTries {
		p := minPort + t.rand(maxPort-minPort+1)
		if !busy[p] && !slices.Contains(t.used, p) {
			t.remember(p)
			return p, nil
		}
	}
	return 0, errors.New("wgtun: no free port")
}
