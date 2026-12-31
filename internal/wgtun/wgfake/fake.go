// Package wgfake is a test double of the router side of wgtun. A Kernel
// executes the ip, wg and nft commands and the opener on a small model,
// records the datagrams the model would emit and checks two contracts as it
// goes: marked packets leave only through the tunnel once the guard exists
// (W1), the first datagrams of a flow are the right ones (W2), and no command
// gives allowed IPs to a peer at a loopback endpoint (W7).
//
// A peer at a loopback endpoint sends to the carrier, and that makes its source
// port a carried one; any other port is a direct one. W2 for a direct port: the
// opener to the endpoint precedes every tunnel datagram. For a carried port:
// there is no opener, and no handshake initiation goes to the hub, so nothing
// reaches it before the handshake through the carrier. A carried flow that had
// an opener also carries no data, as a lab test showed.
package wgfake

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/wgtun"
)

// WAN is the interface of the main table's default route.
const WAN = "wan"

// PeerKey is the hub public key of Config (bytes 0..31 in base64).
const PeerKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// ErrInjected is the error of an injected failure.
var ErrInjected = errors.New("wgfake: injected failure")

// Failure says how an injected command fails.
type Failure struct {
	Applied bool // the command takes effect before it reports failure
	Exit    bool // exit status 1 instead of a command that did not finish
}

// Packet is one emitted datagram.
type Packet struct {
	Opener bool
	Port   int
	Dst    netip.AddrPort
}

// Peer is a WireGuard peer of the model.
type Peer struct {
	Endpoint netip.AddrPort
	// AllowedIPs is "" for a peer that no routed packet can be sent to.
	AllowedIPs string
	Keepalive  int
	Handshake  time.Time
	replyAt    time.Time      // the delayed handshake through the carrier
	late       netip.AddrPort // the carrier the flow just left
}

// Link is a network interface of the model.
type Link struct {
	// Type is the DEVTYPE of /sys/class/net/<name>/uevent; "" is a device
	// without one (a plain Ethernet card). `ip link add` makes "wireguard".
	Type  string
	Up    bool
	MTU   int
	Addrs []string
	Port  int
	Key   string // private key path
	Peers map[string]*Peer
}

// Rule is an ip rule of the model. Table is empty for unreachable.
type Rule struct {
	Pref       int
	Mark, Mask uint32
	Table      string
}

type guard struct {
	mark, mask uint32
	out, in    string // interface of the output and input rules
	text       string
}

// Kernel is the model. Its exported fields may be read and changed between
// commands.
type Kernel struct {
	Links  map[string]*Link
	Rules4 []Rule
	Rules6 []Rule
	Routes map[string]string // table -> device of its default route
	// HubAnswers: a tunnel datagram completes a handshake.
	HubAnswers bool
	// CarrierDead: nothing comes back through the carrier. CarrierDelay is how
	// long its handshake takes.
	CarrierDead  bool
	CarrierDelay time.Duration
	// LateReplies is how many of the next moves to the hub are followed by a
	// late reply through the carrier, which takes the endpoint back.
	LateReplies int
	// HubSends: the hub has inner traffic. It goes to the endpoint the hub last
	// got a packet from, and the peer's endpoint follows it. DirectDead:
	// nothing passes between the router and the hub except through the carrier.
	HubSends   bool
	DirectDead bool
	// MissingTool names a command that is not installed.
	MissingTool string
	// Calls logs every command and opener, Packets every datagram.
	Calls   []string
	Packets []Packet

	mu         sync.Mutex
	root       string
	clk        clock.Clock
	noIPv6     bool
	noModule   bool
	guard      *guard
	guarded    bool // the guard has been installed and not removed by a test
	failAt     int
	failure    Failure
	violations []string
	busyPorts  []int
	carried    map[int]bool // source ports that sent to the carrier
	// openers is where the opener of a source port went. It and carried are
	// forgotten when the interface leaves the port.
	openers map[int]netip.AddrPort
	// hubKnows is where the hub last got a packet of a source port from.
	hubKnows map[int]netip.AddrPort
}

// Config writes an address file under dir and returns a matching wg section
// with the defaults of package config.
func Config(dir string) (config.WG, error) {
	f := filepath.Join(dir, "address")
	if err := os.WriteFile(f, []byte("192.0.2.1\n"), 0o600); err != nil {
		return config.WG{}, err
	}
	return config.WG{
		Interface: "wgvpn", Address: "198.51.100.2/32", PeerPublicKey: PeerKey,
		PrivateKeyFile: filepath.Join(dir, "key"), EndpointFile: f, EndpointPort: 51820,
		MTU: 1420, Table: 7870, Pref: 900,
	}, nil
}

// New returns a kernel without a tunnel whose /proc and /sys live under root.
func New(root string, clk clock.Clock) (*Kernel, error) {
	k := &Kernel{
		Links: map[string]*Link{}, Routes: map[string]string{"main": WAN},
		HubAnswers: true, root: root, clk: clk, carried: map[int]bool{}, openers: map[int]netip.AddrPort{}, hubKnows: map[int]netip.AddrPort{},
	}
	for _, d := range []string{"proc/net", "proc/sys/net/ipv4/conf", "sys/module/wireguard"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(root, "proc/net/if_inet6"), nil, 0o644); err != nil {
		return nil, err
	}
	return k, k.writeSockets()
}

// AddDevice puts a device that wgtun did not create into the model.
func (k *Kernel) AddDevice(name string, l *Link) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if l.Peers == nil {
		l.Peers = map[string]*Peer{}
	}
	k.Links[name] = l
	if err := os.MkdirAll(filepath.Join(k.root, "proc/sys/net/ipv4/conf", name), 0o755); err != nil {
		return err
	}
	return k.writeDevices()
}

// writeDevices renders /sys/class/net.
func (k *Kernel) writeDevices() error {
	base := filepath.Join(k.root, "sys/class/net")
	if err := os.RemoveAll(base); err != nil {
		return err
	}
	for name, l := range k.Links {
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		b := "INTERFACE=" + name + "\n"
		if l.Type != "" {
			b = "DEVTYPE=" + l.Type + "\n" + b
		}
		if err := os.WriteFile(filepath.Join(dir, "uevent"), []byte(b), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Root is the directory to pass as wgtun.Options.Root.
func (k *Kernel) Root() string { return k.root }

// DisableIPv6 makes the kernel one without IPv6.
func (k *Kernel) DisableIPv6() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.noIPv6 = true
	return os.Remove(filepath.Join(k.root, "proc/net/if_inet6"))
}

// RemoveModule makes the kernel one without the WireGuard module.
func (k *Kernel) RemoveModule() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.noModule = true
	return os.Remove(filepath.Join(k.root, "sys/module/wireguard"))
}

// FailAt makes the n-th command or opener from now (1 is the next) fail once.
func (k *Kernel) FailAt(n int, f Failure) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failAt, k.failure = n, f
}

// HoldPorts makes other sockets hold UDP ports.
func (k *Kernel) HoldPorts(ports ...int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.busyPorts = ports
	return k.writeSockets()
}

// RemoveGuard deletes the nft table, as only a test or an operator would.
func (k *Kernel) RemoveGuard() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.guard, k.guarded = nil, false
}

// EditGuardListing changes what `nft list table` prints for the guard.
func (k *Kernel) EditGuardListing(edit func(string) string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.guard.text = edit(k.guard.text)
}

// Guarded reports whether the guard table exists.
func (k *Kernel) Guarded() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.guard != nil
}

// FlushRules drops all added ip rules.
func (k *Kernel) FlushRules() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.Rules4, k.Rules6 = nil, nil
}

// Violations returns the broken contracts seen so far.
func (k *Kernel) Violations() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.violations)
}

// Egress reports the interface a locally sent packet with mark leaves by;
// ok is false when it does not leave at all. IPv6 has its own rules and, in
// this model, a default route only in the main table.
func (k *Kernel) Egress(v6 bool, mark uint32) (dev string, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.egress(v6, mark, false)
}

func (k *Kernel) egress(v6 bool, mark uint32, flushed bool) (string, bool) {
	rules := k.Rules4
	if v6 {
		rules = k.Rules6
	}
	rules = slices.Clone(rules)
	slices.SortStableFunc(rules, func(a, b Rule) int { return a.Pref - b.Pref })
	if flushed {
		rules = nil
	}
	dev := ""
	for _, r := range rules {
		if mark&r.Mask != r.Mark&r.Mask {
			continue
		}
		if r.Table == "" {
			return "", false
		}
		if d := k.Routes[r.Table]; d != "" && (!v6 || r.Table == "main") {
			dev = d
			break
		}
	}
	if dev == "" {
		dev = k.Routes["main"]
	}
	if g := k.guard; g != nil && mark&g.mask == g.mark && dev != g.out {
		return "", false
	}
	return dev, dev != ""
}

func (k *Kernel) checkW1(after string) {
	if !k.guarded {
		return
	}
	if k.guard == nil {
		k.violations = append(k.violations, "W1: guard gone after "+after)
		k.guarded = false
		return
	}
	for _, v6 := range []bool{false, true} {
		for _, flushed := range []bool{false, true} {
			if dev, ok := k.egress(v6, wgtun.Mark, flushed); ok && dev != k.guard.out {
				k.violations = append(k.violations, fmt.Sprintf("W1: marked packet (v6=%v, flushed=%v) leaves by %s after %s", v6, flushed, dev, after))
			}
		}
	}
}

// emit sends what an up link with peers sends on its own.
func (k *Kernel) emit(l *Link) {
	if !l.Up {
		return
	}
	if l.Port == 0 {
		l.Port = 41000
	}
	for _, p := range l.Peers {
		if !p.Endpoint.IsValid() {
			continue
		}
		loop := p.Endpoint.Addr().IsLoopback()
		to, opened := k.openers[l.Port]
		switch {
		case loop && opened:
			k.violations = append(k.violations, fmt.Sprintf("W2: opener from the carried port %d", l.Port))
		case loop:
		case k.carried[l.Port]:
			// Without a session the datagram is a handshake initiation.
			if p.Handshake.IsZero() {
				k.violations = append(k.violations, fmt.Sprintf("W2: handshake initiation to the hub from the carried port %d", l.Port))
			}
		case !opened || to != p.Endpoint:
			k.violations = append(k.violations, fmt.Sprintf("W2: tunnel packet from port %d before its opener", l.Port))
		}
		k.Packets = append(k.Packets, Packet{Port: l.Port, Dst: p.Endpoint})
		switch {
		case loop:
			k.carried[l.Port] = true
			if p.replyAt.IsZero() {
				p.replyAt = k.clk.Now().Add(k.CarrierDelay)
			}
			if !k.CarrierDead && k.HubAnswers {
				k.hubKnows[l.Port] = p.Endpoint
			}
			k.reply(p)
		case k.HubAnswers && !k.DirectDead:
			k.hubKnows[l.Port] = p.Endpoint
			p.Handshake = k.clk.Now()
		}
	}
}

// hubSend is inner traffic from the hub on an up link.
func (k *Kernel) hubSend(l *Link) {
	if !k.HubSends || !l.Up {
		return
	}
	ep := k.hubKnows[l.Port]
	if loop := ep.Addr().IsLoopback(); !ep.IsValid() || loop && k.CarrierDead || !loop && k.DirectDead {
		return
	}
	for _, p := range l.Peers {
		p.Endpoint = ep
	}
}

// ToCarrier is a late packet through the carrier: the endpoint of a flow that
// was opened through it goes back.
func (k *Kernel) ToCarrier(carrier netip.AddrPort) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, l := range k.Links {
		if l.Up && k.carried[l.Port] {
			for _, p := range l.Peers {
				p.Endpoint = carrier
			}
		}
	}
}

// reply completes the handshake through the carrier once it is due.
func (k *Kernel) reply(p *Peer) {
	if p.Handshake.IsZero() && !p.replyAt.IsZero() && !k.clk.Now().Before(p.replyAt) && k.HubAnswers && !k.CarrierDead {
		p.Handshake = k.clk.Now()
	}
}

// CarriedPort reports that the flow from port was opened through the carrier.
func (k *Kernel) CarriedPort(port int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.carried[port]
}

// TunnelDst is where a packet routed into the tunnel interface is sent; ok is
// false when the kernel refuses it: no up interface, or no peer with allowed IPs.
func (k *Kernel) TunnelDst(name string) (netip.AddrPort, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.tunnelDst(k.Links[name])
}

func (k *Kernel) tunnelDst(l *Link) (netip.AddrPort, bool) {
	if l == nil || !l.Up || len(l.Peers) != 1 {
		return netip.AddrPort{}, false
	}
	for _, p := range l.Peers {
		if p.AllowedIPs != "" && p.Endpoint.IsValid() {
			return p.Endpoint, true
		}
	}
	return netip.AddrPort{}, false
}

func (k *Kernel) bound(port int) bool {
	if slices.Contains(k.busyPorts, port) {
		return true
	}
	for _, l := range k.Links {
		if l.Up && l.Port == port {
			return true
		}
	}
	return false
}

// writeSockets renders /proc/net/udp and udp6.
func (k *Kernel) writeSockets() error {
	ports := slices.Clone(k.busyPorts)
	for _, l := range k.Links {
		if l.Up {
			ports = append(ports, l.Port)
		}
	}
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st\n")
	for i, p := range ports {
		fmt.Fprintf(&b, "%4d: 00000000:%04X 00000000:0000 07\n", i, p)
	}
	for _, f := range []string{"udp", "udp6"} {
		if err := os.WriteFile(filepath.Join(k.root, "proc/net", f), []byte(b.String()), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// step accounts for one command and applies the injected failure.
func (k *Kernel) step(line string, apply func() (string, error)) (out, errOut string, code int, err error) {
	k.Calls = append(k.Calls, line)
	fail := false
	if k.failAt > 0 {
		k.failAt--
		fail = k.failAt == 0
	}
	var aerr error
	if !fail || k.failure.Applied {
		out, aerr = apply()
		if werr := errors.Join(k.writeSockets(), k.writeDevices()); werr != nil {
			return "", "", -1, werr
		}
	}
	k.checkW1(line)
	switch {
	case fail && k.failure.Exit:
		return "", "injected", 1, nil
	case fail:
		return "", "", -1, ErrInjected
	case aerr != nil:
		return "", aerr.Error(), 1, nil
	}
	return out, "", 0, nil
}

// Exec implements probe.Runner.
func (k *Kernel) Exec(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	out, _, code, err := k.ExecStderr(ctx, name, args...)
	return out, code, err
}

// ExecStderr implements probe.StderrRunner.
func (k *Kernel) ExecStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, -1, err
	}
	if name == k.MissingTool {
		return nil, nil, -1, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	out, errOut, code, err := k.step(name+" "+strings.Join(args, " "), func() (string, error) {
		switch name {
		case "ip":
			return k.ip(args)
		case "wg":
			return k.wg(args)
		case "nft":
			return k.nft(args)
		}
		return "", errUnknown
	})
	return []byte(out), []byte(errOut), code, err
}

// Send implements wgtun.Opener.
func (k *Kernel) Send(ctx context.Context, port int, dst netip.AddrPort) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	_, errOut, code, err := k.step(fmt.Sprintf("opener %d", port), func() (string, error) {
		if k.bound(port) {
			return "", errors.New("address already in use")
		}
		if k.carried[port] {
			k.violations = append(k.violations, fmt.Sprintf("W2: opener from the carried port %d", port))
		}
		k.openers[port] = dst
		k.Packets = append(k.Packets, Packet{Opener: true, Port: port, Dst: dst})
		return "", nil
	})
	if err == nil && code != 0 {
		err = errors.New(errOut)
	}
	return err
}

var errUnknown = errors.New("wgfake: command not modelled")

// match compares args with a pattern in which "*" stands for one value, and
// returns those values.
func match(args []string, pattern string) ([]string, bool) {
	p := strings.Fields(pattern)
	if len(p) != len(args) {
		return nil, false
	}
	var v []string
	for i := range p {
		switch p[i] {
		case "*":
			v = append(v, args[i])
		case args[i]:
		default:
			return nil, false
		}
	}
	return v, true
}

func (k *Kernel) link(name string) (*Link, error) {
	if l := k.Links[name]; l != nil {
		return l, nil
	}
	return nil, fmt.Errorf("Device %q does not exist.", name)
}

func (k *Kernel) wgLink(name string) (*Link, error) {
	l, err := k.link(name)
	if err == nil && l.Type != "wireguard" {
		return nil, errors.New("Unable to access interface: Operation not supported")
	}
	return l, err
}

func (k *Kernel) ip(args []string) (string, error) {
	v6 := len(args) > 0 && args[0] == "-6"
	if v6 {
		args = args[1:]
	}
	rules := &k.Rules4
	if v6 {
		rules = &k.Rules6
	}
	is := func(pattern string) ([]string, bool) { return match(args, pattern) }

	if _, ok := is("link show"); ok {
		out := "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    link/loopback\n"
		for name, l := range k.Links {
			flags := "POINTOPOINT,NOARP"
			if l.Up {
				flags += ",UP,LOWER_UP"
			}
			out += fmt.Sprintf("5: %s: <%s> mtu %d\n    link/none\n", name, flags, l.MTU)
		}
		return out, nil
	}
	if v, ok := is("link add dev * type wireguard"); ok {
		if k.noModule {
			return "", errors.New("RTNETLINK answers: Not supported")
		}
		if k.Links[v[0]] != nil {
			return "", errors.New("RTNETLINK answers: File exists")
		}
		k.Links[v[0]] = &Link{Type: "wireguard", MTU: 1420, Peers: map[string]*Peer{}}
		return "", os.MkdirAll(filepath.Join(k.root, "proc/sys/net/ipv4/conf", v[0]), 0o755)
	}
	if v, ok := is("link set dev * mtu *"); ok {
		l, err := k.link(v[0])
		if err != nil {
			return "", err
		}
		l.MTU, err = strconv.Atoi(v[1])
		return "", err
	}
	if v, ok := is("link set dev * up"); ok {
		l, err := k.link(v[0])
		if err != nil || l.Up {
			return "", err
		}
		l.Up = true
		k.emit(l)
		return "", nil
	}
	if v, ok := is("link set dev * down"); ok {
		l, err := k.link(v[0])
		if err != nil {
			return "", err
		}
		l.Up = false
		for t, dev := range k.Routes {
			if dev == v[0] {
				delete(k.Routes, t) // the kernel flushes device routes
			}
		}
		return "", nil
	}
	if v, ok := is("address show dev *"); ok {
		l, err := k.link(v[0])
		if err != nil {
			return "", err
		}
		out := "5: " + v[0] + ": <POINTOPOINT,NOARP>\n"
		for _, a := range l.Addrs {
			out += "    inet " + a + " scope global " + v[0] + "\n"
		}
		return out, nil
	}
	if v, ok := is("-4 address flush dev *"); ok {
		l, err := k.link(v[0])
		if err != nil {
			return "", err
		}
		l.Addrs = nil
		return "", nil
	}
	if v, ok := is("address add * dev *"); ok {
		l, err := k.link(v[1])
		if err != nil {
			return "", err
		}
		if slices.Contains(l.Addrs, v[0]) {
			return "", errors.New("RTNETLINK answers: File exists")
		}
		l.Addrs = append(l.Addrs, v[0])
		return "", nil
	}
	if _, ok := is("rule show"); ok {
		sorted := slices.Clone(*rules)
		slices.SortStableFunc(sorted, func(a, b Rule) int { return a.Pref - b.Pref })
		out := "0:\tfrom all lookup local\n"
		for _, r := range sorted {
			action := "unreachable"
			if r.Table != "" {
				action = "lookup " + r.Table
			}
			out += fmt.Sprintf("%d:\tfrom all fwmark 0x%x/0x%x %s\n", r.Pref, r.Mark, r.Mask, action)
		}
		return out + "32766:\tfrom all lookup main\n", nil
	}
	add := func(pref, mark, table string) (string, error) {
		if v6 && k.noIPv6 {
			return "", errors.New("RTNETLINK answers: Address family not supported by protocol")
		}
		p, err1 := strconv.Atoi(pref)
		ms, ks, _ := strings.Cut(mark, "/")
		m, err2 := strconv.ParseUint(ms, 0, 32)
		mask, err3 := strconv.ParseUint(ks, 0, 32)
		if err := errors.Join(err1, err2, err3); err != nil {
			return "", err
		}
		r := Rule{Pref: p, Mark: uint32(m), Mask: uint32(mask), Table: table}
		if slices.Contains(*rules, r) {
			return "", errors.New("RTNETLINK answers: File exists")
		}
		*rules = append(*rules, r)
		return "", nil
	}
	if v, ok := is("rule add pref * fwmark * unreachable"); ok {
		return add(v[0], v[1], "")
	}
	if v, ok := is("rule add pref * fwmark * lookup *"); ok {
		return add(v[0], v[1], v[2])
	}
	if v, ok := is("rule del pref *"); ok {
		i := slices.IndexFunc(*rules, func(r Rule) bool { return strconv.Itoa(r.Pref) == v[0] })
		if i < 0 {
			return "", errors.New("RTNETLINK answers: No such file or directory")
		}
		*rules = slices.Delete(*rules, i, i+1)
		return "", nil
	}
	if v, ok := is("route show table *"); ok {
		if dev := k.Routes[v[0]]; dev != "" {
			return "default dev " + dev + " scope link\n", nil
		}
		return "", errors.New("Error: ipv4: FIB table does not exist.")
	}
	if v, ok := is("route replace default dev * table *"); ok {
		l, err := k.link(v[0])
		if err != nil {
			return "", err
		}
		if !l.Up {
			return "", errors.New("Error: Device for nexthop is not up.")
		}
		k.Routes[v[1]] = v[0]
		return "", nil
	}
	return "", errUnknown
}

func (k *Kernel) wg(args []string) (string, error) {
	if _, ok := match(args, "show interfaces"); ok {
		var names []string
		for n, l := range k.Links {
			if l.Type == "wireguard" {
				names = append(names, n)
			}
		}
		return strings.Join(names, " ") + "\n", nil
	}
	if v, ok := match(args, "show * *"); ok {
		l, err := k.wgLink(v[0])
		if err != nil {
			return "", err
		}
		switch v[1] {
		case "listen-port":
			return fmt.Sprintf("%d\n", l.Port), nil
		case "peers", "endpoints", "latest-handshakes":
		default:
			return "", errUnknown // dump, private-key: never used
		}
		if v[1] == "endpoints" {
			k.hubSend(l)
		}
		var out strings.Builder
		for key, p := range l.Peers {
			switch v[1] {
			case "peers":
				fmt.Fprintf(&out, "%s\n", key)
			case "endpoints":
				ep := "(none)"
				if p.Endpoint.IsValid() {
					ep = p.Endpoint.String()
				}
				fmt.Fprintf(&out, "%s\t%s\n", key, ep)
			default:
				k.reply(p)
				var at int64
				if !p.Handshake.IsZero() {
					at = p.Handshake.Unix()
				}
				fmt.Fprintf(&out, "%s\t%d\n", key, at)
			}
		}
		return out.String(), nil
	}
	if v, ok := match(args, "set * listen-port * private-key *"); ok {
		l, err := k.wgLink(v[0])
		if err != nil {
			return "", err
		}
		port, err := strconv.Atoi(v[1])
		if err != nil {
			return "", err
		}
		if port != l.Port {
			k.forget(l.Port)
		}
		l.Port, l.Key = port, v[2]
		k.emit(l)
		return "", nil
	}
	if v, ok := match(args, "set * peer * remove"); ok {
		l, err := k.wgLink(v[0])
		if err != nil {
			return "", err
		}
		delete(l.Peers, v[1])
		return "", nil
	}
	if v, ok := match(args, "set * peer * persistent-keepalive *"); ok {
		l, err := k.wgLink(v[0])
		if err != nil {
			return "", err
		}
		p := l.Peers[v[1]]
		if p == nil {
			return "", errUnknown // never sent for a peer that is not there
		}
		k.hubSend(l)
		return "", k.setKeepalive(l, p, v[2])
	}
	for _, pattern := range []string{
		"set * peer * endpoint * allowed-ips 0.0.0.0/0 persistent-keepalive *",
		"set * peer * endpoint * persistent-keepalive *",
		"set * peer * endpoint * allowed-ips 0.0.0.0/0",
		"set * peer * endpoint *",
	} {
		if v, ok := match(args, pattern); ok {
			return "", k.setPeer(v, pattern)
		}
	}
	return "", errUnknown
}

// setPeer is `wg set ... peer ... endpoint`: it makes the peer or changes what
// the command names.
func (k *Kernel) setPeer(v []string, pattern string) error {
	l, err := k.wgLink(v[0])
	if err != nil {
		return err
	}
	ep, err := netip.ParseAddrPort(v[2])
	if err != nil {
		return err
	}
	k.hubSend(l) // it may have sent since the last command
	p := l.Peers[v[1]]
	if p == nil {
		p = &Peer{}
		l.Peers[v[1]] = p
	}
	carrier := p.Endpoint
	p.Endpoint = ep
	if strings.Contains(pattern, "allowed-ips") {
		p.AllowedIPs = "0.0.0.0/0"
	}
	if p.AllowedIPs != "" && ep.Addr().IsLoopback() {
		k.violations = append(k.violations, "W7: routed packets can leave through the carrier")
	}
	if carrier.Addr().IsLoopback() && !ep.Addr().IsLoopback() {
		p.late = carrier
	}
	if strings.Contains(pattern, "keepalive") {
		if err := k.setKeepalive(l, p, v[len(v)-1]); err != nil {
			return err
		}
	}
	if k.LateReplies > 0 && p.late.IsValid() && p.Keepalive != 0 { // the move is complete
		k.LateReplies--
		p.Endpoint, p.late = p.late, netip.AddrPort{}
	}
	return nil
}

// setKeepalive: as in the kernel, only an interval changed from 0 sends
// something at once; a new endpoint alone sends nothing.
func (k *Kernel) setKeepalive(l *Link, p *Peer, s string) error {
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	old := p.Keepalive
	p.Keepalive = n
	if old == 0 && n != 0 {
		k.emit(l)
	}
	return nil
}

// nft models one table. An installing script is one transaction: it is
// applied as a whole or not at all.
func (k *Kernel) nft(args []string) (string, error) {
	if _, ok := match(args, "list tables"); ok {
		out := "table inet fw4\n"
		if k.guard != nil {
			out += "table inet wrt_wg\n"
		}
		return out, nil
	}
	if _, ok := match(args, "list table inet wrt_wg"); ok {
		if k.guard == nil {
			return "", errors.New("Error: No such file or directory")
		}
		return k.guard.text, nil
	}
	if len(args) != 1 {
		return "", errUnknown
	}
	body, ok := strings.CutPrefix(args[0], "table inet wrt_wg\ndelete table inet wrt_wg\n")
	if !ok {
		return "", errors.New("wgfake: not an atomic replacement of the table")
	}
	g := &guard{text: body}
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 10 && f[0] == "meta" && f[9] == "drop":
			// meta mark & M == V oifname != "if" drop
			m, err1 := strconv.ParseUint(f[3], 0, 32)
			v, err2 := strconv.ParseUint(f[5], 0, 32)
			if err := errors.Join(err1, err2); err != nil {
				return "", err
			}
			g.mask, g.mark, g.out = uint32(m), uint32(v), strings.Trim(f[8], `"`)
		case len(f) == 6 && f[0] == "iifname" && f[5] == "drop":
			g.in = strings.Trim(f[1], `"`)
		}
	}
	if g.out == "" || g.in == "" {
		return "", errors.New("wgfake: guard rules not understood")
	}
	k.guard, k.guarded = g, true
	return "", nil
}

// forget drops what is known of a source port the interface has left.
func (k *Kernel) forget(port int) {
	delete(k.openers, port)
	delete(k.carried, port)
}

// Flow reports the flow marked IPv4 traffic uses: ok when it leaves by an up
// interface that has one peer with allowed IPs, and can carry data: a carried
// flow that had an opener cannot.
func (k *Kernel) Flow() (port int, endpoint netip.AddrPort, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	dev, leaves := k.egress(false, wgtun.Mark, false)
	l := k.Links[dev]
	endpoint, ok = k.tunnelDst(l)
	if !leaves || !ok {
		return 0, netip.AddrPort{}, false
	}
	if _, opened := k.openers[l.Port]; opened && k.carried[l.Port] {
		return 0, netip.AddrPort{}, false
	}
	return l.Port, endpoint, true
}

// Touch is a keepalive answered now on every up interface.
func (k *Kernel) Touch() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, l := range k.Links {
		if l.Up {
			for _, p := range l.Peers {
				p.Handshake = k.clk.Now()
			}
		}
	}
}

// DeleteLinks removes every tunnel interface and the routes through them.
func (k *Kernel) DeleteLinks() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for name := range k.Links {
		k.forget(k.Links[name].Port)
		delete(k.Links, name)
		for t, dev := range k.Routes {
			if dev == name {
				delete(k.Routes, t)
			}
		}
	}
	_ = k.writeSockets()
	_ = k.writeDevices()
}

// DropRoutes removes every route but the main table's.
func (k *Kernel) DropRoutes() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for t := range k.Routes {
		if t != "main" {
			delete(k.Routes, t)
		}
	}
}
