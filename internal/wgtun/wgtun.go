// Package wgtun manages the kernel WireGuard tunnel of the "wg" path: the
// interface and its peer, the routing of marked traffic into it and the nft
// guard that keeps marked traffic off every other interface.
//
// An Observer only reads; a Tunnel also writes. No key material is read,
// returned or logged: the private key is passed to `wg` as a file path, and
// command output is never copied into errors.
package wgtun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/probe"
)

// Mark is the firewall mark (and mask) of traffic that belongs to the tunnel.
// The Xray outbound sets the same value.
const Mark uint32 = 0x8000000

// Overall deadlines of the operations; a caller's worker timeout must exceed
// them. OpenBudget includes the cleanup after a failure; a carried open has
// CarriedExtra more, for the handshake wait and the move.
const (
	CheckBudget  = 10 * time.Second
	EnsureBudget = 10 * time.Second
	OpenBudget   = 15 * time.Second
	CarriedExtra = 12 * time.Second
)

// Method is the way Open brings a flow up.
type Method uint8

const (
	// Direct gives the peer the hub endpoint at once.
	Direct Method = iota
	// Carried makes the handshake through the loopback carrier and then moves
	// the flow to the hub endpoint. It sends no opener.
	Carried
)

func (m Method) String() string {
	if m == Carried {
		return "carried"
	}
	return "direct"
}

const (
	// cmdTimeout bounds every external command and the opener.
	cmdTimeout = 5 * time.Second
	// cleanupBudget is the part of OpenBudget kept for taking the link down.
	cleanupBudget = 5 * time.Second
)

var (
	// ErrUnavailable: a tool or the kernel module is not installed.
	ErrUnavailable = errors.New("wgtun: tool or kernel module missing")
	// ErrNoTool is the ErrUnavailable of a command that is not installed: no
	// later call can create it.
	ErrNoTool = fmt.Errorf("%w: command", ErrUnavailable)
	// ErrAddressFile: the address file holds no usable IPv4 address.
	ErrAddressFile = errors.New("wgtun: no usable hub address in the address file")
	// ErrLinkNotDown: a failed Open could not make sure the link is down.
	ErrLinkNotDown = errors.New("wgtun: link could not be taken down")
	// ErrNoHandshake: a carried Open saw no handshake through the carrier.
	ErrNoHandshake = errors.New("wgtun: no handshake through the carrier")
	// ErrNotMoved: after the move of a carried Open the peer's endpoint went
	// back to the carrier, twice.
	ErrNotMoved = errors.New("wgtun: the flow stayed on the carrier")
	// ErrForeignDevice: the configured name belongs to a device that is not
	// WireGuard. Nothing is changed for it.
	ErrForeignDevice = errors.New("wgtun: the interface name belongs to a device that is not WireGuard")
)

// State is the verdict on one property of the tunnel.
type State uint8

// States. Unknown means the check could not run or its output was unusable.
const (
	Unknown State = iota
	OK
	Missing
)

func (s State) String() string {
	switch s {
	case OK:
		return "ok"
	case Missing:
		return "missing"
	}
	return "unknown"
}

func stateOf(ok bool) State {
	if ok {
		return OK
	}
	return Missing
}

// Status is the result of one Check.
type Status struct {
	Tools      State // Missing: ip, wg, nft or the kernel module is absent
	Link       State // the WireGuard interface exists
	Up         State
	ListenPort int   // 0: none or unknown
	Peer       State // the configured key is the only peer
	// Endpoint is the configured peer's endpoint; zero when it has none.
	Endpoint      netip.AddrPort
	AddressFile   State
	Address       netip.Addr // the address file's value
	EndpointMatch State      // Endpoint is Address with the configured port
	// Handshake is the age of the newest handshake; 0 means never (or, when
	// Peer is not OK, unknown).
	Handshake time.Duration
	Rules     State
	Route     State
	Guard     State
}

// Complete reports that everything needed to carry traffic is in place: the
// interface is up with the configured peer at the expected endpoint, and the
// rules, route and guard are right. It does not consider the handshake age
// and says nothing about whether the path passes traffic.
func (s Status) Complete() bool {
	for _, v := range []State{s.Tools, s.Link, s.Up, s.Peer, s.AddressFile, s.EndpointMatch, s.Rules, s.Route, s.Guard} {
		if v != OK {
			return false
		}
	}
	return true
}

// Flow describes a tunnel flow made by Open.
type Flow struct {
	Port     int
	Endpoint netip.AddrPort
	OpenedAt time.Time
	Reason   string
}

// Reader inspects the tunnel without changing anything.
type Reader interface {
	Check(ctx context.Context) (Status, error)
}

// Writer changes the tunnel.
type Writer interface {
	Ensure(ctx context.Context) error
	Open(ctx context.Context, reason string, method Method) (Flow, error)
}

// Options configure an Observer or a Tunnel.
type Options struct {
	Config config.WG // with defaults applied and validated
	Run    probe.Runner
	Clock  clock.Clock // default clock.Real()
	Root   string      // root of /proc and /sys, default "/"
	Rand   func(n int) int
}

// Observer is the read-only view of the tunnel; it has no writing method.
type Observer struct {
	cfg  config.WG
	run  probe.Runner
	clk  clock.Clock
	root string
}

// NewObserver builds a Reader that cannot write.
func NewObserver(o Options) *Observer {
	if o.Clock == nil {
		o.Clock = clock.Real()
	}
	if o.Root == "" {
		o.Root = "/"
	}
	return &Observer{cfg: o.Config, run: o.Run, clk: o.Clock, root: o.Root}
}

// exec runs one command under cmdTimeout. err is set only when the command
// did not run to a normal exit. Errors never carry arguments or output.
func (o *Observer) exec(ctx context.Context, name string, args ...string) (stdout, stderr string, code int, err error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	var out, errb []byte
	if sr, ok := o.run.(probe.StderrRunner); ok {
		out, errb, code, err = sr.ExecStderr(ctx, name, args...)
	} else {
		out, code, err = o.run.Exec(ctx, name, args...)
	}
	switch {
	case errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist):
		err = fmt.Errorf("%w: %s", ErrNoTool, name)
	case err != nil:
		err = fmt.Errorf("wgtun: %s: %w", name, err)
	}
	return string(out), string(errb), code, err
}

// output is exec for commands that must exit 0. op names the step in errors.
func (o *Observer) output(ctx context.Context, op, name string, args ...string) (string, error) {
	out, _, code, err := o.exec(ctx, name, args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("wgtun: %s: exit %d", op, code)
	}
	return out, err
}

func (o *Observer) path(p string) string { return filepath.Join(o.root, p) }

// ipv6 reports whether the kernel has IPv6 at all. Without it there is no
// IPv6 rule to keep; the guard covers both families either way.
func (o *Observer) ipv6() bool {
	_, err := os.Stat(o.path("proc/net/if_inet6"))
	return !errors.Is(err, fs.ErrNotExist)
}

// hubAddress reads the address file.
func (o *Observer) hubAddress() (netip.Addr, error) {
	b, err := os.ReadFile(o.cfg.EndpointFile)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %w", ErrAddressFile, err)
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || !a.Is4() || !a.IsGlobalUnicast() {
		return netip.Addr{}, ErrAddressFile
	}
	return a, nil
}

// foreign reports that the configured name belongs to a device that is not
// WireGuard. The kernel sets DEVTYPE=wireguard in the uevent file of its
// own devices; unlike `ip -d`, sysfs is there with any ip command.
func (o *Observer) foreign() (bool, error) {
	b, err := os.ReadFile(o.path("sys/class/net/" + o.cfg.Interface + "/uevent"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil // no device
	}
	if err != nil {
		return false, fmt.Errorf("wgtun: device type: %w", err)
	}
	return !slices.Contains(strings.Split(string(b), "\n"), "DEVTYPE=wireguard"), nil
}

// ours fails when the device under the configured name must not be written.
func (o *Observer) ours() error {
	other, err := o.foreign()
	if err == nil && other {
		err = ErrForeignDevice
	}
	return err
}

// linkState reports whether the interface exists and is up.
func (o *Observer) linkState(ctx context.Context) (exists, up bool, err error) {
	out, err := o.output(ctx, "link show", "ip", "link", "show")
	if err != nil {
		return false, false, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(line, " ") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSuffix(f[1], ":"), "@")
		if name == o.cfg.Interface {
			return true, slices.Contains(strings.Split(strings.Trim(f[2], "<>"), ","), "UP"), nil
		}
	}
	return false, false, nil
}

func (o *Observer) wgShow(ctx context.Context, what string) ([][]string, error) {
	out, err := o.output(ctx, "wg show "+what, "wg", "show", o.cfg.Interface, what)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			rows = append(rows, f)
		}
	}
	return rows, nil
}

func (o *Observer) listenPort(ctx context.Context) (int, error) {
	rows, err := o.wgShow(ctx, "listen-port")
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	n, err := strconv.Atoi(rows[0][0])
	if err != nil {
		return 0, errors.New("wgtun: wg show listen-port: unreadable")
	}
	return n, nil
}

func (o *Observer) peers(ctx context.Context) ([]string, error) {
	rows, err := o.wgShow(ctx, "peers")
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, f := range rows {
		keys = append(keys, f[0])
	}
	return keys, nil
}

// peerValue returns the configured peer's column of a `wg show` table.
func (o *Observer) peerValue(ctx context.Context, what string) (string, error) {
	rows, err := o.wgShow(ctx, what)
	if err != nil {
		return "", err
	}
	for _, f := range rows {
		if len(f) >= 2 && f[0] == o.cfg.PeerPublicKey {
			return f[1], nil
		}
	}
	return "", nil
}

// Check implements Reader. It returns as much as it could read together with
// the first error; a property that could not be read is Unknown.
func (o *Observer) Check(ctx context.Context) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, CheckBudget)
	defer cancel()
	var s Status
	var first error
	note := func(err error) bool {
		if err != nil && (first == nil || errors.Is(err, ErrUnavailable) && !errors.Is(first, ErrUnavailable)) {
			first = err
		}
		return err == nil
	}

	if a, err := o.hubAddress(); err == nil {
		s.AddressFile, s.Address = OK, a
	} else {
		s.AddressFile = Missing
	}

	exists, up, err := o.linkState(ctx)
	if exists {
		// Another kind of device under the name is not our interface.
		other, ferr := o.foreign()
		exists, err = !other, errors.Join(err, ferr)
	}
	switch {
	case !note(err):
	case !exists:
		s.Link, s.Up, s.Peer, s.EndpointMatch = Missing, Missing, Missing, Missing
		_, err := o.output(ctx, "wg show", "wg", "show", "interfaces")
		note(err)
		// The module is loaded at boot where its package is installed.
		if _, err := os.Stat(o.path("sys/module/wireguard")); errors.Is(err, fs.ErrNotExist) {
			note(fmt.Errorf("%w: kernel module", ErrUnavailable))
		}
	default:
		s.Link, s.Up = OK, stateOf(up)
		port, err := o.listenPort(ctx)
		note(err)
		s.ListenPort = port
		note(o.checkPeer(ctx, &s))
	}

	ok, err := o.rulesOK(ctx)
	if note(err) {
		s.Rules = stateOf(ok)
	}
	ok, err = o.routeOK(ctx)
	if note(err) {
		s.Route = stateOf(ok)
	}
	ok, err = o.guardOK(ctx)
	if note(err) {
		s.Guard = stateOf(ok)
	}

	switch {
	case errors.Is(first, ErrUnavailable):
		s.Tools = Missing
	case first == nil:
		s.Tools = OK
	}
	return s, first
}

func (o *Observer) checkPeer(ctx context.Context, s *Status) error {
	keys, err := o.peers(ctx)
	if err != nil {
		return err
	}
	ours := len(keys) == 1 && keys[0] == o.cfg.PeerPublicKey
	ep, err := o.peerValue(ctx, "endpoints")
	if err != nil {
		return err
	}
	s.Peer = stateOf(ours)
	s.Endpoint, _ = netip.ParseAddrPort(ep) // "(none)" leaves it zero
	if s.AddressFile == OK {
		s.EndpointMatch = stateOf(s.Endpoint == netip.AddrPortFrom(s.Address, uint16(o.cfg.EndpointPort)))
	}
	hs, err := o.peerValue(ctx, "latest-handshakes")
	if err != nil {
		return err
	}
	if t, err := strconv.ParseInt(hs, 10, 64); err == nil && t > 0 {
		s.Handshake = max(o.clk.Since(time.Unix(t, 0)), time.Nanosecond)
	}
	return nil
}

// routeOK: the table's only default route goes through the interface.
func (o *Observer) routeOK(ctx context.Context) (bool, error) {
	out, errOut, code, err := o.exec(ctx, "ip", "route", "show", "table", strconv.Itoa(o.cfg.Table))
	switch {
	case err != nil:
		return false, err
	case code != 0 && strings.Contains(errOut, "does not exist"): // table never used
		return false, nil
	case code != 0:
		return false, fmt.Errorf("wgtun: route show: exit %d", code)
	}
	found := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		i := slices.Index(f, "dev")
		if i < 0 || i+1 >= len(f) || f[i+1] != o.cfg.Interface {
			return false, nil
		}
		found = true
	}
	return found, nil
}
