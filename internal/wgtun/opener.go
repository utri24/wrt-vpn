package wgtun

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Opener sends one datagram from the given local port to dst and releases
// the port before it returns.
type Opener interface {
	Send(ctx context.Context, port int, dst netip.AddrPort) error
}

const (
	openerMin = 100
	openerMax = 200
	openerTOS = 0x88
)

// UDPOpener is the real Opener.
type UDPOpener struct{}

// Send implements Opener.
func (UDPOpener) Send(ctx context.Context, port int, dst netip.AddrPort) error {
	payload, err := openerPayload()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
	if err != nil {
		return err
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, openerTOS)
	}); err != nil {
		return err
	}
	if serr != nil {
		return serr
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(cmdTimeout)
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err = conn.WriteToUDPAddrPort(payload, dst)
	return err
}

// openerPayload is openerMin to openerMax random bytes whose first byte is
// not a WireGuard message type (1 to 4).
func openerPayload() ([]byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(openerMax-openerMin+1))
	if err != nil {
		return nil, err
	}
	b := make([]byte, openerMin+n.Int64())
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		if b[0] < 1 || b[0] > 4 {
			return b, nil
		}
	}
}

// withoutAddress drops the addresses a network error carries.
func withoutAddress(err error) error {
	var oe *net.OpError
	if errors.As(err, &oe) {
		return oe.Err
	}
	return err
}
