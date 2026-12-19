package controller

import (
	"os"
	"path/filepath"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/utrisocks"
)

// SessionUtri adapts the utri-socks session manager (G3) to UtriManager.
type SessionUtri struct{ M *utrisocks.Manager }

// NewSessionUtri builds the real manager. stateDir holds utri.pid; v1Glob is
// the v1 procd rc.d glob ("" disables the refusal check). The caller runs
// M.Start() (adopt-or-kill), then M.Reconcile(tcpSel, ctlSel) once the
// acknowledged selections are known, and M.Close() on exit (never stops ssh).
func NewSessionUtri(c config.Utri, clk clock.Clock, host HostState, shadow bool, stateDir, v1Glob string) (*SessionUtri, error) {
	m, err := utrisocks.New(utrisocks.Options{
		Clock: clk, Launcher: utrisocks.ExecLauncher{}, Host: host, Shadow: shadow,
		SocksAddr: c.SocksAddr, User: c.User, Server: c.Host, Port: c.Port,
		Key: c.Key, KnownHosts: c.KnownHosts,
		ReadyTimeout: c.ReadyTimeout.D(), StopAfter: c.StopAfter.D(), DrainMax: c.DrainMax.D(),
		StateDir: filepath.Clean(stateDir), V1Glob: v1Glob,
		KeyCheck: func(p string) error {
			f, err := os.Open(p)
			if err == nil {
				err = f.Close()
			}
			return err
		},
	})
	if err != nil {
		return nil, err
	}
	return &SessionUtri{M: m}, nil
}

// Reconcile implements UtriReconciler.
func (s *SessionUtri) Reconcile(tcp, ctl string) { s.M.Reconcile(tcp, ctl) }

// Acquire implements UtriManager.
func (s *SessionUtri) Acquire(c planner.Consumer, id string) <-chan error {
	return s.M.Acquire(utrisocks.Consumer(c), id)
}

// Release implements UtriManager.
func (s *SessionUtri) Release(c planner.Consumer, id string) {
	s.M.Release(utrisocks.Consumer(c), id)
}

// Status implements UtriManager ("none" is reported as "stopped").
func (s *SessionUtri) Status() UtriStatus {
	st := s.M.Status()
	name := st.State
	if name == utrisocks.StateNone {
		name = "stopped"
	}
	return UtriStatus{PID: st.PID, State: name, Leases: st.Leases, OpenFlows: st.OpenFlows, LastEndPlanned: st.LastEndPlanned}
}

var _ UtriManager = (*SessionUtri)(nil)
