package dnsd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/dnspolicy"
	"github.com/utri24/wrt-vpn/internal/dnsrecon"
)

// Publication: the mode and status files, derived from the facts only. The
// daemon (publish) and the init path (Prepare) share InvalidateTelemetry.

// Status is the status JSON.
type Status struct {
	Tier            string   `json:"tier"`
	Since           string   `json:"since"`
	Reason          string   `json:"reason"`
	ReconState      string   `json:"recon_state"`
	LastOKReconcile string   `json:"last_ok_reconcile"`
	Restarts        int      `json:"restarts"`
	Alerts          int      `json:"alerts"`
	AlertsActive    []string `json:"alerts_active"`
	TunnelEgress    string   `json:"tunnel_egress"`
	Pending         string   `json:"pending,omitempty"` // the wanted tier while the file holds another or is unknown
	Version         string   `json:"version"`
}

// Prepare writes the direct servers file and mode file; init runs it before
// dnsmasq starts, so dnsmasq never starts with an empty or plaintext list.
// Telemetry is invalidated first (DI7): old verified telemetry never outlives
// the servers file it described. Telemetry failures are not errors: the daemon
// repairs it when it starts. Only a failed servers write is returned.
func Prepare(cfg Config, f Files) error {
	st, _ := json.Marshal(Status{Tier: "direct", Since: time.Now().UTC().Format(time.RFC3339), Reason: "prepare",
		ReconState: string(dnsrecon.StateUnverified), AlertsActive: []string{}})
	_ = InvalidateTelemetry(f, "direct unverified", append(st, '\n'))
	if err := f.WriteServers(cfg.RenderServers(dnspolicy.Direct)); err != nil {
		_ = f.WriteServers(nil) // the failed write may have left the old rescue list: no upstream is safe
		return err
	}
	_ = f.WriteMode("direct unverified")
	return nil
}

// InvalidateTelemetry makes old verified telemetry impossible to read: it
// removes the mode and status files, and overwrites each one whose removal
// failed with its unverified form (mode and status). The daemon and Prepare
// both use it. It returns an error only for a file that stays as it was.
func InvalidateTelemetry(f Files, mode string, status []byte) error {
	var errs []error
	em, es := f.RemoveTelemetry()
	if em != nil {
		if err := f.WriteMode(mode); err != nil {
			errs = append(errs, errors.Join(em, err))
		}
	}
	if es != nil {
		if err := f.WriteStatus(status); err != nil {
			errs = append(errs, errors.Join(es, err))
		}
	}
	return errors.Join(errs...)
}

// pubTier is the tier the mode file names: the tier of the last full
// servers-file write, or the wanted tier while the file state is unknown.
func (d *Daemon) pubTier() dnspolicy.Tier {
	if d.act.FileKnown() {
		if t, ok := tierNamed(d.act.File().Name); ok {
			return t
		}
	}
	return d.tier
}

// pubState is the state published: ok only while the accepted dump is exactly
// the set of the file (DI7).
func (d *Daemon) pubState() dnsrecon.State {
	if d.reconState == dnsrecon.StateOK && !d.act.Verified() {
		return dnsrecon.StateUnverified
	}
	return d.reconState
}

// publish writes the mode and status files from the facts (the one place that
// does). A non-ok state that cannot be written removes the stale files; it
// returns true when they are left as they were (blind).
func (d *Daemon) publish() (blind bool) {
	mode, status := d.modeText(), d.statusBytes()
	if cur := mode + "\x00" + string(status); cur == d.published {
		return false // both files already hold exactly this (the daemon is their only writer)
	}
	d.published = ""
	errM, errS := d.put(&d.modeW, "mode file write", d.d.Files.WriteMode(mode)), d.put(&d.statusW, "status file write", d.d.Files.WriteStatus(status))
	if errM == nil && errS == nil {
		d.published = mode + "\x00" + string(status)
	}
	if (errM == nil && errS == nil) || d.pubState() == dnsrecon.StateOK {
		return false
	}
	d.logDedup("telemetry", fmt.Sprintf("telemetry write failed (mode: %v status: %v): removing stale files", errM, errS))
	err := InvalidateTelemetry(d.d.Files, mode, status)
	if err != nil && !d.removeFailed {
		d.removeFailed = true
		d.logf("telemetry removal failed err=%v", err)
	} else if err == nil {
		d.removeFailed = false
	}
	return err != nil
}

// put counts a write result in its episode.
func (d *Daemon) put(e *episode, what string, err error) error {
	if err != nil {
		d.epFail(e, what, err)
	} else {
		d.epOK(e, what)
	}
	return err
}

// modeText is the content of the mode file.
func (d *Daemon) modeText() string {
	m := d.pubTier().String()
	if st := d.pubState(); st != dnsrecon.StateOK {
		m += " " + string(st)
	}
	return m
}

func (d *Daemon) egress() string {
	s, err := d.d.Files.ReadSelected()
	return egressOf(s, err)
}

// egressOf maps the selected Xray outbound tag to direct, vpn or unknown.
func egressOf(s string, err error) string {
	s = strings.TrimSpace(s)
	switch {
	case err != nil || s == "":
		return "unknown"
	case s == "direct":
		return "direct"
	}
	return "vpn"
}

func (d *Daemon) statusBytes() []byte {
	st := Status{
		Tier: d.pubTier().String(), Since: d.since.UTC().Format(time.RFC3339), Reason: d.reason,
		ReconState: string(d.pubState()), Restarts: d.restarts, Alerts: d.alerts, AlertsActive: d.activeAlerts(),
		TunnelEgress: d.egress(), Version: d.d.Version,
	}
	if !d.act.FileKnown() || d.act.File().Name != d.tier.String() {
		st.Pending = d.tier.String()
	}
	if !d.lastOK.IsZero() {
		st.LastOKReconcile = d.lastOK.UTC().Format(time.RFC3339)
	}
	data, _ := json.Marshal(st)
	return append(data, '\n')
}
