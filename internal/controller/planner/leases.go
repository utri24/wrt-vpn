package planner

// LeaseKey identifies one desired utri-socks lease.
type LeaseKey struct {
	C  Consumer
	ID string
}

// Lease ids (the manager rebuilds the selection ids on adoption).
const (
	LeaseTCPSel  = "tcp:sel"
	LeaseCtl     = "ctl"
	LeasePrewarm = "tcp:prewarm"
	LeaseProbe   = "tcp:probe"
)

// Leases is the utri-socks lease set the current state requires. It is a
// pure function of the view, the ctl machine's WantsUtri and whether Xray's TCP
// override may be the utri path (confirmed so, or last confirmed so and now
// unknown), so no path can forget to release (or take) a lease:
//
//	tcp:sel   the TCP selection, or the override Xray really runs, is utri
//	ctl       the installed or pending ctl override is utri
//	prewarm   a TCP round (or fail-open) has a utri candidate to test
//	probe     a utri probe is in flight
//
// The daily consumer is owned by the manager's own timer.
func Leases(v *View, ctlWantsUtri, tcpMayUseUtri bool) map[LeaseKey]bool {
	out := map[LeaseKey]bool{}
	t := &v.TCP
	if v.isUtri(t.Selected) || tcpMayUseUtri {
		out[LeaseKey{ConsumerTCP, LeaseTCPSel}] = true
	}
	if ctlWantsUtri {
		out[LeaseKey{ConsumerCtl, LeaseCtl}] = true
	}
	if v.hasUtriCandidate(t) && (t.Round != nil || v.inFailOpen(t)) {
		out[LeaseKey{ConsumerPrewarm, LeasePrewarm}] = true
	}
	for tag := range t.Inflight {
		if v.isUtri(tag) {
			out[LeaseKey{ConsumerProbe, LeaseProbe}] = true
		}
	}
	return out
}

func (v *View) hasUtriCandidate(ns *NetView) bool {
	for _, p := range ns.Chain {
		if p.Tag != ns.Selected && v.isUtri(p.Tag) {
			return true
		}
	}
	return false
}
