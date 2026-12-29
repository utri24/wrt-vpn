// Package planner is the pure decision layer of the wrt-priority v2
// controller (plan section 2.5, ADR section 4): it turns a View (the owner's
// state) into typed Actions. There are no goroutines, no I/O, no clock reads
// (time is passed in) and randomness comes from an injected *rand.Rand.
//
// Contract with the owner (A8):
//   - Next is read-only on the View. The owner executes the returned actions
//     and records each one with View.Apply, in order. Next is called once per
//     event or timer, not in a loop until empty (ScheduleAt is informational).
//   - Every dispatched ProbeAction must eventually produce View.Observe (a
//     cancelled probe is reported as ClassLocal), or View.SetGen clears it.
//   - Immediately before applying a Switch the owner checks
//     View.CommitAllowed(currentGen); on mismatch it drops the Switch and
//     calls View.SetGen, which restarts the round.
//   - utri-socks leases are not actions: the owner derives the desired set
//     with Leases after every batch and reconciles the manager to it.
package planner

import (
	"time"

	"github.com/utri24/wrt-vpn/internal/health"
)

// Net names.
const (
	NetTCP = "tcp"
	NetUDP = "udp"
)

// Timing constants from the ADR.
const (
	// ConfirmDelay is the delay of the confirmation probe after the first failure.
	ConfirmDelay = 15 * time.Second
	// UDPTimeoutN consecutive UDP timeouts open a UDP candidate round (see
	// View.udpTimeoutN for the one exception).
	UDPTimeoutN = 3
	// UDPTimeoutReason is the Observation.Reason of a UDP timeout.
	UDPTimeoutReason = "udp-timeout"
	// WANFreshFor is how long a direct-WAN verdict stays valid for a fail-open
	// decision.
	WANFreshFor = 30 * time.Second
	// XrayFreshFor and InboundFreshFor bound the router checks of a fail-open
	// decision: the last successful Xray balancer read, and the last TCP probe
	// in this generation that the local probe inbound answered.
	XrayFreshFor    = 15 * time.Second
	InboundFreshFor = 60 * time.Second
	// HeldAfter is how long the selected path may be down with the decision
	// held (blocked, local or WAN) before selected-down-held is raised.
	HeldAfter = 120 * time.Second
	// failoverWaitSlack is added to the probe budget in the bounded wait of a
	// failover round for a higher-ranked candidate.
	failoverWaitSlack = 3 * time.Second
	// Alert kinds raised by the planner.
	SelectedDownHeldAlert = "selected-down-held"
	LocalDownAlert        = "local-down"
	// EgressLeakReason is the Observation.Reason of an egress leak.
	EgressLeakReason = health.EgressLeakReason
)

// ProbeReason says why a probe is dispatched.
type ProbeReason string

// Probe reasons.
const (
	ReasonActive    ProbeReason = "active"
	ReasonConfirm   ProbeReason = "confirm"
	ReasonCandidate ProbeReason = "candidate"
	ReasonRecovery  ProbeReason = "recovery"
	ReasonBurst     ProbeReason = "burst"
	ReasonFailOpen  ProbeReason = "failopen"
)

// SwitchReason is the syslog reason of a switch.
type SwitchReason string

// Switch reasons.
const (
	SwitchFailover SwitchReason = "failover"
	SwitchFailback SwitchReason = "failback"
	SwitchFlaky    SwitchReason = "flaky"
	// SwitchDERPDemote moves a Tailnet selection to a non-Tailnet path because
	// The hub peer is relayed (the DERP ordering put the Tailnet paths
	// below); it is a demotion, not a fail-back.
	SwitchDERPDemote      SwitchReason = "derp-demote"
	SwitchFailOpen        SwitchReason = "fail-open"
	SwitchFailOpenRecover SwitchReason = "fail-open-recover"
	// SwitchRecover is reserved for owner-initiated self-heal (not emitted by Next).
	SwitchRecover SwitchReason = "recover"
)

// Consumer is a utri-socks lease holder.
type Consumer string

// Lease consumers (plan 2.7).
const (
	ConsumerTCP     Consumer = "tcp"
	ConsumerCtl     Consumer = "ctl"
	ConsumerProbe   Consumer = "probe"
	ConsumerDaily   Consumer = "daily"
	ConsumerPrewarm Consumer = "prewarm"
)

// Action is one instruction for the owner.
type Action interface{ isAction() }

// ProbeAction asks a worker to probe Path on Net. Gen is the generation the
// probe is dispatched under.
type ProbeAction struct {
	Net, Path string
	Reason    ProbeReason
	RoundID   uint64
	Gen       health.Gen
	// Seq is set by the owner to tell one dispatch from another (0: not set).
	Seq uint64
}

// OpenRound opens a round; Apply creates its state.
type OpenRound struct {
	Net    string
	Kind   RoundKind
	ID     uint64
	Active string
}

// CloseRound closes the net's round.
type CloseRound struct {
	Net    string
	ID     uint64
	Reason string
}

// RestartRound re-arms an open round at At. With KeepResults the evidence
// stays (re-confirmation); otherwise it is cleared.
type RestartRound struct {
	Net         string
	ID          uint64
	At          time.Time
	KeepResults bool
}

// Switch changes the selection. Gen is the generation it was decided under;
// the owner verifies it with View.CommitAllowed before applying.
type Switch struct {
	Net, From, To string
	Reason        SwitchReason
	RoundID       uint64
	Gen           health.Gen
}

// CtlOverride sets the priority-ctl override to Tag (rotation step Step).
// The owner reports the outcome with CtlMachine.Acked or Refused.
type CtlOverride struct {
	Tag  string
	Step int
}

// CtlRestart asks the owner to restart xray-ts once for the step (escalation:
// control is still down after tailscaled's own reconnect window).
type CtlRestart struct {
	Tag  string
	Step int
}

// Alert asks the owner to raise (and rate-limit) an alert.
type Alert struct {
	Net, Kind, Detail string
	// RoundID is the round the alert belongs to (0: none). The owner raises
	// an alert at most once per net, round and kind.
	RoundID uint64
}

// MarkDown records that the selected path of Net is confirmed down (the
// owner applies it to the View, which keeps the time it first was).
type MarkDown struct {
	Net string
}

// CheckWAN asks the owner for one direct-WAN liveness check; the owner reports
// the outcome with View.SetWAN. It is requested only at a fail-open decision.
type CheckWAN struct{}

// WANDown reports that the fail-open decision of Net was held because the
// direct-WAN check failed (the router's uplink is down): no path evidence.
type WANDown struct{ Net, Detail string }

// ScheduleAt tells the owner when to call Next again.
type ScheduleAt struct {
	Net  string
	At   time.Time
	What string
}

// PersistLastGood asks the owner to persist the ctl last-good record.
type PersistLastGood struct {
	Tag string
	At  time.Time
}

func (ProbeAction) isAction()     {}
func (OpenRound) isAction()       {}
func (CloseRound) isAction()      {}
func (RestartRound) isAction()    {}
func (Switch) isAction()          {}
func (CtlOverride) isAction()     {}
func (CtlRestart) isAction()      {}
func (Alert) isAction()           {}
func (ScheduleAt) isAction()      {}
func (CheckWAN) isAction()        {}
func (WANDown) isAction()         {}
func (MarkDown) isAction()        {}
func (PersistLastGood) isAction() {}
