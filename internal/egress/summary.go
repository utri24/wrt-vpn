package egress

import "github.com/utri24/wrt-vpn/internal/probe"

// Tri is a three-valued check outcome.
type Tri uint8

const (
	TriUnknown Tri = iota
	TriYes
	TriNo
)

// Egress identity values (reported separately from reach and attribution).
const (
	EgressOK      = "ok"
	EgressLeak    = "leak"
	EgressUnknown = "unknown"
)

// Attribution values.
const (
	AttrVerified = "verified" // every applicable route check passed
	AttrFailed   = "failed"   // a route check failed or egress shows a leak
	AttrUnknown  = "unknown"  // no applicable check ran, or one was inconclusive
)

// SummaryInput carries the evidence beyond the probe result.
type SummaryInput struct {
	// TestRoute: did Xray's TestRoute map the probe inbound/user to the
	// expected outbound (TriUnknown if not run or errored).
	TestRoute Tri
	// Kernel is the ts-exit kernel verdict; nil for paths other than ts-exit.
	Kernel *RouteVerdict
}

// Summary holds the three separate results of one probe.
//
// Limitations, deliberately visible in the type:
//   - Egress compares the trace IP/loc with the WAN IP and RU. Paths that
//     share the hub egress (proxy-welcome, ts-nano, ts-exit via the hub)
//     give the same egress IP and cannot be told apart by it.
//   - TestRoute reports Xray's routing decision, not what the kernel or the
//     outbound actually did.
//   - The kernel check covers ts-exit fwmark marking only; it says nothing
//     about other paths.
type Summary struct {
	Reach       bool
	Egress      string
	Attribution string
}

// Summarize combines a probe.Result with route evidence. Egress needs a
// reach and a connection-reusing trace; anything else is unknown, never ok.
func Summarize(r probe.Result, in SummaryInput) Summary {
	s := Summary{Reach: r.Reach, Egress: EgressUnknown}
	if r.Reach {
		switch r.Attribution {
		case probe.AttrOK:
			s.Egress = EgressOK
		case probe.AttrLeak:
			s.Egress = EgressLeak
		}
	}

	failed := s.Egress == EgressLeak || in.TestRoute == TriNo ||
		(in.Kernel != nil && in.Kernel.Kind == Missing)
	if failed {
		s.Attribution = AttrFailed
		return s
	}
	unknown := in.TestRoute == TriUnknown || (in.Kernel != nil && in.Kernel.Kind == Unknown)
	if unknown {
		s.Attribution = AttrUnknown
		return s
	}
	// TestRoute passed and the kernel check, if applicable, is OK.
	s.Attribution = AttrVerified
	return s
}
