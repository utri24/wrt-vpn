package probe

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/utri24/wrt-vpn/internal/health"
)

// Control states.
type ControlState uint8

const (
	// ControlNone: no evidence (not run, or killed by the budget).
	ControlNone ControlState = iota
	// ControlOK: the control request got an HTTP response through the path.
	ControlOK
	// ControlFail: transport failure upstream of the local proxy.
	ControlFail
	// ControlLocal: exec error or local proxy refused / config error.
	ControlLocal
)

func (s ControlState) String() string {
	switch s {
	case ControlOK:
		return "ok"
	case ControlFail:
		return "fail"
	case ControlLocal:
		return "local"
	}
	return "none"
}

// Attribution values: whether the egress identity proves which path carried
// the traffic.
const (
	AttrOK      = "ok"      // trace reused the connection, loc != RU, ip != WAN
	AttrUnknown = "unknown" // trace missing, malformed or on a new connection
	AttrLeak    = "leak"    // trace shows RU or the WAN address
)

type exitKind uint8

const (
	kindTransport exitKind = iota // failure beyond the local proxy
	kindLocal                     // local/config/probe-infrastructure failure
	kindOversize                  // response worked but ignored Range (63)
	kindUnmapped
)

// curlExit maps a curl exit code (nonzero) to a failure kind. This table is
// the single place where exit codes get meaning; every entry is tested.
//
//	 1  unsupported protocol        local (bad probe config)
//	 2  init failed                 local
//	 3  URL malformed               local
//	 4  feature not built in        local
//	 5  could not resolve proxy     transport (spec: upstream group; the proxy is a literal IP in practice)
//	 6  could not resolve host      transport
//	 7  failed to connect           LOCAL: the only connect is to the local proxy -> "proxy-refused"
//	18  partial file                transport (cut mid-transfer, e.g. TSPU 16 KiB cutoff)
//	23  write error                 local
//	26  read error                  local
//	27  out of memory               local
//	28  operation timeout           transport
//	35  TLS handshake failed        transport
//	45  interface error             local
//	47  too many redirects          unmapped
//	49  bad option                  local
//	51  peer cert/fingerprint       transport
//	52  empty reply                 transport
//	55  send failure                transport
//	56  recv failure                transport (reset)
//	58  local cert problem          local
//	59  bad cipher                  local
//	60  peer cert not trusted       transport (MITM on the path)
//	63  --max-filesize exceeded     oversize (transport worked, wrong body)
//	77  CA cert read error          local
//	97  proxy handshake error       transport (CONNECT refused or cut by Xray)
//
// Anything else is unmapped and yields ClassUnknown.
var curlExit = map[int]exitKind{
	1: kindLocal, 2: kindLocal, 3: kindLocal, 4: kindLocal,
	5: kindTransport, 6: kindTransport, 7: kindLocal,
	18: kindTransport, 23: kindLocal, 26: kindLocal, 27: kindLocal,
	28: kindTransport, 35: kindTransport, 45: kindLocal, 49: kindLocal,
	51: kindTransport, 52: kindTransport, 55: kindTransport, 56: kindTransport,
	58: kindLocal, 59: kindLocal, 60: kindTransport, 63: kindOversize,
	77: kindLocal, 97: kindTransport,
}

func exitKindOf(code int) exitKind {
	if k, ok := curlExit[code]; ok {
		return k
	}
	return kindUnmapped
}

// TargetOutcome is the raw evidence of one target curl invocation.
type TargetOutcome struct {
	ExecErr   bool       // curl missing or could not start
	Killed    bool       // the budget context ended the process
	Exit      int        // curl exit code (valid when !ExecErr && !Killed)
	Transfers []Transfer // parsed write-out lines (may be partial)
	// ProxyConnect is the proxy CONNECT response code of the Range transfer
	// (its first write-out line); 0 when none or unknown.
	ProxyConnect int
	Trace        Trace
	WantSize     int64 // exact byte count the Range request must return
	// Inbound is true when the local proxy answered: any transfer's proxy
	// CONNECT got 200 or any transfer got an HTTP response. It proves the
	// local Xray probe inbound is alive whatever the path behind it does.
	Inbound bool
}

// ControlOutcome is the evidence of the control request.
type ControlOutcome struct {
	// Ran is true when a control request was configured and executed (State
	// None then means it got no response, not that it was never tried).
	Ran      bool
	State    ControlState
	Exit     int
	HTTPCode int
	Inbound  bool // as TargetOutcome.Inbound
}

// evaluation is the full verdict of Classify.
type evaluation struct {
	Class       health.Class
	Reason      string
	ReachPass   bool
	Code        int
	Bytes       int64
	Egress      netip.Addr
	Loc, Warp   string
	Reused      bool
	NumConnects int // trace transfer's num_connects (valid when Egress is set)
	Attribution string
}

// Classify is the pure classification of one TCP probe (plan 2.3, G1/G2):
//
//   - target Range 206 with exact size: ClassOK; the trace then only sets
//     attribution. A trace on a reused connection showing loc RU or the
//     router's WAN address is ClassPath "egress-leak"; a missing, malformed or
//     non-reused trace is ok with attribution unknown (never a leak);
//   - target HTTP response with wrong status/size: ClassTarget;
//   - target transport failure: ClassPath only if the control request also
//     failed at transport level; control ok gives ClassTarget; control local
//     gives ClassLocal; no control evidence gives ClassUnknown;
//   - curl exit 7 (local proxy refused), exec errors, local exit codes:
//     ClassLocal; killed by the budget or unmapped exit: ClassUnknown.
func Classify(t TargetOutcome, c ControlOutcome, wanIP netip.Addr) (health.Class, string) {
	e := evaluate(t, c, wanIP)
	return e.Class, e.Reason
}

func evaluate(t TargetOutcome, c ControlOutcome, wanIP netip.Addr) evaluation {
	var e evaluation
	if t.ExecErr {
		e.Class, e.Reason = health.ClassLocal, "exec-error"
		return e
	}
	// The Range transfer is judged from its write-out line, not from the exit
	// code, so a pass survives a failing trace transfer or a late kill.
	var r Transfer
	have := len(t.Transfers) > 0 && t.Transfers[0].HTTPCode != 0
	if have {
		r = t.Transfers[0]
		e.Code, e.Bytes = r.HTTPCode, r.SizeDL
		if r.HTTPCode == 206 && r.SizeDL == t.WantSize {
			e.ReachPass = true
		}
	}
	if e.ReachPass {
		e.Class, e.Reason = health.ClassOK, "ok"
		e.Attribution = AttrUnknown
		e.traceVerdict(t, wanIP)
		return e
	}
	if t.Killed {
		// SIGKILLed by the budget: curl printed nothing we can judge.
		e.Class, e.Reason = health.ClassUnknown, "budget-exhausted"
		return e
	}
	kind := kindTransport
	why := fmt.Sprintf("curl-%d", t.Exit)
	if t.Exit != 0 {
		kind = exitKindOf(t.Exit)
	} else if !have {
		// With --next curl's exit code is the LAST transfer's. A Range
		// transfer that failed before any HTTP response (write-out
		// "000 0 0") followed by a trace transfer that succeeds on a fresh
		// connection exits 0: the real curl code is lost, but the Range
		// request provably failed at transport level, so it is judged by the
		// control like any transport failure.
		if len(t.Transfers) == 0 {
			// Exit 0 and no write-out line at all: curl produced nothing we
			// can judge (not killed, not an error). Genuinely unknown.
			e.Class, e.Reason = health.ClassUnknown, "no-transfer-output"
			return e
		}
		why = "transfer-failed"
	}
	switch kind {
	case kindLocal:
		e.Class = health.ClassLocal
		e.Reason = fmt.Sprintf("curl-%d", t.Exit)
		if t.Exit == 7 {
			e.Reason = "proxy-refused"
		}
		return e
	case kindUnmapped:
		e.Class, e.Reason = health.ClassUnknown, fmt.Sprintf("curl-%d", t.Exit)
		return e
	case kindOversize:
		e.Class, e.Reason = health.ClassTarget, "oversize"
		return e
	}
	// The server answered with a non-206 status: transport worked, whatever
	// happened to the later trace transfer. A 206 with the wrong size and exit
	// 0 is also a wrong answer; a 206 cut short by a transport error is a
	// transport failure (e.g. the TSPU 16 KiB cutoff).
	if have && (r.HTTPCode != 206 || t.Exit == 0) {
		e.Class = health.ClassTarget
		if r.HTTPCode != 206 {
			e.Reason = fmt.Sprintf("http-%d", r.HTTPCode)
		} else {
			e.Reason = "size-mismatch"
		}
		return e
	}
	// Transport failure (including a cut mid-body); needs the control.
	switch c.State {
	case ControlOK:
		e.Class, e.Reason = health.ClassTarget, why+"-control-ok"
	case ControlFail:
		e.Class, e.Reason = health.ClassPath, why+"-control-fail"
	case ControlLocal:
		e.Class, e.Reason = health.ClassLocal, "control-local"
	default:
		e.Class, e.Reason = health.ClassUnknown, why+"-no-control"
	}
	return e
}

// traceVerdict fills Egress/Reused/Attribution and flags a leak.
func (e *evaluation) traceVerdict(t TargetOutcome, wanIP netip.Addr) {
	if len(t.Transfers) < 2 || t.Transfers[1].HTTPCode != 200 {
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(t.Trace.IP))
	loc := strings.ToUpper(strings.TrimSpace(t.Trace.Loc))
	if err != nil || loc == "" {
		return // malformed: unknown, not a leak
	}
	e.Egress, e.Loc, e.Warp = ip.Unmap(), loc, t.Trace.Warp
	e.NumConnects = t.Transfers[1].NumConnects
	e.Reused = e.NumConnects == 0
	if !e.Reused {
		return // a fresh connection may have taken a different route
	}
	if loc == "RU" || (wanIP.IsValid() && e.Egress == wanIP.Unmap()) {
		e.Class, e.Reason, e.Attribution = health.ClassPath, "egress-leak", AttrLeak
		return
	}
	e.Attribution = AttrOK
}

// classifyControl maps the control curl run to a ControlOutcome.
func classifyControl(execErr, killed bool, exit int, tr []Transfer) ControlOutcome {
	c := ControlOutcome{Exit: exit, Ran: true}
	if len(tr) > 0 {
		c.HTTPCode = tr[0].HTTPCode
	}
	switch {
	case execErr:
		c.State = ControlLocal
	case c.HTTPCode != 0:
		c.State = ControlOK // any HTTP response proves transport
	case killed:
		c.State = ControlNone
	case exit == 0:
		c.State = ControlNone
	default:
		switch exitKindOf(exit) {
		case kindLocal:
			c.State = ControlLocal
		case kindTransport:
			c.State = ControlFail
		default:
			c.State = ControlNone
		}
	}
	return c
}
