package egress

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/utri24/wrt-vpn/internal/probe"
)

// Kernel routing defaults for ts-exit.
const (
	DefaultMark  uint32 = 0x4000000
	DefaultMask  uint32 = 0x4000000
	DefaultTable        = "52"
	TailscaleDev        = "tailscale0"
)

// Kind is the kernel route verdict class.
type Kind uint8

const (
	// Unknown: the check could not run or its output was unusable.
	Unknown Kind = iota
	// OK: fwmark rule and table 52 default route via tailscale0 both exist.
	OK
	// Missing: the output was understood and the rule or route is absent.
	Missing
)

func (k Kind) String() string {
	switch k {
	case OK:
		return "ok"
	case Missing:
		return "missing"
	}
	return "unknown"
}

// RouteVerdict is the typed result of the ts-exit kernel route check.
type RouteVerdict struct {
	Kind   Kind
	Reason string // Missing: what is absent; Unknown: why
	Err    error  // Unknown: underlying error, if any
}

// RouteChecker validates the kernel's ts-exit marking independently of
// Xray's routing decision (release gate 2).
type RouteChecker struct {
	Run   probe.Runner
	Mark  uint32 // default DefaultMark
	Mask  uint32 // default DefaultMask
	Table string // default "52"
	IP    string // ip binary, default "ip"
}

// Check runs `ip rule show` and `ip route show table 52`.
func (c RouteChecker) Check(ctx context.Context) RouteVerdict {
	mark, mask, table, ip := c.Mark, c.Mask, c.Table, c.IP
	if mark == 0 && mask == 0 {
		mark, mask = DefaultMark, DefaultMask
	}
	if table == "" {
		table = DefaultTable
	}
	if ip == "" {
		ip = "ip"
	}
	rules, v := c.run(ctx, ip, "rule", "show")
	if v != nil {
		return *v
	}
	routes, v := c.run(ctx, ip, "route", "show", "table", table)
	if v != nil {
		return *v
	}
	diag := Verdict(rules, routes, mark, mask, table)
	// Authoritative: ask the kernel where a locally originated, marked flow goes.
	got, code, v := c.routeGet(ctx, ip, mark)
	if v != nil {
		return *v
	}
	if code != 0 {
		// A fail-closed rule (`unreachable` after the marked lookup) makes the
		// lookup itself fail when the rule or the table's default is gone.
		if unreachableText(got) {
			reason := "marked traffic unreachable (fail-closed): " + strings.TrimSpace(got)
			if diag.Kind != OK && diag.Reason != "" {
				reason += "; " + diag.Reason
			}
			return RouteVerdict{Kind: Missing, Reason: reason}
		}
		return RouteVerdict{Kind: Unknown, Reason: fmt.Sprintf("ip route get: exit %d", code)}
	}
	if ok, why := routeGetOK(got, table); !ok {
		reason := "ip route get " + ProbeDest + " mark: " + why
		if diag.Kind != OK && diag.Reason != "" {
			reason += "; " + diag.Reason
		}
		return RouteVerdict{Kind: Missing, Reason: reason}
	}
	if !hasTSDefault(routes) {
		return RouteVerdict{Kind: Missing, Reason: "table " + table + " has no default route via " + TailscaleDev}
	}
	return RouteVerdict{Kind: OK}
}

// ProbeDest is the public address used for the kernel route lookup.
const ProbeDest = "1.1.1.1"

// routeGetOK checks `ip route get` output: dev tailscale0 and the table.
func routeGetOK(out, table string) (bool, string) {
	f := strings.Fields(out)
	if len(f) == 0 {
		return false, "empty output"
	}
	dev, tab := "", ""
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "dev":
			dev = f[i+1]
		case "table":
			tab = f[i+1]
		}
	}
	if dev != TailscaleDev {
		return false, "resolves to dev " + dev + ", not " + TailscaleDev
	}
	if tab != table {
		return false, "resolves via table " + tab + ", not " + table
	}
	return true, ""
}

// routeGet runs the marked `ip route get`. A non-zero exit is returned to the
// caller together with stdout+stderr text; only exec errors and timeouts are
// Unknown verdicts here.
func (c RouteChecker) routeGet(ctx context.Context, ip string, mark uint32) (string, int, *RouteVerdict) {
	args := []string{"route", "get", ProbeDest, "mark", fmt.Sprintf("0x%x", mark)}
	name := "ip " + strings.Join(args, " ")
	var out, errb []byte
	var code int
	var err error
	if sr, ok := c.Run.(probe.StderrRunner); ok {
		out, errb, code, err = sr.ExecStderr(ctx, ip, args...)
	} else {
		out, code, err = c.Run.Exec(ctx, ip, args...)
	}
	if err != nil {
		return "", 0, &RouteVerdict{Kind: Unknown, Reason: name + ": " + err.Error(), Err: err}
	}
	return string(out) + string(errb), code, nil
}

// unreachableText recognises the kernel's refusal of a marked lookup.
func unreachableText(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "unreachable") || strings.Contains(l, "prohibit") || strings.Contains(l, "blackhole")
}

func (c RouteChecker) run(ctx context.Context, ip string, args ...string) (string, *RouteVerdict) {
	out, code, err := c.Run.Exec(ctx, ip, args...)
	name := "ip " + strings.Join(args, " ")
	if err != nil {
		return "", &RouteVerdict{Kind: Unknown, Reason: name + ": " + err.Error(), Err: err}
	}
	if code != 0 {
		return "", &RouteVerdict{Kind: Unknown, Reason: fmt.Sprintf("%s: exit %d", name, code)}
	}
	return string(out), nil
}

// Verdict is the pure parser behind Check.
func Verdict(ruleOut, routeOut string, mark, mask uint32, table string) RouteVerdict {
	found, parsed, why := hasMarkRule(ruleOut, mark, mask, table)
	if !parsed {
		return RouteVerdict{Kind: Unknown, Reason: "ip rule output not recognised"}
	}
	if !found {
		reason := fmt.Sprintf("no rule fwmark 0x%x/0x%x lookup %s", mark, mask, table)
		if why != "" {
			reason += " (" + why + ")"
		}
		return RouteVerdict{Kind: Missing, Reason: reason}
	}
	if !hasTSDefault(routeOut) {
		return RouteVerdict{Kind: Missing, Reason: "table " + table + " has no default route via " + TailscaleDev}
	}
	return RouteVerdict{Kind: OK}
}

type ipRule struct {
	prio         int
	neg          bool
	haveMark     bool
	mark         uint32
	mask         uint32
	lookup       string
	restrictedBy string // a selector that excludes locally originated traffic
}

func parseRules(out string) (rules []ipRule, parsed bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		prio, err := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		if err != nil {
			continue
		}
		parsed = true
		r := ipRule{prio: prio}
		for i := 1; i < len(f); i++ {
			switch f[i] {
			case "not":
				r.neg = true
			case "fwmark":
				if i+1 < len(f) {
					r.mark, r.mask, r.haveMark = parseMark(f[i+1])
					i++
				}
			case "lookup", "table":
				if i+1 < len(f) {
					r.lookup = f[i+1]
					i++
				}
			case "from", "to":
				if i+1 < len(f) {
					if f[i+1] != "all" && r.restrictedBy == "" {
						r.restrictedBy = f[i] + " " + f[i+1]
					}
					i++
				}
			case "iif", "oif", "uidrange", "ipproto", "sport", "dport":
				if i+1 < len(f) {
					if r.restrictedBy == "" {
						r.restrictedBy = f[i] + " " + f[i+1]
					}
					i++
				}
			}
		}
		rules = append(rules, r)
	}
	return rules, parsed
}

// shadows reports whether an earlier unconditional rule would catch a packet
// carrying mark before the ts-exit rule is consulted.
func (r ipRule) shadows(mark uint32) bool {
	if r.neg || r.restrictedBy != "" || r.lookup == "" || r.lookup == "local" {
		return false
	}
	return !r.haveMark || mark&r.mask == r.mark
}

// hasMarkRule scans `ip rule show`. parsed is false when no line looks like a
// rule at all (garbled or empty output: a real system always has the local
// table rule). A rule restricted to a selector that excludes locally
// originated traffic (iif, from, uidrange, ...) does not count, and neither
// does one placed after an earlier rule that already catches the mark.
func hasMarkRule(out string, mark, mask uint32, table string) (found, parsed bool, why string) {
	rules, parsed := parseRules(out)
	for _, r := range rules {
		if r.neg || !r.haveMark || r.mark != mark || r.mask != mask || r.lookup != table {
			continue
		}
		if r.restrictedBy != "" {
			why = "rule " + strconv.Itoa(r.prio) + " restricted by " + r.restrictedBy + ", cannot match local traffic"
			continue
		}
		shadowed := ""
		for _, e := range rules {
			if e.prio < r.prio && e.shadows(mark) && e.lookup != table {
				shadowed = strconv.Itoa(e.prio)
				break
			}
		}
		if shadowed != "" {
			why = "rule " + strconv.Itoa(r.prio) + " is shadowed by earlier rule " + shadowed
			continue
		}
		found = true
	}
	return found, parsed, why
}

// parseMark parses "0x4000000/0x4000000" or "0x4000000" (mask 0xffffffff).
func parseMark(s string) (mark, mask uint32, ok bool) {
	ms, ks, hasMask := strings.Cut(s, "/")
	m, err := strconv.ParseUint(ms, 0, 32)
	if err != nil {
		return 0, 0, false
	}
	k := uint64(0xffffffff)
	if hasMask {
		if k, err = strconv.ParseUint(ks, 0, 32); err != nil {
			return 0, 0, false
		}
	}
	return uint32(m), uint32(k), true
}

func hasTSDefault(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		dev := ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" {
				dev = f[i+1]
			}
		}
		if dev == TailscaleDev {
			return true
		}
	}
	return false
}
