// Package dnsrecon turns dnsmasq SIGUSR1 log evidence into a verdict on what
// dnsmasq actually loaded, and decides bounded corrective actions. It does no
// I/O: callers pass log lines and explicit times.
package dnsrecon

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ServerStats are the per-upstream counters of one dump.
type ServerStats struct {
	Sent, Retried, Failed, NXDomain uint64
}

// Dump is one complete SIGUSR1 dump. Servers is keyed by "addr#port".
type Dump struct {
	Epoch   int64
	Servers map[string]ServerStats
}

var (
	// ErrNoFreshDump means no `time` line with epoch >= notBefore exists.
	ErrNoFreshDump = errors.New("dnsrecon: no fresh dump")
	// ErrIncomplete means the newest fresh dump is truncated or malformed.
	ErrIncomplete = errors.New("dnsrecon: incomplete dump")
)

// The structural lines of a dump match in full (anchored at both ends), so a
// line cut anywhere before its last number is incomplete, not accepted by its
// prefix. A line cut inside its last number still matches and cannot be told
// from a complete one; that cannot change the server set.
var (
	timeRe  = regexp.MustCompile(`^time (\d+)$`)
	cacheRe = regexp.MustCompile(`^cache size \d+, \d+/\d+ cache insertions re-used unexpired cache entries\.$`)
	// the newer and the older form of dnsmasq's TCP-children line
	tcpRe = regexp.MustCompile(`^child processes for TCP requests: (?:in use \d+, highest since last SIGUSR1 \d+, max allowed \d+|\d+, max\. \d+)\.?$`)
)

var serverRe = regexp.MustCompile(`^server (\S+): queries sent (\d+), retried (\d+), failed (\d+), nxdomain replies (\d+)(?:, avg\. latency \d+ms)?$`)

// dnsmasqMsg returns the message of a `dnsmasq[pid]:` log line. Lines of
// other programs (including dnsmasq-dhcp) report ok=false.
func dnsmasqMsg(line string) (string, bool) {
	i := strings.Index(line, " dnsmasq[")
	if i < 0 {
		return "", false
	}
	rest := line[i+len(" dnsmasq["):]
	j := strings.Index(rest, "]:")
	if j < 0 {
		return "", false
	}
	for _, c := range rest[:j] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return strings.TrimSpace(rest[j+2:]), true
}

// validAddr: an IP literal, optionally followed by #port (1..65535).
func validAddr(tok string) bool {
	host, port, hasPort := strings.Cut(tok, "#")
	if _, err := netip.ParseAddr(host); err != nil {
		return false
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

func parseServer(msg string) (string, ServerStats, bool) {
	m := serverRe.FindStringSubmatch(msg)
	if m == nil || !validAddr(m[1]) {
		return "", ServerStats{}, false
	}
	var v [4]uint64
	for k := 0; k < 4; k++ {
		n, err := strconv.ParseUint(m[2+k], 10, 64)
		if err != nil {
			return "", ServerStats{}, false
		}
		v[k] = n
	}
	addr := m[1]
	if !strings.Contains(addr, "#") {
		addr += "#53" // no port shown: the default port
	}
	return addr, ServerStats{Sent: v[0], Retried: v[1], Failed: v[2], NXDomain: v[3]}, true
}

// ParseFreshDump extracts the newest dump from post that this request
// caused. A candidate `time` line qualifies only if its epoch is >= notBefore
// and its raw log line does not occur in pre (the log read before SIGUSR1 was
// sent), so a historical dump never passes even if the clock stepped back. If
// the chosen raw time line occurs more than once in post the match is
// ambiguous and reported as ErrIncomplete. The dump is complete only when the
// TCP-children marker follows the time line and every server line after the
// marker parses (duplicate addresses are treated as malformed).
func ParseFreshDump(pre, post []string, notBefore int64) (Dump, error) {
	seen := make(map[string]struct{}, len(pre))
	for _, l := range pre {
		seen[l] = struct{}{}
	}
	var msgs []string
	var raws []string
	for _, l := range post {
		if m, ok := dnsmasqMsg(l); ok {
			msgs = append(msgs, m)
			raws = append(raws, l)
		}
	}
	// The chosen dump starts at the newest fresh time line that matches in full.
	// A time-word message that does not match is no candidate; before the chosen
	// line it is history and ignored.
	timeIdx := -1
	var epoch int64
	for i, m := range msgs {
		tm := timeRe.FindStringSubmatch(m)
		if tm == nil {
			continue
		}
		e, err := strconv.ParseInt(tm[1], 10, 64)
		if err != nil || e < notBefore {
			continue
		}
		if _, old := seen[raws[i]]; old {
			continue
		}
		timeIdx, epoch = i, e
	}
	if timeIdx < 0 {
		return Dump{}, ErrNoFreshDump
	}
	dups := 0
	for _, l := range post {
		if l == raws[timeIdx] {
			dups++
		}
	}
	if dups > 1 {
		return Dump{}, ErrIncomplete
	}
	// From there to the next valid time line every message whose first word is
	// time, cache, child or server is a dump line and matches its format in
	// full; every other message is unrelated and ignored.
	d := Dump{Epoch: epoch, Servers: map[string]ServerStats{}}
	cache, marker := false, false
	for _, m := range msgs[timeIdx+1:] {
		word := m
		if i := strings.IndexFunc(m, unicode.IsSpace); i >= 0 {
			word = m[:i]
		}
		switch word {
		case "time":
			if timeRe.MatchString(m) {
				return finish(d, cache, marker) // the next dump starts
			}
			return Dump{}, ErrIncomplete // perhaps a newer dump's damaged header
		case "cache":
			if !cacheRe.MatchString(m) {
				return Dump{}, ErrIncomplete
			}
			cache = true
		case "child":
			if !tcpRe.MatchString(m) {
				return Dump{}, ErrIncomplete
			}
			marker = true
		case "server":
			if !marker { // server lines come after the TCP line
				return Dump{}, ErrIncomplete
			}
			addr, st, ok := parseServer(m)
			if !ok {
				return Dump{}, ErrIncomplete
			}
			if _, dup := d.Servers[addr]; dup {
				return Dump{}, ErrIncomplete
			}
			d.Servers[addr] = st
		}
	}
	return finish(d, cache, marker)
}

// finish: the cache and TCP-children lines are required.
func finish(d Dump, cache, marker bool) (Dump, error) {
	if !cache || !marker {
		return Dump{}, ErrIncomplete
	}
	return d, nil
}
