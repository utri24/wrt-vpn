package wgtun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// wantRule is one ip rule the tunnel keeps.
type wantRule struct {
	v6          bool
	pref        int
	unreachable bool
}

// wantRules lists the rules in the order they are installed: the fail-closed
// ones first, the lookup into the tunnel table last.
func (o *Observer) wantRules() []wantRule {
	p := o.cfg.Pref
	out := []wantRule{{pref: p + 1, unreachable: true}}
	if o.ipv6() {
		out = append(out, wantRule{v6: true, pref: p + 1, unreachable: true})
	}
	return append(out, wantRule{pref: p})
}

func ipArgs(v6 bool, args ...string) []string {
	if v6 {
		return append([]string{"-6"}, args...)
	}
	return args
}

func (o *Observer) action(w wantRule) []string {
	if w.unreachable {
		return []string{"unreachable"}
	}
	return []string{"lookup", strconv.Itoa(o.cfg.Table)}
}

// errForeignRule: the priority is taken. The rule is left alone and the path
// stays unavailable until the config names a free priority.
var errForeignRule = errors.New("wgtun: an ip rule of another service uses the configured priority")

// rulesAt counts the rules at w's priority that equal w and the other ones
// with our mark. A rule without our mark is not ours: errForeignRule.
func (o *Observer) rulesAt(ctx context.Context, w wantRule) (good, other int, err error) {
	out, err := o.output(ctx, "rule show", "ip", ipArgs(w.v6, "rule", "show")...)
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(out, "\n") {
		prio, rest, ok := strings.Cut(line, ":")
		if n, err := strconv.Atoi(strings.TrimSpace(prio)); !ok || err != nil || n != w.pref {
			continue
		}
		f := strings.Fields(rest)
		if i := slices.Index(f, "proto"); i >= 0 && i+1 < len(f) {
			f = slices.Delete(f, i, i+2)
		}
		if len(f) >= 4 && f[0] == "from" && f[1] == "all" && f[2] == "fwmark" && isOurMark(f[3]) &&
			slices.Equal(f[4:], o.action(w)) {
			good++
		} else if i := slices.Index(f, "fwmark"); i >= 0 && i+1 < len(f) && isOurMark(f[i+1]) {
			other++
		} else {
			return 0, 0, errForeignRule
		}
	}
	return good, other, nil
}

func isOurMark(s string) bool {
	mark, mask, ok := strings.Cut(s, "/")
	if !ok {
		return false
	}
	m, err1 := strconv.ParseUint(mark, 0, 32)
	k, err2 := strconv.ParseUint(mask, 0, 32)
	return err1 == nil && err2 == nil && uint32(m) == Mark && uint32(k) == Mark
}

func (o *Observer) rulesOK(ctx context.Context) (bool, error) {
	for _, w := range o.wantRules() {
		good, other, err := o.rulesAt(ctx, w)
		if errors.Is(err, errForeignRule) {
			return false, nil
		}
		if err != nil || good == 0 || other != 0 {
			return false, err
		}
	}
	return true, nil
}

// maxRuleSteps bounds the repair of one priority.
const maxRuleSteps = 16

// ensureRule makes w the only rule at its priority. A missing rule is added
// before anything is deleted, so that a fail-closed priority is never emptied
// for longer than it takes to replace a stale copy.
func (t *Tunnel) ensureRule(ctx context.Context, w wantRule) error {
	pref := strconv.Itoa(w.pref)
	for range maxRuleSteps {
		good, other, err := t.rulesAt(ctx, w)
		if err != nil {
			return err
		}
		var args []string
		switch {
		case good == 0:
			mark := fmt.Sprintf("0x%x/0x%x", Mark, Mark)
			args = append([]string{"rule", "add", "pref", pref, "fwmark", mark}, t.action(w)...)
		case other != 0:
			// Deletes the oldest rule at this priority. Should that be the
			// good copy, the next step adds it again.
			args = []string{"rule", "del", "pref", pref}
		default:
			return nil
		}
		if _, err := t.output(ctx, "rule "+args[1], "ip", ipArgs(w.v6, args...)...); err != nil {
			return err
		}
	}
	return fmt.Errorf("wgtun: rules at pref %d do not converge", w.pref)
}
