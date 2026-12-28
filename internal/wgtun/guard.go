package wgtun

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// guardTable is the nft table that holds the guard.
const guardTable = "wrt_wg"

// guardRules is the whole guard table, as installed and as expected back from
// `nft list table`. The output rule drops marked packets, IPv4 and IPv6, that
// would leave by any other interface, whether or not the tunnel interface
// exists. The input rule refuses new connections arriving from the tunnel.
func guardRules(iface string) string {
	return fmt.Sprintf(`table inet %s {
	chain output {
		type filter hook output priority filter; policy accept;
		meta mark & 0x%08x == 0x%08x oifname != %q drop
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname %q ct state new drop
	}
}
`, guardTable, Mark, Mark, iface, iface)
}

// installGuard replaces the table in one nft transaction, so there is no
// moment without it. The ruleset is passed as one argument, which nft parses
// and commits like a file: it holds nothing secret, and there is no temporary
// file that could fail to be written or be left behind.
func (t *Tunnel) installGuard(ctx context.Context) error {
	script := fmt.Sprintf("table inet %s\ndelete table inet %s\n%s", guardTable, guardTable, guardRules(t.cfg.Interface))
	_, err := t.output(ctx, "nft install", "nft", script)
	return err
}

// guardTokens reduces a table listing to tokens that do not depend on how nft
// formats numbers, operators and the filter priority.
func guardTokens(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, tok := range strings.Fields(strings.ReplaceAll(line, ";", " ")) {
			if n, err := strconv.ParseUint(tok, 0, 64); err == nil {
				tok = strconv.FormatUint(n, 10)
			}
			if tok == "and" {
				tok = "&"
			}
			if tok == "0" && len(out) > 0 && out[len(out)-1] == "priority" {
				tok = "filter"
			}
			out = append(out, tok)
		}
	}
	return out
}

// guardOK verifies the rules themselves, not only that the table exists.
func (o *Observer) guardOK(ctx context.Context) (bool, error) {
	// Listing the tables first tells an absent table apart from a failure.
	out, err := o.output(ctx, "nft list tables", "nft", "list", "tables")
	if err != nil {
		return false, err
	}
	if !slices.Contains(strings.Split(out, "\n"), "table inet "+guardTable) {
		return false, nil
	}
	out, err = o.output(ctx, "nft list table", "nft", "list", "table", "inet", guardTable)
	if err != nil {
		return false, err
	}
	return slices.Equal(guardTokens(out), guardTokens(guardRules(o.cfg.Interface))), nil
}
