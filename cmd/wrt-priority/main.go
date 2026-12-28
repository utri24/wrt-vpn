// Command wrt-priority is the v2 priority controller (ADR: wrt-priority-go-controller).
//
//	run [--config F] [--shadow]            the daemon
//	status [--json] | events --since I:N | once | probe <tag> | selfcheck |
//	endpoint-changed | wg-reopen           clients of the control socket
//	dns run|prepare|status|check-config    fleet DNS policy daemon (ADR: fleet-dns)
//	version
package main

import (
	"fmt"
	"os"
)

// version is injected with -ldflags "-X main.version=...".
var version = "dev"

// Fixed paths and tags.
const (
	defaultConfig    = "/etc/wrt-priority.json"
	shadowStateDir   = "/tmp/wrt-priority-shadow"
	shadowSocket     = "/var/run/wrt-priority-shadow.sock"
	shadowSyslogTag  = "wrt-priority-shadow"
	defaultMemLimit  = 12 << 20
	exitNoDaemon     = 3
	exitUsage        = 2
	exitFailure      = 1
	usageText        = "usage: wrt-priority <run|status|events|once|probe|selfcheck|endpoint-changed|wg-reopen|dns|version> [flags]"
	endpointChangedM = "wrt-priority: endpoint-changed: daemon not running, nothing to notify"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return usage()
	}
	rest := args[1:]
	switch args[0] {
	case "version":
		fmt.Println(version)
		return 0
	case "run":
		return runDaemon(rest)
	case "status", "events", "once", "probe", "selfcheck", "endpoint-changed", "wg-reopen":
		return runClient(args[0], rest)
	case "dns":
		return dnsCmd(rest)
	case "debug":
		return debug(rest)
	}
	return usage()
}

func usage() int {
	fmt.Fprintln(os.Stderr, usageText)
	return exitUsage
}
