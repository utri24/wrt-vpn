package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	rtdebug "runtime/debug"
	"syscall"

	"github.com/utri24/wrt-vpn/internal/clock"
	"github.com/utri24/wrt-vpn/internal/dnsd"
)

const (
	defaultDNSConfig = "/etc/wrt-dns.json"
	dnsMemLimit      = 6 << 20
	dnsUsage         = "usage: wrt-priority dns <run|prepare|status|check-config|resolvers> [--config F] [--json]"
)

// dnsCmd dispatches "wrt-priority dns ...".
func dnsCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, dnsUsage)
		return exitUsage
	}
	switch args[0] {
	case "run", "prepare", "status", "check-config", "resolvers":
	default:
		fmt.Fprintln(os.Stderr, dnsUsage)
		return exitUsage
	}
	fs := flag.NewFlagSet("dns "+args[0], flag.ContinueOnError)
	cfgPath := fs.String("config", defaultDNSConfig, "config file")
	asJSON := fs.Bool("json", false, "status: print the status file only")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, dnsUsage)
		return exitUsage
	}
	cfg, err := dnsd.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wrt-priority dns:", err)
		return exitFailure
	}
	switch args[0] {
	case "check-config":
		fmt.Printf("ok: %d resolvers, rescue_allowed=%v\n", len(cfg.Resolvers), cfg.RescueAllowed)
		return 0
	case "resolvers":
		return dnsResolvers(cfg, os.Stdout)
	case "prepare":
		if err := dnsd.Prepare(cfg, dnsd.OSFiles{Cfg: cfg}); err != nil {
			fmt.Fprintln(os.Stderr, "wrt-priority dns prepare:", err)
			return exitFailure
		}
		return 0
	case "status":
		return dnsStatus(cfg, *asJSON, os.Stdout)
	case "run":
		return dnsRun(cfg)
	}
	fmt.Fprintln(os.Stderr, dnsUsage)
	return exitUsage
}

func dnsStatus(cfg dnsd.Config, asJSON bool, w io.Writer) int {
	st, serr := os.ReadFile(cfg.StatusFile)
	if asJSON {
		if serr != nil {
			fmt.Fprintln(os.Stderr, "wrt-priority dns status:", serr)
			return exitNoDaemon
		}
		w.Write(st)
		return 0
	}
	mode, merr := os.ReadFile(cfg.ModeFile)
	if merr != nil && serr != nil {
		fmt.Fprintln(os.Stderr, "wrt-priority dns status:", errors.Join(merr, serr))
		return exitNoDaemon
	}
	if merr == nil {
		fmt.Fprintf(w, "mode: %s", mode)
	}
	if serr == nil {
		fmt.Fprintf(w, "status: %s", st)
	}
	return 0
}

func dnsRun(cfg dnsd.Config) int {
	if os.Getenv("GOMEMLIMIT") == "" {
		rtdebug.SetMemoryLimit(dnsMemLimit)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	d := dnsd.New(cfg, dnsd.RealDeps(cfg, clock.Real(), version))
	if err := d.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "wrt-priority dns run:", err)
		return exitFailure
	}
	return 0
}

// dnsResolvers prints the effective resolvers, one per line, tab-separated:
// name mode port url proxy ("-" for direct). The init script iterates over
// this output so it can never disagree with the daemon's view of the config.
func dnsResolvers(cfg dnsd.Config, w io.Writer) int {
	for _, r := range cfg.Resolvers {
		proxy := "-"
		if r.Mode == "tunnel" {
			proxy = cfg.Proxy
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", r.Name, r.Mode, r.Port, r.URL, proxy)
	}
	return 0
}
