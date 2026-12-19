//go:build dev

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/probe"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// Development-only helpers; built with -tags dev (make build-dev).
const (
	defaultXrayAPI  = "127.0.0.1:19090"
	defaultTSSocket = "/var/run/tailscale/tailscaled.sock"
)

func debugUsage() int {
	fmt.Fprintln(os.Stderr, `usage: wrt-priority debug <cmd>
  xray-bi <balancer>
  xray-testroute <inboundTag> <user>
  xray-dump <method> [args...]   (raw response protobuf as hex on stdout; errors as 'error code=N msg=...')
  ts-status <peerIP>
  ts-ping <ip>
  dns <port> [whoami]
  probe-raw <path> <n> [nocontrol]   (raw curl exit/stdout/stderr of n TCP probes)
env: WRT_XRAY_API (default `+defaultXrayAPI+`), WRT_TS_SOCKET (default `+defaultTSSocket+`)`)
	return 2
}

func debug(args []string) int {
	if len(args) == 0 {
		return debugUsage()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	need := func(n int) bool { return len(args)-1 >= n }
	var err error
	switch args[0] {
	case "xray-bi":
		if !need(1) {
			return debugUsage()
		}
		var bi xrayapi.BalancerInfo
		bi, err = xrayapi.New(env("WRT_XRAY_API", defaultXrayAPI), 10*time.Second).GetBalancerInfo(ctx, args[1])
		if err == nil {
			fmt.Printf("override: %q\nprinciple: %s\n", bi.Override, strings.Join(bi.Principle, ", "))
		}
	case "xray-testroute":
		if !need(2) {
			return debugUsage()
		}
		var tag string
		tag, err = xrayapi.New(env("WRT_XRAY_API", defaultXrayAPI), 10*time.Second).
			TestRoute(ctx, xrayapi.RoutingContext{InboundTag: args[1], User: args[2]})
		if err == nil {
			fmt.Printf("outbound: %q\n", tag)
		}
	case "xray-dump":
		if !need(1) {
			return debugUsage()
		}
		var path string
		var req, raw []byte
		path, req, err = xrayapi.RawRequest(args[1], args[2:])
		if err != nil {
			break
		}
		raw, err = xrayapi.New(env("WRT_XRAY_API", defaultXrayAPI), 10*time.Second).Raw(ctx, path, req)
		var ge *xrayapi.GRPCError
		if errors.As(err, &ge) {
			fmt.Printf("error code=%d msg=%s\n", ge.Code, ge.Message)
			err = nil
		} else if err == nil {
			fmt.Printf("%x\n", raw)
		}
	case "ts-status":
		if !need(1) {
			return debugUsage()
		}
		err = tsStatus(ctx, args[1])
	case "ts-ping":
		if !need(1) {
			return debugUsage()
		}
		var r *tsapi.PingResult
		r, err = tsapi.New(env("WRT_TS_SOCKET", defaultTSSocket), 10*time.Second).Ping(ctx, args[1], "disco")
		if err == nil {
			fmt.Printf("err=%q latency=%s endpoint=%q derp=%q direct=%v\n", r.Err, r.Latency(), r.Endpoint, r.DERPRegionCode, r.Direct())
		}
	case "probe-raw":
		if !need(2) {
			return debugUsage()
		}
		return probeRaw(args[1], args[2], len(args) > 3 && args[3] == "nocontrol")
	case "dns":
		if !need(1) {
			return debugUsage()
		}
		err = dnsProbe(args[1], len(args) > 2 && args[2] == "whoami")
	default:
		return debugUsage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// tsStatus prints only safe fields (no keys, no full JSON).
func tsStatus(ctx context.Context, ip string) error {
	c := tsapi.New(env("WRT_TS_SOCKET", defaultTSSocket), 10*time.Second)
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("backend=%s health=%d", st.BackendState, len(st.Health))
	if st.Self != nil {
		fmt.Printf(" self_online=%v", st.Self.Online)
	}
	fmt.Println()
	p, ok := st.Peer(ip)
	if !ok {
		return fmt.Errorf("peer %s not found", ip)
	}
	fmt.Printf("peer=%s online=%v in_netmap=%v cur_addr=%q relay=%q handshake=%s rx=%d tx=%d\n",
		p.HostName, p.Online, p.InNetworkMap, p.CurAddr, p.Relay, p.LastHandshake.Format(time.RFC3339), p.RxBytes, p.TxBytes)
	return nil
}

func dnsProbe(portStr string, whoami bool) error {
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("bad port %q", portStr)
	}
	id := uint16(rand.Intn(65536))
	q := probe.BuildDNSQuery(id, "example.com")
	if whoami {
		q = probe.BuildChaosTXTQuery(id, "whoami.cloudflare")
	}
	conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", portStr))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	t0 := time.Now()
	if _, err := conn.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	rtt := time.Since(t0)
	if whoami {
		ip, err := probe.ParseWhoami(buf[:n], id)
		if err != nil {
			return err
		}
		fmt.Printf("egress=%s rtt=%s\n", ip, rtt)
		return nil
	}
	cnt, err := probe.CountARecords(buf[:n], id)
	if err != nil {
		return err
	}
	fmt.Printf("answers=%d rtt=%s\n", cnt, rtt)
	return nil
}

// cpuProfileFlag adds `run --cpuprofile <file>` (dev builds only); the
// returned func starts the profile and its result stops it.
func cpuProfileFlag(fs *flag.FlagSet) func() func() {
	path := fs.String("cpuprofile", "", "write a CPU profile to this file (dev build)")
	return func() func() {
		if *path == "" {
			return func() {}
		}
		f, err := os.Create(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cpuprofile:", err)
			return func() {}
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			return func() {}
		}
		return func() { pprof.StopCPUProfile(); f.Close() }
	}
}

// probeRaw runs n probes the way Prober.TCP does (target and control curl
// concurrently, same proxy) but prints the raw curl evidence: exit code,
// stdout byte count and write-out lines, stderr tail and timing.
func probeRaw(path, nStr string, noControl bool) int {
	n, err := strconv.Atoi(nStr)
	if err != nil || n < 1 {
		return debugUsage()
	}
	targets := []probe.Target{
		{URL: "https://meduza.io/", MaxEnd: 400000},
		{URL: "https://novayagazeta.eu/main_snippet_europe_v4.png", MaxEnd: 276000},
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	proxy := env("WRT_PROBE_PROXY", "127.0.0.1:19150")
	ctlURL := env("WRT_PROBE_CONTROL", "https://www.gstatic.com/generate_204")
	run := func(args []string, d time.Duration) (code int, out, errb []byte, dur time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		cmd := exec.CommandContext(ctx, "curl", args...)
		var ob, eb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &ob, &eb
		t0 := time.Now()
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case ctx.Err() != nil:
			code = -1
		case errors.As(err, &ee):
			code = ee.ExitCode()
		case err != nil:
			code = -2
		}
		return code, ob.Bytes(), eb.Bytes(), time.Since(t0)
	}
	bad := 0
	for i := 0; i < n; i++ {
		tg := targets[rng.Intn(len(targets))]
		rg := probe.NewRange(rng, tg.MaxEnd)
		args, _ := probe.CurlArgs(probe.CurlOptions{ProxyAddr: proxy, User: "probe-" + path, Password: "probe",
			URL: tg.URL, Range: rg, MaxFilesize: probe.DefaultMaxFilesize,
			ConnectTimeout: probe.DefaultConnectTimeout, MaxTime: 11750 * time.Millisecond})
		var wg sync.WaitGroup
		var cc int
		var cout []byte
		if !noControl {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cc, cout, _, _ = run([]string{"-sS", "-x", "http://probe-" + path + ":probe@" + proxy, "--connect-timeout", "5", "-m", "11.75",
					"-o", "/dev/null", "-w", "\nWRTPROBE %{http_code} %{size_download} %{num_connects}\n", ctlURL}, 12*time.Second)
			}()
		}
		code, out, errb, dur := run(args, 12*time.Second)
		wg.Wait()
		res, _ := probe.ParseCurlOutput(string(out))
		_, reason := probe.Classify(probe.TargetOutcome{Exit: code, Killed: code == -1, Transfers: res.Transfers, Trace: res.Trace, WantSize: int64(rg.Size())},
			probe.ControlOutcome{}, netip.Addr{})
		tail := strings.TrimSpace(string(errb))
		if len(tail) > 200 {
			tail = tail[len(tail)-200:]
		}
		flag := ""
		if reason != "ok" {
			flag = "  <== " + reason
			bad++
		}
		fmt.Printf("%3d %-28.28s rg=%s exit=%d stdout=%dB lines=%v dur=%s ctl_exit=%d ctl=%q stderr=%q%s\n",
			i, tg.URL[8:], rg, code, len(out), res.Transfers, dur.Round(time.Millisecond), cc, strings.TrimSpace(string(cout)), tail, flag)
		if reason == "no-transfer-output" {
			fmt.Printf("    RAW stdout=%q\n", out)
		}
	}
	fmt.Printf("bad=%d/%d\n", bad, n)
	return 0
}
