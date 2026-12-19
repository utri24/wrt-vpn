package probe

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// WriteOutPrefix marks the per-URL lines of curl's -w output.
const WriteOutPrefix = "WRTPROBE"

// writeOut ends with %{http_connect}: the proxy's CONNECT response code.
// Xray's HTTP inbound answers 200 before it dials anything upstream, so 200
// proves the local Xray accepted and processed the request while the path
// behind it stayed silent (000: no CONNECT answer).
const writeOut = "\n" + WriteOutPrefix + " %{http_code} %{size_download} %{num_connects} %{http_connect}\n"

// CurlOptions describes one probe invocation.
type CurlOptions struct {
	ProxyAddr      string // host:port of the local HTTP proxy inbound
	User, Password string
	URL            string // main target, fetched with Range
	Range          Range
	MaxFilesize    int64 // 0 = unset
	ConnectTimeout time.Duration
	MaxTime        time.Duration
	// TraceConnectTimeout and TraceMaxTime bound the trace transfer (after
	// --next); zero means the Range transfer's ConnectTimeout and MaxTime.
	TraceConnectTimeout, TraceMaxTime time.Duration
	// TraceHost overrides the host for https://<host>/cdn-cgi/trace
	// (default: host of URL).
	TraceHost string
}

// CurlArgs returns the argument list (without the "curl" binary name) for one
// invocation doing two transfers through the proxy: the Range fetch of URL
// (body discarded), then https://<host>/cdn-cgi/trace (body on stdout). Each
// transfer prints a "WRTPROBE <http_code> <size_download> <num_connects>
// <http_connect>" line.
func CurlArgs(o CurlOptions) ([]string, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad probe url %q", o.URL)
	}
	if o.ProxyAddr == "" {
		return nil, errors.New("empty proxy address")
	}
	th := o.TraceHost
	if th == "" {
		th = u.Host
	}
	proxy := proxyURL(o.ProxyAddr, o.User, o.Password)
	// Each transfer carries its own limits: curl applies -m and
	// --connect-timeout per transfer, so one shared pair would double a
	// silent attempt.
	limits := func(connect, maxTime time.Duration) []string {
		c := []string{"-sS", "-x", proxy}
		if connect > 0 {
			c = append(c, "--connect-timeout", secs(connect))
		}
		if maxTime > 0 {
			c = append(c, "-m", secs(maxTime))
		}
		if o.MaxFilesize > 0 {
			c = append(c, "--max-filesize", strconv.FormatInt(o.MaxFilesize, 10))
		}
		return c
	}
	tc, tm := o.TraceConnectTimeout, o.TraceMaxTime
	if tc <= 0 {
		tc = o.ConnectTimeout
	}
	if tm <= 0 {
		tm = o.MaxTime
	}
	a := limits(o.ConnectTimeout, o.MaxTime)
	a = append(a, "-r", o.Range.String(), "-o", "/dev/null", "-w", writeOut, o.URL)
	a = append(a, "--next")
	a = append(a, limits(tc, tm)...)
	a = append(a, "-w", writeOut, "https://"+th+"/cdn-cgi/trace")
	return a, nil
}

// proxyURL builds the -x value: authenticated (v2 probe-in) when user is set,
// plain per-port (v1) otherwise.
func proxyURL(addr, user, pw string) string {
	if user == "" {
		return "http://" + addr
	}
	return "http://" + url.UserPassword(user, pw).String() + "@" + addr
}

func secs(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64)
}

// Transfer is one per-URL write-out line.
type Transfer struct {
	HTTPCode    int
	SizeDL      int64
	NumConnects int
}

// Trace is the parsed Cloudflare cdn-cgi/trace body.
type Trace struct {
	IP, Loc string
	Warp    string // "on", "off", "plus" or ""
}

// CurlResult is the parsed stdout of a CurlArgs invocation.
type CurlResult struct {
	Transfers []Transfer // in URL order
	// ProxyConnect holds each transfer's proxy CONNECT response code
	// (http_connect), parallel to Transfers; 0 when absent or not printed.
	ProxyConnect []int
	Trace        Trace
}

// ParseCurlOutput parses the combined stdout (trace body plus WRTPROBE lines).
func ParseCurlOutput(out string) (CurlResult, error) {
	var res CurlResult
	var body strings.Builder
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, WriteOutPrefix+" ") {
			f := strings.Fields(line)[1:]
			t, err := parseTransfer(f)
			if err != nil {
				return res, err
			}
			pc := 0
			if len(f) == 4 {
				pc, _ = strconv.Atoi(f[3]) // validated by parseTransfer
			}
			res.Transfers = append(res.Transfers, t)
			res.ProxyConnect = append(res.ProxyConnect, pc)
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	res.Trace = ParseTrace(body.String())
	return res, nil
}

func parseTransfer(f []string) (Transfer, error) {
	var t Transfer
	if len(f) != 3 && len(f) != 4 { // the 4th field (http_connect) is optional
		return t, fmt.Errorf("bad write-out line: %d fields", len(f))
	}
	var err error
	if t.HTTPCode, err = strconv.Atoi(f[0]); err != nil {
		return t, fmt.Errorf("bad http_code %q", f[0])
	}
	if t.SizeDL, err = strconv.ParseInt(f[1], 10, 64); err != nil {
		return t, fmt.Errorf("bad size_download %q", f[1])
	}
	if t.NumConnects, err = strconv.Atoi(f[2]); err != nil {
		return t, fmt.Errorf("bad num_connects %q", f[2])
	}
	if len(f) == 4 {
		if _, err = strconv.Atoi(f[3]); err != nil {
			return t, fmt.Errorf("bad http_connect %q", f[3])
		}
	}
	return t, nil
}

// ParseTrace parses key=value lines of a Cloudflare trace body.
func ParseTrace(body string) Trace {
	var t Trace
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			t.IP = v
		case "loc":
			t.Loc = v
		case "warp":
			t.Warp = v
		}
	}
	return t
}

// Inbound reports that the local proxy answered: some transfer's proxy CONNECT
// got 200 or some transfer got an HTTP response.
func (r CurlResult) Inbound() bool {
	for _, c := range r.ProxyConnect {
		if c == 200 {
			return true
		}
	}
	for _, t := range r.Transfers {
		if t.HTTPCode != 0 {
			return true
		}
	}
	return false
}
