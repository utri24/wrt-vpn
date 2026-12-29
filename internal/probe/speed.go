package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

// The throughput download (docs/plans/speed-check.md).

const (
	// SpeedSkip is the head of a download that the rate does not count; a
	// download shorter than that is void.
	SpeedSkip = 256 << 10
	// SpeedLimit is the time limit of one download; reaching it is a result.
	SpeedLimit = 10 * time.Second
)

// SpeedSpec describes one download through the probe inbound.
type SpeedSpec struct {
	ProxyAddr, User, Password string
	URL                       string
	Bytes                     int64 // requested range and hard limit
}

// SpeedResult is the outcome of one download. Err is "" for a valid result and
// never holds the URL or an address.
type SpeedResult struct {
	Bytes int64 // body bytes received, at most SpeedSpec.Bytes
	Mbit  float64
	Err   string
}

// StreamRunner is a Runner that writes stdout to out as it arrives.
type StreamRunner interface {
	Stream(ctx context.Context, out io.Writer, name string, args ...string) (exitCode int, err error)
}

var errSpeedLimit = errors.New("byte limit reached")

// speedMeter counts the body, stops it at limit and times what follows the
// first SpeedSkip bytes.
type speedMeter struct {
	limit, total, head int64
	now                func() time.Time
	stop               context.CancelFunc
	from, to           time.Time
}

func (m *speedMeter) Write(b []byte) (int, error) {
	take := min(int64(len(b)), m.limit-m.total)
	m.total += take
	if m.from.IsZero() && m.total >= SpeedSkip {
		m.from, m.head = m.now(), m.total
	}
	if m.total >= m.limit {
		if m.to.IsZero() {
			m.to = m.now()
		}
		m.stop() // whatever the server still sends
		return int(take), errSpeedLimit
	}
	return len(b), nil
}

// Speed fetches spec.URL once through the proxy, as the prober does (the same
// -x form of the credentials).
func (p *Prober) Speed(ctx context.Context, spec SpeedSpec) SpeedResult {
	sr, ok := p.runner().(StreamRunner)
	if !ok {
		return SpeedResult{Err: "exec"}
	}
	c, cancel := context.WithTimeout(ctx, SpeedLimit+time.Second)
	defer cancel()
	m := &speedMeter{limit: spec.Bytes, now: p.now, stop: cancel}
	code, err := sr.Stream(c, m, p.curl(), "-sS", "-f", "-N", "-g",
		"--noproxy", "", // no exception from the environment
		"-x", proxyURL(spec.ProxyAddr, spec.User, spec.Password),
		"--connect-timeout", secs(DefaultConnectTimeout), "-m", secs(SpeedLimit),
		"-r", "0-"+strconv.FormatInt(spec.Bytes-1, 10), spec.URL)
	res := SpeedResult{Bytes: m.total}
	limited := !m.to.IsZero()
	switch {
	case ctx.Err() != nil:
		res.Err = "cancelled"
	case limited || code == 28 || (err != nil && c.Err() != nil): // byte or time limit
	case err != nil:
		res.Err = "exec"
	case code != 0:
		res.Err = fmt.Sprintf("curl-exit-%d", code)
	}
	if res.Err == "" && m.total < SpeedSkip {
		res.Err = "short"
	}
	if res.Err != "" {
		return res
	}
	if !limited {
		m.to = p.now()
	}
	d := max(m.to.Sub(m.from), time.Millisecond)
	res.Mbit = float64(m.total-m.head) * 8 / d.Seconds() / 1e6
	return res
}
