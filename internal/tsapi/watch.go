package tsapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NotifyWatchOpt bits of /localapi/v0/watch-ipn-bus?mask= (ipn/backend.go,
// v1.96.4). Only the bits this package needs.
const (
	NotifyInitialState       uint64 = 1 << 1 // first Notify carries State
	NotifyInitialHealthState uint64 = 1 << 7 // first Notify carries the current health.State
	// DefaultWatchMask asks for the current state and health up front.
	DefaultWatchMask = NotifyInitialState | NotifyInitialHealthState
)

// Warnable codes (tailscale.com/tsconst, v1.96.4) the controller cares about.
const (
	CodeNotInMapPoll       = "not-in-map-poll"
	CodeMapResponseTimeout = "mapresponse-timeout"
)

// Warning is one currently-visible unhealthy warnable from health.State.
// Only the code and timing are kept; titles, texts and args are dropped
// because they can embed remote-controlled strings.
type Warning struct {
	Code                string
	BrokenSince         time.Time // zero when absent
	ImpactsConnectivity bool
}

// HealthSnapshot is the decoded Notify.Health. Warnings is empty when the
// backend reports every (visible) warnable healthy.
type HealthSnapshot struct {
	Warnings []Warning
}

// Has reports whether the warnable code is unhealthy in the snapshot.
func (h *HealthSnapshot) Has(code string) (Warning, bool) {
	for _, w := range h.Warnings {
		if w.Code == code {
			return w, true
		}
	}
	return Warning{}, false
}

// stateNames maps ipn.State (int on the wire) to its name.
var stateNames = [...]string{"NoState", "InUseOtherUser", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "Running"}

// HealthEvent is one decoded Notify. Health is nil when the message carried no
// health part; State is empty when it carried no state part.
type HealthEvent struct {
	At     time.Time
	Health *HealthSnapshot
	State  string
}

// decodeNotify decodes one newline-delimited Notify, keeping only the Health
// and State parts. It never returns raw input in an error.
func decodeNotify(line []byte, at time.Time) (HealthEvent, error) {
	var raw struct {
		State  *int
		Health *struct {
			Warnings map[string]struct {
				WarnableCode        string
				BrokenSince         *time.Time
				ImpactsConnectivity bool
			}
		}
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return HealthEvent{}, errors.New("tailscaled watch-ipn-bus: undecodable notify")
	}
	ev := HealthEvent{At: at}
	if raw.State != nil {
		if s := *raw.State; s >= 0 && s < len(stateNames) {
			ev.State = stateNames[s]
		} else {
			ev.State = "State" + strconv.Itoa(s)
		}
	}
	if raw.Health != nil {
		h := &HealthSnapshot{}
		for k, w := range raw.Health.Warnings {
			code := w.WarnableCode
			if code == "" {
				code = k
			}
			ww := Warning{Code: code, ImpactsConnectivity: w.ImpactsConnectivity}
			if w.BrokenSince != nil {
				ww.BrokenSince = *w.BrokenSince
			}
			h.Warnings = append(h.Warnings, ww)
		}
		sortWarnings(h.Warnings)
		ev.Health = h
	}
	return ev, nil
}

func sortWarnings(ws []Warning) {
	for i := 1; i < len(ws); i++ {
		for j := i; j > 0 && ws[j].Code < ws[j-1].Code; j-- {
			ws[j], ws[j-1] = ws[j-1], ws[j]
		}
	}
}

// maxNotifyLine bounds one Notify line. With the health/state masks used here
// messages are small; a larger line means something unexpected (a netmap) and
// ends the stream so the caller reconnects.
const maxNotifyLine = 1 << 20

// WatchHealth streams /localapi/v0/watch-ipn-bus?mask=<mask> and delivers the
// decoded health/state of each Notify on the returned channel. The channel is
// closed when the stream ends (EOF, error or ctx cancellation); the caller
// decides about reconnecting (ControlWatcher does, with back-off). Notifies
// that carry neither State nor Health are dropped. Raw bodies are never
// logged or returned. A non-200 reply is returned as *APIError. The call has
// no overall timeout (the stream is long-lived); only ctx bounds it.
func (c *Client) WatchHealth(ctx context.Context, mask uint64) (<-chan HealthEvent, error) {
	q := url.Values{"mask": {strconv.FormatUint(mask, 10)}}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/localapi/v0/watch-ipn-bus?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Sec-Tailscale", "localapi")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(b))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, &APIError{Status: resp.StatusCode, Body: msg}
	}
	ch := make(chan HealthEvent, 8)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		br := bufio.NewReaderSize(resp.Body, 16<<10)
		for {
			line, err := readLine(br, maxNotifyLine)
			if len(line) > 0 {
				if ev, derr := decodeNotify(line, time.Now()); derr == nil && (ev.Health != nil || ev.State != "") {
					select {
					case ch <- ev:
					case <-ctx.Done():
						return
					}
				} else if derr != nil {
					return // protocol confusion: end the stream, caller reconnects
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch, nil
}

var errLineTooLong = fmt.Errorf("tailscaled watch-ipn-bus: notify line over %d bytes", maxNotifyLine)

// readLine reads up to the next '\n' (excluded). A final unterminated chunk is
// returned together with io.EOF.
func readLine(br *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		part, err := br.ReadSlice('\n')
		buf = append(buf, part...)
		if len(buf) > limit {
			return nil, errLineTooLong
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == nil {
			buf = buf[:len(buf)-1]
		}
		return buf, err
	}
}
