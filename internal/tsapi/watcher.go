package tsapi

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Control-signal sources reported in ControlHealth.Source.
const (
	SourceBus    = "ipn-bus"
	SourceStatus = "status.Health"
)

// ErrNoVerdict means the watcher has no fresh observation yet (just started,
// or tailscaled is unreachable on both the bus and status).
var ErrNoVerdict = errors.New("tailscaled control health: no fresh observation")

// WatcherConfig tunes a ControlWatcher. Zero fields take the defaults.
type WatcherConfig struct {
	PollInterval time.Duration // status poll period (default 10 s)
	BackoffMin   time.Duration // first reconnect delay (default 1 s)
	BackoffMax   time.Duration // reconnect delay cap (default 30 s)
	Mask         uint64        // watch-ipn-bus mask (default DefaultWatchMask)

	// Test hooks.
	Now  func() time.Time
	Wait func(ctx context.Context, d time.Duration) bool // false when ctx ended
}

func (c *WatcherConfig) defaults() {
	if c.PollInterval <= 0 {
		c.PollInterval = 10 * time.Second
	}
	if c.BackoffMin <= 0 {
		c.BackoffMin = time.Second
	}
	if c.BackoffMax <= 0 {
		c.BackoffMax = 30 * time.Second
	}
	if c.Mask == 0 {
		c.Mask = DefaultWatchMask
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Wait == nil {
		c.Wait = realWait
	}
}

func realWait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// ControlWatcher keeps the latest control-connectivity verdict in memory so
// that ControlHealth never blocks on tailscaled.
//
// Two inputs feed it:
//   - the IPN bus (watch-ipn-bus, Notify.Health and State): pushes warnable
//     changes. Note that health.State only contains warnables whose
//     TimeToVisible has elapsed, so not-in-map-poll still appears only after
//     8 minutes on the bus; mapresponse-timeout appears after about 2m05s.
//   - a status poll every PollInterval: status.Health (same warnable rules)
//     plus Self.Online, which tailscaled derives from its local map-poll
//     state (health.Tracker.GetInPollNetMap) and which drops as soon as the
//     long poll ends. That is the fast signal on a clean connection loss.
//
// The verdict is disconnected when any fresh input says so. The poll also
// serves as the fallback when the bus is unavailable; Source is SourceBus
// while the stream is live and SourceStatus otherwise.
//
// Lifecycle: Start launches the goroutines (idempotent) and returns at once;
// Close cancels them and waits. Client.Watcher() creates one lazily and
// starts it on first use.
type ControlWatcher struct {
	c   *Client
	cfg WatcherConfig

	mu       sync.Mutex
	started  bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	busUp    bool // stream open and initial health received
	busHlth  *HealthSnapshot
	busState string
	poll     *pollObs // last successful poll
	cur      ControlHealth
	have     bool
	changed  chan struct{} // test hook: poked after every recompute
}

type pollObs struct {
	at      time.Time
	health  ControlHealth // from status.Health
	online  bool          // Self.Online
	hasSelf bool
}

// NewControlWatcher returns an unstarted watcher over c.
func NewControlWatcher(c *Client, cfg WatcherConfig) *ControlWatcher {
	cfg.defaults()
	return &ControlWatcher{c: c, cfg: cfg, changed: make(chan struct{}, 1)}
}

// Start launches the bus and poll goroutines. It is safe to call repeatedly.
// ctx bounds the goroutines in addition to Close.
func (w *ControlWatcher) Start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return
	}
	w.started = true
	ctx, w.cancel = context.WithCancel(ctx)
	w.wg.Add(2)
	go func() { defer w.wg.Done(); w.busLoop(ctx) }()
	go func() { defer w.wg.Done(); w.pollLoop(ctx) }()
}

// Close stops the goroutines and waits for them.
func (w *ControlWatcher) Close() {
	w.mu.Lock()
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
}

// ControlHealth returns the cached verdict without touching tailscaled. It
// returns ErrNoVerdict until a fresh observation exists, and again when every
// input has gone stale (no live bus and no successful poll within three poll
// intervals). A watcher that was never started is started on the first call
// (with a background context; stop it with Close).
func (w *ControlWatcher) ControlHealth(ctx context.Context) (ControlHealth, error) {
	w.mu.Lock()
	started := w.started
	w.mu.Unlock()
	if !started {
		w.Start(context.Background())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recomputeLocked() // re-evaluates staleness against the clock
	if !w.have {
		return ControlHealth{}, ErrNoVerdict
	}
	return w.cur, nil
}

func (w *ControlWatcher) busLoop(ctx context.Context) {
	backoff := w.cfg.BackoffMin
	for ctx.Err() == nil {
		ch, err := w.c.WatchHealth(ctx, w.cfg.Mask)
		got := false
		if err == nil {
			for ev := range ch {
				got = true
				w.onEvent(ev)
			}
		}
		w.busDown()
		if ctx.Err() != nil {
			return
		}
		if got {
			backoff = w.cfg.BackoffMin
		}
		if !w.cfg.Wait(ctx, backoff) {
			return
		}
		if backoff *= 2; backoff > w.cfg.BackoffMax {
			backoff = w.cfg.BackoffMax
		}
	}
}

func (w *ControlWatcher) onEvent(ev HealthEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ev.State != "" {
		w.busState = ev.State
	}
	if ev.Health != nil {
		w.busHlth = ev.Health
		w.busUp = true
	}
	w.recomputeLocked()
}

func (w *ControlWatcher) busDown() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.busUp, w.busHlth, w.busState = false, nil, ""
	w.recomputeLocked()
}

func (w *ControlWatcher) pollLoop(ctx context.Context) {
	for ctx.Err() == nil {
		w.pollOnce(ctx)
		if !w.cfg.Wait(ctx, w.cfg.PollInterval) {
			return
		}
	}
}

func (w *ControlWatcher) pollOnce(ctx context.Context) {
	st, err := w.c.Status(ctx)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.setPollLocked(st, err)
}

func (w *ControlWatcher) setPollLocked(st *Status, err error) {
	if err != nil {
		// A failed poll keeps the previous one (it ages out after three poll
		// intervals): erasing a negative poll would let a bus-only verdict flip
		// to connected. A failed poll never creates connected evidence.
	} else {
		o := &pollObs{at: w.cfg.Now(), health: controlHealthFromStatus(st)}
		if st.Self != nil {
			o.hasSelf, o.online = true, st.Self.Online
		}
		w.poll = o
	}
	w.recomputeLocked()
}

// recomputeLocked folds the live inputs into w.cur and tracks Since.
func (w *ControlWatcher) recomputeLocked() {
	now := w.cfg.Now()
	pollFresh := w.poll != nil && now.Sub(w.poll.at) <= 3*w.cfg.PollInterval
	if !w.busUp && !pollFresh {
		w.have = false
		w.notifyLocked()
		return
	}
	connected, detail, since := true, "no control warnable", time.Time{}
	src := SourceStatus
	if w.busUp {
		src = SourceBus
		connected, detail, since = busVerdict(w.busHlth, w.busState)
	}
	if pollFresh {
		if w.busUp && !connected {
			// bus already says disconnected; poll adds nothing
		} else if !w.poll.health.Connected {
			connected, detail = false, w.poll.health.Detail
		} else if w.poll.hasSelf && !w.poll.online {
			connected, detail = false, "self not in map poll"
		}
	}
	if !w.have || w.cur.Connected != connected {
		if since.IsZero() {
			since = now
		}
		w.cur.Since = since
	} else if !since.IsZero() && !connected && since.Before(w.cur.Since) {
		w.cur.Since = since // earlier BrokenSince learned later
	}
	w.cur.Connected, w.cur.Source, w.cur.Detail = connected, src, detail
	w.have = true
	w.notifyLocked()
}

func (w *ControlWatcher) notifyLocked() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

func busVerdict(h *HealthSnapshot, state string) (bool, string, time.Time) {
	if state != "" && state != "Running" {
		return false, "backend state " + state, time.Time{}
	}
	if h == nil {
		return true, "no control warnable", time.Time{}
	}
	if wn, ok := h.Has(CodeNotInMapPoll); ok {
		return false, "warnable not-in-map-poll", wn.BrokenSince
	}
	if wn, ok := h.Has(CodeMapResponseTimeout); ok {
		return false, "warnable mapresponse-timeout", wn.BrokenSince
	}
	return true, "no control warnable", time.Time{}
}
