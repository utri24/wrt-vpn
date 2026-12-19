package dnsd

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

// trackClock is the clock a gated (deterministic) harness injects as
// Deps.Clock. It wraps the fake clock and tracks the timers of one daemon from
// creation to Stop, so the test driver knows when the daemon has finished
// reacting to a timer it fired (see fire) and whether a reconcile waits on a
// timer. None of this exists in the production daemon: it only calls
// NewWaitTimer (an optional method, see Daemon.newWaitTimer) for its waits.
//
// One trackClock serves exactly one daemon. The first two timers that daemon
// creates are Run's round and reconcile timers: long-lived, consumed by the
// main loop, and left untracked (the loop checks their channels itself).
type trackClock struct {
	*clock.Fake
	cfg Config

	mu      sync.Mutex
	created int
	live    map[*trackTimer]struct{}
}

type trackTimer struct {
	clock.Timer
	tc    *trackClock
	wait  bool // a reconcile wait: the driver advances time for it
	fired bool // the driver fired it and the owner has not stopped it yet
}

func newTrackClock(f *clock.Fake, cfg Config) *trackClock {
	return &trackClock{Fake: f, cfg: cfg, live: map[*trackTimer]struct{}{}}
}

func (c *trackClock) NewTimer(d time.Duration) clock.Timer {
	c.mu.Lock()
	c.created++
	n := c.created
	c.mu.Unlock()
	switch {
	case n == 1 && d != sec(c.cfg.IntervalS), n == 2 && d != time.Hour:
		panic(fmt.Sprintf("trackClock: timer %d (%v) is not one of Run's round/reconcile timers", n, d))
	case n <= 2:
		return c.Fake.NewTimer(d)
	}
	return c.track(d, false)
}

// NewWaitTimer is what the daemon uses for a reconcile wait.
func (c *trackClock) NewWaitTimer(d time.Duration) clock.Timer { return c.track(d, true) }

func (c *trackClock) track(d time.Duration, wait bool) clock.Timer {
	t := &trackTimer{Timer: c.Fake.NewTimer(d), tc: c, wait: wait}
	c.mu.Lock()
	c.live[t] = struct{}{}
	c.mu.Unlock()
	return t
}

// Stop ends the tracking: every owner stops its timer when done with it.
func (t *trackTimer) Stop() bool {
	t.tc.mu.Lock()
	delete(t.tc.live, t)
	t.tc.mu.Unlock()
	return t.Timer.Stop()
}

// fire fires the next timer due by limit and remembers it until its owner has
// stopped it.
func (c *trackClock) fire(limit time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.Fake.FireNext(limit)
	if ok {
		for e := range c.live {
			if e.Timer == t {
				e.fired = true
			}
		}
	}
	return ok
}

// firedPending: a timer the driver fired has not been consumed and stopped yet.
func (c *trackClock) firedPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for e := range c.live {
		if e.fired {
			return true
		}
	}
	return false
}

// waitBlocked: a reconcile waits on a timer that has not fired yet.
func (c *trackClock) waitBlocked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for e := range c.live {
		if e.wait {
			if e.fired {
				return false
			}
			n++
		}
	}
	return n > 0
}

// liveCalls is the number of bounded calls that have not returned to their
// caller (the timer of a call is stopped when the call is done).
func (c *trackClock) liveCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for e := range c.live {
		if !e.wait {
			n++
		}
	}
	return n
}

func (c *trackClock) describe() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fmt.Sprintf("%d tracked timers, now %v", len(c.live), c.Now())
}

// installDaemon builds the harness daemon. A gated harness gives it a tracking
// clock and the idle test that counts calls parked on purpose as idle.
func (h *harness) installDaemon() {
	clk := clock.Clock(h.clk)
	if h.gated {
		h.tc = newTrackClock(h.clk, h.cfg)
		clk = h.tc
	}
	cfg := h.cfg
	h.d = New(cfg, Deps{Clock: clk, Prober: h.pr, Local: h.local, Dnsmasq: h.dm, Logs: h.dm,
		Files: h.rf, Syslog: h.sys, Tunnels: h.tun, Version: "test"})
	var rounds atomic.Int64 // completed rounds of this daemon
	h.d.hook = func(ev string) {
		switch ev {
		case "dumpwait":
			h.park <- ms(cfg.DumpWaitMS)
			return
		case "dumpsettle":
			h.park <- ms(cfg.DumpSettleMS)
			return
		case "round":
			rounds.Add(1)
		}
		select {
		case h.ev <- ev:
		default:
		}
	}
	if h.gated {
		h.d.idle = h.idleFn(h.d, h.tc, &rounds)
	}
}

// idleFn is Daemon.idle for a gated harness: it runs on the daemon's main
// loop. The daemon is idle when no fired timer is waiting to be consumed, no
// bounded call is running except those the fakes parked, and the active round
// (reconcile) has nothing left to do but wait for a parked call or a timer.
func (h *harness) idleFn(d *Daemon, tc *trackClock, rounds *atomic.Int64) func() bool {
	base := h.pr.callCount() // the fakes outlive daemons
	perRound := len(d.cfg.Resolvers) * len(d.cfg.ProbeNames)
	return func() bool {
		if tc.firedPending() {
			return false
		}
		parkedP, parkedL := h.pr.g.count(), h.local.g.count()
		if tc.liveCalls() != parkedP+parkedL {
			return false // a call is running or has returned and is not yet consumed
		}
		if d.roundActive {
			// every probe of the round has started and each one that has
			// not returned is parked
			entered := h.pr.callCount() - base
			if parkedP == 0 || entered != perRound*(int(rounds.Load())+1) || h.pr.inflightCount() != parkedP {
				return false
			}
		}
		if d.reconActive && !tc.waitBlocked() && parkedL == 0 {
			return false
		}
		return true
	}
}

// pokeDaemon makes the main loop run one iteration (and so evaluate idle)
// by registering a waiter nobody listens to. It never blocks.
func (h *harness) pokeDaemon() {
	select {
	case h.d.syncCh <- make(chan struct{}):
	default:
	}
}
