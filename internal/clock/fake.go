package clock

import (
	"fmt"
	"sync"
	"time"
)

// blockTimeout is the real-time safety limit for BlockUntilTimers.
const blockTimeout = 5 * time.Second

// Fake is a manually advanced Clock for tests. It is safe for concurrent use.
type Fake struct {
	mu     sync.Mutex
	now    time.Time
	seq    uint64
	fires  uint64
	timers map[*fakeTimer]struct{} // pending timers only
	cond   *sync.Cond
}

// NewFake returns a Fake clock starting at start.
func NewFake(start time.Time) *Fake {
	f := &Fake{now: start, timers: map[*fakeTimer]struct{}{}}
	f.cond = sync.NewCond(&f.mu)
	return f
}

type fakeTimer struct {
	f        *Fake
	ch       chan time.Time
	deadline time.Time
	seq      uint64
	active   bool
}

// Now returns the fake current time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Since returns the fake time elapsed since t.
func (f *Fake) Since(t time.Time) time.Duration { return f.Now().Sub(t) }

// NewTimer creates a pending timer that fires after d of fake time.
// A non-positive d fires on the next Advance (including Advance(0)).
func (f *Fake) NewTimer(d time.Duration) Timer {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &fakeTimer{f: f, ch: make(chan time.Time, 1)}
	f.arm(t, d)
	return t
}

// arm must be called with f.mu held.
func (f *Fake) arm(t *fakeTimer, d time.Duration) {
	f.seq++
	t.seq = f.seq
	t.deadline = f.now.Add(d)
	t.active = true
	f.timers[t] = struct{}{}
	f.cond.Broadcast()
}

// Advance moves the clock forward by d, firing due timers in deadline order
// (ties in creation/arming order). During each firing Now() equals that
// timer's deadline. Timers re-armed by the caller afterwards are not fired
// by this call unless they are due at the final time of a later Advance.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	target := f.now.Add(d)
	for {
		var next *fakeTimer
		for t := range f.timers {
			if t.deadline.After(target) {
				continue
			}
			if next == nil || t.deadline.Before(next.deadline) ||
				(t.deadline.Equal(next.deadline) && t.seq < next.seq) {
				next = t
			}
		}
		if next == nil {
			break
		}
		if next.deadline.After(f.now) {
			f.now = next.deadline
		}
		next.active = false
		delete(f.timers, next)
		f.fires++
		select {
		case next.ch <- f.now:
		default:
		}
	}
	f.now = target
	f.cond.Broadcast()
}

// FireNext fires exactly one pending timer: the earliest by deadline (ties in
// arming order), if its deadline is not after limit. Now becomes that deadline
// unless it is already later. It reports whether a timer fired. A driver that
// needs the code under test to see simultaneous timers one at a time calls it
// in a loop, settling in between. It returns the timer that fired.
func (f *Fake) FireNext(limit time.Time) (Timer, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var next *fakeTimer
	for t := range f.timers {
		if t.deadline.After(limit) {
			continue
		}
		if next == nil || t.deadline.Before(next.deadline) ||
			(t.deadline.Equal(next.deadline) && t.seq < next.seq) {
			next = t
		}
	}
	if next == nil {
		return nil, false
	}
	if next.deadline.After(f.now) {
		f.now = next.deadline
	}
	next.active = false
	delete(f.timers, next)
	f.fires++
	select {
	case next.ch <- f.now:
	default:
	}
	f.cond.Broadcast()
	return next, true
}

// Fires returns how many timers have fired so far. A caller that knows every
// goroutine is parked can tell that a clock step woke nothing when it is
// unchanged.
func (f *Fake) Fires() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fires
}

// NextDeadline returns the earliest deadline among armed timers, if any.
func (f *Fake) NextDeadline() (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var best time.Time
	ok := false
	for t := range f.timers {
		if !ok || t.deadline.Before(best) {
			best, ok = t.deadline, true
		}
	}
	return best, ok
}

// Pending returns the number of timers that are armed and have not fired.
func (f *Fake) Pending() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.timers)
}

// BlockUntilTimers blocks until at least n timers are pending. It panics
// after a real-time safety timeout so a broken test fails loudly.
func (f *Fake) BlockUntilTimers(n int) {
	deadline := time.AfterFunc(blockTimeout, func() {
		f.mu.Lock()
		f.cond.Broadcast()
		f.mu.Unlock()
	})
	defer deadline.Stop()
	start := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(f.timers) < n {
		if time.Since(start) >= blockTimeout {
			panic(fmt.Sprintf("clock.Fake.BlockUntilTimers(%d): timed out after %v with %d pending", n, blockTimeout, len(f.timers)))
		}
		f.cond.Wait()
	}
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) drain() {
	select {
	case <-t.ch:
	default:
	}
}

func (t *fakeTimer) Stop() bool {
	f := t.f
	f.mu.Lock()
	defer f.mu.Unlock()
	was := t.active
	t.active = false
	delete(f.timers, t)
	t.drain()
	f.cond.Broadcast()
	return was
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	f := t.f
	f.mu.Lock()
	defer f.mu.Unlock()
	was := t.active
	t.drain()
	f.arm(t, d)
	return was
}
