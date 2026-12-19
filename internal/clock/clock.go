// Package clock abstracts time so controller logic can be tested on a fake
// clock without real sleeps.
package clock

import "time"

// Clock is the time source used by all controller code.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
	Since(t time.Time) time.Duration
}

// Timer mirrors *time.Timer (Go 1.23+ semantics: after Stop or Reset no stale
// value is delivered on C).
type Timer interface {
	C() <-chan time.Time
	// Reset changes the timer to fire after d. It reports whether the timer
	// had been active (pending) before the call.
	Reset(d time.Duration) bool
	// Stop prevents the timer from firing. It reports true if the call
	// stopped a pending timer, false if it had already fired or been stopped.
	Stop() bool
}

type real struct{}

// Real returns a Clock backed by package time.
func Real() Clock { return real{} }

func (real) Now() time.Time                  { return time.Now() }
func (real) Since(t time.Time) time.Duration { return time.Since(t) }
func (real) NewTimer(d time.Duration) Timer  { return &realTimer{t: time.NewTimer(d)} }

type realTimer struct{ t *time.Timer }

func (r *realTimer) C() <-chan time.Time        { return r.t.C }
func (r *realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r *realTimer) Stop() bool                 { return r.t.Stop() }
