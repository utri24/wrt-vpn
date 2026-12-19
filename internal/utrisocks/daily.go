package utrisocks

import (
	"context"
	"math/rand"
	"time"
)

// Daily verification schedule.
const (
	DailyPeriod = 24 * time.Hour
	DailyJitter = time.Hour // +/- jitter
	DailyRetry  = 10 * time.Minute
	DailyTries  = 3
)

// DailyDelay returns the jittered delay to the next daily check.
func DailyDelay(rnd *rand.Rand) time.Duration {
	return DailyPeriod - DailyJitter + time.Duration(rnd.Int63n(int64(2*DailyJitter)))
}

// RunDaily loops until ctx ends: wait the jittered period, acquire the Daily
// lease, call run once the session is ready (the caller performs one probe),
// release. A failed acquire or run is retried after DailyRetry up to
// DailyTries times. The Daily lease never stops a session other consumers
// hold, and releasing it only starts the normal stop timer.
func (m *Manager) RunDaily(ctx context.Context, rnd *rand.Rand, run func(ctx context.Context) error) {
	delay := DailyDelay(rnd)
	for {
		if !m.sleep(ctx, delay) {
			return
		}
		delay = DailyDelay(rnd)
		for try := 0; try < DailyTries; try++ {
			if try > 0 && !m.sleep(ctx, DailyRetry) {
				return
			}
			if m.dailyOnce(ctx, run) == nil {
				break
			}
		}
	}
}

func (m *Manager) dailyOnce(ctx context.Context, run func(context.Context) error) error {
	ch := m.Acquire(Daily, "daily")
	defer m.Release(Daily, "daily")
	if ch != nil {
		select {
		case err := <-ch:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return run(ctx)
}

func (m *Manager) sleep(ctx context.Context, d time.Duration) bool {
	t := m.o.Clock.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C():
		return true
	}
}
