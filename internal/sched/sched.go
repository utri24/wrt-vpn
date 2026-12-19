// Package sched provides a keyed min-heap job scheduler and jitter helpers.
package sched

import (
	"container/heap"
	"math/rand"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

// Job is a scheduled item.
type Job struct {
	Key     string
	At      time.Time
	Payload any
	seq     uint64
}

// Scheduler is a min-heap of keyed jobs ordered by (At, insertion seq).
//
// It is NOT goroutine-safe by design: it belongs to the single owner
// goroutine. The owner keeps ONE clock.Timer and calls Arm after every
// change to point it at the earliest job.
type Scheduler struct {
	c   clock.Clock
	h   jobHeap
	idx map[string]*item
	seq uint64
}

// New returns an empty Scheduler using c for Arm.
func New(c clock.Clock) *Scheduler {
	return &Scheduler{c: c, idx: map[string]*item{}}
}

// Add schedules payload under key at time at. An existing job with the same
// key is replaced (and takes a new insertion sequence number).
func (s *Scheduler) Add(key string, at time.Time, payload any) {
	s.Cancel(key)
	s.seq++
	it := &item{Job: Job{Key: key, At: at, Payload: payload, seq: s.seq}}
	s.idx[key] = it
	heap.Push(&s.h, it)
}

// Cancel removes the job for key and reports whether it existed.
func (s *Scheduler) Cancel(key string) bool {
	it, ok := s.idx[key]
	if !ok {
		return false
	}
	heap.Remove(&s.h, it.index)
	delete(s.idx, key)
	return true
}

// Next returns the earliest job time.
func (s *Scheduler) Next() (time.Time, bool) {
	if len(s.h) == 0 {
		return time.Time{}, false
	}
	return s.h[0].At, true
}

// PopDue removes and returns all jobs with At <= now, in time order
// (ties by insertion sequence).
func (s *Scheduler) PopDue(now time.Time) []Job {
	var out []Job
	for len(s.h) > 0 && !s.h[0].At.After(now) {
		it := heap.Pop(&s.h).(*item)
		delete(s.idx, it.Key)
		out = append(out, it.Job)
	}
	return out
}

// Len returns the number of scheduled jobs.
func (s *Scheduler) Len() int { return len(s.h) }

// Arm points the owner's single timer at the earliest job: it stops and
// drains-by-semantics the timer, then resets it to Next()-now (floored at 0).
// With no jobs the timer is stopped. It reports whether the timer is armed.
func (s *Scheduler) Arm(t clock.Timer) bool {
	at, ok := s.Next()
	if !ok {
		t.Stop()
		return false
	}
	d := at.Sub(s.c.Now())
	if d < 0 {
		d = 0
	}
	t.Reset(d)
	return true
}

type item struct {
	Job
	index int
}

type jobHeap []*item

func (h jobHeap) Len() int { return len(h) }
func (h jobHeap) Less(i, j int) bool {
	if h[i].At.Equal(h[j].At) {
		return h[i].seq < h[j].seq
	}
	return h[i].At.Before(h[j].At)
}
func (h jobHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *jobHeap) Push(x any) {
	it := x.(*item)
	it.index = len(*h)
	*h = append(*h, it)
}
func (h *jobHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return it
}

// Jitter returns base scaled uniformly in [base*(1-pct/100), base*(1+pct/100)).
// pct <= 0 returns base. r must be non-nil when pct > 0; inject a seeded
// source for determinism.
func Jitter(base time.Duration, pct int, r *rand.Rand) time.Duration {
	if pct <= 0 {
		return base
	}
	f := (r.Float64()*2 - 1) * float64(pct) / 100
	return time.Duration(float64(base) * (1 + f))
}

// WorstCase returns the maximum Jitter result bound: base*(1+pct/100).
func WorstCase(base time.Duration, pct int) time.Duration {
	return base + base*time.Duration(pct)/100
}
