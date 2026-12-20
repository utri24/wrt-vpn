package clock

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestFakeNextDeadline(t *testing.T) {
	f := NewFake(time.Unix(1000, 0))
	if _, ok := f.NextDeadline(); ok {
		t.Fatal("deadline reported with no timers")
	}
	f.NewTimer(5 * time.Second)
	f.NewTimer(2 * time.Second)
	dl, ok := f.NextDeadline()
	if !ok || !dl.Equal(time.Unix(1002, 0)) {
		t.Fatalf("NextDeadline = %v, %v; want 1002s", dl, ok)
	}
}

func TestOtherGoroutinesRunnable(t *testing.T) {
	park := make(chan struct{})
	started := make(chan struct{})
	go func() { close(started); <-park }()
	<-started
	deadline := time.Now().Add(5 * time.Second)
	for OtherGoroutinesRunnable() {
		if time.Now().After(deadline) {
			t.Fatal("never quiescent with a parked goroutine")
		}
	}

	var stop atomic.Bool
	spinning := make(chan struct{})
	go func() {
		close(spinning)
		for !stop.Load() {
			runtime.Gosched() // remain runnable even with asynchronous preemption disabled
		}
	}()
	<-spinning
	seen := false
	for deadline = time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if OtherGoroutinesRunnable() {
			seen = true
			break
		}
	}
	stop.Store(true)
	close(park)
	if !seen {
		t.Fatal("spinning goroutine never reported runnable")
	}
}
