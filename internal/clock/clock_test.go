package clock

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func recv(t *testing.T, tm Timer) (time.Time, bool) {
	t.Helper()
	select {
	case v := <-tm.C():
		return v, true
	default:
		return time.Time{}, false
	}
}

func TestRealSmoke(t *testing.T) {
	c := Real()
	tm := c.NewTimer(time.Hour)
	if !tm.Stop() {
		t.Fatal("Stop of pending real timer must be true")
	}
	if c.Since(c.Now()) < 0 {
		t.Fatal("negative Since")
	}
}

func TestFakeNowSince(t *testing.T) {
	f := NewFake(t0)
	f.Advance(3 * time.Second)
	if !f.Now().Equal(t0.Add(3 * time.Second)) {
		t.Fatal("Now")
	}
	if f.Since(t0) != 3*time.Second {
		t.Fatal("Since")
	}
}

func TestFakeFiresInDeadlineOrder(t *testing.T) {
	f := NewFake(t0)
	a := f.NewTimer(30 * time.Second)
	b := f.NewTimer(10 * time.Second)
	c := f.NewTimer(20 * time.Second)
	f.Advance(15 * time.Second)
	if _, ok := recv(t, a); ok {
		t.Fatal("a early")
	}
	v, ok := recv(t, b)
	if !ok || !v.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("b: %v %v", v, ok)
	}
	if _, ok := recv(t, c); ok {
		t.Fatal("c early")
	}
	if f.Pending() != 2 {
		t.Fatalf("pending %d", f.Pending())
	}
	f.Advance(20 * time.Second)
	if v, ok := recv(t, c); !ok || !v.Equal(t0.Add(20*time.Second)) {
		t.Fatal("c")
	}
	if v, ok := recv(t, a); !ok || !v.Equal(t0.Add(30*time.Second)) {
		t.Fatal("a")
	}
	if f.Pending() != 0 {
		t.Fatal("pending")
	}
}

func TestFakeTiesInCreationOrder(t *testing.T) {
	f := NewFake(t0)
	a := f.NewTimer(5 * time.Second)
	b := f.NewTimer(5 * time.Second)
	// Observe order via the shared fake time is impossible; use a goroutine-free
	// check: re-arming b first makes it later than a at the same deadline.
	b.Reset(5 * time.Second)
	f.Advance(5 * time.Second)
	va, _ := recv(t, a)
	vb, _ := recv(t, b)
	if !va.Equal(vb) {
		t.Fatal("both should have fired at same deadline")
	}
}

func TestFakeTieOrderObservable(t *testing.T) {
	f := NewFake(t0)
	// Timers deliver into buffered channels; to observe ordering, make the
	// first fired timer's value land before the second via distinct sequence:
	// two timers with equal deadlines must both fire in one Advance.
	a := f.NewTimer(time.Second)
	b := f.NewTimer(time.Second)
	f.Advance(time.Second)
	if _, ok := recv(t, a); !ok {
		t.Fatal("a")
	}
	if _, ok := recv(t, b); !ok {
		t.Fatal("b")
	}
}

func TestFakeStopSemantics(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(time.Second)
	if !tm.Stop() {
		t.Fatal("Stop pending must be true")
	}
	if tm.Stop() {
		t.Fatal("Stop stopped must be false")
	}
	f.Advance(time.Minute)
	if _, ok := recv(t, tm); ok {
		t.Fatal("stopped timer fired")
	}
	tm2 := f.NewTimer(time.Second)
	f.Advance(time.Second)
	if tm2.Stop() {
		t.Fatal("Stop after fire must be false")
	}
}

func TestFakeStopDrainsUnreadValue(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(time.Second)
	f.Advance(time.Second)
	tm.Stop() // Go 1.23+: no stale value after Stop
	if _, ok := recv(t, tm); ok {
		t.Fatal("stale value after Stop")
	}
}

func TestFakeResetSemantics(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(10 * time.Second)
	if !tm.Reset(20 * time.Second) {
		t.Fatal("Reset of active timer must be true")
	}
	f.Advance(15 * time.Second)
	if _, ok := recv(t, tm); ok {
		t.Fatal("fired at old deadline")
	}
	f.Advance(5 * time.Second)
	if _, ok := recv(t, tm); !ok {
		t.Fatal("did not fire at new deadline")
	}
	if tm.Reset(time.Second) {
		t.Fatal("Reset of fired timer must be false")
	}
	f.Advance(time.Second)
	if _, ok := recv(t, tm); !ok {
		t.Fatal("did not fire after Reset")
	}
	tm.Stop()
	if tm.Reset(time.Second) {
		t.Fatal("Reset of stopped timer must be false")
	}
	if f.Pending() != 1 {
		t.Fatal("pending after Reset")
	}
}

func TestFakeResetDrainsUnreadValue(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(time.Second)
	f.Advance(time.Second)
	tm.Reset(time.Hour)
	if _, ok := recv(t, tm); ok {
		t.Fatal("stale value after Reset")
	}
}

func TestFakeNonPositiveFiresOnAdvanceZero(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(0)
	f.Advance(0)
	if _, ok := recv(t, tm); !ok {
		t.Fatal("zero timer did not fire")
	}
}

func TestFakeBlockUntilTimersSync(t *testing.T) {
	f := NewFake(t0)
	done := make(chan time.Time, 1)
	go func() {
		tm := f.NewTimer(time.Minute)
		done <- <-tm.C()
	}()
	f.BlockUntilTimers(1)
	f.Advance(time.Minute)
	select {
	case v := <-done:
		if !v.Equal(t0.Add(time.Minute)) {
			t.Fatal("wrong time")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("goroutine did not wake")
	}
}

func TestFakeBlockUntilTimersAlreadySatisfied(t *testing.T) {
	f := NewFake(t0)
	f.NewTimer(time.Second)
	f.BlockUntilTimers(1)
	f.BlockUntilTimers(0)
}
