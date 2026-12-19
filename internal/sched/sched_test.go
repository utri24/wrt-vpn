package sched

import (
	"math/rand"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func keys(js []Job) []string {
	var k []string
	for _, j := range js {
		k = append(k, j.Key)
	}
	return k
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestHeapOrdering(t *testing.T) {
	s := New(clock.NewFake(t0))
	s.Add("c", t0.Add(3*time.Second), nil)
	s.Add("a", t0.Add(1*time.Second), nil)
	s.Add("d", t0.Add(4*time.Second), nil)
	s.Add("b", t0.Add(2*time.Second), nil)
	if at, ok := s.Next(); !ok || !at.Equal(t0.Add(time.Second)) {
		t.Fatalf("next %v %v", at, ok)
	}
	got := keys(s.PopDue(t0.Add(10 * time.Second)))
	if !eq(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("got %v", got)
	}
	if s.Len() != 0 {
		t.Fatal("len")
	}
	if _, ok := s.Next(); ok {
		t.Fatal("next on empty")
	}
}

func TestPopDueBoundary(t *testing.T) {
	s := New(clock.NewFake(t0))
	s.Add("a", t0.Add(time.Second), 1)
	s.Add("b", t0.Add(2*time.Second), 2)
	if len(s.PopDue(t0)) != 0 {
		t.Fatal("none due")
	}
	js := s.PopDue(t0.Add(time.Second))
	if len(js) != 1 || js[0].Key != "a" || js[0].Payload != 1 {
		t.Fatalf("%v", js)
	}
	if s.Len() != 1 {
		t.Fatal("len")
	}
}

func TestPopDueTiesByInsertion(t *testing.T) {
	s := New(clock.NewFake(t0))
	at := t0.Add(time.Second)
	for _, k := range []string{"z", "m", "a", "q"} {
		s.Add(k, at, nil)
	}
	got := keys(s.PopDue(at))
	if !eq(got, []string{"z", "m", "a", "q"}) {
		t.Fatalf("got %v", got)
	}
}

func TestReplaceByKey(t *testing.T) {
	s := New(clock.NewFake(t0))
	s.Add("a", t0.Add(time.Second), "old")
	s.Add("b", t0.Add(2*time.Second), nil)
	s.Add("a", t0.Add(3*time.Second), "new")
	if s.Len() != 2 {
		t.Fatalf("len %d", s.Len())
	}
	js := s.PopDue(t0.Add(10 * time.Second))
	if !eq(keys(js), []string{"b", "a"}) || js[1].Payload != "new" {
		t.Fatalf("%v", js)
	}
}

func TestCancel(t *testing.T) {
	s := New(clock.NewFake(t0))
	s.Add("a", t0.Add(time.Second), nil)
	s.Add("b", t0.Add(2*time.Second), nil)
	s.Add("c", t0.Add(3*time.Second), nil)
	if !s.Cancel("a") {
		t.Fatal("cancel a")
	}
	if s.Cancel("a") || s.Cancel("nope") {
		t.Fatal("cancel missing must be false")
	}
	if at, _ := s.Next(); !at.Equal(t0.Add(2 * time.Second)) {
		t.Fatal("next after cancel")
	}
	s.Cancel("b")
	got := keys(s.PopDue(t0.Add(time.Hour)))
	if !eq(got, []string{"c"}) {
		t.Fatalf("got %v", got)
	}
	// key reusable after pop
	s.Add("c", t0, nil)
	if s.Len() != 1 {
		t.Fatal("re-add")
	}
}

func TestArmWithFakeClock(t *testing.T) {
	f := clock.NewFake(t0)
	s := New(f)
	tm := f.NewTimer(time.Hour)
	if s.Arm(tm) {
		t.Fatal("empty scheduler must disarm")
	}
	if f.Pending() != 0 {
		t.Fatal("timer should be stopped")
	}
	s.Add("a", t0.Add(5*time.Second), nil)
	s.Add("b", t0.Add(2*time.Second), nil)
	if !s.Arm(tm) {
		t.Fatal("arm")
	}
	f.Advance(2 * time.Second)
	select {
	case <-tm.C():
	default:
		t.Fatal("timer did not fire at earliest job")
	}
	got := keys(s.PopDue(f.Now()))
	if !eq(got, []string{"b"}) {
		t.Fatalf("got %v", got)
	}
	s.Arm(tm)
	f.Advance(3 * time.Second)
	select {
	case <-tm.C():
	default:
		t.Fatal("second fire")
	}
	// overdue job arms with zero delay
	s.Add("late", t0, nil)
	s.Arm(tm)
	f.Advance(0)
	select {
	case <-tm.C():
	default:
		t.Fatal("overdue job must fire immediately")
	}
}

func TestJitterBounds(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	base := 60 * time.Second
	lo, hi := time.Duration(float64(base)*0.9), time.Duration(float64(base)*1.1)
	var sawLow, sawHigh bool
	for i := 0; i < 10000; i++ {
		d := Jitter(base, 10, r)
		if d < lo || d > hi {
			t.Fatalf("out of bounds: %v", d)
		}
		if d < base-5*time.Second {
			sawLow = true
		}
		if d > base+5*time.Second {
			sawHigh = true
		}
	}
	if !sawLow || !sawHigh {
		t.Fatal("jitter not spread on both sides")
	}
}

func TestJitterDeterministic(t *testing.T) {
	a := rand.New(rand.NewSource(42))
	b := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		if Jitter(time.Minute, 10, a) != Jitter(time.Minute, 10, b) {
			t.Fatal("not deterministic")
		}
	}
}

func TestJitterZeroPct(t *testing.T) {
	if Jitter(time.Minute, 0, nil) != time.Minute {
		t.Fatal("pct=0 must return base")
	}
}

func TestWorstCase(t *testing.T) {
	if got := WorstCase(60*time.Second, 10); got != 66*time.Second {
		t.Fatalf("%v", got)
	}
	if WorstCase(time.Minute, 0) != time.Minute {
		t.Fatal("pct 0")
	}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 1000; i++ {
		if Jitter(time.Minute, 10, r) > WorstCase(time.Minute, 10) {
			t.Fatal("exceeds worst case")
		}
	}
}
