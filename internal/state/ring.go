package state

import (
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/clock"
)

// Event kinds.
const (
	KindProbe    = "probe"
	KindSwitch   = "switch"
	KindRecovery = "recovery"
	KindFailOpen = "fail-open"
	KindError    = "error"
	KindUtri     = "utri"
	KindCtl      = "ctl"
	KindGap      = "gap"
	// KindInfo marks routine, non-alerting state reports (a verdict turning
	// healthy, a stale-result summary).
	KindInfo = "info"
)

// DefaultRingSize is the default event ring capacity.
const DefaultRingSize = 512

// Event is one structured controller event.
type Event struct {
	Seq    uint64    `json:"seq"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Net    string    `json:"net,omitempty"`
	Path   string    `json:"path,omitempty"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Class  string    `json:"class,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Ring is a bounded, thread-safe event ring. Sequence numbers are monotonic
// per instance and start at 1.
type Ring struct {
	mu       sync.Mutex
	clk      clock.Clock
	instance string
	buf      []Event // oldest first, len <= cap
	size     int
	next     uint64
	overflow int64
}

// NewRing makes a ring for a controller instance. size <= 0 means 512.
func NewRing(clk clock.Clock, instance string, size int) *Ring {
	if size <= 0 {
		size = DefaultRingSize
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &Ring{clk: clk, instance: instance, size: size, next: 1}
}

// Instance returns the instance id the sequence numbers belong to.
func (r *Ring) Instance() string { return r.instance }

// Add stamps ev with the next sequence number (and the time when ev.At is
// zero), stores it and returns the stored event. The oldest event is dropped,
// and the overflow counter bumped, when the ring is full.
func (r *Ring) Add(ev Event) Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev.Seq = r.next
	r.next++
	if ev.At.IsZero() {
		ev.At = r.clk.Now()
	}
	if len(r.buf) >= r.size {
		copy(r.buf, r.buf[1:])
		r.buf = r.buf[:len(r.buf)-1]
		r.overflow++
	}
	r.buf = append(r.buf, ev)
	return ev
}

// Overflow returns how many events were discarded for lack of room.
func (r *Ring) Overflow() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.overflow
}

// Since returns the events after seq for instance. gap is true when the
// instance differs (the whole ring is returned) or the cursor fell behind the
// oldest retained event (events were lost). firstSeq is the oldest retained
// sequence number, 0 for an empty ring.
func (r *Ring) Since(instance string, seq uint64) (events []Event, gap bool, firstSeq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) > 0 {
		firstSeq = r.buf[0].Seq
	}
	if instance != r.instance {
		return append([]Event(nil), r.buf...), true, firstSeq
	}
	if firstSeq != 0 && seq+1 < firstSeq {
		gap = true
	}
	for _, e := range r.buf {
		if e.Seq > seq {
			events = append(events, e)
		}
	}
	return events, gap, firstSeq
}

// view is a consistent copy of the ring for events.json.
func (r *Ring) view() eventsFile {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := eventsFile{V: SchemaVersion, Instance: r.instance, Overflow: r.overflow, Events: append([]Event{}, r.buf...)}
	if len(r.buf) > 0 {
		f.FirstSeq = r.buf[0].Seq
		f.LastSeq = r.buf[len(r.buf)-1].Seq
	}
	return f
}

type eventsFile struct {
	V        int     `json:"v"`
	Instance string  `json:"instance"`
	FirstSeq uint64  `json:"first_seq"`
	LastSeq  uint64  `json:"last_seq"`
	Overflow int64   `json:"overflow"`
	Events   []Event `json:"events"`
}
