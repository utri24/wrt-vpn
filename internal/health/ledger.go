package health

import "time"

// ledgerSize bounds the ring of evidence entries per (net, path).
const ledgerSize = 64

type entry struct {
	at time.Time
	ok bool // a pass; otherwise a down result
}

// Ledger is the bounded evidence ring of one (net, path). Only passes and
// results that count as down (CountsAsDown) enter the ring; other classes only
// bump counters and become Latest. Skipped probes (no Add call) leave it
// untouched.
type Ledger struct {
	flakyMaxAge time.Duration
	ring        [ledgerSize]entry
	n           int // entries stored (<= ledgerSize)
	head        int // next write index
	last        Observation
	haveLast    bool
	latest      Observation // newest of any class
	haveLatest  bool
	counts      [numClasses]uint64
}

// NewLedger returns an empty ledger whose ratio window is flakyMaxAge.
func NewLedger(flakyMaxAge time.Duration) *Ledger {
	return &Ledger{flakyMaxAge: flakyMaxAge}
}

// Add records an observation. Every class bumps its counter and becomes
// Latest; only OK and down results enter the ring and become Last.
func (l *Ledger) Add(o Observation) {
	if o.Class < numClasses {
		l.counts[o.Class]++
	}
	l.latest, l.haveLatest = o, true
	if o.Class != ClassOK && !CountsAsDown(o) {
		return
	}
	l.ring[l.head] = entry{o.At, o.Class == ClassOK}
	l.head = (l.head + 1) % ledgerSize
	if l.n < ledgerSize {
		l.n++
	}
	l.last, l.haveLast = o, true
}

// at returns the i-th newest entry (0 = newest).
func (l *Ledger) at(i int) entry {
	return l.ring[(l.head-1-i+2*ledgerSize)%ledgerSize]
}

// Streak returns the number of trailing consecutive OK results and of trailing
// consecutive down results (ring entries only); at most one is non-zero. Age is not considered.
func (l *Ledger) Streak() (okStreak, failStreak int) {
	if l.n == 0 {
		return 0, 0
	}
	c := l.at(0).ok
	k := 0
	for k < l.n && l.at(k).ok == c {
		k++
	}
	if c {
		return k, 0
	}
	return 0, k
}

// PrevRun returns the length of the run of equal results that precedes the
// current trailing run (0 when the ring holds one run only).
func (l *Ledger) PrevRun() int {
	if l.n == 0 {
		return 0
	}
	c := l.at(0).ok
	k := 0
	for k < l.n && l.at(k).ok == c {
		k++
	}
	if k == l.n {
		return 0
	}
	c2, j := l.at(k).ok, k
	for j < l.n && l.at(j).ok == c2 {
		j++
	}
	return j - k
}

// Ratio returns the OK count and total count over entries younger than the
// flaky window (age <= flaky_max_age) relative to now.
func (l *Ledger) Ratio(now time.Time) (ok, n int) {
	for i := 0; i < l.n; i++ {
		e := l.at(i)
		if now.Sub(e.at) > l.flakyMaxAge {
			continue
		}
		n++
		if e.ok {
			ok++
		}
	}
	return ok, n
}

// Last returns the newest OK or down observation.
func (l *Ledger) Last() (Observation, bool) { return l.last, l.haveLast }

// Latest returns the newest observation of any class: a target, local or
// UDP-unknown result after a down streak means the path answered (or the
// probe could not judge) since.
func (l *Ledger) Latest() (Observation, bool) { return l.latest, l.haveLatest }

// Fresh reports whether the newest OK or down result is no older than maxAge.
// It does not say the result was a pass; check Last().Class for that.
func (l *Ledger) Fresh(now time.Time, maxAge time.Duration) bool {
	return l.haveLast && now.Sub(l.last.At) <= maxAge
}

// Count returns how many observations of class c were added (all classes).
func (l *Ledger) Count(c Class) uint64 {
	if c < numClasses {
		return l.counts[c]
	}
	return 0
}

// ResetWindow drops the ring and the last observation (a generation change
// invalidates old evidence) but keeps the cumulative counters.
func (l *Ledger) ResetWindow() {
	l.n, l.head, l.last, l.haveLast = 0, 0, Observation{}, false
	l.latest, l.haveLatest = Observation{}, false
}
