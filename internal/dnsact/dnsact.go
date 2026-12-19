// Package dnsact decides, and carries out, every change to dnsmasq's servers
// file and every SIGHUP the DNS tier selector sends. One planner over three
// facts (what is wanted, what the file holds, what dnsmasq loaded) and one
// reload limiter replace the separate write, retry, make-safe and reapply
// paths, so no path can forget a rule that another one keeps (the rules are
// invariants DI1, DI6, DI7, DI10, DI11 and DI15 in fleet-dns-invariants.md).
//
// dnsmasq is told to reload (SIGHUP) only a file whose content is known: after a
// full successful write or a successful truncate. A write that leaves the file
// unknown sends no SIGHUP; dnsmasq keeps the set it has and the write is retried
// on every later call.
//
// The package does no I/O and reads no clock: the caller passes the time and
// an IO to act through.
package dnsact

import (
	"slices"
	"strings"
	"time"
)

// StreakMin is how many consecutive reconciliations must see the same strict
// subset of the file's servers before it counts as evidence (it may be a dump
// that lost its tail, DI10).
const StreakMin = 3

// Action is what Plan wants done.
type Action int

const (
	// None: nothing to do.
	None Action = iota
	// Write: the file is unknown or is not the target: write the target in one
	// call, then reload if the file is known afterwards. Never rate limited: an
	// unknown file is retried every call.
	Write
	// Correct: the file is the target but dnsmasq loaded something else:
	// rewrite the target, then reload.
	Correct
	// Empty: a write failed while the file may hold plaintext (a failed write of
	// the rescue set may leave one line of it): truncate it to nothing (no
	// upstream is safe); if that works the empty file is known and is reloaded.
	Empty
)

// Input is everything Plan looks at. Server sets are sorted.
type Input struct {
	Target    []string // the server set of the committed tier
	FileKnown bool
	File      []string // the last full write, when FileKnown

	LoadedKnown     bool
	Loaded          []string // the accepted dump, when LoadedKnown
	LoadedPlain     bool     // Loaded holds a plaintext address that File does not
	TargetPlain     bool     // the target is the plaintext (rescue) set
	SubsetStreak    int      // consecutive reconciliations with the same strict subset
	SinceReload     time.Duration
	SinceCorrect    time.Duration // since the last call in which Plan returned Correct
	CorrectiveEvery time.Duration // 60 s: the limiter of corrective reloads
	PlainEvery      time.Duration // the shorter wait after a reload when plaintext is loaded outside rescue
}

// Plan returns Write or Correct or None; the caller turns a failed Write into
// Empty (see Actuator.Run).
//
// Rules, in order:
//  1. an unknown file, or a file that is not the target: Write.
//  2. the file is the target and an accepted dump differs from it:
//     - plaintext loaded while the target is not rescue: Correct iff
//     SinceReload >= PlainEvery and SinceCorrect >= CorrectiveEvery (the wait
//     after a write's reload is short, repeated corrections are not: a
//     plaintext server= line of dnsmasq's own config survives every reload);
//     - any other address outside the file, or the same strict subset
//     StreakMin times: Correct iff SinceReload >= CorrectiveEvery;
//     - a strict subset below the streak: None (the state is unverified).
//  3. otherwise None.
func Plan(in Input) Action {
	if !in.FileKnown || !slices.Equal(in.File, in.Target) {
		return Write
	}
	if !in.LoadedKnown || slices.Equal(in.Loaded, in.File) {
		return None
	}
	switch {
	case in.LoadedPlain && !in.TargetPlain:
		if in.SinceReload >= in.PlainEvery && in.SinceCorrect >= in.CorrectiveEvery {
			return Correct
		}
	case !subset(in.Loaded, in.File) || in.SubsetStreak >= StreakMin:
		if in.SinceReload >= in.CorrectiveEvery {
			return Correct
		}
	}
	return None
}

// subset: every member of a is in b (both sorted).
func subset(a, b []string) bool {
	for _, x := range a {
		if _, ok := slices.BinarySearch(b, x); !ok {
			return false
		}
	}
	return true
}

// Set is one server set: what is written to the file.
type Set struct {
	Name  string   // the tier; "" is the empty file
	Keys  []string // sorted addr#port keys
	Plain bool     // holds a plaintext (rescue) address
}

// IO is what the actuator acts through.
type IO interface {
	// Invalidate publishes that the file is about to change (verification is
	// void); it runs before the first write of a call.
	Invalidate()
	// Write replaces the whole file in one call; the empty Set truncates it.
	Write(s Set) error
	// Reload sends SIGHUP; its status proves nothing about what was loaded.
	Reload() error
}

// Config sets the limiters and says which addresses are plaintext.
type Config struct {
	CorrectiveEvery time.Duration
	PlainEvery      time.Duration
	Plain           func(addr string) bool
}

// Result reports one Run.
type Result struct {
	Action    Action // what was done (Empty replaces a Write that failed)
	WriteErr  error  // the write of the target
	EmptyErr  error  // the truncate after a failed write
	Reloaded  bool
	ReloadErr error
}

// Actuator holds the facts. Not safe for concurrent use.
type Actuator struct {
	cfg Config

	fileKnown bool
	file      Set
	mayPlain  bool

	loadedKnown bool
	loaded      []string
	fresh       bool // loaded came from the reconciliation that is being acted on, not an earlier one

	streak    int
	streakKey string

	lastReload  time.Time
	haveReload  bool
	lastCorrect time.Time
	haveCorrect bool
	epoch       int
}

// New returns an Actuator that knows nothing: the file is unknown (the first
// call writes it), may hold plaintext (a previous process may have left the
// rescue set) and nothing has been loaded or reloaded.
func New(cfg Config) *Actuator { return &Actuator{cfg: cfg, mayPlain: true} }

// Epoch counts the write and reload attempts. A collector reads it when it
// starts; Observe drops its dump if the epoch has moved (the dump would predate
// the last attempt).
func (a *Actuator) Epoch() int { return a.epoch }

// FileKnown reports whether the file is known to hold File (a full successful
// write); File is the set written. The empty set is known after a truncate.
func (a *Actuator) FileKnown() bool { return a.fileKnown }

// File is the set of the last full write (zero before the first).
func (a *Actuator) File() Set { return a.file }

// Dirty: the file is unknown or is not target.
func (a *Actuator) Dirty(target Set) bool {
	return !a.fileKnown || !slices.Equal(a.file.Keys, target.Keys)
}

// Verified: the accepted dump is exactly the set of the known, non-empty file.
func (a *Actuator) Verified() bool {
	return a.fileKnown && len(a.file.Keys) > 0 && a.loadedKnown && slices.Equal(a.loaded, a.file.Keys)
}

// Streak is the number of consecutive reconciliations that saw the same strict
// subset of the file.
func (a *Actuator) Streak() int { return a.streak }

// Observe records the dump of a reconciliation that began at epoch. ok is
// false when the reconciliation produced no usable dump (no process, timeout,
// PID change, unreadable or incomplete log): that makes loaded unknown and
// ends the subset streak. It reports whether the observation was current.
func (a *Actuator) Observe(epoch int, ok bool, loaded []string) bool {
	if epoch != a.epoch {
		return false
	}
	a.fresh = true
	prevN, prevKey := a.streak, a.streakKey
	a.loadedKnown, a.loaded = false, nil
	a.streak, a.streakKey = 0, ""
	if !ok {
		return true
	}
	a.loadedKnown, a.loaded = true, slices.Sorted(slices.Values(loaded))
	if a.fileKnown && len(a.loaded) < len(a.file.Keys) && subset(a.loaded, a.file.Keys) {
		a.streakKey = strings.Join(a.loaded, ",")
		a.streak = 1
		if a.streakKey == prevKey {
			a.streak = prevN + 1
		}
	}
	return true
}

// Run asks Plan what to do for target (clock is read at the start, and again
// after the I/O to stamp the limiters) and does it, always in the same
// order: invalidate, write (one call), on a failed write while the file may hold
// plaintext truncate it, then reload IF AND ONLY IF the file is known at the end
// of the call (the write or the truncate succeeded). Telling dnsmasq to load a
// file we cannot vouch for is never better than leaving it alone.
//
// The accepted dump counts only in the call that follows its Observe: a
// corrective reload is decided on a reconciliation, never on a dump that an
// earlier round left behind (dnsmasq may have been replaced since).
func (a *Actuator) Run(clock func() time.Time, target Set, io IO) Result {
	now := clock() // the waits are measured from the end of the previous attempt to here
	since := time.Duration(1<<62 - 1)
	if a.haveReload {
		since = now.Sub(a.lastReload)
	}
	sinceCorrect := time.Duration(1<<62 - 1)
	if a.haveCorrect {
		sinceCorrect = now.Sub(a.lastCorrect)
	}
	known := a.loadedKnown && a.fresh // a dump older than the call may describe a dnsmasq that is gone
	a.fresh = false
	in := Input{
		Target: target.Keys, FileKnown: a.fileKnown, File: a.file.Keys,
		LoadedKnown: known, Loaded: a.loaded, TargetPlain: target.Plain, SubsetStreak: a.streak,
		SinceReload: since, SinceCorrect: sinceCorrect, CorrectiveEvery: a.cfg.CorrectiveEvery, PlainEvery: a.cfg.PlainEvery,
	}
	if known && a.cfg.Plain != nil {
		for _, k := range a.loaded {
			if _, ok := slices.BinarySearch(a.file.Keys, k); !ok && a.cfg.Plain(k) {
				in.LoadedPlain = true
			}
		}
	}
	res := Result{Action: Plan(in)}
	if res.Action == None {
		return res
	}
	a.epoch++
	a.loadedKnown, a.loaded = false, nil
	corrected := res.Action == Correct
	if !corrected { // a correction rewrites the same file: the streak is about that file
		a.streak, a.streakKey = 0, ""
	}
	io.Invalidate()
	res.WriteErr = io.Write(target)
	if target.Plain {
		a.mayPlain = true
	}
	if res.WriteErr == nil {
		a.fileKnown, a.file = true, target
		if !target.Plain {
			a.mayPlain = false
		}
	} else {
		a.fileKnown = false // the in-place write may have cut the file
		if a.mayPlain {
			res.Action = Empty
			if res.EmptyErr = io.Write(Set{}); res.EmptyErr == nil {
				a.fileKnown, a.file, a.mayPlain = true, Set{}, false
			}
		}
	}
	if !a.fileKnown {
		// Neither the write nor the truncate worked: the file may be empty or cut
		// (a full /tmp leaves it empty) and a reload would make dnsmasq drop an
		// upstream set that still works. dnsmasq keeps what it has.
		if corrected {
			a.lastCorrect, a.haveCorrect = clock(), true
		}
		return res
	}
	res.ReloadErr = io.Reload()
	res.Reloaded = true
	end := clock() // after the publication, the write and the reload's own lookups
	a.lastReload, a.haveReload = end, true
	if corrected {
		a.lastCorrect, a.haveCorrect = end, true
	}
	return res
}
