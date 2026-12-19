package dnsact

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The exhaustive model: a real servers file and a real dnsmasq (what it
// loaded), an Actuator driving them, and every combination of start state,
// target sequence and at most two faults. After the faulty steps the run goes
// on without faults until the world agrees with the target.

const (
	stepEvery    = 5 * time.Second
	faultySteps  = 4
	targetSteps  = 3
	convergeBy   = 13 // steps after the last fault: one 60 s wait (12 steps) and the Correct itself
	idleAfterOK  = 3
	maxRunsFloor = 300000
)

// The real contents. cut is the first line of the rescue file, a write that
// failed after one line.
var contents = map[string][]string{
	"T": tun,
	"D": dir,
	"R": res,
	"C": res[:1],
	"E": nil,
}

var contentNames = []string{"T", "D", "R", "C", "E"}

// plainEvery is the limiter of a correction of plaintext loaded outside rescue.
// With 60 s (no exemption, the spec as first written) the model finds the case
// in TestSpecRulesAsWrittenLeakPlaintext.
var plainEvery = 2 * time.Second

type fault int

const (
	fOpenFail  fault = iota // the write fails and leaves the old content
	fEmptyFail              // the write fails and leaves an empty file
	fCutFail                // the write fails after its first line
	fHupLost                // SIGHUP lost
	fBounce                 // dnsmasq restarted before the dump: it loads the file
	fDumpGone               // the dump is unreadable
	fTailLost               // the dump lost its last server line
	fLate                   // the dump is delivered after the actuation
	fNoRecon                // no reconciliation this step (a round alone calls the actuator)
	numFaults
)

var faultName = []string{"open-fail", "empty-fail", "cut-fail", "hup-lost", "bounce", "dump-gone", "tail-lost", "late-dump", "no-recon"}

type slot struct {
	step int
	f    fault
}

type world struct {
	file, loaded []string
	ord          int // every write, reload and dump gets the next ordinal
	attemptOrd   int // the last write or reload attempt
	lastReload   time.Time
	haveReload   bool
	lastCorrect  time.Time
	haveCorrect  bool
	events       []string
	taint        bool // the accepted dump lost its tail: the claimed loaded set differs from the real one
}

func plainAddr(a string) bool { return !strings.HasPrefix(a, "127.0.0.1#") }

func hasPlain(set []string) bool {
	for _, a := range set {
		if plainAddr(a) {
			return true
		}
	}
	return false
}

type modelIO struct {
	w      *world
	now    time.Time
	faults []fault // this step's, popped by the call they hit
	writes int
}

func (m *modelIO) take(ks ...fault) (fault, bool) {
	for i, f := range m.faults {
		if slices.Contains(ks, f) {
			m.faults = slices.Delete(slices.Clone(m.faults), i, i+1)
			return f, true
		}
	}
	return 0, false
}

func (m *modelIO) Invalidate() { m.w.events = append(m.w.events, "invalidate") }

func (m *modelIO) Write(s Set) error {
	m.w.ord++
	m.w.attemptOrd = m.w.ord
	m.w.events = append(m.w.events, "write")
	m.writes++
	switch f, ok := m.take(fOpenFail, fEmptyFail, fCutFail); {
	case !ok:
		m.w.file = slices.Clone(s.Keys)
		return nil
	case f == fOpenFail:
	case f == fEmptyFail:
		m.w.file = nil
	case f == fCutFail:
		m.w.file = slices.Clone(s.Keys[:min(1, len(s.Keys))])
	}
	return errors.New("write failed")
}

func (m *modelIO) Reload() error {
	m.w.ord++
	m.w.attemptOrd = m.w.ord
	m.w.events = append(m.w.events, "reload")
	m.w.lastReload, m.w.haveReload = m.now, true
	if _, lost := m.take(fHupLost); !lost {
		m.w.loaded = slices.Clone(m.w.file)
	}
	return nil
}

type runStats struct {
	runs, steps, maxConverge int
	worst                    string
}

// runOne plays one run and returns "" or the first violation.
func runOne(file0, loaded0 string, targets [targetSteps]Set, slots []slot, st *runStats) string {
	w := &world{file: contents[file0], loaded: contents[loaded0]}
	a := New(Config{CorrectiveEvery: time.Minute, PlainEvery: plainEvery, Plain: plainAddr})
	now := time.Unix(1_000_000, 0)
	lastFault := -1
	for _, s := range slots {
		lastFault = max(lastFault, s.step)
	}
	var tg Set
	for step := 0; ; step++ {
		var fs []fault
		for _, s := range slots {
			if s.step == step {
				fs = append(fs, s.f)
			}
		}
		if step < targetSteps {
			tg = targets[step]
		}
		now = now.Add(stepEvery)
		if v := oneStep(w, a, now, tg, fs, step, st); v != "" {
			return fmt.Sprintf("step %d (%s): %s", step, trace(w), v)
		}
		if step >= faultySteps && step > lastFault {
			if worldAgrees(w, tg) {
				// stays quiet
				for i := 0; i < idleAfterOK; i++ {
					now = now.Add(stepEvery)
					before := w.attemptOrd
					if v := oneStep(w, a, now, tg, nil, step+1+i, st); v != "" {
						return fmt.Sprintf("idle step: %s", v)
					}
					if w.attemptOrd != before {
						return "acted on a converged world"
					}
				}
				n := step - max(lastFault, faultySteps-1)
				if n > st.maxConverge {
					st.maxConverge = n
					st.worst = fmt.Sprintf("file0=%s loaded0=%s targets=%v slots=%v", file0, loaded0, names(targets), slotNames(slots))
				}
				return ""
			}
			if step-max(lastFault, faultySteps-1) > convergeBy {
				return fmt.Sprintf("not converged %d steps after the last fault: file %v loaded %v target %s", convergeBy, w.file, w.loaded, tg.Name)
			}
		}
	}
}

func worldAgrees(w *world, tg Set) bool {
	return slices.Equal(w.file, tg.Keys) && slices.Equal(w.loaded, tg.Keys)
}

func oneStep(w *world, a *Actuator, now time.Time, tg Set, fs []fault, step int, st *runStats) string {
	st.steps++
	w.events = nil
	has := func(f fault) bool { return slices.Contains(fs, f) }
	if has(fBounce) {
		w.ord++
		w.attemptOrd = w.ord // a new process: nothing before it is evidence
		w.loaded = slices.Clone(w.file)
	}
	// The dump of this step.
	epoch := a.Epoch()
	w.ord++
	dumpOrd := w.ord
	dump := slices.Clone(w.loaded)
	if has(fTailLost) && len(dump) > 0 {
		dump = dump[:len(dump)-1]
	}
	accepted := false
	if !has(fLate) && !has(fNoRecon) {
		accepted = a.Observe(epoch, !has(fDumpGone), dump)
		if accepted {
			w.taint = has(fTailLost)
		}
		if accepted && dumpOrd < w.attemptOrd {
			return "accepted a dump older than the last write or reload attempt"
		}
	}
	if v := factsTrue(w, a, w.taint); v != "" {
		return "before Run: " + v
	}
	// plaintext containment (d): loaded plaintext, target not rescue, nothing
	// goes wrong in this call.
	// Two corrections are 60 s apart without exception, so a leak that a
	// correction's own lost SIGHUP left behind waits for the next minute.
	leak := hasPlain(w.loaded) && !tg.Plain && len(fs) == 0 && !(w.haveCorrect && now.Sub(w.lastCorrect) < time.Minute)
	wasKnown := a.FileKnown()
	loadedBefore, loadedKnownBefore := a.loaded, a.loadedKnown
	fileBefore := a.File().Keys
	reloadsBefore := reloadCount(w)
	io := &modelIO{w: w, now: now, faults: fs}
	sinceReload := time.Duration(1 << 62)
	if w.haveReload {
		sinceReload = now.Sub(w.lastReload)
	}
	r := a.Run(func() time.Time { return now }, tg, io)
	if has(fLate) {
		if a.Observe(epoch, !has(fDumpGone), dump) {
			if dumpOrd < w.attemptOrd {
				return "accepted a late dump that predates a write or reload"
			}
			w.taint = has(fTailLost)
		}
	}
	// (a) a reload attempt is made in a call iff the file is known at its end
	// (the write or the truncate worked); a write that leaves the file unknown
	// sends no SIGHUP.
	if reloaded := reloadCount(w) > reloadsBefore; io.writes > 0 && reloaded != a.FileKnown() {
		return fmt.Sprintf("reload=%v but the file is known=%v at the end of the call: %v", reloaded, a.FileKnown(), w.events)
	} else if io.writes == 0 && reloaded {
		return fmt.Sprintf("reload without a write: %v", w.events)
	}
	if (r.Action != None) != (io.writes > 0) {
		return fmt.Sprintf("action %v but events %v", r.Action, w.events)
	}
	// (b) Correct needs a known file, evidence and the limiters: two Corrects at
	// least 60 s apart without exception; at least 60 s after the previous
	// reload of any kind, except plaintext loaded outside rescue (plainEvery).
	if planned := a.haveCorrect && a.lastCorrect.Equal(now); planned {
		if !wasKnown || !loadedKnownBefore {
			return "Correct with an unknown file or no dump"
		}
		if !accepted {
			return "Correct on a dump that no reconciliation of this step produced"
		}
		limit := time.Minute
		if hasPlainOutside(loadedBefore, fileBefore) && !tg.Plain {
			limit = plainEvery
		}
		if sinceReload < limit {
			return fmt.Sprintf("Correct %v after a reload (limit %v)", sinceReload, limit)
		}
		if w.haveCorrect && now.Sub(w.lastCorrect) < time.Minute {
			return fmt.Sprintf("two Corrects %v apart", now.Sub(w.lastCorrect))
		}
		w.lastCorrect, w.haveCorrect = now, true
		if slices.Equal(w.file, tg.Keys) && slices.Equal(loadedBefore, fileBefore) && !has(fHupLost) && !has(fOpenFail) && !has(fEmptyFail) && !has(fCutFail) {
			return "Correct on a verified file"
		}
	}
	// (d) plaintext containment.
	if leak {
		if r.Action == None || hasPlain(w.file) || hasPlain(w.loaded) {
			return fmt.Sprintf("plaintext survived a fault-free call: action %v, file %v loaded %v", r.Action, w.file, w.loaded)
		}
	}
	if v := factsTrue(w, a, w.taint); v != "" {
		return "after Run: " + v
	}
	return ""
}

func reloadCount(w *world) int {
	n := 0
	for _, e := range w.events {
		if e == "reload" {
			n++
		}
	}
	return n
}

func hasPlainOutside(loaded, file []string) bool {
	for _, k := range loaded {
		if plainAddr(k) && !slices.Contains(file, k) {
			return true
		}
	}
	return false
}

// factsTrue: what the Actuator claims to know is what is real.
func factsTrue(w *world, a *Actuator, tailLost bool) string {
	if a.FileKnown() && !slices.Equal(a.File().Keys, w.file) {
		return fmt.Sprintf("file claimed %v, real %v", a.File().Keys, w.file)
	}
	if !a.mayPlain && hasPlain(w.file) {
		return fmt.Sprintf("claims no plaintext in the file, real %v", w.file)
	}
	if l, ok := a.loaded, a.loadedKnown; ok && !tailLost && !slices.Equal(l, w.loaded) {
		return fmt.Sprintf("loaded claimed %v, real %v", l, w.loaded)
	}
	return ""
}

func trace(w *world) string { return strings.Join(w.events, ",") }

func names(t [targetSteps]Set) []string {
	var o []string
	for _, s := range t {
		o = append(o, s.Name)
	}
	return o
}

func slotNames(ss []slot) []string {
	var o []string
	for _, s := range ss {
		o = append(o, fmt.Sprintf("%d:%s", s.step, faultName[s.f]))
	}
	return o
}

func allSlots() []slot {
	var o []slot
	for s := 0; s < faultySteps; s++ {
		for f := fault(0); f < numFaults; f++ {
			o = append(o, slot{s, f})
		}
	}
	return o
}

func TestExhaustiveModel(t *testing.T) {
	start := time.Now()
	targetSets := []Set{setT, setD, setR}
	slots := allSlots()
	var combos [][]slot
	combos = append(combos, nil)
	for i := range slots {
		combos = append(combos, []slot{slots[i]})
		for j := i + 1; j < len(slots); j++ {
			combos = append(combos, []slot{slots[i], slots[j]})
		}
	}
	var st runStats
	bad := 0
	for _, f0 := range contentNames {
		for _, l0 := range contentNames {
			for _, t0 := range targetSets {
				for _, t1 := range targetSets {
					for _, t2 := range targetSets {
						tg := [targetSteps]Set{t0, t1, t2}
						for _, c := range combos {
							st.runs++
							if v := runOne(f0, l0, tg, c, &st); v != "" {
								if bad++; bad <= 5 {
									t.Errorf("file0=%s loaded0=%s targets=%v faults=%v: %s", f0, l0, names(tg), slotNames(c), v)
								}
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d runs, %d steps, in %v; slowest convergence %d steps after the last fault (%s)", st.runs, st.steps, time.Since(start).Round(time.Millisecond), st.maxConverge, st.worst)
	if bad > 0 {
		t.Fatalf("%d runs violated an assertion", bad)
	}
	if st.runs < maxRunsFloor {
		t.Fatalf("only %d runs", st.runs)
	}
}

// With the plain 60 s limiter for every correction the plaintext containment
// assertion fails: SIGHUP lost on the write that leaves rescue keeps the rescue
// servers loaded for the whole minute. This is the minimal case behind the
// PlainEvery rule of Plan.
func TestSpecRulesAsWrittenLeakPlaintext(t *testing.T) {
	plainEvery = time.Minute
	defer func() { plainEvery = 2 * time.Second }()
	var st runStats
	tg := [targetSteps]Set{setR, setT, setT}
	v := runOne("E", "E", tg, []slot{{1, fHupLost}}, &st)
	if !strings.Contains(v, "plaintext survived") && !strings.Contains(v, "plaintext") {
		t.Fatalf("expected the plaintext assertion to fail with a 60 s limiter, got %q", v)
	}
	t.Logf("minimal failing case: start empty, targets rescue, tunnel; SIGHUP lost at step 1: %s", v)
}
