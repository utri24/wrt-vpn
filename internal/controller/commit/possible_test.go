package commit

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"
)

func set(tags ...string) Set {
	s := Set{}
	for _, t := range tags {
		s[t] = true
	}
	return s
}

func sameSet(a, b Set) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func TestMayWrite(t *testing.T) {
	rq := Request{
		Balancers: map[string]string{NetTCP: "bt", NetCtl: "bc"},
		Want:      map[string]string{NetTCP: "a", NetCtl: "b", NetUDP: "a"},
		Writable:  map[string]bool{"a": true, "b": true},
	}
	ro := rq
	ro.Writable = nil
	unw := rq
	unw.Writable = map[string]bool{"a": true}
	nowant := rq
	nowant.Want = map[string]string{NetTCP: ""}
	rows := []struct {
		name string
		prev Set
		rq   Request
		net  string
		exp  Set
	}{
		{"writable want is added", set("x"), rq, NetTCP, set("x", "a")},
		{"read-only sync", set("x"), ro, NetTCP, set("x")},
		{"want not in this generation", set("x"), unw, NetCtl, set("x")},
		{"unmanaged net", set("x"), rq, NetUDP, set("x")},
		{"no want", set("x"), nowant, NetTCP, set("x")},
		{"nil set", nil, rq, NetCtl, set("b")},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			in := map[string]bool{}
			for k := range r.prev {
				in[k] = true
			}
			if got := MayWrite(r.prev, r.rq, r.net); !sameSet(got, r.exp) {
				t.Fatalf("got %v, want %v", got, r.exp)
			}
			if !sameSet(r.prev, in) {
				t.Fatalf("input mutated: %v, was %v", r.prev, in)
			}
		})
	}
}

func TestSettle(t *testing.T) {
	tg := func(s string) Fact { return Fact{Kind: Tag, Tag: s} }
	none, unk := Fact{Kind: None}, Fact{Why: "readback-failed"}
	res := func(f, b Fact, ws ...Write) *Result {
		return &Result{Facts: map[string]Fact{NetCtl: f}, Before: map[string]Fact{NetCtl: b}, Writes: ws}
	}
	rows := []struct {
		name string
		prev Set
		res  *Result
		exp  Set
	}{
		{"a: lost result", set("p", "u"), nil, set("p", "u")},
		{"a: generation changed", set("p", "u"), &Result{GenChanged: true, Facts: map[string]Fact{NetCtl: unk}}, set("p", "u")},
		{"a: no fact for the net", set("p"), &Result{Facts: map[string]Fact{NetTCP: tg("z")}}, set("p")},
		{"b: final tag shrinks", set("p", "u"), res(tg("p"), tg("p")), set("p")},
		{"b: read-back confirmed", set("p", "u"), res(tg("u"), tg("p"), Write{NetCtl, "u", nil, true}), set("u")},
		{"c: BLOCKER read-back failed after a pre-write read",
			set("p", "u"), res(unk, tg("p"), Write{NetCtl, "u", nil, false}), set("p", "u")},
		{"c: failed write, read-back lost", set("p", "u"), res(unk, tg("p"), Write{NetCtl, "u", errFault, false}), set("p", "u")},
		{"c: drops a stale tag", set("old", "u"), res(unk, tg("p"), Write{NetCtl, "u", nil, false}), set("p", "u")},
		{"c: a write of another net is not ours", set("p"), res(unk, tg("p"), Write{NetTCP, "z", nil, false}), set("p")},
		{"d: None does not shrink", set("u"), res(none, none), set("u")},
		{"d: nothing known before", set("u"), res(unk, unk, Write{NetCtl, "u", nil, false}), set("u")},
		{"d: None before, read-back failed", set("u"), res(unk, none, Write{NetCtl, "u", nil, false}), set("u")},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			in := map[string]bool{}
			for k := range r.prev {
				in[k] = true
			}
			if got := Settle(r.prev, r.res, NetCtl); !sameSet(got, r.exp) {
				t.Fatalf("got %v, want %v", got, r.exp)
			}
			if !sameSet(r.prev, in) {
				t.Fatalf("input mutated: %v, was %v", r.prev, in)
			}
		})
	}
}

// resetRun clears the per-run bookkeeping of the fake so one fake can serve a
// sequence of runs (the real overrides and the generation carry over).
func (f *fake) resetRun() {
	f.rpcs, f.gchecks, f.used, f.usedF5 = 0, 0, 0, false
	f.lastGen, f.restarted, f.visible, f.finalBad = false, false, false, false
	f.overrides, f.anyReadOK = 0, false
	f.calls = nil
	f.firstRead, f.initFail = map[string]*string{}, map[string]bool{}
}

// TestExhaustivePossibleSet walks sequences of runs (the first and two
// follow-ups, with changing wants) through every fault choice of each run and
// every "result lost" choice, carrying one Set per net exactly as the owner
// does: MayWrite before each run, Settle (or nothing, when the result is lost)
// after it. After every run: for every net that was read successfully at least
// once, a non-empty real override is in the set.
func TestExhaustivePossibleSet(t *testing.T) {
	start := time.Now()
	tvals, uvals := []string{"", "a"}, []string{"a"}
	// Fault budget per run (faults F1-F3 allowed = 2 - used): the first run gets
	// the full model; the second may still see a restart or an unreadable
	// generation; the third is clean (it shows how the set shrinks on reads).
	budget := []int{0, 2, 2}
	w1 := [][3]string{{"a", "a", "b"}, {"direct", "direct", "a"}}
	w2 := [][3]string{{"b", "", "a"}}
	w3 := [][3]string{{"direct", "direct", "a"}}
	writables := []map[string]bool{fullW, {"direct": true, "a": true}}
	var cases, runs, fails, lostChoices int
	report := func(msg string, args ...any) {
		fails++
		if fails <= 10 {
			t.Errorf(msg, args...)
		}
	}
	for _, it := range tvals {
		for _, iu := range uvals {
			for _, ic := range []string{"", "a"} {
				for _, a := range w1 {
					for _, b := range w2 {
						for _, c := range w3 {
							for wi, wr := range writables {
								wants := [][3]string{a, b, c}
								var script []int
								for {
									cases++
									f := newFake(it, iu, ic)
									f.ch = &chooser{script: script}
									f.canWrite, f.writable = wr != nil, wr
									sets := map[string]Set{}
									read := map[string]bool{}
									ownerGen := f.gen
									for ri, want := range wants {
										f.resetRun()
										f.used = budget[ri]
										if ri == 2 {
											f.f4, f.usedF5 = true, true
										}
										f.runGen = ownerGen
										rq := mkReq(f, want, wr)
										for _, n := range allNets {
											sets[n] = MayWrite(sets[n], rq, n)
										}
										res := Run(context.Background(), f.deps(true), rq)
										runs++
										if m := f.lastCallMsg(); m != "" {
											report("%s", m)
										}
										lost := f.ch.pick(2) == 1
										if lost {
											lostChoices++
										}
										for _, n := range allNets {
											if lost {
												sets[n] = Settle(sets[n], nil, n)
												continue
											}
											sets[n] = Settle(sets[n], &res, n)
											if res.Facts[n].Kind != Unknown || res.Before[n].Kind != Unknown {
												read[n] = true
											}
										}
										if !lost && res.GenChanged {
											g, _ := strconv.Atoi(res.LiveGen)
											ownerGen = g
										}
										if len(f.viol) > 0 {
											report("violation %s", f.viol[0])
										}
										for _, n := range allNets {
											if real := f.ov[balName[n]]; read[n] && real != "" && !sets[n][real] {
												report("run %d net %s: real override %q not in %v (init=%q,%q,%q wants=%v wmode=%d lost=%v faults=%v)",
													ri+1, n, real, sets[n], it, iu, ic, wants, wi, lost, f.ch.taken)
											}
										}
									}
									if script = f.ch.next(); script == nil {
										break
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if cases < 10000 {
		t.Errorf("only %d cases: the model shrank", cases)
	}
	t.Logf("%d cases, %d runs (%d with a lost result), %d failures, %v", cases, runs, lostChoices, fails, time.Since(start))
	_ = fmt.Sprint
}
