package commit

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// check returns "" or the first violated property of one finished Run.
func check(f *fake, res Result) string {
	if len(f.viol) > 0 {
		return f.viol[0] // I1, I6
	}
	if m := f.lastCallMsg(); m != "" {
		return m // I3: no RPC after the final generation check
	}
	if res.GenChanged != f.visible {
		return fmt.Sprintf("GenChanged=%v but restart visible=%v", res.GenChanged, f.visible)
	}
	if res.GenChanged {
		for _, n := range allNets {
			if fa := res.Facts[n]; fa.Kind != Unknown || fa.Why != "xray-restart" {
				return "fact after restart: " + n + " " + fstr(fa)
			}
		}
		if res.LiveGen != strconv.Itoa(f.gen) || res.Before != nil {
			return "LiveGen " + res.LiveGen + " or Before kept after a restart"
		}
		return ""
	}
	if f.finalBad || f.restarted {
		// The final check was unreadable (a restart that no readable check saw
		// implies it): no fact may be tied to one Xray process.
		if !f.finalBad {
			return "a restart nobody saw although the final check was readable"
		}
		for _, n := range allNets {
			if fa := res.Facts[n]; fa.Kind != Unknown || fa.Why != "gen-unreadable" {
				return "fact after an unreadable final check: " + n + " " + fstr(fa)
			}
		}
		if res.Before != nil {
			return "Before kept after an unreadable final check"
		}
		if len(res.Writes) != f.overrides {
			return fmt.Sprintf("%d Writes for %d Override calls", len(res.Writes), f.overrides)
		}
		return ""
	}
	// Before is honest: each Before fact is what the fake returned to that read.
	for _, n := range allNets {
		b, ok := res.Before[n]
		fr := f.firstRead[balName[n]]
		switch {
		case !ok:
			return "no Before fact for " + n
		case fr == nil && b.Kind != Unknown:
			return fmt.Sprintf("Before %s=%s but the initial read failed", n, fstr(b))
		case fr != nil && ((*fr == "" && b.Kind != None) || (*fr != "" && !(b.Kind == Tag && b.Tag == *fr))):
			return fmt.Sprintf("Before %s=%s but the first read returned %q", n, fstr(b), *fr)
		}
	}
	for _, n := range allNets {
		fa, real := res.Facts[n], f.ov[balName[n]]
		switch {
		case fa.Kind == Tag && (fa.Tag != real || f.pend[balName[n]]):
			return fmt.Sprintf("fact %s=%s but real %q (pending write %v)", n, fstr(fa), real, f.pend[balName[n]])
		case fa.Kind == None && (real != "" || f.pend[balName[n]]):
			return fmt.Sprintf("fact %s=N but real %q (pending write %v)", n, real, f.pend[balName[n]])
		case fa.Kind != Unknown && fa.At.IsZero():
			return "fact without time " + n
		}
	}
	if len(res.Writes) != f.overrides {
		return fmt.Sprintf("%d Writes for %d Override calls", len(res.Writes), f.overrides)
	}
	if res.ReadOKAt.IsZero() == f.anyReadOK {
		return "ReadOKAt does not match reads"
	}
	return ""
}

// l1 runs up to two fault-free syncs from the real state and reports whether
// every want is real and confirmed. Memoised on (real state, wants).
func l1(memo map[string]string, ov map[string]string, gen int, want [3]string) string {
	key := fmt.Sprintf("%q|%q", ov, want)
	if r, ok := memo[key]; ok {
		return r
	}
	f := newFake(ov["bt"], ov["bu"], ov["bc"])
	f.gen, f.runGen, f.canWrite, f.writable = gen, gen, true, fullW
	rq := mkReq(f, want, fullW)
	out := ""
	for i := 0; i < 2; i++ {
		res := Run(context.Background(), f.deps(true), rq)
		out = ""
		for j, n := range allNets {
			if w := want[j]; w != "" && (f.ov[balName[n]] != w || !res.Facts[n].Is(w)) {
				out = fmt.Sprintf("after %d runs %s real %q fact %s want %q", i+1, n, f.ov[balName[n]], fstr(res.Facts[n]), w)
			}
		}
		if out == "" || len(f.viol) > 0 {
			break
		}
	}
	memo[key] = out
	return out
}

func TestExhaustiveSmallModel(t *testing.T) {
	start := time.Now()
	vals := []string{"", "direct", "a", "b"}
	wtcp := []string{"direct", "a", "b"}
	wudp := []string{"", "direct", "a", "b"}
	wctl := []string{"", "a"}
	writables := []map[string]bool{fullW, nil, {"direct": true, "a": true}}
	memo := map[string]string{}
	var runs, fails, l1Fail, l1Hold, l1Checked int
	firstL1 := map[string]string{}
	report := func(msg string, args ...any) {
		fails++
		if fails <= 10 {
			t.Errorf(msg, args...)
		}
	}
	for _, it := range vals {
		for _, iu := range vals {
			for _, ic := range []string{"", "a"} {
				for _, wt := range wtcp {
					for _, wu := range wudp {
						for _, wc := range wctl {
							for wi, wr := range writables {
								for _, bad := range []bool{false, true} {
									want := [3]string{wt, wu, wc}
									var script []int
									for {
										f := newFake(it, iu, ic)
										f.ch, f.genBad = &chooser{script: script}, bad
										f.canWrite, f.writable = wr != nil, wr
										res := Run(context.Background(), f.deps(true), mkReq(f, want, wr))
										runs++
										c := fmt.Sprintf("init=%q,%q,%q want=%v wmode=%d badgen=%v faults=%v/%v", it, iu, ic, want, wi, bad, f.ch.taken, f.rpcLog)
										if m := check(f, res); m != "" {
											report("%s\n  %s", c, m)
										}
										consistent := !(wu == "direct" && wt != "direct")
										if consistent {
											l1Checked++
											if m := l1(memo, f.ov, f.gen, want); m != "" {
												l1Fail++
												if wu == "" {
													l1Hold++ // documented hold, see TestRunTable
												} else if _, ok := firstL1[m]; !ok && len(firstL1) < 5 {
													firstL1[m] = c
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
	}
	if runs < 1000 {
		t.Errorf("only %d runs: the model shrank", runs)
	}
	t.Logf("%d runs, %d L1 checks, %d L1 failures (%d of them with udp want empty), %v", runs, l1Checked, l1Fail, l1Hold, time.Since(start))
	for m, c := range firstL1 {
		t.Errorf("L1: %s\n  first seen at %s", m, c)
	}
}
