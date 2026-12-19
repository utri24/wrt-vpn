package controller

import (
	"os"
	"strings"
	"testing"
)

// failI5 records an I5 failure under "I5" and under the sub-kind "I5:<kind>",
// which only the minimiser reads (WRT_CHAOS_MIN=I5:chain).
func (c *chaos) failI5(kind, format string, a ...any) {
	c.fail("I5", format, a...)
	c.fail("I5:"+kind, format, a...)
}

// validFrom reports a from tag that names a real override ("" and "unknown"
// are reported by the "unknown" kind of I5 alone).
func validFrom(s string) bool { return s != "" && s != "unknown" }

// chaosMinimize shrinks the steps of a failing seed to a small set that still
// fails the invariant (delta debugging over step indices; each step draws from
// its own generator, see chaosExecute).
func chaosMinimize(t *testing.T, seed int64, steps int, id string) ([]int, *chaosFail) {
	t.Helper()
	f := chaosExecute(t, seed, steps, nil, id).fails[id]
	if f == nil {
		return nil, nil
	}
	keep := make([]int, 0, f.step)
	for i := 1; i <= f.step && i <= steps; i++ {
		keep = append(keep, i)
	}
	skipOf := func(k []int) map[int]bool {
		in := map[int]bool{}
		for _, s := range k {
			in[s] = true
		}
		skip := map[int]bool{}
		for i := 1; i <= steps; i++ {
			if !in[i] {
				skip[i] = true
			}
		}
		return skip
	}
	best := f
	for n := 2; len(keep) >= 2; {
		chunk := (len(keep) + n - 1) / n
		reduced := false
		for i := 0; i < len(keep); i += chunk {
			j := i + chunk
			if j > len(keep) {
				j = len(keep)
			}
			cand := append(append([]int(nil), keep[:i]...), keep[j:]...)
			if g := chaosExecute(t, seed, steps, skipOf(cand), id).fails[id]; g != nil {
				keep, best, reduced = cand, g, true
				if n > 2 {
					n--
				}
				break
			}
		}
		if !reduced {
			if n >= len(keep) {
				break
			}
			if n *= 2; n > len(keep) {
				n = len(keep)
			}
		}
	}
	return keep, best
}

// chaosMinimal returns the minimal run of a failing seed: the kept steps, the
// failure and the action log of the reduced run.
func chaosMinimal(t *testing.T, seed int64, steps int, id string) ([]int, *chaosFail, []string) {
	keep, f := chaosMinimize(t, seed, steps, id)
	if f == nil {
		return nil, nil, nil
	}
	skip := map[int]bool{}
	for i := 1; i <= steps; i++ {
		skip[i] = true
	}
	for _, k := range keep {
		delete(skip, k)
	}
	r := chaosExecute(t, seed, steps, skip, id)
	return keep, r.fails[id], r.log
}

// TestChaosMinimize prints a minimal step list for WRT_CHAOS_SEED and
// WRT_CHAOS_MIN=<invariant id>. It is a debugging tool and skips otherwise.
// Use it with GOMAXPROCS=1 in the environment for an exact replay.
func TestChaosMinimize(t *testing.T) {
	id := os.Getenv("WRT_CHAOS_MIN")
	_, steps, one := chaosEnv(t)
	if id == "" || one == 0 {
		t.Skip("set WRT_CHAOS_SEED and WRT_CHAOS_MIN=<id> to minimise a failure")
	}
	keep, f, log := chaosMinimal(t, one, steps, id)
	if f == nil {
		t.Fatalf("seed %d does not fail %s", one, id)
	}
	t.Logf("kept steps %v\n%s\nfull log:\n%s", keep, f, strings.Join(log, "\n"))
}
