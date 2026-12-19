package state

// Deltas returns cur-prev per tag for cumulative Xray outbound byte counters.
// When the generation differs (Xray restarted, counters restarted at zero) the
// result is all zeros: cur becomes the new baseline and no negative or bogus
// delta is reported. A tag absent from prev, or whose counter went backwards,
// likewise starts a new baseline for that tag.
func Deltas(prev, cur map[string]int64, prevGen, curGen string) map[string]int64 {
	out := make(map[string]int64, len(cur))
	same := prevGen == curGen && prev != nil
	for tag, v := range cur {
		p, ok := prev[tag]
		if !same || !ok || v < p {
			out[tag] = 0
			continue
		}
		out[tag] = v - p
	}
	return out
}
