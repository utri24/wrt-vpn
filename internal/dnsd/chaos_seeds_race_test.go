//go:build race

package dnsd

// chaosDefaultSeeds under the race detector (about seven times slower): the
// seeds that caught real defects plus one fleet seed; the deep run is
// WRT_CHAOS_SEEDS=N.
var chaosDefaultSeeds = []int64{1, 3, 21, 30, 89}
