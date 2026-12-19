//go:build !race

package dnsd

// chaosDefaultSeeds is the default (smoke) seed set. 21, 30 and 89 caught real
// defects (a late DL6 verification, a stale-evidence correction, a reload log
// flood); 1..8 cover the fleet and rescue-prohibited profiles and restart_tunnel_on_switch.
var chaosDefaultSeeds = []int64{1, 2, 3, 4, 5, 6, 7, 8, 21, 30, 89}
