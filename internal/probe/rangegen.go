package probe

import "fmt"

// Rand is the subset of *math/rand.Rand used for Range generation.
type Rand interface{ Intn(n int) int }

const (
	MinRangeSize = 24 << 10
	MaxRangeSize = 96 << 10
	// RangeLimit is the default exclusive upper bound for the last requested
	// byte (a target's max_end).
	RangeLimit = 400000
)

// Range is an inclusive byte range [Off, End].
type Range struct{ Off, End int }

// Size returns the number of bytes requested.
func (r Range) Size() int { return r.End - r.Off + 1 }

// Header returns the curl -r / HTTP value "off-end".
func (r Range) String() string { return fmt.Sprintf("%d-%d", r.Off, r.End) }

// NewRange picks a random size in [24 KiB, 96 KiB] and an offset such that
// End < maxEnd (maxEnd <= 0 means RangeLimit; maxEnd must be >= MaxRangeSize).
func NewRange(r Rand, maxEnd int) Range {
	if maxEnd <= 0 {
		maxEnd = RangeLimit
	}
	if maxEnd < MaxRangeSize {
		maxEnd = MaxRangeSize
	}
	size := MinRangeSize + r.Intn(MaxRangeSize-MinRangeSize+1)
	// off in [0, maxEnd-size); empty when size == maxEnd (the minimum
	// supported max_end with a maximal draw): rand.Intn(0) would panic.
	off := 0
	if n := maxEnd - size; n > 0 {
		off = r.Intn(n)
	}
	return Range{Off: off, End: off + size - 1}
}
