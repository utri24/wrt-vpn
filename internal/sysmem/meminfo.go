// Package sysmem observes host memory pressure for the controller: system
// totals from meminfo, per-process resident sizes from /proc, and kernel
// out-of-memory kills from /dev/kmsg. Every reader takes its root or source
// as a parameter so tests run on fixtures. The package is read-only.
package sysmem

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Meminfo is the subset of /proc/meminfo the controller reports (kB).
type Meminfo struct {
	TotalKB     int64
	AvailKB     int64
	SwapTotalKB int64
	SwapFreeKB  int64
}

// ReadMeminfo parses /proc/meminfo. Kernels without MemAvailable get the
// MemFree+Buffers+Cached estimate.
func ReadMeminfo(r io.Reader) (Meminfo, error) {
	var m Meminfo
	var free, buffers, cached int64
	var haveTotal, haveAvail bool
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			m.TotalKB, haveTotal = v, true
		case "MemAvailable":
			m.AvailKB, haveAvail = v, true
		case "MemFree":
			free = v
		case "Buffers":
			buffers = v
		case "Cached":
			cached = v
		case "SwapTotal":
			m.SwapTotalKB = v
		case "SwapFree":
			m.SwapFreeKB = v
		}
	}
	if err := sc.Err(); err != nil {
		return Meminfo{}, err
	}
	if !haveTotal {
		return Meminfo{}, fmt.Errorf("sysmem: meminfo has no MemTotal")
	}
	if !haveAvail {
		m.AvailKB = free + buffers + cached
	}
	return m, nil
}
