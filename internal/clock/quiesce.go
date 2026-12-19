package clock

import (
	"bytes"
	"runtime"
	"sync"
)

// OtherGoroutinesRunnable reports whether any goroutine other than the caller
// is runnable or running. A goroutine that was just started or woken (the
// owner after a timer fired, a probe, a sync job) is invisible to the fakes
// until its first fake call, and on a loaded host the scheduler can take
// arbitrarily long to run it. A newly started or woken goroutine is runnable
// from that moment, so "no other runnable goroutine" is exactly "every
// goroutine is parked on a channel, lock, condition or timer", with no guess
// about how long to wait. The check takes a full goroutine dump, which stops
// the world: call it only once cheaper checks agree.
func OtherGoroutinesRunnable() bool {
	bufp := dumpBuf.Get().(*[]byte)
	defer dumpBuf.Put(bufp)
	buf := *bufp
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
		*bufp = buf
	}
	// Goroutine headers start a line: "goroutine N [state...]:". Skip the
	// first (the caller) and look only at the state of each later header.
	const hdr = "goroutine "
	first := true
	for i := 0; i < len(buf); {
		j := bytes.IndexByte(buf[i:], '\n')
		var line []byte
		if j < 0 {
			line, i = buf[i:], len(buf)
		} else {
			line, i = buf[i:i+j], i+j+1
		}
		if !bytes.HasPrefix(line, []byte(hdr)) {
			continue
		}
		if first { // the caller is always listed first
			first = false
			continue
		}
		if k := bytes.Index(line, []byte(" [")); k >= 0 {
			st := line[k+2:]
			if bytes.HasPrefix(st, []byte("runnable")) || bytes.HasPrefix(st, []byte("running")) {
				return true
			}
		}
	}
	return false
}

var dumpBuf = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
