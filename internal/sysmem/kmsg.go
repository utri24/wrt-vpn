package sysmem

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// OOMKill is one kernel out-of-memory kill.
type OOMKill struct {
	Seq       uint64
	PID       int
	Comm      string
	AnonRSSKB int64 // -1 when only the oom-kill summary line was seen
}

// RecordReader yields /dev/kmsg records one at a time. ReadRecord returns
// syscall.EAGAIN when no record is pending and syscall.EPIPE when the next
// record was overwritten (the read position then advances; just read again).
type RecordReader interface {
	ReadRecord() ([]byte, error)
	SeekEnd() error
	Close() error
}

// DevKmsg is the real /dev/kmsg reader. It uses raw syscalls on purpose: an
// *os.File would register the device with the runtime poller and block
// instead of returning EAGAIN.
type DevKmsg struct {
	fd  int
	buf []byte
}

// OpenDevKmsg opens path (normally /dev/kmsg) non-blocking.
func OpenDevKmsg(path string) (RecordReader, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &DevKmsg{fd: fd, buf: make([]byte, 8192)}, nil
}

// ReadRecord implements RecordReader. The returned slice is valid until the
// next call.
func (k *DevKmsg) ReadRecord() ([]byte, error) {
	for {
		n, err := syscall.Read(k.fd, k.buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		return k.buf[:n], nil
	}
}

// SeekEnd implements RecordReader.
func (k *DevKmsg) SeekEnd() error {
	_, err := syscall.Seek(k.fd, 0, 2) // io.SeekEnd
	return err
}

// Close implements RecordReader.
func (k *DevKmsg) Close() error { return syscall.Close(k.fd) }

// takeInt parses a leading run of digits.
func takeInt(s string) (n int64, rest string, ok bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i > 18 {
		return 0, s, false
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	return n, s[i:], err == nil
}

// parseKilled parses "... Killed process <pid> (<comm>) total-vm:<n>kB,
// anon-rss:<n>kB ...".
func parseKilled(msg string) (pid int, comm string, rss int64, ok bool) {
	_, s, found := strings.Cut(msg, "Killed process ")
	if !found {
		return
	}
	p, s, ok1 := takeInt(s)
	if !ok1 {
		return
	}
	s, ok1 = strings.CutPrefix(s, " (")
	if !ok1 {
		return
	}
	comm, s, ok1 = strings.Cut(s, ") total-vm:")
	if !ok1 {
		return
	}
	if _, s, ok1 = takeInt(s); !ok1 {
		return
	}
	if s, ok1 = strings.CutPrefix(s, "kB, anon-rss:"); !ok1 {
		return
	}
	rss, s, ok1 = takeInt(s)
	if !ok1 || !strings.HasPrefix(s, "kB") {
		return 0, "", 0, false
	}
	return int(p), comm, rss, true
}

// parseTask parses "oom-kill:...,task=<comm>,pid=<pid>,...".
func parseTask(msg string) (pid int, comm string, ok bool) {
	if !strings.HasPrefix(msg, "oom-kill:") {
		return
	}
	_, s, found := strings.Cut(msg, ",task=")
	if !found {
		return
	}
	comm, s, found = strings.Cut(s, ",pid=")
	if !found {
		return
	}
	p, _, ok1 := takeInt(s)
	if !ok1 {
		return 0, "", false
	}
	return int(p), comm, true
}

// maxReadsPerPoll bounds one Poll: the first poll after a restart with a
// persisted seq replays the whole ring.
const maxReadsPerPoll = 20000

// pairWindow is how many sequence numbers apart the oom-kill summary line and
// the "Killed process" line of one kill may be and still count as one kill.
const pairWindow = 64

// KmsgOOM turns kernel log records into OOM kills. Not safe for concurrent
// use (the controller calls it from one worker at a time).
type KmsgOOM struct {
	// Open opens the log (OpenDevKmsg on a router; a fake in tests).
	Open func() (RecordReader, error)
	// StatePath persists the last processed seq ("" disables persistence).
	StatePath string

	r        RecordReader
	last     uint64
	haveLast bool
	loaded   bool
	disabled bool
	reported []OOMKill // recent kills, for dedupe
}

// Poll reads every record pending now and returns the new OOM kills. If the
// log cannot be opened it returns the error once and then nil forever (the
// caller logs it; there is nothing to fall back to).
func (k *KmsgOOM) Poll() ([]OOMKill, error) {
	if k.disabled {
		return nil, nil
	}
	if k.r == nil {
		if err := k.open(); err != nil {
			k.disabled = true
			return nil, err
		}
	}
	var out []OOMKill
	pending := map[int]OOMKill{} // summary lines still waiting for their detail line
	maxSeq := k.last
	for i := 0; i < maxReadsPerPoll; i++ {
		rec, err := k.r.ReadRecord()
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if errors.Is(err, syscall.EPIPE) {
			continue
		}
		if err != nil {
			k.r.Close()
			k.r = nil // reopen next poll; the persisted seq keeps it exact
			k.save(maxSeq)
			return out, err
		}
		seq, msg, ok := parseRecord(rec)
		if !ok {
			continue
		}
		if k.haveLast && seq <= k.last {
			continue
		}
		if seq > maxSeq {
			maxSeq = seq
		}
		if pid, comm, rss, ok := parseKilled(msg); ok {
			delete(pending, pid)
			out = k.add(out, OOMKill{Seq: seq, PID: pid, Comm: comm, AnonRSSKB: rss})
		} else if pid, comm, ok := parseTask(msg); ok {
			pending[pid] = OOMKill{Seq: seq, PID: pid, Comm: comm, AnonRSSKB: -1}
		}
	}
	for _, p := range pending {
		out = k.add(out, p)
	}
	sortKills(out)
	k.save(maxSeq)
	return out, nil
}

// add appends o unless the same kill was already reported.
func (k *KmsgOOM) add(out []OOMKill, o OOMKill) []OOMKill {
	for _, r := range k.reported {
		if r.PID == o.PID && absDiff(r.Seq, o.Seq) <= pairWindow {
			return out
		}
	}
	k.reported = append(k.reported, o)
	if len(k.reported) > 32 {
		k.reported = k.reported[1:]
	}
	return append(out, o)
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

func sortKills(k []OOMKill) {
	for i := 1; i < len(k); i++ {
		for j := i; j > 0 && k[j].Seq < k[j-1].Seq; j-- {
			k[j], k[j-1] = k[j-1], k[j]
		}
	}
}

func (k *KmsgOOM) open() error {
	if !k.loaded {
		k.loaded = true
		if k.StatePath != "" {
			if b, err := os.ReadFile(k.StatePath); err == nil {
				if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil {
					k.last, k.haveLast = v, true
				}
			}
		}
	}
	r, err := k.Open()
	if err != nil {
		return err
	}
	if !k.haveLast {
		if err := r.SeekEnd(); err != nil {
			r.Close()
			return err
		}
	}
	k.r = r
	return nil
}

// save persists seq when it moved. After this the in-memory cursor equals the
// persisted one, so a reopen resumes exactly.
func (k *KmsgOOM) save(seq uint64) {
	if seq == 0 || (k.haveLast && seq == k.last) {
		return
	}
	k.last, k.haveLast = seq, true
	if k.StatePath == "" {
		return
	}
	tmp := k.StatePath + ".tmp"
	if os.WriteFile(tmp, []byte(strconv.FormatUint(seq, 10)+"\n"), 0o644) == nil {
		_ = os.Rename(tmp, k.StatePath)
	}
}

// parseRecord splits "pri,seq,ts_usec,flags[,...];message\n[ KEY=VAL\n]".
func parseRecord(b []byte) (seq uint64, msg string, ok bool) {
	s := string(b)
	head, body, found := strings.Cut(s, ";")
	if !found {
		return 0, "", false
	}
	f := strings.Split(head, ",")
	if len(f) < 4 {
		return 0, "", false
	}
	seq, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil {
		return 0, "", false
	}
	if i := strings.IndexByte(body, '\n'); i >= 0 {
		body = body[:i]
	}
	return seq, body, true
}
