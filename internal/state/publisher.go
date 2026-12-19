package state

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// WriteFunc atomically replaces path with data. Tests inject blocking or
// failing implementations.
type WriteFunc func(path string, data []byte) error

// Publisher hands snapshots from the owner to a writer goroutine through a
// one-slot latest-wins channel.
type Publisher struct {
	dir   string
	ring  *Ring
	write WriteFunc

	slot    chan *Snapshot
	dropped atomic.Int64
	errs    atomic.Int64
	wrote   atomic.Int64
	wmu     sync.Mutex // serializes drain-then-send among publishers
}

// NewPublisher writes into dir. ring may be nil (no events.json). write nil
// means AtomicWrite.
func NewPublisher(dir string, ring *Ring, write WriteFunc) *Publisher {
	if write == nil {
		write = AtomicWrite
	}
	return &Publisher{dir: dir, ring: ring, write: write, slot: make(chan *Snapshot, 1)}
}

// Publish queues s, replacing any snapshot the writer has not picked up yet.
// It never blocks. A replaced snapshot counts as dropped.
func (p *Publisher) Publish(s *Snapshot) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	select {
	case <-p.slot:
		p.dropped.Add(1)
	default:
	}
	select {
	case p.slot <- s:
	default: // unreachable under wmu; never block regardless
		p.dropped.Add(1)
	}
}

// Dropped returns the number of snapshots replaced before being written.
func (p *Publisher) Dropped() int64 { return p.dropped.Load() }

// WriteErrors returns the number of failed writes.
func (p *Publisher) WriteErrors() int64 { return p.errs.Load() }

// Writes returns the number of snapshots written.
func (p *Publisher) Writes() int64 { return p.wrote.Load() }

// Run writes snapshots until ctx is done. Write errors are counted and the
// loop continues. It drains one pending snapshot on cancellation.
func (p *Publisher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			select {
			case s := <-p.slot:
				p.writeOne(s)
			default:
			}
			return
		case s := <-p.slot:
			p.writeOne(s)
		}
	}
}

func (p *Publisher) writeOne(s *Snapshot) {
	out := s.normalized()
	out.Counters.DroppedSnapshots = p.dropped.Load()
	if p.ring != nil {
		out.Counters.RingOverflow = p.ring.Overflow()
	}
	ok := true
	put := func(name string, data []byte) {
		if err := p.write(filepath.Join(p.dir, name), data); err != nil {
			p.errs.Add(1)
			ok = false
		}
	}
	if data, err := json.MarshalIndent(&out, "", "  "); err == nil {
		put("state.json", append(data, '\n'))
	} else {
		p.errs.Add(1)
		ok = false
	}
	if p.ring != nil {
		if data, err := json.MarshalIndent(p.ring.view(), "", "  "); err == nil {
			put("events.json", append(data, '\n'))
		} else {
			p.errs.Add(1)
			ok = false
		}
	}
	if !out.Shadow {
		for _, net := range []string{"tcp", "udp"} {
			// The tag Xray forwards with. While it is unknown the file keeps its
			// previous content: a desired tag is not forwarding.
			if tag := out.Selections.Net(net).Actual; tag != "" {
				put(net+".selected", []byte(tag+"\n"))
			}
			if _, has := out.Paths[net]; has {
				put(net+".stats", []byte(out.statsLines(net)))
			}
		}
	}
	if ok {
		p.wrote.Add(1)
	}
}

// AtomicWrite writes data to a temp file in the same directory and renames it
// over path, so readers never see a partial file.
func AtomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
