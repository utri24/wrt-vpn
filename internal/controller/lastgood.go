package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
)

// LastGoodStore persists the ctl last-good record: always to tmpfs (cheap),
// to flash only when the tag changes. Writes are atomic (tmp + rename).
type LastGoodStore struct {
	Tmp, Flash string // file paths

	mu       sync.Mutex
	flashTag string
	newest   time.Time
}

type lastGoodFile struct {
	Tag string `json:"tag"`
	At  int64  `json:"at_ns"`
}

func readLastGood(path string) planner.LastGood {
	b, err := os.ReadFile(path)
	if err != nil {
		return planner.LastGood{}
	}
	var f lastGoodFile
	if json.Unmarshal(b, &f) != nil || f.Tag == "" {
		return planner.LastGood{}
	}
	return planner.LastGood{Tag: f.Tag, At: time.Unix(0, f.At)}
}

// Load returns the newest record of the tmpfs and flash files and remembers
// the flash tag so unchanged tags never rewrite flash.
func (s *LastGoodStore) Load() planner.LastGood {
	s.mu.Lock()
	defer s.mu.Unlock()
	fl := readLastGood(s.Flash)
	s.flashTag = fl.Tag
	lg := planner.PickLastGood(readLastGood(s.Tmp), fl)
	s.newest = lg.At
	return lg
}

// Persist stores lg. It may block on disk I/O: the caller runs it off the
// owner loop. Stale (older than the newest stored) records are ignored.
func (s *LastGoodStore) Persist(lg planner.LastGood) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lg.Tag == "" || lg.At.Before(s.newest) {
		return
	}
	s.newest = lg.At
	_ = writeAtomic(s.Tmp, lg)
	if lg.Tag != s.flashTag {
		if writeAtomic(s.Flash, lg) == nil {
			s.flashTag = lg.Tag
		}
	}
}

func writeAtomic(path string, lg planner.LastGood) error {
	if path == "" {
		return os.ErrInvalid
	}
	b, _ := json.Marshal(lastGoodFile{Tag: lg.Tag, At: lg.At.UnixNano()})
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
