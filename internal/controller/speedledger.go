package controller

// The daily volume budget of the throughput check, kept in the state dir.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/utri24/wrt-vpn/internal/state"
)

const speedLedgerFile = "speed.budget"

type speedLedger struct {
	path   string
	booked func() // tests: called after a charge was written
}

type speedDay struct {
	Day   string `json:"day"` // local date, YYYY-MM-DD
	Bytes int64  `json:"bytes"`
}

// read returns the record; a missing file is an empty one.
func (g speedLedger) read() (speedDay, error) {
	var r speedDay
	b, err := os.ReadFile(g.path)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if _, err := time.Parse(time.DateOnly, r.Day); err != nil || r.Bytes < 0 {
		return r, errors.New("bad speed ledger")
	}
	return r, nil
}

func (g speedLedger) write(r speedDay) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return state.AtomicWrite(g.path, b)
}

// used is what is charged to now's day (0 when unknown).
func (g speedLedger) used(now time.Time) speedDay {
	r, err := g.read()
	if err != nil || r.Day < now.Format(time.DateOnly) {
		return speedDay{}
	}
	return r
}

// charge books n bytes to now's day before a download starts, and reports
// whether it may. An unreadable ledger is a spent day, and so is a failed
// write. With a record of a later day than now's (the clock went back) nothing
// is booked until the clock has caught up: what the earlier day spent is lost.
func (g speedLedger) charge(now time.Time, n, budget int64) (speedDay, bool) {
	day := now.Format(time.DateOnly)
	r, err := g.read()
	if err != nil {
		// Record the day as spent, so that the next day starts afresh.
		r = speedDay{day, budget}
		_ = g.write(r)
		return r, false
	}
	if r.Day > day {
		return r, false
	}
	if r.Day < day {
		r = speedDay{Day: day}
	}
	if n > budget-r.Bytes {
		return r, false
	}
	booked := speedDay{r.Day, r.Bytes + n}
	if g.write(booked) != nil {
		return r, false
	}
	if g.booked != nil {
		g.booked()
	}
	return booked, true
}
