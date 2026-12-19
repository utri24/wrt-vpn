package dnsact

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	tun = []string{"127.0.0.1#5053"}
	dir = []string{"127.0.0.1#5055", "127.0.0.1#5056"}
	res = []string{"77.88.8.1#53", "77.88.8.8#53"}
)

func in(mut func(*Input)) Input {
	i := Input{Target: dir, FileKnown: true, File: dir, LoadedKnown: true, Loaded: dir,
		SinceReload: time.Hour, SinceCorrect: time.Hour, CorrectiveEvery: time.Minute, PlainEvery: 2 * time.Second}
	if mut != nil {
		mut(&i)
	}
	return i
}

func TestPlanTable(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want Action
	}{
		{"verified", in(nil), None},
		{"file unknown", in(func(i *Input) { i.FileKnown = false }), Write},
		{"file unknown, just reloaded", in(func(i *Input) { i.FileKnown = false; i.SinceReload = 0 }), Write},
		{"file unknown, loaded differs: still a Write, never a Correct", in(func(i *Input) { i.FileKnown = false; i.Loaded = tun }), Write},
		{"file is not the target", in(func(i *Input) { i.Target = tun }), Write},
		{"wanted change is never rate limited", in(func(i *Input) { i.Target = tun; i.SinceReload = time.Second }), Write},
		{"loaded unknown", in(func(i *Input) { i.LoadedKnown = false }), None},
		{"foreign address", in(func(i *Input) { i.Loaded = []string{"127.0.0.1#5053"} }), Correct},
		{"foreign address inside the limit", in(func(i *Input) { i.Loaded = tun; i.SinceReload = 59 * time.Second }), None},
		{"foreign address at the limit", in(func(i *Input) { i.Loaded = tun; i.SinceReload = time.Minute }), Correct},
		{"superset", in(func(i *Input) { i.Loaded = append([]string{"9.9.9.9#53"}, dir...) }), Correct},
		{"subset, streak 1", in(func(i *Input) { i.Loaded = dir[:1]; i.SubsetStreak = 1 }), None},
		{"subset, streak 2", in(func(i *Input) { i.Loaded = dir[:1]; i.SubsetStreak = 2 }), None},
		{"subset, streak 3", in(func(i *Input) { i.Loaded = dir[:1]; i.SubsetStreak = 3 }), Correct},
		{"subset, streak 3 inside the limit", in(func(i *Input) { i.Loaded = dir[:1]; i.SubsetStreak = 3; i.SinceReload = time.Second }), None},
		{"empty dump is a subset", in(func(i *Input) { i.Loaded = nil; i.SubsetStreak = 3 }), Correct},
		{"empty dump, streak 2", in(func(i *Input) { i.Loaded = nil; i.SubsetStreak = 2 }), None},
		{"plaintext loaded outside rescue", in(func(i *Input) {
			i.Target, i.File, i.Loaded, i.LoadedPlain, i.SinceReload = tun, tun, res, true, 5*time.Second
		}), Correct},
		{"plaintext loaded outside rescue, corrected 30 s ago", in(func(i *Input) {
			i.Target, i.File, i.Loaded, i.LoadedPlain, i.SinceReload, i.SinceCorrect = tun, tun, res, true, 5*time.Second, 30*time.Second
		}), None},
		{"plaintext loaded outside rescue, corrected 60 s ago", in(func(i *Input) {
			i.Target, i.File, i.Loaded, i.LoadedPlain, i.SinceReload, i.SinceCorrect = tun, tun, res, true, 5*time.Second, time.Minute
		}), Correct},
		{"plaintext loaded outside rescue, just reloaded", in(func(i *Input) {
			i.Target, i.File, i.Loaded, i.LoadedPlain, i.SinceReload = tun, tun, res, true, time.Second
		}), None},
		{"plaintext loaded in rescue is the 60 s rule", in(func(i *Input) {
			i.Target, i.File, i.Loaded, i.LoadedPlain, i.TargetPlain, i.SinceReload = res, res, []string{"9.9.9.9#53"}, true, true, 5*time.Second
		}), None},
	}
	for _, c := range cases {
		if got := Plan(c.in); got != c.want {
			t.Errorf("%s: Plan = %v, want %v", c.name, got, c.want)
		}
	}
}

type recIO struct {
	log      []string
	writeErr []error // popped by each Write
	reload   error
}

func (r *recIO) Invalidate() { r.log = append(r.log, "invalidate") }
func (r *recIO) Write(s Set) error {
	r.log = append(r.log, "write:"+s.Name)
	if len(r.writeErr) > 0 {
		e := r.writeErr[0]
		r.writeErr = r.writeErr[1:]
		return e
	}
	return nil
}
func (r *recIO) Reload() error { r.log = append(r.log, "reload"); return r.reload }
func (r *recIO) got() string   { return strings.Join(r.log, " ") }

func cfg() Config {
	return Config{CorrectiveEvery: time.Minute, PlainEvery: 2 * time.Second, Plain: func(a string) bool { return !strings.HasPrefix(a, "127.0.0.1#") }}
}

var (
	setT = Set{Name: "tunnel", Keys: tun}
	setD = Set{Name: "direct", Keys: dir}
	setR = Set{Name: "rescue", Keys: res, Plain: true}
)

func TestRunOrderAndFacts(t *testing.T) {
	now := time.Unix(1000, 0)
	fail := errors.New("disk full")
	cases := []struct {
		name   string
		prep   func(a *Actuator, io *recIO)
		target Set
		io     *recIO
		want   string
		known  bool
		plain  bool
	}{
		{"first write", nil, setD, &recIO{}, "invalidate write:direct reload", true, false},
		{"failed write of an encrypted set after a clean file: no truncate, no reload (the file is unknown)", func(a *Actuator, _ *recIO) {
			a.Run(at(now), setD, &recIO{})
		}, setT, &recIO{writeErr: []error{fail}}, "invalidate write:tunnel", false, false},
		{"failed write at start: file may hold plaintext, so truncate, then reload", nil, setD, &recIO{writeErr: []error{fail}}, "invalidate write:direct write: reload", true, false},
		{"failed write and failed truncate: the file is unknown, no reload", nil, setD, &recIO{writeErr: []error{fail, fail}}, "invalidate write:direct write:", false, true},
		{"failed rescue write is truncated; the empty file is known and is reloaded", nil, setR, &recIO{writeErr: []error{fail}}, "invalidate write:rescue write: reload", true, false},
	}
	for _, c := range cases {
		a := New(cfg())
		if c.prep != nil {
			c.prep(a, c.io)
		}
		a.Run(at(now.Add(time.Hour)), c.target, c.io)
		if c.io.got() != c.want || a.FileKnown() != c.known || a.mayPlain != c.plain {
			t.Errorf("%s: log %q known=%v plain=%v; want %q known=%v plain=%v", c.name, c.io.got(), a.FileKnown(), a.mayPlain, c.want, c.known, c.plain)
		}
	}
}

func TestObserveEpochAndStreak(t *testing.T) {
	now := time.Unix(1000, 0)
	a := New(cfg())
	a.Run(at(now), setD, &recIO{})
	e := a.Epoch()
	if !a.Observe(e, true, dir) || !a.Verified() {
		t.Fatal("a fresh dump of the file must verify")
	}
	for i := 1; i <= 3; i++ {
		a.Observe(e, true, dir[:1])
		if a.Streak() != i {
			t.Fatalf("streak %d after %d sightings", a.Streak(), i)
		}
	}
	a.Observe(e, true, dir[1:])
	if a.Streak() != 1 {
		t.Fatalf("a different subset restarts the streak: %d", a.Streak())
	}
	a.Observe(e, true, dir[1:])
	a.Observe(e, false, nil)
	if a.Streak() != 0 {
		t.Fatalf("an unusable reconciliation ends the streak: %d", a.Streak())
	}
	a.Observe(e, true, dir[1:])
	a.Run(at(now.Add(time.Hour)), setT, &recIO{})
	if a.Observe(e, true, dir) {
		t.Fatal("a dump that predates a write must be dropped")
	}
	if a.loadedKnown {
		t.Fatal("loaded must be unknown after a write")
	}
	if a.Streak() != 0 {
		t.Fatal("a write ends the streak")
	}
}

func TestCorrectLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	a := New(cfg())
	a.Run(at(now), setD, &recIO{})
	io := &recIO{}
	observe := func() { a.Observe(a.Epoch(), true, tun) }
	observe()
	if r := a.Run(at(now.Add(59*time.Second)), setD, io); r.Action != None {
		t.Fatalf("corrected %v after 59 s", r.Action)
	}
	if r := a.Run(at(now.Add(60*time.Second)), setD, io); r.Action != None {
		t.Fatalf("corrected %v on a dump that no reconciliation of this call produced", r.Action)
	}
	observe()
	if r := a.Run(at(now.Add(60*time.Second)), setD, io); r.Action != Correct || io.got() != "invalidate write:direct reload" {
		t.Fatalf("no correction at 60 s: %v %q", r.Action, io.got())
	}
	observe()
	if r := a.Run(at(now.Add(61*time.Second)), setD, io); r.Action != None {
		t.Fatalf("corrected again %v one second after a reload", r.Action)
	}
}

func at(t time.Time) func() time.Time { return func() time.Time { return t } }
