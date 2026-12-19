package commit

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// The fake Xray holds the REAL override per balancer and a generation counter.
// Faults come either from a fixed schedule (table tests) or from a chooser that
// the exhaustive test walks depth-first.
//
//	F1 override fails, not applied    F2 override applies, returns error
//	F3 read fails                     F4 restart (wipes overrides, new gen)
//	F5 generation unreadable: the whole run (genBad) or one single check
var errFault = errors.New("fault")

var balName = map[string]string{NetTCP: "bt", NetUDP: "bu", NetCtl: "bc"}

type chooser struct {
	script []int
	taken  []int
	opts   []int
}

func (c *chooser) pick(n int) int {
	v := 0
	if len(c.taken) < len(c.script) {
		v = c.script[len(c.taken)]
	}
	c.taken = append(c.taken, v)
	c.opts = append(c.opts, n)
	return v
}

// next returns the script of the next unexplored branch, or nil when done.
func (c *chooser) next() []int {
	for i := len(c.taken) - 1; i >= 0; i-- {
		if c.taken[i]+1 < c.opts[i] {
			return append(append([]int{}, c.taken[:i]...), c.taken[i]+1)
		}
	}
	return nil
}

type fake struct {
	ov     map[string]string // balancer name -> real override
	gen    int
	runGen int  // generation the Request carries
	genBad bool // every generation check is unreadable (table mode, whole-run F5)

	ch    *chooser          // exhaustive mode
	sched map[string]string // table mode: "rpcN" fault, "preN"/"genN" = "F4"
	used  int               // F1-F3 faults used (chooser mode, budget 2)
	f4    bool

	rpcs, gchecks  int
	lastGen        bool
	restarted      bool
	visible        bool // a generation check saw the restart
	pend           map[string]bool
	anyReadOK      bool
	clk            int
	viol           []string
	canWrite       bool
	writable       map[string]bool
	overrides      int
	cancelAfterRPC int // table mode: cancel ctx after this many RPCs (0 = never)
	cancel         context.CancelFunc
	rpcLog         []string
	calls          []string // every call Run made on its deps, in order: gen, read, write

	usedF5    bool               // chooser mode: one transient F5 per run
	finalBad  bool               // the latest generation check was unreadable
	firstRead map[string]*string // balancer -> value the first read returned (nil: that read failed)
	initFail  map[string]bool    // balancer -> its first read failed
}

func newFake(tcp, udp, ctl string) *fake {
	return &fake{
		ov:   map[string]string{"bt": tcp, "bu": udp, "bc": ctl},
		gen:  1,
		pend: map[string]bool{}, runGen: 1,
		firstRead: map[string]*string{}, initFail: map[string]bool{},
	}
}

func (f *fake) decide(key string, opts []string) string {
	if f.ch == nil {
		return f.sched[key]
	}
	if len(opts) == 1 {
		return ""
	}
	return opts[f.ch.pick(len(opts))]
}

func (f *fake) restart() {
	for k := range f.ov {
		f.ov[k] = ""
	}
	f.gen++
	f.restarted = true
	f.f4 = true
}

// pre runs at the start of every RPC; it returns the fault for this RPC and
// whether the previous event was a generation check.
func (f *fake) pre(write bool) (fault string, afterGen bool) {
	f.rpcs++
	if !f.f4 && !f.lastGen && f.decide("pre"+strconv.Itoa(f.rpcs), []string{"", "F4"}) == "F4" {
		f.restart()
	}
	afterGen = f.lastGen
	f.lastGen = false
	opts := []string{""}
	if f.ch == nil || f.used < 2 {
		if write {
			opts = append(opts, "F1", "F2")
		} else {
			opts = append(opts, "F3")
		}
	}
	fault = f.decide("rpc"+strconv.Itoa(f.rpcs), opts)
	if fault != "" {
		f.used++
	}
	return fault, afterGen
}

func (f *fake) Gen() (string, bool) {
	f.gchecks++
	f.calls = append(f.calls, "gen")
	if !f.f4 && f.decide("gen"+strconv.Itoa(f.gchecks), []string{"", "F4"}) == "F4" {
		f.restart()
	}
	bad := f.genBad
	if !bad && f.ch != nil && !f.usedF5 && f.decide("gbad"+strconv.Itoa(f.gchecks), []string{"", "F5"}) == "F5" {
		f.usedF5, bad = true, true
	}
	f.finalBad = bad
	f.lastGen = !bad // a write needs a READABLE check right before it
	if bad {
		return "", false
	}
	if f.gen != f.runGen {
		f.visible = true
	}
	return strconv.Itoa(f.gen), true
}

func (f *fake) afterRPC() {
	if f.cancelAfterRPC > 0 && f.rpcs == f.cancelAfterRPC {
		f.cancel()
	}
}

func (f *fake) BalancerInfo(ctx context.Context, name string) (xrayapi.BalancerInfo, error) {
	defer f.afterRPC()
	fault, _ := f.pre(false)
	f.rpcLog = append(f.rpcLog, "read:"+name)
	f.calls = append(f.calls, "read")
	_, seen := f.firstRead[name]
	if fault == "F3" {
		if !seen {
			f.firstRead[name], f.initFail[name] = nil, true
		}
		return xrayapi.BalancerInfo{}, errFault
	}
	if !seen {
		v := f.ov[name]
		f.firstRead[name] = &v
	}
	f.anyReadOK = true
	f.pend[name] = false
	return xrayapi.BalancerInfo{Override: f.ov[name], Principle: []string{"a"}}, nil
}

// lastCallMsg is "" when the run's last call on its deps was a generation check
// (or the run made none): no RPC may follow the final check.
func (f *fake) lastCallMsg() string {
	if n := len(f.calls); n > 0 && f.calls[n-1] != "gen" {
		return "last call of the run is " + f.calls[n-1] + ", not a generation check: " + strings.Join(f.calls, ",")
	}
	return ""
}

func (f *fake) violated() bool { return f.ov["bu"] == "direct" && f.ov["bt"] != "direct" }

func (f *fake) Override(ctx context.Context, name, tag string) error {
	defer f.afterRPC()
	fault, afterGen := f.pre(true)
	f.rpcLog = append(f.rpcLog, "write:"+name+">"+tag)
	f.calls = append(f.calls, "write")
	f.overrides++
	switch {
	case !f.canWrite:
		f.viol = append(f.viol, "write in read-only sync")
	case !f.writable[tag]:
		f.viol = append(f.viol, "write of unwritable tag "+tag)
	case f.initFail[name]:
		f.viol = append(f.viol, "write of "+name+" after its initial read failed")
	case f.genBad:
		f.viol = append(f.viol, "write with unreadable generation")
	case !afterGen:
		f.viol = append(f.viol, "write without generation check right before")
	}
	f.pend[name] = true
	if fault == "F1" {
		return errFault
	}
	before := f.violated()
	f.ov[name] = tag
	if !before && f.violated() {
		f.viol = append(f.viol, "I1 broken by write "+name+">"+tag)
	}
	if fault == "F2" {
		return errFault
	}
	return nil
}

func (f *fake) deps(canWrite bool) Deps {
	d := Deps{Read: f, Gen: f.Gen, ReadTimeout: time.Second, WriteTimeout: time.Second}
	d.Now = func() time.Time { f.clk++; return time.Unix(1000+int64(f.clk), 0) }
	if canWrite {
		d.Write = f
	}
	return d
}
