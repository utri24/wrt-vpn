// Package commit is the one place that talks to Xray's balancers: it reads
// every managed balancer, writes the overrides that differ in a safe order,
// reads each written balancer back, and returns typed facts. A fact comes only
// from a read; a written value is never copied into a fact. The package is
// pure apart from the Deps it is given: no goroutines, no globals, no logging.
// See docs/wrt-priority-v2-invariants.md (I1, I3, I6, I8).
package commit

import (
	"context"
	"time"

	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

// Net names.
const (
	NetTCP = "tcp"
	NetUDP = "udp"
	NetCtl = "ctl"
)

var allNets = [...]string{NetTCP, NetUDP, NetCtl}

// Kind says what is known about a balancer's override.
type Kind uint8

const (
	Unknown Kind = iota // nothing known in this Xray process
	None                // read: no override is set
	Tag                 // read: the override is Fact.Tag
)

// Fact is what the last read of a balancer showed.
type Fact struct {
	Kind      Kind
	Tag       string    // Kind == Tag
	Why       string    // Kind == Unknown
	At        time.Time // completion time of the read that produced it
	Principle []string  // principle of that read; for first adoption only
}

func (f Fact) Confirmed() bool              { return f.Kind == Tag }
func (f Fact) Is(tag string) bool           { return f.Kind == Tag && f.Tag == tag }
func (f Fact) ConfirmedNot(tag string) bool { return f.Kind == Tag && f.Tag != tag }
func (f Fact) TagOrEmpty() string {
	if f.Kind == Tag {
		return f.Tag
	}
	return ""
}

// Request describes one sync.
type Request struct {
	Gen       string            // Xray generation the owner holds
	Balancers map[string]string // net -> balancer name; absent or "" = unmanaged
	Want      map[string]string // net -> wanted override; absent or "" = read only
	Writable  map[string]bool   // tags this generation has; nil = read-only sync
	FailOpen  string
}

// Write is one attempted override. Confirmed: the read-back shows Tag.
type Write struct {
	Net, Tag  string
	Err       error
	Confirmed bool
}

// Refusal is a step that was not attempted. Why is one of "not-writable",
// "gen-unreadable", "hold-not-read" (the balancer's read in this sync failed),
// "hold-tcp-not-direct", "hold-udp-not-confirmed".
type Refusal struct{ Net, Tag, Why string }

// Result is the outcome of Run.
type Result struct {
	Gen        string
	GenChanged bool // every Fact is Unknown("xray-restart")
	// GenUnreadable: some generation check of the run could not be read (a
	// write was refused for it, or the final check failed and every fact was
	// discarded).
	GenUnreadable bool
	LiveGen       string
	Facts         map[string]Fact // one per managed net
	Before        map[string]Fact // the facts right after the initial reads, before any write
	Writes        []Write
	Refused       []Refusal
	ReadOKAt      time.Time // completion of the latest successful BalancerInfo
}

// Deps are the effects Run needs.
type Deps struct {
	Read interface {
		BalancerInfo(ctx context.Context, name string) (xrayapi.BalancerInfo, error)
	}
	Write interface {
		Override(ctx context.Context, name, tag string) error
	} // nil: never write
	Gen                       func() (gen string, ok bool)
	Now                       func() time.Time
	ReadTimeout, WriteTimeout time.Duration
}

// Step is a candidate write.
type Step struct{ Net, Tag string }

func managed(rq Request, net string) bool { return rq.Balancers[net] != "" }

// Plan returns the candidate writes in order: tcp, udp, ctl; but udp first when
// TCP wants a VPN tag and is not confirmed on one (leaving direct or unknown).
// A net whose fact already is the want has no step.
func Plan(facts map[string]Fact, rq Request) []Step {
	order := allNets
	if w := rq.Want[NetTCP]; managed(rq, NetTCP) && w != "" && w != rq.FailOpen &&
		!facts[NetTCP].ConfirmedNot(rq.FailOpen) {
		order = [...]string{NetUDP, NetTCP, NetCtl}
	}
	var steps []Step
	for _, n := range order {
		if w := rq.Want[n]; managed(rq, n) && w != "" && !facts[n].Is(w) {
			steps = append(steps, Step{n, w})
		}
	}
	return steps
}

// Precondition returns the refusal reason for a step against the current
// facts (I1), or "" when the step may be written.
func Precondition(facts map[string]Fact, rq Request, s Step) string {
	switch {
	case s.Net == NetUDP && s.Tag == rq.FailOpen && !facts[NetTCP].Is(rq.FailOpen):
		return "hold-tcp-not-direct"
	case s.Net == NetTCP && s.Tag != rq.FailOpen && managed(rq, NetUDP) &&
		!facts[NetTCP].ConfirmedNot(rq.FailOpen) && !facts[NetUDP].ConfirmedNot(rq.FailOpen):
		return "hold-udp-not-confirmed"
	}
	return ""
}

// Run performs one sync. It must be called by one worker at a time.
func Run(ctx context.Context, d Deps, rq Request) Result {
	r := Result{Gen: rq.Gen, Facts: map[string]Fact{}}
	setAll := func(why string) {
		for _, n := range allNets {
			if managed(rq, n) {
				r.Facts[n] = Fact{Why: why}
			}
		}
	}
	setAll("interrupted") // overwritten as each RPC completes
	if ctx.Err() != nil {
		return r
	}
	// Every generation check is attempted on its own: an unreadable one refuses
	// the write it guards (or, at the end, ties no fact to a process) and never
	// excuses a later one.
	changed := func() (gone, readable bool) {
		g, ok := d.Gen()
		if !ok {
			return false, false
		}
		if g != rq.Gen {
			r.GenChanged, r.LiveGen, r.Before = true, g, nil
			setAll("xray-restart")
			return true, true
		}
		return false, true
	}
	if gone, readable := changed(); gone {
		return r
	} else if !readable {
		r.GenUnreadable = true
	}
	read := func(n, failWhy string) Fact {
		if ctx.Err() != nil {
			return Fact{Why: "interrupted"}
		}
		c, cancel := context.WithTimeout(ctx, d.ReadTimeout)
		bi, err := d.Read.BalancerInfo(c, rq.Balancers[n])
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				failWhy = "interrupted"
			}
			return Fact{Why: failWhy}
		}
		r.ReadOKAt = d.Now()
		f := Fact{Kind: None, At: r.ReadOKAt, Principle: bi.Principle}
		if bi.Override != "" {
			f.Kind, f.Tag = Tag, bi.Override
		}
		return f
	}
	for _, n := range allNets {
		if managed(rq, n) {
			r.Facts[n] = read(n, "read-failed")
		}
	}
	r.Before = make(map[string]Fact, len(r.Facts))
	for n, f := range r.Facts {
		r.Before[n] = f
	}
	if rq.Writable != nil && d.Write != nil {
		for _, s := range Plan(r.Facts, rq) {
			if ctx.Err() != nil {
				break
			}
			if r.Before[s.Net].Kind == Unknown { // no read, no write
				r.Refused = append(r.Refused, Refusal{s.Net, s.Tag, "hold-not-read"})
				continue
			}
			if why := Precondition(r.Facts, rq, s); why != "" {
				r.Refused = append(r.Refused, Refusal{s.Net, s.Tag, why})
				continue
			}
			if !rq.Writable[s.Tag] {
				r.Refused = append(r.Refused, Refusal{s.Net, s.Tag, "not-writable"})
				continue
			}
			gone, readable := changed()
			if gone {
				return r
			}
			if !readable {
				r.GenUnreadable = true
				r.Refused = append(r.Refused, Refusal{s.Net, s.Tag, "gen-unreadable"})
				continue
			}
			c, cancel := context.WithTimeout(ctx, d.WriteTimeout)
			err := d.Write.Override(c, rq.Balancers[s.Net], s.Tag)
			cancel()
			// Whatever Override returned, only a read-back says what Xray holds.
			f := read(s.Net, "readback-failed")
			r.Facts[s.Net] = f
			r.Writes = append(r.Writes, Write{s.Net, s.Tag, err, f.Is(s.Tag)})
		}
	}
	// The final check is the LAST call of a run: no RPC follows it, so a restart
	// after it is the next generation check's to correct (A2(b)). The final check is authoritative: equal proves no restart since the owner
	// recorded the generation; unreadable ties no fact to one Xray process.
	gone, readable := changed()
	if gone {
		return r
	}
	if !readable {
		r.GenUnreadable = true
		r.Before = nil
		setAll("gen-unreadable")
		return r
	}
	return r
}
