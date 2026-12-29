package controller

import (
	"context"
	"errors"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
	"github.com/utri24/wrt-vpn/internal/egress"
	"github.com/utri24/wrt-vpn/internal/health"
	"github.com/utri24/wrt-vpn/internal/tsapi"
	"github.com/utri24/wrt-vpn/internal/xrayapi"
)

var errNoV1Session = errors.New("no v1 utri-socks session observed")

// netClass is the reservation class of a job.
type netClass int

const (
	clsTCP netClass = iota
	clsUDP
	clsCtl
	clsSync // the one balancer sync job: never queued behind slow control RPCs
	clsWG   // the one tunnel job: never delays self-checks, probes or syncs
	// clsSpeed is the one job of the throughput check: it takes no slot from
	// probes, syncs or self-checks.
	clsSpeed
	numCls
	clsNone netClass = -1 // not pooled (utri wait)
)

type resKind uint8

const (
	resProbe resKind = iota
	resTS
	resSync
	resSelfcheck
	resUtri
	resDisco
	resRoute
	resWAN
	resMem
	resStats
	resWG
	resSpeed
)

// job is one unit of worker work. run executes off the owner goroutine and
// must not touch owner state; it returns a workResult.
type job struct {
	cls  netClass
	kind resKind
	gen  health.Gen
	ctx  context.Context
	act  planner.ProbeAction // resProbe
	run  func(ctx context.Context) workResult
}

// workResult is posted to the owner.
type workResult struct {
	cls       netClass
	kind      resKind
	gen       health.Gen
	cancelled bool // dropped before it started
	act       planner.ProbeAction
	obs       health.Observation
	ts        *tsRes
	route     egress.RouteVerdict // resRoute
	mem       *memRes             // resMem
	sync      *commit.Result      // resSync
	wg        *wgRes              // resWG
	stats     []xrayapi.Stat      // resStats
	speed     *speedRes           // resSpeed
	sc        *scRes
	err       error
	id        string // utri lease id
	round     uint64 // utri: TCP round open when the attempt started
}

type tsRes struct {
	sampledAt  time.Time // when ControlHealth was sampled (worker clock)
	status     *tsapi.Status
	err        error
	verdict    tsapi.Verdict
	ctlOK      bool
	ctlKnown   bool
	ctlDetail  string
	hostDown   bool
	hostReason string
}

type scRes struct {
	outbounds    []string
	outboundsErr error
	routes       map[string]string // path tag -> outbound TestRoute returned
	routeErrs    map[string]error
}

// pool bounds concurrency with per-net reservations. A class may always use
// its reserved slots; slots beyond the reservations (max minus their sum) are
// shared. It is owned by the owner goroutine (no locking).
type pool struct {
	max     int
	reserve [numCls]int
	running [numCls]int
	queue   [numCls][]job
}

// newPool makes the pool. The sync, tunnel and speed classes have one slot each
// of their own on top of max: a fail-open write must not wait for a tailscaled, route or WAN check that holds
// the control slot (before the commit rebuild the owner wrote it directly).
func newPool(max, tcp, udp, ctl int) *pool {
	return &pool{max: max + 3, reserve: [numCls]int{tcp, udp, ctl, 1, 1, 1}}
}

func (p *pool) canStart(c netClass) bool {
	if p.running[c] < p.reserve[c] {
		return true
	}
	shared := p.max
	used := 0
	for i := netClass(0); i < numCls; i++ {
		shared -= p.reserve[i]
		if p.running[i] > p.reserve[i] {
			used += p.running[i] - p.reserve[i]
		}
	}
	return used < shared
}

func (p *pool) total() int {
	n := 0
	for _, r := range p.running {
		n += r
	}
	return n
}

// submit queues j and starts whatever the reservations allow.
func (l *Loop) submit(j job) {
	l.pool.queue[j.cls] = append(l.pool.queue[j.cls], j)
	l.pump()
}

func (l *Loop) pump() {
	if l.pumping {
		return
	}
	l.pumping = true
	defer func() { l.pumping = false }()
	for again := true; again; {
		again = false
		// sync and ctl first, then udp, then tcp: short control work is never queued
		// behind a burst of probes.
		for _, c := range []netClass{clsSync, clsWG, clsCtl, clsUDP, clsTCP, clsSpeed} {
			for len(l.pool.queue[c]) > 0 && l.pool.canStart(c) {
				j := l.pool.queue[c][0]
				l.pool.queue[c] = l.pool.queue[c][1:]
				if j.ctx.Err() != nil { // generation changed or shutdown while queued
					l.handleResult(workResult{cls: clsNone, kind: j.kind, gen: j.gen, act: j.act, cancelled: true})
					again = true
					continue
				}
				l.pool.running[c]++
				if j.kind == resProbe && c == clsTCP {
					l.curlRunning++
				}
				l.running.Add(1)
				go l.runJob(j)
			}
		}
	}
}

func (l *Loop) runJob(j job) {
	r := j.run(j.ctx)
	r.cls, r.kind, r.gen, r.act = j.cls, j.kind, j.gen, j.act
	l.post(r)
}

// post hands a result to the owner; it gives up when the loop is shutting down.
func (l *Loop) post(r workResult) {
	l.pending.Add(1)
	select {
	case l.results <- r:
	case <-l.runCtx.Done():
		l.pending.Add(-1)
	}
}
