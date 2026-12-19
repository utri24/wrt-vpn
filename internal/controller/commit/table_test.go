package commit

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

var (
	fullW = map[string]bool{"direct": true, "a": true, "b": true}
	tagT  = func(s string) Fact { return Fact{Kind: Tag, Tag: s} }
	noneF = Fact{Kind: None}
	unkF  = Fact{}
)

func fstr(f Fact) string {
	switch f.Kind {
	case Tag:
		return "T:" + f.Tag
	case None:
		return "N"
	}
	return "U:" + f.Why
}

func mkReq(f *fake, want [3]string, writable map[string]bool) Request {
	return Request{
		Gen:       strconv.Itoa(f.runGen),
		Balancers: map[string]string{NetTCP: "bt", NetUDP: "bu", NetCtl: "bc"},
		Want:      map[string]string{NetTCP: want[0], NetUDP: want[1], NetCtl: want[2]},
		Writable:  writable, FailOpen: "direct",
	}
}

func TestPlan(t *testing.T) {
	steps := func(ss []Step) string {
		var o []string
		for _, s := range ss {
			o = append(o, s.Net+":"+s.Tag)
		}
		return strings.Join(o, ",")
	}
	rows := []struct {
		name          string
		tcp, udp, ctl Fact
		want          [3]string
		noUDP         bool
		exp           string
	}{
		{"enter direct", tagT("a"), tagT("a"), tagT("a"), [3]string{"direct", "direct", "a"}, false, "tcp:direct,udp:direct"},
		{"leave direct", tagT("direct"), tagT("direct"), tagT("a"), [3]string{"a", "a", "a"}, false, "udp:a,tcp:a"},
		{"tcp unknown to vpn", unkF, tagT("direct"), tagT("a"), [3]string{"a", "a", "a"}, false, "udp:a,tcp:a"},
		{"tcp none to vpn", noneF, noneF, tagT("a"), [3]string{"a", "a", "a"}, false, "udp:a,tcp:a"},
		{"vpn to vpn", tagT("a"), tagT("a"), tagT("a"), [3]string{"b", "b", "a"}, false, "tcp:b,udp:b"},
		{"ctl independent", tagT("a"), tagT("a"), tagT("a"), [3]string{"a", "a", "b"}, false, "ctl:b"},
		{"ctl unknown", tagT("a"), tagT("a"), unkF, [3]string{"a", "a", "a"}, false, "ctl:a"},
		{"unmanaged udp", tagT("direct"), unkF, tagT("a"), [3]string{"a", "a", "a"}, true, "tcp:a"},
		{"nothing to do", tagT("a"), tagT("a"), tagT("a"), [3]string{"a", "a", "a"}, false, ""},
		{"read only wants", unkF, unkF, unkF, [3]string{"a", "", ""}, false, "tcp:a"},
	}
	for _, r := range rows {
		f := newFake("", "", "")
		rq := mkReq(f, r.want, fullW)
		if r.noUDP {
			delete(rq.Balancers, NetUDP)
		}
		got := steps(Plan(map[string]Fact{NetTCP: r.tcp, NetUDP: r.udp, NetCtl: r.ctl}, rq))
		if got != r.exp {
			t.Errorf("%s: got %q want %q", r.name, got, r.exp)
		}
	}
}

func TestPrecondition(t *testing.T) {
	rows := []struct {
		name     string
		tcp, udp Fact
		step     Step
		noUDP    bool
		exp      string
	}{
		{"udp direct, tcp direct", tagT("direct"), tagT("a"), Step{NetUDP, "direct"}, false, ""},
		{"udp direct, tcp vpn", tagT("a"), tagT("a"), Step{NetUDP, "direct"}, false, "hold-tcp-not-direct"},
		{"udp direct, tcp none", noneF, tagT("a"), Step{NetUDP, "direct"}, false, "hold-tcp-not-direct"},
		{"udp direct, tcp unknown", unkF, tagT("a"), Step{NetUDP, "direct"}, false, "hold-tcp-not-direct"},
		{"udp vpn is free", unkF, unkF, Step{NetUDP, "a"}, false, ""},
		{"tcp vpn from vpn", tagT("a"), unkF, Step{NetTCP, "b"}, false, ""},
		{"tcp vpn, udp vpn confirmed", tagT("direct"), tagT("a"), Step{NetTCP, "a"}, false, ""},
		{"tcp vpn, udp direct", tagT("direct"), tagT("direct"), Step{NetTCP, "a"}, false, "hold-udp-not-confirmed"},
		{"tcp vpn, udp unknown", tagT("direct"), unkF, Step{NetTCP, "a"}, false, "hold-udp-not-confirmed"},
		{"tcp vpn, both none", noneF, noneF, Step{NetTCP, "a"}, false, "hold-udp-not-confirmed"},
		{"tcp vpn, udp unmanaged", unkF, unkF, Step{NetTCP, "a"}, true, ""},
		{"tcp direct is free", tagT("a"), unkF, Step{NetTCP, "direct"}, false, ""},
		{"ctl is free", unkF, unkF, Step{NetCtl, "a"}, false, ""},
	}
	for _, r := range rows {
		rq := mkReq(newFake("", "", ""), [3]string{}, fullW)
		if r.noUDP {
			delete(rq.Balancers, NetUDP)
		}
		got := Precondition(map[string]Fact{NetTCP: r.tcp, NetUDP: r.udp}, rq, r.step)
		if got != r.exp {
			t.Errorf("%s: got %q want %q", r.name, got, r.exp)
		}
	}
}

func wstr(ws []Write) string {
	var o []string
	for _, w := range ws {
		s := w.Net + ">" + w.Tag
		if w.Confirmed {
			s += "+"
		} else {
			s += "-"
		}
		if w.Err != nil {
			s += "!"
		}
		o = append(o, s)
	}
	return strings.Join(o, ",")
}

func rstr(rs []Refusal) string {
	var o []string
	for _, r := range rs {
		o = append(o, r.Net+">"+r.Tag+":"+r.Why)
	}
	return strings.Join(o, ",")
}

func TestRunTable(t *testing.T) {
	rows := []struct {
		name              string
		init, want        [3]string
		sched             map[string]string
		genBad            bool
		writable          map[string]bool
		readOnly          bool
		facts, writes     string // facts: tcp udp ctl
		refused, real     string
		genChanged, readK bool
	}{
		{name: "clean enter direct", init: [3]string{"a", "a", "a"}, want: [3]string{"direct", "direct", "a"}, writable: fullW,
			facts: "T:direct T:direct T:a", writes: "tcp>direct+,udp>direct+", real: "direct direct a", readK: true},
		{name: "clean leave direct", init: [3]string{"direct", "direct", "a"}, want: [3]string{"a", "a", "a"}, writable: fullW,
			facts: "T:a T:a T:a", writes: "udp>a+,tcp>a+", real: "a a a", readK: true},
		{name: "nothing to do", init: [3]string{"a", "a", "a"}, want: [3]string{"a", "a", "a"}, writable: fullW,
			facts: "T:a T:a T:a", real: "a a a", readK: true},
		{name: "none reads as None", init: [3]string{"", "", ""}, want: [3]string{}, writable: fullW,
			facts: "N N N", real: "  ", readK: true},
		{name: "F1 on tcp write holds udp", init: [3]string{"a", "a", "a"}, want: [3]string{"direct", "direct", "a"}, writable: fullW,
			sched: map[string]string{"rpc4": "F1"}, facts: "T:a T:a T:a", writes: "tcp>direct-!",
			refused: "udp>direct:hold-tcp-not-direct", real: "a a a", readK: true},
		{name: "F2 lost reply still confirms by read-back", init: [3]string{"a", "a", "a"}, want: [3]string{"direct", "direct", "a"}, writable: fullW,
			sched: map[string]string{"rpc4": "F2"}, facts: "T:direct T:direct T:a", writes: "tcp>direct+!,udp>direct+", real: "direct direct a", readK: true},
		{name: "F3 read failure", init: [3]string{"a", "a", "a"}, want: [3]string{}, writable: fullW,
			sched: map[string]string{"rpc2": "F3"}, facts: "T:a U:read-failed T:a", real: "a a a", readK: true},
		{name: "readback failure", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "a"}, writable: fullW,
			sched: map[string]string{"rpc5": "F3"}, facts: "U:readback-failed T:b T:a", writes: "tcp>b-,udp>b+", real: "b b a", readK: true},
		{name: "tcp read failed: no read, no write; udp held", init: [3]string{"a", "a", "a"}, want: [3]string{"direct", "direct", "a"}, writable: fullW,
			sched: map[string]string{"rpc1": "F3"}, facts: "U:read-failed T:a T:a", refused: "tcp>direct:hold-not-read,udp>direct:hold-tcp-not-direct", real: "a a a", readK: true},
		{name: "tcp read failed even when a write would be a no-op", init: [3]string{"direct", "a", "a"}, want: [3]string{"direct", "direct", "a"}, writable: fullW,
			sched: map[string]string{"rpc1": "F3"}, facts: "U:read-failed T:a T:a", refused: "tcp>direct:hold-not-read,udp>direct:hold-tcp-not-direct", real: "direct a a", readK: true},
		{name: "ctl read failed is not written", init: [3]string{"a", "a", "a"}, want: [3]string{"a", "a", "b"}, writable: fullW,
			sched: map[string]string{"rpc3": "F3"}, facts: "T:a T:a U:read-failed", refused: "ctl>b:hold-not-read", real: "a a a", readK: true},
		{name: "udp unconfirmed (no want) holds tcp on direct", init: [3]string{"direct", "direct", "a"}, want: [3]string{"a", "", "a"}, writable: fullW,
			facts: "T:direct T:direct T:a", refused: "tcp>a:hold-udp-not-confirmed", real: "direct direct a", readK: true},
		{name: "F5 refuses every write", init: [3]string{"a", "a", "a"}, want: [3]string{"direct", "direct", "b"}, writable: fullW, genBad: true,
			facts: "U:gen-unreadable U:gen-unreadable U:gen-unreadable", refused: "tcp>direct:gen-unreadable,udp>direct:hold-tcp-not-direct,ctl>b:gen-unreadable", real: "a a a", readK: true},
		{name: "F4 before final check", init: [3]string{"a", "a", "a"}, want: [3]string{}, writable: fullW,
			sched: map[string]string{"gen2": "F4"}, facts: "U:xray-restart U:xray-restart U:xray-restart", real: "  ", genChanged: true, readK: true},
		{name: "F4 at start does no RPC", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "b"}, writable: fullW,
			sched: map[string]string{"gen1": "F4"}, facts: "U:xray-restart U:xray-restart U:xray-restart", real: "  ", genChanged: true},
		{name: "F4 before write check", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "a"}, writable: fullW,
			sched: map[string]string{"gen2": "F4"}, facts: "U:xray-restart U:xray-restart U:xray-restart", real: "  ", genChanged: true, readK: true},
		{name: "read-only sync", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "b"}, readOnly: true, writable: fullW,
			facts: "T:a T:a T:a", real: "a a a", readK: true},
		{name: "nil Writable", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "b"},
			facts: "T:a T:a T:a", real: "a a a", readK: true},
		{name: "unwritable tag", init: [3]string{"a", "a", "a"}, want: [3]string{"b", "b", "a"}, writable: map[string]bool{"a": true, "direct": true},
			facts: "T:a T:a T:a", refused: "tcp>b:not-writable,udp>b:not-writable", real: "a a a", readK: true},
		{name: "F1 on ctl keeps old fact", init: [3]string{"a", "a", "a"}, want: [3]string{"a", "a", "b"}, writable: fullW,
			sched: map[string]string{"rpc4": "F1"}, facts: "T:a T:a T:a", writes: "ctl>b-!", real: "a a a", readK: true},
	}
	for _, r := range rows {
		f := newFake(r.init[0], r.init[1], r.init[2])
		f.sched, f.genBad = r.sched, r.genBad
		f.canWrite, f.writable = !r.readOnly && r.writable != nil, r.writable
		rq := mkReq(f, r.want, r.writable)
		res := Run(context.Background(), f.deps(!r.readOnly), rq)
		if m := f.lastCallMsg(); m != "" {
			t.Errorf("%s: %s", r.name, m)
		}
		var fs []string
		for _, n := range allNets {
			fs = append(fs, fstr(res.Facts[n]))
		}
		real := f.ov["bt"] + " " + f.ov["bu"] + " " + f.ov["bc"]
		got := []string{strings.Join(fs, " "), wstr(res.Writes), rstr(res.Refused), real}
		exp := []string{r.facts, r.writes, r.refused, r.real}
		if fmt.Sprint(got) != fmt.Sprint(exp) {
			t.Errorf("%s:\n got %q\nwant %q", r.name, got, exp)
		}
		if res.GenChanged != r.genChanged || res.ReadOKAt.IsZero() == r.readK || len(f.viol) > 0 {
			t.Errorf("%s: genChanged=%v readOKAt=%v viol=%v", r.name, res.GenChanged, res.ReadOKAt, f.viol)
		}
		if r.genChanged && res.LiveGen != strconv.Itoa(f.gen) {
			t.Errorf("%s: LiveGen %q", r.name, res.LiveGen)
		}
	}
}

func TestRunCancelledContext(t *testing.T) {
	f := newFake("a", "a", "a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := Run(ctx, f.deps(true), mkReq(f, [3]string{"b", "b", "b"}, fullW))
	if f.rpcs != 0 || f.overrides != 0 || f.gchecks > 1 {
		t.Fatalf("rpcs=%d overrides=%d", f.rpcs, f.overrides)
	}
	for _, n := range allNets {
		if fa := res.Facts[n]; fa.Kind != Unknown || fa.Why != "interrupted" {
			t.Errorf("%s: %s", n, fstr(fa))
		}
	}
}

// Cancelling after a given RPC must stop further RPCs and never leave a Tag or
// None fact for a balancer whose write was attempted after its last read.
func TestRunCancelMidway(t *testing.T) {
	for after := 1; after <= 9; after++ {
		f := newFake("a", "a", "a")
		ctx, cancel := context.WithCancel(context.Background())
		f.cancel, f.cancelAfterRPC = cancel, after
		f.canWrite, f.writable = true, fullW
		res := Run(ctx, f.deps(true), mkReq(f, [3]string{"direct", "direct", "b"}, fullW))
		if f.rpcs > after {
			t.Errorf("after %d: %d RPCs issued", after, f.rpcs)
		}
		for _, n := range allNets {
			fa := res.Facts[n]
			if f.pend[balName[n]] && fa.Kind != Unknown {
				t.Errorf("after %d: %s is %s with an unread write", after, n, fstr(fa))
			}
			if fa.Kind == Tag && fa.Tag != f.ov[balName[n]] {
				t.Errorf("after %d: %s fact %s != real %q", after, n, fstr(fa), f.ov[balName[n]])
			}
			if fa.Kind == Unknown && fa.Why != "interrupted" {
				t.Errorf("after %d: %s why %q", after, n, fa.Why)
			}
		}
		if len(f.viol) > 0 {
			t.Errorf("after %d: %v", after, f.viol)
		}
	}
}

// Codex r1 blocker 2: an unreadable opening generation check must not suppress
// the final one; a restart between two reads is then caught at the end.
func TestRunChecksGenerationAfterTransientReadFailure(t *testing.T) {
	f := newFake("a", "a", "a")
	f.canWrite, f.writable = true, fullW
	f.sched = map[string]string{"pre2": "F4"}
	d := f.deps(true)
	readGen := d.Gen
	first := true
	d.Gen = func() (string, bool) {
		if first {
			first = false
			return "", false
		}
		return readGen()
	}
	got := Run(context.Background(), d, mkReq(f, [3]string{"a", "a", "a"}, fullW))
	if f.ov["bt"] != "" || f.gen != 2 {
		t.Fatalf("restart did not fire: generation=%d TCP=%q", f.gen, f.ov["bt"])
	}
	if !got.GenChanged || got.Facts[NetTCP].Kind != Unknown {
		t.Fatalf("returned an old-process TCP fact after restart: %+v", got)
	}
}
