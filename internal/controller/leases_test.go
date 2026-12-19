package controller

import (
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/commit"
	"github.com/utri24/wrt-vpn/internal/controller/planner"
)

// R2-F2 (owner side): a held lease whose session vanished is re-acquired once
// the fast interval passed, not at once and not never.
func TestSyncLeasesReacquiresLostSessionAfterFast(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.ready = true
	e.l.leases = leaseState{seeded: true, held: map[planner.LeaseKey]bool{}}
	e.l.view.TCP.Selected = "utri-ssh"
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.acqs) != 1 || e.utri.acqs[0] != "tcp:tcp:sel" {
		t.Fatalf("acquires: %v", e.utri.acqs)
	}
	e.utri.setState("stopped") // ssh exited
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.acqs) != 1 {
		t.Fatalf("re-acquired before the fast interval: %v", e.utri.acqs)
	}
	if e.l.view.Utri.State != planner.UtriNone {
		t.Fatal("planner still believes in a session")
	}
	e.clk.Advance(e.l.cfg.Intervals.Fast.D() + time.Second)
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.acqs) != 2 {
		t.Fatalf("lost session not re-acquired: %v", e.utri.acqs)
	}
	if len(e.utri.rels) != 0 {
		t.Fatalf("releases: %v", e.utri.rels)
	}
}

// Leases follow the state: acquire before release, nothing released while the
// override Xray actually runs is still utri.
func TestSyncLeasesFollowSelection(t *testing.T) {
	e := directLoop(t, opts{})
	e.l.ready = true
	e.l.leases = leaseState{seeded: true, held: map[planner.LeaseKey]bool{}}
	e.l.view.TCP.Selected = "utri-ssh"
	e.l.syncLeases(e.clk.Now())
	e.l.view.TCP.Selected = "proxy-welcome"
	e.l.bals["tcp"].fact = commit.Fact{Kind: commit.Tag, Tag: "utri-ssh"} // the read still shows utri
	e.l.bals["tcp"].possible = commit.Set{"utri-ssh": true}
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.rels) != 0 {
		t.Fatalf("released while Xray still routes through utri: %v", e.utri.rels)
	}
	e.l.bals["tcp"].fact = commit.Fact{Kind: commit.Tag, Tag: "proxy-welcome"}
	e.l.bals["tcp"].possible = commit.Set{"proxy-welcome": true}
	e.l.syncLeases(e.clk.Now())
	if len(e.utri.rels) != 1 || e.utri.rels[0] != "tcp:tcp:sel" {
		t.Fatalf("releases: %v", e.utri.rels)
	}
}

// An alert tied to a round is raised once per net, round and kind.
func TestAlertOncePerRoundAndKind(t *testing.T) {
	e := directLoop(t, opts{})
	a := planner.Alert{Net: "tcp", Kind: "no-candidate", RoundID: 7}
	if !e.l.alertOnceFor(a) || e.l.alertOnceFor(a) {
		t.Fatal("same round and kind must alert once")
	}
	a.RoundID = 8
	if !e.l.alertOnceFor(a) {
		t.Fatal("a new round alerts again")
	}
	ctl := planner.Alert{Kind: "ctl-exhausted"}
	if !e.l.alertOnceFor(ctl) || !e.l.alertOnceFor(ctl) {
		t.Fatal("alerts without a round are never deduplicated here")
	}
}
