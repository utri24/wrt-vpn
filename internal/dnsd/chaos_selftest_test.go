package dnsd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/dnspolicy"
)

// TestChaosSelftest proves each check can fire: it corrupts the ground truth
// the checks read (or calls a liveness check with a wrong expectation) and
// requires the named id to fail. A check that cannot fire would make a green
// chaos run meaningless.
func TestChaosSelftest(t *testing.T) {
	fleet, prohibited := int64(1), int64(3)
	direct := string(DefaultConfig().RenderServers(dnspolicy.Direct))
	tunnel := string(DefaultConfig().RenderServers(dnspolicy.Tunnel))
	rescue := string(DefaultConfig().RenderServers(dnspolicy.Rescue))

	cases := []struct {
		id     string
		seed   int64
		mutate func(c *dchaos)
		check  func(c *dchaos)
	}{
		{"DI1", fleet, func(c *dchaos) { c.dmSet(func() { c.h.dm.loaded = []string{"1.2.3.4#53"} }) }, nil},
		{"DI1", fleet, func(c *dchaos) {
			c.dmSet(func() { c.h.dm.loaded = []string{"77.88.8.8#53", "77.88.8.1#53"} })
			os.WriteFile(c.h.cfg.ModeFile, []byte("direct\n"), 0o644)
		}, nil},
		{"DI1", fleet, func(c *dchaos) {
			// a failed rescue write left its first line behind
			os.WriteFile(c.h.cfg.ServersFile, []byte("server=77.88.8.8\n"), 0o644)
		}, nil},
		{"DI3", fleet, func(c *dchaos) {
			// a cut file that nothing repairs although storage works
			os.WriteFile(c.h.cfg.ServersFile, []byte("server=127.0.0.1#5055\n"), 0o644)
			c.h.rf.mu.Lock()
			c.h.rf.writes = append(c.h.rf.writes, "x")
			c.h.rf.writeOrds = append(c.h.rf.writeOrds, 1<<30)
			c.h.rf.writeOK = append(c.h.rf.writeOK, false)
			c.h.rf.mu.Unlock()
			c.storageOKSince = c.h.clk.Now().Add(-time.Minute)
		}, func(c *dchaos) { c.checkDI2DI3(c.snap(), "server=127.0.0.1#5055\n", true) }},
		{"DI2", prohibited, func(c *dchaos) {
			c.dmSet(func() { c.h.dm.history = append(c.h.dm.history, []string{"77.88.8.8#53"}) })
		}, nil},
		{"DI3", fleet, func(c *dchaos) { os.WriteFile(c.h.cfg.ServersFile, []byte(direct+rescue), 0o644) }, nil},
		{"DI6", fleet, func(c *dchaos) { os.WriteFile(c.h.cfg.ModeFile, []byte("direct\n"), 0o644) }, nil},
		{"DI6", fleet, func(c *dchaos) {
			// a suffixed mode names the wrong tier
			os.WriteFile(c.h.cfg.ModeFile, []byte(c.otherTier()+" unverified\n"), 0o644)
		}, nil},
		{"DI6", fleet, func(c *dchaos) {
			st, _ := c.statusNow()
			st.Tier = c.otherTier()
			b, _ := json.Marshal(st)
			os.WriteFile(c.h.cfg.StatusFile, b, 0o644)
		}, nil},
		{"DI6", fleet, func(c *dchaos) {
			// the excuse ends at the first successful publication, even one
			// that rewrites the same bytes
			wrong := c.otherTier()
			os.WriteFile(c.h.cfg.ModeFile, []byte(wrong+"\n"), 0o644)
			c.rfSet(func() { c.h.rf.failTelem, c.h.rf.failRemove = true, true })
			c.checkAll()
			if c.res.fails["DI6"] != nil {
				c.t.Fatalf("DI6 fired during the blind period: %s", c.res.fails["DI6"])
			}
			c.rfSet(func() { c.h.rf.failTelem, c.h.rf.failRemove = false, false })
			c.h.rf.WriteMode(wrong)
		}, nil},
		{"DI7", fleet, func(c *dchaos) {
			c.h.rf.WriteServers([]byte(direct)) // a write no dump has followed
			os.WriteFile(c.h.cfg.ModeFile, []byte("direct\n"), 0o644)
		}, nil},
		{"DI7", fleet, func(c *dchaos) {
			// a dump of another dnsmasq process, published after it was replaced
			tok, _, _ := c.modeNow()
			c.h.dm.bounce()
			c.h.rf.WriteMode(tok)
		}, nil},
		{"DI7", fleet, func(c *dchaos) {
			// a failed write attempt after the dump
			cur, _ := os.ReadFile(c.h.cfg.ServersFile)
			c.rfSet(func() { c.h.rf.failServers = true })
			c.h.rf.WriteServers(cur)
		}, nil},
		{"DI7", fleet, func(c *dchaos) { c.h.dm.Reload(nil) }, nil}, // a reload attempt after the dump
		{"DI10", fleet, func(c *dchaos) {
			cur, _ := os.ReadFile(c.h.cfg.ServersFile) // a rewrite although dnsmasq held the right set
			c.h.rf.WriteServers(cur)
		}, nil},
		{"DI10", fleet, func(c *dchaos) {
			// the dump held an extra upstream on its last line, but both reads
			// lost that line: the selector saw exactly the file's set
			cur, _ := os.ReadFile(c.h.cfg.ServersFile)
			tier := c.tierOfFile(string(cur))
			want := c.tierKeys(tier)
			c.dmSet(func() {
				c.h.dm.dumpRecs = append(c.h.dm.dumpRecs, dumpRec{ord: c.h.seq.n(), pid: c.h.dm.pid, instances: 1,
					set: append(append([]string(nil), want...), "9.9.9.9#53"), readSets: [][]string{want, want}, reads: []string{"h", "h"}})
			})
			c.h.seq.add("dump")
			c.h.rf.WriteServers(cur)
		}, nil},
		{"DI7", fleet, func(c *dchaos) {
			// the mode file is gone, but a status file claims ok after a write no dump has followed
			cur, _ := os.ReadFile(c.h.cfg.ServersFile)
			tier := c.tierOfFile(string(cur))
			c.h.rf.WriteServers(cur)
			os.Remove(c.h.cfg.ModeFile)
			st, _ := c.statusNow()
			st.Tier, st.ReconState = tier, "ok"
			b, _ := json.Marshal(st)
			os.WriteFile(c.h.cfg.StatusFile, b, 0o644)
		}, nil},
		{"DI7", fleet, func(c *dchaos) {
			// mode file gone; a fresh ok status written after dnsmasq was replaced
			// (the last mode write predates the replacement, the status write does not)
			tier, _, _ := c.modeNow()
			c.h.dm.bounce()
			os.Remove(c.h.cfg.ModeFile)
			st, _ := c.statusNow()
			st.Tier, st.ReconState = tier, "ok"
			b, _ := json.Marshal(st)
			c.h.rf.WriteStatus(b)
		}, nil},
		{"DI11", fleet, func(c *dchaos) {
			for i := 0; i < 2; i++ {
				cur, _ := os.ReadFile(c.h.cfg.ServersFile)
				c.h.rf.WriteServers(cur)
				c.h.dm.Reload(nil)
				c.h.clk.Advance(10 * time.Second)
			}
		}, nil},
		{"DI12", fleet, func(c *dchaos) { // three answered reconciliations
			p := c.snap().pid
			for i := 0; i < 3; i++ {
				c.h.seq.add(fmt.Sprintf("pid:%d:1", p))
				c.h.seq.add("local:0")
			}
			c.h.seq.add(fmt.Sprintf("pid:%d:1", p))
			c.h.dm.Restart(nil)
		}, nil},
		{"DI12", fleet, func(c *dchaos) { // three timeouts, but another process is restarted
			p := c.snap().pid
			for i := 0; i < 3; i++ {
				c.h.seq.add(fmt.Sprintf("pid:%d:1", p))
				c.h.seq.add("local:T")
			}
			c.h.seq.add(fmt.Sprintf("pid:%d:1", p))
			c.dmSet(func() { c.h.dm.pid++ })
			c.h.dm.Restart(nil)
		}, nil},
		{"DI12", fleet, func(c *dchaos) { // the run is interrupted by a reconciliation that found dnsmasq down
			p := c.snap().pid
			for _, e := range []string{"pid:%d:1", "local:T", "pid:0:0", "pid:%d:1", "local:T", "pid:%d:1", "local:T", "pid:%d:1"} {
				if strings.Contains(e, "%d") {
					e = fmt.Sprintf(e, p)
				}
				c.h.seq.add(e)
			}
			c.h.dm.Restart(nil)
		}, nil},
		{"DI13", fleet, func(c *dchaos) {
			n := c.h.clk.Now()
			c.dmSet(func() { c.h.dm.restartAt = append(c.h.dm.restartAt, n, n.Add(time.Minute)) })
		}, nil},
		{"DI16", fleet, func(c *dchaos) {
			c.h.rf.mu.Lock()
			first := len(c.h.rf.writes)
			c.h.rf.mu.Unlock()
			c.h.rf.WriteServers([]byte(tunnel))
			c.checkDI16(first)
		}, nil},
		{"DI17", fleet, func(c *dchaos) { c.h.pr.mu.Lock(); c.h.pr.maxInflight = 99; c.h.pr.mu.Unlock() }, nil},
		{"DI19", fleet, func(c *dchaos) {
			c.h.tun.mu.Lock()
			c.h.tun.calls = append(c.h.tun.calls, []string{"tunnel_google"})
			c.h.tun.mu.Unlock()
		}, nil},
		{"DL8", prohibited, func(c *dchaos) { c.noPassSince = c.h.clk.Now().Add(-100 * time.Second) }, nil},
		{"DL1", fleet, func(c *dchaos) {
			for _, r := range c.h.cfg.Resolvers {
				c.downPorts[r.Port] = true
			}
			c.applyProbes()
			c.advance(45 * time.Second) // rescue
			c.healAt = c.h.clk.Now()
		}, func(c *dchaos) { c.liveEncrypted() }},
		{"DL4", fleet, func(c *dchaos) { c.encDownAt = c.h.clk.Now() }, func(c *dchaos) { c.liveRescue() }},
		{"DL6", fleet, func(c *dchaos) {
			os.WriteFile(c.h.cfg.ModeFile, []byte("direct unverified\n"), 0o644)
			c.healAt = c.h.clk.Now()
		}, func(c *dchaos) { c.liveOK() }},
		{"E1", fleet, func(c *dchaos) {
			for i := 0; i < 400; i++ {
				c.h.sys.WriteLine(SyslogTag, fmt.Sprintf("tier=tunnel health=failing providers=0/1 #%d", i))
			}
		}, func(c *dchaos) { c.checkE1() }},
		{"E1all", fleet, func(c *dchaos) {
			for i := 0; i < 2000; i++ {
				c.h.sys.WriteLine(SyslogTag, fmt.Sprintf("servers file write failed: disk full #%d", i))
			}
		}, func(c *dchaos) { c.checkE1() }},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.id, func(t *testing.T) {
			c := newChaos(t, tc.seed)
			c.advance(70 * time.Second) // a verified steady state first
			if f := c.res.fails[tc.id]; f != nil {
				t.Fatalf("%s already failing before the mutation: %s", tc.id, f)
			}
			tc.mutate(c)
			if tc.check != nil {
				tc.check(c)
			} else {
				c.checkAll()
			}
			if c.res.fails[tc.id] == nil {
				t.Errorf("%s did not fire (fails: %v)", tc.id, c.res.fails)
			}
		})
	}
}

// otherTier names a tunnel/direct tier other than the one the file holds.
func (c *dchaos) otherTier() string {
	if t, _ := c.knownFileTier(); t == "direct" {
		return "tunnel"
	}
	return "direct"
}
