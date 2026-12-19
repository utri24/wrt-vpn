# ADR: fleet DNS, encrypted by default with tiered fallback (2026-12-16)

- **Status:** Proposed (2026-12-16). Owner agreed to the direction and to the
  rescue default in review of #56. Lab rollout may start; production cutover
  needs the acceptance in section 8 and a per-router request.
- **Amendment 2026-12-18 (owner decision):** prod-d uses the standard profile.
  Rescue is allowed fleet-wide. The `rescue prohibited` option remains in the
  selector, but no router uses it. The prod-d exception (rescue prohibited,
  a second tunnel listener on 5054, which was the fourth DNS listener, and its
  own template) is withdrawn by this amendment. The availability-first default
  the owner approved on 2026-10-16 is unchanged and now applies to prod-d too. prod-d itself has not been changed: it
  still runs the shell `encrypted-dns` profile described below, and its
  migration is a separate, explicitly requested step. Statements below about
  prod-d's audit result and its profile today are history; statements about
  the target profile and procedures are corrected to the standard profile.
- **Revision 2 (2026-12-16):** Codex review of PR #58 (five blockers) and the
  seven-router audit. Changes: rescue is UDP-for-UDP only (a documented
  limitation), two probe names, dwell never holds a failing tier, a reload
  commit protocol, established tunnel connections, the persistent Xray render
  source for D6, audit results in section 1, and concrete pass criteria.
- **Revision 3 (2026-12-16):** second Codex round found blockers in the rev 2
  pass criteria and procedures. Simplified rather than patched (AGENTS.md
  review rule): the ADR fixes scenarios and binary pass criteria, and numeric
  budgets come from the lab baseline. Reload confirmation is replaced by an
  independent resolver-egress check in monitoring. Dwell limits only elective
  fail-back. The rollout has an explicit order and rollback artifact list.
- **Revision 3.1 (2026-12-16):** third Codex round, six narrow fixes:
  - `rescue` exits on any encrypted pass in two rounds;
  - the all-VPN-down pass allows `tunnel(direct-egress)`;
  - the limit of the egress check is stated;
  - prod-d is upgraded in place, and its rescue setting is checked against
    inventory;
  - D6 holds endpoint refresh during cutover and rolls back by re-rendering.
- **Revision 4 (2026-12-16):** review on PR #58, with its P1 claims verified on
  lab2:
  - the policy reconciles what dnsmasq actually loaded, using a SIGUSR1
    dump, instead of trusting signal delivery;
  - the resolver-egress check is demoted to a per-listener diagnostic with
    corrected semantics;
  - probes run in parallel and thresholds are in elapsed time;
  - commissioning distinguishes migration states;
  - isp-c is qualified before prod-b;
  - the availability cost of a fast `rescue` exit is measured;
  - peak memory is recorded.
- **Revision 4.1 (2026-12-16):** second review of rev 4 on PR #58:
  - reconciliation accepts only a fresh, complete dump from the current
    dnsmasq process;
  - liveness is separated from failed introspection, and restarts are
    bounded;
  - the SIGUSR1 claims are limited to loaded upstream addresses (verified in
    the dnsmasq 2.90 source);
  - prod-d keeps the encrypted-tier thresholds.
- **Revision 5.1 (2026-12-16):** from the implementation review (PR #63):
  - reloads use `kill -HUP` to the ujail PID (verified on lab2);
  - a mismatch never restarts dnsmasq, only an unresponsive one does;
  - exactly one dnsmasq instance is required;
  - the restart budget is persisted before each restart.
- **Revision 5 (2026-12-16):** the policy is implemented in Go, as a
  `dns` subcommand of the `wrt-priority` binary that runs as its own
  process and procd service (D3). The extended shell policy is dropped as a
  target.
- **Issue:** #56. Related: #45 (router memory), #49 (batched Xray restart),
  #9 (Russian CDN locality), #14 (no endpoint DNS name), #22 (wrt-priority v2),
  #57 (established flows keep their outbound).
- **Scope:** names resolved through the router: LAN clients that use the
  router's DNS and router-originated lookups. Clients with hardcoded DNS or
  browser DoH are out of scope.
- **Supersedes:** the lab3 `127.0.0.1#5353` hotfix of 2026-12-16 as a
  pattern. encrypted-dns.md remains the implementation
  description of the profile this ADR extends.

## 1. Context

**Incident (2026-12-16).** Behind lab3 on isp-b, `www.facebook.com`,
`m.facebook.com`, `static.xx.fbcdn.net` and `graph.facebook.com` returned
NXDOMAIN 3/3 through dnsmasq's plaintext upstream `1.1.1.1:53`. The same names
resolved through Xray's DNS listener. A working VPN path did not help: the
browser never got an address. The hotfix pointed dnsmasq at
`127.0.0.1#5353` (Xray `dns-fwd-in`) with `1.1.1.1` second and
`strictorder=1`.

**Plaintext forgery is per ISP (audit, 2026-12-16).** `www.facebook.com A`
sent directly over the WAN to `1.1.1.1` and `8.8.8.8`, three times each:

| Router | Uplink | 1.1.1.1 | 8.8.8.8 | Upstream dnsmasq uses today |
|---|---|---|---|---|
| lab3 | isp-b | NXDOMAIN 3/3 | NXDOMAIN 3/3 | Xray `:5353`, then 1.1.1.1 (hotfix) |
| prod-a | isp-b (ONT) | NXDOMAIN 3/3 | NXDOMAIN 3/3 | Gateway 192.168.1.1 |
| prod-b | isp-c (Cudy) | NXDOMAIN 3/3 | NXDOMAIN 3/3 | Gateway 192.168.10.1 |
| prod-c | isp-a | NOERROR | NOERROR | 1.1.1.1, 8.8.8.8 |
| prod-d | isp-a | timeout | NOERROR | Tunnel DoH (`encrypted-dns`) |
| lab1 | isp-a | timeout (2+ of 3) | answered | 1.1.1.1 and two ISP resolvers |
| lab2 | isp-a | timeouts | answered | MosDNS tiers |

The gateway resolvers of prod-a and prod-b answered Facebook correctly
at test time; that proves nothing about other names or other days. 

**The hotfix's tunnel bypasses wrt-priority (verified).** In Xray 26.11.9 a
`tag` on an individual DNS server replaces the DNS module tag
(`app/dns/dns.go` lines 143–145; applied as the inbound tag in
`app/dns/nameserver.go` line 184). The lab3, lab1, prod-a and
prod-b templates tag their servers `tunneled-doh` and `bootstrap`, while
the balancer rules match `dns-internal`. No rule matches, so both servers use
the first outbound, `proxy-welcome`. Measured on lab3 with the hotfix live
(dnsmasq's first server was `127.0.0.1#5353`) and `ts-exit` selected by the
running controller (`/tmp/wrt-priority/tcp.selected`), using uncached A
lookups sent straight to `:5353` (Xray outbound uplink counters):

| Run | proxy-welcome | ts-exit | ts-nano | utri-ssh |
|---|---|---|---|---|
| 80 uncached lookups on `:5353` | +87,000 B | +19,339 B | +3,978 B | +4,231 B |
| Control: 80 cached lookups, 12 s | +6,944 B | +22,064 B | +6,964 B | +1,412 B |

When Vision is blocked, the most frequent fleet failure, every uncached
lookup through `:5353` fails and dnsmasq falls through to the plaintext path
that produced the false NXDOMAIN. The plaintext `bootstrap` server does not
leak to the WAN; its UDP also rides Vision. The Xray `dns` outbound also
resolves only A/AAAA: without custom rules, every other type (MX, TXT, SRV,
HTTPS, SVCB, DNSKEY) gets the `Return` action with NOERROR and no answer
(`proxy/dns/dns.go`, `applyRules`). The audit confirmed empty MX answers
through `:5353` on lab3, prod-a and prod-b. The listener is UDP-only.

**No VPN endpoint needs DNS.** Since #14 every active template renders the
The hub address as an IP (`@WELCOME_IPV4@`); the relay and the Tailnet paths are
IPs. The `vpn.example.net` and `clickhouse.vpn.example.net` exceptions in the
`encrypted-dns` configs (prod-d, lab2) and in the Xray `bootstrap` server
lists are obsolete.

**Router resolver.** prod-a's `/etc/resolv.conf` points at
`resolv.conf.auto` (gateway), so router processes bypass dnsmasq, against the
[router resolver rule](wrt-priority-fleet-schema.md#router-resolver-rule).
`localuse` is unset on lab3 and prod-c.

**Clock bootstrap loop.** Every router except lab2 uses only
`*.openwrt.pool.ntp.org` names; lab2 also lists `192.0.2.21` and
`192.0.2.22`. The Mi Router 3G has no RTC. With DoH only and a stale
clock, certificate validation fails, NTP names cannot resolve and the clock
is never fixed. All clocks were correct during the audit.

**Steady-state memory is small.** prod-d runs four `https-dns-proxy`
(2026.05.06-r1) instances: VmRSS 2.2–2.5 MB each, private (RssAnon)
0.6–1.0 MB each, about 2.8 MB private in total, with TCP and UDP listeners on
5053–5056. tailscaled dominates router memory (#45). Peaks during TLS
reconnects, concurrent probes and cache growth are not measured yet (section 8).

**Signals and dnsmasq introspection (lab2, OpenWrt 25.12.2).**
- **`ubus call service signal` is not proof of delivery.** It returned 0
  twice for SIGUSR1 while dnsmasq received nothing. The same call did
  deliver SIGHUP, and dnsmasq logged its hosts reread.
- **SIGUSR1 sent with `kill` works.** Sending it to the ujail host PID from
  `ubus call service list` was delivered at once. dnsmasq logged one line
  per loaded upstream with counters, without clearing its cache, for
  example `server 127.0.0.1#5300: queries sent 17399, retried 1402,
  failed 375`.

**What resolver-identity names reveal (lab2, per listener).**
- **Google:** `o-o.myaddr.l.google.com TXT` returns Google's own resolver
  address, plus an `edns0-client-subnet` /24 of the DoH client.
  198.51.100.0/24 through the tunnel, 192.0.2.0/24 direct.
- **Cloudflare:** the same name returns only a Cloudflare resolver address.
  `whoami.cloudflare CH TXT` returns the DoH client address:
  198.51.100.61 through the tunnel, 192.0.2.254 direct.
- **Through dnsmasq:** the TXT answer came from cache. Repeated queries also
  reached different providers.

**Negative probes.** `nx-<random>.example.com` returns NOERROR/NODATA from
every resolver tested, so it cannot test NXDOMAIN handling;
`nx-<random>.google.com` returns NXDOMAIN.

**Versions.** dnsmasq 2.90 (lab1 on 23.05, prod-a and prod-b on
24.10), 2.91 (lab2), 2.93 (lab3, prod-c, prod-d on 25.12).

## 2. Failure model

| Failure | Where seen or expected | Handled by |
|---|---|---|
| Forged NXDOMAIN on plaintext `:53` to foreign resolvers | isp-b, isp-c (section 1) | Any encrypted tier |
| UDP loss or timeouts to 1.1.1.1 | isp-a (lab1, lab2, prod-d) | Any encrypted tier |
| Filtering ISP or upstream-gateway resolver | Possible on any ISP | Never used for general names |
| VPN path blocked or failing over | Frequent (Vision blocks, IP rotation) | Tunnel DoH through the balancer; `direct` on failure |
| Xray stopped, frozen or OOM-killed | prod-b, prod-d (#45) | `direct` DoH does not use Xray |
| Direct DoH IPs blocked, or a long-lived connection frozen at 16 KiB | Plausible, unmeasured | Second direct provider, then `rescue` |
| Whitelist mode or international isolation | Mobile shutdowns | `rescue` for domestic names, where allowed |
| Stale clock at boot | Every router without RTC | NTP by IP (D7) |
| Tunnel flapping | Path changes, DERP periods | Dwell time (section 4) |
| WAN UDP/53 dropped, TCP/53 open, during `rescue` | Not observed | **Not handled** for UDP clients (D4 limitation) |

## 3. Decision

**D1. dnsmasq stays the front door.** DHCP, `.lan` names, rebind protection
and intentional filtering stay in dnsmasq. Fleet settings: `noresolv=1`,
explicit `localuse=1`, `serversfile=/tmp/encrypted-dns.servers`, no general
`list server`, `nonegcache=1`, and a non-zero `cachesize` (lab3 runs 0).
`/etc/resolv.conf` resolves to `/tmp/resolv.conf` (`127.0.0.1`). Without a
negative cache, a forged NXDOMAIN cannot outlive the path that produced it;
the cost is a repeated upstream query for genuinely absent names.

**D2. Full DNS messages over `https-dns-proxy`.** Each resolver URL is an IP
literal with certificate verification, `-b 127.0.0.1:9` blocks the binary's
plaintext bootstrap, each instance runs as `nobody` on loopback. The fleet
default is three instances, numbered as in the shared template:

| Port | Mode | URL | Path |
|---|---|---|---|
| 5053 | tunnel | `https://8.8.8.8/dns-query` | Xray HTTP inbound (`127.0.0.1:1081`; `:1084` on prod-c) |
| 5055 | direct | `https://8.8.8.8/dns-query` | WAN |
| 5056 | direct | `https://1.1.1.1/dns-query` | WAN |

The HTTP inbound must be routed to the `priority-tcp` balancer; the audit
confirmed this for `http-in` (four templates), prod-d's `health-http` and
prod-c's `trial-health`. Provider diversity matters on the direct path,
where TSPU blocks by IP; inside the tunnel a provider outage is handled by
falling to `direct`. A fourth instance (5054, Cloudflare through the tunnel)
costs about 0.7 MB. prod-d runs one today (the shell profile); the standard
profile has no such listener, and prod-d loses it when it migrates
(decision of 2026-12-18).

**Established connections.** A balancer change applies to new connections
(#57). `https-dns-proxy` reuses its HTTPS connection, so after a priority
switch the tunnel instance keeps the old outbound until that connection
closes. If the old path died, the connection fails and the instance
reconnects through the new selection; if the switch was a fail-back, DNS
stays on a working fallback path for a while. Acceptance measures this
convergence (section 8). If it exceeds 60 s, the policy restarts the tunnel
instances whenever `/tmp/wrt-priority/tcp.selected` changes.

**D3. One owner selects the tier: `wrt-priority dns`, a separate Go
process.** The section 4 policy (a monotonic schedule, parallel probes,
elapsed-time thresholds, reconciliation with a freshness invariant, failure
classes, bounded restarts) is beyond what the shell can do and test well. It
is the case AGENTS.md reserves for Go.
- **Binary:** the policy is a `dns` subcommand of the `wrt-priority`
  binary (#22), in the same module. It reuses `internal/clock`,
  `internal/sched` and the fake-clock simulation, so most section 8 scenarios
  become unit tests. No new flash budget is needed: the subcommand adds an
  estimated few hundred KB inside the 10 MiB binary budget.
- **Process:** a separate process with its own procd service
  (`wrt-dns`), started before dnsmasq. It is not part of the controller
  loop. A controller crash, bug, shadow rollout or v2 rollback must not
  affect DNS. The DNS service runs whether or not the v2 controller is
  active, prod-d included.
- **Memory:** runs with its own `GOMEMLIMIT`. Its RSS is measured
  separately; code pages are shared with the controller's process.
- **Coupling:** one-way and read-only. The DNS process reads
  `/tmp/wrt-priority/tcp.selected` for the `tunnel(direct-egress)` label and
  the restart-on-switch rule (D2). The controller never reads DNS state.
- **Dependencies:** standard library only. The SOA probe uses a minimal
  hand-written DNS query and parser with tests, not `x/net/dnsmessage`.
- **Release:** a binary upgrade carries both subcommands, but each service
  restarts separately and only on request. The binary's version and sha256
  are recorded in `state.yaml`.
- **Writes:** it is the only writer of the servers file and of
  `/tmp/encrypted-dns.mode`; the file names are kept for compatibility with
  the existing profile.
- **Stock service:** the stock `https-dns-proxy` init service stays disabled
  and its stale UCI sections are removed (prod-d, lab2, prod-c). DNS
  selection stays out of Xray.

The existing `encrypted-dns-policy` shell script is not extended. It remains
the interim policy for a lab router that needs encrypted DNS before the Go
policy is ready (encrypted-only, unchanged), and the rollback target.

**D4. `rescue` is domestic plaintext, allowed by default.** `rescue` uses
`77.88.8.8` and `77.88.8.1` (Yandex). It never uses plaintext 1.1.1.1/8.8.8.8
(forged or lossy, section 1) or an ISP or gateway resolver. The two addresses
give address redundancy within one provider, not provider diversity.
Domestic reachability of both is qualified per ISP in the lab. Profiles carry
`rescue allowed|prohibited`: allowed fleet-wide. Until 2026-12-18 prod-d was
the one exception, prohibited because its encrypted-only policy was kept; the
owner withdrew that exception on 2026-12-18 (see the amendment at the top).
The option stays in the selector, and no router uses it. Rescue follows the
availability-first default the owner approved on 2026-10-16. With `rescue`
prohibited, DNS stays on the
last encrypted tier and uncached external names fail; DHCP and local names
keep working.

**Limitation.** dnsmasq forwards a UDP query over UDP and a TCP query over
TCP (or after truncation). If the WAN silently drops UDP/53 while TCP/53
works, ordinary UDP clients get timeouts in `rescue`. lab2's earlier rescue
had the same limitation
(follow-up). It is accepted:
the fault has not been observed, and covering it needs a second resolver
daemon. Acceptance checks that the behaviour is as documented.

**D5. Tunnel and direct never race; plaintext never races encrypted.**
dnsmasq sees only the servers of the selected tier.

**D6. Xray leaves the DNS path.** Remove `dns-fwd-in`, the `dns-out`
outbound, its rule and the DoH/`bootstrap` servers on lab3, lab1,
prod-a and prod-b; Xray uses the system resolver (dnsmasq). With
`domainStrategy: AsIs` and IP endpoints, Xray needs no internal DNS
(prod-c, prod-d and lab2 already have none). The change is made in the
persistent render source, not only the live config: the repo template
`routers/<id>/current/xray-config.template.json` and the router's
`/etc/wrt-endpoint/template.json`, from which
[the endpoint refresh](../tooling/templates/dns-vpn-endpoint/refresh)
rebuilds the config on every accepted IP push. It is an Xray restart and goes
into the batched restart of #49. Until then the hotfix is valid only while
`proxy-welcome` works.

**D7. Time does not depend on DNS.** NTP servers include IP literals, at
least one domestic and one foreign: `192.0.2.21` and `192.0.2.22`
(already on lab2), plus a foreign server confirmed during the lab3 lab
step. Pool names may stay after the IPs.

**D8. Endpoint exceptions are removed.** `bootstrap_domain` entries for
`vpn.example.net` and `clickhouse.vpn.example.net` go away (prod-d, lab2); a router that
still resolves an endpoint name is a commissioning failure. Tailscale
coordination keeps tailscaled's own bootstrap and needs no exception.

**D9. LAN capture and DNS are independent.** `wrt-capture` ALL_DIRECT must
still leave a working DNS tier. A healthy DNS reply never enables capture.

## 4. Tier state machine

States, in order of preference: `tunnel`, `direct`, `rescue`.

**Probes.** Rounds run on a monotonic clock (`/proc/uptime`) every
`interval` (5 s) and never overlap. In each round the policy probes every
provider of both encrypted tiers **in parallel**. Each provider gets an SOA
query (`dig`, 2 s) for two names from independent operators: the root (`.`)
and `example.com`. A provider passes if either name returns an SOA record,
and a tier passes if any of its providers passes. A round therefore lasts at
most about 2 s (4 s if the names are tried one after the other). If a round
overruns the interval, the next one starts when it ends.
`https-dns-proxy` has no cache, so every sample is a real HTTPS exchange.
A tier fails a round only when every provider fails both names, so a
problem with one probe name cannot push DNS to `rescue`. Thresholds below
are elapsed time, not round counts.

**Transitions.** `fail_after` = 10 s, `recover_after` = 10 s,
`rescue_after` = 30 s, `dwell` = 60 s. "Failing for T" means no passing round
for T. "Passing for T" means every round passed for T.

| From | To | Condition |
|---|---|---|
| (start) | `direct` | Always, before dnsmasq starts, and after a policy restart |
| `direct` | `tunnel` | Tunnel passing for `recover_after`, and `direct` selected for at least `dwell`; no dwell at boot |
| `direct` | `tunnel` | `direct` failing for `fail_after` while the tunnel passed in the last round; **no dwell** |
| `tunnel` | `direct` | Tunnel failing for `fail_after` while `direct` passed in the last round |
| `tunnel` or `direct` | `rescue` | No encrypted tier passed for `rescue_after`, and the profile allows rescue |
| `rescue` | `tunnel` or `direct` | Some encrypted tier passed in every round for `recover_after`; go to the preferred tier that passed in the last round; no dwell |

Dwell limits only elective fail-back (giving up a working tier for a
preferred one): at most one per `dwell`. A move away from a failing tier is
never delayed and never counted against that limit; its rate is bounded by
the failure thresholds. A cycle through `rescue` takes at least about 40 s.

**Availability trade-off.** Leaving `rescue` on any encrypted pass ends
plaintext quickly. If the tiers then pass in alternation, the selected tier
never fails for `fail_after`, and clients can see repeated failures on cache
misses while the policy stays put. Requiring a single tier to pass would
instead prolong plaintext. The fast exit is kept, and acceptance measures
the client-visible success rate in this pattern (section 8, item 7).

`rescue prohibited` (an option no fleet router uses since 2026-12-18) removes
only the transitions into `rescue`. The
encrypted-tier thresholds are unchanged. If both encrypted tiers fail, the
last selected encrypted tier is kept until an eligible switch is possible.

**Applying a transition.** The policy writes the new servers file to a
side file, copies it in place (the inode is mounted into dnsmasq's jail),
and sends SIGHUP with `kill` to the dnsmasq ujail host PID, the same PID
used for SIGUSR1 (delivery verified on lab2). It falls back to
`ubus call service signal` only when no PID is known. SIGHUP makes dnsmasq
reread the servers file and clear its cache, so leaving `rescue` drops
plaintext answers. The exit status proves nothing (section 1).

**Reconciliation.** The policy verifies what dnsmasq actually loaded.

**Invariant.** Reconciliation succeeds only when a fresh, complete SIGUSR1
dump from the current dnsmasq process shows the expected upstream set.
Historical, incomplete or ambiguous evidence leaves the mode `unverified`.
The correlation mechanism belongs to the implementation. These markers are
available:
- the dump starts with `time <epoch>`;
- it ends with the `server ...` lines;
- the ujail host PID can be compared before and after the signal.

**Procedure.**
- **When:** about 2 s after each transition, then every 60 s.
- **How:** send SIGUSR1 with `kill` to the dnsmasq ujail host PID (from
  `ubus call service list`), then read the dump from the log right away,
  because the logd ring can overrun (#37). SIGUSR1 does not clear the cache.
- **Before verification:** the mode file reads `<mode> unverified` until a
  dump passes the invariant.

**Classification and escalation.** The local DNS control is a query to
`127.0.0.1:53` for a name answered from `/etc/hosts`; it needs no upstream.

Only an unresponsive dnsmasq is restarted. A mismatch is corrected by a
reload, which is reliable when sent with `kill`. The restart budget is
written to `/tmp` before each restart, so it survives a policy respawn. A
failed servers-file write is retried every round until it succeeds. If the
`unverified` marker cannot be written before a transition, the stale mode and
status files are removed, so monitoring sees a missing file instead of an old
`ok`.

| Observation | State | Action |
|---|---|---|
| No dnsmasq process | `down` | Alert; procd respawns it |
| Process present, local DNS control times out 3 times in a row | `unresponsive` | Restart dnsmasq (bounded) |
| Local control works, but the signal, log capture or parsing fails | `unverified` | Alert after two minutes; **never restart** |
| Fresh complete dump shows unexpected upstreams | `mismatch` | Rewrite the servers file and send SIGHUP, at most once per 60 s; after 3 consecutive mismatching dumps, alert `mismatch-persistent`. **Never restart** |
| More than one dnsmasq instance | `unverified` | Alert `multiple-dnsmasq`; never act |

Restart limits:
- at most one restart per 10 minutes;
- after three restarts in an hour, the policy stops restarting and only
  alerts.

A persistent logging or parser failure on a working DNS and DHCP service
never causes restarts.

**What each check establishes.** dnsmasq's SIGUSR1 dump sums counters per
upstream socket address and prints no domain rules (dnsmasq 2.90
`src/cache.c`, `dump_cache`). So the dump proves which upstream addresses are
loaded, not how names are routed between them.

| Evidence | Establishes |
|---|---|
| Generated config and servers-file inspection | Declared domain rules and exceptions |
| Fresh SIGUSR1 dump | Loaded upstream addresses |
| Fresh queries and attributable counter deltas | Actual forwarding for the names tested |
| WAN port 53 observation | Whether unexpected plaintext forwarding occurred |

After D8 the servers file has no domain rules, and the three tiers use
disjoint addresses (5053, 5055/5056, 77.88.8.x; plus prod-d's 5054 until it
migrates). So the loaded set
identifies the tier. Dump parsing is qualified in the lab on dnsmasq 2.90,
2.91 and 2.93.

**Reporting.** Each transition logs
`encrypted-dns: mode=<new> from=<old> reason=<...>`, and each failed
reconciliation logs `encrypted-dns: unverified mode=<mode> loaded=<servers>`. Client queries are never
logged. If wrt-priority has failed open to `direct`
(`/tmp/wrt-priority/tcp.selected`), tunnel DoH leaves through Xray's
`direct` outbound. It is still encrypted and is reported as
`tunnel(direct-egress)`.

## 5. Per-router profiles

| Router | Proxy | Rescue | Notes from the audit |
|---|---|---|---|
| lab3 | 1081 | allowed | First lab router; replaces the hotfix; `cachesize=0`, `localuse` unset |
| lab1 | 1081 | allowed | Second lab router; plaintext 1.1.1.1 plus ISP resolvers today; 23.05 needs explicit `localuse=1` |
| lab2 | n/a | n/a | Keeps MosDNS as the per-query fallback reference; D7 has domestic NTP IPs but no foreign one; D8 pending; its proxies use `-b 1.1.1.1:53`; migration is a separate decision |
| prod-a | 1081 | allowed | First production router; gateway resolver today; fix `/etc/resolv.conf` |
| prod-b | 1081 | allowed | Gateway resolver today; podkop/sing-box are gone |
| prod-c | 1084 | allowed | Plaintext 1.1.1.1/8.8.8.8 today; unused proxies with hostname URLs and no `-t` are replaced; `localuse` unset |
| prod-d | 1081 | allowed | Target: the standard profile (decision 2026-12-18; 5053, 5055, 5056, no 5054). Today (not changed yet): the shell `encrypted-dns` profile, 5053 Google and 5054 Cloudflare through the tunnel, rescue prohibited; gets the new script plus D1, D7, D8 at migration |

## 6. Commissioning and monitoring

- `wrt-commission-check` and the tproxy-capture profile
  check:
  - the declared `rescue` setting against inventory (allowed on every router
    since 2026-12-18; prod-d still runs the old shell profile with rescue
    prohibited until it migrates);
  - the policy service, and that each port 5053–5056 in use is owned by a
    process started by `encrypted-dns` (not the stock service);
  - `noresolv`, `localuse`, `serversfile`, no general `server` entry, `nonegcache` and a non-zero `cachesize`;
  - NTP IPs;
  - `/etc/resolv.conf` resolving to `127.0.0.1`;
  - the Xray DNS migration state (table below), from the live config and
    the persistent render source `/etc/wrt-endpoint/template.json`
    (inspected directly);
  - live answers.

  A router with a general plaintext upstream fails commissioning. Migration
  state is reported separately from DNS health:

  | State | Meaning | Commissioning |
  |---|---|---|
  | `legacy` | dnsmasq uses plaintext or the Xray `:5353` listener | Rejected for new routers; migration outstanding on existing ones |
  | `encrypted-pending-49` | Profile live; the old Xray listener is still present but not used by dnsmasq | Accepted until #49 |
  | `converged` | Profile live; no Xray DNS listener in the live config or the render source | Accepted |
  | `lab2-reference` | Declared MosDNS profile | Checked against its own profile |
- `wrt-fleet-watch` reads `/tmp/encrypted-dns.mode` and alerts on any of these:
  - `direct` for more than 10 minutes;
  - any `rescue`;
  - `unverified` for more than two minutes, `mismatch`, `unresponsive`, `down`,
    or the restart limit reached;
  - a missing mode file.

  Messages report the tier, the reason and the duration.
- **Resolver-identity diagnostic.** This is supplementary, not a
  verification of dnsmasq.
  - Query each listener directly:
    `o-o.myaddr.l.google.com TXT` on Google listeners (read the
    `edns0-client-subnet` field), and `whoami.cloudflare CH TXT` on
    Cloudflare listeners.
  - This shows which egress a provider sees for that listener: VPN or WAN.
    It does not show what dnsmasq uses.
  - Through dnsmasq the answer can come from cache.
  - A failed lookup during isolation is `unknown`, not evidence for or
    against `rescue`.
  - The expected subnets for each router are recorded during the lab step.
- Routine checks are read-only. Each pairs a positive control, a controlled
  NXDOMAIN (`nx-<random>.google.com`, not `example.com`) and a known affected
  name. They compare RCODE and whether an answer exists, not pinned CDN
  addresses.

## 7. Alternatives considered

- **Keep Xray's DNS listener and fix the tags.** Fixes path selection, but
  keeps the A/AAAA-only, UDP-only listener and ties DNS to Xray being alive.
- **Per-query fallback resolver (MosDNS on lab2, Unbound).** Better
  per-query semantics and could cover the UDP-blocked rescue case, but adds
  another daemon and package per router. The lab2 stack showed the cost of
  the extra moving parts. lab2 stays the reference.
- **Tier selection inside the v2 controller process (#22).** Reuses path
  knowledge and one scheduler, but DNS would share the controller's crashes,
  bugs, shadow rollout and rollback, and would wait on its release gates.
  Rejected in favour of a separate process from the same binary.
- **Extended shell policy.** Reuses the proven prod-d script, but the
  section 4 timing and reconciliation rules would have to be written twice,
  once in ash and again in Go. They would also be tested mostly by lab fault
  injection. Kept only as interim and rollback.
- **Go DoH forwarder replacing `https-dns-proxy`.** One process instead of
  three, and per-query fallback could cover the UDP-blocked rescue case.
  But it puts a Go process (about 11 MB RSS for the controller) on every
  lookup as a single point of failure, while the proxies cost about 0.6 MB
  private each and are proven. Rejected for now.
- **Domestic resolver for `.ru`/`.su`/`.рф` names.** Exposes those queries
  while encrypted DNS is healthy; suffixes do not identify domestic hosting.
  Deferred to #9 with measurements.
- **Avoid cache flushes by redirecting a stable port with nftables.** Saves
  the cache on encrypted-tier changes at the cost of NAT rules on loopback;
  revisit only if flushes show up in measurements.

## 8. Acceptance (lab first: lab3, then lab1)

Every scenario records:
- the time to the first successful uncached LAN lookup;
- the time to recovery;
- the selected tier;
- the reconciled dnsmasq upstreams (section 4);
- the WAN port 53 counters;
- the client-visible success rate for uncached lookups.

Numeric budgets for failover, rescue entry and recovery are set from the
lab3 baseline and agreed before any production cutover. The structural
floor is about 10 s for an encrypted failover and about 30 s for rescue
entry. Binary pass criteria are listed with each item.

1. **Answers.** Check through LAN dnsmasq and through the router resolver:
   - the four Facebook names;
   - known-positive A, AAAA (per IPv6 policy), MX, TXT, SRV, HTTPS and DNSKEY;
   - NXDOMAIN (`nx-<random>.google.com`) and NODATA kept distinct;
   - UDP, TCP, and a truncated UDP reply retried over TCP.

   Pass: all correct.
2. **Encrypted failover.** Faults: tunnel provider down, Xray stopped, Xray
   frozen (SIGSTOP), all VPN paths down. Then direct dead and tunnel healthy
   while in `direct`.

   Pass: the next encrypted tier is selected after its failure threshold, with
   no `dwell` wait, and no plaintext. When all VPN paths are down and
   wrt-priority has failed open, staying in `tunnel(direct-egress)` also
   passes.
3. **Probe-name fault.** One probe name fails while other names resolve.

   Pass: no tier change.
4. **Provider stall within a tier.** Find the provider dnsmasq is currently
   using (per-server counters from SIGUSR1 in syslog), then stall that
   provider silently.

   Pass: LAN lookups succeed on a client retry through the other provider.
5. **All encrypted down.**
   - With rescue allowed: `rescue` is entered after `rescue_after`, domestic
     names resolve, and the encrypted tier returns after recovery.
   - With rescue prohibited (an option no router uses since 2026-12-18):
     uncached external lookups fail with no plaintext, and DNS recovers
     without intervention. The lab run of this case (item 5b on lab3,
     2026-12-18) used the three-listener fleet profile with rescue switched
     off. The four-listener configuration with rescue prohibited is covered
     by the seeded fault run in `internal/dnsd` (fixture
     `testdata/rescue-prohibited.json`), not by a lab run.
   - With every permitted tier down: DHCP and `.lan` names keep working and
     external lookups fail.
6. **Priority switch.** With a tunnel connection already active, switch
   wrt-priority, once as failover and once as fail-back. Measure when tunnel
   DoH moves to the new outbound (Xray outbound counters). If it takes more
   than 60 s, enable the restart-on-switch rule (D2).
7. **Flapping.** Make the tunnel alternate between pass and fail for 10
   minutes, once with `direct` healthy and once with `direct` blocked.

   Pass:
   - at most one elective fail-back per `dwell`;
   - every failure-driven move happens at its threshold;
   - `rescue` is left within `recover_after` once encrypted tiers pass in
     alternation;
   - reconciliation always matches the mode within one reconciliation
     interval.

   Record the client-visible success rate and the longest run of consecutive
   failures after leaving `rescue`. This is the trade-off from section 4.
8. **Missed reload.** Three cases:
   - the servers file is changed with no signal (test hook), leaving dnsmasq
     running on stale upstreams, including a stale `rescue` list after an
     encrypted recovery;
   - the SIGHUP request fails;
   - dnsmasq is stopped with SIGSTOP.

   Pass:
   - reconciliation detects stale upstreams and restores the requested ones
     automatically within two reconciliation intervals;
   - after recovery, a fresh LAN lookup goes to the encrypted listener
     (counter deltas), plaintext forwarding stops, and an injected rescue
     answer no longer comes from the router cache;
   - SIGSTOP is reported as `unresponsive`, not as a wrong upstream.

   Regression cases for the reconciliation invariant:
   - A matching historical dump is preloaded in the log and the new SIGUSR1
     is suppressed. Pass: the state stays `unverified`.
   - dnsmasq is replaced during an observation. Pass: the old process's dump
     is rejected.
   - A dump is cut off by a log-ring overrun (#37). Pass: the state stays
     `unverified`.
   - Local DNS stays healthy while dump collection fails for several
     intervals. Pass: an alert is raised and dnsmasq is not restarted.
9. **No plaintext while encrypted works.** WAN port 53 counters stay flat in
   `tunnel` and `direct`.
10. **False negatives.** In an isolated test, an injected cacheable NXDOMAIN
    does not survive recovery to an encrypted tier.
11. **UDP-blocked rescue (documented limitation).** In `rescue` with WAN
    UDP/53 dropped and TCP/53 open, UDP lookups fail and TCP lookups succeed.
12. **Cold boot under isolation.** Boot with the clock set back a year, empty
    caches, and only domestic destinations reachable.

    Pass: NTP corrects the clock without DNS, and `ya.ru` resolves through
    `rescue` from a LAN client.
13. **16 KiB.** Sustained direct DoH, more than 16 KiB per connection, on isp-b
    (lab3) and isp-a (lab1). isp-c is qualified separately (section 9).
14. **Probe timing.** Blackhole every DoH provider at once.

    Pass: `rescue` is entered within `rescue_after` plus one round. Rounds
    never overlap.
15. **End to end.** A LAN client loads Facebook, Instagram, three full Meduza
    homepages and representative Russian services, plus a direct-WAN control
    and an egress check per AGENTS.md. Both management
    paths pass 16 KiB checks before and after. Then a reboot, and a 24-hour
    observation recording steady and peak memory and minimum MemAvailable.
    Include TLS reconnect storms and concurrent probes (#45).

prod-d is not qualified by the lab runs alone. After its change, repeat items
1, 9 and the reboot on prod-d itself. It runs the standard profile (decision
of 2026-12-18), so its outage behaviour is the one lab item 5 proves for
rescue allowed; commissioning checks its rescue setting against inventory
(section 6). The `rescue prohibited` outage behaviour is not part of any
router's acceptance.

## 9. Rollout and rollback

Steps, in order:
1. **Audit:** done 2026-12-16 (section 1).
2. **Implementation:** `wrt-priority dns` per sections 3 and 4.
   - Fake-clock tests cover the state machine, reconciliation and failure
     classes.
   - The procd service and the profile templates (servers file,
     `https-dns-proxy` instances, dnsmasq options) live in `tooling/templates`.
   - Prerequisite: the Go module is on master.
   - Until it ships, a lab router that needs encrypted DNS runs the existing
     prod-d shell profile unchanged.
3. **Lab:** lab3, then lab1. Deploy the profile and pass section 8.
4. **isp-c qualification:** run a non-disruptive direct DoH test from
   prod-b, using `curl --http2` with many queries on one connection,
   past 16 KiB, to both direct providers. Nothing is installed and no service
   changes. prod-b's cutover is gated on this result.
5. **Production:** prod-a, prod-b and prod-c, one at a time, each
   on explicit request. prod-d receives the new script, D1, D7 and D8 with the
   standard profile (`wrt-dns.json`), in a separate step on explicit request.
6. **Xray (D6):** in #49, and on each router only after its DNS profile has
   passed acceptance. From then on that router's DNS rollback target is the
   profile, never the `:5353` hotfix or plaintext.

**DNS profile cutover.**
1. Save the rollback set:
   - the dnsmasq UCI and generated config;
   - the `/etc/resolv.conf` target;
   - the servers file;
   - NTP settings;
   - every file the step replaces: on prod-d and lab2, the installed
     `encrypted-dns` init, shell policy and config, kept as the rollback
     policy; on prod-c, the stock
     `https-dns-proxy` config;
   - the enablement state of each DNS service.
2. Arm a local rollback timer that restores that set without DNS or remote
   SSH.
3. Stop and disable the stock `https-dns-proxy` service, then confirm that
   ports 5053–5056 are free (prod-c has it enabled on 5053/5054). On
   routers already running `encrypted-dns` (prod-d), stop that service
   instead. Install the new files, and confirm the ports are free before
   starting it again.
4. Start `encrypted-dns`, check that each listener is owned by its process,
   and test every listener.
5. Point dnsmasq at the servers file.
6. Revert on any of these:
   - lost management access;
   - wrong answers;
   - unexpected plaintext;
   - `unverified` that reconciliation cannot clear;
   - memory pressure;
   - a missed budget.
7. Confirm both management paths and LAN DNS before disarming the timer.

**Xray cutover (D6).**
- Hold endpoint refresh for the cutover window, using the refresh script's
  lock, so no IP push lands between the save and the rollback.
- Save `/etc/wrt-endpoint/template.json`.
- Rollback restores the template, then re-renders the live config from it
  with the router's current active address. It does not restore a saved
  live config, which could carry an old IP.
- The DNS profile stays live throughout, so a rollback never points dnsmasq
  at a listener that no longer exists.

## 10. Consequences

- DNS answers normally reflect the VPN egress location; CDN locality for
  Russian services is tracked in #9.
- Direct DoH exposes contact with the Google and Cloudflare DoH endpoints to
  the ISP, but not query contents. `rescue` exposes query contents and can be
  forged; it is visible in monitoring and cleared on exit. UDP clients get no
  `rescue` when only TCP/53 works.
- `nonegcache` raises upstream traffic for repeated absent names; the amount
  is recorded during the 24-hour observation.
- The hotfix on lab3 is replaced in the first lab step. Its backup
  `/root/dhcp.pre-doh-20261216` restores the original exposure and is not a
  rollback target after the profile is live.
