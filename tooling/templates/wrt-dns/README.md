# wrt-dns: fleet DNS policy daemon (Go)

Replacement for the shell `encrypted-dns` profile (`tooling/templates/encrypted-dns/`).
Design and rationale: `docs/fleet-dns-adr-20261216.md` (issue #56).

**Status: lab only.** Running on `lab3` since 2026-12-18; no production
router has it. Production routers need an explicit request.

## What it does

`wrt-priority dns run` probes every local `https-dns-proxy` instance (SOA query,
every 5 s), runs the tier state machine (`tunnel` -> `direct` -> `rescue`), writes
the dnsmasq servers file in place, reloads dnsmasq, and then proves from
dnsmasq's own SIGUSR1 dump that the running process loaded what was written.
One actuator writes the servers file and sends SIGHUP (to the ujail PID) after every write that leaves the file known; a failed write sends none (dnsmasq keeps the set it has) and is retried every round. A mismatch is only corrected (rewrite in place and SIGHUP, corrections at least 60 s apart) with a `mismatch-persistent` alert; dnsmasq is restarted only when it stops answering (3 rounds, persisted budget in milliseconds of uptime); weak evidence
(no fresh dump, PID change) only raises an alert, never a restart. Rescue
(plaintext Yandex resolvers) is entered only when both encrypted tiers are dead
for 30 s, and never when `rescue_allowed` is false (a supported option;
no fleet router uses it since the owner decision of 2026-12-18, and the
fleet profile allows rescue).

## Files and install paths

| Template file | Router path |
| --- | --- |
| `wrt-dns.init` | `/etc/init.d/wrt-dns` (mode 755) |
| `wrt-dns.json` (the one fleet profile) | `/etc/wrt-dns.json` |
| `wrt-priority` Go binary | `/usr/bin/wrt-priority2` |

Runtime files (compatible with `wrt-fleet-watch`): `/tmp/encrypted-dns.servers`,
`/tmp/encrypted-dns.mode` (first token is the tier), `/tmp/wrt-dns/status.json`.
Syslog tag stays `encrypted-dns`. The init script takes the resolver list from `wrt-priority2 dns resolvers` (tab-separated `name mode port url proxy`), so it never disagrees with the daemon. Check the config with
`wrt-priority2 dns check-config --config /etc/wrt-dns.json`; see state with
`wrt-priority2 dns status [--json]`.

Verified on hardware (lab2, OpenWrt 25.12.2): the ubus service JSON carries `running`/`pid`; the pid is the ujail wrapper's host PID, and ujail forwards SIGUSR1 to dnsmasq.

## Required dnsmasq UCI

Apply this block in step 3 of "Enabling", not before. With `noresolv` set and
no `server`, dnsmasq has no upstream until the selector has written its
servers file and the listeners answer.

```sh
uci set dhcp.@dnsmasq[0].noresolv='1'
uci set dhcp.@dnsmasq[0].localuse='1'
uci set dhcp.@dnsmasq[0].serversfile='/tmp/encrypted-dns.servers'
uci set dhcp.@dnsmasq[0].nonegcache='1'
uci set dhcp.@dnsmasq[0].cachesize='1000'   # must be non-zero
uci -q delete dhcp.@dnsmasq[0].server       # no general upstream server
uci -q delete dhcp.@dnsmasq[0].strictorder  # left over from the 2026-12-16 hotfix, not part of this profile
uci commit dhcp
```

## Enabling

These are the mechanics. On a router that serves users follow the cutover
procedure of the fleet DNS ADR (section 9 of
`docs/fleet-dns-adr-20261216.md`) and keep two rules: save the
rollback set and arm a rollback that needs neither DNS nor SSH before the
first step that stops or changes a DNS service; and never leave dnsmasq
without a working upstream for longer than a service start takes.

**Prerequisite: an `https-dns-proxy` that answers over TCP and truncates.**
The profile passed with 2026.05.06 on OpenWrt 25.12 (lab3). The 24.10 and
25.12 package feeds both carry that version (their Makefiles, read
2026-12-18); it has not been run on 24.10 yet. The 23.05 feed has 2023.12.26,
which the profile cannot use: it has no TCP listener, so every uncached TCP
lookup through dnsmasq fails, and it returns oversized replies over UDP whole
with no TC flag; in the measured case (a 4832 B TXT reply) dnsmasq answered
SERVFAIL, while a 2138 B one passed (lab1, 2026-12-18: cut over
and reverted). Whatever the version, check both behaviours on a listener
after step 2 and stop if any of the three fails:
`dig +tcp -p 5053 @127.0.0.1 gmail.com MX` must answer;
`dig +notcp +ignore +bufsize=512 -p 5053 @127.0.0.1 microsoft.com TXT` must
come back with the `tc` flag set, not as one oversized reply; and the same
query without `+notcp +ignore` must then return the full answer over TCP.

1. Stop and disable the stock `https-dns-proxy` service
   (`/etc/init.d/https-dns-proxy stop; /etc/init.d/https-dns-proxy disable`).
   A router on the old `encrypted-dns` profile (dnsmasq already reads the
   servers file, as prod-d does today) resolves through that service's listeners: do
   not stop it here. Stop and disable it in the same command line that starts
   `wrt-dns` in step 2, so the gap is the few seconds the new listeners need.
   If the package is not installed yet: `apk add https-dns-proxy` enables and
   starts the stock service at once, and that service rewrites dnsmasq's
   `server` list to its own listeners (seen on lab3, 2026-12-18). Stop and
   disable it straight after the install, then check that
   `uci get dhcp.@dnsmasq[0].server` is what it was before and that
   `uci changes dhcp` is empty. Save the rollback set before the install and
   note that `/etc/config/https-dns-proxy` did not exist.
2. Install the three files, then `/etc/init.d/wrt-dns enable && /etc/init.d/wrt-dns start`.
   The init script runs `dns check-config` and `dns prepare` before dnsmasq
   starts (`START=18`). `prepare` first removes the mode and status files (and overwrites with its
   unverified form any of them it cannot remove), so an old verified mode never
   outlives the servers file it described, then writes the direct servers file
   and `direct unverified`. A failure of `prepare` is
   logged but does not stop the service: the policy daemon rewrites the files
   when it starts.
   Before going on, resolve a name through each listener of the installed
   profile (`wrt-priority2 dns resolvers` lists the ports: 5053, 5055 and 5056
   in `wrt-dns.json`) and check that `/tmp/encrypted-dns.servers` holds one
   tier's servers. If dnsmasq does not use the file yet, the mode reads
   `mismatch` or `unverified` at this point.
3. Apply the dnsmasq UCI block above, then `/etc/init.d/dnsmasq restart`: the
   options are read at start, SIGHUP does not apply them. On lab3 the
   first verified mode came 28 s after this restart.
4. Verify: `wrt-priority2 dns status` shows an encrypted tier with no suffix,
   then resolve a blocked name through the router.

## Rollback to the shell profile

```sh
/etc/init.d/wrt-dns stop; /etc/init.d/wrt-dns disable
# reinstall tooling/templates/encrypted-dns/ as described in its README
/etc/init.d/encrypted-dns enable; /etc/init.d/encrypted-dns start
```

## Known limits

1. dnsmasq writes its SIGUSR1 dump synchronously and emits no terminator line.
   A dnsmasq process paused in the middle of writing the dump during both log
   reads could yield a matching prefix.
2. Evidence is tied to "exactly one dnsmasq instance", not to a log PID: ujail
   logs `dnsmasq[1]`. A second instance that starts, dumps and exits between our
   checks could supply evidence. Commissioning enforces one instance.
3. The servers file has one writer. The selector does not read the file back:
   if something else overwrites `/tmp/encrypted-dns.servers`, the selector keeps
   reporting `ok` until a reload makes dnsmasq load it. From then on it is an
   ordinary mismatch with the ordinary conditions: a reconciliation must get a
   usable dump, a loaded set that is a strict subset of the file must be seen
   in three consecutive usable observations of the same set, and the
   corrective reload waits for the reload limiter (60 s
   since the last reload attempt). Observed once on lab3 (2026-12-18):
   verified again 12 s after the foreign SIGHUP. That is one observation, not
   a bound. A tier change repairs it at once: it writes the file and reloads
   dnsmasq.
4. A reload the selector did not send is noticed only when a later
   reconciliation gets a usable dump. If such a reload loads a stale rescue
   list, plaintext forwarding lasts until a reconciliation that is allowed to
   correct: `reconcile_after_transition_s` (2 s as shipped) must have passed
   since the last reload attempt and 60 s since
   the last correction. Observed: 29 s and 57 s; there is no general bound. A tier
   change repairs this at once as well.
5. With `restart_tunnel_on_switch` false the selector never restarts the tunnel
   listener on a controller switch. The DoH connection moves only when it has to
   reconnect. In the lab run a failover moved it within seconds because the old
   path was dead; after a fail-back it stayed on the old, still working path
   (still there after 10 minutes). The fleet templates therefore set the option
   to true (owner decision, 2026-12-18, ADR section 8 item 6). Measured on
   lab3 with it on, two runs: one tunnel listener restart per switch;
   steady DoH on the new path 20 to 22 s after `tcp.selected` changed on a
   failover (26 s after the fault); DoH on the new path 8 to 10 s after it
   changed on a fail-back (first bytes at 8 s, steady at 10 s). Timed-out uncached lookups at one per second: 3 per fail-back,
   with the tier still `tunnel` while the listener restarts; 4 and 5 per
   failover, some of them before the restart request, against 5 with the
   option off, so the fault accounts for those and the restart's share is not
   separable.
