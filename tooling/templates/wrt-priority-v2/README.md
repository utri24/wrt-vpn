# wrt-priority v2 packaging

Go controller for the `wrt-priority` Xray balancers (plan:
wrt-priority-v2-implementation-plan,
ADR §9/§11). Binaries are never committed; build with `make dist`.

## Names (no collision with v1)

The v1 shell controller owns `/etc/init.d/wrt-priority`, the procd service
`wrt-priority`, `/usr/local/sbin/wrt-priority`, `/etc/wrt-priority.conf` and
`STATE_DIR=/tmp/wrt-priority`. v2 therefore installs as:

| Item | v2 path |
| --- | --- |
| binary | `/usr/bin/wrt-priority2` (a `make dist` artifact renamed on install) |
| active init / procd service | `/etc/init.d/wrt-priority2` / `wrt-priority2` |
| shadow init / procd service | `/etc/init.d/wrt-priority2-shadow` / `wrt-priority2-shadow` |
| config | `/etc/wrt-priority.json` (v1 uses `.conf`, no clash) |
| shadow state, socket | `/tmp/wrt-priority-shadow`, `/var/run/wrt-priority-shadow.sock` (set by `--shadow`) |
| active state, socket | `/tmp/wrt-priority` (same dir as v1, so never run both), `/var/run/wrt-priority.sock` |

## Files

- `wrt-priority2.init`: active procd service. `GOMEMLIMIT=12MiB`, respawn, stderr to syslog.
  `stop_service` kills the controller-owned relay ssh process group. It reads
  `/tmp/wrt-priority/utri.pid` (`pid starttime hash exe`) and signals only if the pid is
  still OUR ssh: `/proc/<pid>/stat` starttime equals the pidfile's, `comm` is `ssh` and the
  cmdline carries `-D <socks_addr>` (read from `/etc/wrt-priority.json`). On any mismatch
  (pid reuse, e.g. by the reverse-management ssh) nothing is signalled and the stale
  pidfile is removed, with a syslog line. Otherwise TERM to the group, wait 5 s, KILL.
  Coupling: the controller starts the relay ssh in its own group and does not kill it on exit
  (flows survive a crash), so only init `stop` cleans it up.
- `wrt-priority2-shadow.init`: `run --shadow`; never touches the relay ssh, `priority-ctl` or
  balancers. Coexists with active v1.
- `routers/lab1.json`, `routers/lab2.json`: lab configs, copies of
  `internal/config/testdata` with the R1 v2 UDP probe ports. Port = 19250 + the tag's
  v1 probe index (lab1: proxy-welcome 19250, ts-nano 19251; lab2 keeps the v1 numbering
  where `proxy-welcome-xhttp` is index 0 and is dropped from v2: proxy-welcome 19251,
  ts-nano 19252). These must match the new dokodemo inbounds from R1; if R1 chose other
  ports, update both these files and the testdata fixtures. Load check:
  `config.Load` accepts both.

## Memory telemetry

The controller (active and shadow) samples host memory every 60 s and
publishes it in `state.json` as `mem`: `total_kb`, `avail_kb`, `swap_total_kb`,
`swap_free_kb`, `at`, `procs` (`xray`, `xray-ts`, `tailscaled`, `wrt-priority`
with `pid` and `rss_kb`), `min_avail_kb` and `peak_rss_kb` since start,
`oom_kills` and `curl_running`, plus the nested `self` object for the daemon itself (Go runtime and
process, sampled at the same 60 s tick): `goroutines`, `heap_alloc`, `heap_inuse`, `heap_sys`,
`stack_inuse` (bytes), `num_gc`, `fds` (entries of `/proc/self/fd`, 0 if unreadable) and `rss_kb`.
`wrt-priority status` prints it as one `mem:` line ending in `self[...]`.
Events in `events.json`:

| Event | Meaning | fleet-watch |
| --- | --- | --- |
| `error/oom-kill` | kernel OOM kill read from `/dev/kmsg`; detail `proc=<comm> pid=<pid> anon_rss_kb=<n>` | HIGH, names router and process |
| `error/mem-low` | MemAvailable under max(16 MB, 10%) for 3 samples, at most once per 30 min | HIGH |
| `info/mem-ok` | first healthy sample after `mem-low` | no alert |

The kernel-log cursor is `kmsg.seq` in the state dir (`/tmp/wrt-priority` or the
shadow dir). Without `/dev/kmsg` the observer logs one syslog line and stays quiet.

## xray-ts restarts (#48, simplified in #35)

Lab result: `tailscale debug break-tcp-conns` does not bring Tailscale control back; restarting
`xray-ts` (the thin proxy tailscaled uses for coordination) does, in about 10 s. `xray-ts` also holds
tailscaled's DERP TCP legs, so every restart costs 2 to 8 s of DERP-relayed tailnet traffic; after an
uplink change those legs die silently (recovery took about 6.5 min without a restart, 10 s with one),
so the restart is worth it only on a real trigger. There are two triggers. Each executed restart logs
one ctl event `xray-ts-restart reason=<escalation|wan-change> [check=<disconnected|error|timeout>]
xray-ts step=N ok=B`. Shadow never restarts and never runs the check.

- **WAN change:** a change of the `WRT_WAN_DEV` addresses or the main-table IPv4 default route
  (`/proc/net/route`), sampled each 5 s reconcile, flags a restart. The flag is cleared only by a
  successful restart of either kind. It runs when `intervals.reconnect_min_gap` (default 30 s) has
  passed since the previous restart attempt completed (`planner.RestartPolicy`). Every attempt, failed
  or timed out too, starts the gap, so a broken init script is retried at most once per gap. There is
  no restart for the direct-WAN check going down to ok. Config `wan_restart` (bool, default true)
  turns this trigger off. **mwan3 routers (lab2) set `"wan_restart": false`:** the
  `/etc/mwan3.user` hook owns WAN-triggered xray-ts restarts and `tailscale debug rebind`, because it
  sees mwan3 policy switches that v2's main-table fingerprint misses; two owners would restart
  twice. The ctl escalation restart stays enabled either way.
- **ctl escalation:** control still down `intervals.ctl_restart_after` (30 s) after an acknowledged
  override. It restarts at once, never deferred by the gap, after one fresh tailscaled status call
  (2 s timeout, judged on its own: control warnables plus `Self.Online`). Connected: no restart, ctl
  event `restart-skipped ctl-connected step=N`. Disconnected, error or timeout: restart (`check=` says
  which). A restart of any reason that completed after the step's ack satisfies the step instead
  (`restart-satisfied by=<reason> step=N`). The `ctl_dwell` is set when the escalation is requested
  and extended to completion + dwell when a restart finishes later, so a slow restart keeps its full
  dwell and a skipped one never freezes the rotation. An Xray restart voids the step's armed
  deadline and dwell (they counted the old Xray): the rewrite's ack re-arms them (`ctl_restart_after`
  from that ack), and a rewrite never acked ends the step after `ctl_restart_after + ctl_dwell`.
  `tailscale_bin` is deprecated and ignored (still accepted so deployed configs parse).

## Throughput check (`speed` section)

Off unless the config has a `speed` section; only `url` (https) is required. See the
[plan](../../../docs/plans/speed-check.md) for the keys and their defaults. The check
runs only while the wired uplink (`wan_interface`, default `wan`) is up and, where mwan3
is installed, online.

**mwan3 routers:** with a `speed` section there must be no mwan3 rule that sends the
router's own traffic, or single destinations of the paths, to another uplink while the
wired one is online. Otherwise the downloads could leave over a metered uplink.

The controller must also be able to see WAN changes: `WRT_WAN_DEV` (default `wan`) has to
name the device of the wired uplink. Where that device does not exist, nothing is measured.

The day's volume is booked in `speed.budget` in the state dir before each download. The
default state dir is under `/tmp`, so a reboot starts the count again. Shadow and active
have separate state dirs and count separately.

## Path key `local_dns` (#84)

Probe targets are host names. A path whose Xray outbound resolves destination names with the
router's own resolver (`freedom`, which is `ts-exit`) cannot probe while the router's DNS is down,
although client traffic on it (which arrives with destination addresses) works. Set
`"local_dns": true` on such a path (the templates do for `ts-exit`; default `false`, any path
may carry it). When a TCP probe of that path ends in a verdict that counts against it (path, or the
unknown that counts as down) and the router's resolver (`/etc/resolv.conf`, dnsmasq on
`127.0.0.1`) then fails to resolve the deciding target's host within 2 s, the result is class
`local`, reason `local-dns`: it holds the selection, is counted under `failures_by_class.local`,
and never causes a switch, a fail-open or a restart. An egress leak is never rewritten, a passing
probe or a target-class answer never runs the check, and an IP-literal target is not resolved.
Limit: a forged answer from the resolver is not detected and still looks like a path failure.
Paths that resolve remotely (VLESS outbounds) must not set it. UDP probes use addresses and are
unaffected. Routers' deployed `current/wrt-priority.json` change only when the new binary and
config are deployed.

## Build

`make dist` builds `dist/wrt-priority-linux-{mipsle,arm64}`, writes `dist/SHA256SUMS`
and prints the version. lab1 and lab2 are lab routers; pick the binary matching
`uname -m` (mipsle for MT7621, arm64 otherwise).

## Install for SHADOW (lab routers only: lab1, lab2)

Never on production (prod-a, prod-b, prod-c, prod-d) without an explicit request.
R1 (Xray prerequisites) must be done first.

```sh
make dist
R=lab1 ARCH=mipsle        # or lab2, per router
scp -O dist/wrt-priority-linux-$ARCH $R:/usr/bin/wrt-priority2
scp -O tooling/templates/wrt-priority-v2/routers/$R.json $R:/etc/wrt-priority.json
scp -O tooling/templates/wrt-priority-v2/wrt-priority2-shadow.init $R:/etc/init.d/wrt-priority2-shadow
scp -O tooling/templates/wrt-priority-v2/wrt-priority2.init $R:/etc/init.d/wrt-priority2   # installed, NOT enabled
ssh $R 'chmod 755 /usr/bin/wrt-priority2 /etc/init.d/wrt-priority2 /etc/init.d/wrt-priority2-shadow
  /usr/bin/wrt-priority2 version
  /etc/init.d/wrt-priority2-shadow enable && /etc/init.d/wrt-priority2-shadow start'
```

Record `sha256` from `dist/SHA256SUMS`, the version and the date under the router's
`routers/<id>/current/state.yaml` (update it first, then README and inventory). v1
keeps running untouched. Check with `wrt-priority2 status` against the shadow socket.

## R3 active switch (lab, after the prerequisites in the runbook section 0.0 are closed)

The runbook (wrt-priority-v2-lab-active-r3)
is authoritative; this is the summary. R3 and R4 ran on 2026-12-16 (report); the prerequisites listed next were closed or waived by owner decision:
R2 (48 h shadow on both routers), G1 at 2 h per case, G2 lab cases, G5 induced events, and
the `priority-ctl` selector change below.

Prerequisite (lab1): the `priority-ctl` balancer must not list `direct`. Selectors are
`proxy-welcome` and `utri-ssh` only (lab2 already so; Xray selectors are prefix matches, so
on lab2 `proxy-welcome` also covers `proxy-welcome-xhttp`). After an Xray restart the
balancer has no override and picks randomly among its selectors; a `direct` selector could
carry tailscale coordination over the WAN. Change both `/etc/xray/config.json` and
`/etc/wrt-endpoint/template.json`:
`jq '(.routing.balancers[] | select(.tag=="priority-ctl") | .selector) |= map(select(. != "direct"))' F > /tmp/c.json`,
`xray run -test -config /tmp/c.json`, install, restart `xray`.

Backups go to `/root/r3-backup-<ts>/` (runbook 0.2; the path is in `/root/r3-backup.path`):
`xray-ts-config.json` (from `/etc/xray-ts/config.json`, the path the xray-ts init reads),
the init scripts, `wrt-priority.conf`, the refresher.

1. `/etc/init.d/wrt-priority2-shadow stop && disable`.
2. v1 controller: `/etc/init.d/wrt-priority stop && disable`.
3. v1 data-plane SOCKS: `/etc/init.d/utri-socks stop && disable`; confirm `127.0.0.1:1088`
   is released (`netstat -ltn`).
4. Start v2 FIRST: `/etc/init.d/wrt-priority2 enable && start`. Verify it owns `priority-ctl`:
   `xray api bi --server=127.0.0.1:19090 priority-ctl` shows an override on a VPN path (not
   `direct`). Do not continue until it does.
5. Only then point `xray-ts` `to-main` at `ctl-in` (`priority-ctl`) in
   `/etc/xray-ts/config.json` and restart `xray-ts` (otherwise the first coordination
   connection can follow a stale `direct` override and stay on the WAN).
6. Endpoint refresher (`wrt-dns-vpn-endpoint-refresh`): replace the hook
   `wrt-priority once` with `/usr/bin/wrt-priority2 endpoint-changed` (exits 0, never blocks a push).
7. Verify with `status`, then the induced-failure checks from plan R3.

## Rollback unit (R4; exact reverse)

1. `/etc/init.d/wrt-priority2 stop` (also stops the relay group) and `disable`.
2. Restore the refresher hook to `wrt-priority once`.
3. Restore `xray-ts` explicitly (the endpoint refresher does NOT manage xray-ts):
   `cp -p $BK/xray-ts-config.json /etc/xray-ts/config.json` with `BK=$(cat /root/r3-backup.path)`
   (i.e. `/root/r3-backup-<ts>/xray-ts-config.json`), check `to-main` is `:1081`, then
   `/etc/init.d/xray-ts restart`. Leaving it on `ctl-in` keeps coordination attached to
   `priority-ctl` with no owner.
4. `/etc/init.d/utri-socks enable && start`, then `/etc/init.d/wrt-priority enable && start`.
5. Regenerate rather than blindly restore anything that embeds the endpoint (main Xray
   config): run the endpoint refresher so it uses the current the hub address, not the one
   saved at the switch. `xray-ts` has no endpoint address (it only forwards to the local
   balancer), so its restore in step 3 is safe. Verify v1 selects a path and fleet-watch is green.

Leave `/usr/bin/wrt-priority2` and the shadow init installed; they are inert when disabled.

## R3 lab runbook and traffic generator

- Runbook (switch, induced-failure matrix, R4 rollback drill, exit evidence):
  wrt-priority-v2-lab-active-r3.
- [`lab/trafficgen.sh`](lab/trafficgen.sh): BusyBox ash client load for lab2 (copy to `/tmp`,
  modes `probe`, `long`, `summary`, `stop`); bound to the Wi-Fi station interface, never
  changes routing or firewall.
