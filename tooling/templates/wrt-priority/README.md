# wrt-priority template

One parameterized `wrt-priority` controller for every router in the fleet.
It replaces the six hand-edited copies under `routers/<id>/current/`
(those stay as live snapshots). Schema background:
[wrt-priority fleet schema](../../../docs/wrt-priority-fleet-schema.md).

## What it does

Every cycle it probes each outbound in `TCP_TAGS` (64 KiB download through the
`probe-tcp-<tag>` inbound on `127.0.0.1:TCP_PORT_BASE+N`) and each tag in
`UDP_TAGS` (DNS query through `probe-udp-<tag>` on `UDP_PORT_BASE+N`), where N
is the tag's position in `TCP_TAGS`. Per (net, tag) it keeps the last `WINDOW`
(10) results as an `o`/`f` string in `STATE_DIR/<net>-<tag>.hist`. It still
writes the legacy `<net>-<tag>` count file (consecutive-ok streak capped at
`SCORE_MAX`, or negative fail streak floored at `SCORE_MIN`) and the
`<net>-<tag>.probe` file for other tools. The result is set with
`xray api bo -b priority-{tcp,udp}` against `API` and written to
`STATE_DIR/{tcp,udp}.selected`.

Decisions (priority order = `TCP_TAGS`, except `TAILNET_TAG` is moved last
unless the tailnet peer is direct):

- **Demote the current path** when (a) its last `FAIL_STREAK` (2) probes failed,
  or (b) at least `FLAKY_MIN_SAMPLES` probes ran, its last probe failed, its window ok-ratio is below `GOOD_RATIO`
  (80%), and another path has `OK_STREAK` (3) ok in a row (an isolated probe
  loss on an otherwise healthy path does not demote it; 2026-12-13 change
  after flapping on prod-b), or (c) flaky: at least `FLAKY_MIN_SAMPLES` (5) samples and ok-ratio
  below `FLAKY_RATIO` (60%). Also when the current tag is not in the list.
- **Replacement:** first path in priority order with `OK_STREAK` ok in a row
  and ratio >= `GOOD_RATIO` (80%); otherwise the first path whose last probe was
  ok; during a complete outage the current path is kept.
- **Fail-back** to a higher-priority path with `FAILBACK_OK` (5) ok in a row and
  full-window ratio >= `FAILBACK_RATIO` (90%). Replacement eligibility still
  ignores the single failure run immediately before the ok streak.
- **Outage recovery:** when all paths fail, retain the current path; on the
  first passing round clear the prior histories and log `wan-up` (the start
  logs `wan-down`). After a switch, suppress flaky demotion for
  `2 * FAIL_STREAK * FAST_INTERVAL` seconds (minimum 60). Consecutive failures still demote.
- **Interval:** `INTERVAL` normally; `FAST_INTERVAL` (15 s) while degraded (the
  path in use failed its last probe, or a switch happened within `FAST_HOLD`
  seconds).
- **Startup:** when `STATE_DIR` has no state (fresh boot), both balancers are
  set to the first tag of `TCP_TAGS`/`UDP_TAGS` before probing, and the first
  `PRIME_CYCLES` (6) cycles run `PRIME_INTERVAL` (10 s) apart. Keep the static
  `priority-tcp`/`priority-udp` balancer default in the Xray config on the
  first priority tag too.
- **Tailscale direct check:** `tailscale status --json | jq` finds the peer whose
  `TailscaleIPs` contains `TAILNET_PEER`; non-empty `CurAddr` means direct (a
  DERP-only peer has empty `CurAddr`; `Relay` is just the home DERP). Without
  `jq` the old `tailscale status` text parse (`direct ` marker) is used.

`wrt-priority once` runs one cycle and exits (used by the endpoint refresh
after an address change). Cycles are serialized with `flock` on
`STATE_DIR/cycle.lock` (`CYCLE_LOCK=1`, skipped if `flock` is absent).

## Log format (stable; consumed by the Telegram notifier)

In addition to the outage events above, each switch writes one syslog line:

```
logger -t wrt-priority "<net> <old> -> <new> reason=<reason>"
```

`<net>` is `tcp` or `udp`; `<reason>` is one of `failover` (demotion rules a/b),
`flaky` (rule c), `failback`, `startup` (fresh-boot override), `recover` (a
switch right after a complete outage). Example:
`wrt-priority: tcp proxy-welcome -> ts-nano reason=failover`.

## Config keys (`/etc/wrt-priority.conf`, shell-sourced)

| Key | Meaning |
| --- | --- |
| `TCP_TAGS` | Space-separated outbound tags in probe/preference order; position = probe port offset |
| `UDP_TAGS` | Tags with UDP probes; must be in `TCP_TAGS` (uses the same offset) |
| `TCP_PORT_BASE`, `UDP_PORT_BASE` | Probe inbound base ports (19100 / 19200) |
| `API` | Xray API address (`127.0.0.1:19090`) |
| `TAILNET_TAG`, `TAILNET_PEER` | Tag(s) demoted when the peer is not direct (space-separated list allowed, e.g. `"ts-exit ts-nano"`); peer Tailnet IP. Empty disables the check |
| `INTERVAL`, `FAST_INTERVAL`, `FAST_HOLD` | Seconds between cycles (60), while degraded (15), and how long after a switch to stay fast (120) |
| `PRIME_CYCLES`, `PRIME_INTERVAL` | Cycles (6) and spacing in seconds (10) after a fresh boot |
| `WINDOW` | Probe results kept per path (10) |
| `FAIL_STREAK`, `OK_STREAK` | Rule (a) consecutive fails (2); consecutive ok for a replacement / rule (b) (3) |
| `GOOD_RATIO`, `FLAKY_RATIO`, `FLAKY_MIN_SAMPLES` | Percent thresholds (80, 60) and minimum samples for the flaky rule (5) |
| `FAILBACK_OK`, `FAILBACK_RATIO` | Fail-back needs this many ok in a row (5) and percent ratio (90) |
| `SCORE_MAX`, `SCORE_MIN` | Bounds of the legacy count file (5, -3) |
| `PROBE_URLS`, `PROBE_EXPECT` | TCP probe targets, tried in order until one returns the expected `code size` (Ookla servers, then speed.cloudflare.com, which alone stalled ~10% of fetches from the hub on 2026-12-13). All targets share one `TCP_MAX_TIME` budget (each gets at most half), so a dead path fails as fast as with one target. A legacy `PROBE_URL` in a conf overrides the list. |
| `TCP_MAX_TIME`, `TCP_CONNECT_TIMEOUT` | curl timeouts (12 / 6) |
| `DNS_PROBE_NAME`, `DNS_PROBE_TIME` | UDP probe query name and timeout |
| `STATE_DIR` | Runtime state (`/tmp/wrt-priority`) |
| `CYCLE_LOCK` | `1` to serialize cycles with flock |

Without a conf file the script defaults to the three-path layout
(`proxy-welcome ts-nano utri-ssh`). The conf tags must match the
`probe-tcp-*`/`probe-udp-*` inbounds and outbound tags of the router's Xray
config; a control-host test (not included in this repo) checks this.

## Deploy (manual; not done by this repo)

```sh
R=lab1
scp -O tooling/templates/wrt-priority/wrt-priority  $R:/usr/local/sbin/wrt-priority
scp -O tooling/templates/wrt-priority/wrt-priority.init $R:/etc/init.d/wrt-priority
scp -O tooling/templates/wrt-priority/routers/$R.conf $R:/etc/wrt-priority.conf
ssh $R 'chmod 755 /usr/local/sbin/wrt-priority /etc/init.d/wrt-priority && /etc/init.d/wrt-priority enable && /etc/init.d/wrt-priority restart'
```

Production routers (prod-a, prod-b, prod-c, prod-d): get an explicit
go-ahead first, then verify with `logread -e wrt-priority` and
`cat /tmp/wrt-priority/*.selected`.

## Router to conf mapping

| Router | Conf | Tags (TCP) | UDP |
| --- | --- | --- | --- |
| prod-b, prod-a, lab1, prod-d | `routers/<id>.conf` | proxy-welcome ts-nano utri-ssh | proxy-welcome ts-nano |
| lab2 | `routers/lab2.conf` | proxy-welcome-xhttp proxy-welcome ts-nano utri-ssh | proxy-welcome-xhttp proxy-welcome ts-nano |
| prod-c | `routers/prod-c.conf` | vision xhttp ts-nano utri-ssh | vision xhttp ts-nano |

This algorithm (window, fast failover, startup) replaces the older score logic
of the live copies; the live copies on production routers stay as they are until
rolled out. Other differences from the live copies: the cycle lock now applies everywhere (the
live copies on prod-b/prod-a/lab1/prod-d have none; lab2 and prod-c
use lock files `lock` / `cycle.lock` with fds 9 / 8); prod-d differs from
prod-b only by a trailing blank line; prod-c differs only in quoting.

## utri-socks

`../utri-socks/utri-socks.init` reads `/etc/utri-socks.conf`
(`UTRI_ROUTER_ID`, `UTRI_PORT`: 22 adds no `-p`, 8080 adds `-p 8080`). Per-router
confs live in `../utri-socks/routers/`: prod-b uses 22, lab1/prod-d/lab2/prod-c
use 8080. prod-a has no separate `utri-socks` (combined session).

## Endpoint refresh

`../dns-vpn-endpoint/refresh` now carries the fixes from the lab2 and
prod-c live copies: the candidate file is `<config>.dns-next.json`
(Xray 26.11.9 needs the `.json` extension), non-TUN services are validated
before rollback material is saved, the TUN service waits up to 15 s for `tun0`
to disappear after `stop` before `xray run -test`, and a successful switch
kicks `wrt-priority once` in the background. `../resilience/endpoint-refresh`
already writes `*.candidate.json` and needs no change.
