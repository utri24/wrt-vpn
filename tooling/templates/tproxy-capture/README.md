# tproxy-capture: one LAN capture design for every router (issue #30)

Replaces Xray native TUN (prod-c, prod-d), the ungated lab1-lineage
`split-tunnel` script (lab1, prod-a, prod-b) and, on lab2, the resilience
stack's VPN controller (issue #17).

| File | Deployed as | Router-specific? |
| --- | --- | --- |
| `wrt-capture` | `/usr/local/sbin/wrt-capture` | no |
| `wrt-capture.init` | `/etc/init.d/wrt-capture` (`START=95`) | no |
| `wrt-capture-sets.nft` | `/etc/wrt-capture-sets.nft` | no (no address literals) |
| `wrt-capture-chains.nft` | `/etc/wrt-capture-chains.nft` | no |
| `load-ru-prefixes` | `/usr/local/sbin/load-ru-prefixes` | no |
| `12-tproxy.sysctl.conf` | `/etc/sysctl.d/12-tproxy.conf` | no |
| `routers/<id>.conf` | `/etc/wrt-capture.conf` | yes: health inbound, excluded sources |

## Relay exemption set (`management_v4`)
LAN packets to the SSH relay are never captured. The set has no elements in `wrt-capture-sets.nft`; `up` fills it from the single configuration source `/etc/config/reverse_ssh`: the `host` (IPv4 literal) of every enabled section with `option route 'wan'`. Tailnet relays (`route tailscale`) need no entry (100.64.0.0/10 is in `lan_exclude_v4`). `enabled` is read like reverse_ssh does (`1 on true yes enabled` = enabled, `0 off false no disabled` = disabled, default enabled). An empty result is logged and not an error. Changes take effect at the next `up` (service restart).

## Start order
`START=95`: after `xray` (90) and before `wrt-vpn-services` (99). rc runs links in lexicographic name order, so the old `START=100` link (`S100wrt-capture`) sorted before `S18`..`S99` and ran at the very start of boot. Routers deployed before this change keep `S100wrt-capture` until they adopt the template (the loop is health-gated and fails open, so the early start was harmless). When adopting the template on such a router, run `/etc/init.d/wrt-capture disable` with the OLD init still installed (or `rm /etc/rc.d/S100wrt-capture`) before installing the new init and enabling it: OpenWrt's `disable` removes only two-digit links, so the new init alone would leave `S100wrt-capture` next to `S95wrt-capture`.

## Behaviour
- Starts in `ALL_DIRECT`. Three healthy checks (curl through `HEALTH_PROXY`, 1 s apart while building, then every `INTERVAL`=120 s; after a failed check while capture is up it re-checks every `CONFIRM_INTERVAL`=10 s, so fail-open still happens about 2 minutes after the VPN dies; while ALL_DIRECT it retries every `RECOVER_INTERVAL`=30 s so recovery is quick) bring capture up; three failures take it down. Capture failing open means users lose unblocking, never connectivity.
- `up` order: `src_valid_mark=0`, table 100 local route, `ip rule` 100, then the nft sets, the exclusion/RU/endpoint set contents, and only then the chains, so nothing is redirected before every set is complete. `down` is the reverse (table first, then rule, then route).
- The controller never restarts Xray; it only runs `/etc/init.d/xray start` when `:12345` is not listening.
- `wrt-capture reload-prefixes` reloads `ru_v4` and `ru_outside_v4` (used by `wrt-ru-prefix-push`).

## `HEALTH_MODE`: who owns path fail-open

`HEALTH_MODE` in `/etc/wrt-capture.conf` selects what the capture health check proves.

| Mode | Check | Use |
| --- | --- | --- |
| `e2e` (default) | `curl -fsS` of `cdn-cgi/trace` through `HEALTH_PROXY`, so through the priority balancer to the VPN. Three failures switch capture to `ALL_DIRECT`. | every router that does not run wrt-priority v2 |
| `local` | `:12345` listens (`ensure_xray`) and the health inbound answers CONNECT: `curl --connect-timeout 2 -m 4 -w '%{http_connect}'` prints `200`, whatever the curl exit code. | routers where wrt-priority v2 is active |

With v2 active, **v2 owns path fail-open**: it points the balancers at `direct`, and captured traffic then still flows through Xray's `direct` outbound, with v2's WAN check, gates and alerts. A second, independent end-to-end fail-open in wrt-capture would bypass all of that. In `local` mode capture only fails open when local Xray cannot carry traffic at all.

Safety net: `local` is used only while v2 runs, that is while `/tmp/wrt-priority/state.json` has an `owner_tick_at` no older than 180 s. On every cycle where the file is missing, unparsable or stale, the old `e2e` check runs instead.

Set `HEALTH_MODE=local` where v2 is active and restore `e2e` on rollback. A `SPLIT_UP` rebuild (`up` after a fail-open) reloads the nft `split` sets, which undoes runtime edits made to them with `nft add element`; set `SRC_EXCLUDE_*` in the conf for anything permanent.

## Gotcha: `src_valid_mark`
If `net.ipv4.conf.all.src_valid_mark=1`, the kernel adds the packet mark to the reverse-path lookup. The mark selects table 100 whose route is `local default dev lo`, so every LAN source resolves to a local route and each captured SYN is dropped silently as a martian source. Symptoms: tproxy rule counter rises, `input`/`forward` hooks see nothing, no `InNoRoutes`/`InAddrErrors` change, `ip route get ... mark 0x10000` returns EINVAL. The controller forces the sysctl to 0 on every cycle.

## Per-router prerequisites before swapping the controller
- **prod-c:** its data-plane Xray is NOT the stock `xray` service. It runs as a procd instance inside `/etc/init.d/wrt-split` from `/etc/wrt-split/xray.json`, and `wrt-dns-vpn-endpoint-refresh` targets `/etc/wrt-split/xray.json wrt-split`; the stock `xray` config is the stopped old Vision-only one. Moving Xray to `/etc/xray/config.json` under the stock init (health inbound kept on :1084), retargeting `/etc/wrt-endpoint/target` and removing the `wrt-split` branch of the refresh script must happen in the same step, before `wrt-capture` replaces `wrt-split`. Otherwise `ensure_xray` would start the stale config.
- **lab1:** install `routers/lab1/current/12-tailscale-mss.nft` (exit-node MSS clamps, fw4 include) first; they used to live inside the capture table.

## Xray side (not generated)
Router Xray templates contain secrets and stay per router. a control-host test (not included in this repo) checks that every capture router has the `tproxy-in` inbound on `:12345`, no `tun` inbound and no `autoOutboundsInterface`.

## Rollout status
The first five capture routers (prod-a, prod-b, prod-c, prod-d, lab1) run `wrt-capture` since 2026-12-15 (issue #30, PR #31). Each swap used a backup in `/root/capture-backup-20261215/` and a 15-minute revert timer, then was confirmed. Native TUN is retired. prod-c's data-plane Xray runs under the stock `xray` init. lab2 joined on 2026-12-16 (issue #17), replacing the resilience VPN controller (`wrt-resilient-vpn`, mark `0x1000000`); its retired files are backed up in `/root/resilience-retired-20261216/` on the router. Fail-open and automatic recovery were drilled on prod-c (broken Xray config -> ALL_DIRECT after about 2.5 minutes, restored config -> SPLIT_UP after the next 30 s retry plus three healthy checks).
