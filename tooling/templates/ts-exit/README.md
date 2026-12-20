# ts-exit template

Policy routing that keeps router-originated traffic off Tailscale's exit-node
default (table 52) and lets only Xray `ts-exit` sockets (fwmark `0x4000000`) use
it. Background: issues #26 and #38.

| File | Install as |
|---|---|
| `wrt-ts-exit.init` | `/etc/init.d/wrt-ts-exit` (enable; `START=79`) |
| `hotplug-iface-wrt-ts-exit` | `/etc/hotplug.d/iface/95-wrt-ts-exit` (mode 755) |
| optional `wrt-ts-exit.conf` | `/etc/wrt-ts-exit.conf` |

Rules (defaults): 5255 `to 100.64.0.0/10 lookup 52`, 5260 `fwmark MARK lookup 52`,
5261 `fwmark MARK unreachable` (fail closed), 5265 `not fwmark MARK goto 32766`.

## Why the init waits for netifd

netifd flushes all ip rules when it first loads its config. The `network` init
(START=20) only hands netifd to procd, so on slow routers the flush happens
*after* later init scripts have run. On lab3 (2026-12-16) rules added at S79
(uptime 41.6 s) were gone 3 s later, and only tailscaled's rules came back.
Moving START alone does not help. Then tailscaled (START=80), with a persisted
exit node, captures all router traffic: the prod-a outage of 2026-12-15/16.

Defence in depth:

1. `start()` waits until netifd answers `ubus call network.interface.loopback
   status` (up to 75 s), then installs the rules. `START=79` keeps it right
   before tailscale.
2. The tailscale init calls `wrt-ts-exit ensure` right before starting tailscaled
   (see `tooling/templates/tailscale-control-proxy/tailscale.init`).
3. The hotplug hook runs `ensure` on every `ifup`.
4. Cron safety net for flushes from `network restart` or unknown causes. Add to
   root's crontab (`crontab -e`) and make sure `/etc/init.d/cron` is enabled:

```
* * * * * /etc/init.d/wrt-ts-exit enabled && /etc/init.d/wrt-ts-exit ensure
```

`ensure` is idempotent and silent when all four rules exist; if any is missing it
reinstalls all of them and logs a warning with `logger -t wrt-ts-exit`.

## Custom priorities

Routers with non-stock Tailscale numbering (lab2: 1355/1360/1365, goto 2001)
create `/etc/wrt-ts-exit.conf` with shell assignments:

```
P_TAILNET=1355
P_MARKED=1360
P_UNREACH=1361
P_SKIP=1365
SKIP_TARGET=2001
```

`P_UNREACH` must sort after `P_MARKED` and before `P_SKIP`.

The `ensure` hook checks for a Running Tailscale backend with no `tailscale0`
routes in table 52. After two minutes continuously empty it restarts Tailscale,
logging the action and limiting attempts to one per ten minutes. Recovery state
is volatile and resets on reboot.
