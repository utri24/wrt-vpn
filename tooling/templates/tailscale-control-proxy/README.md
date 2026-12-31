# tailscale-control-proxy template

A thin routing-only Xray (`xray-ts`) that sits between `tailscaled` and the main
Xray. It exists for one rule: **DERP must never go through the VPN**, while the
Tailscale coordination plane must (it has been blocked in Russia before).

`tailscaled` reads one `HTTPS_PROXY` and uses it for both coordination and DERP,
and has no setting that limits the proxy to control traffic. So the split happens
in `xray-ts`, as an allow-list:

| Destination (CONNECT host) | `xray-ts` outbound | Path |
|---|---|---|
| `controlplane.tailscale.com`, `login.tailscale.com`, `log.tailscale.com` | `to-main` | main Xray `http-in` `127.0.0.1:1081`, then the `priority-tcp` balancer (Vision, then `ts-nano`, then `utri-ssh`), driven by `wrt-priority` |
| everything else, including every `derp*.tailscale.com` | `direct` | WAN |

Direct UDP between peers never uses the proxy.

## Why a separate process (option A3, decided 2026-12-14)

- DERP doesn't depend on the main Xray. The main Xray restarts on endpoint
  pushes, `endpoint-refresh`, `wrt-split` and deploys. With this setup, a restart
  or a broken main config pauses only coordination, so Tailscale management
  stays up.
- The config is static and the same on every router, so `wrt-priority`, endpoint
  push and main-config templates never touch it.
- Cost: about 20 MB RSS on MT7621 (measured on lab2: 18.6 MB idle, 20.2 MB in service).
- Rejected alternatives: an extra listener in the main Xray (A4; it ties DERP to
  the main Xray), a full clone with its own balancer (A2; 30-50 MB, a second
  balancer to drive, extra handshakes to the hub), and a `NO_PROXY` list of DERP
  hostnames (about 1,700 entries; it breaks on new names). Xray's multi-file
  config cannot share `routing` (a later file replaces it), so cloning would
  also need a build script.

## Files

| Template | Router path |
|---|---|
| `xray-ts.json` | `/etc/xray-ts/config.json` |
| `xray-ts.init` | `/etc/init.d/xray-ts` (`START=79`, before tailscale) |
| `tailscale.init` | `/etc/init.d/tailscale` (`HTTP(S)_PROXY=http://127.0.0.1:1083`; keeps the UCI `fw_mode`) |

`to-main` assumes the main Xray HTTP inbound is on `127.0.0.1:1081`. Check each
router before deploying. prod-c uses `:1084` (wrt-split `trial-health`). There, the stock
`xray` service (A1) was stopped and disabled and `xray-ts` took over `:1083`. tailscaled's
init already pointed at `:1083`, so it needed no restart.

## Deployed (2026-12-14)

| Router | `to-main` | Notes |
|---|---|---|
| lab2, lab1 | `:1081` `http-in` | lab1 needed UCI `fw_mode=auto` |
| prod-a, prod-b | `:1081` `http-in` | previously no proxy at all |
| prod-d | `:1081` `health-http` | previously no proxy; router copy of `tailscale.init` keeps `TS_NO_LOGS_NO_SUPPORT=true` |
| prod-c | `:1084` `trial-health` | replaced the stock `xray` control instance; tailscale init unchanged |

## Deploy

1. Copy the three files (`scp -O`), then run
   `xray run -test -config /etc/xray-ts/config.json`.
2. `/etc/init.d/xray-ts enable && /etc/init.d/xray-ts start`, then confirm the
   router is listening on `127.0.0.1:1083`.
3. The template reads the firewall mode from UCI (`tailscale.settings.fw_mode`, default
   `nftables`). If the old init hardcoded a mode, set it in UCI first. lab1 needed
   `uci set tailscale.settings.fw_mode=auto`.
4. Back up `/etc/init.d/tailscale`, install the template, and restart tailscaled
   from a path that doesn't depend on Tailscale (`<router>-utri`). An unset or 41641
   `tailscale.settings.port` is replaced by a random one, stored in uci: set it first if a
   firewall rule or port forward names a port.

## Verify

- `tr '\0' '\n' < /proc/$(pidof tailscaled)/environ | grep PROXY` shows `:1083`.
- `HTTPS_PROXY=http://127.0.0.1:1083 tailscale debug ts2021` completes a Noise handshake and
  prints `whoami`. Some routers (lab1) have no `timeout` command.
- In the `xray-ts` log, DERP hosts show `[ts-control -> direct]` and
  coordination hosts show `[ts-control -> to-main]`.
- The main Xray log has no `derp` lines: `logread | grep 'xray\[<main pid>\]' | grep derp`.
- `netstat -tnp` shows the `xray-ts` PID connected to DERP IPs on `:443` from the WAN address.
