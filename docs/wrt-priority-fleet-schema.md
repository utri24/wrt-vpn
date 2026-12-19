# wrt-priority Fleet Routing Schema

Updated: 2026-12-16

All active routers (`prod-a`, `prod-b`, `prod-c`, `prod-d`, `lab1`,
`lab2`) use one adaptive routing schema. It started on prod-a on 2026-12-12
(findings) and
was rolled out to the rest of the fleet on 2026-12-13. Podkop/sing-box is gone
from prod-b and lab1.

## Components on each router

| Component | Role |
| --- | --- |
| Xray 26.11.9 | Official `Xray-linux-mips32le.zip`, `xray_softfloat` entry (sha256 `5058314c…e052`). The hard-float `xray` entry dies with `Illegal instruction` on MT7621. |
| Capture | Sends LAN traffic into Xray. Every capture router runs the shared health-gated TPROXY controller `wrt-capture` ([template](../tooling/templates/tproxy-capture/README.md), issue #30): nft `inet split` redirects forwarded br-lan IPv4 into Xray `tproxy-in` on `:12345`, and three failed health checks fail open to ALL_DIRECT (prod-a, prod-b, prod-c, prod-d, lab1, lab2). lab2 used the resilience stack in `CAPTURE` mode until 2026-12-16 (#17). Native TUN is retired (last TUN revision: see `routers/prod-c/history/tun-retirement-20261215.md`). Russian, RU-anchored, private and management destinations go direct. |
| `wrt-priority` | A procd shell daemon that runs every 60 s. It downloads 64 KiB through a probe inbound for each outbound (`127.0.0.1:191xx` TCP, `192xx` UDP) and keeps a score from -3 to 5. It sets the `priority-tcp`/`priority-udp` balancer override through the Xray API at `127.0.0.1:19090`. State is in `/tmp/wrt-priority/`. A path needs consecutive healthy rounds before it is promoted, so fail-back to the hub is automatic. |
| `utri-socks` | A procd `ssh -N -D 127.0.0.1:1088 <router>-socks@203.0.113.10` session over the WAN default route, on the relay port `:22` for prod-b and `:8080` for the others. It uses the key `/etc/ssh/wrt-utri-socks/id_ed25519`. This session is separate from `reverse_ssh`, so data-plane trouble cannot take down management. prod-a still runs one combined session. |
| `reverse_ssh` | Management only: owrt `-R 127.0.0.1:24xx:127.0.0.1:22` to the relay. |
| `xray-ts` (since 2026-12-14 on all six active routers; prod-c forwards to `trial-health` `:1084`, the others to `:1081`) | A thin routing-only Xray on `127.0.0.1:1083` that serves as tailscaled's `HTTPS_PROXY`. It sends coordination hosts (`controlplane`, `login`, `log.tailscale.com`) to the main HTTP inbound and the `priority-tcp` balancer, and everything else directly, DERP included. **DERP never goes through the VPN.** See the [tailscale-control-proxy template](../tooling/templates/tailscale-control-proxy/README.md). |

## Path order

1. `proxy-welcome` (some configs call it `vision`): The hub VLESS REALITY Vision at the pushed the hub IPv4 `:443` (198.51.100.51 as of 2026-12-14; no DNS name, SNI/dest `www.example.com`; prod-a, prod-b and lab1 have per-router UUIDs since 2026-12-14). lab2 and prod-c also carry XHTTP on `:8443`. Egress leaves through Cloudflare WARP (`warp=on`).
2. `ts-nano`: VLESS with ML-KEM encryption over Tailscale to the hub `100.64.0.1:15443`, served by `prod-a-ts.service` with one client per router. 
3. `utri-ssh`: SOCKS5 at `127.0.0.1:1088`. Egress is the relay's own IP (`warp=off`). It survives REALITY and fingerprint blocking, because to TSPU it is just SSH.
4. `ts-exit` (prod-a, prod-b, prod-c, prod-d): The hub as Tailscale exit node, see below. Not every router has it, and its position varies per router.

The balancer default written in each config is only a startup value. After
`wrt-priority` runs, `/tmp/wrt-priority/{tcp,udp}.selected` holds the real
selection.

## ts-exit path (Tailscale exit node, #26)

`ts-exit` is an Xray `freedom` outbound with `streamSettings.sockopt.mark = 67108864`
(0x4000000). The router selects the hub as its Tailscale exit node
(`tailscale set --exit-node=100.64.0.1 --accept-dns=false`). The init
`wrt-ts-exit` ([template](../tooling/templates/ts-exit/README.md)) installs
ip rules so only marked sockets use Tailscale's exit-node default in table 52:

| Priority | Rule |
| --- | --- |
| 5255 | `to 100.64.0.0/10 lookup 52` |
| 5260 | `fwmark 0x4000000/0x4000000 lookup 52` |
| 5261 | `fwmark 0x4000000/0x4000000 unreachable` (fail closed) |
| 5265 | `not fwmark 0x4000000/0x4000000 goto 32766` |

Everything else (Xray's own VLESS legs, `utri-socks`, reverse SSH, LAN direct)
stays on the WAN. lab2 uses custom priorities from `/etc/wrt-ts-exit.conf`
(1355/1360/1361/1365, goto 2001).

- **Boot handling (#38):** without the rules, tailscaled restoring the persisted exit node let rule 5270 send all router traffic through the hub (2026-12-16 outage). Now the init runs at S79, waits for netifd, and `wrt-ts-exit ensure` re-adds missing rules from the tailscale init, interface hotplug and cron every minute. Use `ensure` only; do not delete rules by hand with the exit node on.
- **ACL:** the Tailscale ACL has a grant from each ts-exit router's tailnet IP to `autogroup:internet`.
- **DERP demotion:** `ts-exit` is in `TAILNET_TAG` with `ts-nano`, so `wrt-priority` demotes it when the hub peer is DERP-relayed.
- lab1, lab2 and lab3 have the exit node selected but no `ts-exit` outbound in their tags.

### Per-router order (from `routers/<id>/current/wrt-priority.conf`, 2026-12-16)

| Router | TCP order | UDP order |
| --- | --- | --- |
| prod-a | ts-exit ts-nano proxy-welcome utri-ssh | ts-exit ts-nano proxy-welcome |
| prod-b | proxy-welcome ts-exit ts-nano utri-ssh | proxy-welcome ts-exit ts-nano |
| prod-c | ts-exit ts-nano vision xhttp utri-ssh | ts-exit ts-nano vision xhttp |
| prod-d | ts-exit ts-nano proxy-welcome utri-ssh | ts-exit ts-nano proxy-welcome |
| lab1 | proxy-welcome ts-nano utri-ssh | proxy-welcome ts-nano |
| lab2 | proxy-welcome-xhttp proxy-welcome ts-nano utri-ssh | proxy-welcome-xhttp proxy-welcome ts-nano |
| lab3 (lab) | proxy-welcome ts-nano utri-ssh | proxy-welcome ts-nano |

## The relay is SSH-only

The relay carries no Xray traffic. `xray.service` and relay copy of
`prod-a-ts.service` are stopped and disabled, and the Tailscale `:15443`
grant covers the hub only. The reason: a VLESS/REALITY fingerprint on the relay
IP would risk getting that IP blocked, and the same IP carries the fleet's
reverse-SSH control channel. Do not add relay Xray outbounds again.

## Server-side per-router provisioning

- On the relay, each router has a dedicated `<router>-socks` account. Its
  `sshd_config.d` drop-in has `AllowTcpForwarding yes`, `PermitOpen any`, no TTY
  and no shell.
- On the hub, each router has a VLESS client (with an `email` tag) in
  `/etc/prod-a-ts/config.json`.
- In the Tailscale ACL, the TCP `:15443` grant to `100.64.0.1` lists every
  router's Tailnet IP.

## Known issues (2026-12-13)

- **the hub WARP throughput is about 0.5 MB/s.** The limit is on the
  account or Cloudflare side; hub-isp does not throttle UDP. WARP was paused on
  2026-12-13, so `proxy-welcome` now exits through the hub's direct WAN
  (`warp=off`). See hub-warp-egress.
- **prod-d `ts-nano`** was fixed on 2026-12-13: it was missing
  `sockopt.interface tailscale0`. The fix was applied, and Xray restarted.
- **lab1 and lab2 selections flap.** Their `proxy-welcome`, XHTTP and
  ts-nano probes switch between ok and fail. The WARP slowness explains
  this: a slow the hub path makes the 64 KiB probes time out.
- `jq` is installed on every active router (2026-12-13).

## Router resolver rule

The router's own resolver (`/tmp/resolv.conf`) must point at the local
dnsmasq (`127.0.0.1`), not straight at upstream servers. Configs that name
`vpn.example.net` as the server make Xray resolve it on every new connection
through the system resolver. From several fleet ISPs, UDP to 1.1.1.1 loses
30–50% of queries, so a direct resolver list costs a 5 s timeout on about a
third of new tunnel connections. dnsmasq has several upstreams and works
around the loss.

On OpenWrt 23.05 with `noresolv=1`, set `dhcp.@dnsmasq[0].localuse=1`
explicitly; 25.12 already behaves this way. lab1 was fixed on 2026-12-13.
Routers that render the hub's IP into their config (lab2, prod-c) do
no per-connection lookup.

## Verification

Follow the rules in AGENTS.md:
- 3× full `https://meduza.io/` loads through the router's production HTTP
  inbound (`127.0.0.1:1081`; on prod-c use `:1084`).
- A Cloudflare trace for `warp=`.
- A direct-WAN control.
- The SSH path checks with 16 KiB payloads.
