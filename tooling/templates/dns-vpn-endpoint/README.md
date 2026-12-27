# dns-vpn-endpoint (hub-pushed Xray endpoint)

Keeps a router's Xray `proxy-welcome` outbound pointed at the hub's current
public IPv4 without the router resolving `vpn.example.net` through DNS. Design "C":
The hub is the source of truth and pushes its IPv4; `wrt-fleet-watch` reconciles
every 2 minutes. See hub-ip-rotation.

## Files (router side)

| Template file | Router path |
| --- | --- |
| `refresh` | `/usr/local/sbin/wrt-dns-vpn-endpoint-refresh` |
| `push` | `/usr/local/sbin/wrt-endpoint-push` |
| `service.init` | `/etc/init.d/wrt-dns-vpn-endpoint` (procd loop, 60 s) |
| (per router) | `/etc/wrt-endpoint/target` = `<xray config path> <service> [ports]` (`/etc/xray/config.json xray` or `/etc/wrt-split/xray.json wrt-split`); optional `ports` are the `127.0.0.1` listeners awaited after the restart (default `1085 1086`; lab1, prod-d, prod-a, prod-b use `1081 19090`) |
| (per router) | `/etc/wrt-endpoint/template.json` = the Xray config with `@WELCOME_IPV4@` as the outbound `address` |
| `nft-sync` (optional) | `/usr/local/sbin/wrt-endpoint-nft-sync`: copies `address` into the fw4 set `hub_endpoint_v4` (`table inet fw4`) when a router declares one in `/etc/nftables.d`; no-op otherwise |
| state | `/etc/wrt-endpoint/address` (active), `address.next` (pushed, transient), `previous.json`/`previous-address` (rollback) |

## Behaviour

`wrt-endpoint-push <ip>` (called by the hub over SSH) validates the IPv4 syntax
(rejects private, CGNAT, loopback, multicast), writes `address.next`
atomically and runs the refresh synchronously. Exit 0 means applied or already
active; non-zero means rejected and the old endpoint is kept.

`refresh` picks the candidate:

1. `address.next` (source `push`). If it equals `address` it only touches
   `address` (age confirmation).
2. Last resort (source `dns`), only if `/etc/wrt-endpoint/dns-name` exists. Every
   5 minutes the active address gets one TLS check. After 3 failures in a row the
   script resolves that name itself: DoH at Google, then Cloudflare, direct;
   plain DNS only if neither answers. The active address, a held one and private
   ranges are ignored. Xray never uses the name. The hub must keep the A record
   current. Without the file the lookup is off.
   `refresh --dns-check` shows the state and changes nothing.

A candidate must complete a TLS handshake on both TCP 443 and 8443 with SNI
the template's `serverName` (exactly one is required, otherwise the run fails) (via `curl --resolve`, no `-k`) that presents a valid public
certificate for that name; the hub's REALITY inbounds relay unauthenticated
handshakes to that site. Then
`@WELCOME_IPV4@` is rendered into `template.json`, `xray run -test` checks the
result (for `wrt-split` the service is stopped first because the test opens
the TUN; prod-d's `xray` service also owns a TUN, but on 26.11.9 `-test` was
verified not to open it), the config is swapped, the service restarted and the
`target` listener ports (default `127.0.0.1:1085/1086`) awaited. Failure restores `previous.json` and
`previous-address`. On success `address` is written and `address.next` removed.

A `dns` address must then carry a download through a REALITY path that uses it (v1:
the probe inbound of any such path, Vision or XHTTP; v2: `wrt-priority2 probe
--standalone`). If it fails, the old address returns and the new one is held for an
hour, or until a reboot.

Syslog tag `wrt-dns-vpn-endpoint`:
`applied <ip> source=push|dns` and `rejected <ip> reason=... source=...`
(`invalid-address`, `endpoint-validation`, `vision-test`, `xray-test`, `service-not-ready`).

Exit codes of `refresh`: 0 ok/no-op, 1 rejected/failed, 2 bad `target`, 75 lock
busy (the push entry retries up to ~80 s).

### Post-swap Vision check (#16)

After a successful swap (not on a same-IP confirmation) `refresh` re-scores the
paths and reports the Vision class on stdout, which `push` passes to the hub:

```
VISION path=proxy-welcome class=<ok|path|target|local|unknown> reason=<r> source=<daemon|standalone>
```

- A `wrt-priority2` daemon owns the balancer (`/etc/init.d/wrt-priority2 running`,
  or a `wrt-priority2` process without `--shadow`): `wrt-priority2 endpoint-changed`,
  then `wrt-priority2 probe proxy-welcome --json` (up to 4 tries while the new
  generation settles), `source=daemon`.
- Otherwise `wrt-priority once` runs in the background as before (v1), and if the
  `wrt-priority2` binary is installed (shadow routers) a standalone probe through
  the probe inbound reports the class without touching the balancer.
- No v2 binary: no `VISION` line. The probe only reports; it never rolls the swap
  back (after a rotation the old IP is gone anyway, #16). The tag can be
  overridden with `WRT_ENDPOINT_VISION_TAG` (default `proxy-welcome`).

`wrt-hub-ip push` prints the class in its `VISION` column, adds it to the
Telegram summary and keeps the last class per router in its `state.json`
(`vision_class`, `vision_reason`, `vision_ip`, `vision_utc`).

## fw4 set for hard-coded the hub IPs

A rule that must name the hub IPv4 (lab1: the tailscale direct-UDP exception in
`10-tailscale-force-derp.nft`) should reference a named set declared in the same
`/etc/nftables.d` snippet (`set hub_endpoint_v4 { type ipv4_addr; }`, rule `ip daddr
@hub_endpoint_v4`). `refresh` runs `wrt-endpoint-nft-sync` after `address` changes
(applied, confirmed, rollback); the sync does flush+add in one nft transaction. A firewall
reload recreates the set empty, so the router also needs a fw4 include that runs the same script:
`uci set firewall.wrt_endpoint_nft=include; ... .type=script; .path=/usr/local/sbin/wrt-endpoint-nft-sync; .fw4_compatible=1`
(fw4 does not support `reload`; script includes run on every fw4 start/reload). Without a
declared set the script does nothing.

## Converting a hostname-based router

All six active routers were enrolled on 2026-12-14 (MSK); `lab1`, `prod-d`,
`prod-a` and `prod-b` were converted with these steps (per-router notes
in `routers/<id>/current/state.yaml` `endpoint_push_20261213`). Out-of-service
and newly commissioned routers still have `"address": "vpn.example.net"`. To convert
one (a production router needs an explicit go-ahead and the usual rollback):

1. Back up the live Xray config. Copy it to `/etc/wrt-endpoint/template.json`
   and replace the `proxy-welcome` outbound's `"address": "vpn.example.net"` with
   `"address": "@WELCOME_IPV4@"`. Keep `serverName`/SNI `www.example.com`
   (REALITY/TLS name) unchanged; only the connect address changes. Repeat for
   every outbound that targets `vpn.example.net`.
2. Write `/etc/wrt-endpoint/target` (config path and service) and seed
   `/etc/wrt-endpoint/address` with the current the hub IPv4 (The hub: `wrt-hub-ip current`).
3. Render the template once with `sed "s/@WELCOME_IPV4@/<ip>/"` to a `.json`
   file, run `xray run -test -format json -config <file>`, and diff it against the live config
   (only the address may differ). Real credentials stay in the router; the
   repo template must keep `REDACTED_*` placeholders.
4. Install `refresh`, `push` (mode 755) and `service.init`, enable and start
   the service, then verify with `wrt-endpoint-push <current ip>` (expect
   `ok`) and a meduza.io acceptance load.
5. Any change to the router's Xray config afterwards must be made in
   `template.json` too, or the next apply reverts it.

Routers already on the template model (`lab2`, `prod-c`) only need the
new `refresh` and `push` files installed.

## Confirming pushes

`wrt-endpoint-push <ip>` with the already-active address only touches
`/etc/wrt-endpoint/address` (logs `confirmed <ip>`, no validation, no restart).
The hub's fleet-watch sends this when the file is older than ~12 h.

## Tests

A control-host test (not included in this repo) runs the scripts under a fake root
(`WRT_ENDPOINT_ROOT`) with stubbed `curl`, `xray`, `logger`.

