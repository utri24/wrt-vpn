# wrt-bundle: per-router bundle builder

Builds one archive from a private router spec and private secret files, checks it, and
collects identity files from a running router. Python 3 standard library only. Design and
invariants: [docs/plans/bundle.md](../../docs/plans/bundle.md),
[bundle-invariants.md](../../docs/plans/bundle-invariants.md). The on-router side
(`wrt-bundle-apply`, `wrt-vpn-early`) is described in [image/README.md](../../image/README.md).

    tooling/bundle/wrt-bundle build --spec lab1.json --secrets-dir secrets/ [--carry-over id.tgz] --out DIR_OR_FILE
    tooling/bundle/wrt-bundle check bundle-lab1-img-0.1.3-2026-12-19.1.tar.gz
    tooling/bundle/wrt-bundle collect-identity lab1 --out lab1-identity.tgz

| Command | What it does |
| --- | --- |
| `build` | Validates the spec (`spec.schema.json`), resolves every `*_file` below `--secrets-dir`, renders the files, adds `bundle-info`, `bundle-files` and `enabled-services`, writes the archive. Prints the member list and the content sha256 only. With a directory for `--out` the file is named `bundle-<router>-<image>-<serial>.tar.gz`. Output is written to an exclusively created mode-600 temporary file and renamed; an existing output is refused unless `--force`. |
| `check` | Reads an archive, verifies the canonical member rules, the allowed path list, `bundle-info`, the content hash, the member list file, the gzip header and unresolved placeholders. Never prints file contents. |
| `collect-identity` | Runs `ssh <router>` (an ssh host alias) to copy `/etc/tailscale/` and the dropbear host keys into a mode-600 archive for `identity: keep` bundles (`--carry-over`). |

Secrets: the builder never writes a secret value to stdout, stderr or logs; errors name the
field path and the problem only. Secret files must be regular files (no symlinks) inside
`--secrets-dir`, mode 600, ASCII, at most 16 KiB, and are checked against the expected shape
(UUID, Wi-Fi key of 8-63 printable characters, SSH key, `authorized_keys` lines, `known_hosts`
lines, crypt hash, Tailscale auth key).

Relay port: `relay.port` is per ISP (some ISPs stall SSH to the relay on port 22, so the relay's
second port is used). The router inits pass `-o HostKeyAlias=<relay host>`, so a relay
`known_hosts` file needs only the bare host line (`203.0.113.10 ssh-ed25519 ...`) whatever the
port; do not add a `[host]:port` line.

Determinism: the same spec and secrets give the same bytes. Members are sorted, ustar, owner
0:0, mode 0600 or 0644, mtime taken from `serial` (that date at 00:00 UTC plus N seconds),
gzip header without time stamp and file name. The compressed bytes depend on the zlib of the
Python in use; compare archives built with one toolchain (or compare `content_sha256`).

## Router spec

JSON; unknown keys are rejected. Values are checked by regex (addresses, MAC, ports, names);
anything with quotes, newlines or shell metacharacters is refused, never escaped. All `*_file`
values are relative paths below `--secrets-dir`. Golden examples:
[testdata/spec.json](testdata/spec.json) (full), [testdata/spec-wg.json](testdata/spec-wg.json) (the same plus `wg`), [testdata/spec-lte.json](testdata/spec-lte.json) (a QMI modem with
mwan3 failover, ts-exit priorities, pinned routes and ip rules; all fake values) and
[testdata/spec-minimal.json](testdata/spec-minimal.json) (management only).

| Key | Meaning |
| --- | --- |
| `router.id`, `router.hostname` (required) | id `[a-z0-9-]`, written to `bundle-info`; hostname. The time zone is a fleet-wide image rule (`MSK-3`), not a field. |
| `serial` (required) | `YYYY-MM-DD.N`; the operator bumps it for every bundle; drives all time stamps. |
| `image` (required), `image_min` | Image tag the bundle is built for (`img-X.Y.Z`); `wrt-bundle-apply` refuses an older image than `image_min` (default `image`). |
| `identity` | `keep` (default; optional `--carry-over` archive) or `fresh` (new host keys and a new Tailscale login with `tailscale.auth_key_file`, which is then required). |
| `authorized_keys_file` (required), `root_password_file` | Operator key (mode 600 `authorized_keys`); crypt hash for `root`. `build` requires `root_password_file`: a clean flash has no root password. `allow_empty_root_password` (bool, default false) builds without it (the password is then left unchanged); giving both is an error. `check` warns on an archive without the hash. |
| `wan` | `proto` `dhcp` or `pppoe` (+ `pppoe_username_file`, `pppoe_password_file`), `device` (default `wan`), `macaddr`, `metric`, `peerdns` (bool, rendered only when given), `dns` (1-4 IPv4 addresses, `list dns`). |
| `lan` (required) | `ipaddr`, `netmask`, `ports` (default `lan1`, `lan2`), `dhcp` {`start`, `limit`, `leasetime`}, `static_leases` [{`name`, `mac`, `ip`}], `routes` [{`target`, `netmask`, `gateway`, optional `interface` (default `lan`; `lan`, `wan`, the modem interface or a STA network), `metric` (1-9999), `table` (1-65535, not 253-255)}]. |
| `ip_rules` | Optional list (at most 16) of policy rules written as UCI `config rule` in `network`: {`src`, `dest` (IPv4 or CIDR), `mark` (`0xN` or `0xN/0xMASK`), `lookup` (required, table 1-65535, not 253-255), `priority` (1-32765)}; at least one of `src`, `dest`, `mark`. Example: `{"dest": "100.64.0.0/10", "lookup": 52, "priority": 1000}` keeps Tailscale reachable under mwan3. |
| `modem` | `proto` `qmi` (`device` `/dev/cdc-wdmN`, `apn_file`) or `dhcp` (HiLink, `device` a netdev name), `metric` (default 500; must be above `wan.metric`, default 0, so that wan wins the main table; for a STA with a default route see `wifi`). `interface`: UCI interface name (default `modem`; `[a-z][a-z0-9_]{0,11}`, not `lan`, `wan`, `wan6`, `loopback`, `tailscale`, `globals`), used in the `network` and `firewall` files and by mwan3. `dns` (1-4 IPv4), `peerdns`, `delegate` (bool): rendered only when given, both protocols. QMI only: `pin_file` (4-8 digits, `pincode`), `username_file` + `password_file` (both or neither; secrets), `auth` (`none`, `pap`, `chap`, `both`; default `none`, or `both` when credentials are given). Joins the firewall `wan` zone. A QMI modem also derives the services `qmi-bearer-reset` and `qmi-lte-watchdog` and writes `/etc/config/wrt_lte` (interface and device; see [lte-qmi](../templates/lte-qmi/README.md)); the netdev rename hotplug is part of the image. The secret files are written only into `/etc/config/network` (mode 600). |
| `wifi.2g`, `wifi.5g` | `path` (required; the radio's hardware path: `uci get wireless.radioN.path`), AP: `ssid`, `key_file`, `encryption` (`psk2` default, `psk2+ccmp`, `psk-mixed`, `sae`, `sae-mixed`, `none`; `key_file` optional only with `none`), `channel`, `htmode`, `country` (default `RU`), `disabled`, `device`. Client (STA) list `sta` (at most 4): {`ssid`, `key_file`, `encryption` (same enum, plus `psk-mixed+tkip+ccmp`, client only: some upstream access points offer only WPA1/TKIP, and OpenWrt's `psk-mixed` uses CCMP only), `disabled` (default false), `network` (UCI interface name `^[a-z][a-z0-9_]{0,14}$`, default `wwan`), `metric` (default 300), `defaultroute` (bool, default true; `false` renders `option defaultroute '0'`: an uplink that must not carry the default route), `peerdns` (bool, rendered only when given)}. Each STA renders a `wifi-iface` with `mode 'sta'`, a UCI interface of that name (`proto 'dhcp'`, the metric) and joins the firewall `wan` zone. A STA with a default route must have a `metric` above `wan.metric` (the cable is preferred), or below it when both metrics are given in the spec (the client network is preferred, the cable is backup); equal metrics are refused. The `force-derp` and `camera-wan-only` nft snippets match the wired WAN interface only: with a preferred client network, `force-derp` does not act on traffic leaving through it, and the `camera-wan-only` host has no internet while that route is the default. Replies follow the default route: a connection to the router's wired WAN address from outside the cable's own subnet (WAN SSH included) gets its replies through the preferred uplink and does not work, unless an `ip_rules` entry or mwan3 routes them back. The same holds for any uplink that is not the default route. Interface names must be unique across bands and not `lan`, `wan`, `wan6`, `loopback`, `modem`, `tailscale`. A band may have an AP, STAs or both; a band with neither (no `ssid`, no `sta`) is omitted. |
| `relay` (required) | `host`, `port` (sshd, default 22), `remote_user`, `remote_port`, `route` (`wan`), `key_file`, `known_hosts_file`; `socks` {`remote_user` `<id>-socks`, `key_file`, `known_hosts_file`, `local_port`} adds `utri-ssh`. `reverse_ssh` is always enabled (B6). |
| `hub` | `ipv4`, `tailnet_ipv4`, REALITY `public_key`, exactly one of `short_id_file` (mode 0600, one line of 0–16 lowercase hex digits in pairs) or inline `short_id`, `sni`, `vision_uuid_file`, `ts_nano_uuid_file`, optional `ts_nano_encryption_file`, `vision_port`, `ts_nano_port`, `xhttp` {`enabled`, `port`, `path`}. Renders Xray, `wrt-priority.json`, `wrt-capture.conf` and the `wrt-endpoint` files. |
| `tailscale` | Enrolment: `identity: keep` needs a `--carry-over` archive containing `etc/tailscale/tailscaled.state`; `identity: fresh` needs `auth_key_file`. `port` (optional; 41641 is refused: avoid the shared default port, several devices behind one public address need different ports; omitted, no port is rendered and the image picks one in 20000-29999 and keeps it; an image older than this rule does not, so give a port there; required with `force_derp`), `auth_key_file`, `hostname`, `exit_node` (adds the `ts-exit` path and the cron line), `force_derp`, `accept_routes`, `advertise_exit_node`, `advertise_routes`. `ts_exit` {`p_tailnet`, `p_marked`, `p_unreach`, `p_skip`, `skip_target`} (integers 1-32766, each optional; needs `exit_node`) writes `/etc/wrt-ts-exit.conf` with the given keys only (the init defaults are 5255, 5260, 5261, 5265 and 32766); effective values (defaults included) must satisfy `p_tailnet` < `p_marked` < `p_unreach` < `p_skip` < `skip_target` (the order `wrt-ts-exit` installs its rules in). `p_skip` must also be below 5270, Tailscale's stock table-52 catch-all rule. Needs `hub`. |
| `paths.order` | Order of `ts-exit`, `proxy-welcome`, `ts-nano`, `utri-ssh` (default: ts-exit if any, then the others in that order). The first path is the initial `priority-tcp` selector. |
| `wg` | Optional kernel WireGuard path to the hub ([plan](../../docs/plans/wg-path.md)); needs `hub` (the tunnel goes to the address in `/etc/wrt-endpoint/address`). Required: `address` (IPv4 CIDR of the router in the tunnel), `peer_public_key` (the hub's), `endpoint_port`, `private_key_file` (one base64 line; written to `/etc/wrt-wg/key`, mode 600). Optional: `mtu` (1280-1420), `table` (1000 or higher, not used by `lan.routes` or `ip_rules`), `pref` (`pref` and `pref` + 1 must be free, `pref` + 1 below 1001, mwan3's first rule, and below `ts_exit.p_skip` with an exit node), `position` of the path in the order (1-5, default 1, first; `wg` is not named in `paths.order`), `carrier_port` (1024-19999, [plan](../../docs/plans/wg-carried-open.md): a loopback UDP inbound `wg-carrier-in` of the main Xray on `127.0.0.1`, forwarded to the hub address and `endpoint_port` through `proxy-welcome`, in the live config, the endpoint refresh template and as `wg.carrier_port` of `wrt-priority.json`; refused when `proxy-welcome` is not in the path order or is above `wg`, when `endpoint_port` is 443, or when the port is used elsewhere by the bundle or the spec). The controller defaults apply to omitted keys (1420, 7870, 900). Renders the `wg` path and section of `wrt-priority.json`, the Xray outbound `wg` (mark `0x8000000`), its probe user and UDP probe inbound (port 19254), and with `mwan3` a `wrt-priority2 wg-reopen` call in `/etc/mwan3.user` on uplink events. The balancers start as they would without `wg`, and `wg` is never in `ctl_rotation`. Every `ip_rules` entry needs an explicit `priority`. Set `image` and `image_min` to an image that has the WireGuard packages (the tag in the example is only a fixture and predates them): an older one refuses the key file. |
| `capture` | `src_exclude_v4`, `health_mode` (`local` default, or `e2e`). |
| `dns` | `profile` `standard` (the `wrt-dns` template) with `overrides` {`rescue_allowed`, `rescue`}; also writes the dnsmasq options. |
| `extra_nft` | Named snippets: `tailscale-mss`, `camera-wan-only` (with `ip`, which is also added to the capture `src_exclude_v4`), `modem-ttl` (with `device`, an interface name, and `ttl` 1-255, default 65: sets the IPv4 TTL of packets leaving through `device`; `13-modem-ttl.nft`). `force-derp` follows `tailscale.force_derp`. |
| `mwan3` | Failover between uplinks; all four lists are required. `mmx_mask` (`0xN`), `interfaces` [{`name` (an interface of this spec: `wan`, the modem interface or a STA network), `trackers` (1-8 IPv4, unique), optional `reliability`, `count`, `timeout`, `interval`, `down`, `up` (integers; omitted ones keep mwan3's own defaults)}], `members` [{`interface`, optional `metric` (default 1), `weight` (default 1), `name` (`[A-Za-z0-9_]{1,32}`; default `<interface>_m<metric>_w<weight>`)}], `policies` [{`name` (`[A-Za-z0-9_]{1,15}`), `members` (member names), optional `last_resort` (`unreachable`, `blackhole`, `default`)}], `rules` [{`dest_ip`, `policy`}]. Rendered to `/etc/config/mwan3` (every interface `enabled 1`, `family ipv4`) and `/etc/mwan3.user` (template `templates/conf/mwan3.user`: tailscaled reconnect on tracker events, plus the LTE recovery hint for a QMI modem). Section names (interfaces, members, policies, the generated `rule<N>`, `globals`) share one UCI namespace and must be unique. Derives the service `mwan3`. Cross references are checked: interfaces exist and are unique, members name a listed interface, policies name members, rules name policies, `reliability` is at most the number of trackers. |
| `firewall_rules` | Optional list of extra `config rule` sections written after the standard ones: {`name` (required, `[A-Za-z0-9_-]{1,32}`, unique), `src` (required: `lan`, `wan` or `tailscale`; STA networks are in `wan`; `tailscale` needs the `tailscale` section), `src_ip` (IPv4 or CIDR, or a list of 1-16 of them: `list src_ip`), `dest_ip` (IPv4 or CIDR), `proto` (required: `tcp`, `udp`, `tcp udp`, `icmp`), `dest_port` (port or `N-M`; not with `icmp`), `target` (required: `ACCEPT`, `REJECT`, `DROP`), `family` (`ipv4`, the default and only value)}. Unknown fields are rejected. |
| (no `services` key) | `enabled-services` is always derived from the sections, by one table: `relay` -> `reverse_ssh`; `hub` -> `xray`, `wrt-priority2`, `wrt-dns-vpn-endpoint`; `tailscale` -> `tailscale`, `xray-ts` (+ `wrt-ts-exit` when `exit_node` is set); `mwan3` -> `mwan3`; `modem` with `proto` `qmi` -> `qmi-bearer-reset`, `qmi-lte-watchdog`; `capture` -> `wrt-capture` (`wrt-capture.conf` only with the section); `dns` -> `wrt-dns`. **SOCKS owner:** with a hub, `wrt-priority2` starts `ssh -D` on demand and `utri-socks` stays disabled (no `utri-socks.conf`; the key files and the controller's `utri` block are rendered); without a hub, `relay.socks` implies `utri-socks`. Sections that need others are validated (`tailscale`, `capture`, `paths` need `hub`); `ts-exit` and `ts-nano` paths exist only with `tailscale` (`ts-exit` also needs `exit_node`), and `paths.order` naming an unavailable path is an error. |

Xray outbounds are rendered in the flat format of Xray 26.x (`settings.address`, `port`, `id`,
`flow`, `encryption` for VLESS; `address`, `port` for SOCKS; no `vnext` / `servers`). The tests
(`tests/test_xray_real.py`) check that and, when `WRT_XRAY_BIN` names an Xray executable, run
`xray run -test` on the rendered `config.json`, `template.json` and `xray-ts` config; CI installs the
pinned Xray 26.11.9 (sha256 checked) for this. Xray 26.11.9 refuses a VLESS outbound without TLS or
encryption unless the address is a private IP or a domain, and the tailnet range `100.64.0.0/10`
is not private to it: `ts-nano` therefore needs `hub.ts_nano_encryption_file` (the ML-KEM client
string) in any config that is meant to start: the builder refuses a spec whose `ts-nano` path is
used (tailscale configured, `ts-nano` in the path order) without it, naming `hub.ts_nano_encryption_file`.
The golden spec carries a fake one.

Generated whole (not patched): `network`, `dhcp`, `system`, `dropbear`, `firewall` (OpenWrt
default plus the `tailscale` zone (device `tailscale0`, input/output/forward ACCEPT, so SSH over the tailnet works); not the image's `wrt_vpn_wan_ssh` rule), `reverse_ssh`,
`tailscale` (settings and a `prefs` section read by `wrt-vpn-services`), `wireless`; plus
`/etc/xray/config.json`, `/etc/wrt-endpoint/{target,template.json,address}`,
`/etc/xray-ts/config.json`, `/etc/wrt-priority.json`, `/etc/wrt-capture.conf`,
`/etc/wrt-dns.json`, `/etc/wrt-wg/key`, `/etc/utri-socks.conf`, `/etc/config/wrt_lte`, `/etc/config/mwan3`, `/etc/mwan3.user`, `/etc/wrt-ts-exit.conf` and the SSH key files. Templates are under
[templates/](templates/); fleet files reused as profiles come from `tooling/templates/`.
IPv6 on the WAN is out of scope for v1 (no `wan6`). Static WAN is out of scope.

Section names in `/etc/config/network` (loopback, `globals`, `br_lan`, `wan_dev`, `lan`, `wan`, the modem interface, STA networks, `lan_route<N>`, `ip_rule<N>`) share one UCI namespace and must be unique.

## Delivery

All three paths end in the same boot sequence (`wrt-vpn-early`, `wrt-vpn-services`). The file
name carries the router id and the image tag; check it against the label on the router.

1. **Remote, clean (`sysupgrade -n -f`)** - flash the image the file name names together with
   the bundle: `scp -O bundle-<router>-<image>-<serial>.tar.gz <router>:/tmp/b.tgz`, then
   `sysupgrade -n -f /tmp/b.tgz <image>.bin`. No backup, journal or confirm timer. Use the ops
   tool `wrt-upgrade`, which refuses a bundle for another router.
2. **On site (LuCI)** - flash the named image, set up the router with the setup Wi-Fi, then
   System, Backup / Flash Firmware, "Restore backup" with the bundle, reboot. LuCI has no target
   check; compare the file name with the label on the router.
3. **Running router** - `scp -O bundle.tar.gz <router>:/tmp/b.tgz`, then
   `ssh <router> wrt-bundle-apply /tmp/b.tgz` (`--force-router` for the first bundle on a router
   without `bundle-info`). The router validates, backs up, stages and reboots. Verify management
   (Tailscale SSH and the relay), then `ssh <router> wrt-bundle-apply --confirm` within 10
   minutes; otherwise the previous bundle is restored and the router reboots once.
   `wrt-bundle-apply --rollback` restores the last backup on demand.

A bundle is plain (not encrypted): handle it like a secret file (mode 600, `vault/`, secure
transfer).

## Tests

    python3 -m unittest discover -s tooling/bundle/tests

Covers schema validation, rendering, golden files (`testdata/golden`, `testdata/golden-lte`, `testdata/golden-wg`; regenerate with
`WRT_BUNDLE_UPDATE_GOLDEN=1` and review the diff), placeholders, dependency table, determinism,
secrets never in output, the path list shared with `wrt-bundle-apply`, carry-over and
`collect-identity` (with a fake `ssh`). Fake secrets are created by `testdata/make-secrets` at
run time; none is committed. `image/tests/run-tests` applies a golden bundle in an OpenWrt
rootfs container.

### Settings-kept upgrades

For the pinned Mi Router 3G layout (bridge ports lan1 and lan2, physical WAN
port wan), the builder writes system compat_version 1.1. Custom port layouts
need a separate compatibility check. Older bundles can omit this field. Before
repairing it, verify the board name, board.json system compatibility version,
live DSA links and matching UCI network configuration without swconfig sections.
Back up settings and the previous image. Only for that verified layout and a
missing field, set `uci set system.@system[0].compat_version=1.1` and commit
system with no unrelated pending edits. Run `sysupgrade -T` on the intended
image and stop on rejection. Never force a migration across network layouts.
