# Plan: per-router bundle — builder, format, apply (issue #1, step 3)

Status: draft for review, 2026-12-19. Depends on the image (#2, released as `img-0.1.2`).
Proven by hand on lab3: a bundle is files at their final paths plus
`/etc/wrt-vpn/enabled-services`; `wrt-vpn-services` starts what it lists.

## Goal

From one private router spec and private secret files, produce one archive that:
1. commissions a router from scratch on the image (remote: `sysupgrade -n -f`; on site:
   LuCI "Restore backup"; running router: `wrt-bundle-apply`), and
2. re-applies changed configuration to a running router,
so that every router of the fleet is configured by the same generic code.

## Split: public logic, private data

| Piece | Repo | Contains |
|---|---|---|
| `tooling/bundle/wrt-bundle` (builder) | this repo (public) | generic code, templates with placeholders, schema of the spec |
| `tooling/bundle/templates/` | this repo | config templates: UCI files, Xray client config, xray-ts, wrt-priority.json, wrt-capture.conf, wrt-dns.json, nft snippets — placeholders only |
| `/usr/sbin/wrt-bundle-apply` | this repo, shipped in the image | on-router apply script |
| router spec `<router>.json` | private ops repo (`vault/` or a private path) | all real values: addresses, ports, UUIDs, SSIDs, MAC |
| secret files | private ops repo `vault/` | keys, Wi-Fi key, Tailscale auth key, passwords (referenced by path from the spec) |

The builder never embeds real values in the public repo and never prints secret values.

## Image changes this plan requires (delivered with the bundle work, next image tag)

1. `wrt-vpn-services` becomes the per-boot owner of the image invariants: on EVERY boot,
   before starting services, it asserts dropbear key-only and the `wrt_vpn_wan_ssh`
   rule (same code as uci-defaults part A, moved into a shared helper
   `/usr/lib/wrt-vpn/invariants.sh`), so a bundle's whole-file `firewall`/`dropbear`
   can never remove them after a restore + reboot. uci-defaults keeps calling the
   helper on first boot.
2. `wrt-vpn-services` also DISABLES our services that are absent from
   `enabled-services` (known set: the image's own inits), so a restored bundle that drops
   a service takes effect on the LuCI/sysupgrade path too.
3. Root password: `/etc/wrt-vpn/root-password-hash` (bundle member) is applied by
   `wrt-vpn-services` to the root field of `/etc/shadow` with an in-place edit; bundles
   never contain `/etc/shadow`.
4. Tailscale enrollment: the image's `tailscale.init`, after starting tailscaled, runs
   `tailscale up --auth-key=file:/etc/tailscale/authkey <flags from /etc/config/tailscale>`
   once when the node is not logged in and the key file exists, then deletes the key
   file. Flags (`exit_node`, `accept_routes`, `hostname`) come from UCI written by the
   bundle.
5. `reverse_ssh.init`: `option port` (relay sshd port) passed as `-p`; default 22.
6. Interrupted-apply recovery: `wrt-vpn-services` on boot, if
   `/etc/wrt-vpn/apply.journal` exists, restores the backup it names and removes it
   (see Apply).
7. `wrt-bundle-apply` added to `overlay.list` (`/usr/sbin/wrt-bundle-apply`, 0755).

## Bundle format

A gzip tar whose members are absolute-path files relative to `/` (exactly what OpenWrt's
`sysupgrade -f`, `sysupgrade --restore-backup` and LuCI "Restore backup" accept):

- the generated config files at their final paths (only files the builder renders; no
  directories outside the allowed list below);
- `/etc/wrt-vpn/enabled-services` (one service per line);
- `/etc/wrt-vpn/bundle-info` (key=value: `router`, `bundle_version` = builder format
  version, `created`, `image_min` = minimum image tag, `content_sha256` of the other
  members, `identity` = `keep` | `fresh`);
- `/etc/wrt-vpn/root-password-hash` (optional, see image change 3).

Canonical member format (builder, `check` and apply use the same rules): regular files
only, names `etc/...` without a leading slash, no `..`, no duplicates, no links or
devices; ustar format, owner 0:0, mode 0600 or 0644, mtime = `bundle-info.created`;
gzip header mtime 0 and no file name. Validation of the whole member list (allowed
paths after normalisation, types, duplicates) finishes before anything is extracted.

Allowed member paths (the apply script refuses anything else): `/etc/config/*`,
`/etc/dropbear/authorized_keys`, `/etc/dropbear/dropbear_*_host_key` (identity carry-over
only), `/etc/ssh/utri-control/*`, `/etc/ssh/wrt-utri-socks/*`, `/etc/xray/*`,
`/etc/xray-ts/*`, `/etc/wrt-priority.json`, `/etc/wrt-priority/*`, `/etc/wrt-endpoint/*`,
`/etc/wrt-capture.conf`, `/etc/wrt-dns.json`, `/etc/utri-socks.conf`,
`/etc/wrt-ts-exit.conf`, `/etc/wrt-linkmon.conf`, `/etc/nftables.d/*.nft`,
`/etc/tailscale/*` (identity carry-over or the auth key file), `/etc/crontabs/root`,
`/etc/wrt-vpn/enabled-services`, `/etc/wrt-vpn/bundle-info`,
`/etc/wrt-vpn/root-password-hash`. Nothing else under `/etc/wrt-vpn/` (the image owns
`migrate.d`, `backup/`, the journal).

v1 is plain (not encrypted); it is handled like a secret file (mode 600, `vault/`, secure
transfer). Encryption and signing come with the LuCI page (#1 step 4).

## Router spec (`<router>.json`, private)

JSON (stdlib only; no YAML dependency). Top-level keys, each optional unless marked:

- `router` (required): id; `hostname`; `timezone` (default `MSK-3`/`Europe/Moscow`).
- `identity`: `fresh` (new Tailscale login with `tailscale.auth_key_file`; new host keys
  generated on the router) or `keep` (carry-over archive path collected from the router).
- `wan`: `proto` (`dhcp` | `pppoe` | `static`), `macaddr` (the ISP-registered MAC; written
  to the WAN device), `metric`; pppoe credentials by file reference.
- `lan`: `ipaddr`, `netmask`, `dhcp` range, `static_leases` [{name, mac, ip}], `routes`.
- `modem` (optional): `proto` (`qmi` | `dhcp` for HiLink), `device`, `metric`, `apn_file`.
- `wifi`: per band (`2g`, `5g`): `ssid`, `key_file`, `encryption` (default `psk2`),
  `channel`, `country`; `disabled`.
- `root_password_file` (hash written to `/etc/shadow` root line only).
- `authorized_keys_file`.
- `relay` (REQUIRED): `host`, `port` (sshd, default 22), `remote_user`, `remote_port`,
  `route` (`wan`), key and known_hosts files. `reverse_ssh` is always in
  `enabled-services`; the builder rejects a `services` list without it (B6); `socks`: `remote_user`, key and known_hosts files, `local_port`.
- `hub`: `ipv4`, `tailnet_ipv4`, REALITY `public_key`, `short_id`, `sni`, Vision
  `uuid_file`, ts-nano `uuid_file`, XHTTP enabled.
- `tailscale`: `port` (e.g. 41651), `auth_key_file`, `exit_node`, `force_derp` (bool),
  `advertise_*`.
- `paths`: order of tcp/udp/ctl paths for `wrt-priority.json` (else template default).
- `capture`: `src_exclude_v4` list, `health_mode`.
- `dns`: profile name (`standard`), overrides.
- `extra_nft`: list of named snippets from `tooling/bundle/templates/nft/` with parameters
  (e.g. `camera-wan-only` with the camera IP).
- `services`: the `enabled-services` list (default derived from the sections present).

The builder validates the spec against `tooling/bundle/spec.schema.json` (a small
hand-written validator, stdlib only) and fails on unknown keys. Every scalar has a
type and a regex (hostnames, IPv4, MAC, port, UUID, base64 keys, SSID charset); values
with quotes, newlines or shell metacharacters are rejected rather than escaped. JSON
outputs are written with the `json` module, UCI and shell-sourced files only from
validated values. `bundle-info.created` comes from the spec's `serial` (an ISO date +
counter the operator bumps), not the clock, so builds are deterministic (B7).

## Builder (`tooling/bundle/wrt-bundle`, Python 3 stdlib)

`wrt-bundle build --spec <router>.json --secrets-dir <dir> [--carry-over <tgz>] --out <bundle.tgz>`

1. Load and validate the spec; resolve every `*_file` under `--secrets-dir` only (no
   absolute paths, no `..`), require mode 600 on secret files. Errors name the field
   path and the problem, never the value; the builder never prints rendered files.
2. Render templates with simple `@NAME@` substitution from the spec; a template with an
   unresolved placeholder fails the build.
3. Generate UCI files whole (`network`, `wireless`, `dhcp`, `system`, `dropbear`,
   `firewall` extras, `reverse_ssh`, `tailscale`) from templates — not patches — so a
   bundle is complete and the router state after apply does not depend on prior state.
   `firewall` is the OpenWrt default plus our zones/rules; the image's first-boot rule
   (`wrt_vpn_wan_ssh`) is added by the image, not the bundle.
4. Copy carry-over identity files (host keys, Tailscale state) when `identity = keep`.
5. Write `enabled-services`, `bundle-info`; set member modes (600 for secrets, 644 else);
   write the archive deterministically (sorted members, fixed mtime) and print only the
   member list and the content sha256.
6. `wrt-bundle check <bundle.tgz>`: lists members, verifies paths against the allowed
   list and `bundle-info`, flags placeholders left, never prints file contents.

`wrt-bundle collect-identity <router> --out <tgz>` (runs over SSH): copies host keys and
`/etc/tailscale/` off a running router for `identity = keep`.

## Apply (`/usr/sbin/wrt-bundle-apply`, ash, in the image)

`wrt-bundle-apply [--force-router] <bundle.tgz>`

1. Validate the whole archive (canonical member rules, allowed paths) and read
   `bundle-info`; refuse if `router` differs from the router's current
   `/etc/wrt-vpn/bundle-info` router (unless `--force-router`, used for the first bundle
   on a router in setup state), or if the image is older than `image_min`.
2. Re-exec itself detached (`setsid`, output to `/tmp/wrt-bundle-apply.log`) so a dropped
   operator session cannot interrupt it.
3. Back up the current versions of all member paths (and the list of paths that did not
   exist) to `/etc/wrt-vpn/backup/<serial>.tgz` (keep 3); write
   `/etc/wrt-vpn/apply.journal` naming that backup; `sync`.
4. Extract to `/tmp/bundle-stage/`, then move each file into place (same-filesystem
   rename where possible); run the image's migrations; `sync`; remove the journal. If
   the router reboots in between, `wrt-vpn-services` restores the backup at boot (image
   change 6), so the router comes up on the previous complete bundle.
5. Services: removed from `enabled-services` → `disable` + `stop`; new ones → enable +
   start in rc order; services whose files changed (map member path → service) →
   restart; `firewall` if firewall/nft changed; `network` if network/wireless changed;
   `dnsmasq` after `wrt-dns`. `reverse_ssh` is handled LAST, and only if one of its files
   changed (B6).
6. Health: after 30 s check each enabled service has a running instance (`ubus call
   service list`) and that the relay ssh process is alive; print a per-service result,
   exit non-zero on any failure. The previous bundle stays available for
   `wrt-bundle-apply --rollback` (applies the last backup the same way).

LuCI path: "Restore backup" does not run `wrt-bundle-apply`; it restores and reboots,
and `wrt-vpn-services` (with image changes 1–4) asserts the invariants, applies the root
password, enables/disables services per the list and starts them. So the bundle must be
correct as files alone (B3); `wrt-bundle-apply` only adds checks, backups and live
restarts.

Target check on the restore paths: remote `sysupgrade -f` is run only by the ops tool
`wrt-upgrade`, which reads the router's current `bundle-info` (or hostname for a router
not yet on a bundle) and refuses a bundle for another router unless `--force-router`.
LuCI restore is used only on routers in setup state (no identity to lose); the
procedure says so, and the bundle file name carries the router id.

## lab1 first bundle (the acceptance target)

Spec written by hand in the private repo from inventory; values the owner keeps from the
old lab1: WAN MAC, Wi-Fi SSID and key. Everything else fresh or from inventory: LAN
172.22.x.1/24 with the existing static leases of the downstream lab2 and others (they are
contracts of other routers), relay port from inventory, tailscaled port 41651 with
`force_derp` snippet on 41651, new Vision UUID, `identity = fresh`.

## Verification

- Unit tests (`python3 -m unittest`, stdlib): spec validation, rendering, placeholder
  check, path whitelist, deterministic archive, secret files never in stdout/stderr.
- Golden test: a fake spec + fake secrets (documentation values) → expected member list
  and rendered files committed under `tooling/bundle/testdata/`.
- Apply tests in the pinned OpenWrt rootfs container (as image/tests): refuse wrong
  router, refuse bad paths, backup written, enabled-services diff, restart mapping (with
  stub init scripts).
- CI runs both. `public-scan` over testdata.
- Lab: build lab3's bundle from a spec equal to its current state and apply it to lab3
  (`wrt-bundle-apply`): no functional change, services restarted only where files changed.
  Then lab1 commissioning.

## Risks / open questions

- R1: whole-file UCI generation drops settings the spec does not model (e.g. a hand-added
  rule). Intended (bundle is authoritative); the drift check (later) shows them.
- R2: network restart over a remote session. Detached apply + management via the relay
  (independent of LAN) mitigate; LAN/WAN changes are rare.
- R3: plain bundles contain secrets; transport and storage rules as for `vault/`.
- Q1: keep lab1's relay key (no relay-side change) or a fresh key registered on the relay?
- Q2: where router specs live: `vault/` (git-ignored) or a private repo path with secret
  references only (specs themselves hold addresses, not keys)?
