# Plan: per-router bundle — builder, format, apply (issue #1, step 3)

Status: implemented (see "Implementation notes" at the end), 2026-12-19. Depends on the image (#2, released as `img-0.1.2`).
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

Design rule (simplification after review round 2): every delivery path ends in the SAME
boot sequence. There is no live service restart logic: `wrt-bundle-apply` stages the
bundle and reboots, exactly like `sysupgrade -f` and LuCI "Restore backup".

1. New early init `wrt-vpn-early` (START=15: after `boot`, before `network` 20 and
   `firewall` 19; enabled in the image). On every boot, in this order:
   a. Unfinished apply: if `/etc/wrt-vpn/apply.journal` exists, restore the backup it
      names (files and recorded absences), remove the journal, log it.
   b. Confirm timer: if `/etc/wrt-vpn/confirm.pending` exists (written by apply, see
      below), start a detached 10-minute timer; when it expires without
      `wrt-bundle-apply --confirm`, it restores the previous backup the same way and
      reboots once. The pending marker is removed by the restore, so this cannot loop.
   c. Image invariants (the code of uci-defaults part A, moved to
      `/usr/lib/wrt-vpn/invariants.sh` and shared): dropbear key-only, `wrt_vpn_wan_ssh`
      rule first. They run before `firewall` and `dropbear` start, so no reload is needed.
   d. Root password: `/etc/wrt-vpn/root-password-hash` → root field of `/etc/shadow`
      (in-place edit; bundles never contain `/etc/shadow`).
   e. Service links: enable the services in `/etc/wrt-vpn/enabled-services`, disable our
      services (the image's known init set) that are absent from it. Links are set before
      the rc loop reaches them... except that rc lists links at its start; therefore
      services enabled here for the first time are started by `wrt-vpn-services` (99)
      as today, and services disabled here are stopped by it if running.
2. `wrt-vpn-services` (99): for each listed service in rc order, start it if it has no
   running instance (no longer "skip when the link exists", since `wrt-vpn-early` now
   creates links; one-shot services such as `wrt-ts-exit`, listed in a table, are run with
   `start` every boot because their scripts are idempotent "ensure" actions); stop
   running services that were disabled; restart `dnsmasq` after
   starting `wrt-dns` (kept from today); then Tailscale enrollment and preferences.
3. Tailscale: when `/etc/tailscale/authkey` exists and the node is not logged in, a
   detached loop (every 30 s, up to 1 h) runs `tailscale up --auth-key=file:...
   <flags>` once Xray's listener for the control proxy is up; it deletes the key file
   only after `BackendState` is `Running`. On every boot the same loop (same readiness
   condition and retries) runs `tailscale set <flags>` to apply the bundle's preferences
   (`exit_node`, `hostname`, `accept_routes`) to an enrolled node, so `identity = keep`
   bundles also update preferences.
4. `reverse_ssh.init`: `option port` (relay sshd port) passed as `-p`; default 22.
5. Keep list: add `/etc/nftables.d/` (bundle-managed snippets) to
   `/etc/sysupgrade.conf`; the image ships no snippet there.
6. `wrt-bundle-apply` added to `overlay.list` (`/usr/sbin/wrt-bundle-apply`, 0755);
   `wrt-vpn-early` likewise. `build-image` keeps `wrt-vpn-early` and `wrt-vpn-services`
   out of `DISABLED_SERVICES`, and `check-image` expects exactly these two enabled links
   among the overlay inits.

## Bundle format

A gzip tar whose members are files named by their path relative to `/` (no leading slash) (exactly what OpenWrt's
`sysupgrade -f`, `sysupgrade --restore-backup` and LuCI "Restore backup" accept):

- the generated config files at their final paths (only files the builder renders; no
  directories outside the allowed list below);
- `/etc/wrt-vpn/enabled-services` (one service per line);
- `/etc/wrt-vpn/bundle-info` (key=value: `router`, `bundle_version` = builder format
  version, `created`, `image` = the image tag it was built for, `image_min` = minimum
  image tag, `content_sha256` of the other
  members, `identity` = `keep` | `fresh`);
- `/etc/wrt-vpn/root-password-hash` (optional, see image change 1d);
- `/etc/wrt-vpn/bundle-files` (the member list of this bundle, written by the builder,
  so it exists after every delivery path, including native restore).

Canonical member format (builder, `check` and apply use the same rules): regular files
only, names `etc/...` without a leading slash, no `..`, no duplicates, no links or
devices; ustar format, owner 0:0, mode 0600 or 0644, mtime = `bundle-info.created`;
gzip header mtime 0 and no file name. Validation of the whole member list (allowed
paths after normalisation, types, duplicates) finishes before anything is extracted.

Allowed member paths (the apply script refuses anything else): `/etc/config/*`,
`/etc/dropbear/authorized_keys`, `/etc/dropbear/dropbear_*_host_key` (identity carry-over
only), `/etc/ssh/utri-control/*`, `/etc/ssh/wrt-utri-socks/*`, `/etc/xray/*`,
`/etc/xray-ts/*`, `/etc/wrt-priority.json`, `/etc/wrt-priority/*`, `/etc/wrt-endpoint/*`,
`/etc/wrt-wg/key`, `/etc/wrt-capture.conf`, `/etc/wrt-dns.json`, `/etc/utri-socks.conf`,
`/etc/wrt-ts-exit.conf`, `/etc/wrt-linkmon.conf`, `/etc/mwan3.user`, `/etc/nftables.d/*.nft`,
`/etc/tailscale/*` (identity carry-over or the auth key file), `/etc/crontabs/root`,
`/etc/wrt-vpn/enabled-services`, `/etc/wrt-vpn/bundle-info`,
`/etc/wrt-vpn/root-password-hash`, `/etc/wrt-vpn/bundle-files`. Nothing else under `/etc/wrt-vpn/` (the image owns
`migrate.d`, `backup/`, the journal).

v1 is plain (not encrypted); it is handled like a secret file (mode 600, `vault/`, secure
transfer). Encryption and signing come with the LuCI page (#1 step 4).

## Router spec (`<router>.json`, private)

JSON (stdlib only; no YAML dependency). Top-level keys, each optional unless marked:

- `router` (required): id; `hostname`. (Time zone is a fleet-wide image rule, not a spec field.)
- `identity`: `fresh` (new Tailscale login with `tailscale.auth_key_file`; new host keys
  generated on the router) or `keep` (carry-over archive path collected from the router).
- `wan`: `proto` (`dhcp` | `pppoe`; static WAN is out of scope for v1), `macaddr` (the ISP-registered MAC; written
  to the WAN device), `metric`; pppoe credentials by file reference.
- `lan`: `ipaddr`, `netmask`, `dhcp` range, `static_leases` [{name, mac, ip}], `routes`.
- `modem` (optional): `proto` (`qmi` | `dhcp` for HiLink), `device`, `metric`, `apn_file`.
- `wifi`: per band (`2g`, `5g`): `ssid`, `key_file`, `encryption` (default `psk2`),
  `channel`, `country`; `disabled`.
- `root_password_file` (hash written to `/etc/shadow` root line only). Omitted means
  "leave the current root password unchanged"; there is no way to clear it by bundle.
  The builder refuses to omit it unless the spec sets `allow_empty_root_password: true`,
  because a clean flash has no root password.
- `authorized_keys_file` (REQUIRED: the operator's way in over WAN and the relay).
- `serial` (REQUIRED): `YYYY-MM-DD.N`; `bundle-info.created` = that date at 00:00 UTC
  plus N seconds, used as the tar member mtime.
- `relay` (REQUIRED): `host`, `port` (sshd, default 22), `remote_user`, `remote_port`,
  `route` (`wan`), key and known_hosts files. `reverse_ssh` is always in
  `enabled-services`; the builder rejects a `services` list without it (B6); `socks`: `remote_user`, key and known_hosts files, `local_port`.
- `hub`: `ipv4`, `tailnet_ipv4`, REALITY `public_key`, `short_id`, `sni`, Vision
  `uuid_file`, ts-nano `uuid_file`, XHTTP enabled.
- `tailscale`: `port` (e.g. 41651; never 41641; omitted: the image picks one), `auth_key_file`, `exit_node`, `force_derp` (bool),
  `advertise_*`.
- `paths`: order of tcp/udp/ctl paths for `wrt-priority.json` (else template default).
- `capture`: `src_exclude_v4` list, `health_mode`.
- `dns`: profile name (`standard`), overrides.
- `extra_nft`: list of named snippets from `tooling/bundle/templates/nft/` with parameters
  (e.g. `camera-wan-only` with the camera IP).
- `services`: the `enabled-services` list (default derived from the sections present).
  The builder checks dependencies from a table in the repo: `tailscale` needs `xray`
  and `xray-ts`; `xray-ts`, `wrt-capture`, `wrt-priority2`, `wrt-dns-vpn-endpoint` need
  `xray`; `wrt-ts-exit` needs `tailscale`; `reverse_ssh` is always required.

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

`wrt-bundle-apply [--force-router] <bundle.tgz>` | `--confirm` | `--rollback`

1. Validate the whole archive (canonical member rules, allowed paths) and read
   `bundle-info`; refuse if `router` differs from `/etc/wrt-vpn/bundle-info`'s router
   (unless `--force-router`: first bundle on a router in setup state), or if the image
   (`/usr/lib/wrt-vpn/build-info`) is older than `image_min`.
   Everything after validation runs detached (`setsid`, log in `/tmp/wrt-bundle-apply.<pid>.log`
   and syslog), so a dropped operator session cannot interrupt the transaction.
2. All of apply, `--confirm`, `--rollback` and the confirm timer take one lock
   (`/var/lock/wrt-bundle.lock`), so they never interleave. Back up the current versions of every member path, of every file listed in
   `/etc/wrt-vpn/bundle-files` (the previous bundle's member list), of `/etc/shadow` and
   of `/etc/tailscale/`, recording paths that do not exist, to
   `/etc/wrt-vpn/backup/<serial>-<unix time>.tgz` (one per attempt, keep 3), written to a
   temporary name, synced, then renamed. The restore routine applies a backup: it writes
   `restore.journal` (names the backup), writes its files, removes its recorded absences,
   clears `confirm.pending`, removes `restore.journal`; it is idempotent, and
   `wrt-vpn-early` resumes an interrupted restore from `restore.journal` before anything
   else.
3. Transaction order, each step followed by `sync`: write `apply.journal` (names the
   backup) → remove files of the previous bundle that the new one does not contain →
   when `identity = fresh`, remove `/etc/tailscale/tailscaled.state` and
   `/etc/dropbear/dropbear_*_host_key` (dropbear regenerates host keys at boot; the
   operator's known_hosts entry changes, as expected for a fresh identity) → extract (the new
   `bundle-files` is a member) → write `confirm.pending` → remove `apply.journal`. A
   reboot before the journal is removed restores the backup at boot (1a); after it, the
   confirm timer protects the new state (1b).
4. Reboot (after 5 s, so the operator sees the summary).
5. The router boots through the common sequence. The operator verifies management and
   runs `wrt-bundle-apply --confirm` (removes `confirm.pending` and stops the timer). No
   confirmation within 10 minutes → automatic restore of the previous bundle and one
   reboot (image change 1b). `--rollback` restores the last backup on demand (same
   routine, then reboot).

sysupgrade/LuCI paths: no backup, journal or confirm timer (the router had no bundle or
the operator is on site). Remote `sysupgrade -f` is run only by the ops tool
`wrt-upgrade`, which reads the router's current `bundle-info` (or, for a router not yet
on a bundle, its hostname) over SSH and refuses a bundle for another router unless
`--force-router`. LuCI restore has no target check by construction; it is used only on
routers in setup state (B5 scope), the file name carries the router id, and the
procedure tells the operator to compare it with the label on the router.

`image_min` on the native restore paths: the bundle is built for an image tag
(`bundle-info.image`), and its file name is `bundle-<router>-<image tag>-<serial>.tar.gz`;
`wrt-upgrade` flashes that image together with it, and the on-site procedure flashes the
release named in the file name before restoring.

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
  router, refuse bad paths, backup and absences recorded, files of the previous bundle
  removed, journal recovery after an interrupted extract, confirm timer expiry restores
  the previous bundle, `--rollback`, `wrt-vpn-early` link enable/disable.
- CI runs both. `public-scan` over testdata.
- Lab (on the image tag that contains these changes): build lab3's bundle from a spec
  equal to its current state and apply it with `wrt-bundle-apply --force-router` (lab3
  has no `bundle-info` yet: its state came from the management-only archive and the
  hand-made bundle; this is the first-apply case), reboot, confirm;
  verify relay through the relay itself (`ssh lab3-relay` 64 KiB), WAN-side SSH, and the
  service checks of the image plan; then one unconfirmed apply to test the automatic
  restore. Then lab1 commissioning with `wrt-upgrade` (clean, `-n -f`). The [LuCI restore check](../../image/README.md#luci-restore-check)
  also covers a repeat restore on a commissioned lab router over SSH. First
  commissioning through LuCI still calls for local access.

## Risks / open questions

- R1: whole-file UCI generation drops settings the spec does not model (e.g. a hand-added
  rule). Intended (bundle is authoritative); the drift check (later) shows them.
- R2: network restart over a remote session. Detached apply + management via the relay
  (independent of LAN) mitigate; LAN/WAN changes are rare.
- R3: plain bundles contain secrets; transport and storage rules as for `vault/`.
- Q1: keep lab1's relay key (no relay-side change) or a fresh key registered on the relay?
- Q2: where router specs live: `vault/` (git-ignored) or a private repo path with secret
  references only (specs themselves hold addresses, not keys)?

## Implementation notes (where the code differs from or refines the text above)

- `wrt-vpn-early` does no recovery itself: it calls `wrt-bundle-apply --boot` (journals,
  confirm timer), so the restore routine exists once. `invariants.sh` is the only extra file.
- `bundle-info` also carries `serial` (the backup name, validated on apply).
  `content_sha256` is the sha256 of the text of `<sha256>  <name>` lines of every member
  except `bundle-info`, sorted by name (C locale). `bundle-files` lists every member except
  itself (it includes `bundle-info`); apply refuses a bundle whose list is not exactly that.
- The backup is `/etc/wrt-vpn/backup/<serial>-<unix time>.tgz` plus `<same>.absent` (the
  recorded absences), both written before the rename that makes the backup visible. It also
  covers the dropbear host keys (an `identity = fresh` apply removes them). `confirm.pending`
  holds `backup=<path>`.
- Files of the previous bundle are removed unless they are identity files
  (`/etc/tailscale/*` except `authkey`, host keys): an `identity = keep` bundle without the
  carry-over archive must not delete the router's identity.
- Apply refuses while `confirm.pending`, `apply.journal` or `restore.journal` exists.
- Tailscale preferences are a `config prefs 'prefs'` section of `/etc/config/tailscale`
  (`hostname`, `exit_node`, `accept_routes`, `advertise_exit_node`, `advertise_routes`); the
  loop passes `--accept-dns=false` as well. `auth_key_file` is only valid with `identity = fresh`
  (and then required); the default identity is `keep`.
- The wireless config needs the radio hardware `path` per band (spec field); the LAN bridge
  ports default to `lan1 lan2`, the WAN device to `wan` (Mi Router 3G). No `wan6` (IPv6 is
  out of scope for v1).
- `camera-wan-only` matches `ip saddr` (the snippet takes an address, not a MAC) and
  `force-derp` uses the shared set name `hub_endpoint_v4` with the fw4 script include
  `wrt_endpoint_nft`, both generic. Only the v2 Xray probe inbounds are generated
  (`probe-in`, `probe-udp2-*`, `ctl-in`); the v1 `probe-tcp-*` ports are not.
- Test-only environment hooks of the on-router scripts: `WRT_BUNDLE_FOREGROUND`,
  `WRT_BUNDLE_CONFIRM_SECS`, `WRT_BUNDLE_REBOOT`, `WRT_BUNDLE_REBOOT_DELAY`,
  `WRT_TS_LOOP_INTERVAL`, `WRT_TS_LOOP_TRIES`.
- `wrt-upgrade` (ops tool) and the lab acceptance runs are not part of this change.
- SOCKS owner rule (verified against `tooling/templates/wrt-priority-v2/README.md` and the
  `utri-socks` README: v2 starts the `ssh -D` session itself and `utri-socks` stays disabled):
  with `wrt-priority2` in the services the controller owns SOCKS and the builder neither
  enables `utri-socks` nor renders `/etc/utri-socks.conf`; otherwise `relay.socks` implies
  `utri-socks`. Both together, or `relay.socks` with neither, fail the dependency check.
  The `dns` section requires `wrt-dns` for the same reason (dnsmasq `serversfile`).
- Placeholder check: only the template's own `@NAME@` tokens are looked up (single pass,
  before and independent of secret values); diagnostics name the template or member only.
  `check` scans mode-644 members only.
- Lock: one exclusive `flock` on fd 9 (`/var/lock/wrt-bundle.lock`); the confirm timer and
  `--boot` retry it (10 s, 30 times). The uploaded archive is copied to a private
  `/tmp/wrt-bundle.XXXXXX/bundle.tgz` (mode 600) first; only the copy is validated and extracted.
- The backup also records the enabled service links (`.links`); a restore re-applies them, so
  rolling back a first apply disables what the bundle enabled. Marker writes
  (`apply.journal`, `confirm.pending`, `restore.journal`) are checked: a failure aborts before
  any change (apply) or keeps the journal for boot recovery.
- Not covered: a real boot of the image (qemu); the container test replays the native restore
  path (plain extract, then `wrt-vpn-early` and `wrt-vpn-services` with stub inits).

### Round 2 simplification (supersedes the explicit-list rules above)

- The spec key `services` is removed. `enabled-services` is derived from the sections by one
  table (`wrtbundle/spec.py: SECTION_SERVICES`), so the list can never contradict the rendered
  config; the dependency table is only a self-check of the derivation. `capture` is now a
  section (it enables `wrt-capture`); `ts-exit`/`ts-nano` paths need `tailscale`.
- Tailscale enrolment is mandatory when `tailscale` is configured: `identity keep` needs the
  carry-over with `tailscaled.state` (so a re-apply carries the state again), `identity fresh`
  needs `auth_key_file`.
- `camera-wan-only` adds its IP to the capture exclusion list.
- Apply: status, log and staging are per request (`/tmp/wrt-bundle-apply.<pid>.*`); a lock
  refusal reports "busy, nothing changed" and only ever removes its own staging directory.
- The builder writes through an `O_EXCL` mode-600 temporary file and renames; no overwrite
  without `--force`.

