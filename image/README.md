# image: generic OpenWrt image for the Xiaomi Mi Router 3G

Recipe and checks for one image (OpenWrt 25.12.7, `ramips/mt7621`, profile
`xiaomi_mi-router-3g`) that every router of the fleet is flashed with. Everything
router-specific comes later from a per-router bundle. Design and contracts:
[docs/plans/image-recipe.md](../docs/plans/image-recipe.md) and
[image-recipe-invariants.md](../docs/plans/image-recipe-invariants.md).

| Path | What it is |
| --- | --- |
| `build-image` | Downloads and verifies the pinned inputs, builds the controller in the pinned Go container, stages the overlay from `overlay.list`, runs ImageBuilder. x86_64 Linux. |
| `check-image` | Post-build checks: sizes, overlay contract, package set, no startup links, secrets and denylist scan, qemu smoke test. |
| `pins.env` | Versions, URLs and sha256 of every downloaded input; the Go image digest. |
| `overlay.list` | The only files installed into the image: mode, destination, source. |
| `packages/` | `base.txt` (installed), `removed.txt` (left out, with reasons), `baseline-lab2.txt` (reference), `expected-manifest.txt` (name=version of every package). |
| `files/` | Image-owned overlay files (first-boot defaults, service owner, keep list). |
| `setup-wifi.env` | The fixed setup Wi-Fi SSID and key (public by design; the bundle replaces both). |

Local build (x86_64 Linux with docker): `image/build-image && image/check-image`.
Output is in `image/out/`. `build-image --update-manifest` rewrites
`packages/expected-manifest.txt` (reviewed PR only). In CI the workflow
`.github/workflows/image.yml` does the same and, on an `img-*` tag, publishes the
release (repository secret `PUBLIC_DENYLIST` is required for tag builds).

ImageBuilder enables every init script it finds in the rootfs that is not in
`DISABLED_SERVICES`, so `build-image` disables every init script named in
`overlay.list` except `wrt-vpn-early` and `wrt-vpn-services` (plus `mwan3`,
`https-dns-proxy` and `babeld`); `check-image` expects exactly those two start links.
The QMI LTE helpers (`qmi-bearer-reset`, `qmi-lte-watchdog`, the `01-rename-wwan` hotplug,
`qmi-lte-recover`, `wrt-ts-reconnect`; [template](../tooling/templates/lte-qmi/README.md))
are installed the same way and enabled only by a bundle with a QMI modem or an `mwan3`
section; the rename hotplug and both inits do nothing without `/etc/config/wrt_lte`.

## Bundle mechanism (image part, [bundle plan](../docs/plans/bundle.md))

Every delivery path of a per-router bundle (`sysupgrade -n -f`, LuCI "Restore backup",
`wrt-bundle-apply`) ends in the same boot sequence:

| Piece | Role |
| --- | --- |
| `/etc/init.d/wrt-vpn-early` (START=15) | recovers an interrupted apply or restore from the journals, arms the confirm timer, runs the image invariants, writes the root password hash, enables the services of `/etc/wrt-vpn/enabled-services`, starts newly enabled QMI reset and mwan3 before network, and disables the other image services |
| `/usr/lib/wrt-vpn/invariants.sh` | dropbear key-only, time zone, `wrt_vpn_wan_ssh` rule, a Tailscale port other than the shared default 41641 (picked once in 20000-29999 and stored in uci; a configured port is kept; the port in use is remembered in `/etc/wrt-vpn/tailscale-port`, and a `force-derp` snippet still naming 41641 is changed to it); shared by `wrt-vpn-early` and `90-wrt-vpn-defaults` |
| `/etc/init.d/wrt-vpn-services` (START=99) | starts listed services that are not running (one-shot `wrt-ts-exit` every boot), stops disabled ones, restarts dnsmasq after `wrt-dns`, Tailscale enrolment and `tailscale set` loop |
| `/usr/sbin/wrt-bundle-apply` | validates, backs up, stages and confirms/rolls back a bundle (below) |

`wrt-bundle-apply [--force-router] <bundle.tar.gz>` validates the whole archive first
(canonical members, allowed paths, router, `image_min`, content hash), then runs detached:
backup (`/etc/wrt-vpn/backup/<serial>-<time>.tgz` plus `.absent`, newest 3 kept),
`apply.journal`, removal of the previous bundle's files (identity files stay), identity
removals for `identity=fresh`, extract, `confirm.pending`, reboot. After the reboot the
operator runs `wrt-bundle-apply --confirm`; after 10 minutes without it the previous backup
is restored and the router reboots once. `wrt-bundle-apply --rollback` restores on demand.
Test-only environment hooks: `WRT_BUNDLE_FOREGROUND`, `WRT_BUNDLE_CONFIRM_SECS`,
`WRT_BUNDLE_REBOOT`, `WRT_BUNDLE_REBOOT_DELAY`, `WRT_TS_LOOP_INTERVAL`, `WRT_TS_LOOP_TRIES`.

Tests: `image/tests/run-tests` (needs docker; run by CI before the build) runs the
first-boot defaults script, `wrt-vpn-early`, `wrt-vpn-services` and `wrt-bundle-apply`
(validation, apply, journals, confirm timer, rollback; archives from
`image/tests/make-fixtures` and the golden bundle of `tooling/bundle`) in an OpenWrt
25.12.7 rootfs container, and checks the version rule of `build-image`. The version is never
found from HEAD's tags: the workflow passes the `img-*` tag as `IMAGE_VERSION`.

Boot test: `image/tests/qemu/run-boot-test` (CI job `boot-test`) builds a malta/le image from
the same overlay and package list (`build-image --target malta`), boots it under
`qemu-system-mipsel` and checks the first-boot defaults, `wrt-vpn-early`,
`wrt-vpn-services`, a native bundle restore and the confirm timer on the real rc loop.
Approach, stages and limits: [tests/qemu/README.md](tests/qemu/README.md).

### LuCI restore check

For first commissioning, keep an operator on site. For a repeat restore on a
commissioned lab router, the real LuCI upload and reboot flow can also be
tested over an SSH tunnel to loopback HTTP. Keep LuCI private. Native restore
has no target check or automatic rollback. Only use the remote procedure
when the operator accepts the risk of losing access and can recover the device.
Verify the target, back up live settings, carry over the current identity and
compare the rendered network, firewall and SSH settings with the live ones.
Check that early boot restores the WAN SSH rule before relying on it.

1. Connect locally or through the tunnel to LuCI, make a backup of the current lab configuration,
   and prepare a validated lab bundle for that router. Keep both files private.
2. In LuCI, upload the bundle with **System → Backup / Flash Firmware → Restore
   backup**. Confirm that LuCI accepts it and the router reboots. Reconnect using
   the management details in the bundle.
3. Check that the restored router identity and configuration match the bundle,
   the listed services are enabled and running, and unlisted image services are
   disabled. Check the system log for restore and service startup errors.
4. Verify both configured management paths independently, then perform the
   fleet's full homepage, direct-WAN control and egress acceptance checks. Record
   the outcome and restore the lab's previous configuration when finished.

**Lab result, 2026-12-20 (#25).** On a commissioned Mi Router 3G running
`g5ba2b770`, the browser accepted an identity-preserving bundle built with
`97df4e9` from the existing `img-0.2.2` spec. The uploaded archive hash was
verified before confirmation. After reboot, WAN SSH returned with the same
host keys, bundle metadata matched, the relay and tailnet returned, both
uplinks were tracked and the exit default was present. A full homepage loaded
through the proxy and the direct control failed during TLS. This tested the
LuCI flow remotely on existing settings. Factory-state commissioning and
physical recovery were outside this run.

Migration for existing routers (the bundle writes both): `/etc/utri-socks.conf`
must set `UTRI_HOST` (the init has no default and refuses to start without it), and
every `reverse_ssh` relay section needs `option route 'wan'` or `'tailscale'`.
