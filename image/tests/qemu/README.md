# qemu boot test

Boots the userland of the image under `qemu-system-mipsel -M malta` and checks what the
container tests ([../in-container.sh](../in-container.sh)) cannot: OpenWrt's real
boot order and service readiness. Issue #25, item 2.

```
image/tests/qemu/run-boot-test      # build the malta image, boot it, run all stages
image/tests/qemu/run-boot-test --build-only | --skip-build
```

Needs x86_64 Linux with what `build-image` needs, plus `qemu-system-mips`, `python3`
and `openssl`. CI: job `boot-test` of `.github/workflows/image.yml`.

## Why malta

The Mi Router 3G (`ramips/mt7621`) has no qemu machine. The candidates were:

| Target | Userland | Verdict |
| --- | --- | --- |
| `malta/le` | the same `mipsel_24kc` apk feed and musl as the Mi 3G; our softfloat `xray`, `tailscaled` and `wrt-priority2` run unchanged | chosen: same architecture, same ImageBuilder flow, the production overlay and package list install unchanged |
| `armsr/armv8`, `x86/64` | another architecture: the mipsle binaries cannot run, other package builds | rejected: the boot sequence would be tested, but not our binaries or the package set |
| `ramips` in qemu | no machine model for MT7621 | impossible |

`build-image --target malta` is the production recipe with a different ImageBuilder
archive and profile (pins `MALTA_*`): the same `overlay.list`, `image/files` and
`DISABLED_SERVICES` logic, the same `base.txt` minus `packages/malta-skip.txt`
(packages the malta target does not offer) and minus the simulated radio malta adds
by default (the test is about a router without radios). The ext4 rootfs and kernel
go to the output directory; the release path of `build-image` is untouched.

## Stages

`boot-test` drives the serial console and runs `guest.sh <phase>` in the guest.
Test fixtures (the golden bundle of `tooling/bundle/testdata` and a second bundle,
both built with the real builder from fake secrets, root password `boot-test-pw`) are
installed under `/root/qemu-test`.

1. `bare`: first boot of the bare image. No service has a startup link, no VPN,
   relay or Tailscale process runs, `wrt-vpn-early` (S15) and `wrt-vpn-services` (S99)
   are linked, dropbear is key-only (config and the daemon's arguments), the
   `wrt_vpn_wan_ssh` rule is in uci and loaded into nftables, the setup Wi-Fi logic
   skipped quietly without radios, the pinned binaries run on the guest kernel.
2. `tamper` + `repaired`: dropbear password logins and the WAN SSH rule are undone, a
   real reboot follows, and `wrt-vpn-early` must have repaired both before dropbear
   and the firewall started.
3. `restored`: `sysupgrade --restore-backup` of the golden bundle (what LuCI's
   "Restore backup" does, a plain extract), reboot. The links of `enabled-services`
   exist, `wrt-vpn-services` ensured every listed service in rc link order, procd
   registered the long-running ones, the root password hash is applied (the console
   login works with it), every file of `bundle-files` is present.
4. `staged`: `wrt-bundle-apply --force-router` of a second bundle; the router reboots
   itself. The new bundle is staged, `confirm.pending` is set, `wrt-vpn-early` armed
   the confirm timer, files of the previous bundle are gone, links follow the new list.
5. `rearm` + `rolledback`: no confirmation. The 10 minute timer is re-armed with
   `WRT_BUNDLE_CONFIRM_SECS=15` (the init script cannot pass environment variables);
   the timer restores the previous bundle and reboots by itself; the previous bundle,
   links and service starts are checked.

## What it proves and what it does not

Proves: boot order of our init scripts on the real rc loop and procd, uci-defaults
consumption, invariants applied before dropbear and firewall start, native restore
plus the common boot sequence, the real `reboot` paths of `wrt-bundle-apply` and the
confirm timer, our softfloat binaries executing on a real MIPS Linux kernel.

Does not prove: anything specific to MT7621 (kernel, drivers, flash layout and
sysupgrade, mt76 radios, switch ports, the 15 MB overlay), service health (there is no
hub: services are asserted started, not connected), the squashfs+overlay root of the
router (the test image is ext4), the on-site LuCI upload path. Lab routers remain the
final check.
