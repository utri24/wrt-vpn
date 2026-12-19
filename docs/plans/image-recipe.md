# Plan: image recipe and CI build for Mi Router 3G (issue #2)

Status: draft for review, 2026-12-19. Parent: #1 (custom images + bundle bootstrap).

## Goal

One generic OpenWrt 25.12.6 image for the Xiaomi Mi Router 3G (`ramips/mt7621`,
profile `xiaomi_mi-router-3g`), built by ImageBuilder in GitHub Actions from this
repository and published as a public GitHub Release. Every router of the fleet is
flashed with the same image; everything router-specific (keys, passwords, UUIDs,
endpoints, WAN MAC, final Wi-Fi name and password) comes later from a per-router
bundle (#1 step 3, not part of this plan).

## Non-goals

- The bundle format, its signing and the first-boot apply script (#1 step 3). This
  plan only reserves the paths the bundle will write and keeps them across sysupgrade.
- Other device targets (RAX3000M later).
- Enabling any VPN service on first boot without a bundle.

## Decisions already made by the owner

1. Public repo, public releases, no download token.
2. Mi Router 3G only, OpenWrt 25.12.6.
3. Official binaries, pinned by version and sha256 in the recipe, never committed:
   - Xray 26.11.9, `Xray-linux-mips32le.zip`, entry `xray_softfloat` installed as
     `/usr/bin/xray` (the hard-float `xray` entry crashes on MT7621);
     binary sha256 `5058314c99ec5fc4896b5c7bc55e1b3f7752e754c9df95f8244dab3a4dd8e052`.
   - Tailscale: the newest official static build, today 1.106.6
     (`https://pkgs.tailscale.com/stable/tailscale_1.106.6_mipsle.tgz`), `tailscale`
     and `tailscaled` installed in `/usr/sbin`. Not the OpenWrt feed package.
   - `wrt-priority2`: built in the same workflow run from the same commit
     (`make build`, linux/mipsle softfloat), installed as `/usr/bin/wrt-priority2`.
4. No passwords or keys in the image, with one deliberate exception: a fixed SETUP
   Wi-Fi on both radios (2.4 GHz and 5 GHz enabled), SSID and WPA2 key fixed in the
   image; the bundle replaces both.
5. SSH open from WAN (unlike stock OpenWrt), key-only from first boot.
6. Packages include `joe`, `less`, zram, mwan3 (installed, disabled) and drivers for
   every common modem type (QMI, MBIM, cdc_ether/RNDIS/NCM, serial/option, ACM).
   Known modems: Quectel EP06-E (QMI) on lab2, Huawei E3372 HiLink (cdc_ether) on lab3.

## Layout

```
image/
  build-image            # bash; same entry point locally (x86_64 Linux) and in CI
  pins.env               # versions, URLs, sha256 of every downloaded input
  packages/base.txt      # one package per line, comments allowed
  packages/removed.txt   # packages deliberately left out, each with a reason
  files/                 # static overlay copied into the image (FILES=)
    etc/uci-defaults/90-wrt-vpn-defaults
    etc/sysupgrade.conf
    etc/wrt-vpn/README    # what the bundle will write here
  check-image            # post-build checks (see Verification)
.github/workflows/image.yml
```

`build-image` stages a temporary overlay: `image/files/` plus the downloaded binaries,
the controller built from the checkout, and the on-router scripts copied from
`tooling/templates/` (single source of truth, no copies committed under `image/`).

## Inputs and pinning (`pins.env`)

| Input | Pin |
|---|---|
| ImageBuilder `openwrt-imagebuilder-25.12.6-ramips-mt7621.Linux-x86_64.tar.zst` | sha256 `4c8b3874b686077372839bc246d5f40e822a0082747dfbb181940e158089c2d5` (from the release `sha256sums`) |
| Xray zip | zip sha256 from the GitHub release digest, plus the extracted `xray_softfloat` sha256 above |
| Tailscale tgz | sha256 from `pkgs.tailscale.com` (`.sha256` next to the tarball), pinned in the file |
| Go toolchain | the version in `go.mod`, via `actions/setup-go` |

Any mismatch aborts the build. Packages from the OpenWrt feeds are verified by apk's
own signature check inside ImageBuilder. Bumping Tailscale or Xray is a one-line PR
to `pins.env`.

## Package set (`packages/base.txt`)

Start from lab2's 25.12.2 `/etc/apk/world` (issue #2 comment) and:

- remove: version pins, `xray-core`, `tailscale` (official binary instead),
  `owut`, `attendedsysupgrade-common`, `luci-app-attendedsysupgrade`, `autossh`,
  `collectd-*`, `luci-app-statistics` (RAM; not used by the fleet), `https-dns-proxy`
  is KEPT (fleet DNS);
- add: `joe less zram-swap kmod-zram kmod-tun ip-full curl ca-bundle ca-certificates
  openssh-client jq bind-dig coreutils-timeout tcpdump iperf3 kmod-veth kmod-inet-diag
  kmod-nft-tproxy kmod-nft-socket mwan3 luci-app-mwan3`;
- modems: `kmod-usb-net-qmi-wwan uqmi luci-proto-qmi kmod-usb-wdm kmod-usb-net-cdc-mbim
  umbim kmod-usb-net-cdc-ether kmod-usb-net-rndis kmod-usb-net-cdc-ncm
  kmod-usb-serial-option kmod-usb-acm wwan`.

`removed.txt` lists every package of the lab2 list that is not in the image, with a
reason; `check-image` fails if a lab2 package is in neither file.

## First-boot defaults (`uci-defaults/90-wrt-vpn-defaults`)

Runs once on first boot (and after a sysupgrade without kept config):

- system: timezone `MSK-3` / `Europe/Moscow`, hostname `wrt-setup`.
- Wi-Fi: both radios enabled (`disabled=0`), one AP each on `lan`, SSID
  `@SETUP_WIFI_SSID@`, `encryption psk2`, key `@SETUP_WIFI_KEY@`, country `RU`.
  The two values are substituted at build time from repository variables/secrets
  `SETUP_WIFI_SSID` and `SETUP_WIFI_KEY` (the key is therefore readable by anyone
  who unpacks the public image; accepted: it is a setup network, replaced by the
  bundle). If they are unset the build fails.
- dropbear: `PasswordAuth off`, `RootPasswordAuth off` on all interfaces.
- firewall: rule `Allow-SSH-WAN`, `src wan`, `proto tcp`, `dest_port 22`, `target ACCEPT`.
- LAN stays at the OpenWrt default `192.168.1.1/24` (the bundle may change it).
- zram: enabled.
- Our services (`xray`, `xray-ts`, `wrt-priority2`, `wrt-capture`, `wrt-ts-exit`,
  `reverse_ssh`, `utri-socks`, `wrt-dns-vpn-endpoint`, `tailscale`, mwan3): installed,
  NOT enabled. The bundle enables them.
- writes `/etc/wrt-vpn/release` (image version, git commit, OpenWrt, Xray, Tailscale,
  controller version and sha256) — also baked at build time into `/etc/wrt-vpn/build-info`.

## Keep list (`/etc/sysupgrade.conf`)

`/etc/wrt-vpn/` (bundle-written config and state), `/etc/xray/`, `/etc/xray-ts/`,
`/etc/wrt-priority.json`, `/etc/wrt-priority/`, `/etc/wrt-capture.conf`,
`/etc/wrt-endpoint/`, `/etc/ssh/` (router keys for relay and SOCKS),
`/etc/tailscale/` (node state), `/etc/dropbear/` (host keys, authorized_keys),
`/root/.ssh/`. OpenWrt keeps `/etc/config` by default.

## CI (`.github/workflows/image.yml`)

- Triggers: `workflow_dispatch`, tags `img-*`, and pull requests touching `image/**`
  or the templates it copies (build + checks, no release).
- Runner `ubuntu-24.04` (x86_64). Steps: checkout, setup-go, `make build`,
  `image/build-image`, `image/check-image`, upload artifacts.
- On an `img-*` tag: `gh release create` in this repository with
  `*-squashfs-sysupgrade.bin`, `*-kernel1.bin`, `*-rootfs0.bin` (first install from
  stock), `sha256sums`, `manifest.txt` (installed packages with versions),
  `build-info.json`. Permissions: `contents: write` only for that job.
- Image name carries the version: `EXTRA_IMAGE_NAME=wrt-vpn-<tag or short sha>`.

## Verification

`check-image` (runs in CI, fails the build):

1. Kernel ≤ 4,194,304 B and the sysupgrade image fits the profile limit.
2. Unsquash the rootfs and check: `/usr/bin/xray`, `/usr/sbin/tailscaled`,
   `/usr/bin/wrt-priority2` present with the expected sha256; every package in
   `base.txt` in the manifest; no lab2 package missing from both lists.
3. Secrets scan of the unpacked rootfs: no private keys, no UUIDs, no `tskey-`, no
   denylisted infrastructure identifiers; the only password-like value allowed is the
   setup Wi-Fi key in the uci-defaults script.
4. `xray version`, `tailscaled --version`, `wrt-priority2 version` under
   `qemu-mipsel-static` (the softfloat binaries must start; catches the hard-float trap).

Acceptance on lab3 (free lab router, Huawei E3372 attached), after the release:

1. Download from the public release on the router, sha256 matches, `sysupgrade -T` passes.
2. Flash with `sysupgrade -n`; first boot: both radios up with the setup SSID;
   LuCI reachable on LAN; SSH from WAN refuses password login and has no keys yet;
   `xray`, `tailscaled`, `wrt-priority2` print versions; modem enumerates (eth1 / cdc_ether).
3. Free overlay and RAM recorded.

Management of lab3 during the test: it is reachable only through the LAN of its parent
router (a LAN client of prod-a) until a bundle exists, so the test is done with on-site
help or via the parent's LAN; lab3 has no production users.

## Risks and open questions

- R1: official Tailscale `mipsle` build float ABI. Must run on MT7621 (softfloat). The
  qemu check and a run on lab3 from `/tmp` before the first release settle it.
- R2: RAM: official `tailscaled` RSS on 256 MB boards (see #10). Unchanged risk from today.
- R3: a sysupgrade from a bundle-configured router must keep the bundle state: the
  keep list above; to be validated when the bundle exists.
- R4: the setup Wi-Fi key is public by construction. Exposure window: from first boot
  until the bundle is applied; LuCI has no root password in that window. Mitigation:
  commission routers promptly; the bundle sets the root password.
- Q1: keep 192.168.1.1 as default LAN, or a less collision-prone default (ISP CPEs and
  HiLink modems use 192.168.1.x / 192.168.8.x)?
