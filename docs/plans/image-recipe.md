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
  pins.env               # versions, URLs, sha256 of every downloaded input; exact Go version
  setup-wifi.env         # SETUP_WIFI_SSID / SETUP_WIFI_KEY, committed (public by design)
  overlay.list           # explicit install list: source -> destination -> mode
  packages/base.txt      # one package per line, comments allowed
  packages/removed.txt   # packages deliberately left out, each with a reason
  packages/baseline-lab2.txt   # lab2's 25.12.2 package names (scrubbed), the reference list
  packages/expected-manifest.txt  # name=version of every installed package; drift fails the build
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
Only what `overlay.list` names is copied: per-router examples
(`tooling/templates/*/routers/*`, `*.example`) never enter the image.

`overlay.list` (initial content):

| Source | Destination | Mode |
|---|---|---|
| downloaded `xray_softfloat` | `/usr/bin/xray` | 0755 |
| downloaded `tailscale`, `tailscaled` | `/usr/sbin/` | 0755 |
| `dist/wrt-priority-linux-mipsle` | `/usr/bin/wrt-priority2` | 0755 |
| `tooling/templates/xray/xray.init` (new: imported, scrubbed, from the fleet's current Xray init) | `/etc/init.d/xray` | 0755 |
| `tooling/templates/tailscale-control-proxy/{tailscale.init,xray-ts.init,xray-ts.json}` | `/etc/init.d/tailscale`, `/etc/init.d/xray-ts`, `/etc/xray-ts/config.json` | 0755/0755/0644 |
| `image/files/etc/config/tailscale` (port 41641, `fw_mode` auto; the official binary ships no UCI file) | `/etc/config/tailscale` | 0644 |
| `tooling/templates/wrt-priority-v2/wrt-priority2.init` | `/etc/init.d/wrt-priority2` | 0755 |
| `tooling/templates/tproxy-capture/{wrt-capture.init,wrt-capture,wrt-capture-chains.nft,wrt-capture-sets.nft,load-ru-prefixes}` | `/etc/init.d/wrt-capture`, `/usr/local/sbin/…`, `/etc/…` | 0755/0644 |
| `tooling/templates/ts-exit/{wrt-ts-exit.init,hotplug-iface-wrt-ts-exit}` | `/etc/init.d/wrt-ts-exit`, `/etc/hotplug.d/iface/95-wrt-ts-exit` | 0755 |
| `tooling/templates/reverse_ssh/{reverse_ssh.init,reverse-ssh-backoff}` | `/etc/init.d/reverse_ssh`, `/usr/local/sbin/reverse-ssh-backoff` | 0755 |
| `tooling/templates/utri-socks/utri-socks.init` | `/etc/init.d/utri-socks` | 0755 |
| `tooling/templates/dns-vpn-endpoint/{service.init,refresh,push,nft-sync}` | `/etc/init.d/wrt-dns-vpn-endpoint`, `/usr/local/sbin/…` | 0755 |
| `tooling/templates/wrt-dns/*` (installed, disabled) | as its README says | |
| RU prefix lists (baseline copy) | `/etc/ru-prefixes.txt` | 0644 |

The implementer verifies each destination against the template README and the
running fleet; the table is the contract `check-image` tests.

## Inputs and pinning (`pins.env`)

| Input | Pin |
|---|---|
| ImageBuilder `openwrt-imagebuilder-25.12.6-ramips-mt7621.Linux-x86_64.tar.zst` | sha256 `4c8b3874b686077372839bc246d5f40e822a0082747dfbb181940e158089c2d5` (from the release `sha256sums`) |
| Xray zip | zip sha256 from the GitHub release digest, plus the extracted `xray_softfloat` sha256 above |
| Tailscale tgz | sha256 from `pkgs.tailscale.com` (`.sha256` next to the tarball), pinned in the file |
| Go toolchain | exact patch version in `pins.env` (`GO_VERSION`), installed by `actions/setup-go`, checked with `go version` before building. The toolchain does not enter the image; the controller binary's sha256 is recorded in the release. |

Any mismatch aborts the build. Packages from the OpenWrt feeds are verified by apk's
own signature check inside ImageBuilder, and the resolved set is compared with
`packages/expected-manifest.txt` (name=version for every installed package): any
added, missing or changed package fails the build, so a respun feed cannot change a
release silently. Updating the expected manifest is a reviewed PR. Bumping Tailscale
or Xray is a one-line PR to `pins.env`.

The controller is built with an explicit version, `make build VERSION=<image version>`
(the tag, or `g<short sha>` for untagged builds), never `git describe --dirty`.

## Package set (`packages/base.txt`)

Start from lab2's 25.12.2 `/etc/apk/world` (issue #2 comment, committed as
`packages/baseline-lab2.txt`) and:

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

OpenWrt runs `uci-defaults` scripts on the first boot of every new image, also after
a sysupgrade that restored configuration. The script therefore has two parts:

Always (idempotent, also on an upgraded router — these are image invariants):
- dropbear: `PasswordAuth off`, `RootPasswordAuth off` on all interfaces.
- firewall: rule `Allow-SSH-WAN` (`src wan`, `proto tcp`, `dest_port 22`, `ACCEPT`),
  added only if no rule with that name exists.

Setup defaults, only on an unconfigured router: when `/etc/wrt-vpn/bundle.applied`
is absent (the bundle writes it; it is in the keep list) AND the wireless config is
still OpenWrt's generated default (every `wifi-iface` has `ssid OpenWrt`). A restored
configuration — from a bundle or from any earlier setup — is never overwritten.
- system: timezone `MSK-3` / `Europe/Moscow`, hostname `wrt-setup`.
- Wi-Fi: both radios enabled (`disabled=0`), one AP each on `lan`, SSID and key from
  `image/setup-wifi.env` (committed: the key is public by construction, as the
  image is public; it is a setup network that the bundle replaces). `encryption psk2`,
  country `RU`. The values need no repository secret, so fork and pull-request builds
  produce the same image.
- LAN stays at the OpenWrt default `192.168.1.1/24` (the bundle may change it).
- zram: enabled.
- Our services (`xray`, `xray-ts`, `wrt-priority2`, `wrt-capture`, `wrt-ts-exit`,
  `reverse_ssh`, `utri-socks`, `wrt-dns-vpn-endpoint`, `tailscale`, mwan3): installed,
  NOT enabled. The bundle enables them.
- writes `/etc/wrt-vpn/release` (image version, git commit, OpenWrt, Xray, Tailscale,
  controller version and sha256) — also baked at build time into `/etc/wrt-vpn/build-info`.

## Keep list (`/etc/sysupgrade.conf`)

`/etc/wrt-vpn/` (bundle-written config and state, incl. `bundle.applied`), `/etc/xray/`, `/etc/xray-ts/`,
`/etc/wrt-priority.json`, `/etc/wrt-priority/`, `/etc/wrt-capture.conf`,
`/etc/wrt-endpoint/`, `/etc/utri-socks.conf`, `/etc/wrt-ts-exit.conf`,
`/etc/ssh/` (router keys for relay and SOCKS),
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
2. Unsquash the rootfs and check: every `overlay.list` destination present with its
   mode, binaries with the expected sha256; the installed set equals
   `expected-manifest.txt`; every `base.txt` package installed; every
   `baseline-lab2.txt` package in `base.txt` or `removed.txt`.
3. No startup links for our services: `/etc/rc.d/` holds no `S*`/`K*` link to `xray`,
   `xray-ts`, `tailscale`, `wrt-priority2`, `wrt-capture`, `wrt-ts-exit`, `reverse_ssh`,
   `utri-socks`, `wrt-dns-vpn-endpoint`, `wrt-dns`, `mwan3`. (OpenWrt creates links at
   first boot for packages via `default_postinst`; our files are not packages, and mwan3
   is disabled by the uci-defaults script — the lab boot checks this too.)
4. Secrets scan of the unpacked rootfs: no private keys, no UUIDs, no Tailscale auth keys; the
   only password-like value allowed is the setup Wi-Fi key. Infrastructure denylist:
   the denylist patterns come from the repository secret `PUBLIC_DENYLIST`; tag
   (release) builds fail if it is missing; pull-request builds from forks, which get
   no secrets, run the generic checks only and say so in the log.
5. Start all four binaries (`xray version`, `tailscale version`,
   `tailscaled --version`, `wrt-priority2 version`) under `qemu-mipsel-static -cpu 24Kc`,
   a MIPS32 CPU without an FPU, so a hard-float binary fails. The run on lab2/lab3
   hardware before the first release remains the real gate.

Acceptance on lab3 (free lab router, Huawei E3372 attached, remote: no on-site help),
after the release:

Remote reflash rule: a router flashed with `sysupgrade -n` alone would come up with
no key and no relay session, i.e. unreachable. Remote flashes therefore always pass a
restore archive: `sysupgrade -n -f <archive.tar.gz> <image>`. For this test the
archive holds only lab3's management pieces: `/etc/dropbear/authorized_keys`
(operator public key), the reverse-SSH config, key, known_hosts and its enable link.
It holds no wireless config and no `bundle.applied`, so the setup defaults apply. (The
bundle of #1 step 3 is delivered the same way for remote routers.)

1. Download from the public release on the router, sha256 matches, `sysupgrade -T` passes.
2. Flash with `sysupgrade -n -f`. Test positions:
   - relay (reverse SSH) and WAN-side SSH: login with the operator key works; a
     password login is refused (`ssh -o PubkeyAuthentication=no` fails);
   - LAN-side: LuCI through an SSH tunnel to the router's own LAN address
     (`ssh -L 8080:192.168.1.1:80`), and `wifi status` / `iwinfo` show both radios up
     with the setup SSID (no one on site to join the network);
   - `xray version`, `tailscale version`, `tailscaled --version`, `wrt-priority2 version`;
     modem enumerates (cdc_ether); `ls /etc/rc.d` shows none of our services.
3. Reboot once, repeat the checks. Record free overlay and RAM.

lab3 has no production users; its parent prod-a is not touched.

## Risks and open questions

- R1: official Tailscale `mipsle` build float ABI. Must run on MT7621 (softfloat). The
  qemu check and a run on lab3 from `/tmp` before the first release settle it.
- R2: RAM: official `tailscaled` RSS on 256 MB boards (see #10). Unchanged risk from today.
- R3: a sysupgrade from a bundle-configured router must keep the bundle state: the
  keep list above; to be validated when the bundle exists.
- R4 (owner-accepted): the setup Wi-Fi key is public by construction. Exposure
  window: from first boot until the bundle is applied, also for a router left
  uncommissioned for days; LuCI has no root password in that window. Mitigations:
  remote routers get the bundle in the flash itself (`-f`), so their window is zero;
  out-of-box routers are commissioned on site. Option for later: switch the setup
  Wi-Fi off after N hours without a bundle.
- Q1: keep 192.168.1.1 as default LAN, or a less collision-prone default (ISP CPEs and
  HiLink modems use 192.168.1.x / 192.168.8.x)?
