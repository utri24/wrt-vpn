# Plan: image recipe and CI build for Mi Router 3G (issue #2)

Status: draft for review, 2026-12-19. Parent: #1 (custom images + bundle bootstrap).

## Goal

One generic OpenWrt 25.12.7 image for the Xiaomi Mi Router 3G (`ramips/mt7621`,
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
2. Mi Router 3G only, OpenWrt 25.12.7.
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
| `image/files/etc/config/tailscale` (no port: the image picks one in 20000-29999 before tailscaled first starts, never 41641; `fw_mode` auto; the official binary ships no UCI file) | `/etc/config/tailscale` | 0644 |
| `tooling/templates/wrt-priority-v2/wrt-priority2.init` | `/etc/init.d/wrt-priority2` | 0755 |
| `tooling/templates/tproxy-capture/{wrt-capture.init,wrt-capture,wrt-capture-chains.nft,wrt-capture-sets.nft,load-ru-prefixes}` | `/etc/init.d/wrt-capture`, `/usr/local/sbin/…`, `/etc/…` | 0755/0644 |
| `tooling/templates/ts-exit/{wrt-ts-exit.init,hotplug-iface-wrt-ts-exit}` | `/etc/init.d/wrt-ts-exit`, `/etc/hotplug.d/iface/95-wrt-ts-exit` | 0755 |
| `tooling/templates/reverse_ssh/{reverse_ssh.init,reverse-ssh-backoff}` | `/etc/init.d/reverse_ssh`, `/usr/local/sbin/reverse-ssh-backoff` | 0755 |
| `tooling/templates/utri-socks/utri-socks.init` | `/etc/init.d/utri-socks` | 0755 |
| `tooling/templates/dns-vpn-endpoint/{service.init,refresh,push,nft-sync}` | `/etc/init.d/wrt-dns-vpn-endpoint`, `/usr/local/sbin/…` | 0755 |
| `tooling/templates/wrt-dns/*` (installed, disabled) | as its README says | |
| RU prefix lists (baseline copy) | `/etc/ru-prefixes.txt` | 0644 |

Also `tooling/templates/tproxy-capture/12-tproxy.sysctl.conf` → `/etc/sysctl.d/12-tproxy.conf` (0644; required by TPROXY).
Abbreviated rows (`…`, `*`) are expanded to exact file-by-file entries in `overlay.list` in
the implementation PR, each checked against its template README and the running fleet;
`overlay.list` is the contract `check-image` tests.

## Prerequisite: templates without infrastructure literals

The scrub of the public import replaced real relay addresses with documentation
addresses, but some templates use the address as LOGIC, not as an example:
`reverse_ssh.init` picks its WAN branch with `[ "$host" = <relay IP> ]`,
`utri-socks.init` defaults `UTRI_HOST` to it, `wrt-capture-sets.nft` lists relay
addresses as an element set, and `linkmon` has a relay URL. Before the image ships them,
each template takes these values from configuration only (UCI option or the
bundle-written file it already reads), with no address literal and no default that
points at infrastructure: the reverse-SSH branch comes from an explicit option
(`option route 'wan'` / `'tailscale'`), the capture exemption set is filled at start
from the relay addresses in configuration. `check-image` asserts that no shipped
file contains an address from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24: in this repo they only mark scrubbed infrastructure,
so in shipped code they are a leftover used as logic) or a denylist match. Protocol and
routing prefixes the templates need (RFC1918, 100.64.0.0/10, multicast, loopback,
public resolvers) are untouched. Existing routers get the new `route` option from
their bundle (or a one-line UCI migration in the bundle apply script); the old
init's address match is not kept. The lab preflight runs the NEW template (copied to
`/tmp` on lab3 with a second listener port), not the init that lab3 runs today.

## Inputs and pinning (`pins.env`)

| Input | Pin |
|---|---|
| ImageBuilder `openwrt-imagebuilder-25.12.7-ramips-mt7621.Linux-x86_64.tar.zst` | sha256 `942550b7cbc6bb891701e2c1bac2861515b0b3364df49c5af2466659b496bd3a` (from the release `sha256sums`) |
| Xray zip | zip sha256 from the GitHub release digest, plus the extracted `xray_softfloat` sha256 above |
| Tailscale tgz | sha256 from `pkgs.tailscale.com` (`.sha256` next to the tarball), pinned in the file |
| Go toolchain | the official `golang:<exact version>` container image pinned by digest (`GO_IMAGE=golang:1.24.N@sha256:…` in `pins.env`); `build-image` runs `make build` inside it. The toolchain does not enter the image; the controller binary's sha256 is recorded in the release. |

Trust model (one rule): an input that reaches the image or builds something in it
without passing a signature chain is pinned by sha256 or digest (ImageBuilder
archive, Xray, Tailscale, the Go container). OpenWrt feed indexes and packages are
NOT pinned file by file: they are trusted through apk's signature check against the
keys inside the pinned ImageBuilder archive, and constrained by the expected
manifest below.

Any mismatch aborts the build. Packages from the OpenWrt feeds are verified by apk's
own signature check inside ImageBuilder, and the resolved set is compared with
`packages/expected-manifest.txt` (name=version for every installed package): any
added, missing or changed package fails the build, so a respun feed cannot change a
release silently. Updating the expected manifest is a reviewed PR. Bumping Tailscale
or Xray is a one-line PR to `pins.env`.

The controller is built by `build-image` only (one owner, locally and in CI), with an
explicit version, `make build VERSION=<image version>` (the tag, or `g<short sha>` for
untagged builds), never `git describe --dirty`.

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

- WireGuard path ([wg-path.md](wg-path.md)): `kmod-wireguard wireguard-tools`.

`dnsmasq-full` replaces `dnsmasq` (same version and configuration, plus `nftset=`), and
`babeld` is installed with its stock service off; nothing in the image uses them yet.

`removed.txt` lists every package of the lab2 list that is not in the image, with a
reason; `check-image` fails if a lab2 package is in neither file.

## First-boot defaults (`uci-defaults/90-wrt-vpn-defaults`)

OpenWrt runs `uci-defaults` scripts on the first boot of every new image, also after
a sysupgrade that restored configuration. The script has three parts, each with a
guard that checks exactly what it changes:

Scope of part A (IM7): the bare image and configurations restored from our bundle or
management archive, which never contain any-zone reject rules for port 22 or dropbear
`DirectInterface`/`enable 0` sections. Foreign restored configurations are the
restorer's responsibility.

A. Always (idempotent image invariants, also on an upgraded router):
- dropbear: `PasswordAuth off`, `RootPasswordAuth off` on all interfaces.
- system timezone `MSK-3` / `Europe/Moscow` (fleet-wide rule).
- WAN SSH: dropbear has no `Interface` restriction on a port-22 listener (a section with
  an `Interface` is released only when its port is 22 or unset; a section without one
  is forced to port 22). The image owns ONE named firewall section `wrt_vpn_wan_ssh`
  (`name 'Allow-SSH-WAN'`, `src wan`, `proto tcp`, `dest_port 22`, `target ACCEPT`,
  `enabled 1`, no other option). Every run recreates it with exactly those options and
  moves it in front of all other rules (`uci reorder` takes a position among all
  sections of the file), so no foreign rule, not even an earlier REJECT of port 22,
  can shadow it. Foreign rules are never touched or evaluated.

B. Setup Wi-Fi — the only setup default. Guard: the whole wireless config equals
OpenWrt's generated default: the script runs `wifi config` against an empty
temporary config directory and compares the normalised `uci show` output of both,
option by option. Any difference (SSID, key, channel, country, an extra interface)
means it was restored or edited, and it is left alone. Action: both radios
enabled, one AP each on `lan`, SSID and key from `image/setup-wifi.env`
(committed: the key is public by construction, as the image is public; the bundle
replaces it), `encryption psk2`, country `RU`. No repository secret is needed, so fork
and pull-request builds produce the same image. Nothing else (hostname, LAN address,
other UCI) is touched: OpenWrt's defaults stay until the bundle sets them.

C. Service enablement — single owner, NOT in uci-defaults. The image ships one
service of its own, `/etc/init.d/wrt-vpn-services` (START=99, enabled at build time,
after network and firewall). On every boot it reads `/etc/wrt-vpn/enabled-services`
(written by the bundle, kept by sysupgrade); if the file is absent it does nothing.
For each listed service, in ascending `START` order, it runs `enable` and, when
the service is not running, `start`. Services whose position matters for others are
handled on that first boot: after starting `wrt-dns` (START=18, prepares dnsmasq's
upstream file) it restarts `dnsmasq`; after `wrt-capture` it does nothing extra (it
waits for Xray itself). So restored services start already on the first boot after a flash (the rc
loop of that boot was listed before any link could be created) and have their links
for the following boots. Without the file nothing is enabled or started: the bare
image starts no VPN, relay or Tailscale service (IM6).

zram is a package service and enabled by its package. mwan3 is installed but its
startup link is suppressed at build time
(`make image DISABLED_SERVICES="mwan3 https-dns-proxy babeld"`; the stock https-dns-proxy
service rewrites dnsmasq's upstreams when it starts, and the fleet DNS design uses only
its executable).
The build also writes `/usr/lib/wrt-vpn/build-info` (image version, git commit,
OpenWrt, Xray, Tailscale, controller version and sha256): image-owned, in the rootfs,
outside the kept `/etc/wrt-vpn/`.

## Keep list (`/etc/sysupgrade.conf`)

`/etc/wrt-vpn/` (bundle-written config and state, incl. `enabled-services`), `/etc/xray/`, `/etc/xray-ts/`,
`/etc/wrt-priority.json`, `/etc/wrt-priority/`, `/etc/wrt-capture.conf`,
`/etc/wrt-endpoint/`, `/etc/wrt-wg/`, `/etc/utri-socks.conf`, `/etc/wrt-ts-exit.conf`, `/etc/wrt-dns.json`
(bundle-managed; the image ships a default copy),
`/etc/ssh/` (router keys for relay and SOCKS),
`/etc/tailscale/` (node state), `/etc/dropbear/` (host keys, authorized_keys),
`/root/.ssh/`. OpenWrt keeps `/etc/config` by default.

## CI (`.github/workflows/image.yml`)

- Triggers: `workflow_dispatch`, tags `img-*`, and pull requests touching `image/**`
  or the templates it copies (build + checks, no release).
- Runner `ubuntu-24.04` (x86_64). Steps: checkout, `image/build-image` (builds the
  controller in the pinned Go container, then the image), `image/check-image`, upload artifacts.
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
3. No startup links for our services in the built rootfs: `/etc/rc.d/` holds no
   `S*`/`K*` link to `xray`, `xray-ts`, `tailscale`, `wrt-priority2`, `wrt-capture`,
   `wrt-ts-exit`, `reverse_ssh`, `utri-socks`, `wrt-dns-vpn-endpoint`, `wrt-dns`, `qmi-bearer-reset`, `qmi-lte-watchdog`, `mwan3`,
   `https-dns-proxy` (ImageBuilder creates links for package services at build time;
   ours are overlay files, the package services are in `DISABLED_SERVICES`). The only link of
   ours is `wrt-vpn-services`.
4. Secrets scan of the unpacked rootfs: no private keys, no UUIDs, no Tailscale auth keys; the
   only password-like value allowed is the setup Wi-Fi key. Infrastructure denylist:
   the denylist patterns come from the repository secret `PUBLIC_DENYLIST`; tag
   (release) builds fail if it is missing; pull-request builds from forks, which get
   no secrets, run the generic checks only and say so in the log. In CI the scanner
   reports only the file path and the index of the matching pattern, never the
   matched text or the pattern, so a failed public log cannot leak the identifier.
5. Smoke test only: start all four binaries (`xray version`, `tailscale version`,
   `tailscaled --version`, `wrt-priority2 version`) under `qemu-mipsel-static -cpu 24Kc`,
   a MIPS32 CPU without an FPU, so a hard-float binary fails at its first FP
   instruction. Hardware gate before the FIRST release tag: the untagged CI artifact's
   four binaries run from `/tmp` on lab2 or lab3 (version commands, plus a 60 s
   `tailscaled --tun=userspace-networking --state=mem:` start), and their sha256 is
   recorded; only then is the `img-*` tag pushed.

Acceptance on lab3 (free lab router, Huawei E3372 attached, remote: no on-site help),
after the release:

Two separate cases:

Case 1, bare image (no restore data): covered offline by `check-image` (rootfs links,
files, binaries). A booted observation needs a locally recoverable Mi Router 3G; none is
available now (all are remote), so it is done when one is on hand, or on lab2/lab3
with on-site help. Until then first-boot behaviour is observed only in case 2.

Case 2, management-only restore on lab3. Remote reflash rule: a router flashed with
`sysupgrade -n` alone comes up with no key and no relay session, i.e. unreachable.
Remote flashes therefore always pass a restore archive:
`sysupgrade -n -f <archive.tar.gz> <image>`. For this test the archive holds:
`/etc/dropbear/authorized_keys` (operator public key), `/etc/config/network` and
`/etc/config/firewall` of lab3 (its WAN uplink as today), the reverse-SSH UCI config,
key and known_hosts, and `/etc/wrt-vpn/enabled-services` containing only
`reverse_ssh`. No wireless config, so the setup Wi-Fi applies.

Preflash check (mandatory): the NEW `reverse_ssh` template from the release, run from
`/tmp` on the running lab3 with the archive's exact UCI config (`option route 'wan'`),
key and known_hosts, against a second listener port on the relay, establishes a
session. The uplink and branch used for recovery are recorded.

1. Download from the public release on the router, sha256 matches, `sysupgrade -T` passes.
2. Flash with `sysupgrade -n -f`. Expected:
   - relay (reverse SSH) and WAN-side SSH: login with the operator key works;
     `ssh -v` shows the server offers only `publickey`;
   - LuCI through an SSH tunnel to the router's own LAN address
     (`ssh -L 8080:192.168.1.1:80`); `wifi status` / `iwinfo` show both radios up with
     the setup SSID (nobody on site to join it);
   - `xray version`, `tailscale version`, `tailscaled --version`, `wrt-priority2 version`;
     the modem enumerates (cdc_ether);
   - on this first boot the relay session is up (started by `wrt-vpn-services`);
     `/etc/rc.d` has links for `wrt-vpn-services` and `reverse_ssh` only among ours;
     no xray/tailscaled process runs.
3. Reboot once: the relay comes up from its own link; repeat the checks. Record free
   overlay and RAM.

lab3 has no production users; its parent prod-a is not touched.

## Risks and open questions

- R1: official Tailscale `mipsle` build float ABI. Must run on MT7621 (softfloat). The
  qemu check and a run on lab3 from `/tmp` before the first release settle it.
- R2: RAM: official `tailscaled` RSS on 256 MB boards (see #10). Unchanged risk from today.
- R3: a sysupgrade from a bundle-configured router must keep the bundle state: the
  keep list above; to be validated when the bundle exists.
- R4 (owner-accepted): the setup Wi-Fi key is public by construction. Exposure
  window: from first boot until the bundle is applied, also for a router left
  uncommissioned for days; LuCI has no root password in that window. A remote flash
  with a management-only archive (as in the lab test) also has this window until the
  bundle is applied; a remote flash that passes the full bundle in `-f` closes it.
  Out-of-box routers are commissioned on site. Option for later: switch the setup
  Wi-Fi off after N hours without a bundle.
- Q1: keep 192.168.1.1 as default LAN, or a less collision-prone default (ISP CPEs and
  HiLink modems use 192.168.1.x / 192.168.8.x)?
