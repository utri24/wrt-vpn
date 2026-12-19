# image: generic OpenWrt image for the Xiaomi Mi Router 3G

Recipe and checks for one image (OpenWrt 25.12.6, `ramips/mt7621`, profile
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
`overlay.list` except `wrt-vpn-services` (plus `mwan3` and `https-dns-proxy`).

Tests: `image/tests/run-tests` (needs docker; run by CI before the build) runs the
first-boot defaults script and `wrt-vpn-services` in an OpenWrt 25.12.6 rootfs
container, and checks the version rule of `build-image`. The version is never
found from HEAD's tags: the workflow passes the `img-*` tag as `IMAGE_VERSION`.

Migration for existing routers (the bundle writes both): `/etc/utri-socks.conf`
must set `UTRI_HOST` (the init has no default and refuses to start without it), and
every `reverse_ssh` relay section needs `option route 'wan'` or `'tailscale'`.
