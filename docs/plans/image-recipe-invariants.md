# Image recipe invariants (contracts the plan must keep)

- IM1 No secrets in the repository or the image: no private keys, UUIDs, auth keys,
  tokens, passwords; the single allowed exception is the fixed setup Wi-Fi SSID/key.
- IM2 No infrastructure identifiers (server addresses, hostnames, domains of our
  servers, router owner names, ISP names) in the repository or the image.
- IM3 Every downloaded input that does not pass a signature chain (ImageBuilder
  archive, official Xray and Tailscale binaries, the Go build container) is pinned by
  sha256 or digest; a mismatch fails the build. OpenWrt feed packages are trusted via
  apk signatures with the keys in the pinned ImageBuilder and constrained by the
  expected manifest (IM8).
- IM4 Binaries for MT7621 are softfloat; a hard-float binary must never ship.
- IM5 The image is generic: identical for every router; router-specific data only via the bundle.
- IM6 First boot without a bundle starts no VPN, relay or Tailscale service, and makes
  no outbound connection to fleet infrastructure.
- IM7 SSH from WAN is open but key-only from the first boot; password authentication
  is never accepted on any interface. Scope: the bare image and configurations restored
  from this project's bundle or management archive. A foreign restored configuration
  (for example an any-zone reject rule, a dropbear `DirectInterface` or `enable 0`
  section) is the restorer's responsibility; the defaults script does not try to
  out-guess it.
- IM10 A restored configuration is never overwritten with setup defaults. The only
  setup default is the setup Wi-Fi; it is applied only when the wireless configuration
  equals OpenWrt's generated default (stock SSID, radios disabled), whether that file
  was generated on this boot or restored unchanged — both mean "Wi-Fi not configured".
- IM11 A remote router is never flashed without a restore archive that gives back a
  management path.
- IM8 The release is traceable from a tag: downloaded binaries are pinned, the
  controller is built from the tagged commit with an explicit version, the installed
  package set must equal the committed expected manifest (name=version), and the
  release lists the sha256 of every asset. Byte-identical rebuilds are not promised.
- IM9 The kernel fits the 4 MiB partition; the build fails otherwise.

Faults in scope: a download returns different bytes; a feed package is renamed or
missing; the build runs from a fork or a pull request (no secrets available); a
router is flashed and left without a bundle for days.
