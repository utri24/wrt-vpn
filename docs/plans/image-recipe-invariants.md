# Image recipe invariants (contracts the plan must keep)

- IM1 No secrets in the repository or the image: no private keys, UUIDs, auth keys,
  tokens, passwords; the single allowed exception is the fixed setup Wi-Fi SSID/key.
- IM2 No infrastructure identifiers (server addresses, hostnames, domains of our
  servers, router owner names, ISP names) in the repository or the image.
- IM3 Every downloaded input is pinned by sha256; a mismatch fails the build.
- IM4 Binaries for MT7621 are softfloat; a hard-float binary must never ship.
- IM5 The image is generic: identical for every router; router-specific data only via the bundle.
- IM6 First boot without a bundle starts no VPN, relay or Tailscale service, and makes
  no outbound connection to fleet infrastructure.
- IM7 SSH from WAN is open but key-only from the first boot; password authentication
  is never accepted on any interface.
- IM8 The release is reproducible from a tag: same inputs (pins + commit) give the same
  package set and binaries; the release lists sha256 of every asset.
- IM9 The kernel fits the 4 MiB partition; the build fails otherwise.

Faults in scope: a download returns different bytes; a feed package is renamed or
missing; the build runs from a fork or a pull request (no secrets available); a
router is flashed and left without a bundle for days.
