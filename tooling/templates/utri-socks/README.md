# utri-socks: data-plane SOCKS5 to the relay

| File | Router path |
| --- | --- |
| `utri-socks.init` | `/etc/init.d/utri-socks` (`START=98`) |
| `routers/<id>.conf` (examples) | `/etc/utri-socks.conf` (written by the bundle) |

`ssh -D` to `<UTRI_ROUTER_ID>-socks@<UTRI_HOST>`, separate from the `reverse_ssh`
management session. `/etc/utri-socks.conf` is shell-sourced:
`UTRI_ROUTER_ID` (required), `UTRI_HOST` (required), `UTRI_PORT` (default 22),
`UTRI_SOCKS_BIND` (default `127.0.0.1:1088`). The init passes `-o HostKeyAlias=$UTRI_HOST`, so
`known_hosts` needs only the bare host for any `UTRI_PORT`.

## Migration: `UTRI_HOST` is now required

The init no longer defaults `UTRI_HOST` to a built-in relay address. It logs
`UTRI_HOST is not set` and refuses to start without it. Every existing
`/etc/utri-socks.conf` that relied on the old default must gain
`UTRI_HOST=<relay IPv4>` before the new init is installed (the per-router bundle
writes it; by hand: `echo 'UTRI_HOST=<relay IPv4>' >> /etc/utri-socks.conf`). The same
kind of migration applies to `reverse_ssh`: its sections need `option route 'wan'` or
`'tailscale'` (see `../reverse_ssh/README.md`).
