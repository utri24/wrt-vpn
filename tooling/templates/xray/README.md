# xray: procd init for the main Xray

| File | Router path |
| --- | --- |
| `xray.init` | `/etc/init.d/xray` (mode 755) |

The binary is the official Xray release (`Xray-linux-mips32le.zip`, entry
`xray_softfloat` on MT7621, never the hard-float `xray` entry) installed as
`/usr/bin/xray`. The config is `/etc/xray/config.json`: router-specific, written
by the bundle, kept by sysupgrade. The init holds no addresses, keys or UUIDs.

- Service name `xray`, one procd instance `xray`: `xray run -config /etc/xray/config.json`.
- `respawn 3600 5 0`, `GOMEMLIMIT=64MiB` (soft limit; the thin `xray-ts` uses 32 MiB),
  `nofile=65536`, no core files, stdout and stderr to syslog.
- `procd_set_param file` makes `reload` restart the service when the config file changed.
- Starts only when the config exists; otherwise it logs and exits 1.
- `START=90`: after network and firewall, before `wrt-priority2` (99) and `wrt-capture`
  (100). `STOP=15`: after both have stopped, before `xray-ts` and `tailscale`.

Used by: `tproxy-capture` (`wrt-capture` runs `/etc/init.d/xray start` when `:12345`
is not listening; `XRAY_INIT=xray`), `dns-vpn-endpoint` (restart after an endpoint
swap), `wrt-priority-v2` (Xray API on `127.0.0.1:19090`), `tailscale-control-proxy`
(`to-main` forwards to the HTTP inbound of this instance).

Check a config before starting: `xray run -test -config /etc/xray/config.json`.
