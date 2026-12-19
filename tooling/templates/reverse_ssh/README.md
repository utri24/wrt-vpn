# reverse_ssh: management reverse SSH

| File | Router path |
| --- | --- |
| `reverse_ssh.init` | `/etc/init.d/reverse_ssh` (`START=99`) |
| `reverse-ssh-backoff` | `/usr/local/sbin/reverse-ssh-backoff` (mode 755) |
| `reverse_ssh.config.example` | `/etc/config/reverse_ssh` (written by the bundle, never by the image) |

Each `config relay` section opens one `ssh -R 127.0.0.1:<remote_port>:127.0.0.1:22`
to a relay. The init holds no relay address and no default host. `option port`
(default 22) is the relay's sshd port, passed to `ssh -p` on `route wan` sections. The relay port is per ISP. `route wan` also
passes `-o HostKeyAlias=<host>`, so `/etc/ssh/utri-control/known_hosts` needs only the bare host
line for any port (without the alias ssh would look up `[host]:port`).

## `route`

| Value | Behaviour |
| --- | --- |
| `wan` | Direct `ssh` over the WAN default route to the relay's public sshd. Host key pinned in `/etc/ssh/utri-control/known_hosts` (ed25519 only), `respawn 3600 15 0`. |
| `tailscale` | `ssh` bound to `tailscale0` through `reverse-ssh-backoff` (exponential back-off), to a tailnet address. Needs `bind_interface 'tailscale0'`. |

Default when `route` is unset (the conservative reading): the section is a
`tailscale` section if and only if `bind_interface` is `tailscale0` (what sections
written before the option existed did); any other section is skipped with a syslog
line. A section never goes out over the WAN without `route 'wan'`. Existing routers
whose WAN section relied on the old address match must get `route 'wan'` from their
bundle (or `uci set reverse_ssh.<section>.route=wan; uci commit reverse_ssh`).
An unknown value is skipped with a syslog line. `wan` and `tailscale` sections
require `local_host 127.0.0.1` and `local_port 22`.

`wrt-capture` reads the addresses of enabled `route wan` sections to exempt LAN
traffic to the relay from capture (see the tproxy-capture README).
