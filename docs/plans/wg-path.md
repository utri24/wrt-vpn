# Plan: WireGuard path (`wg`) in the v2 controller

Status: draft for review. Contracts: [invariants](../wrt-priority-v2-invariants.md), ids W1 to W6.

## Goal

A plain kernel WireGuard tunnel to the hub as the first path. Target order on a
router that has it: `wg`, `proxy-welcome`, `ts-exit`, `utri-ssh`. A router whose
config has no `wg` section behaves exactly as before.

Non-goals of this change: the throughput check (its own PR), the hub service,
image packages and bundle rendering (follow-up PRs), any deployment.

## Data path

- Xray gets a `freedom` outbound `wg` with `sockopt.mark = 0x8000000`, a
  `probe-wg` user rule and a UDP probe inbound, like `ts-exit`. The balancer
  selector stays on `proxy-welcome`, so traffic works without the controller.
- The bit is free: mwan3 uses `0x3f00`, Tailscale `0xff0000`, TPROXY `0x10000`,
  `ts-exit` `0x4000000`.
- Rules, IPv4: pref 900 `fwmark M/M lookup 7870`, pref 901 `fwmark M/M
  unreachable`. IPv6: pref 901 only (the tunnel is IPv4). They sit before the
  mwan3 (1001 and up) and Tailscale rules, and before the `ts-exit` rule
  `not fwmark 0x4000000 goto`, which would catch this mark too. Priorities differ
  between routers, so `pref` and `table` are config keys. A rule
  of another service at `pref` or `pref + 1` is never deleted: the path stays rejected. The mark is a constant, in the
  controller and in the Xray outbound: a mismatch would bypass rules and guard.
- Table 7870 holds one route: default via the tunnel interface.
- Guard: nft table `inet wrt_wg`. Output hook: a packet with bit M whose output
  interface is not the tunnel is dropped. This holds W1 when netifd flushes the
  ip rules, because it does not depend on them. Input hook: new connections
  arriving from the tunnel are dropped.
- `rp_filter` of the interface is 2 (loose): replies have no mark.
- The tunnel's own UDP packets carry no mark of ours, so they follow the main
  table or the mwan3 policy, LTE included. After an uplink change the old flow
  sends from the new uplink until the reopen; this is accepted (see W2).

## Package `internal/wgtun`

`Tunnel` runs `ip`, `wg`, `nft` through `probe.Runner` and sends the opener
through a small `Opener` interface (real one: a UDP socket). Two interfaces keep
shadow mode read-only by type:

- `Reader.Check(ctx) Status`: interface, port, endpoint, handshake age, rules,
  route, guard. Never runs `wg show <if> dump` or `private-key`.
- `Writer.Open(ctx, reason, method) (Flow, error)` and `Writer.Ensure(ctx) error`
  (re-adds missing guard, rules and route; does not touch the flow).

A device under the configured name that is not WireGuard (no
`DEVTYPE=wireguard` in `/sys/class/net/<name>/uevent`) is never written: `Open`
and `Ensure` change nothing at all, the guard and rules included, and `Check`
reports the interface as missing.

`Open`, in this order. An error in steps 1-3 leaves the link as it was; an error
from step 4 on ends with the link down. That cleanup has its own 5 s context, reads
the link state back, and reports a link it could not take down:

1. read and validate the hub address file;
2. install guard, then rules (idempotent; the guard is replaced in one `nft -f`
   transaction, so there is no moment without it);
3. create the interface if missing, address, MTU;
4. link down; remove every peer;
5. pick an unused random port in 20000-60000, not one of the last 64 picked (the
   port of an adopted flow counts);
6. `wg set` listen-port and private-key (file path, never the key value);
7. send the opener from that port to the hub endpoint, close the socket (direct
   opens only; a [carried](wg-carried-open.md) one has no opener);
8. `wg set` peer, endpoint, allowed-ips, keepalive 25;
9. link up; route.

The link is down from step 4 to step 9 and has no peer until step 8, so no
tunnel packet of a direct open can precede the opener. Replacing the peer with the link up is not used.

The opener is one datagram: 100-200 random bytes, first byte not 1-4, TOS 0x88.

## Owner integration

The owner makes every decision; jobs only read or act. One job kind, `resWG`, in
its own worker class with one slot on top of `max_parallel`, so it never delays
self-checks, probes or syncs. At most one job runs. The kinds are:

| Job | Does | Deadline |
| --- | --- | --- |
| check | `Check`; if guard, rules or route are missing, `Ensure` and `Check` again | 30 s |
| verify | in parallel: the WAN check, and for a probe or handshake reason one data probe of `wg` | 8 s |
| open | `Open`, then `Check` | 25 s |

Each result carries the final `Status`, and readiness comes only from it. In
shadow the writer is nil: only `Check` runs.

Sequence: a check on every reconcile when no job runs. A reason to open whose
back-off is over starts verify, which goes ahead of the next check. Verify says
WAN dead: nothing opens, retry after 30 s. The data probe passes: a short stall,
the reason is dropped. Otherwise the owner starts open. The data probe needs a
validated `wg` route in the current Xray generation; without one, probe and
handshake reasons wait.

The WAN check uses IPv4 and is not bound to a device: like the opener it is an
unmarked IPv4 packet of the router, so routing and mwan3 treat both alike.
A mwan3 rule for the hub address or the check's destination alone would break this;
do not add one on a router with a `wg` path. On an mwan3 router a policy switch is announced by `wg-reopen` from
`/etc/mwan3.user`; the fingerprint covers other routers.

### When to open: `planner.WGPolicy` (pure)

| Reason | Trigger | Resets the back-off |
| --- | --- | --- |
| start | the first check found no adoptable tunnel | no |
| broken | a later check found the interface, link or peer missing | no |
| address-change | the address file's value differs from the one last attempted | yes |
| wan-change | fingerprint changed, or `wg-reopen` | yes |
| probe-failure | a TCP result of `wg` that `health.CountsAsDown` accepts | no |
| stale-handshake | newest handshake (or the open) older than 200 s | no |

Back-off between open attempts, failed ones included: 0, 30, 60, 120, 300, 900 s,
reset after 10 min without a failure. A change is an event, consumed once; it
resets the back-off at most once per 30 s. While an open waits, the link stays as
it is. Only a data probe (24-96 KB) proves the path; handshake age is secondary.

### Planner rules

1. **A path is usable or rejected.** `KernelRejected[wg]` is set until a check
   found the tunnel complete, whenever a check finds it incomplete after `Ensure`,
   when `wg` or the kernel module is missing (one alert), and during every open. A
   check that could not run changes nothing. The verdict lives in owner state;
   `refreshGates` merges it with the `ts-exit` one, so other samples cannot clear it.
2. **A rejected path never holds up another one.** `View.RejectKernel(tag)` runs on
   the transition: it completes the confirmation of an open round on that path as
   down and drops its burst. `udpReturnTarget` skips rejected paths. This applies
   to `ts-exit` too.
3. **One grace period.** `View.Repair{Tag, Until}` exists only while verify or open
   runs for the *selected* `wg` path. Until then the path is not reported as
   rejected to its own round: a due confirmation waits. `Until` is fixed when the
   repair starts, at most 15 s after the confirmation time, and is never extended
   within a round. When it passes, rule 2 applies. As a candidate or switch target
   `wg` is rejected during a repair without any grace.
4. **`View.ResetFlow(tag)`** runs when an open succeeds: it drops the path's ledger
   evidence, burst and result in an open round, and makes the active, confirmation
   or (rate limited, once) recovery probe due at once.

Probes started before the end of an open are retired when it ends: the in-flight
entry and its `RecoveryOpen` count are released, a manual waiter is answered with
an error, and the late result is ignored by probe identity (each dispatch has a
sequence number), so it cannot touch a newer probe. No `wg` probe is started while
the path is rejected or under repair, except the verify probe.

5. **UDP leaves a frozen tunnel early.** When TCP is not on `wg` and the newest TCP result of
   the path in this generation is down, one UDP timeout opens the UDP round instead of three. TCP must still be healthy where it is. UDP returns
   by the normal burst. A new flow cancels a UDP round that the old one opened.

So a quick repair closes the round without a switch, and a slow one costs at most
15 s.

Probes outside the planner obey the same gate, because a marked packet without the
guard would use the WAN: the daemon's manual probe refuses a rejected `wg`, and
the standalone probe runs `Check` first and refuses unless the guard is installed.

Adoption at start: complete, and a handshake under 180 s. It only skips the open;
the first data probe still judges the flow. The tunnel stays up when the
controller exits.

## Config

    "paths": [{"tag": "wg", "gate": "wg", "local_dns": true, "udp_probe_port": 19254}, ...],
    "wg": {"interface": "wgvpn", "address": "198.51.100.2/32", "peer_public_key": "...",
           "private_key_file": "/etc/wrt-wg/key", "endpoint_file": "/etc/wrt-endpoint/address",
           "endpoint_port": 51820, "mtu": 1420, "table": 7870, "pref": 900}

Only `address`, `peer_public_key` and `endpoint_port` lack defaults. Gate `wg`
and the section require each other; at most one such path. MTU 1280-1420: 1420
fits IPv4 PPPoE (1492 - 60), LTE may need less. `wg` may not be in
`ctl_rotation`. The config needs one more UDP path besides `wg` and `ts-exit`, so that
UDP always has a path no kernel check can reject.

New control request and CLI command `wg-reopen`, for `/etc/mwan3.user`.
`state.json` gets an optional `wg` object: state, port, opened_at,
handshake_age_s, opens, last_reason, level. No keys and no hub address.

## Tests

- `wgtun`: a fake kernel (interface, peers, rules, routes, nft) that executes the
  commands and records packets it would emit. Fail every command in turn, before
  and after applying; assert W1, W2 and a later successful `Open`. W1 is checked
  for IPv4 and IPv6 with the ip rules absent, and during a guard replacement.
- Policy: table tests on a fake clock.
- Loop: rotation without a switch; an old-flow result after an open; a held tunnel
  job does not delay the self-check; UDP return skips a rejected `wg`;
  rejection during a round or burst; manual and standalone probes without a guard; WAN down; address change; reopen; adoption;
  missing binary; shadow never writes; unselected path returns early.
- Random fault run: new faults F12 to F15, checks W1 to W6.
- `go test -race`, `make check`.

## Rollout (after separate approval, not in this PR)

Hub service, image packages, bundle support, then lab shadow, then lab active.

Image packages (`kmod-wireguard`, `wireguard-tools`) and bundle support (the `wg`
spec section, [tooling/bundle](../../tooling/bundle/README.md)) are in the tree; no
image with them has been released.
