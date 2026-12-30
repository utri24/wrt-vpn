# Plan: open the WireGuard tunnel through another path

Status: reviewed, in implementation. Extends [wg-path](wg-path.md). Contracts:
[invariants](../wrt-priority-v2-invariants.md), ids W1 to W6.

## Goal

On some uplinks a tunnel opened directly answers its handshake and then carries no data.
The same tunnel works there when the handshake travels through another path and the flow
moves to the direct route afterwards. The controller must find the working way to open by
itself, on any uplink. It does not know uplink kinds: no "mobile" or "wired" in the code or
config.

Non-goals: choosing a path per uplink, tunnel data through the carrier, more than one
carrier, changing the hub, deployment to production.

## Config

One optional key, `wg.carrier_port`: a loopback UDP inbound of the main Xray that forwards
to the hub endpoint. Range 1024-19999, so it can never collide with a tunnel source port
(20000-60000), and not a port the config already uses. 0 or absent: only the direct method,
behavior as today. The controller does not know which path the inbound uses. The bundle
always renders `proxy-welcome` and
refuses the key when that path is missing from the path order or ranks above `wg` (a path
below the selected one gets no data probes, so its method could not be judged), and when the
hub port is 443 (the proxy outbound may refuse UDP to it).

## Open

There are two methods, `direct` (today's `Open`, unchanged) and `carried`. Carried follows the
steps of [wg-path](wg-path.md) with these differences:

- there is no step 7: **no opener** is sent. A lab test showed that a flow which had an opener
  carried nothing after the move. Nothing goes from the new source port to the hub before the
  handshake through the carrier has completed; the first datagram there is the keepalive of the
  move. A failure before the move therefore sends nothing to the hub from that port;
- step 8 sets the peer with endpoint `127.0.0.1:<carrier_port>`, keepalive 25 and **no
  allowed IPs**; step 9 brings the link up and sets the route, as today. Keepalive makes the
  kernel start the handshake at once. A peer without allowed IPs can complete a handshake, but
  the kernel refuses to send any routed packet to it.
- step 10: poll `latest-handshakes` every 250 ms, at most 7 s; else `ErrNoHandshake`.
- step 11: read the address file again; if it differs from step 1, fail. Then `wg set` gives the
  peer the hub endpoint and keepalive 0, and a second `wg set` the hub endpoint again and
  keepalive 25; keys and source port stay. The kernel sends a keepalive at once when the interval
  changes from 0 on a running interface, so the hub learns the new address without waiting for
  user traffic. The second command names the endpoint because a reply may have moved it.
- step 12: 500 ms later read the endpoint back. WireGuard follows the source of any valid packet,
  so a packet through the carrier may have moved it to loopback again: repeat both commands once,
  wait 500 ms and read again. Still loopback: `ErrNotMoved`, link down like any other failure.
- step 13: `wg set` allowed IPs `0.0.0.0/0`. User data enters the tunnel only now. A later move to
  loopback is found by `Check` (`EndpointMatch`) and reopened.

So before step 13 no user packet can go through the carrier, whatever happens to rules,
routes, the guard or the controller. A controller killed in between leaves a peer that carries nothing; `Check`
reports `EndpointMatch` missing and the next open replaces it. `Ensure` and the guard do not
change. Checked on a lab router's kernel: handshake completed, user packets refused with no
bytes sent, data after the move, 3 of 3 runs.

## Choosing the method (`planner.WGPolicy`, pure)

Two values: `flow`, the method that made the live flow (set when an open succeeds; an adopted
flow counts as `direct`), and `next`, the method of the next open, starting at `direct`.
`next` changes only on evidence about a method that was used:

- a `probe-failure` or `stale-handshake` confirmed by verify: `next` is the other method than
  `flow`;
- a carried open that ends with `ErrNoHandshake` or `ErrNotMoved`: `next` is `direct`. A
  command that fails or stalls during the wait is a local failure, not this one;
- a later `Check` finds the peer of a live carried flow on a loopback endpoint: `next` is
  `direct`, once per flow (the reopen has the reason `broken`).

A successful open changes only `flow`. Everything else keeps `next`: local command failures,
no tools, address changes, uplink changes, `broken`. So a failed `nft` or `ip` never skips a
method, and later probes of the old flow point to the same `next`. After an uplink change the
method used last is tried first. There is no memory per uplink.

The back-off does not change: every open counts and the pauses are 30 to 900 s (W4 as it is).
Other paths carry the traffic meanwhile. Verify, with its WAN check, runs before every open.

## Timing

A carried open has 12 s more (7 s for the wait, 5 s for the move) in both deadlines, the writer's own (`OpenBudget`, which includes
the 5 s cleanup) and the worker's (open, then check). The direct one keeps its budget. The
grace of a repair stays at 15 s: when a carried open takes longer, confirmation and failover go
on at the same deadline as today, and `wg` returns by a recovery probe. A new flow asks for an
early one; within 60 s of the last early one it is postponed to the end of that gap (it used
to be dropped, which left a good second flow unused until the 600 s probe).

W6 now allows two rounds instead of one, because a first open may use the method that does
not work here: twice (time to the next data probe of the path, at most the 600 s recovery
interval or the 200 s handshake limit, plus one back-off step of at most 900 s), plus 120 s.

An endpoint push restarts Xray before the address file changes. A carried open across it can
time out and set `next` to `direct` without a fault of the carrier. This is accepted: the
address change then opens directly, and if that flow is frozen the carried method follows.

## Changes

- `config`: the key and its validation.
- `wgtun`: `Writer.Open(ctx, reason, method)`; `ErrNoHandshake`, `ErrNotMoved`; the longer budget.
- `planner.WGPolicy`: `flow` and `next`.
- `controller`: passes the method, per-method deadline, `method` in the `wg-open` event and in
  `state.json`.
- `tooling/bundle`: spec key, inbound `wg-carrier-in` with its routing rule, in the rendered
  config and in the endpoint refresh template (`@WELCOME_IPV4@`), and `carrier_port` in the
  controller config.
- Invariants: W2 keeps the opener mandatory for direct opens; a carried one sends none and
  nothing to the hub before the carrier handshake; new W7 `carrier-no-data`: before the
  move no packet routed into the tunnel leaves through the carrier; W6 as above; F16: flows opened by one method are frozen.

## Tests

- `wgtun` fake kernel, which models allowed IPs: command order; W7 with ip rules gone and a
  /24 address; timeout; address change at step 11; every command failing in turn; cancel during
  the wait; a late carrier reply after the move; a
  handshake near the cutoff; a kill at each step, then `Check`, `Ensure` and the next open by either method.
  The model reports an opener or a handshake
  initiation to the hub from a carried port (W2), gives a carried flow that had an opener no
  data, sends at once on a keepalive changed from 0, and has a hub with inner traffic for the last
  endpoint it knows and a dead direct route.
- Policy tables: each change and each keep, an early local failure with the old flow alive, off
  when no carrier port is set.
- Loop on the fake clock: direct frozen; carried frozen; both frozen (W4 spacing, other paths
  unaffected); uplink change keeps the method; grace expiring during the wait;
  an endpoint push during a carried open.
- Random fault run with F16, checks W1 to W7; `go test -race`; `make check`; bundle goldens.

## Rollout

Lab router with `--shadow`, then active. Checks there: both uplinks, an uplink change each
way, uplink reconnect, an expired session, carrier path blocked.
