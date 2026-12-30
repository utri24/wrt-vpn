# wrt-priority v2 invariants

The contracts the Go controller must keep, whatever faults happen. Each has an id.

- Tests check them against the fake Xray's real state, after every step of a seeded random fault run (`internal/controller/chaos_test.go`) and at the end of every scenario test.
- A Codex review gets this file through `--invariants-file`. A blocker names the id it breaks.
- A change that needs a new contract adds an invariant here first.

See the [state model](wrt-priority-v2-state-model.md) for the states and the [ADR](wrt-priority-go-controller-adr-20261215.md) for the design.

## Terms

| Term | Meaning |
| --- | --- |
| real override | The override Xray holds for a balancer right now. In tests it is the fake Xray's value. |
| fact | What the controller last read from Xray for a balancer: a tag, no override, or unknown. A fact comes only from a read (`GetBalancerInfo`). A value the controller wrote is not a fact until it is read back. |
| confirmed | The fact is a tag, read in the current Xray process. |
| want | The tag the controller wants as override. |
| sync | The one job that talks to Xray's balancers: read all, write what a read showed to differ in a safe order, read back. One sync runs at a time. A balancer whose read failed is not written in that sync. |
| direct | The `fail_open` tag. |

## Assumptions

- **A1.** The controller is the only writer of balancer overrides.
- **A2.** An Xray restart is noticed only by a generation check. A restart can land (a) between a generation check and the RPC it guards inside a sync, or (b) after a sync's final generation check and before the owner's next generation check (at most one reconcile period, 5 s). In either window I1 or I3 can be broken, and a switch event can name a tag that the restart has already wiped. The next generation check corrects it. Accepted. The sync makes no RPC after its final generation check.
- **A3.** `state.json` is written by an asynchronous publisher, so the file can lag the owner's state by one publish. I2, I3 and I7 are stated for the snapshot the owner builds. Accepted: the owner must never block on the file.

## Fault model

The random fault run injects these, in any order and combination:

| Id | Fault |
| --- | --- |
| F1 | An override RPC fails and Xray did not apply it. |
| F2 | An override RPC fails after Xray applied it (lost reply). |
| F3 | A balancer read fails. |
| F4 | Xray restarts: every override is wiped and the generation changes. |
| F5 | The Xray generation is unreadable (`/proc`). |
| F6 | A path goes down or comes back (drives switches, fail-open and recovery). |
| F7 | Tailscale control is lost or returns; the LocalAPI fails. |
| F8 | A `utri-socks` acquisition fails. |
| F9 | An endpoint push (`endpoint-changed`). |
| F10 | `ListOutbounds` or `TestRoute` fails (self-check). |
| F11 | DNS-only outage on the router: the router's resolver (dnsmasq on `127.0.0.1`) resolves nothing while every path is healthy. Injected by the sim scenarios of #84, not by the random fault run. |
| F12 | The WireGuard opener cannot be sent. Only direct opens have one. |
| F13 | A tunnel command (`ip`, `wg`, `nft`) fails before or after it applied. |
| F14 | The current tunnel flow is frozen: nothing passes until a new source port is used. |
| F15 | The tunnel's ip rules, route or interface vanish (for example netifd flushes the rules). The nft guard is removed only by the controller. |
| F16 | Flows opened by one method (`direct` or `carried`) are frozen. |

## Safety invariants

They hold at every step.

| Id | Name | Contract |
| --- | --- | --- |
| I1 | udp-follows-tcp | After any override write, if the real UDP override is direct, the real TCP override is direct, in the same Xray process. UDP never goes direct alone. |
| I2 | mode-honest | `state.json` `mode` is `vpn` only while the real TCP override is not direct. When the controller cannot confirm the TCP override, `mode` is `fail-open` (it was last confirmed direct, or direct is wanted) or `unknown`. |
| I3 | actual-is-read | `selections.*.actual` carries a tag only if the controller read that tag from Xray in the current Xray process, in a sync whose final generation check passed, and has not attempted a write to that balancer since without reading back. More than one reconcile period after the last Xray restart, a reported tag equals the real override. The compat files `tcp.selected` and `udp.selected` hold the last tag reported this way and are left unchanged while `actual` is empty; they never hold a tag that was not read. |
| I4 | lease-covers-route | While the real TCP or ctl override is the relay path, the controller holds at least one `utri-socks` lease. An unconfirmed override never releases the last lease of a path that was last confirmed in use. |
| I5 | switch-is-real | A switch or fail-open event, its counter and its syslog line `<net> A -> B` are emitted only when the controller read B from Xray and the previously confirmed tag was A, with A different from B. `A` is never `unknown`. Events for one net form a chain: each `from` is the previous `to`. Every tag a read shows is applied, including the read a sync takes before it writes, so a hop that any read saw is reported. |
| I6 | no-blind-write | An override is written only outside shadow mode, with a tag contained in a successful `ListOutbounds` for the current Xray generation, only for a balancer whose override was read in the same sync, and only after the live generation was re-checked right before the write. `TestRoute` separately gates probing each path. |
| I7 | health-honest | `tailscale.control_health` is `ok` only after a tailscaled sample in this process reported control connected. Before the first sample it is `unknown`. No placeholder value is ever published or used for a decision. |
| I8 | one-actuator | Every Xray balancer RPC (read or write) runs inside the sync job, never on the owner goroutine, and two syncs never overlap. |
| I9 | dns-fault-is-local | A TCP probe failure of a path with `local_dns: true` (its outbound resolves names with the router's resolver) while the router's resolver cannot resolve the probe name within 2 s is class `local`, reason `local-dns`, never `path`. It never moves the selection, never starts a fail-open or an Xray or xray-ts restart, and is counted under `failures_by_class.local`. An egress leak, a passing probe, a target-class answer and an IP-literal target are never rewritten. Known limit: a wrong (forged) answer from the resolver is not detected and still looks like a path failure. |

### WireGuard path

They apply when the config has a `wg` section.

| Id | Name | Contract |
| --- | --- | --- |
| W1 | wg-fail-closed | A packet carrying the `wg` mark leaves only through the tunnel interface, over IPv4 and IPv6, whatever happens to ip rules, routes or the interface. The path is not eligible before the guard that enforces this is installed. |
| W2 | first-datagram | Direct open: no tunnel packet leaves from a new source port, or to a new hub endpoint, before an opener was sent from that port to that endpoint. Carried open: no opener is sent, and nothing goes from the new source port to the hub before the handshake through the loopback carrier has completed, so no handshake initiation reaches the hub from it before the move. Known limit: after an uplink change the existing flow may send over the new uplink until the reopen. |
| W3 | one-tunnel-op | At most one tunnel operation runs at a time, never on the owner goroutine. In shadow mode nothing is ever written. |
| W4 | bounded-rotation | Flow opens caused by failures follow the back-off (30 s to 900 s), whatever the trigger. No open starts unless the last WAN check passed, made after the last uplink change the owner had seen. Known limit: the uplink can change between that check and the end of the open; the change then asks for the next open, which is checked again. |
| W5 | wg-is-optional | A tunnel failure of any kind makes only the `wg` path ineligible. It never stops the controller and never blocks probes, syncs or switches of the other paths. The one exception: a repair in progress may delay the confirmation of `wg` itself by at most 15 s. |
| W7 | carrier-no-data | Before a carried open moves the flow to the hub, no packet routed into the tunnel leaves through the carrier, whatever happens to ip rules, routes, the guard or the controller. |

### Throughput check

They apply when the config has a `speed` section ([plan](plans/speed-check.md)).

| Id | Name | Contract |
| --- | --- | --- |
| S1 | speed-is-optional | Without the section nothing is measured and the order is unchanged. A download never changes a path's health or ledger. |
| S2 | bounded-volume | The downloads started on one day never exceed the budget, also across restarts of the controller. The count lives in the state dir: where that is in RAM, a reboot starts it again. An unreadable or unwritable ledger starts nothing. |
| S3 | wired-only | No download starts unless the wired uplink was known to be up at the check made right before it. |
| S4 | proven-swap | TCP order changes only after `confirm` counting comparisons in a row under one key, and only in favour of the path that was measured faster. |
| S5 | always-a-path | A swap only reorders two TCP paths of one tier. It never removes a path from failover, never touches UDP or ctl and never leads to fail-open. |

## Liveness invariants

They hold once faults stop.

| Id | Name | Contract |
| --- | --- | --- |
| L1 | converges | With the Xray API healthy, the real override of every managed balancer equals its want, except in two bounded windows: (a) recovery: for at most three reconcile periods (15 s) after the last fault; (b) change: for at most one reconcile period (5 s) after the want itself last changed (fail-back, recovery, a new decision). Outside both windows a difference is a violation. The reported `actual` equals the real override whenever it is not empty; it is empty while a sync is writing that balancer (the fact is hidden), for that sync only. |
| L2 | leaves-direct | With the Xray API healthy and at least one VPN path passing its probe, the real TCP override leaves direct within the fail-open recovery bound of the ADR (first passing VPN test, plus one sync). |
| L3 | no-silent-hold | A want that cannot be written (tag refused, ordering hold, repeated RPC error, unreadable generation) raises one event per cause. The controller never waits silently. |
| W6 | wg-recovers | Once faults stop and the WAN works, the tunnel has a working flow without operator action, within: twice (the time to the next data probe of the path, at most the 600 s recovery interval or the 200 s handshake limit, plus one back-off step of at most 900 s), plus 120 s. Two rounds, because a first open may use the method that does not work here. |

## Deliberate holds

These follow from I1 and are not liveness bugs:

- TCP is written to a VPN tag only when TCP is already confirmed on a VPN tag, or UDP is confirmed on a VPN tag. While UDP cannot be confirmed, TCP stays where it is.
- UDP is written to direct only after TCP was read back as direct in the same sync.
- A balancer whose read failed is not written in that sync. The next sync retries.
- Facts from a sync whose final generation check could not be read are discarded: they cannot be tied to one Xray process.
