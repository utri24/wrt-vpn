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

## Liveness invariants

They hold once faults stop.

| Id | Name | Contract |
| --- | --- | --- |
| L1 | converges | With the Xray API healthy, the real override of every managed balancer equals its want, except in two bounded windows: (a) recovery: for at most three reconcile periods (15 s) after the last fault; (b) change: for at most one reconcile period (5 s) after the want itself last changed (fail-back, recovery, a new decision). Outside both windows a difference is a violation. The reported `actual` equals the real override whenever it is not empty; it is empty while a sync is writing that balancer (the fact is hidden), for that sync only. |
| L2 | leaves-direct | With the Xray API healthy and at least one VPN path passing its probe, the real TCP override leaves direct within the fail-open recovery bound of the ADR (first passing VPN test, plus one sync). |
| L3 | no-silent-hold | A want that cannot be written (tag refused, ordering hold, repeated RPC error, unreadable generation) raises one event per cause. The controller never waits silently. |

## Deliberate holds

These follow from I1 and are not liveness bugs:

- TCP is written to a VPN tag only when TCP is already confirmed on a VPN tag, or UDP is confirmed on a VPN tag. While UDP cannot be confirmed, TCP stays where it is.
- UDP is written to direct only after TCP was read back as direct in the same sync.
- A balancer whose read failed is not written in that sync. The next sync retries.
- Facts from a sync whose final generation check could not be read are discarded: they cannot be tied to one Xray process.
