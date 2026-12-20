# ADR — wrt-priority v3, coordinated multi-WAN and VPN routing

**Proposed · 2026-12-20 · IPv4 first**

Use the [network failure model](network-failure-model-adr-20261220.md) to freeze
the fault scenarios and recovery gates before comparing implementations.

Coordinate uplink policy and Xray path selection in one planner. Delegate
exit discovery, ranking and switching to Tailscale. Observe the effective
exit and verify forwarding. Keep packet forwarding in Linux.
Replace mwan3 on a router only after the native backend
passes the migration gates below. Existing installations keep their current
behavior until explicitly enrolled.

This proposal extends the [v2 ADR](wrt-priority-go-controller-adr-20261215.md),
[state model](wrt-priority-v2-state-model.md) and [invariants](wrt-priority-v2-invariants.md).
It does not change deployed configuration. The first exit-management milestone
is [#37, exit-node failover](https://github.com/utri24/wrt-vpn/issues/37).
That work can ship with mwan3 still in control of the uplinks.

## 1. Why coordinate the decisions?

A router has Ethernet and a metered cellular backup. Both answer tracker
pings. The primary VPN server is unreachable over Ethernet but works over
cellular. The backup server still works over Ethernet. Today mwan3 sees two
working links and selects Ethernet. The VPN controller sees a failing path
without knowing which link it tried. It can penalize an otherwise healthy
transport or pay for cellular service when a usable unmetered route exists.

There is a second ambiguity. Several outbounds share a server. An outage at
the primary can make three paths fail together. Conversely, an exit node can
answer peer pings while failing to forward a single Internet packet. We need
to know what failed before deciding what to change.

The fleet has already seen three interactions that the new design must handle.

- [#33](https://github.com/utri24/wrt-vpn/issues/33) showed that a late service
  can miss initial interface events. Always enumerate current state at startup.
- [#34](https://github.com/utri24/wrt-vpn/issues/34) showed that a running
  daemon can have an empty table 52. Check local routing before blaming peers.
- [#20](https://github.com/utri24/wrt-vpn/issues/20) showed that shared
  outages can poison path histories. Keep shared failures out of path scores.

## 2. Route identity and scope

Describe a candidate by **uplink, transport, server and protocol**. Include
the address family in observations. Model dependencies explicitly.

| Outbound | Server | Required transport | Data protocols |
|---|---|---|---|
| `ts-exit` | Selected primary or backup exit | Tailscale and verified marked routing | TCP, UDP |
| `ts-nano` | Primary hub, regardless of exit | Tailscale to hub and VLESS | TCP, UDP |
| `proxy-welcome` | Primary hub | Vision | TCP, UDP where configured |
| `utri-ssh` | Backup relay | Leased SSH SOCKS session | TCP only |

The backup can provide Tailscale exit forwarding and SSH without running
Xray. Keep the public management listener separate from health monitoring.
Preserve existing per-router path order, last-resort semantics and control
rotation. Only configured combinations are eligible.

Support an ordered list of uplinks, including Ethernet, PPPoE, Wi-Fi station
and multiple cellular providers. Resolve logical interface names through
netifd. A reconnect can change the device, address or gateway without changing
the logical name.

**First release boundary.** One preferred system uplink for new ordinary
flows, one tailscaled instance, one global exit preference, separate TCP,
UDP and control balancers. Standby uplinks can carry explicitly bound checks.
An unselected exit can be pinged, but its forwarding through this tailscaled
cannot be verified until selected. A probe through an existing Xray connection
does not prove a different uplink works. Record the observed path or mark
attribution unknown. Defer simultaneous per-transport uplink steering, weighted
load sharing, bonding and multiple tailscaled instances.

## 3. Ownership and reconciliation

| Owner | Responsibility |
|---|---|
| netifd, protocol handlers and modem watchdog | Link lifecycle, DHCP, PPPoE, QMI, addresses, base routes and bearer recovery |
| Boot scripts | Establish management reachability and fail-closed exit policy before VPN traffic starts |
| Planner | Consume observations, compute eligible choices and schedule one change at a time across shared dependencies |
| WAN backend | Own only its reserved routing tables, marks, rules and nftables objects when native mode is active |
| tailscaled | Select an exit under the provisioned policy and react to network changes |
| Existing Xray commit layer | Apply and read back TCP, UDP and control overrides, preserving leases and generation checks |
| Linux | Forward packets, apply policy routing, NAT and connection tracking |

Use a single event loop with bounded workers. Read the actual state before
deciding, after each mutation, after a lost reply and on periodic reconciliation.
Keep desired, observed and forwarding-confirmed state separate. An expired
operation is unknown until read back. Never trust a cached selection after a
restart. Coalesce link events and serialize writes affecting the same traffic.
Ordinary safe path failover must remain available while Tailscale converges.

Every observation carries its start time, monotonic expiry, logical uplink and
link generation, peer, transport, protocol and relevant daemon generations.
Changing the selected exit invalidates pending `ts-exit` work for both protocols.
Changing the uplink invalidates results tied to the old route. Reject late
completions. Keep independent histories per candidate, retaining cooldowns
across reselection. Reset byte baselines on restart or counter regression.
Do not erase unrelated path history.

## 4. Health evidence and probe cost

Track link readiness, local routing, peer reachability, transport liveness,
forwarding and egress separately. Use the cheapest evidence that answers the
question. Never probe the full Cartesian product on a timer.

| Evidence | Proposed cadence | What it can establish |
|---|---|---|
| netifd events and route reconciliation | On change and every 10 s | Local prerequisites and unexpected drift |
| Xray outbound deltas, peer activity, socket progress where available | 10 s active, 30 s standby | Recent use, stalls and reasons to schedule a check |
| Private server-to-server observation | Every 5–10 s | Independent view of peer reachability and local readiness |
| Router heartbeat | 15 s idle active, 60–120 s standby, 3 s while suspect | Round-trip progress on the measured transport |
| Fresh connection and transfer | At most 5 min between checks on the active path, before stale promotion and on suspicion | Ability to establish and sustain a new flow |
| Independent external verification | Every 15 min and on contradictory evidence | Forwarding, destination reachability and egress |
| Full homepage, direct control and egress comparison | Acceptance and diagnostics | Whether the deployment achieves its user-visible purpose |

These are initial experiment settings. Jitter scheduled work, cap concurrent
probes and bytes per uplink, reserve capacity for failure confirmation, and
back off failed standbys. Keep SSH lazy. Do not start a relay solely to send
idle heartbeats. Keep the v2 owner heartbeat for fleet-watch separate from
network health.

**Passive evidence.** Only attributable bidirectional progress may suppress
an idle heartbeat. Exclude monitoring traffic where possible. Aggregate
counters, retransmissions, a recent handshake or activity on another protocol
cannot certify forwarding. Under uncertain attribution, keep probing. Set
hard freshness limits even on busy paths.

**Heartbeat semantics.** Prefer existing peer checks. When an application
heartbeat adds information, use an authenticated request and response with
a sequence number, fresh nonce and deadline over the intended path. Reject
stale, duplicate or wrong-peer replies. Bound response size and request rate.
A missed beat raises suspicion and triggers confirmation. A successful beat
on an established session cannot qualify a new connection or prove UDP health.

**Packet cutoff experiment.** Some observations are consistent with a freeze
after roughly 25 packets. The apparent 16 KiB boundary varies. Neither value
is a contract. Compare 32 and 48 short exchanges with a 64 KiB transfer and
the current [24–96 KiB range probe](../internal/probe/rangegen.go). Capture
outer packet counts in each direction on lab uplinks, accounting for
aggregation, retransmission, TLS and tunnel reuse. Measure fresh and existing
flows separately. Application writes do not map one-to-one to packets.

At one successful sample per minute the current mean 60 KiB body costs
84.4 MiB/day per active TCP path before overhead. A 64 KiB sample every
five minutes costs 18 MiB/day. Include handshakes, retries, controls, DNS,
heartbeat traffic and standby checks in measured totals. Reduce large probes
only if a side-by-side trial saves wire bytes without increasing missed
failures, false switches or time to recovery beyond agreed limits.

## 5. Independent witnesses and restricted access

The primary and backup monitor one another privately. Each reports its own
forwarding readiness and Internet check separately from its observation of
the other server. Include reporter, subject, sequence, observation age and
test type. Authenticate reports, expire them after three expected intervals
and reject replay. Serve only fixed checks to authorized peers. No public
probe listener or arbitrary destination forwarding is required.

| Router's observations | Backup's observation | Planner response |
|---|---|---|
| Primary fails, backup responds | Primary responds | Investigate this uplink or transport first |
| Primary fails, backup responds | Primary fails too | Suspect shared server failure, prioritize independent alternatives |
| Both peers fail | Unknown or stale | Check WAN, DNS, daemon and policy rules. Hold global changes without evidence |
| Primary responds, marked Internet probes fail | Either | Investigate forwarding separately from peer reachability |

A witness changes probe order and urgency. It cannot authorize a switch,
declare every dependent path dead or trigger direct fail-open. Both witnesses
can share a tailnet failure. To test forwarding through one exit toward the
other server, verify the destination actually traverses that exit. A tailnet
address or management exception can bypass it. Keep an independent destination
available when a server or the witness service is down.

Classify each uplink as unknown, down, restricted or usable for a given
purpose. A domestic control succeeding while several independent external
checks fail suggests restricted service. One failed site is insufficient.
Retain useful local connectivity, keep low-rate recovery checks and suppress
pointless peer rotation. A healthy metered link may still be ineligible for
VPN use. If all uplinks are down, preserve selections and suspend penalties.
On recovery, reconfirm the preferred path before moving traffic.

## 6. Selection and exit-node failover

Filter by safety, capability, configured cost policy and fresh evidence.
Prefer a working unmetered alternative before moving to metered service
unless explicitly configured otherwise. Within a tier, use configured uplink
and path order. Keep a working selection during the recovery hold. A confirmed
hard failure bypasses dwell. Re-evaluate only after observing the result of a
shared change. An uplink change may cause Tailscale to reselect an exit.
Reconcile both observations before attributing the result.

Retain v2 fail-open evidence rules. Exhaust eligible alternatives and require
independent path-failure and direct-WAN evidence. Local DNS faults, target
outages, missing telemetry, restriction alone or an unreachable witness do
not suffice. UDP cannot enter direct mode alone. An explicit Xray direct
decision never permits marked `ts-exit` packets to escape to WAN.

### Native exit selection and the revised scope of #37

Use [Tailscale recommended exit nodes](https://tailscale.com/docs/features/exit-nodes/auto-exit-nodes)
on eligible tailnets. The provisioning layer may explicitly opt a router
into `tailscale set --exit-node=auto:any`. The client tracks recommendations
as availability and network conditions change. A one-time suggestion or a
fixed peer preference does not enable tracking. Preserve existing manual
preferences by default. Check plan eligibility, client support and the
eligible exit pool before enrollment. Only enroll if every possible exit
is acceptable. Otherwise retain the fixed preference and report the gap.
MagicRoute is optional.

This replaces the proposed #37 peer polling, ordered candidate list,
preference writes, retry journal and fail-back timers. The controller never
runs a competing election or calls `tailscale set`. Automatic selection
does not promise primary-first ordering, a three-minute deadline or a
ten-minute fail-back hold. A lab client on 1.106.6 suggested the backup.
If strict ordering is required, retain manual selection until a suitable
native policy is verified. Record actual convergence times in the lab.

1. Provision the intended mode consistently across boot and bundle restore.
   Verify the tailnet lookup, marked table 52 lookup, marked unreachable
   and unmarked bypass with their effective masks and custom priorities
   before enabling automatic mode. A boot script must not overwrite
   automatic selection with the old fixed primary.
2. Observe the effective exit identity from daemon status separately from
   the configured preference. Follow that peer for `ts-exit` while
   `ts-nano` continues to use the hub. A relayed backup can be usable.
   Peer online state and recommendations alone never certify forwarding.
3. Reconcile on startup, link change, daemon restart, operator edits and
   periodic status refresh. Invalidate old results on exit changes. Check
   identity before and after a probe and discard ambiguous samples.
   If selection, rules or exit default are unknown, withhold qualification,
   report the cause and use other verified paths. Missing telemetry alone
   cannot authorize direct fallback. Leave local route repair to #34.
4. Reuse marked TCP and UDP forwarding checks and egress evidence after
   a change. Admit each protocol independently. If a responsive exit cannot
   forward, demote the affected Xray path and alert. Continue bounded
   rechecks even while another path carries traffic. Tailscale alone decides
   whether to change exits. Witnesses never trigger preference writes.

## 7. Native WAN safety contract

Keep netifd's baseline defaults, management host routes and emergency access
independent of the controller. Inventory all existing rule priorities, mark
masks, VPN capture, tailnet exceptions and custom routes before allocating
a disjoint namespace. Never flush shared rules or table 52. Never overwrite
unrelated mark bits. An unresolved conflict blocks activation.

- Maintain a validated per-uplink routing table with the current gateway,
  connected networks and source address. Bind tests to the intended link and
  verify actual egress. A test that silently uses another WAN is unknown.
- Classify new flows once. Preserve conntrack affinity, source address, NAT
  and symmetric replies for established flows, including inbound SSH. Keep
  operator access pinned independently of the default. Do not promise flow
  survival after an address disappears. Never globally flush conntrack.
- Prepare inactive tables and rules before exposing a new selection. Switch
  new-flow classification in one nftables transaction, read back and validate
  management and marked/unmarked lookups, then drain old state. Netlink,
  nftables and daemon writes are separate transactions. Journal phases and
  recover by inspecting live state after a crash. Retain the last verified
  configuration until the replacement passes.
- Install an independent, bounded rollback before a remote cutover. Loss of
  confirmation restores the previous owner and policy. procd restarts the
  controller. Kernel forwarding must remain usable while it is stopped.
  Reconcile boot, DHCP renewals, modem re-enumeration and firewall reloads.
- On a confirmed uplink change, coalesce reconnect requests and verify
  Tailscale recovery per [#11](https://github.com/utri24/wrt-vpn/issues/11).
  Preserve modem recovery when mwan3 hooks are removed. A failed tracker
  alone never resets the modem.
- IPv4 tests cannot establish IPv6 isolation. Block native enrollment where
  managed traffic can escape over an unverified IPv6 path. Require equivalent
  IPv6 policy and tests or an explicit, verified IPv4-only deployment.

## 8. Proposed configuration and operator visibility

Illustrative fragment only. The current v2 parser does not accept these new
fields. Durations below are seconds.

```json
{
  "uplinks": [
    {"id": "wired", "interface": "wan", "priority": 10, "metered": false},
    {"id": "cell", "interface": "lte", "priority": 20, "metered": true},
    {"id": "wifi", "interface": "wwan", "priority": 30, "metered": false}
  ],
  "routing": {
    "wan_backend": "shadow",
    "prefer_unmetered": true,
    "uplink_failback_hold": 300
  }
}
```

With this policy, unmetered Wi-Fi precedes metered cellular despite its
larger priority number. Use unique IDs, interface bindings and priorities.
Reject ambiguous configurations before making changes. Retain `tailnet_peer`
for the hub. Exit policy belongs in Tailscale provisioning. Without
uplink configuration leave existing WAN management untouched, including
routers that have no mwan3. Publish schema and bundle changes together.

Report per-link and per-peer state, evidence ages, costs, selected and
observed exits, forwarding confirmation by protocol, transition reason,
cooldown, pending writes, rollback and probe bytes. Preserve existing
state files, event cursors and alert contracts. Emit one confirmed transition
per change. Record shared outages once and keep individual evidence for
diagnosis. Label shadow decisions as simulated.

## 9. Rollout and acceptance

**Prerequisite.** Complete the [Xray-native routing and controller consolidation evaluation](xray-native-routing-adr-20261220.md)
before committing to a production backend. Observation and isolated trials
can proceed now. Use the results to assign responsibility
for probing and selection. Keep mwan3 unless a separate WAN trial proves a
replacement meets the safety contract.

| Stage | Deliverable | Gate |
|---|---|---|
| P0 | Baseline and dependency model | Measure wire cost, detection latency, false switches and existing failover under identical faults |
| P0 | Uplink observation and per-peer state | Fake-clock tests cover three uplinks, separate peer gates, DERP policy, changing device names and stale results |
| P0 | Passive evidence and heartbeats | Compare with current probes in shadow, including idle, busy, stale session, fresh-flow freeze and witness loss |
| P0 | WAN shadow planner | Compare recorded decisions with mwan3. Explain every divergence and show no route mutation |
| P1 | Native exit selection with existing WAN owner | Test #37 with primary unavailable, both down, healthy peer with broken forwarding, operator changes, stale results, daemon restart, reboot, recovery and no controller preference writes |
| P1 | Native WAN backend on a lab router | Prove exclusive ownership, crash recovery, rollback, flow affinity, management isolation and safe failover |
| P1 | Unattended lab soak | Exercise repeated WAN loss and return, metered restrictions, DNS faults, modem churn, blackouts, daemon restarts and upgrades |
| P2 | Per-router migration | Retire mwan3 only on validated profiles with operator approval and a tested return path |

In `mwan3` mode the existing WAN owner writes policy. In WAN `shadow` mode it
continues to write while the planner logs proposed changes. Global
`--shadow` always prohibits routing, preference, balancer and service
mutations. In `native` mode only the new backend writes WAN policy.

### Transfer of WAN ownership

The boot service and a procd-supervised rollback helper operate independently
of the planner. Serialize handoff and recovery under one exclusive lock.
Only the handoff helper can change the persisted owner. No hotplug script
may start a backend contrary to that record.

1. Save the old owner, configuration and enabled hooks. Include the
   netifd-only case. Stage inactive native tables and validate the baseline
   management routes. Arm a local rollback deadline before stopping anything.
2. Enter a journaled transition. Keep netifd's baseline defaults, management
   pins, VPN isolation and modem watchdog active throughout. Block managed
   traffic without a proven safe route during the gap. Defer the cutover if
   the interim policy cannot preserve management. Drain existing flows or
   schedule a maintenance window when mark mappings cannot be preserved.
3. Quiesce the old tracker and reconnect hooks and stop its policy writer.
   Verify withdrawal of its objects before exposing the new classification.
   Enable native event handling, enumerate links and reconcile missed events
   once. Keep the watchdog as the sole modem recovery owner.
4. Confirm route lookups, both management paths, fresh forwarding and
   symmetric replies from outside the router. Commit the new owner and
   disarm rollback only after confirmation.
5. On timeout, crash or reboot before confirmation the independent helper
   fences the new writer and its hooks, removes only staged or newly owned
   policy and restores the saved backend and hooks. With no previous
   policy manager it returns to the verified netifd baseline. On boot
   resolve an unfinished journal before starting either writer. Test a
   power loss at every phase, including during rollback itself.

Use fake-clock fault injection for every transition and lost reply, network
namespaces for route, mark, NAT and isolation checks, QEMU for boot and
settings-kept upgrades, and hardware for actual carrier and modem behavior.
On hardware verify both management channels independently, marked TCP and
UDP, unmarked WAN, exit identity and the full homepage with direct control.
Record an inconclusive control when direct access also works. A whitelisted
site proves only limited connectivity. Verify cleanup after fault injection.

Before native activation, publish the mark allocation, rollback protocol,
probe budgets, soak duration and measurable regression limits.
These are release gates. Keep v2's size and memory budgets and cross-build
requirements. No production rollout is implied by accepting this ADR.

## 10. Alternatives and consequences

- **Keep mwan3 indefinitely.** Lowest migration risk and still appropriate
  for simple deployments. Its independent tracker decisions cannot account
  for a server reachable only through a particular uplink.
- **Remove mwan3 immediately.** Avoids overlapping decisions but loses working
  affinity, reply routing and recovery before replacements are proven.
- **Probe every combination continuously.** Easy to reason about for a small
  matrix, expensive on cellular and impossible to verify concurrently through
  one global exit selection.
- **Use heartbeats alone.** Cheap but misses forwarding failures, blocked new
  connections and destination-specific filtering.

A unified planner can avoid redundant probes and isolate shared failures.
It also expands the impact of a controller bug. Independent boot routing,
exclusive ownership, read-back, bounded rollback and a reversible migration
are the cost of taking on that responsibility.
