# ADR — Xray-native routing and controller consolidation

**Proposed · 2026-12-20 · Development and lab only**

Use the [network failure model](network-failure-model-adr-20261220.md) to freeze
the fault scenarios and recovery gates before comparing implementations.

## Decision

Evaluate upstream Xray first. Use an exact commit from upstream `main` for
a separate development build. Keep the released firmware, existing image
pins and production routers unchanged. Require a reproducible failure of
an upstream feature before adding custom routing code.

This evaluation precedes implementation of the
[v3 routing proposal](wrt-priority-v3-routing-adr-20261220.md). Keep its
safety requirements and fault scenarios. Revisit which component owns
each decision once the experiments below have results. This ADR authorizes
neither a permanent fork nor removal of the standalone controller.

The gate applies to the production backend. Read-only instrumentation,
exit identity tracking, generation fencing, heartbeat measurements and
isolated prototypes are inputs to this evaluation and may proceed now.

## Context

The [v2 controller](wrt-priority-go-controller-adr-20261215.md) probes
outbounds, chooses TCP, UDP and control paths, then writes and reads back
Xray balancer overrides. It must handle lost replies, restarts and stale
observations across a process boundary. Xray already dispatches the traffic,
observes outbounds, tracks bytes and selects a handler for new connections.
Moving some decisions closer to the dispatcher could remove duplicated probes,
RPCs and reconciliation work. Moving a fault into that process could also
take every proxy path down at once.

We have two independent questions.

1. Can Xray make correct routing decisions under the fleet's failure model?
2. Can one executable reduce image or memory cost while preserving recovery
   and the existing CLI?

A smaller image is useful even if routing policy remains external. An
in-process strategy can be useful even if DNS still needs its own binary.

## Upstream baseline

Compare the existing [v26.11.9 image inputs](../image/pins.env) with
[development snapshot d19d06ff](https://github.com/XTLS/Xray-core/tree/d19d06ffaeff5fba72efdbbae80f9f4f0311453b).
Use full SHA `d19d06ffaeff5fba72efdbbae80f9f4f0311453b` for the first trial.
Track upstream changes in a scheduled compatibility job. Updating the
snapshot is a reviewed change. Never resolve a moving branch during an
image build.

| Upstream behavior | Consequence for the experiment |
|---|---|
| [Flat outbound settings](https://github.com/XTLS/Xray-core/pull/7505) | Render a separate, uniquely tagged outbound for each endpoint and credential set. Validate exact membership because selectors match prefixes. |
| [Multiplex moved under protocol settings](https://github.com/XTLS/Xray-core/pull/7364) | Check warnings and behavior as well as parser success. Exercise fresh and reused connections. |
| [BurstObservatory GET reads the body](https://github.com/XTLS/Xray-core/blob/d19d06ffaeff5fba72efdbbae80f9f4f0311453b/app/observatory/burst/ping.go) | Compare with ordinary Observatory and HEAD. A clean short response or wrong HTTP status can still mislead a delay check. |
| [Balancer selection and overrides](https://github.com/XTLS/Xray-core/blob/d19d06ffaeff5fba72efdbbae80f9f4f0311453b/app/router/balancing.go) | An override takes precedence over normal strategy selection. An empty selection can reach fallback. This does not retry each failed application connection. |
| [Splice statistics](https://github.com/XTLS/Xray-core/pull/7637) | Measure counter lag on active and low-rate flows before suppressing probes. |
| [Component assembly refactor](https://github.com/XTLS/Xray-core/pull/7612) | Prove that a custom build can register the required behavior without core edits. Do not assume a stable plugin API. |

Keep upstream's Go 1.27 build isolated from the controller's Go 1.24 module.
A combined executable needs a compatible toolchain for the whole build.
Use a separate integration module or build directory. Keep upstream
dependencies out of the standard-library-only controller module. Record
source revision, patches, toolchain digest, dependency checksums, build tags,
flags, target and binary hashes in the trial manifest. Build Linux MIPSLE
with `GOMIPS=softfloat` and ARM64. Verify the actual firmware binary includes
each required protocol and API.

## Ownership

| Component | Responsibility during evaluation |
|---|---|
| Xray | Outbound instances, traffic forwarding, native observations, and selection only for balancers assigned to it |
| Tailscale | Peer discovery, relaying and automatic exit selection where provisioned. The observer follows the effective exit as described in [v3](wrt-priority-v3-routing-adr-20261220.md). |
| netifd, mwan3 and modem services | Link configuration, WAN policy, connection affinity and modem recovery. Retain the current owner on single-WAN routers too. |
| External supervisor | Independent management checks, local routing and DNS evidence, control recovery, SSH leases, telemetry and any policy the native engine cannot safely express |
| procd and fleet-watch | Independent restart and liveness monitoring, including the case where the proxy process stalls |

No Xray extension may rewrite WAN policy, change exit preferences or take
ownership of management SSH. Keep the relay free of Xray. Treat server
witnesses as advisory. A peer ping does not certify Internet forwarding.

**One writer per decision.** Record the owner of each balancer in the
generated profile. Keep the TCP and UDP direct-mode transition under one
coordinator. In hybrid mode the supervisor alone owns the outer TCP and
UDP choices, including direct. Native groups may choose only among VPN
members behind a verified dispatch boundary. If the stock engine cannot
express that boundary, keep both outer balancers external and use native
observations only. An integrated trial must implement one coordinator
inside Xray for both transitions, with no external override writer.
Control can remain externally managed. Before testing native
selection on an active lab instance, stop the old writer for that scope,
clear and verify any persisted override in the current instance, and verify
the effective selection. If override state cannot be proved, use an isolated
instance. Never infer native behavior from a balancer pinned by v2.

Shadow comparisons use isolated listeners and simulated decisions. Global
`--shadow` cannot clear overrides, restart services, set preferences or
change live routing. Capture what each engine would have selected at the
same decision point. Distinguish probe traffic from user traffic.

## Candidates, in order of increasing maintenance cost

1. **Stock Xray.** Compare BurstObservatory GET with `leastPing` and
   `leastLoad`. Use a safe isolated fallback. Keep a working upstream-only
   configuration as the control for all later trials.
2. **Stock Xray plus a smaller supervisor.** Reuse native observations where
   they provide sufficient evidence. Keep v2's decision and commit logic
   for ordered failover, protocol-specific validation or lease coordination
   if needed. Measure observation freshness and API failure behavior.
3. **Custom assembly without upstream changes.** Attempt to register a
   strategy in a separate build. Document any inaccessible registration
   point or internal dependency that prevents this. A multicall executable
   is a separate packaging experiment and requires no strategy change.
4. **Minimal fork.** Only pursue a small patch when a failing fixture
   demonstrates a required gap, the external alternative is measurably
   worse, and the extension cannot be built against unmodified upstream.
   Keep the existing standalone design if none of these candidates passes.

### Candidate extension contract

A proposed `priority` strategy consumes an explicit ordered list of exact
outbound tags. Reject duplicates, missing handlers and unsupported protocol
combinations. Keep the current healthy choice until a higher-priority
candidate satisfies its recovery hold. Confirm hard failures independently
of ratio-based demotion. Apply dwell only to soft demotion. Suppress shared
outage penalties and reconfirm recovery before switching.

If required, extend Observatory with expected HTTP status and byte count,
transfer completion, independent UDP checks and timestamps for fresh versus
reused connections. Correlate passive progress with the actual outbound
and exit generation. A fresh TCP success cannot establish UDP health.
A probe that traversed a previous exit cannot qualify the new one. Use the
[v3 heartbeat experiments](wrt-priority-v3-routing-adr-20261220.md#4-health-evidence-and-probe-cost)
before introducing another background service.

Keep the hot dispatch path bounded. Read an immutable decision snapshot.
Never wait on network probes, a supervisor RPC or a retry timer while
selecting a handler. If evidence expires, expose uncertainty and follow
the tested hold policy. Never map an empty candidate list automatically
to `direct`.

## Safety and compatibility

Use the [v2 invariants](wrt-priority-v2-invariants.md) and
[state model](wrt-priority-v2-state-model.md) as the acceptance oracle.
For native selection, define a confirmed choice as the handler actually
selected for a new flow, correlated with an independent supervisor-side check of the
actual path and egress. On idle routers initiate a bounded synthetic flow
through the same policy. If attribution is ambiguous, keep the result
unknown and block promotion.
Expose pending, unknown and confirmed separately. A computed winner is
insufficient. Preserve the v2 meaning of override read-back wherever
overrides remain. Document any telemetry migration before activation.

- Preserve independent evidence for fail-open. A destination failure,
  restricted network, stale API, missing witness or local resolver outage
  alone must never expose managed traffic to direct WAN. UDP must never go
  direct alone. Keep marked exit traffic fail-closed in the kernel.
- Preserve management pins and unmarked WAN traffic across proxy restarts.
  A proxy crash must leave remote recovery and baseline routing usable.
  Preserve the SSH lease before selection and while old flows drain.
- Verify selection of new flows separately from survival of existing TCP
  streams and UDP associations. Report interruption on hard failures.
  Never claim session migration from a successful new connection.
- Retain the control socket, status, events, compatibility files, counters,
  boot and generation identifiers and endpoint-change notifications until
  every consumer has migrated. Keep controller liveness independent of
  successful data probes.

## Packaging experiment

The [current entry point](../cmd/wrt-priority/main.go) also serves
[DNS](fleet-dns-adr-20261216.md). Removing routing logic alone cannot
remove `wrt-priority2`. Compare separate binaries, a multicall executable
with separate procd processes, and integrated routing with independent DNS.
Preserve existing paths through invocation-name dispatch or wrappers. Test
all CLI subcommands, signals, process discovery, crash loops and upgrades.
Ensure an Xray restart neither stops DNS nor makes its bootstrap depend on
a working proxy.

Measure compressed image bytes, available overlay, cold start, peak and
steady proportional memory, CPU and flash writes on the same hardware.
A shared executable may save storage while retaining multiple Go heaps.
Keep the existing standalone size gate. Define a combined-image budget
before selecting a consolidated build.

## Experiment plan and acceptance

| Trial | Comparison | Evidence required |
|---|---|---|
| A | Pinned release versus pinned main | Parse every synthetic bundle profile, boot both images, exercise routing, stats and control APIs and reject ignored settings |
| B | v2 probes versus Observatory, Burst HEAD and GET | Same endpoint fixtures, per-protocol verdicts, missed failures, wire bytes, CPU, timing and false alarms |
| C | v2 versus native balancing | Recorded handler choices, ordered recovery, dwell, connection continuity and behavior when all candidates fail |
| D | Hybrid versus native priority prototype | Reproduce each remaining gap before writing a patch. Replay identical traces through both implementations |
| E | Separate, multicall and integrated builds | Compare resource measurements and independently crash and restart each service |
| F | Multiple Vision, XHTTP and Hysteria 2 instances | Verify exact tags, actual TCP and UDP payload delivery, isolation between servers and recovery when the underlying transport fails |

Include healthy idle and busy traffic, blocked fresh connections, silent
stalls after headers and mid-body, truncated and wrong-status responses,
UDP-only loss, DNS failure, server outage, a responsive exit with broken
forwarding, WAN blackout, cellular restrictions, daemon restart and lost
API replies. Reproduce the [#20](https://github.com/utri24/wrt-vpn/issues/20)
outage and the [#37](https://github.com/utri24/wrt-vpn/issues/37) exit
change while old observations are in flight. Test three uplinks and
multiple endpoints per protocol without requiring simultaneous exits.

Use fake-clock replay for policy, isolated integration tests for real
engines, QEMU for boot and upgrades, then a shadow lab run before active
testing. Before an active trial save the known-good image and settings,
verify management paths and arm an independent rollback. On failed
confirmation, restore the previous image or profile, restore the previous
writer and verify both management channels. Never run two writers during
rollback.

Publish the same workload, hardware, sample counts, median and p95
detection and recovery times, false switches, missed faults, wire bytes
and resource measurements for each candidate. Set performance tolerances
before testing. Reject any safety violation, missed mandatory failure
scenario, management regression or breach of the existing v2 liveness
bounds. Prefer the least complex passing option. Require a measured benefit
to justify consolidation. A failed trial is a valid reason to retain v2.

## Maintenance and next decision

If a fork wins, keep generic changes in a small reviewable patch series
against a pinned upstream base. Submit suitable changes upstream. Keep
fleet configuration and secrets outside the fork. Run the compatibility
suite on every upstream refresh, retain a build with no patches and track
security updates independently of feature work. Drop patches once equivalent
upstream behavior passes the same tests.

Before implementing the v3 backend, append a decision record with the
trial results, chosen owner for each decision, remaining custom code,
resource budgets, rollback evidence and unresolved limitations. Update
the v3 rollout accordingly. Until then, keep mwan3 and the v2 controller
as the operational baseline.
