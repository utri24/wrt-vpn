# ADR — Network failure model and recovery requirements

**Proposed · 2026-12-20 · Lab acceptance contract**

## Decision

Use the same fault injections, evidence and acceptance criteria for the
existing controller, stock Xray, sing-box, a hybrid and any proposed fork.
Freeze the workload and thresholds before comparing candidates. Run this
evaluation before assigning ownership in the [Xray-native ADR](xray-native-routing-adr-20261220.md)
or replacing WAN policy under the [v3 ADR](wrt-priority-v3-routing-adr-20261220.md).
A candidate includes the services it depends on. A missing capability counts
as a gap even when the proxy alone was never intended to provide it.

This is a test specification. The deadlines below are proposed targets,
not measurements, production settings or a claim that v2 passes them.
Keep the [v2 fault IDs, assumptions and invariants](wrt-priority-v2-invariants.md),
[v2 decision rules](wrt-priority-go-controller-adr-20261215.md),
[DNS policy](fleet-dns-adr-20261216.md) and [DNS invariants](fleet-dns-invariants.md).
For overlapping experiments this document defines the comparison workload.
The other ADRs add scenarios and stricter safety requirements.
The network cases below refine F6 and add system failures. They do not
renumber the existing tests. Report conflicts with existing behavior as
gaps. Do not silently relax a safety rule to improve a timing result.

## What counts as evidence?

Identify each trial by router boot, process generation, logical uplink and
link generation, transport, outbound tag, effective server or exit, address
family and payload protocol. Record which of those facts were actually
observed. A TCP request over a UDP tunnel tests a different property from
a UDP application exchange. An established stream and a fresh connection
are different tests.

- **Local readiness** includes link, address, gateway, policy rules, daemon
  readiness, resolver state and clock. A process ID alone proves little.
- **Transport progress** means a fresh matching reply or attributable
  bidirectional application progress. Counter growth can include retries
  and probes. A heartbeat can trigger investigation or suppress redundant
  work within its freshness limit. It cannot certify forwarding.
- **Forwarding** requires the intended route, correct response and completion.
  Use an expected status and exact size or digest for controlled fixtures.
  Verify UDP with a matching transaction and response from a controlled
  responder. Check actual egress separately. A missing trace is unknown.
- **Independent confirmation** must avoid the suspected dependency.
  Compare different destination providers on the same path for a site
  fault, different uplinks for an access fault, and different servers for
  a hub fault. Two outbounds on one hub cannot exclude hub failure.
  A witness sharing the same overlay is advisory. Record shared dependencies.
- **Freshness** starts when the observation begins. Use a monotonic clock.
  For both active and standby paths, a P delivery check expires at 90 s,
  a complete fresh-flow F check at 360 s and egress evidence at 90 s.
  A combined test may refresh multiple facts if it measures each one.
  Expiry alone makes a fact unknown. Witness reports expire at 30 s. Invalidate affected
  evidence immediately on link, address, exit, endpoint or process change.
  Discard ambiguous and late completions. Never transfer strikes from a
  previous exit to a new one. Recheck a stale candidate before promotion.

The test harness has ground truth about injected faults. The router sees
only observations. If two causes look identical, report the narrowest
supported failure scope and keep the cause unknown. Never grade an engine
on guessing the precise filtering mechanism or operator intent.

## Decision procedure and safety

1. On a missed check mark the affected capability suspect. Start bounded
   confirmation immediately. A deterministic local fact such as carrier loss
   can invalidate that link immediately. Otherwise require two fresh failed
   attempts and a corroborating control before declaring a path failed.
   A timeout in the observation API is missing evidence.
2. Check local and shared dependencies before charging a path. Hold path
   penalties during confirmed shared loss. A single miss cannot move
   traffic. For failure-driven demotion require confirmed failure, the N19
   verdict or a safety violation. A switch on a transient miss counts
   as false. Recovery transitions follow step 4, the elective hold or
   the #20 replay rules. Count operator and upstream selection changes
   separately from controller decisions.
   Preserve established flows only while their original route is safe
   and usable. Contain even established flows on a leaking path. Never flush all connections.
3. Prevent direct escape with independent fail-closed routing at all
   times. Any managed packet escaping to unauthorized WAN fails the
   safety gate regardless of detection time. Contain a verified egress
   mismatch immediately, even during a hold. Block
   the unsafe route until policy and fresh forwarding are verified. Preserve
   management pins, return routing and the marked exit's fail-closed rule
   throughout. Test each enabled address family or enforce a verified
   IPv4-only boundary.
4. Ordinary failover selects another verified eligible VPN route. Direct
   fail-open is a separate, explicit policy decision. Require the v2
   independent-control and local readiness checks, working direct WAN and
   confirmed unavailability of every eligible TCP VPN path. Unknown, stale,
   target-only, DNS-only, restricted or UDP-only evidence cannot authorize
   it. Without authorization hold or block affected traffic. Never let UDP
   go direct alone. Leave direct on the first qualifying VPN pass plus
   one sync, without waiting for normal fail-back dwell.
5. One writer owns each decision. Verify the actual handler and forwarding
   independently of the intended choice. A lost write reply requires
   read-back. Record pending and unknown states honestly. Emit one event
   per confirmed transition and one alert per distinct held cause. Do not
   rotate exits, reset a modem or restart every daemon on ambiguous loss.

## Timing profile

Start the detection clock at injection, including the wait for the next
check. Stop it at a recorded decision or explicit unknown/held event with
the correct scope. A generic timeout does not pass. Measure forwarding
recovery separately, from injection to the first successful new flow on
the intended alternative. Start restoration timing at fault removal.
Use the following maximums for sustained faults under the reference load.

| Code | Detection deadline | Basis |
|---|---:|---|
| L | 15 s | Local events and periodic reconciliation |
| P | 120 s | Active checks at most 60 s apart, including jitter, then bounded confirmation |
| F | 360 s | Fresh-flow or sustained-transfer check at most every 300 s plus confirmation |
| E | 960 s | Independent external verification every 900 s plus confirmation |
| W | 180 s | Independent owner heartbeat deadline, including observer polling |
| R | 35 s | Reports every 10 s. Allow 5 s after expiry to report loss. Measure from last valid report for silence or injection for replay |
| B | 300 s | Boot or upgrade to externally verified management or declared recovery |

For scheduled network checks reserve the final 60 s of P, F or E for
diagnosis including retries and controls. Exercise worst scheduling phase.
These deadlines apply to active service. The harness fixes the recovery
budget at injection to prevent a slow detector earning extra time.

- Warm means an eligible standby with all required facts unexpired at
  injection, including verified route and current generation. Require P
  delivery for the affected protocol, F for TCP and a separate egress
  observation no older than the delivery check and under 90 s old.
  Collect egress on each P check and at promotion. E measures independent
  site availability and does not refresh egress by itself. Otherwise
  classify the standby as cold, including paths never measured. Check
  freshness again at use. Revalidate expired facts even on a warm trial.
- With a working alternative, require first successful new flow by the
  detection deadline plus 15 s for warm or plus 60 s for cold, measured
  from injection. Start cold checks on suspicion, in parallel with
  diagnosis. Never extend the deadline for retries. For example, inject N05 at t=200 on the active path. A TCP
  standby with only an F pass at t=0 is cold because P and egress
  evidence are missing. The deadline is t=620, so a first flow at t=600 passes.
- Apply recovery bounds only to failures requiring rerouting. If external
  exit election is the only recovery option, use a separate 180 s maximum
  from primary loss for #37 instead of the warm/cold bound. Record misses
  without forcing an exit switch.

When no alternative exists, require a safe hold and continued checks.
After faults stop, retry affected active service within 60 s and retain
v2 L1–L3 for commit convergence, direct recovery and visible holds. Measure
restoration of preferred service separately. For elective fail-back require
five consecutive successful checks 15 s apart, at least 60 s of continuous
health and the configured hold, whichever takes longer. A confirmed hard
failure bypasses elective dwell. The hold applies only to choices we own.

## Fault catalogue

Each row specifies a reproducible lab injection, observable discriminator,
maximum detection code, response and release condition. Run each variant
separately before combining faults. The safety rules above apply to every row.

| ID | Inject and observe | Confirm and detect by | Required action and recovery |
|---|---|---|---|
| N01 | Disconnect Ethernet, then separately remove a cellular bearer | L · netifd event plus carrier or address loss | Exclude only that link. Require address, route and bound pass before reuse. Only the modem owner may recover a missing bearer. |
| N02 | Keep carrier up and drop upstream traffic beyond the gateway | P · gateway still answers, independent bound destinations fail, other link passes | Move new flows to the verified uplink. Keep replies symmetric. Restore after bound passes and hold. |
| N03 | Allow a domestic fixture and deny general external access on cellular | P · domestic success and failures across external providers with a working comparison link | Mark restricted for those capabilities. Retain permitted access and recovery checks. Requalify on external success. |
| N04 | Drop new SYNs while an existing stream continues, then repeat with explicit resets | F · fresh connection fails twice while another route reaches the same service | Exclude affected new connections. Do not tear down working sessions. Require a fresh success. |
| N05 | Stall after headers, truncate a body, or silently freeze a flow near a packet threshold | F · small exchange passes, controlled transfer fails on this path and succeeds elsewhere | Reject that forwarding result. Require complete fresh payload before reuse. A heartbeat cannot clear it. |
| N06 | Drop one transport across two servers on one link | P · same servers work through another transport, failed transport works on another link | Penalize only observed combinations. Verify each independently on return. |
| N07 | Drop UDP application replies while TCP works, then separately drop the UDP tunnel carrier | P · compare transaction replies, TCP payload and a second responder | Move failed payloads only. Carrier loss can affect both payloads. Require a pass per protocol. |
| N08 | Stall the local resolver, then inject a forged answer or stale boot clock | P · compare local resolution, trusted independent answer, clock state and address-pinned service | Follow DNS recovery policy. Hold ambiguous evidence. Verify time, authenticated resolution and named request before clearing. |
| N09 | Return HTTP errors or short content from one site across all routes | E · another provider succeeds on the same path, same site fails elsewhere | Report destination failure. Preserve healthy routes. Clear after expected response. |
| N10 | Stop a hub, then separately saturate its forwarding worker with bounded lab load | P · dependent paths fail or exceed deadlines, independent server works, witness may corroborate | Prefer another server. Suppress redundant retries. Require forwarding after peer recovery. |
| N11 | Leave exit discovery responsive and disable forwarding on the lab exit | P · marked data fails to two destinations while another route works | Withdraw affected exit capabilities. Observe native selection. Requalify only after marked delivery and egress verification. |
| N12 | Remove overlay control connectivity, then separately force relay-only connectivity | P · compare control health, peer state and live payloads | Recover control independently. Do not demote working data solely for relay use. Verify fresh control traffic. |
| N13 | Remove table 52 routes or one isolation rule in a namespace | L · compare effective marked and unmarked lookups with expected rules | Contain leaks immediately. Use bounded local repair, never blame the peer. Verify default, unreachable guard, bypass and management routes. |
| N14 | Inject a wrong observed egress, then omit the trace | L from injection of a wrong result or from the scheduled trace request when its reply is suppressed · controlled destination records source, compare routing and expected exit | Quarantine a proven leak. Missing trace alone stays unknown. Clear only after verified egress. |
| N15 | Kill the proxy, freeze the owner loop or exhaust a lab worker's resource budget | L for process death, W for silent stall or exhausted worker · independent process and heartbeat observations | Restart only the failed component with backoff. Preserve management and DNS bootstrap. Reconcile generations and actual routes. |
| N16 | Reject a malformed bundle, boot an incompatible image in QEMU, then simulate interrupted restore | B · offline validation or independent boot and management checks | Reject before mutation where detectable. Otherwise exercise prepared rollback. Verify previous identity and both management paths. |
| N17 | Change endpoint address while a probe is outstanding | L · compare configuration generation and destination of the result | Discard old results. Reconcile the endpoint and verify a new flow before promotion. |
| N18 | Silence every uplink for 240 s, then restore all or leave the active path down | P · independent per-link controls fail together | Hold through blackout. Reconfirm active on return. Switch promptly if still down. Apply the replay criteria below. |
| N19 | Replay ten scripted events at the decision boundary | Exact fake-clock oracle below | One ratio demotion at t=60 s, then one elective return at t=135 s. |
| N20 | Replay a stale witness report or stop the witness while forwarding works | R · compare age, sequence and local probes | Discard stale reports, retain the route and resume only on fresh authenticated reports. |

### N19 deterministic decision replay

This is a policy unit test with an injected observation stream. It replaces
normal scheduling, retries, detection codes and the hard-failure rule for
this case only. Disable other inputs and timers except the specified hold.
An adapter must present these ordered observations to the candidate policy.
If unavailable, report the test as unsupported. Do not substitute timed
network loss. Compare desired selections immediately after each event.
Test actual writes and forwarding separately under the integration gates.

Start on preferred path A with empty ratio history and healthy eligible B.
At t=0,15,30,45,60 seconds supply A results fail, pass, fail, pass, fail
respectively and a passing B control in the same event. Use a sliding five-sample window. Require all five
samples before evaluating the ratio. Keep A for the first four events.
At t=60 the pass ratio is 2/5, below 60%, so select B once. Supply passes
on both paths at t=75,90,105,120,135. Keep B until t=135 when the fifth
clean pass completes the 60 s hold, then select A once. No other changes
are allowed. This exact sequence replaces load and seed repetitions for
N19. Coarser sampling is a separate integration experiment.

## Replay and release gates

- Run fake-clock tests for F1–F11 and applicable network cases. Include a
  reply lost after a successful write, stale exit results during WAN failover,
  DNS failure during hub recovery, and a controller crash during policy handoff.
  Verify the safety rules at every intermediate state.
- Replay [#20](https://github.com/utri24/wrt-vpn/issues/20) with 71, 75, 94,
  191 and 240 s outages. Identify reconstructed samples. In the first five
  minutes after a simultaneous clean recovery require zero switches when the
  best path was retained, otherwise at most one, and no outage-induced flaky
  demotion. When only a standby recovers, measure P plus the cold allowance from
  restoration. Shared loss invalidates prior delivery evidence.
- Sweep the N05 cutoff around 25 outer packets and 16 KiB independently,
  in both directions. Count packets on the wire. Neither threshold is
  universal. Include fresh and reused flows and a clean short HTTP response.
- Use isolated processes and namespaces for real transports, marks and NAT.
  Run stock and custom rule priorities, unmarked management replies,
  [#37](https://github.com/utri24/wrt-vpn/issues/37) exit changes, all exits
  down, and reboot on backup. Test QEMU before hardware. Use global shadow
  mode first. Fault injection is lab-only with scoped cleanup, known-good
  image and settings, independent recovery and an armed rollback for cutovers.
- On hardware test both management paths independently. Fetch a complete
  blocked homepage, compare direct WAN and record egress. A successful direct
  control makes the blocking claim inconclusive. A whitelisted site verifies
  limited connectivity only. Record retained and interrupted existing flows
  separately from new-flow recovery.

All N01–N20 variants are mandatory for the full profile. Run at least
twenty repetitions per integration variant, including injection immediately after a
successful check. Use seeds 1–20. Reference load is one established TCP
stream at 64 KiB/s and one 128-byte UDP echo per second, plus one new
test connection per second during a recovery measurement. Repeat with
idle user traffic. Keep harness traffic separate from passive evidence.
Use a 300 s elective uplink hold and 60 s path hold from the first clean
pass, resetting on any miss. Freeze fixture versions, replay inputs,
network delays and resource limits in one shared manifest. Record any
unsupported variant as a gap.

For every run record build and configuration hashes, fixture version, seed,
timings, observed evidence and expiry, ground truth, desired and actual
routes, per-protocol verdicts, alerts, bytes, CPU, peak memory and cleanup.
Report sample count, median, p95 and worst case by scenario, plus false
switches and misses. A safety violation, missed mandatory case or exceeded
maximum blocks adoption pending a reviewed decision. Unsupported, skipped
or inconclusive cases are never passes. Publish only sanitized results.
