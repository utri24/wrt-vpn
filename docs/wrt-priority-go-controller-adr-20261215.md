# ADR: wrt-priority v2, a lazy-probing path controller in Go (2026-12-15)

- **Status:** Accepted (2026-12-15). Implementation may start: the Go skeleton, config, single-owner scheduler, API client, telemetry types and fake-clock tests. **Lab active mode is blocked** until the release gates below are closed (revision 3 review, #22).
- **Revision 3 (2026-12-15):** second design review and observability requirement addressed (#22 comments 2 to 5)
- **Revision 4 (2026-12-16):** the fail-open evidence rules of section 4 (failure classes, fail-open, residual risk), the ctl start and cancellation rules of section 6, the alert list of section 7 and the tests of section 10 follow the fail-open simplification, accepted after the R3 lab rows e and e2 failed twice. Release gate 1 is restated by it: its text above is the 2026-12-15 wording.
- **Revision 5 (2026-12-17):** the commit layer was rebuilt around typed balancer facts and one sync transaction that does every Xray balancer RPC. Sections 6, 7 and 10 are corrected where they described the old commit layer. The contracts are in [the invariants](wrt-priority-v2-invariants.md), and the states are in [the state model](wrt-priority-v2-state-model.md) (sections 06 to 09 and 11).
- **Release gates** (closed by tests and lab evidence, not by another design round):
  1. **Fail-open evidence policy.** A destination outage (all targets time out or reset), an unreachable tailscaled LocalAPI, or a local `ssh` launch error must not count as confirmed path unavailability. Path failure must be confirmed by an independent control destination on another provider, and a failed gate RPC must be backed by process or interface state. UDP never triggers fail-open on its own; it follows TCP fail-open. Residual risk is documented.
  2. **Egress and UDP semantics.** Application reachability, the egress leak check and outbound attribution are separate results, each with its limits. Connection reuse is checked on every probe. A missing or malformed trace is unknown, not a leak. Kernel routing is checked separately (for example the `ts-exit` mark route). UDP health is defined by a DNS query that also returns the egress IP (for example `whoami.cloudflare` CH TXT on 1.1.1.1).
  3. **`utri-socks` lifecycle.** One session with counted consumers: TCP selection, coordination, in-flight probes, the daily check, and draining existing flows (open sockets to `127.0.0.1:1088`). Forced disconnect only after a bounded drain. Reconciliation after a controller crash or restart, with no competing processes. No parent-death kill: a controller crash must not cut flows; the session is adopted on restart.
  4. **Control plane.** A fast control-health signal verified on Tailscale 1.96.4. Proof that switching `priority-ctl` produces a new coordination connection within a bounded dwell. Defined behaviour when every rotation step fails, at startup, and for last-good across restarts. Shadow mode never owns `priority-ctl`; `xray-ts` moves to `ctl-in` only when v2 goes active.
  5. **Monitoring identities.** Separate boot, controller-instance and Xray-generation identities. The event cursor is keyed by router, controller instance and sequence. Ring overflow and sequence gaps are reported. Xray byte deltas restart from a new baseline after an Xray restart. A fixed heartbeat deadline, written atomically and never blocking the owner. Probe bytes are reported separately from aggregate outbound bytes.

  Also from that review (P2):
  - The 120 s failover test includes gate, discovery ping, `utri-socks` start, worker limits and API time.
  - The Vision-to-Tailnet bound is restated from the actual schedule (600 + 3 x 12 + 2 x 15 = 666 s before overhead).
  - Rollback regenerates configs with the current endpoint address.
  - CLI and endpoint-push failures are defined for when the daemon or socket is missing.
- **Date:** 2026-12-15
- **Issue:** #22 (design review in the issue comments). Related: #26 / PR #28 (`ts-exit`), #21 (rotation), #12 (evidence), #29 (The hub ports), #30 (capture), #32 (bulk direct), #34 (on-demand management reverse SSH, out of scope here)
- **Scope:** the per-router controller that picks the Xray `priority-tcp` / `priority-udp` outbound (and the `priority-ctl` coordination balancer) on all active routers, plus its on-demand `utri-socks` session and its telemetry. Management reverse SSH is not part of it (see section 3).

For every controller state and transition as implemented, see the [v2 state model](wrt-priority-v2-state-model.md).

## 1. Context

`wrt-priority` today is a BusyBox ash daemon
([template](../tooling/templates/wrt-priority/wrt-priority)). Every
60 s it downloads 64 KiB through every outbound, keeps a 10-sample `o`/`f`
history per path and moves the balancer override through `xray api bo`.

Why it has to change:

- **Probe evidence.** Every router sends a fixed-size download through every
  path every minute, including paths nobody uses. For an idle Vision path,
  the probe is the only traffic: a new REALITY handshake to the hub IP
  every minute from six routers, four of them behind one NAT
  (192.0.2.254). When Vision is blocked, the same probes become repeated
  SYNs to a banned IP from our subscribers' addresses. A probe through
  `ts-exit` rides inside a WireGuard flow that already carries user traffic
  and shows almost nothing.
- **The new path order** (#26) puts the Tailnet first. The current code
  demotes both Tailnet paths below `utri-ssh` whenever the peer is on DERP,
  so a hub IP block (TCP blocked, Tailscale UDP still alive, see
  IP block probing)
  would push every router onto the relay.
- **Defects found in review (#22):**
  - Probe ports are derived from the position of a tag in `TCP_TAGS`. A reorder without matching inbounds measures one outbound and credits another. An endpoint push from a stale template caused exactly this on 2026-12-15 (measurements on the #26 branch).
  - The history has no "no new observation" state. A skipped probe either repeats an old result or counts as a failure.
  - Tailscale coordination goes `tailscaled → xray-ts → priority-tcp`. With `ts-exit` selected, coordination depends on the tunnel it maintains. Today it recovers only because the `ts-exit` probe fails and the controller moves away.
- **The shell is at its limit.** Per-path timers, parallel candidate tests, back-off and timestamped state are hard to write and test in ash. Each cycle forks `curl`, `tr`, `awk`, `jq` and two `xray api` calls, and each `xray api` call starts the 34 MB xray binary.

Field facts this design relies on (2026-12-15):

- All six routers have a direct Tailscale path to the hub after moving tailscaled off port 41641. DERP now appears mainly right after an IP rotation, at about 0.4 MB/s.
- isp-a direct-WAN check (lab1, lab2, prod-d, prod-c; egress 192.0.2.254): meduza.io passed 1/3, 3/3, 1/3 and 2/3 full loads. linkedin, x.com, instagram, rutracker and youtube failed on all four. TSPU is leaking some flows, not lifting blocks.

## 2. Decision

Replace the shell daemon with **wrt-priority v2**, a single static Go binary
running outside Xray and driving it through the gRPC API. v2 keeps the
balancer model and the files external tools read. It changes when and
what it probes:

1. **Probe only the active path**: every 60 s (+-10% jitter), and every 15 s while the path is degraded or right after a switch.
2. **Do not probe standby paths.** On failover, test the candidates in parallel, once, and switch to the highest one that passes.
3. **Gate Tailnet paths with Tailscale's own state**, but only to reject paths that cannot work. A gate never proves that data flows and never blocks discovery of a working path.
4. **While on a fallback, test every eligible higher path** that is not in back-off, in parallel, at a state-dependent cadence. Switch back after a short burst of passing tests.
5. **Fail open to `direct`** only when every VPN path shows a path failure. Return to the VPN on the first passing VPN test.
6. **Run HTTPS probes with `curl`**, using random Range sizes against blocked targets, through one authenticated probe inbound, and verify the egress identity of each probe.
7. **Own the `utri-socks` SSH session** and run it on demand instead of 24/7.
8. **Report state and events by pull**, so that fleet-watch can monitor without routing ever depending on monitoring.

## 3. Path model

TCP order on all routers (per-router config may drop paths it lacks):

| # | Tag | Transport | Gate (rejects only if) | Notes |
| --- | --- | --- | --- | --- |
| 1 | `ts-exit` | `freedom` marked into Tailscale table 52, the hub exit node | tailscaled unreachable, `BackendState` not `Running`, or peer absent from the netmap | Primary |
| 2 | `ts-nano` | VLESS over the Tailnet to `100.64.0.1:15443` | same as `ts-exit` | Spare for exit-node routing failures (ip rules, the hub forwarding) |
| 3 | `proxy-welcome` | VLESS REALITY Vision to the pushed the hub IP | none | The hub IP can be rotated, so spend it before the relay |
| 4 | `utri-ssh` | SOCKS5 over SSH to the relay | the controller can establish the `utri-socks` session within 10 s | Last resort: shares its IP with the management channel |
| 5 | `direct` | WAN | none | Fail-open only, never chosen while any VPN path passes |

The UDP chain is `ts-exit -> ts-nano -> proxy-welcome -> direct`. `utri-ssh`
has no UDP, and v2 refuses a config that lists it there. XHTTP `:8443` leaves
the chain: it shares the hub IP with Vision and was blocked together with
it.

**DERP policy.** When Tailscale reports the hub peer as relayed, the
Tailnet paths move below `proxy-welcome` but stay above every tag in
`last_resort` (default `["utri-ssh"]`). A slow DERP path still beats putting
users on the management IP.

Failure domains, for test design:

| Failure | ts-exit | ts-nano | Vision | utri-ssh |
| --- | --- | --- | --- | --- |
| Tailnet down | fails | fails | independent | independent |
| Exit-node routing broken | fails | may work | independent | independent |
| The hub offline | fails | fails | fails | independent |
| The hub IP blocked (TCP) | DERP / may work | DERP / may work | fails | independent |
| The relay down | independent | independent | independent | fails |

### utri-socks lifecycle (on demand)

The controller owns the `utri-socks` SSH SOCKS session
(`ssh -N -D 127.0.0.1:1088 <router>-socks@203.0.113.10`, with the router's
existing keys and `known_hosts`) instead of a 24/7 procd session. Six home
IPs holding long-lived sessions to one cloud-hosted IP is the pattern TSPU
post-analysis is suspected to look for (#34).

| Event | Action |
| --- | --- |
| First failure of the active path, when `utri-ssh` could be a candidate | Start the session at once, in parallel with the confirmation probe (pre-warm) |
| `priority-ctl` rotates coordination onto `utri-ssh` (section 6) | Start the session |
| `utri-ssh` is active for TCP or for `priority-ctl` | Keep it |
| Fail-back from `utri-ssh`, or a false-alarm first failure clears | Stop it after 10 min |
| Once a day (jittered) | Verification session: start, one probe of at least 24 KiB through it, stop |

The `utri-ssh` gate is "the controller can establish the session within
10 s". The daily check replaces the old open question about a rare keep-alive
test for the relay. Existing SSH back-off and jitter rules apply to start retries.

Prerequisite: split prod-a's combined `-R` + `-D` session, so that `-D`
can be started and stopped on its own.

**The management reverse SSH (`reverse_ssh`, `-R 127.0.0.1:24xx`) is not
managed by the controller.** Management must work when the controller, Xray or
the data plane is broken, so it gets its own supervisor (#34, section 9). The
supervisor may read the controller's `state.json` as one of its triggers
(fail-open, or on `utri-ssh` for a long time).

## 4. Health model

**Invariants.** They are explicit requirements, and the tests in section 10
are written against them.

1. **An eligible, working path never stays undiscovered** because of missing, stale or negative history.
2. **The control plane recovers independently of data-plane observations** (section 6, `priority-ctl`).
3. **Monitoring and probe-infrastructure failures never trigger fail-open.**

**Observations.**

- **Results.** Each probe produces one observation `{path, class, ok|fail, reason, at, bytes, duration, generation}`. Only real probes create observations. A path nobody probed has state `unknown` with the age of its last result, and that never counts as ok or fail.
- **Freshness.** A result older than `max_age` (default 120 s) is never enough to choose a path. A candidate is chosen only after a test run at decision time.
- **Generations.** Each observation carries the Xray generation it was taken in (section 6). A result from an older generation is discarded.

**Failure classes.** Each failed probe gets one class. In a decision round
each member then gets a verdict from its newest result (rules in the
simplification document, `memberVerdict`).

| Class | Evidence | Member verdict | Effect |
| --- | --- | --- | --- |
| path | proxy CONNECT, TLS or connect timeout, or reset, beyond Xray; every `utri-socks` acquisition failure (host key, remote, **local launch errors too**) | down | counts against the path |
| unknown (TCP) | the probe ended without a verdict: killed by the 12 s budget, no output, unmapped exit code | **down** | counts against the path, like a path result; the router checks below tell a local fault apart |
| target | an HTTP response came back through the tunnel with the wrong status or size, so the transport works | alive (down if the path is misrouted: kernel route missing or a sticky egress leak) | the path keeps its state; alert; try the next target; blocks fail-open |
| local | curl exec error, `127.0.0.1:19150` refused, Xray API down, `TestRoute` or outbound-validation mismatch | no evidence | hold the current selection; alert; blocks fail-open |
| unknown (UDP) | `udp-timeout` | no evidence | counted by the UDP timeout rule only; never path evidence |

Egress identity (section 5) failing, for example a WAN leak, is a path failure
for that path.

**Active path.** It is demoted after `fail_streak` (2) consecutive path
failures, or when its pass rate is below `flaky_ratio` (60%). The ratio
needs at least 5 samples, and results older than 15 min drop out of it, so
one early failure cannot give a 0% rate that bypasses the two-failure rule.

**Failover.** At the first failure of the active path the controller starts
two things in parallel: the confirmation probe (15 s later) and the tests of
all candidates whose gate passes (bounded by `max_parallel`, default 4). When
the confirmation fails, the switch goes to the highest-ranked candidate that
passed. A failover round does not take the first passing candidate while a
higher-ranked testable candidate still has no result: it waits for that
candidate for one probe budget plus 3 s from the dispatch, then takes the
best passing one. A confirmation that returns a target-class result (the
transport is alive) or a local one closes the round with an alert
(`confirm-transport-alive`, `confirm-local`); it never loops. If no
candidate passes, it fails open (below).

**Fail-open.** After a failed confirmation with no passing candidate, the
controller decides on the member verdicts and on three router checks. Every
VPN path whose gate passes is tested at decision time, **ignoring back-off**
(a `utri-socks` session that is down is brought up at once, not at its next
back-off retry), and a gate rejection (tailscaled down, not `Running`, peer
absent) counts as down. The decision, in order:

1. any member up: switch to it;
2. any member still pending: wait (bounded by the probe budget and `utri.ready_timeout`);
3. **router check X or I failed: hold, `local-down` alert** (X: the last successful Xray balancer read is at most 15 s old in this generation; I: a TCP probe in this generation reached the local probe inbound, by proxy CONNECT 200, any HTTP response or a budget kill, within 60 s). A wedged Xray or a dead probe inbound is not a path outage;
4. any member alive (target class) or with no evidence (local class): hold, `fail-open-blocked` alert;
5. direct-WAN check W (a 6 s request outside the VPN, run only here): stale means run it and wait; failed means hold with `wan-down` (a dead router uplink looks like silence on every path);
6. otherwise `direct`, UDP following.

A held decision restarts every 15 s. When the selected path has been
confirmed down for 120 s and the net is still not in fail-open (and the WAN
check has not failed in the last 2 min), the controller raises
`selected-down-held` with the per-member verdicts and X/I/W, at most once per
10 min. The TCP selection is never silently stuck on a dead path. A target
failure keeps the path and raises an alert. A broken monitoring or probe setup
still never pushes users onto the WAN: it shows as router-check failure or as
no-evidence members, and pages.

**Leaving fail-open on the first passing VPN test is a deliberate
exception to the 3-pass fail-back rule.** Direct exposes user traffic to the
ISP and fails for blocked sites, so any VPN path that passes is strictly
better than staying. A flap back to `direct` needs every path to fail again
(two fails plus parallel candidate tests), which bounds the flapping.

**Recovery.** While on path N, at each recovery tick the controller tests
**every eligible higher path not in back-off, in parallel** (at most three
paths, and the Tailnet ones run inside the existing WireGuard flow). A
persistent `ts-exit` failure therefore never hides `ts-nano`. After the first
pass, a path runs a burst of `failback_burst` (3) tests `failback_spacing`
(15 s) apart, and the controller switches to the highest path whose whole
burst passed.

**Back-off.** A non-Tailnet path that keeps failing its recovery tests backs
off from 10 min, doubling up to `backoff_max` (1 h). It exists so that a
blocked Vision does not keep sending SYNs to a banned IP from our subscribers'
addresses. **Tailnet paths never back off.** The back-off resets on success,
on endpoint push or the hub IP rotation (a new IP gets a fresh chance), and on
SIGHUP.

**Cadence by state.**

| State | Test cadence |
| --- | --- |
| Normal, on the primary | active path every 60 s, +-10% jitter |
| First failure or just after a switch | active path every 15 s, no jitter |
| Fail-open | all eligible candidates every 15 s for 5 min, then every 60 s |
| On `utri-ssh` | higher paths every 120 s |
| On `ts-nano` (recovering `ts-exit`) | higher paths every 120 s |
| On Vision | higher paths every 600 s |

When the cached tailscaled view shows the hub peer going from relayed (DERP) back to direct while a net's selected path is not a Tailnet path, that net's recovery tick runs at once (the Tailnet paths rank above the selection again; the normal 3-pass, 15 s burst rules apply), at most once per net per 60 s, so a DERP episode costs about 90 s instead of up to 12 min.

**Timing semantics.**

- Jitter (+-10%) applies only to the normal interval. Fast and recovery intervals have none.
- Each probe has one shared budget of 12 s across all its targets (v1 semantics), not 12 s per target. curl applies `-m` and `--connect-timeout` per transfer, so each transfer is budgeted on its own: the trace transfer is capped at 2 s (`probe.PlanAttempt`) and a later target attempt starts only if its connect phase still fits.
- Intervals are measured from the completion of the previous probe.
- Worst case, with a failure right after a passing probe: 60 x 1.1 + 7 s (a silent path) = 73 s to the first observed failure, plus 15 + 7 s to confirm, plus the 6 s WAN check, about 101 s to `direct` (planner test `TestWorstCaseFailoverTimingWithinBudget`). Tests use the worst-case jitter and timeouts.

**Targets** (acceptance limits, measured in tests):

- **failover complete: <= 120 s** (this includes detection);
- fail-back guarantees apply **only to eligible paths outside back-off**:
  - from `utri-ssh` or `direct` to a Tailnet path: <= 6 min after recovery (Tailnet paths never back off, cadence 120 s plus the burst);
  - from Vision to a Tailnet path: <= 12 min (600 + 3 x 12 + 2 x 15 = 666 s plus overhead);
  - to Vision: up to its back-off cap plus the test burst (an endpoint push or IP rotation resets the back-off).

**Gates.** A gate only rejects paths that cannot work. It never selects.

- **Tailnet paths:** tailscaled LocalAPI `/localapi/v0/status` over the unix socket. The path is rejected only if tailscaled is unreachable, `BackendState` is not `Running`, or the peer is absent from the netmap (`InNetworkMap` false).
  - A zero or stale `LastHandshake` means **unverified** and the path stays eligible. Tailscale removes idle peers from WireGuard, and then the timestamp is zero (`ipn/ipnstate/ipnstate.go`). A gate that required a recent handshake could keep the controller off a healthy path indefinitely.
  - Before a data test on an unverified path, the controller sends a LocalAPI disco ping to start path discovery. The data test then brings up the WireGuard session.
  - `CurAddr` / `Relay` give direct vs relayed. The peer `Online` flag is not used, because it comes from the coordination server.
- **`utri-ssh`:** the controller can establish the `utri-socks` session within 10 s (section 3).

**Residual risk (release gate 1, restated 2026-12-16).** Fail-open needs
every member down and the router alive: Xray API answering (X), the probe
inbound answering (I) and the direct WAN answering (W). Silence on a TCP probe
counts as down, so a network that needs more than 12 s per probe fails open;
watch the probe duration distribution in shadow. A wedged Xray that answers
CONNECT but stalls every outbound looks like all paths down, but direct goes
through the same Xray, so nothing is lost, and X catches a fully hung Xray. A
simultaneous outage of both target providers and the control provider through
every path is indistinguishable from dead paths and fails open (accepted).
`utri-socks` acquisition errors, including a missing `ssh` binary or an
unreadable key, count as down for fail-open (owner decision 2026-12-16): a
session that cannot be brought up carries no traffic. The local cause is still
reported (`acquire-local-error` event, `utri-local-error` alert). The probe
budget is per transfer (the Range transfer, then a trace transfer capped at
2 s), so a silent path ends in about 7 s with curl exit 28 instead of running
into the 12 s kill, and the second target is skipped when its connect phase
no longer fits.

## 5. Probes

- **One probe inbound.** Xray gets a single HTTP inbound, `probe-in` on `127.0.0.1:19150`, with one account per path (`probe-<tag>`, a fixed non-secret password; the inbound listens on loopback only). Each account is routed by a `user` rule to its outbound. A final `inboundTag: probe-in -> blackhole` rule makes a missing mapping fail closed instead of silently measuring the balancer. The Xray HTTP inbound sets the session user from `Proxy-Authorization` (Xray-core `proxy/http/server.go`, v26.11.9). `:19150` does not collide with the v1 per-tag probe ports (`19100` to `1910x`), which stay untouched during the transition (section 11).
- **Self-check.** At start and after every detected Xray restart, v2 calls `RoutingService/TestRoute` with `InboundTag=probe-in` and `User=probe-<tag>` for every path. It refuses to probe any path whose route does not resolve to its own outbound, and logs the mismatch (a local failure). Probe inbounds and rules must live in the endpoint template (`/etc/wrt-endpoint/template.json`) as well as the live config.
- **TCP probe and route identity.** One `curl` invocation makes two requests on the same TLS connection, through `-x http://probe-<tag>:<pw>@127.0.0.1:19150`:
  1. the Range download, `-r <off>-<end>`, from a blocked HTTPS target. The size is random in 24 to 96 KiB, the offset random with `end` < 400 000. `--max-filesize` guards against servers that ignore Range;
  2. `https://<target>/cdn-cgi/trace`, which returns `ip`, `loc` and `warp`.

  Connection reuse was checked on 2026-12-15: the second request showed `num_connects=0`. A probe **passes** only if both hold:
  - the Range response is `206` with the exact byte count, within the shared `tcp_timeout` (12 s);
  - the trace shows `loc` != `RU` and an `ip` that is not the router's own WAN egress address.

  The identity check proves which path the traffic took, not only which route Xray decided. A WAN leak that still reaches a reachable target fails it. Targets not behind Cloudflare get their identity check through a Cloudflare trace URL over the same path (same curl invocation and connection settings). Targets are tried in random order and one pass is enough. Required targets:
  - `https://meduza.io/` (Range verified 2026-12-15);
  - at least one more blocked site on a different CDN, to be chosen and verified with a direct-WAN control before rollout.

  A blocked target alone does **not** prove which path carried the traffic: meduza.io passes direct on isp-a part of the time (section 1). Reachability of a blocked target is not used as leak detection.
- **UDP probe.** An in-process DNS query through the UDP probe path, 5 s timeout: `whoami.cloudflare` CH TXT to 1.1.1.1, which also returns the egress IP of the UDP flow (release gate 2). The UDP side keeps one dokodemo-door inbound per tag, because UDP has no proxy authentication. Those ports come from an explicit map in the config, never from list positions.
- **Jitter.** The normal interval has +-10% random jitter, so routers behind one NAT do not probe in step.

## 6. Xray integration

**API prerequisite (gap found in review).** Every Xray config in the repo
exposes only `RoutingService` today, with no `stats` block and no
`policy.system`. v2 needs more, so the Xray change that adds `probe-in` and
`ctl-in` (one Xray restart per router) also adds, in both the live config and
`/etc/wrt-endpoint/template.json`:

- `StatsService` and `HandlerService` in `api.services`;
- `"stats": {}`;
- `policy.system.statsOutboundUplink` and `statsOutboundDownlink`.

The API stays on loopback (`127.0.0.1:19090`). `HandlerService` is used
read-only (outbound listing). The CPU cost of the counters on MT7621 is
measured during shadow.

- **gRPC** over h2c with the Go standard library (Go >= 1.24 `http.Transport`, unencrypted HTTP/2), with hand-encoded protobuf. Calls: `GetBalancerInfo`, `OverrideBalancerTarget`, `TestRoute`, `StatsService/GetSysStats` and `QueryStats`, and `HandlerService` outbound listing. The spike confirmed `GetBalancerInfo` and `OverrideBalancerTarget` against `xray api` on lab1 and lab2. The other services need the prerequisite above.
- **Restart detection and generations.** The generation is the Xray start time, derived from `GetSysStats` uptime. If `GetSysStats` is unavailable (config not yet updated), the controller falls back to the xray process start time from `/proc`, which needs no config change. Observations are tagged with the generation, and results from an older generation are discarded. This covers a restart during an in-flight probe or candidate test.
- **Override persistence.** The override lives only in Xray's memory and is lost on restart (endpoint push, deploys). Every 5 s, v2 reads the generation and starts one sync, which reads every balancer. When the generation changes or the override disagrees with the want, it re-applies the want after the self-check, which it re-runs. This replaces the old up-to-60 s window after an Xray restart.
- **Override validation.** `SetOverrideTarget` stores the tag without checking it, and the dispatcher closes connections for an unknown tag (`app/router/balancing.go`, v26.11.9). At start and after each restart, v2 lists the running outbounds through `HandlerService` and refuses to send an override for any tag that is not there. An unknown tag, including a missing `direct`, is a config error and a local failure.
- **Single owner.** One goroutine owns all selection state and decides every override. The one sync job is the only caller of `GetBalancerInfo` and `OverrideBalancerTarget` for the balancers; the owner makes no balancer RPC. `once`, `probe` and the endpoint-push hook talk to the daemon over a **new unix socket** (it does not exist today). Results of `once` and `probe` go through the same owner.
- **Existing connections.** An override changes new routing decisions only. Established flows keep their outbound until they end.
- **Fail-open** uses the override (`direct`). Xray's `fallbackTag` is not used for this: the override bypasses it (`app/router/balancing.go`), and it fires only when the strategy returns nothing.
- **Coordination (`priority-ctl`).** `xray-ts` points `to-main` at a dedicated main-Xray inbound `ctl-in`. That inbound routes to a third balancer, `priority-ctl`. Coordination therefore never depends on `ts-exit` or `ts-nano`.
  - **It does not use data-plane results.** Routing coordination by "the best path that passed recently" would depend on observations that stop existing while `ts-exit` is healthy.
  - **It is driven by tailscaled's own control-connection health** (below). The controller keeps the last control path that worked.
  - **Rotation.** The Tailscale control plane is blocked in Russia, so the default list is VPN paths only: `proxy-welcome -> utri-ssh`. `direct` stays valid in `ctl_rotation` (last position recommended) for regions where it works, and is never used implicitly; when the list is exhausted the controller keeps cycling with the doubling pause. When control has been disconnected (`Self.Online` false) for more than 60 s, the controller tries the list in turn. An acknowledged override does **not** restart anything at once. After an upstream *reset*, tailscaled re-dials within about 35 s and the new dial follows the current override, usually before rotation even triggers. After a *silent* upstream hang, tailscaled never re-dials: it keeps its HTTP/2-over-Noise connection, every local hop stays ESTABLISHED, and the kernel gives up only after about 15 min (`tcp_retries2`). Only closing that flow helps (lab1 trial 2026-12-15: still offline 10 min after the switch; recovered 23 s after the flow was reset). So the recovery is an **escalation** (#48): if control is still not connected `intervals.ctl_restart_after` (default **30 s**) after the ack, the controller restarts `xray-ts` (`/etc/init.d/xray-ts restart`) once for that step (event `xray-ts-restart reason=escalation`). `tailscale debug break-tcp-conns` was tried first and does not bring control back (lab, two routers), so it is not used (`tailscale_bin` is deprecated and ignored). Just before restarting, the controller makes one fresh tailscaled status call (2 s timeout, judged on its own: control warnables plus `Self.Online`); a connected result skips the restart (event `restart-skipped ctl-connected`), anything else restarts, and the event records the check (`check=disconnected|error|timeout`). A restart of any reason that completed after the step's ack satisfies the step (event `restart-satisfied`). Shadow does not restart and does not check. The same restart also runs when the WAN device addresses or the main-table IPv4 default route change (sampled each reconcile; event `reason=wan-change`); the change only flags it, and a flagged restart runs once `intervals.reconnect_min_gap` (30 s) has passed since the previous restart attempt completed. Every attempt, failed ones included, starts the gap, so a broken init script retries at most once per gap; only a successful restart clears the flag. The escalation is never deferred by the gap. A restart costs 2 to 8 s of DERP-relayed tailnet traffic because `xray-ts` holds tailscaled's DERP legs, so there is no restart on the direct-WAN down-to-ok transition. The **30 s dwell** (`intervals.ctl_dwell`; G4: reconnection took 2 to 13 s after a restart) starts when the escalation is requested and is extended to restart completion + dwell, then the next step follows. Worst case per step is about 1 min (restart_after + dwell); end to end, a silent hang reaches `Online=false` after about 2.5 min, rotation starts 60 s later, and control is back about 30-45 s after that. For the `utri-ssh` step the ctl lease is acquired and the session must be ready before the override is written; an acquire failure skips the step. The path that worked is recorded as last-good. Starting the `utri-socks` session for the `utri-ssh` step follows section 3.
  - **Start and adoption (H3).** The machine starts after the first tailscaled result (control health is `unknown` until then, and the machine never starts on it). If control is connected and the override Xray was read to hold is a rotation entry, the machine adopts it: state ok, no write, event `adopted`, the snapshot shows it as the ctl selection. Otherwise it applies last-good. When control connects while a step is issued and unanswered (for instance waiting for the `utri-socks` session), the step is cancelled with the event `step=N cancelled reason=control-connected`, never silently. `state.json` carries `ctl_machine` (state ok, lost, rotating or pausing, and the pending step).
  - A cold start is not guaranteed to reach the control plane at once. It reaches it after at most one pass through the list, if any entry works.
  - **Control connectivity signal** (verified on Tailscale 1.96.4 on lab1, sources `health/warnings.go`, `health/health.go`, `tsconst/health.go`, `ipn/ipnstate/ipnstate.go`): the `not-in-map-poll` warnable ("Unable to connect to the Tailscale coordination server to synchronize the state of your tailnet"), set by the health tracker when the map poll has been out for more than 10 s, with `mapresponse-timeout` as a second sign. `status.Health` carries them as text only after the warnable's `TimeToVisible`, which is **8 minutes** for `not-in-map-poll`. A plain status poll therefore cannot meet the 60 s trigger. The faster source (the IPN bus `Notify.Health`, or `Self.Online`) has not been verified, and the choice is a prerequisite check in section 11. Until then the design promises control recovery within about 8 min plus dwell, not 60 s.
  - **Measured limitation (G4, lab1, 2026-12-15).** `Self.Online` goes false within 5 s of a connection reset, but about 2 to 2.7 min after a silent hang (map-response timeout). The 60 s trigger therefore holds for resets only; for a silent hang recovery takes about 2.5 min to `Online=false`, plus 60 s, plus the restart and dwell. See `common/docs/research/g4-control-signal-trial-20261215.md`.
- **Passive statistics.** `StatsService` outbound counters are collected from v2 on, and reported (section 7). They are **not used for routing decisions yet**. They never replace the active probe, because established flows can survive while new connections fail (2026-12-14).

## 7. Observability and monitoring

**Roles.** Health checking decides what the controller does. Monitoring explains what it did and what happened over time. Routing never depends on monitoring.

| Component | Role |
| --- | --- |
| Xray | data-plane counters (per-outbound uplink/downlink), uptime, balancer state |
| wrt-priority v2 | health, decisions, probe results, scheduler state, structured events |
| `wrt-fleet-watch` | history, correlation, alerts (Telegram), dashboard |

Reuse what exists: `wrt-fleet-watch` already polls every router every 2 min
over SSH and tracks liveness, selection changes, stuck-on-fallback (15/60/240
min alerts) and probe stats. `tooling/lib/wrt_events.py` stores durable JSONL
events on the hub HDD, and `tooling/diagnostics/` is the central
diagnostics service. No Prometheus exporter and no second probing subsystem is
added.

**Pull model.** The router keeps only current state in tmpfs. fleet-watch
reads it on its existing 2-minute SSH poll, with the same cursor pattern it
uses for syslog lines. There are no continuous writes to router flash and no
new transport.

- `state.json` (versioned): `heartbeat_at`, current TCP/UDP/ctl selection, mode (`vpn` / `fail-open` / `unknown`), per-path state (`healthy` / `failed` / `unknown` / `unavailable`) with last result, its age, duration and bytes, last success, next scheduled test, back-off, gate status, the Tailscale view (direct or DERP, handshake age, control health), the Xray generation, API errors, per-net selection as `selected` (the planner's desired tag; simulated in shadow) and `actual` (the override Xray was read to hold in the current generation; empty while the fact is not a tag: after a restart, a failed read, a sync that may write that balancer until its read-back, a sync whose final generation check was unreadable, or an empty override read; a written value is never `actual` until a read shows it, and the principle is never copied into it), `mode` derived from the confirmed TCP override (`vpn` only for a confirmed non-direct tag; with no confirmed tag it is `fail-open` when the last confirmed tag was direct or the planner selected direct, else `unknown`; `wrt-fleet-watch` treats `unknown` as no verdict: it neither opens nor clears `fail_open`), `tailscale.control_health` as `unknown` (no tailscaled sample yet), `ok` or `lost` (fleet-watch treats `unknown` as neutral too), the compat file `tcp.selected` / `udp.selected` carrying the actual tag, left unchanged while it is unknown, and switch events, counters and the syslog line coming from the read that confirms the new tag, with `from` the last confirmed tag (never `unknown`, and no event when Xray already had the tag; the first confirmation, and the re-confirmation after an Xray restart, give an `info` event `override-confirmed`; a decision pending confirmation is an `info` event `switch-pending:<reason>`), and controller uptime, memory and CPU. An untested standby path is `unknown`, never healthy or failed.
- **Cumulative counters:** switches, failure reasons by class, time on each path, fail-open count and cumulative duration, probes, probe bytes and errors, plus per-outbound uplink/downlink bytes from Xray. Each counter record carries the **Xray generation**, so fleet-watch can stitch totals across Xray restarts (Xray counters reset on restart).
- **Event ring:** a bounded ring of structured events (probe, switch, recovery, fail-open, error, utri-socks start/stop) with sequence numbers. fleet-watch keeps the last sequence it saw and stores new events through `wrt_events.py` on the hub HDD.
- Read through the unix socket (`status --json`) and a file copy in tmpfs.

**Privacy.** Only aggregate per-outbound counters. No per-user statistics. No access logs are shipped to or kept on the hub. Access logs are enabled only during short, operator-run diagnostic sessions.

**Controller failure detection.** fleet-watch alerts when `heartbeat_at` is older than 3 controller cycles, or when procd no longer has the controller running. This detection does not depend on the controller.

**Probe overhead.** Monitoring adds no external probes. The hourly, rotating fleet-wide `probe proxy-welcome` (#21) is a rotation input, not monitoring. It stays and counts toward the measured probe overhead.

**Alerts** (fleet-watch; all thresholds configurable and set during shadow):

| Condition | Severity |
| --- | --- |
| Router unreachable through both management paths | Critical |
| Unexpected `direct` fail-open | Critical |
| Controller heartbeat missing | Critical |
| Tailscale coordination disconnected | High |
| Xray selection disagrees with the controller | High |
| Prolonged relay usage | High (reuses the stuck-on-fallback alerts) |
| Monitoring system or probe targets failing (target / local failure classes) | High |
| `selected-down-held`: the selected TCP path confirmed down for 120 s and fail-open held (alive or no-evidence member, failed router check, dead WAN) | High |
| `local-down`: fail-open held because the Xray API or the probe inbound does not answer | High |
| Excessive path switching | Warning |
| Sustained DERP instead of direct | Warning |
| Probe traffic exceeds budget | Warning |
| Controller memory exceeds budget | Warning |

"Unreachable through both management paths" is evaluated under the
management policy of the day (#34 changes the relay path to on demand).

### Memory observer (OOM visibility)

The routers have 128 to 243 MB of RAM and no swap. The kernel OOM killer
has already killed `tailscaled` (peak 61 to 125 MB) and `xray` (16 to 51 MB
per process) on prod-b and prod-d, and the syslog ring is overwritten
within minutes, so the kills were invisible. The controller is therefore the
memory observer, in active and in shadow mode (read-only either way):

- Once a minute the owner schedules one worker job (`internal/sysmem`):
  `/proc/meminfo`, one `/proc` scan for `xray`, `xray-ts` (an xray whose
  command line carries `/xray-ts/`), `tailscaled` and the controller itself,
  and the new records of `/dev/kmsg` (non-blocking raw reads; the last seq is
  persisted in the state dir as `kmsg.seq`, so restarts do not re-report; with
  no `/dev/kmsg` the observer logs once and does nothing).
- `state.json` gets a `mem` object: `total_kb`, `avail_kb`, `swap_total_kb`,
  `swap_free_kb`, `at`, `procs[{name,pid,rss_kb}]`, `min_avail_kb` (lowest
  MemAvailable since start), `peak_rss_kb` (per process name, since start),
  `oom_kills` and `curl_running` (probe curl children running now, from the
  worker state). `process.rss_kb` is the controller's own RSS.
  `wrt-priority status` prints a one-line `mem:` summary.
- Events: `error/oom-kill` per kernel kill, detail
  `proc=<comm> pid=<pid> anon_rss_kb=<n>` (`-1` when only the `oom-kill:`
  summary line was seen); `error/mem-low` when MemAvailable is below
  `max(16 MB, 10% of MemTotal)` for 3 consecutive samples, at most once per
  30 minutes while it stays low; `info/mem-ok` on the first healthy sample
  after a `mem-low`.
- fleet-watch pages HIGH for `oom-kill` (names the router and the process) and
  `mem-low`; `mem-ok` never pages. It keeps the latest `mem` per router in
  `v2_mem` plus a 5-minute history (`v2_mem_hist`, 7 days) and shows
  available MB, minimum, OOM count and process RSS under `--status`.
- Own footprint: the controller runs with `GOMEMLIMIT=12MiB` (soft). Its RSS
  is reported in `mem.procs` as `wrt-priority`, so the limit can be revisited
  from fleet data; `debug.FreeOSMemory` is not added until that data shows the
  heap not returning to the OS.

## 8. Alternatives considered

| Option | Verdict | Reason |
| --- | --- | --- |
| Keep shell, rewrite logic | Rejected | The new scheduling and state model is impractical to write and test in ash |
| Controller inside Xray (custom feature) | Rejected | Xray has no plugin mechanism. A compiled-in feature means forking and rebuilding Xray for every release, dropping the official `xray_softfloat` binary. A controller bug would crash the data plane, and state is lost on Xray restart anyway |
| Xray Lua routing script | Rejected | It runs per connection, has no network, timers or override setter, and excludes normal `rules` |
| Native `observatory` / `burstObservatory` + `leastLoad`/`leastPing` | Rejected | They probe every selected outbound all the time with small requests (`generate_204`, body not read, 5 s timeout), have no Range, back-off or active-only mode, sort selectors alphabetically and have no strict priority |
| Go with in-process TLS for probes | Rejected | Same 7.1 MiB binary; about 1.2 s CPU per HTTPS probe on MT7621 vs about 0.53 s for curl+mbedTLS (measured) |
| Go without `net/http` | Rejected | About 3 MiB, but needs hand-written HTTP/2 or exec of `xray api`, bringing back the external tools v2 drops |
| Automatic "direct as option 0" | Rejected | Blocking is per domain and TSPU leaks some flows at random (isp-a check above). One passing target cannot prove that direct is safe. Bulk direct by domain is #32 |
| Controller manages the management reverse SSH | Rejected | Management must survive a broken controller, Xray or data plane. Separate supervisor (#34) |

Borrowed from Xray: user-routed probe accounts on one HTTP inbound,
`TestRoute` for self-checks, `GetSysStats` uptime for restart detection,
outbound stats for monitoring, `HandlerService` listing for override
validation. Not used: `observatory`, `burstObservatory`, automatic balancing.

## 9. Implementation

- **Language and dependencies.** Go, standard library only. Any new dependency needs a written reason in the PR. External programs: `curl` (already on every router), `ssh` (for `utri-socks`), `tailscaled` socket, Xray API.
- **Builds.**
  - `linux/mipsle` with `GOMIPS=softfloat` (MT7621; a hard-float build hits the same `Illegal instruction` trap as xray) and `linux/arm64` (RAX3000M).
  - `CGO_ENABLED=0 -trimpath -ldflags "-s -w"`.
- **Budgets** (measured in the spike, 2026-12-15):

  | Item | Budget | Spike |
  | --- | --- | --- |
  | Binary size | 10 MiB, enforced in CI (raised from 8 MiB on 2026-12-15) | mipsle 7.12 MiB (spike); 7.88 MiB with the controller, before `utri-socks` |
  | Memory (RSS) | 16 MB, `GOMEMLIMIT=12MiB` | ~11 MB |
  | Startup | none | 18 ms |

  The ~11 MB is `VmHWM` of the pure-Go TLS spike during 4 to 7 parallel probes, not idle. With `curl` doing the TLS, peak memory moves into the curl processes. The shadow trial measures **system-level** peak RSS and CPU (controller plus concurrent curl) during failover bursts, and the cost of the Xray counters. The Mi Router 3G has about 15 MB of free overlay, so a 10 MiB binary leaves about 5 MB; removing unused packages reclaims more. Follow-up before production: drop `net/http` (a hand-written HTTP/1.1 client for the tailscaled socket and a minimal h2c gRPC client for Xray). That removes the TLS stack Go links (about 1.6–2 MB), because the controller makes no HTTPS calls itself (curl does).
- **Artifacts.** Binaries never enter git. `make` builds them, and the sha256 goes into `state.yaml` and archive-index, the same way as the Xray binary.
- **Layout.** One module at the repo root: `cmd/wrt-priority`, `internal/{config,xrayapi,tsapi,probe,health,controller,state,utrisocks,mgmt}`.
- **Management supervisor.** `wrt-priority mgmt` lives in the same Go module and shares library code (for example the LocalAPI client), but is a **separate process** with its own procd service. It is not part of the controller loop and is specified in #34. It may read the controller's `state.json` as a trigger.
- **CLI.**
  - `run` (daemon); `once`; `status` (human readable and `--json`);
  - `probe <tag>` (one test, also used by fleet-watch for the hourly fleet-wide Vision probe in #21);
  - `selfcheck`; `run --shadow` (section 11).
  - `once`, `probe` and `status` talk to the running daemon over the **new unix socket** (`/var/run/wrt-priority.sock`); only the daemon's owner goroutine changes selection.
- **Wire-format tests.** Golden tests parse responses captured from the pinned Xray 26.11.9 (official `xray_softfloat`) on lab1, plus RPC error and timeout cases. A parse self-test runs at controller start. The Xray upgrade checklist re-captures the responses. There is no version matrix.

**Config.** `/etc/wrt-priority.json` replaces the sourced shell file:

```json
{
  "xray_api": "127.0.0.1:19090",
  "tailscale_socket": "/var/run/tailscale/tailscaled.sock",
  "tailnet_peer": "100.64.0.1",
  "probe_inbound": {"addr": "127.0.0.1:19150", "user_prefix": "probe-", "password": "probe"},
  "paths": [
    {"tag": "ts-exit",       "gate": "tailscale", "udp_probe_port": 19200},
    {"tag": "ts-nano",       "gate": "tailscale", "udp_probe_port": 19201},
    {"tag": "proxy-welcome", "backoff": true,     "udp_probe_port": 19202},
    {"tag": "utri-ssh",      "gate": "utri-socks:127.0.0.1:1088"}
  ],
  "last_resort": ["utri-ssh"],
  "fail_open": "direct",
  "ctl_balancer": "priority-ctl",
  "ctl_rotation": ["proxy-welcome", "utri-ssh"],  // default; "direct" only where the control plane is reachable
  "targets": [{"url": "https://meduza.io/", "max_end": 400000}],  // or a bare URL string (max_end 400000)
  "intervals": {"active": 60, "fast": 15, "recovery_vision": 600, "recovery_last_resort": 120,
                "recovery_ts_nano": 120, "fail_open_fast_for": 300,
                "backoff_min": 600, "backoff_max": 3600, "jitter_pct": 10,
                "probe_budget": 12, "utri_stop_after": 600}
}
```

**State and compatibility** (`/tmp/wrt-priority/`):

- `tcp.selected` and `udp.selected`: unchanged.
- `tcp.stats` and `udp.stats`:
  - One line per configured path, in config order. `wrt-fleet-watch` treats the first line as the primary path.
  - Same fields as today. `c` gains `?` for "no fresh result", and a path that was never probed gets `?` with zero counters.
- `state.json` and the event ring: new and versioned (section 7).
- **Switch log line unchanged:** `logger -t wrt-priority "<net> <old> -> <new> reason=<...>"`. New reasons are `fail-open` and `fail-open-recover`.

## 10. Testing

Unit tests run on a fake clock with a fake prober, fake Xray, fake tailscaled and a fake `ssh`. They must cover:

- skipped probes do not change streaks or ratios; a stale success cannot qualify a fallback;
- primary recovery is detected while any lower path is active, including when Vision is dead and backing off;
- failover tests candidates in parallel and picks the highest pass; a Tailnet gate rejection (tailscaled down, not `Running`, peer absent) skips both Tailnet paths without probes;
- every VPN path dead (path failures) -> `direct`; first pass -> back to the VPN;
- DERP moves Tailnet paths below Vision but above `last_resort`;
- UDP never selects `utri-ssh`; a config listing it is rejected;
- an Xray restart (generation change, override empty) is detected within 5 s, and the selection and self-check are re-applied;
- a `TestRoute` mismatch disables probing for that path and logs it;
- an endpoint push resets the Vision back-off;
- `priority-ctl` never selects a Tailnet path;
- target times in section 4 hold with worst-case jitter and timeouts (failover complete <= 120 s);
- the `tcp.stats` and `tcp.selected` formats parse with the current `wrt-fleet-watch` parser.

Additional acceptance tests from the second review:

- healthy idle Tailnet peer with a zero or stale `LastHandshake` is discovered (disco ping, then data test);
- `ts-exit` persistently fails while `ts-nano` works, and `ts-nano` is tested and selected;
- coordination reconnects after several hours without non-Tailnet data probes;
- direct coordination is blocked during a cold start, and rotation finds a working control path;
- all probe targets fail while the VPN transports are healthy: no fail-open;
- a silently dropping path with two targets ends as path evidence in about 7 s, never as `budget-exhausted` from a killed second attempt (sim curl model with per-transfer limits; `TestH1_SilentTwoTargetsIsPathNotBudget`, `TestRowE_LabRerun_FailOpenWithin120s`);
- a healthy selected path that then stalls (unknown results) fails open; a target-class candidate holds it and raises `selected-down-held`; a failed router check holds with `local-down`; a decision does not wait for a `utri-socks` host-key back-off;
- a failover takes the highest-ranked passing candidate (bounded wait);
- the ctl machine is never silent at cold start (adopt, write or cancel with an event);
- a WAN routing leak occurs while the blocked probe target is directly reachable: the identity check fails the path;
- worst-case jitter and timeout values satisfy the agreed timing requirements;
- endpoint configuration changes during parallel candidate tests: stale-generation results are discarded;
- shadow and production controllers coexist without state or port conflicts;
- complete rollback to v1 after an endpoint rotation.

Further tests:

- **utri-socks:** start on first failure when `utri-ssh` is a candidate (pre-warm in parallel with the confirmation probe); start when `priority-ctl` rotates to it; keep while active; stop 10 min after fail-back or after a false-alarm first failure clears; daily verification session with one probe of at least 24 KiB, then stop; gate fails when the session cannot be established within 10 s;
- **failure classification:** a target failure never causes fail-open; a local failure holds the selection and never fails open; an unknown TCP result is down (UDP unknown changes nothing); a `utri-socks` acquisition failure of any cause is down;
- **generation:** results from a superseded Xray generation are discarded;
- **override validation:** an override for a tag missing from the `HandlerService` listing (including `direct`) is refused;
- **single owner:** `once`, `probe` and endpoint-push requests over the unix socket never change selection concurrently with the daemon;
- **fault run:** a seeded random fault run (`TestChaos`, revision 5) injects failed and lost-reply override RPCs, failed reads, Xray restarts, an unreadable generation, path and control faults, and checks the [invariants](wrt-priority-v2-invariants.md) against the fake Xray's real state after every step;
- **shadow isolation:** shadow never writes `tcp.selected` / `tcp.stats`, never calls `OverrideBalancerTarget`, uses only `:19150`, and records simulated and actual selection separately;
- **flaky ratio:** fewer than 5 samples cannot demote; results older than 15 min drop out;
- **observability acceptance:**
  - Xray outbound statistics are enabled and collected;
  - versioned controller status and metrics are available over the unix socket;
  - structured probe, switch, recovery and error events are emitted with sequence numbers;
  - fleet-watch ingests controller telemetry and stores it in the existing event storage and dashboard;
  - a controller failure is detected independently of the controller (stale `heartbeat_at`, procd not running it);
  - a monitoring failure never interrupts routing;
  - monitoring generates no additional external probes;
  - monitoring CPU, memory and traffic overhead are measured during shadow.

Integration: `probe`, `selfcheck` and `utri-socks` start/stop against real Xray and a real relay session on lab1/lab2.

## 11. Rollout

1. **Prerequisites.**
   - One Xray restart per lab router that adds, in both the live config and the endpoint template: `probe-in` (`:19150`) with user rules, `ctl-in` and the `priority-ctl` balancer, `StatsService` and `HandlerService`, `"stats": {}`, and `policy.system.statsOutbound*` (section 6). The v1 probe ports stay.
   - A second blocked probe target, verified with a direct-WAN control.
   - prod-a's combined `-R` + `-D` session split.
   - Check which signal in tailscaled reflects control-connection loss within 60 s on Tailscale 1.96.4 (IPN bus `Notify.Health`, `Self.Online`, or `Health` after the 8 min `TimeToVisible`; section 6). Induce the loss on lab1 only with the lab owner's approval.
2. **Shadow** on lab1 and lab2 for at least 48 h next to the shell controller. Isolation:
   - separate state directory `/tmp/wrt-priority-shadow` and syslog tag `wrt-priority-shadow` (fleet-watch parses only `wrt-priority`, so shadow creates no fake switch events);
   - it never writes `tcp.selected` or `tcp.stats` and never calls `OverrideBalancerTarget`;
   - it uses only `probe-in :19150`, so both probe generations coexist with the shell controller on `:19100` to `1910x`;
   - it never starts or stops `utri-socks`: the v1 always-on session keeps `127.0.0.1:1088`, and shadow tests `utri-ssh` through it;
   - `state.json` records the simulated selection and the real Xray selection separately.

   Measure probe and traffic volume (TCP and UDP probes, recovery bursts, fleet-watch probes, retries), system-level peak RSS and CPU, and the Xray counter cost. Compare decisions with the shell controller.
3. **Lab active**: v2 drives lab1 and lab2 and takes over `utri-socks` (the v1 procd `utri-socks` service is disabled). Induce failures (drop the ts-exit mark rule, block the hub from the WAN, break the `utri-socks` session) and check the target times.
4. **Production, in two steps:** first prod-d and prod-c, then prod-a and prod-b. Each change to production Xray configs is a separately requested deploy.
5. **Rollback.** The rollback unit is the controller, its conf/init, the live Xray config, the endpoint template, the `xray-ts` config and the v1 `utri-socks` procd service (re-enabled), restored together. The shell controller stays installed and disabled for at least two weeks. Rollback is tested **after an endpoint push**, not only after installation. The v1 probe ports are removed from Xray only after the rollback window.

## 12. Consequences and open questions

- **Probe traffic drops from 4 paths x 60/h to about 1 path x 60/h in nominal healthy operation.** The real figure is measured during shadow and counts TCP and UDP probes, recovery bursts, fleet-watch probes and retries. All of the nominal traffic runs inside the WireGuard flow while `ts-exit` is active.
- **#21 loses its implicit Vision signal** because no router probes Vision while ts-exit works. Fleet-watch must run an hourly, rotating `wrt-priority probe proxy-welcome` on one router per ISP, and use DERP transitions across routers as a secondary IP-block hint. This is a rotation input, not monitoring, and it counts in the probe overhead.
- **Dead standby paths are found only at failover.** This is accepted: the gates reject impossible paths cheaply, the daily `utri-socks` check covers the relay, and fail-open covers the rest.
- **`utri-socks` and management.** The data-plane session becomes on-demand here. Management reverse SSH on demand, its DNS TXT rendezvous and daily check-in are #34.
- **Open questions:**
  - which second blocked target to use;
  - lab2's custom rule numbering (1310 to 1370) for `ts-exit`;
  - how #30 (unified TPROXY capture) changes the per-router capture differences;
  - #29 moving the hub ports (the config will carry them, the controller does not care);
  - the control-connectivity signal (section 6, prerequisite in section 11);
  - rendezvous and management design: #34.
