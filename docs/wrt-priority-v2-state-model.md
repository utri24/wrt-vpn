# wrt-priority v2 state model

This document describes the wrt-priority v2 Go controller as implemented on `feat/22-go-controller` after the commit-layer rebuild (PR for #35, 2026-12-17, commit `5d88d63`). Where the code differs from [the ADR](wrt-priority-go-controller-adr-20261215.md), the code wins.

Every state the Go controller keeps, what moves it, and which component reads it. Built from the code, not the ADR. Defaults are the config defaults; lab2 values are noted where they differ.

## Contents

- [00 Overview](#00-overview)
- [01 Generation](#01-generation)
- [02 Probe evidence](#02-probe-evidence)
- [03 Path health](#03-path-health)
- [04 Gates](#04-gates)
- [05 Per-net selection (planner)](#05-per-net-selection-planner)
- [06 UDP follows TCP](#06-udp-follows-tcp)
- [07 Balancer commit (tcp, udp, ctl)](#07-balancer-commit-tcp-udp-ctl)
- [08 Reported mode and control health](#08-reported-mode-and-control-health)
- [09 ctl rotation (priority-ctl)](#09-ctl-rotation-priority-ctl)
- [10 xray-ts restarts](#10-xray-ts-restarts)
- [11 utri-socks session and leases](#11-utri-socks-session-and-leases)
- [12 Invariants and how they are checked](#12-invariants-and-how-they-are-checked)

## 00 Overview

One owner goroutine holds all state. Workers run probes and RPCs and post results back, and only the owner changes state. The planner (`internal/controller/planner`) is pure: it reads a copy of the View and returns actions. The owner runs those actions, and the results come back as new observations.

The state is layered. Each layer reads only the one below it:

| Layer | Description |
| --- | --- |
| **Generation** | Which Xray process and endpoint the evidence belongs to. A change voids everything above it. [§01](#01-generation) |
| **Evidence** | Probe observations, classed ok / path / target / local / unknown, kept in a per-path ledger. [§02](#02-probe-evidence) |
| **Path health** | Per (net, path): unknown, healthy, failed, backoff, unavailable. Gates feed it from outside. [§03](#03-path-health) [§04](#04-gates) |
| **Decision** | Per net (tcp, udp): steady, a decision round, or fail-open. Output is a Switch. [§05](#05-per-net-selection-planner) [§06](#06-udp-follows-tcp) |
| **Commit** | Per balancer (tcp, udp, ctl): the wanted tag and the fact read from Xray. One sync job does every balancer RPC: read all, write in a safe order, read back. [§07](#07-balancer-commit-tcp-udp-ctl) |
| **Side machines** | ctl rotation for Tailscale coordination, xray-ts restart policy, utri-socks session and its leases. [§09](#09-ctl-rotation-priority-ctl) [§10](#10-xray-ts-restarts) [§11](#11-utri-socks-session-and-leases) |
| **Telemetry** | state.json mode and control health, derived from the layers above; fleet-watch reads it. [§08](#08-reported-mode-and-control-health) |

```mermaid
flowchart LR
  G[Generation<br/>xray pid:start + endpoint] -->|voids| E
  P[Probes<br/>workers] --> E[Ledger<br/>per path]
  E --> H[Path health]
  T[tailscaled gate<br/>kernel route<br/>self-check] --> H
  H --> D[Planner<br/>per net]
  D -->|Switch| C[Balancer commit<br/>want and fact per balancer]
  C -->|Request| S[Sync job<br/>one at a time]
  S -->|GetBalancerInfo<br/>OverrideBalancerTarget| X[(Xray)]
  S -->|Result: facts| C
  TS[tailscaled<br/>control health] --> CTL[ctl machine]
  CTL -->|CtlOverride| C
  CTL -->|CtlRestart| R[xray-ts restart]
  W[WAN signature] --> R
  D --> L[relay leases]
  CTL --> L
  C --> L
  L --> U[utri-socks ssh]
  C --> M[state.json mode]
```

Cadence: the owner reconciles every 5 s. A reconcile checks the generation, refreshes tailscaled, starts the sync (it reads every balancer, writes what differs from the wants and reads each write back), starts the statistics read when `StatsEvery` has passed (a separate read-only job, `kickStats`), syncs leases, and runs the WAN-change tick, the restart tick and the ctl tick. Planner actions run as soon as any input changes. A Switch starts a sync at once, without waiting for the next reconcile. At most one sync runs at a time.

## 01 Generation

Code: [health.go:66](../internal/health/health.go#L66) · [loop.go:479](../internal/controller/loop.go#L479) `setGen` · [view.go:411](../internal/controller/planner/view.go#L411) `SetGen`

`Gen = {Xray: "pid:starttime", Endpoint: counter}`. The Endpoint counter is bumped on an endpoint push or SIGHUP. `Boot` and `Instance` are identity only and are never compared.

### When it is checked

- On every reconcile, from `/proc` (no RPC).
- Batch gate on the owner: before any planner batch that contains a Switch (`execBatch`). On a mismatch the whole batch is dropped (`commit-generation-mismatch`). An unreadable `/proc` defers the batch (`gen-unreadable`).
- Inside the sync (`commit.Run`): at the start, before each override write, and always at the end. The checks are independent: an unreadable one never excuses a later one. A change stops the sync, and every fact is `Unknown("xray-restart")`. An unreadable `/proc` at the start lets the reads go on. It refuses the write it guards (`gen-unreadable`). At the end it makes every fact `Unknown("gen-unreadable")` ([§07](#the-sync-transaction)).
- A pending switch from an older generation is dropped when the next sync is built (`dropStaleIntents`).
- A restart that lands after a sync's final check, and before the owner's next check, is corrected by that next check, within one reconcile period (5 s). In that window I1 or I3 can be broken and a switch event can name a tag the restart has already wiped (invariants A2, b). The sync makes no RPC after its final check.
- Nothing writes blind.

### What a change resets

| Scope | Any generation change | Additionally on an Xray change |
| --- | --- | --- |
| Planner, per net | New epoch: the round, bursts, in-flight probes and UDP timeout count are dropped, and `DownSince` is cleared. The active path is probed at once. | — |
| Path health | Ledger window cleared and leak evidence cleared. `healthy` and `failed` become `unknown`. `backoff` and `unavailable` stay, because they don't come from probe evidence. | — |
| Router checks | `XrayOKAt` and `InboundAt` cleared | — |
| Jobs | The generation context is cancelled. Results tagged with the old generation are discarded and counted. A running sync is cancelled the same way: its result makes every fact `Unknown("interrupted")`, and the owner starts a new sync. | — |
| Self-check | Re-run (ListOutbounds + TestRoute per path) | `outboundsOK=false`: nothing is written until ListOutbounds succeeds for the generation; TestRoute separately gates each path's probes |
| Balancers | A switch decided under the old generation that no read confirmed is dropped when the next sync is built (`stale-write-dropped`), and the selection returns to its `from` tag. | Every fact becomes `Unknown("xray-restart")`. The `possible` set is kept ([§07](#what-the-override-may-be)). The wants stay. The first sync after the self-check writes them again. The `refused` set is cleared. |
| ctl machine | — | `XrayChanged`: the ack is void, and an applied step waits for a rewrite until `RewriteBy` ([§09](#09-ctl-rotation-priority-ctl)) |

## 02 Probe evidence

Code: [health.go:19](../internal/health/health.go#L19) `Class` · [verdict.go:42](../internal/controller/planner/verdict.go#L42) `classVerdict` · [exec.go](../internal/controller/exec.go) `probeOnce`

Each real probe produces one observation tagged with its generation and, if it ran as round evidence, its round id. A path nobody probed has no observation, and that never counts as pass or fail.

| Class | Meaning | Verdict, TCP | Verdict, UDP | Effect on path health |
| --- | --- | --- | --- | --- |
| `ok` | 64 KiB transfer passed | up | up | → healthy (if fresh, ≤ max_age 120 s) |
| `path` | Connect/TLS timeout or reset beyond Xray; egress leak; relay acquisition failure | down | down | Counts toward fail streak and flaky ratio |
| `target` | An answer came back through the tunnel with the wrong status or size | alive (transport proven) | alive | Ledger only |
| `local` | Probe inbound refused (500 ms dial check), probe cancelled, curl broken | no evidence | no evidence | Ledger only; TCP active probe goes to fast cadence and raises a `local-down` alert |
| `unknown` | Ended with no verdict (budget kill, no output) | down (silent drop) | no evidence; 3 in a row on the selected path open a UDP round | TCP: counts as down. UDP: ledger only. |

Inside a decision round, each member has a verdict: `pending` `up` `alive` `no-evidence` `down`. The first matching rule wins (`memberVerdict`):

| Condition | Verdict |
| --- | --- |
| Kernel route rejected (ts-exit fwmark rule missing) | `down` |
| A fresh pass in this round | `up` |
| Misrouted (sticky egress leak, until leak time + max_age) | `down` |
| A fresh result in this round | That result's class verdict |
| Self-check disabled the path | `no-evidence` (config error; blocks fail-open) |
| Gate rejected, no probe in flight | `down` |
| relay not ready, acquisition failed ≤ max_age ago in this generation | `down` |
| relay acquisition in flight, ≤ ready_timeout + 3 s | `pending`, after that `down` |
| Otherwise | `pending` |

## 03 Path health

Code: [path.go:83](../internal/health/path.go#L83) `Observe` · [:119](../internal/health/path.go#L119) `onPathFail` · [:148](../internal/health/path.go#L148) `enterBackoff` · [:216](../internal/health/path.go#L216) `Display`

One record per (net, path). Besides the state there are two flags: `Degraded` (a failure below the thresholds; drives the fast cadence) and `LeakUntil` (sticky misroute evidence). Back-off applies only to paths with `"backoff": true` (proxy-welcome on lab2). Tailnet paths never back off.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> unknown
  unknown --> healthy: fresh ok
  unknown --> failed: fail streak 2 or flaky
  healthy --> healthy: down below threshold, sets Degraded
  healthy --> failed: fail streak 2 or flaky
  failed --> healthy: fresh ok
  failed --> backoff: down while not selected, backoff on
  backoff --> backoff: down after expiry, level+1
  backoff --> failed: ResetBackoff (endpoint push, rotation, SIGHUP)
  backoff --> healthy: fresh ok
  unknown --> unavailable: gate rejected
  healthy --> unavailable: gate rejected
  failed --> unavailable: gate rejected
  unavailable --> unknown: gate passed
  unavailable --> healthy: fresh ok (data beats the gate)
  healthy --> unknown: new generation
  failed --> unknown: new generation
```

| From | Event | To | Notes |
| --- | --- | --- | --- |
| any | `ok` fresh (≤ 120 s) | `healthy` | Clears Degraded, back-off level, unavailable reason and leak. An ok older than max_age is recorded but never promotes. |
| `unknown` / `healthy` | down, fail streak ≥ 2 (`fail_streak`), or flaky | `failed` | Flaky: ≥ 5 samples within 15 min and an ok ratio below 60%. |
| `healthy`, or the selected path | down below threshold | `healthy` + Degraded | A non-selected path in unknown stays unknown. |
| `failed` | down while not selected, back-off enabled | `backoff` | Duration min(600 s × 2<sup>k</sup>, 3600 s), then k+1. |
| `backoff` | down before expiry | no change | An in-flight result changes nothing. |
| `backoff` | down after expiry | `backoff` (longer) | Handled like failed. |
| `backoff` | `ResetBackoff` | `failed` | Level 0; the path can be tested at once. |
| any | gate rejected | `unavailable` | Down evidence is ignored while unavailable. |
| `unavailable` | gate passed / gate unknown | `unknown` | The ledger is kept. |
| `healthy` / `failed` | new generation | `unknown` | Back-off and unavailable stay. |
| any | `target`, `local`, UDP `unknown` | no change | Ledger and counters only. |

In `state.json`, `paths.*.state` shows `unavailable` as is. Any other state with no result fresher than max_age shows `unknown`. `backoff` shows as `failed`, with `backoff_until` set.

## 04 Gates

Code: [tsapi.go:326](../internal/tsapi/tsapi.go#L326) `GateVerdictAt` · [reconcile.go:132](../internal/controller/reconcile.go#L132) `tsJob` · [:216](../internal/controller/reconcile.go#L216) `refreshGates` · [:295](../internal/controller/reconcile.go#L295) `onSelfcheck`

A gate can only reject a path that cannot work. It never proves a path carries data, so a fresh passing probe always beats a stale gate.

| Gate | Applies to | Verdicts | Effect |
| --- | --- | --- | --- |
| tailscaled status | Tailnet paths (ts-exit, ts-nano) | `Unknown`: RPC failed. If tailscaled isn't running or `tailscale0` is down, this becomes `Rejected`.<br>`Eligible`: handshake ok.<br>`Unverified`: no or stale handshake. Still eligible; a disco ping runs with the probe.<br>`Rejected`: backend not Running, or the peer is not in the netmap. | Rejected → path `unavailable`. Unknown or usable → clears unavailable. |
| Kernel route | ts-exit | OK / Missing / Unknown (an Unknown keeps the last definitive verdict) | Missing rejects ts-exit even if probes pass. Xray can route the probe user correctly while the kernel misroutes marked traffic. |
| Self-check | All paths | Disabled when the outbound is missing, TestRoute fails, or TestRoute returns another tag | Tailnet and relay: gate rejection. Others: unavailable. In rounds the verdict is *no-evidence*, which blocks fail-open. |
| DERP relay | Ordering only | the hub peer relayed (no CurAddr) | Tailnet paths drop below every non-last-resort path. On relay → direct, the recovery tick is pulled forward, at most once per 60 s per net. |

## 05 Per-net selection (planner)

Code: [plan.go:64](../internal/controller/planner/plan.go#L64) `nextNet` · [:122](../internal/controller/planner/plan.go#L122) `trigger` · [:162](../internal/controller/planner/plan.go#L162) `nextSteady` · [:367](../internal/controller/planner/plan.go#L367) `nextRound` · [:472](../internal/controller/planner/plan.go#L472) `failOpenStage` · [:642](../internal/controller/planner/plan.go#L642) `nextFailOpen` · [view.go:596](../internal/controller/planner/view.go#L596) `Apply`

Each net (tcp, udp) has a `Selected` tag and is in one of three modes. There is no explicit state enum: the mode is `Selected == fail_open` plus `Round != nil` and the round's kind.

```mermaid
stateDiagram-v2
  [*] --> Steady: start, adopt Xray override
  state Steady {
    [*] --> Active
    Active: active probe 60s (15s fast)
    Recovery: recovery tick, higher paths
    Burst: burst 3 passes, 15s apart
    Active --> Recovery
    Recovery --> Burst: higher path passed
    Burst --> Active: a pass failed
  }
  Steady --> Steady: burst complete, Switch failback
  Steady --> Failover: first down result, kernel reject, streak
  Steady --> Flaky: failed by ratio
  Steady --> UDPTimeout: udp, 3 timeouts (wg, 1), TCP healthy
  Failover --> Steady: false-alarm, transport-alive, local
  Failover --> Steady: candidate passed, Switch failover
  Failover --> FailOpen: TCP, all down, X I W ok
  Failover --> Failover: hold, retry
  Flaky --> Steady: recovered or Switch flaky
  Flaky --> Failover: streak completed
  UDPTimeout --> Steady: Switch or held
  state FailOpen {
    [*] --> Wait
    Wait: next round in 15s, 60s after 5 min
    Recover: FailOpenRecover round, all VPN paths
    Wait --> Recover
    Recover --> Wait: no pass
  }
  FailOpen --> Steady: first VPN pass, Switch fail-open-recover
```

### Steady

- **Active probe** of the selected path every 60 s ± 10%. It runs every 15 s if the path is degraded or failed, just after a switch, or after a local result.
- **Recovery tick:** every eligible path ranked above the selection is probed in parallel. The cadence depends on the selected path: 600 s on Vision and other paths, 120 s on a Tailnet path, 120 s on a last-resort path.
- **Burst:** a recovery pass starts a burst. It needs 3 passes 15 s apart, in the same epoch and DERP ordering, with the last pass ≤ max_age old. A failed pass drops it.
- **Fail-back:** the highest completed burst that still outranks the selection wins. It waits up to 30 s for a higher path whose burst is still running. A relayed peer turns it into `derp-demote`.

### Round triggers (first match)

| Condition on the selected path | Round |
| --- | --- |
| Kernel route rejected | Failover |
| failed, fail streak ≥ 2, unless the newest TCP result is target or local | Failover |
| failed, a run of ≥ 2 passes then a down result (a fresh outage, not flakiness) | Failover |
| failed (by ratio) | Flaky |
| Newest result down, this generation | Failover |
| UDP only: 3 consecutive UDP timeouts while TCP is healthy. One is enough on a `wg` path that TCP is not on and finds down (failed, back-off, or newest TCP result down) | UDPTimeout |

### Failover round

- Candidates are probed at once. The selected path gets a **confirmation probe at +15 s**.
- Confirmation result:
  - `up`: close (false alarm).
  - `alive`: close and alert. The path stays.
  - `no-evidence`: close and alert (local). The path stays.
  - `down`, fail streak not reached: confirm again 15 s later.
  - `down`, confirmed: `MarkDown` starts `DownSince`.
- **Best candidate:** the highest-ranked one that passed. It waits for a higher-ranked testable candidate that hasn't answered yet, for at most probe_budget + 3 s = 15 s.
- No candidate passed and none is pending:
  - TCP goes to the fail-open stage.
  - UDP alerts `no-candidate` and retries the round after 60 s.
- After 120 s confirmed down without fail-open, `selected-down-held` is raised, rate-limited to once per 10 min. It is suppressed if the direct WAN is down.

### Fail-open stage (TCP failover round only)

| Check, in order | Outcome |
| --- | --- |
| Members without a result are probed, ignoring back-off | — |
| Any member up | Switch to it |
| Any member pending | Wait |
| X: Xray read ≤ 15 s old. I: probe inbound answered ≤ 60 s ago. Either fails | Hold, alert `local-down` |
| Any member alive or no-evidence | Hold, alert `fail-open-blocked` |
| W: direct-WAN check older than 30 s | Run it, then wait |
| Direct-WAN check failed | Hold (`wan-down`). The router's own uplink is down. |
| Otherwise | `TCP → direct, then UDP → direct` |

### Fail-open mode

A FailOpenRecover round runs every 15 s for the first 5 min (`fail_open_fast_for`), then every 60 s. It probes every VPN path, and **the first pass wins**: there's no burst. One exception: with a relayed peer, a passing Tailnet path waits up to 15 s for a higher non-Tailnet member that is still testing.

### Applying a Switch

- Every switch starts a new epoch (round and bursts dropped) and puts the net on the fast cadence.
- Into fail-open: `FailOpenSince` is set, and for TCP `Episode++`.
- Out of fail-open, UDP records `LeftEpisode`.
- At startup, the first known balancer fact adopts what Xray runs: the override, or `principle[0]` if there's no override. Adopting `direct` starts a fail-open episode. A switch the planner committed before that first fact supersedes adoption: the fact is then an ordinary read and the sync writes the wanted tag.

## 06 UDP follows TCP

Code: [plan.go:12](../internal/controller/planner/plan.go#L12) `Next` · [:64](../internal/controller/planner/plan.go#L64) `nextNet` · [commit/commit.go:111](../internal/controller/commit/commit.go#L111) `Plan` · [:128](../internal/controller/commit/commit.go#L128) `Precondition` · [reconcile.go:83](../internal/controller/reconcile.go#L83) `kickSync`

**Invariant:** UDP is direct only while TCP is confirmed direct in the same Xray generation. UDP never triggers fail-open by itself.

The planner decides what each net should select, and the planner view moves at once. The sync orders and checks the real writes ([§07](#07-balancer-commit-tcp-udp-ctl)).

| Situation | Planner | Sync |
| --- | --- | --- |
| TCP enters direct | Same batch: TCP Switch, then UDP Switch. | Writes TCP to direct and reads it back. Writes UDP to direct only if that read shows TCP direct. Otherwise it refuses with `hold-tcp-not-direct` and the next sync tries again. |
| TCP is direct, UDP is not, same episode as before | UDP → direct, unless UDP already left in this episode (`LeftEpisode`) | Same as above |
| TCP leaves direct | The UDP switch is inserted *before* TCP's, to the highest fresh pass or else the highest eligible path | The plan puts UDP first while TCP is not confirmed on a VPN tag. TCP is written to a VPN tag only if TCP or UDP is confirmed on a non-direct tag, else `hold-udp-not-confirmed`. |
| UDP direct, TCP not direct | UDP follows TCP back | The UDP write to a VPN tag has no precondition. |

## 07 Balancer commit (tcp, udp, ctl)

Code: [commit/commit.go:140](../internal/controller/commit/commit.go#L140) `Run` · [:111](../internal/controller/commit/commit.go#L111) `Plan` · [:128](../internal/controller/commit/commit.go#L128) `Precondition` · [reconcile.go:83](../internal/controller/reconcile.go#L83) `kickSync` · [facts.go:111](../internal/controller/facts.go#L111) `onSync` · [:180](../internal/controller/facts.go#L180) `applyFact` · [:217](../internal/controller/facts.go#L217) `noteConfirmed` · [:71](../internal/controller/facts.go#L71) `markWriting` · [exec.go:147](../internal/controller/exec.go#L147) `commit`

This is the only layer that talks to Xray's balancers. Two rules shape it:

- **A fact comes only from a read.** The controller keeps what the last `GetBalancerInfo` showed for each balancer. A value it wrote is not a fact until a read shows it.
- **One sync does every balancer RPC.** The owner goroutine makes none. At most one sync runs at a time, in its own worker-pool class (`clsSync`), so slow control RPCs never queue it.

The planner state is intent. A Switch moves the planner view at once and sets the balancer's `want`. The sync decides the order of the real writes. The owner reports the switch when a read confirms it.

### What the owner keeps per balancer

`balancer` in [loop.go:33](../internal/controller/loop.go#L33).

| Field | Meaning |
| --- | --- |
| `name`, `net` | The Xray balancer name and its net (`tcp`, `udp`, `ctl`). A balancer with no name is unmanaged. UDP is unmanaged when the config has no UDP chain. |
| `want` | The tag the owner wants as override. `""` = none yet: the sync only reads. Set by a Switch (tcp, udp), by a ctl step, or by adoption. |
| `fact` | What the last applied sync read ([below](#fact-kinds)). Valid for the current Xray generation only. |
| `lost` | The override was not known for a real reason since the last confirmation. True at construction, after a sync result whose fact is not a tag, after `markUnknown`, and after an Xray generation change. Cleared by a read that shows a tag. Hiding a fact for a write (`markWriting`) never sets it. Only `override-confirmed` reads it. |
| `lastConfirmed` | The last tag read in this process. It survives unknown periods. It is the source of a switch event, and the mode reads it. |
| `everRead` | A read succeeded at least once. Lease seeding and the ctl start need it for tcp and ctl. |
| `adopted` | tcp, udp: the first known fact was adopted as the selection. |
| `intent` | tcp, udp: a decided switch no read has confirmed yet (from, to, reason, generation). It names the switch event. |
| `possible` | The set of tags the override may hold (`commit.Set`; [below](#what-the-override-may-be)). Grown when a sync starts, shrunk only by a read. Only the lease reader (`mayBe`) uses it. |

The `Loop` also keeps `syncInflight` and `syncAgain` (a request during a sync only sets `syncAgain`, and the result handler starts the next one), `holdKick` and `kickWanted` (the requests of one `exec` batch collapse into one sync), and `synced` (the first applied sync makes the owner ready).

### Fact kinds

`commit.Fact` has a kind. It carries the completion time of its read.

| Kind | Meaning |
| --- | --- |
| `Tag` | Read in this Xray process: the override is `Tag`. |
| `None` | Read: no override is set. Xray balances by principle. The principle is used only to adopt a selection at start. It is never reported as `actual`. |
| `Unknown` | Nothing is known in this Xray process. `Why` says the reason. |

Reasons for `Unknown`:

| `Why` | Set when |
| --- | --- |
| (empty) | Controller start, before the first sync. |
| `xray-restart` | The generation changed (seen by `setGen`, or by the sync). |
| `read-failed` | `GetBalancerInfo` failed. |
| `readback-failed` | The read after a write failed. |
| `gen-unreadable` | The generation could not be read at the end of the sync, so no fact can be tied to one Xray process. |
| `interrupted` | The sync was cancelled, or its context ended before the read. It is also each fact's value until its RPC completes. |
| `writing` | Set by the owner (`markWriting`), never by the sync: the fact is hidden. See below. |

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Unknown: start
  Unknown --> None: read ok, no override
  Unknown --> Tag: read ok, override
  None --> Tag: read ok, override
  Tag --> None: read ok, no override
  Tag --> Tag: read ok
  None --> Unknown: read failed, restart, interrupted
  Tag --> Unknown: read failed, restart, interrupted
  None --> Writing: a sync may write this balancer
  Tag --> Writing: a sync may write this balancer
  Writing --> Tag: read-back shows a tag
  Writing --> None: read-back shows no override
  Writing --> Unknown: read-back failed, restart, interrupted
```

`Writing` is an `Unknown` fact with `Why=writing`. The owner sets it when it builds a sync (`markWriting`) on every net for which the plan has a step with a tag in the writable set. It does not check the precondition at that moment, because a second step (UDP after TCP, or TCP after UDP) becomes allowed inside the sync. A fact that is already unknown keeps its reason. Hiding never sets `lost`. From then until the sync result is applied, `actual` is empty on those nets.

A net whose step is held is hidden too: its `actual` is blank for the duration of each sync. Events, leases and the compat files are not affected, and neither is the mode, which reads `lastConfirmed`.

### What the override may be

`balancer.possible` answers one question: may Xray be routing through tag X? A path whose override may be in use keeps its lease. One set per balancer replaces every other record of this. Two pure functions in `commit/possible.go` update it, and nothing else does. The set shrinks only on a read.

Contract: once a balancer was read at least once, the set contains Xray's real override whenever that override is non-empty. An Xray restart wipes the real override. The set is then only too big, until a read shrinks it.

`MayWrite` runs when a sync starts (in `kickSync`). It adds the net's want when the net is managed, the sync can write at all, the want is not empty and the generation has that outbound. From then on the override may be that tag, whatever happens to the result.

`Settle` runs when the result arrives (in `onSync`). The rules apply in this order:

| Rule | Case | New set |
| --- | --- | --- |
| a | The result is lost (cancelled), the generation changed, or the result has no fact for the net | Unchanged. |
| b | The final fact is a tag t (a read after every write of the sync) | Exactly {t}. |
| c | Otherwise the fact before the writes is a tag t0 | {t0} plus the tag of every write for the net. |
| d | Otherwise | Unchanged. A read showing no override does not shrink the set: with no override Xray routes by its selector, which can pick the same path. |

The exhaustive model test in `commit` (`TestExhaustivePossibleSet`) checks the contract over every short sequence of syncs.

### The sync transaction

`kickSync` builds a `commit.Request`, and `commit.Run` runs it on a worker.

1. **Build (owner).** `kickSync` first drops intents decided under an older generation (`dropStaleIntents`). It lists the managed balancers and their wants. `Writable` is the generation's `ListOutbounds` set. It is set only when that listing succeeded and the controller is not in shadow. Otherwise `Writable` is nil and the sync only reads. The owner grows each net's `possible` set (`MayWrite`), hides the facts of the nets the plan has a step for (`markWriting`), then submits the job.
2. **Generation at start.** `Run` reads the generation from `/proc`. If it differs from the request's, every fact is `Unknown("xray-restart")` and the sync ends. An unreadable generation lets the reads go on.
3. **Read all.** Every managed balancer, in order tcp, udp, ctl, each with a 2 s timeout. The facts after these reads are kept as `Before`.
4. **Plan.** `Plan` lists the steps in order tcp, udp, ctl. When tcp wants a VPN tag and its fact is not a confirmed non-direct tag, the order is udp, tcp, ctl. A balancer whose fact already is its want has no step.
5. **Write each step.** For each step, in order:
   - A balancer whose initial read failed is not written: `hold-not-read`. No read, no write.
   - `Precondition` is checked against the facts as they are now ([table](#preconditions)). A refusal is recorded and the step is skipped.
   - A tag missing from the writable set is refused as `not-writable`.
   - The generation is read again. A change ends the sync as in step 2. An unreadable generation refuses the step as `gen-unreadable`.
   - The override RPC runs (3 s timeout).
   - Whatever the RPC returned, the balancer is read back at once. The read-back replaces the fact. The write is `Confirmed` only if the read-back shows the tag.
6. **Generation at end.** Always checked, whatever the earlier checks gave. It is authoritative. A change: as in step 2. Unreadable: every fact becomes `Unknown("gen-unreadable")` and `Before` is dropped. The writes, the refusals and the read time stay. It is the sync's last call: the sync makes no RPC after it.

The result carries the final facts, `Before`, a `GenUnreadable` flag (any generation check of the run could not be read), the writes with their error and confirmation, the refusals, and the completion time of the latest successful read. Outbound statistics are not part of the sync. A separate read-only job (`kickStats`, every `StatsEvery`, 30 s) reads them. The owner applies its result only when the job finished, succeeded and its generation is still the current one. Because the read-back follows each write inside the same job, and no other job calls a balancer RPC, no read can overlap a write.

### Preconditions

The check runs on the facts at the moment of each step, so a step later in the same sync sees the read-back of an earlier one.

| Step | Refused unless | Refusal |
| --- | --- | --- |
| UDP to the fail-open tag | TCP's fact is the fail-open tag. | `hold-tcp-not-direct` |
| TCP to a VPN tag, with UDP managed | TCP's fact or UDP's fact is a tag other than the fail-open tag. | `hold-udp-not-confirmed` |
| Any step | The balancer's initial read in this sync succeeded. | `hold-not-read` |
| Any step | The tag is in the writable set. | `not-writable` |
| Any step | The generation is readable. | `gen-unreadable` |
| TCP to the fail-open tag, UDP to a VPN tag, any ctl step | No further precondition. | none |

The `hold-not-read` check comes first, before `Precondition`. A refusal is not an error of the sync: the next sync tries again, five seconds later at most.

### What the owner does with a result (`onSync`)

| Result | Owner action |
| --- | --- |
| Cancelled, or no result | Every fact becomes `Unknown("interrupted")`. The `possible` sets are unchanged. The generation is re-read. A new sync starts. |
| `GenChanged`, or the result's generation is not the owner's | Every fact becomes `Unknown("xray-restart")`. The `possible` sets are unchanged. The generation is re-read from the live value the sync saw. A new sync starts. |
| Otherwise | The router check X is stamped with the completion time of the read. Each net's `possible` set is settled (`Settle`). Each net's `Before` fact is applied first, if it differs from the final fact, and then the final fact (`applyFact`). So every read is applied: a tag the read before the write showed gets its own switch event before the written tag's. Refusals and write errors raise events. The ctl step is settled. The owner becomes ready on the first applied sync (and the first tailscaled sample). The ctl machine may start. If a fact was `interrupted`, another sync starts. |

`applyFact` replaces the balancer's fact. For the first known fact of tcp or udp it adopts what Xray runs as the selection: the override, or `principle[0]` when the fact is `None`. Adopting `direct` starts a fail-open episode. It then sets `want` to the selection. If the planner already committed a switch for that net (`commit` marks the balancer adopted), nothing is adopted. When the fact is a tag, it emits the events below, sets `lastConfirmed`, and clears `lost`. A result whose fact is not a tag sets `lost`.

### Events

| Fact transition | Event |
| --- | --- |
| Planner Switch accepted (active mode) | `info` `switch-pending:<reason>`. Intent recorded. Shadow records the switch at once instead. |
| A read (the initial one or the read-back) shows tag B, and `lastConfirmed` is A, with A different from B | `switch` event (or `fail-open` when B is the fail-open tag), counter, and syslog line `<net> A -> B`. The reason is the intent's when the intent's `to` is B, else `reconcile`. The source is `lastConfirmed`, never `unknown`. When the initial read showed one tag and the read-back another, two events follow in that order. A hop is invisible only when no read saw it: a write applied, its read-back failed, and the next sync's initial read failed too. |
| A read shows a tag, no switch is reported, and `lost` is set | `info` `override-confirmed`: the first confirmation, or the re-confirmation after an Xray restart or a failed read. After a restart there is one event per tcp and udp net. |
| A read shows a tag and `lost` is not set | None. A write that fails and reads back the old tag emits nothing, because the hidden fact does not set `lost`. |
| A read shows the intent's `to` | The intent is cleared. |
| An intent from an older generation is not confirmed | `error` `stale-write-dropped`. The selection returns to the `from` tag (`dropStaleIntents`). |
| A refusal or a failed write | `error` `override` with a detail, once per cause. `not-writable` says the tag is missing from this generation's `ListOutbounds`. A pending outbound listing gives a read-only sync, which refuses nothing. The cause clears when a later result no longer has it. |

Switch events are emitted only for tcp and udp and only when the controller may write. The ctl balancer has its own events ([§09](#09-ctl-rotation-priority-ctl)).

### Deliberate holds

These follow from the UDP rule ([§06](#06-udp-follows-tcp)). They are not bugs, and each one raises one `override` event.

- UDP is written to direct only after TCP was read back as direct.
- TCP is written to a VPN tag only when TCP or UDP is read on a VPN tag. While neither is, TCP stays where it is and the sync writes UDP first.
- A step whose tag is missing from `ListOutbounds` is not written.
- A balancer whose initial read failed is not written in that sync (`hold-not-read`, one event per cause). The next sync retries.
- With an unreadable generation no write happens: each step is refused (`gen-unreadable`), one event per cause.

A long period of unreadable generation has these effects, all from the code. Every sync ends with `Unknown("gen-unreadable")` facts, so `actual` is empty and the compat files stay unchanged. The mode comes from `lastConfirmed` or the selection ([§08](#08-reported-mode-and-control-health)). Leases stay held, because the `possible` set is unchanged by an unknown fact. Nothing is written, and the ctl step waits (`ctlStepOutcome` does not count `gen-unreadable` as a failure). Reads continue, so the router check X is still stamped. One `override` event "xray generation unreadable; facts discarded, writes deferred" is raised once per cause, also when no write was planned (`Result.GenUnreadable`). When the generation is readable again the refusal clears silently, the facts come from reads again, and each net whose `lost` flag is set emits `override-confirmed`.

A read-only sync (shadow, or the outbound listing pending) writes nothing and raises no refusal.

> **Why a read cannot overwrite a newer write (S4).** Every balancer RPC runs in the one sync job, one job at a time, and a write is followed by its own read-back in the same job. No read can start before a write and finish after it.

## 08 Reported mode and control health

Code: [facts.go:41](../internal/controller/facts.go#L41) `forwardingMode` · [telemetry.go:77](../internal/controller/telemetry.go#L77) `snapshot` · [reconcile.go:179](../internal/controller/reconcile.go#L179) `ctlHealthKind` · [:200](../internal/controller/reconcile.go#L200) `observeCtl`

`state.json` `mode` is derived from the TCP fact, not from what the planner wants. fleet-watch opens and clears its fail-open alert on it, and treats `unknown` as no verdict.

| TCP fact | Extra condition | mode |
| --- | --- | --- |
| shadow, or no writer | selected = direct | `fail-open`, else `vpn` |
| `Tag` = direct | none | `fail-open` |
| `Tag` = another tag | none | `vpn` |
| not a tag (`None` or `Unknown`, including `writing`) | last confirmed TCP tag was direct, or selected = direct | `fail-open` |
| not a tag | anything else (never confirmed, or last confirmed was a VPN tag) | `unknown` |

So `vpn` needs a confirmed non-direct TCP override. A lost write reply, a failed read or a restart can never leave it at `vpn`.

`selections.*.selected` is the planner's tag. `selections.*.actual` is the tag of the fact, or empty when the fact is not a tag. The compat files `tcp.selected` and `udp.selected` are written only while `actual` is known.

`tailscale.control_health` has three values:

| Value | Meaning |
| --- | --- |
| `unknown` | No tailscaled sample with a known control state has been applied in this process. It stays `unknown` without a tailscaled client. |
| `ok` | The last such sample said control is connected. |
| `lost` | The last such sample said it is not connected, or the tailscaled gate rejected it (not running, `tailscale0` down). |

A sample whose RPC failed and whose gate is not `Rejected` carries no control state and changes nothing. There is no placeholder value. The ctl machine reads `Connected = (ctlHealth == ok)` and waits for a known value before it starts ([§09](#09-ctl-rotation-priority-ctl)). `wrt-fleet-watch` treats `unknown` as neutral for both `mode` and `control_health`: it neither opens nor clears the alert.

## 09 ctl rotation (priority-ctl)

Code: [ctl.go:94](../internal/controller/planner/ctl.go#L94) `CtlMachine` · [:210](../internal/controller/planner/ctl.go#L210) `Start` · [:272](../internal/controller/planner/ctl.go#L272) `Tick` · [:292](../internal/controller/planner/ctl.go#L292) `tickRotating` · [reconcile.go:419](../internal/controller/reconcile.go#L419) `maybeStartCtl` · [:454](../internal/controller/reconcile.go#L454) `ctlOverride` · [:505](../internal/controller/reconcile.go#L505) `ctlWrite` · [facts.go:298](../internal/controller/facts.go#L298) `ctlStepOutcome` · [:342](../internal/controller/facts.go#L342) `ctlStepCancelled` · [restart.go](../internal/controller/restart.go) `ctlEscalate`

This machine moves Tailscale coordination traffic through `ctl_rotation` (lab2: proxy-welcome → utri-ssh). Tailnet tags are rejected at config load. Its only input is `Connected = (control_health == ok)` from tailscaled ([§08](#08-reported-mode-and-control-health)), plus the time that value began. It keeps two override slots: `Installed` (acknowledged) and `Pending` (issued, unanswered). A refusal only clears Pending.

```mermaid
stateDiagram-v2
  [*] --> Waiting: controller start
  Waiting: wait for balancer reads, self-check, first control sample (max 60s)
  Waiting --> OK: connected and Xray holds a rotation tag (adopted)
  Waiting --> Rotating: otherwise, apply last-good
  OK --> Lost: disconnected
  Lost --> OK: connected
  Lost --> Rotating: lost for 60s, next step
  state Rotating {
    [*] --> Pending
    Pending: override issued (relay step waits for session)
    Applied: acked, waiting for reconnect (30s)
    Dwell: after escalation restart (30s)
    Pausing: all steps failed, pause 60s doubling to 10m
    Pending --> Applied: Acked
    Pending --> Pending: Refused, next step
    Applied --> Dwell: no reconnect by RestartAt, escalate
    Dwell --> Pending: dwell over, next step
    Applied --> Applied: Xray restart, wait rewrite by RewriteBy
    Pending --> Pausing: tried every step
    Dwell --> Pausing: tried every step
    Pausing --> Pending: pause over
  }
  Rotating --> OK: connected (pending step cancelled, last-good saved)
```

| Event | Effect |
| --- | --- |
| Start | Waits until the first sync was applied, the tcp and ctl balancers were read, the self-check passed and tailscaled reported control health. After 60 s without a sample it starts as disconnected (`ctl-health-unknown`). If connected and the ctl fact is a rotation tag (a read, never the principle or the want): `ok`, no write, event `adopted`. The first lease seeding (`seedLeases`) sets the ctl want to an installed in-rotation tag when no want exists, so a restart re-applies it and a cancelled first step restores it. Otherwise `rotating` on last-good (or the first entry). If Xray holds no rotation override, `MustWrite` is set, and a connected control cannot cancel that first write. |
| ok → lost → rotating | Disconnected → lost. Still lost after 60 s → `Tried=0`, advance to the next step. |
| Step issued | `Pending` set, `CtlOverride` emitted. For a relay step the owner first takes the ctl lease and continues only after the session is ready. The owner refuses at once (tag missing from `ListOutbounds`, self-check pending, Tailnet tag, relay acquisition failed): `Refused`, next step. Otherwise `ctlWrite` records the step with the previous want, sets the ctl want and asks for a sync. It writes nothing itself. The previous want is the current want, or the read ctl tag when there is no want and that tag is in rotation. A new step that replaces a pending one keeps the first `prevWant`. |
| Step settled | The sync result settles the step (`ctlStepOutcome`). The ctl fact reads as the step's tag: `Acked`. The write failed without a confirming read-back, or the sync refused it with a reason other than `gen-unreadable`: the want goes back to the previous one and `Refused`. Neither (unreadable generation, restart, a lost result, or a sync interrupted between the override and its read-back, for instance by an endpoint push): the step stays pending, the next sync carries it, and it is not a refusal. An interrupted sync is one whose ctl fact is `Unknown("interrupted")`: its unconfirmed write does not count as failed. |
| Step cancelled | `ctlStepCancelled` drops the step at once: the want goes back to `prevWant`, and the machine is not told. The next sync restores the previous want. If the running sync may still write the step's tag, the tag is already in the ctl `possible` set (`MayWrite`), so the lease keeps covering it until a read says what Xray holds. |
| Acked | Follows the read that confirms the tag, not the write. `Installed` = step. `RestartAt` = ack + `ctl_restart_after` (30 s). `DwellUntil` = RestartAt + 30 s. |
| RestartAt reached, still disconnected | `CtlRestart` and `DwellUntil` = now + 30 s. The owner then runs these checks in order:<br>· A restart of any reason after the ack: `restart-satisfied`.<br>· A fresh 2 s status says connected: `restart-skipped`.<br>· Otherwise it restarts xray-ts (`check=disconnected\|timeout\|error`), and `RestartRan` extends the dwell to completion + 30 s. |
| DwellUntil reached | Next step. Once every step was tried, it pauses and alerts `ctl-exhausted`; the pause is 60 s, doubling up to 10 min. |
| Connected while rotating | Cancels the pending step (`cancelled reason=control-connected`). If the connection was observed after the ack, last-good is saved. → `ok`, and the pause resets. |
| Xray restart | `XrayChanged`: the ack is void. An applied step drops its RestartAt and dwell and must be rewritten by `RewriteBy` = now + 60 s, or the step counts as failed. The want survives the restart, so the next sync writes it again. When a read shows the want, `Rewritten` re-arms it like a first ack. |

Each step takes about 1 min: 30 s for tailscaled to reconnect on its own, then a restart and a 30 s dwell. A silent hang shows `Online=false` after about 2.5 min; rotation starts 60 s later.

> **No fail-back (#66).** Once control reconnects on utri-ssh, the machine is `ok` and stays on utri-ssh until control is lost again. It never retests proxy-welcome.

## 10 xray-ts restarts

Code: [planner/restart.go](../internal/controller/planner/restart.go) `RestartPolicy` · [controller/restart.go](../internal/controller/restart.go) `wanChangeTick`, `restartTick`, `restartXrayTS`, `ctlEscalate`

xray-ts carries tailscaled's coordination and DERP legs. A restart costs 2–8 s of DERP-relayed traffic, so it runs only for one of two triggers:

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Idle
  Idle --> Flagged: WAN signature changed
  Flagged --> Flagged: gap not over (30s since last attempt ended)
  Flagged --> Restarting: gap over
  Restarting --> Idle: ok
  Restarting --> Flagged: failed or timed out (10s)
  Idle --> Escalation: ctl CtlRestart
  Flagged --> Escalation: ctl CtlRestart (never waits for the gap)
  Escalation --> Idle: ok, also clears the WAN flag
  Escalation --> Flagged: failed, flag unchanged
```

- **wan-change:** the WAN device addresses or the main-table IPv4 default route changed. The first sample is the baseline. It is off with `wan_restart: false`, as on lab2, where the mwan3 hook owns WAN restarts.
- **escalation:** requested by the ctl machine ([§09](#09-ctl-rotation-priority-ctl)) and run immediately.
- Every attempt starts the 30 s gap, failed ones included. Only a successful attempt clears the WAN flag. Shadow never restarts.

## 11 utri-socks session and leases

Code: [utrisocks.go](../internal/utrisocks/utrisocks.go) `Manager` · [planner/leases.go:28](../internal/controller/planner/leases.go#L28) `Leases` · [controller/leases.go:128](../internal/controller/leases.go#L128) `syncLeases` · [:227](../internal/controller/leases.go#L227) `onUtri` · [facts.go:27](../internal/controller/facts.go#L27) `mayBe`

The `ssh -D` SOCKS session to the relay (separate from reverse_ssh) runs only while some lease wants it.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> none
  none --> starting: Acquire, launch ssh
  starting --> ready: SOCKS port answers
  starting --> stopping: not ready in 10s
  starting --> none: ssh exited (local, host-key or remote error)
  ready --> draining: no leases for 600s
  draining --> ready: Acquire
  draining --> stopping: no established flows, or drain limit
  stopping --> none: exited (TERM, KILL every 5s)
  stopping --> starting: exited while leases are back, relaunch
  ready --> none: ssh died, session-lost
```

### Leases: a pure function of state

| Lease | Held while |
| --- | --- |
| `tcp:sel` | The TCP selection is utri-ssh, or the TCP override may be utri-ssh (`tcpMayUseUtri`) |
| `ctl` | The installed or pending ctl step is utri-ssh, or the ctl override may be utri-ssh (`ctlMayUseUtri`) |
| `tcp:prewarm` | A TCP round is open, or TCP is in fail-open, and utri-ssh is a candidate |
| `tcp:probe` | A relay probe is in flight |

An override *may be* a tag (`mayBe`) when the balancer's `possible` set holds it ([§07](#what-the-override-may-be)). The set grows when a sync starts that may write the tag, and it shrinks only on a read. So an unknown fact, a lost result or a failed read-back never releases the lease of a path that may be in use. For ctl, a step toward utri-ssh is covered from the moment its sync starts, even if the machine cancelled it meanwhile.

`syncLeases` runs after every batch: missing leases are acquired before extra ones are released, so the session never dips. At startup the leases are seeded from the first successful TCP and ctl reads, so an adopted session doesn't start its idle timer while Xray still routes through it.

The planner sees a reduced view: `None` `Starting` `Ready`. A failed acquisition is a `path` observation of utri-ssh, even for a local cause, so the member is down for max_age. Host-key failures back off from 20 s, doubling up to 10 min. A held lease on a stopped session is re-acquired after 15 s, or at once if a failover round is waiting for utri.

## 12 Invariants and how they are checked

The contracts are listed in [the invariants document](wrt-priority-v2-invariants.md): safety invariants I1 to I8, liveness invariants L1 to L3, and the fault model. One principle covers the commit layer: **unknown is never evidence of anything**, whether for write guards, telemetry, events or leases. Every reader of a fact is in `internal/controller/facts.go`.

The Codex round 7 findings, two more that the fault run found, and three that Codex round 1 on the rebuild found are closed this way:

| Former gap | Invariant | What prevents it now |
| --- | --- | --- |
| B1: mode stayed `vpn` while TCP was unknown | I2 | `forwardingMode` says `vpn` only for a confirmed non-direct TCP fact ([§08](#08-reported-mode-and-control-health)). |
| B2: a `from=unknown` switch event on any ack | I5 | Events come from the read that confirms the new tag. The source is the last confirmed tag ([§07](#events)). |
| B3: the `tcp:sel` lease dropped while TCP was unknown | I4 | The lease stays while the `possible` set holds the relay path ([§11](#11-utri-socks-session-and-leases)). |
| S4: an old read overwrote a newer ack | I8 | One sync at a time makes every balancer RPC, and each write is read back in the same job ([§07](#07-balancer-commit-tcp-udp-ctl)). |
| S5: `control_health` was `ok` before the first sample | I7 | `control_health` is `unknown` until a sample ([§08](#08-reported-mode-and-control-health)). |
| New: a switch was never reported after a lost reply | I5 | The read-back after a failed write still confirms the tag, and that read emits the event. |
| New: a ctl write went out with the generation unreadable | I6 | `commit.Run` refuses every write whose own generation check is unreadable (`gen-unreadable`, [§07](#preconditions)). |
| Rebuild round 1: a blind write after a failed read | I3 | No read, no write: a balancer whose initial read failed is not written (`hold-not-read`). |
| Rebuild round 1: a skipped final generation check | I3 | The final check always runs and is authoritative. Unreadable at the end: every fact is `Unknown("gen-unreadable")`. |
| Rebuild: a pre-write read cleared the record of a later unconfirmed write, and the lease was released | I4 | One `possible` set per balancer, updated by `MayWrite` and `Settle` and shrunk only by a read. `TestExhaustivePossibleSet` checks it exhaustively ([§07](#what-the-override-may-be)). |
| Rebuild: startup adoption erased a newer decision | L2 | A committed switch supersedes adoption: `commit` marks the balancer adopted, so the first read is an ordinary fact and the sync writes the wanted tag ([§05](#applying-a-switch)). |
| Rebuild: a restart during the statistics RPC after the final check | I3 | Statistics left the sync. The sync's final generation check is its last call, and the statistics result is applied only for the current generation. |
| Rebuild: an interrupted ctl write counted as a refusal | L1 | The ctl step stays pending for the next sync when its sync was interrupted or its result lost ([§09](#09-ctl-rotation-priority-ctl)). |
| Rebuild round 1: a pre-write read was discarded | I5 | Every read is applied: `Result.Before` is applied before the final fact, so each hop a read showed is reported. |

A seeded random fault run (`TestChaos` in `internal/controller/chaos_test.go`) drives the real `Loop` on the fakes. After every step it checks I1 to I8 against the fake Xray's real state. I3 has no grace for an unreadable generation or a failed read. After the final heal it checks L1 exactly (at 15 s after the heal and at every reconcile boundary up to 60 s) and L2 (the real TCP override is off direct at 60 s). It enforces every id it implements. It also enforces `E1`, a harness check on event economy (a bound on `override-confirmed` events per net), which is not an invariant of the document. The I5 check also requires that a successful read returned the event's target tag between the previous event of that net and the event. A restart after a sync's final check is accepted by the invariants (A2, b) and corrected by the next generation check. On the code before the rebuild it reproduced B1, B2, B3 and S5 and found the two new gaps.

To replay, set `WRT_CHAOS_SEED=<n>` and run `go test ./internal/controller -run TestChaos -v`: this runs exactly that seed and prints the action log. `WRT_CHAOS_SEEDS=<n>` (default 40) and `WRT_CHAOS_STEPS=<n>` (default 150) widen the run. To shrink a failure, run `GOMAXPROCS=1 WRT_CHAOS_SEED=<n> WRT_CHAOS_MIN=<id> go test ./internal/controller -run TestChaosMinimize -v`.

---

Sources: `internal/controller`, `internal/controller/commit`, `internal/controller/planner`, `internal/health`, `internal/tsapi`, `internal/utrisocks`, `internal/config` after the commit-layer rebuild (`5d88d63`). Defaults from `config.go`; lab2 values from `tooling/templates/wrt-priority-v2/routers/lab2.json`.
