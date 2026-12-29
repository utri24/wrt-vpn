# Plan: throughput check of the selected path

Status: draft for review. Contracts: S1 to S5 below, to be added to the
[invariants](../wrt-priority-v2-invariants.md).

## Goal

Path probes fetch 24-96 KB, so a path that works but is slow stays selected. Compare
the selected TCP path with the one path that would replace it. If the replacement is
repeatedly and clearly faster, swap the two for a while.

Off unless the config has a `speed` section. Thresholds are provisional until lab
data exists. Non-goals: UDP, ranking all paths by speed, `direct`.

## The pair

A is the selected TCP path: the planner's choice, and outside shadow also the tag
confirmed in Xray. While the two differ, nothing is measured. B is the path directly
below A in the effective order. If B is `last_resort`, a Tailnet path of a relayed
peer, rejected, failed or in back-off, there is no pair and no measurement; the check
never looks further down.

A and B must both have passed the self-check (TestRoute) in the current Xray
generation before every download, for the same probe user that the download uses.

## One download

Through the probe inbound as user `probe-<tag>`: `bytes` (default 4 MB) from `url`,
10 s limit. The request asks for that range, and the reader stops the transfer at
`bytes` whatever the server sends. The rate counts what arrived after the first 256 KB; reaching the time
limit is a valid result. An error or less than 256 KB is void.

A comparison starts and goes on only while all of this holds, checked again for every download
(the uplink, the day and the Xray generation once more right before the start):

- both paths still form the pair, and no TCP round, burst or tunnel repair is open;
- users are idle: two reads of Xray's outbound counters 5 s apart, both made by this
  job after its previous download ended, show less than 1 Mbit/s in total. A failed read, a counter that went back or another Xray
  generation is not idle;
- the wired uplink is up: `ubus` reports `wan_interface` (default `wan`) up and,
  where mwan3 runs, online. Unknown means no. As in the
  [WireGuard plan](wg-path.md), a router with this section must not have mwan3 rules
  that send the router's own traffic, or single destinations of the paths, to another
  uplink while the wired one is online; the README says so;
- the budget has room: `daily_mb` (default 300), counted in response bytes. It is per
  state dir, so shadow and active count separately.

Budget: the full `bytes` plus 5 % are charged to the current day and written to the
state dir before the download starts, and are never given back. So a crash or a
download across midnight can only charge too much. An unreadable ledger means the
budget of the day is spent.

The counters are read again afterwards. More than 20 % foreign bytes make it void.

It runs in its own worker class with exactly one slot outside the shared pool, like
the tunnel job, so it takes no slot from probes, syncs or self-checks. It shares the
WAN with them; a probe that fails during a download is judged as usual, which at worst
costs a false alarm that the +15 s confirmation closes. The download is cancelled as
soon as a TCP round opens.

## Decision (`planner.SpeedPolicy`, pure)

Every `interval` (default 1800 s, with jitter): measure A.

1. A reaches `slow_mbit` (default 5): fine. The streak ends.
2. Slow: measure B, then A again. The comparison counts if B reached `slow_mbit` and
   `ratio` (default 2) times the better rate of A. Then the next comparison is due in
   5 minutes instead of a full interval. If it does not count, the streak ends.
3. After `confirm` (default 3) counting comparisons in a row: swap A and B.
4. B is slow too: alert `slow-paths` (at most hourly), nothing changes.

A void download leaves the streak as it is and ends the comparison.

Evidence belongs to one key: A, B, the selection epoch, the Xray and endpoint
generation, the WAN fingerprint and the tunnel flow number. When the key changes, a
running download is cancelled, its result ignored, and the streak ends.

## The swap

`TCP.Slow = {Tag: A, Below: B, Until}`. For TCP only, `View.Order` first applies the
relayed-peer rule. Then, only if A stands directly above B in that order, the two are
exchanged. In any other case the entry has no effect, so no third path ever moves and
the relayed-peer tiers always win. With a relayed peer a Tailnet path and another one
are never exchanged, even where the relayed-peer rule left them adjacent. UDP keeps its order. TCP moves to B through the
normal fail-back burst; B's recovery probe is due at once.

At `Until` the entry is removed, A's recovery probe is due at once, and A returns
through a normal burst.

- `hold` starts at 3600 s and doubles for each further swap of the same pair, up to
  24 h; a measurement of A at `slow_mbit` or more resets it. So with steady rates the
  selection changes at most twice an hour at first and about twice a day later.
- The swap ends early when the Xray or endpoint generation, the WAN fingerprint or
  A's tunnel flow changes. The doubling is kept.
- While a swap is active nothing is measured.

## Contracts

- S1 speed-is-optional: without the section nothing is measured and the order is
  unchanged. A download never changes a path's health or ledger.
- S2 bounded-volume: the downloads started on one day never exceed the budget, also
  across restarts.
- S3 wired-only: no download starts unless the wired uplink is known to be up.
- S4 proven-swap: TCP order changes only after `confirm` counting comparisons in a
  row under one key, and only in favour of the path that was measured faster.
- S5 always-a-path: a swap only reorders two TCP paths. It never removes a path from
  failover, never touches UDP or ctl and never leads to fail-open.

## Tests

Policy tables on a fake clock, including three full cycles of swap and return; loop
tests for each condition, a TCP and a UDP probe becoming due during a download, void results, a key change during a download, the ledger
across a restart and midnight, a full pool, a round opening during a download, UDP
unchanged, a relayed peer before and during a swap; the random fault run with the
section enabled, checking S2, S4, S5 and the existing invariants.
