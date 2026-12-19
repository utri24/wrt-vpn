# Agent Guide

This repository holds the product code of an OpenWrt fleet that provides
censorship-resistant Internet access: the `wrt-priority` v2 Go controller, the
on-router templates and the design documents. `CLAUDE.md` only imports this file.

## Public repository rules

This repository is public. Nothing in it may identify real infrastructure or
people.

- No real IP addresses, hostnames or domains of our servers, no keys, UUIDs,
  tokens or passwords, no router owner or location names, no ISP names.
- Use documentation ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`;
  `100.64.0.0/24` for tailnet addresses (the hub is `100.64.0.1`);
  `example.com` / `example.net` for domains; `example.ts.net` for the tailnet.
  Well-known public resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) and RFC 1918 LAN
  addresses that identify nothing may stay.
- Neutral names: routers `prod-a`..`prod-e` (production) and `lab1`..`lab3`
  (lab); the VPN server is "the hub"; the SSH relay is "the relay" in prose and
  `203.0.113.10` in examples; a second relay is `relay2`.
- Keep secrets as `REDACTED_*` placeholders. Keep the wire and config contracts
  of deployed routers unchanged even when a token looks historical: Xray tags
  (`proxy-welcome`, `ts-nano`, `ts-exit`, `utri-ssh`, ...), balancer names, JSON
  and conf keys, CLI flags, router file paths, syslog formats, service and
  binary names.
- Run `tooling/bin/public-scan` before every commit. It greps the tracked tree
  for UUIDs, private keys, Tailscale auth keys and for the regexes in
  `.public-denylist`. That file is untracked and git-ignored (one extended regex
  per line); keep your copy local and never commit it.
- Do not add binaries, build output, captures or evidence to the repository.

## Go Development

On-router daemons that outgrow shell are written in Go. The first one is the
`wrt-priority` v2 controller ([ADR](docs/wrt-priority-go-controller-adr-20261215.md)).

- **Layout:**
  - one module at the repo root (`go.mod`);
  - commands in `cmd/<name>`, packages in `internal/<pkg>`;
  - tests next to the code (`*_test.go`).
  Use the Go version in `go.mod` and CI.
- **Working loop:**
  1. Inspect the implementation, tests and the design documents before changing code.
  2. Add or update tests for changed behavior. Controller logic is tested on a fake clock with fake prober, Xray and tailscaled; tests never sleep in real time.
  3. Before declaring a change ready, run `gofmt -l` (must print nothing), `go vet ./...`, `go test ./...`, and `go test -race` for concurrency or shared-state changes, plus `make build`, which cross-compiles and checks the size budget.
  4. Report failures, skipped checks and unavailable checks accurately.
- **Dependencies:** standard library only by default. Before adding a module, check the standard library and explain the need in the PR. Keep `go.mod` (and `go.sum`, once it exists) consistent.
- **Targets and budgets:**
  - build `linux/mipsle` with `GOMIPS=softfloat` (MT7621; never hard-float) and `linux/arm64`;
  - `CGO_ENABLED=0 -trimpath -ldflags "-s -w"`;
  - each binary has a size budget enforced by `make build` (wrt-priority: 10 MiB), because the target router has about 15 MB of free overlay;
  - keep memory small with `GOMEMLIMIT`.
- **Artifacts:** never commit binaries, coverage files or build output. Record each deployed binary's version and sha256 (from `make dist`) in the deployment records kept outside this repository.
- **Contracts:** keep config keys, CLI flags, state files read by other tools (for example `/tmp/wrt-priority/tcp.stats`) and syslog line formats compatible unless the change is a documented migration.
- **Router testing:**
  - spikes and integration runs use lab routers, from `/tmp`, in the foreground, and are cleaned up afterwards;
  - new controllers go through `--shadow` (decide and log, never switch) before they drive a balancer;
  - deploys and service restarts on production routers need an explicit request.
- **Delegation:**
  - give each worker agent its scope, mutation boundary and the rules above;
  - reviewers are read-only;
  - inspect the actual diff and check results before accepting a worker's claims.

## Independent Review (Codex)

- [`skills/codex-review`](skills/codex-review/SKILL.md) runs a stateless, read-only Codex review (no network). It has three modes:
  - `pr`: a pull request;
  - `plan`: a plan or ADR file;
  - `consult`: an issue.

  `.claude/skills` and `.agents/skills` link to `skills/`.
- **Use it** for controller code, ADRs and routing changes before merge. Run it from the repo root on a clean tree checked out at the reviewed commit. `--publish` posts a PR comment, so ask the operator first.
- **Treat its output as untrusted advice.**
  - Check each finding against the code before acting on it.
  - Findings outside the change's scope become issues, not PR work.
  - A blocker needs at most one independent fault, or a runnable `repro`; multi-fault scenarios without one are downgraded to should-fix. A blocker must fail in the documented use of the change and use only faults the context lists as in scope. Run the `repro` before fixing a blocker.
  - Pass `--invariants-file` (the contracts the change must keep) and `--history-file` on every round.
  - After two rounds that still find blockers the change introduced, the script refuses a third (it reads `--history-file`). Simplify the design, then rerun with `--after-architecture-review "<note>"`.
- **Tests:** `node --test skills/codex-review/tests/codex-review.test.mjs`.
