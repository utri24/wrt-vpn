# wrt-vpn

Tooling for a small fleet of OpenWrt routers that give censorship-resistant
Internet access in a network with TSPU/RKN filtering. Each router runs Xray and
chooses, at run time, between several independent paths to the outside world:

- **Xray VLESS REALITY (Vision, optionally XHTTP)** to a VPN hub, plus a second
  VLESS path to the hub over **Tailscale**;
- **Tailscale exit node** (`ts-exit`), reached through marked sockets and policy
  routing;
- **SSH relay**: a SOCKS5 `ssh -D` session to a relay host that only runs sshd,
  so that protocol fingerprinting cannot cut the management channel;
- **direct** as the fail-open last resort. Russian and private destinations always
  go direct.

Every router also keeps two independent management paths: Tailscale SSH and a
reverse SSH listener on the relay.

## Contents

| Path | What it is |
| --- | --- |
| `cmd/wrt-priority`, `internal/` | `wrt-priority` v2: the Go controller that probes the paths lazily, drives the Xray `priority-tcp`, `priority-udp` and `priority-ctl` balancers over the Xray API, fails open to direct, and runs the fleet DNS daemon. Standard library only. |
| `tooling/templates/` | Files that run on the routers: init scripts, configs, shell tools (`wrt-priority` v1 shell controller, `wrt-priority-v2`, `tproxy-capture`, `ts-exit`, `tailscale-control-proxy`, `reverse_ssh`, `utri-socks`, `dns-vpn-endpoint`, `wrt-dns`, `linkmon`). Per-router examples use neutral names (`prod-a`, `lab1`). |
| [`docs/network-failure-model-adr-20261220.md`](docs/network-failure-model-adr-20261220.md) | Proposed fault scenarios and recovery gates for routing experiments. |
| `docs/` | Architecture decision records, invariants, the state model and the fleet routing schema. Start with [wrt-priority-fleet-schema.md](docs/wrt-priority-fleet-schema.md) and [the v2 controller ADR](docs/wrt-priority-go-controller-adr-20261215.md). See the [proposed v3 multi-WAN and VPN routing ADR](docs/wrt-priority-v3-routing-adr-20261220.md) for the migration plan. Evaluate [Xray-native routing and controller consolidation](docs/xray-native-routing-adr-20261220.md) first. |
| `skills/codex-review/` | A stateless, read-only Codex review helper for pull requests, plans and issues. |
| `tooling/bin/public-scan` | Pre-commit scan that keeps real identifiers out of this public repository. |

## Build and test

Requires the Go version in `go.mod`.

    gofmt -l .          # must print nothing
    go vet ./...
    go test ./...
    go test -race ./... # for concurrency changes
    make build          # cross-compiles linux/mipsle (softfloat) and linux/arm64, checks the 10 MiB size budget
    make dist           # adds dist/SHA256SUMS

Targets are the MT7621 (`GOMIPS=softfloat`, never hard-float) and arm64, built with
`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`. Binaries are never committed.

Other checks: `node --test skills/codex-review/tests/codex-review.test.mjs` and
`sh tooling/bin/public-scan`.

## Status

The repository is extracted from a private fleet repository. It contains the
product code only: no inventory, router state, credentials or evidence. Example
addresses use the documentation ranges, and router names are neutral. Some
identifiers (`utri-ssh`, `utri-socks`, `proxy-welcome`, `ts-nano`, ...) are wire or
config contracts with deployed routers and keep their historical spelling.

See [AGENTS.md](AGENTS.md) for contributor and agent rules.
