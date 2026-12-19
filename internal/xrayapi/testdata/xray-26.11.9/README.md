# Xray 26.11.9 golden gRPC responses

Captured 2026-12-15 on lab router `lab1` (Xray 26.11.9, API 127.0.0.1:19090) with
`wrt-priority debug xray-dump <method> [args]` (dev build). Read-only calls only.
Each `.pb` file is the raw protobuf response message (gRPC frame header stripped).

| file | call |
|---|---|
| getbalancerinfo-priority-tcp.pb | GetBalancerInfo priority-tcp (no override, principle proxy-welcome) |
| getbalancerinfo-priority-ctl.pb | GetBalancerInfo priority-ctl (no override, 3 principle targets) |
| testroute-probe-ts-exit.pb | TestRoute inbound=probe-in user=probe-ts-exit -> ts-exit |
| testroute-unknown-user.pb | TestRoute inbound=probe-in user=nosuchuser -> blocked |
| getsysstats.pb | GetSysStats (uptime field 10 = 353 s at capture) |
| querystats-outbound.pb | QueryStats pattern "outbound", reset=false |
| getbalancerinfo-unknown-error.txt | GetBalancerInfo no-such-balancer: grpc-status 2, message "app/router: cannot find tag" |
| listoutbounds.synthetic.pb | SYNTHETIC, see below |

Observed quirks: zero-valued counters are returned without field 2; an empty
override is an empty `override` submessage (field 5, length 0).

## Sanitization

All real captures contain only tags, counter names, numbers and loopback
inbound names; no addresses, UUIDs or keys.

The real ListOutbounds response embeds full outbound configs (server
addresses, UUIDs, REALITY keys), so it is NOT stored. `listoutbounds.synthetic.pb`
is a re-encoding of the real response that keeps the real tags (field 1) and,
for fields 2 (SenderConfig) and 3 (proxy settings), only the `TypedMessage`
type URL (inner field 1) with the value (inner field 2) removed.
