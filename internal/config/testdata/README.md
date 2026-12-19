# config testdata

`lab1.json` and `lab2.json` are golden **lab** configs (lab1 and lab2 are the
lab routers) in v2 path order: `ts-nano`, `proxy-welcome`, `utri-ssh`
(`ts-exit` is not deployed yet). They are derived from
`tooling/templates/wrt-priority/routers/wrt{1,4}.conf`.

- lab2 drops `proxy-welcome-xhttp` (ADR). Its UDP probe ports are
  19201 `proxy-welcome` and 19202 `ts-nano`; lab1 uses 19200 and 19201.
- The utri ssh user for lab2 (`lab2-socks`) follows the lab1 naming and is
  unverified.
- They are test fixtures, not deployable production configs.
