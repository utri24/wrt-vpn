# Bundle invariants

- B1 No real values (addresses, ids, keys, names) in this repository: templates,
  testdata and code hold placeholders and documentation values only.
- B2 The builder never writes a secret value to stdout, stderr or logs.
- B3 A bundle is complete as files: restoring it with `sysupgrade -f` or LuCI "Restore
  backup" and rebooting yields a working router without running `wrt-bundle-apply`.
- B4 A bundle contains only members under the allowed path list; the apply script
  refuses anything else.
- B5 A bundle for router A is never applied to router B without an explicit override,
  on the remote paths (`wrt-bundle-apply`, `wrt-upgrade`). LuCI restore on a router in
  setup state is an on-site operator step without a technical target check.
- B6 Applying a bundle keeps at least one management path: the relay configuration and
  the operator key are part of every bundle; a remote apply that loses management is
  restored automatically by the confirm timer.
- B7 Builds are deterministic: the same spec and secrets give the same archive bytes.
- B8 Unresolved placeholders fail the build.

Faults in scope: a spec with a missing or extra key; a missing secret file; a bundle
for the wrong router; the SSH session of the operator drops during apply; a service
fails to start after apply; the router reboots during apply.
