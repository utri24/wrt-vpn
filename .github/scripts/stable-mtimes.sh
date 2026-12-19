#!/usr/bin/env bash
# Give the files Go tests may open a modification time derived from their
# content. `go test` keys a cached result on the size and mtime of every file
# the test opened inside the module; a fresh checkout stamps all files "now",
# which would make every such package rerun. With content-derived times an
# unchanged file keeps its time across checkouts and a changed file gets a new
# one, so the cache stays correct.
set -euo pipefail
dirs="cmd internal tooling/templates"
# 59 bits of the SHA-256 of the bytes on disk: 30 bits as seconds (a date
# before 2005, never in the future, which Go would refuse to cache) and 29 bits
# as nanoseconds. Regular files only; symlinks are left alone.
find $dirs -type f -print0 | while IFS= read -r -d '' path; do
  h=$(sha256sum < "$path") # from stdin: no file name, so no escaping in the output
  sec=$(( 0x${h:0:8} >> 2 ))
  nsec=$(( 0x${h:8:8} >> 3 ))
  touch -d "@${sec}.$(printf '%09d' "$nsec")" -- "$path"
done
# Directory listings are hashed by name; pin the directories' own times.
find $dirs -type d -exec touch -d '@1500000000' {} +
