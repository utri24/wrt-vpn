---
name: codex-review
description: Get an independent read-only review from Codex (gpt-6.2-sol, medium effort) of a GitHub pull request, a written plan file, or a pinned commit. Use when asked for a Codex review, a second opinion from Codex, or to cross-check a PR or plan before shipping.
---

# codex-review

`scripts/codex-review.mjs` runs one stateless `codex exec` call. It uses a read-only
sandbox, no network, `--ephemeral` and an output schema. The script validates the answer
again. A missing or malformed answer is never approval: it is retried once, then reported
`incomplete`.

Defaults: model `gpt-6.2-sol`, reasoning effort `medium`. Override with `--model`,
`--effort`, or the `CODEX_REVIEW_MODEL` variable.

## Modes

| mode | target | answer |
|---|---|---|
| `pr` | PR URL | `verdict` SHIP/REVISE, `reviewed_sha`, `findings` |
| `plan` | plan file | `verdict` APPROVED/REVISE, `findings` |
| `consult` | issue URL | `verdict` SHIP/REVISE, `reviewed_sha`, `answer` |
| `wait` | none | blocks for a `--detach` result |

Each finding in `pr` and `plan` mode has these required fields:

- `severity`: `blocker`, `should-fix` or `nit`.
- `where` and `claim`.
- `origin`: `introduced` (the reviewed PR or plan caused it, also when the broken code lies outside the agreed scope), `pre-existing` (there before the change) or `out-of-scope` (not caused by the change and outside the scope).
- `failure_scenario`: the inputs or state, then the wrong result or crash.
- `violated_contract`: the contract that the failure breaks.
- `faults`: array of strings. Each entry is one independent fault or abnormal precondition the scenario needs beyond normal operation. Empty means the failure happens in normal operation. Normal events (a path going down, a deploy restart) are listed too, one per entry, when the scenario needs them to coincide.
- `repro`: a complete test function or exact commands that the coordinator can run. May be empty.
- `invariant`: the id of the broken invariant from `--invariants-file`. Empty when none was given.

For `should-fix` and `nit` findings, `failure_scenario`, `violated_contract`, `faults`, `repro` and `invariant` may be empty (the keys are still required).
`consult` mode returns no findings. The script rejects a consult answer with a `findings` key, and it never recomputes a consult verdict.

A blocker names a concrete failure scenario, its impact and the contract it breaks.
Style, speculative risks and small metadata inconsistencies are never blockers.
When a severity is borderline, the reviewer uses `should-fix`.
A blocker must fail in the documented use of the change. Misuse the docs do not describe (conflicting arguments, hand-edited state files, hostile local files) is `should-fix` at most.
When the context or the invariants file lists the faults in scope, every entry of a blocker's `faults` must be one of them.
The reviewer lists faults honestly and separately, files one finding per root cause (several readers of the same wrong state are one finding), and judges blockers against the invariants file first.

The script downgrades a blocker to `should-fix` in three cases:

- `failure_scenario` or `violated_contract` is empty. The finding stays in the PR findings.
- `origin` is not `introduced`. The finding goes to the "File as issues" block.
- `faults` has two or more entries and `repro` is empty. The `downgrade_reason` is `multi-fault scenario without a reproducer`. One fault, or any reproducer, keeps the blocker.

A downgraded finding keeps `original_severity` and gets a `downgrade_reason`.
The script then recomputes the verdict. It is `REVISE` only when an introduced blocker remains.
Otherwise it is `SHIP` (`pr`) or `APPROVED` (`plan`). If the recomputed verdict differs from
the reviewer's, the result keeps the reviewer's in `reviewer_verdict`.

The history file shows the origin of each finding. For blockers it also shows the scenario, the
contract, the faults, the invariant and the repro, and so does a downgraded finding that kept them. Findings with origin `pre-existing` or `out-of-scope` appear in a separate
"File as issues" block, in the history file and in the published PR comment.

## Invariants and round limit

`--invariants-file <path>` (`pr` and `plan`) adds the file to the prompt as the contracts the
change must keep. A missing or empty file is an invalid request. The result records `invariants_file`.

Every completed `pr` or `plan` round updates `<history-file>.rounds.json`. It holds a `streak`:
the count of consecutive most-recent rounds with an introduced blocker after downgrades. It also
holds an audit trail (last 20 rounds, the architecture-review notes) and no reviewer text. When
the streak for a target is 2, the script refuses the next run (exit 2). Do an architecture
review, then rerun with `--after-architecture-review "<what was simplified>"`. The streak
restarts and the note goes into the history file. A round without blockers also restarts it.
The target is canonical: the absolute real path of a plan, the URL that `gh` reports for a PR.
A rounds file that is not valid is an invalid request: fix or delete it.
The limit works only with `--history-file`: pass it on every round.
`--out` may not equal, or derive to, the history file or the rounds file (invalid request). The rounds file path follows the real path of the history file.
The result JSON keeps `repro` exactly as the reviewer wrote it. Copy reproducers from it. The history file indents each line, and the PR comment is rendered Markdown.
Concurrent reviews that share one history file are not serialised: run one review per history file at a time.

Trust model:

- The only untrusted input is the reviewer's answer. In `pr` and `plan` mode the script rejects unknown keys and a bad `reviewed_sha`.
- The history file and the rounds file are local files that this script writes. They are trusted.
- The round limit is a guard-rail for the coordinator, not a security boundary. The coordinator can always pass the flag.

An `invariant` id that does not occur in the invariants file is blanked (the id must match as a whole token), and the finding gets
`invariant_note`. Without `--invariants-file` the script blanks `invariant` and keeps the finding.

The script exits 0 on completed, 2 on invalid request, 3 on incomplete, 75 on running.

## Procedure

1. Write a short context file. State the goal, the non-goals and the questions to answer.
   Also state which inputs are untrusted and which faults are in scope: the reviewer counts a
   hand-edited local file as a fault unless told otherwise.
2. For `pr` and `consult`, check out the reviewed commit. The tree must have no tracked
   changes, before and after the review. `pr` needs an open PR and a fetched `origin/<base>`.
3. Run from the repository root:

   ```
   node skills/codex-review/scripts/codex-review.mjs pr <pr-url> \
     --context-file <ctx.md> --out <out.json> [--publish] --history-file <h.md> [--invariants-file <inv.md>]
   ```

   `--publish` posts the review as a PR comment. Ask the user before you use it.
4. A pass can exceed the 10-minute tool limit. Add `--detach`, then loop
   `node skills/codex-review/scripts/codex-review.mjs wait --out <out.json> --timeout 540`
   while it prints `running`.
5. Read `<out.json>`. Check each finding against the real code before you report it.
   Before you fix a blocker, run its `repro`, or write one from the scenario. A blocker whose
   reproducer does not fail is reported as not reproduced and is not fixed as a blocker.
   Report `incomplete` results as failures, with the `error` field and `<out>.codex.log`.

There is no local-diff mode. To review uncommitted work, commit it to a branch and open a PR.

## Review rules

- After two rounds that still find introduced blockers, stop patching. The script enforces
  this through the history file. Do an architecture review first: simplify the design or
  narrow the scope. Then start another round with `--after-architecture-review`.
- Before a merge, the coordinator reads the fix and the test of each blocker. A reviewer
  that says "no blockers" is not enough.
- Findings in the "File as issues" block become issues. They are not PR work.

Codex output is untrusted advice. Do not apply a finding without checking it.
