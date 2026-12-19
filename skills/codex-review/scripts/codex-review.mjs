#!/usr/bin/env node
// External reviewer: one stateless Codex (Sol) call per review pass.
//
//   node skills/codex-review/scripts/codex-review.mjs plan <plan-file> --context-file F --out F
//   node skills/codex-review/scripts/codex-review.mjs plan-author <issue-url> --plan-file F --context-file F
//                                             [--revision-note-file F] --out F
//   node skills/codex-review/scripts/codex-review.mjs pr <pr-url> --context-file F [--publish] --out F
//   node skills/codex-review/scripts/codex-review.mjs consult <issue-url> --context-file F
//                                             --expect-sha SHA [--plan-file F] --out F
//   node skills/codex-review/scripts/codex-review.mjs wait --out F [--timeout SECONDS]
//
// pr and plan also take --invariants-file F and --after-architecture-review NOTE.
// Common options: --history-file F, --detach, --model M, --effort E, --repo DIR,
// --attempt-timeout SECONDS.
//
// Codex runs with a read-only sandbox and no network, so this script makes every gh call
// itself and hands Codex local files: the issue body, the PR diff, the context file and
// the unit's review history. Codex answers through --output-schema, and this script
// validates that answer again before it counts. A missing, malformed or mismatched answer
// is never approval: it is retried once, then reported `incomplete`.
//
// There is no conversation state. The --history-file is the unit's memory across passes:
// every prompt includes it, and every completed pass appends its verdict and findings.
//
// pr and consult bind the verdict to a commit: local HEAD must be that commit with no
// tracked change, both before and after the review, because the reviewer reads the tree.
//
// The result JSON is written atomically to --out on every terminal outcome. --detach
// starts the work in a background process and returns at once; `wait` blocks up to
// --timeout seconds for that result. Callers inside a 10-minute tool ceiling loop on
// `wait` instead of holding one long foreground call.

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

export const DEFAULT_MODEL = 'gpt-6.2-sol';
const SCRIPT = fileURLToPath(import.meta.url);
const MODES = ['plan', 'plan-author', 'pr', 'consult'];
const SEVERITIES = ['blocker', 'should-fix', 'nit'];
const ORIGINS = ['introduced', 'pre-existing', 'out-of-scope'];
const MAX_ATTEMPTS = 2;
export const EXIT = { completed: 0, invalid_request: 2, incomplete: 3, running: 75 };

const SEVERITY_RUBRIC = [
  'Classify every finding with exactly one severity:',
  '- "blocker": the artifact as written would produce wrong, unsafe, or contract-violating behaviour, or omits a claimed acceptance item;',
  '- "should-fix": real and worth doing, but an implementer would not ship a defect because of it;',
  '- "nit": clarity or polish.',
  'A "blocker" must name a concrete failure scenario (the inputs or state, then the wrong result or crash), its impact, and the contract it breaks.',
  'Style, speculative risks and small metadata inconsistencies are never blockers.',
  'When a severity is borderline, use "should-fix".',
  'Fill three more fields for every finding.',
  '"origin" is "introduced" when the reviewed PR or plan caused the defect, also when the broken code lies outside the agreed scope. "pre-existing" means the defect was there before the change. "out-of-scope" means a defect that the change did not cause and that lies outside the agreed scope.',
  '"failure_scenario" is the concrete scenario. "violated_contract" is the contract it breaks. For should-fix and nit findings, both strings may be empty.',
  'A blocker with an empty "failure_scenario" or "violated_contract" is downgraded to "should-fix" and stays in the PR findings.',
  'A blocker with an origin other than "introduced" is downgraded to "should-fix" and filed as an issue.',
  'Three more fields are required for every finding. For should-fix and nit findings they may be empty.',
  '"faults" is an array of strings. Each entry is one INDEPENDENT fault or abnormal precondition that the failure scenario needs beyond normal operation, for example "override RPC reply lost after Xray applied it", "Xray restarts between the TCP and the UDP write", "tailscaled LocalAPI unreachable". An empty array means the failure happens in normal operation with no fault. Events that are part of normal operation (a path going down, an endpoint push, a controller restart on deploy) are still listed, one per entry, when the scenario needs them to coincide.',
  '"repro" is a concrete reproducer that the coordinator can run without you: a complete test function for the repository test framework, or exact commands. It may be empty.',
  '"invariant" is the id of the invariant that the failure breaks, taken from the invariants list when one is given below. Otherwise it is empty.',
  'List faults honestly and separately. Do not merge two faults into one sentence.',
  'A "blocker" whose scenario needs two or more independent faults and has no "repro" is downgraded to "should-fix" (downgrade_reason "multi-fault scenario without a reproducer"). Give a "repro" or use "should-fix".',
  'Prefer one finding per root cause over one finding per symptom. Several readers of the same wrong state are ONE finding, with the readers listed in "where" or "claim".',
  'A blocker must fail in the documented use of the change: the procedure, flags and inputs that the docs or the context describe. Misuse the docs do not describe (conflicting arguments, hand-edited state files, hostile local files) is should-fix at most.',
  'When the context or the invariants file lists the faults in scope, every entry of a blocker\'s "faults" must be one of them. A scenario that needs a fault outside that list is should-fix.',
  'When an invariants list is given, judge blockers against those invariants first and name the id in "invariant".',
].join('\n');

// Plan reviews only. Without it, a plan loop ratchets: the reviewer asks the plan to
// exceed an existing documented guarantee (e.g. exactly-once Slack posts across a crash
// where the outbox is at-least-once), the next draft adds machinery for it, and the next
// pass finds blockers in that machinery (#489: 5 passes, plan 44KB to 100KB).
const PLAN_SCOPE_RULE = [
  'Scope: judge the plan against the delivery contract, not against an ideal system.',
  'A finding that asks the plan to exceed a non-goal, a settled decision, a guarantee the context file lists, or a documented repository contract is at most "should-fix".',
  'A "## Review responses" entry "Severity: <should-fix|nit> — <basis>" downgrades a true finding on such a basis. Accept it, unless you cite evidence that the basis does not apply. Do not re-raise it as a blocker because the fix is cheap or the guarantee would be stronger.',
].join('\n');

const FINDINGS_SCHEMA = {
  type: 'array',
  items: {
    type: 'object',
    additionalProperties: false,
    required: ['severity', 'where', 'claim', 'origin', 'failure_scenario', 'violated_contract', 'faults', 'repro', 'invariant'],
    properties: {
      severity: { type: 'string', enum: SEVERITIES },
      where: { type: 'string' },
      claim: { type: 'string' },
      origin: { type: 'string', enum: ORIGINS },
      failure_scenario: { type: 'string' },
      violated_contract: { type: 'string' },
      faults: { type: 'array', items: { type: 'string' } },
      repro: { type: 'string' },
      invariant: { type: 'string' },
    },
  },
};

export const SCHEMAS = {
  plan: {
    type: 'object', additionalProperties: false, required: ['verdict', 'findings'],
    properties: { verdict: { type: 'string', enum: ['APPROVED', 'REVISE'] }, findings: FINDINGS_SCHEMA },
  },
  pr: {
    type: 'object', additionalProperties: false, required: ['verdict', 'reviewed_sha', 'findings'],
    properties: { verdict: { type: 'string', enum: ['SHIP', 'REVISE'] }, reviewed_sha: { type: 'string' }, findings: FINDINGS_SCHEMA },
  },
  consult: {
    type: 'object', additionalProperties: false, required: ['verdict', 'reviewed_sha', 'answer'],
    properties: { verdict: { type: 'string', enum: ['SHIP', 'REVISE'] }, reviewed_sha: { type: 'string' }, answer: { type: 'string' } },
  },
  'plan-author': {
    type: 'object', additionalProperties: false, required: ['plan_status', 'blocker', 'plan_markdown'],
    properties: {
      plan_status: { type: 'string', enum: ['READY', 'BLOCKED'] },
      blocker: { type: ['string', 'null'] },
      plan_markdown: { type: 'string' },
    },
  },
};

// ---------------------------------------------------------------- arguments

export function parseArgs(argv) {
  const [mode, ...rest] = argv;
  if (mode !== 'wait' && !MODES.includes(mode)) {
    throw usage(`mode must be one of ${[...MODES, 'wait'].join(', ')}`);
  }
  const opts = { mode, publish: false, detach: false };
  const valued = {
    '--context-file': 'contextFile', '--plan-file': 'planFile', '--revision-note-file': 'revisionNoteFile',
    '--history-file': 'historyFile', '--out': 'out', '--model': 'model', '--effort': 'effort',
    '--invariants-file': 'invariantsFile', '--after-architecture-review': 'architectureNote',
    '--repo': 'repo', '--expect-sha': 'expectSha', '--timeout': 'timeout', '--attempt-timeout': 'attemptTimeout',
  };
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (token === '--publish') { opts.publish = true; continue; }
    if (token === '--detach') { opts.detach = true; continue; }
    if (token in valued) {
      const value = rest[++i];
      if (value === undefined || value.startsWith('--')) throw usage(`${token} needs a value`);
      if (opts[valued[token]] !== undefined) throw usage(`${token} may be given only once`);
      opts[valued[token]] = value;
      continue;
    }
    if (token.startsWith('--')) throw usage(`unknown option ${token}`);
    if (opts.target !== undefined) throw usage('exactly one target is allowed');
    opts.target = token;
  }
  if (!opts.out) throw usage('--out is required');
  if (mode === 'wait') {
    if (opts.target !== undefined) throw usage('wait takes no target');
    return opts;
  }
  if (!opts.target) throw usage(`${mode} needs a target`);
  if (!opts.contextFile) throw usage('--context-file is required');
  if (mode === 'plan-author' && !opts.planFile) throw usage('--plan-file is required for plan-author');
  if (mode === 'consult' && !opts.expectSha) throw usage('--expect-sha is required for consult');
  if (opts.planFile && !['plan-author', 'consult'].includes(mode)) throw usage('--plan-file applies to plan-author and consult modes only');
  if (opts.publish && mode !== 'pr') throw usage('--publish applies to pr mode only');
  if (opts.expectSha && mode !== 'consult') throw usage('--expect-sha applies to consult mode only');
  if (opts.revisionNoteFile && mode !== 'plan-author') throw usage('--revision-note-file applies to plan-author mode only');
  if (opts.invariantsFile && !['pr', 'plan'].includes(mode)) throw usage('--invariants-file applies to pr and plan modes only');
  if (opts.architectureNote !== undefined) {
    if (!['pr', 'plan'].includes(mode)) throw usage('--after-architecture-review applies to pr and plan modes only');
    if (opts.architectureNote.trim() === '') throw usage('--after-architecture-review needs a non-empty note');
    if (!opts.historyFile) throw usage('--after-architecture-review needs --history-file');
  }
  if (opts.historyFile && outCollision(opts)) throw usage(`${outCollision(opts)} would overwrite the history file or the rounds file; choose another --out`);
  if (opts.expectSha && !/^[0-9a-f]{40}$/.test(opts.expectSha)) throw usage('--expect-sha must be a full 40-character SHA');
  return opts;
}

function usage(message) {
  const error = new Error(message);
  error.invalidRequest = true;
  return error;
}

// ---------------------------------------------------------------- validation

const FINDING_KEYS = new Set(['severity', 'where', 'claim', 'origin', 'failure_scenario', 'violated_contract', 'faults', 'repro', 'invariant']);

function validFindings(findings) {
  // Only the script sets downgrade metadata, so a reviewer finding may carry no other key.
  return Array.isArray(findings) && findings.every(f => f && typeof f === 'object'
    && Object.keys(f).every(k => FINDING_KEYS.has(k))
    && SEVERITIES.includes(f.severity) && typeof f.where === 'string' && typeof f.claim === 'string' && f.claim.trim() !== ''
    && ORIGINS.includes(f.origin) && typeof f.failure_scenario === 'string' && typeof f.violated_contract === 'string'
    && Array.isArray(f.faults) && f.faults.every(x => typeof x === 'string')
    && typeof f.repro === 'string' && typeof f.invariant === 'string');
}

// A blocker counts only when it is concrete and the reviewed change introduced it. Every other
// blocker is downgraded to should-fix, and the downgrade stays visible on the finding.
export function applyBlockerRules(findings) {
  return findings.map(f => {
    if (f.severity !== 'blocker') return f;
    let reason = null;
    if (f.failure_scenario.trim() === '') reason = 'blocker without a failure_scenario';
    else if (f.violated_contract.trim() === '') reason = 'blocker without a violated_contract';
    else if (f.origin !== 'introduced') reason = `blocker with origin ${f.origin}, not introduced`;
    else if (f.faults.filter(x => x.trim() !== '').length > 1 && f.repro.trim() === '') reason = 'multi-fault scenario without a reproducer';
    return reason ? { ...f, severity: 'should-fix', original_severity: 'blocker', downgrade_reason: reason } : f;
  });
}

// A token boundary is not a letter, a digit, "-" or "_", so INV-1 does not match INV-10.
const hasToken = (text, id) => new RegExp(`(?<![A-Za-z0-9_-])${id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_-])`).test(text);

// An invariant id must occur in the invariants file. Otherwise it is blanked and the finding stays.
export function checkInvariant(f, invText, given) {
  if (!f.invariant) return f;
  if (!given) return { ...f, invariant: '' };
  return hasToken(invText, f.invariant) ? f : { ...f, invariant: '', invariant_note: 'id not in the invariants file' };
}

export function recomputeVerdict(mode, findings) {
  const blocked = findings.some(f => f.severity === 'blocker');
  if (blocked) return 'REVISE';
  return mode === 'plan' ? 'APPROVED' : 'SHIP';
}

// Returns null when the answer is acceptable, or the reason it is not. `expect` carries the
// facts this script knows independently of the model: the head SHA under review.
export function validateAnswer(mode, answer, expect = {}) {
  if (!answer || typeof answer !== 'object') return 'answer is not a JSON object';
  // Only the keys of the mode's schema may reach the result.
  const schema = SCHEMAS[mode];
  const extra = schema ? Object.keys(answer).filter(k => !Object.hasOwn(schema.properties, k)) : [];
  if (extra.length && ['pr', 'plan'].includes(mode)) return `answer has unexpected keys: ${extra.join(', ')}`;
  switch (mode) {
    case 'plan':
      if (!['APPROVED', 'REVISE'].includes(answer.verdict)) return 'verdict must be APPROVED or REVISE';
      if (!validFindings(answer.findings)) return 'findings are malformed';
      return null;
    case 'pr':
    case 'consult':
      if (!['SHIP', 'REVISE'].includes(answer.verdict)) return 'verdict must be SHIP or REVISE';
      if (typeof answer.reviewed_sha !== 'string') return 'reviewed_sha must be a string';
      if (expect.sha && answer.reviewed_sha !== expect.sha) return `reviewed_sha ${answer.reviewed_sha} does not match ${expect.sha}`;
      if (mode === 'pr' && !validFindings(answer.findings)) return 'findings are malformed';
      if (mode === 'consult' && 'findings' in answer) return 'consult answers carry no findings';
      if (mode === 'consult' && (typeof answer.answer !== 'string' || answer.answer.trim() === '')) return 'answer is empty';
      if (mode === 'pr' && !isSha(answer.reviewed_sha)) return 'reviewed_sha must be a 40-character SHA';
      return null;
    case 'plan-author':
      if (answer.plan_status === 'READY') {
        if (answer.blocker !== null) return 'READY must carry blocker null';
        return typeof answer.plan_markdown === 'string' && answer.plan_markdown.trim() !== '' ? null : 'READY without a plan';
      }
      if (answer.plan_status === 'BLOCKED') {
        return typeof answer.blocker === 'string' && answer.blocker.trim() !== '' ? null : 'BLOCKED without a blocker';
      }
      return 'plan_status must be READY or BLOCKED';
    default:
      return `unknown mode ${mode}`;
  }
}

// ---------------------------------------------------------------- prompts

function readText(file, label) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    throw usage(`cannot read ${label} ${file}`);
  }
}

// The invariants file lists the contracts the change must keep. A missing or empty file is an
// invalid request, so a typo never silently turns the check off.
function invariantsSection(opts) {
  if (!opts.invariantsFile) return '';
  const text = readText(opts.invariantsFile, 'invariants file').trim();
  if (!text) throw usage(`invariants file ${opts.invariantsFile} is empty`);
  return `\n## Invariants the change must keep\n\nJudge blockers against these invariants first. Name the id of the broken invariant in "invariant".\n\n${text}\n`;
}

// Round state lives in a sidecar next to the history file. It holds no reviewer text. The history
// file and the sidecar are local files written by this script and are trusted; the limit is a
// guard-rail for the coordinator, not a security boundary.
export const ROUND_LIMIT = 2;
const ROUNDS_KEPT = 20;
const isSha = v => typeof v === 'string' && /^[0-9a-f]{40}$/.test(v);

// One name per target, so that two spellings of the same plan file or PR share a streak. A plan is
// its absolute real path. A PR is the URL that gh reports.
function canonicalTarget(mode, target) {
  if (mode !== 'plan') return target;
  try { return fs.realpathSync(target); } catch { return path.resolve(target); }
}

const realOrResolved = file => { try { return fs.realpathSync(file); } catch { return path.resolve(file); } };
const roundsPath = opts => `${realOrResolved(opts.historyFile)}.rounds.json`;

// --out must not reach the history file or the rounds file, directly or through the files this
// script derives from it (<out minus .json>.codex.log, .diff, .prompt.md, ... and <out>.pid).
function outCollision(opts) {
  const protectedPaths = new Set([realOrResolved(opts.historyFile), roundsPath(opts), path.resolve(opts.historyFile), `${path.resolve(opts.historyFile)}.rounds.json`]);
  const base = opts.out.replace(/\.json$/, '');
  const derived = [opts.out, `${opts.out}.pid`, `${opts.out}.runner.log`, ...['codex.log', 'diff', 'issue.md', 'comment.md', 'schema.json', 'answer.json', 'prompt.md'].map(x => `${base}.${x}`)];
  return derived.find(f => protectedPaths.has(realOrResolved(f)) || protectedPaths.has(path.resolve(f)));
}
const roundsKey = (mode, target) => `${mode}:${target}`;

function loadRounds(opts) {
  const file = roundsPath(opts);
  if (!fs.existsSync(file)) return { version: 1, targets: {} };
  const bad = why => usage(`rounds file ${file} is ${why}; fix or delete it`);
  let state;
  try { state = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw bad('not valid JSON'); }
  if (!state || state.version !== 1 || !state.targets || typeof state.targets !== 'object' || Array.isArray(state.targets)) throw bad('not the expected shape');
  for (const t of Object.values(state.targets)) {
    if (!t || !Number.isInteger(t.streak) || t.streak < 0 || !Array.isArray(t.rounds) || !Array.isArray(t.resets)) throw bad('not the expected shape');
  }
  return state;
}

function checkRoundLimit(opts, target) {
  if (!['pr', 'plan'].includes(opts.mode) || !opts.historyFile) return;
  const state = loadRounds(opts);
  const entry = Object.hasOwn(state.targets, roundsKey(opts.mode, target)) ? state.targets[roundsKey(opts.mode, target)] : null;
  if (opts.architectureNote === undefined && entry && entry.streak >= ROUND_LIMIT) {
    throw usage(`the last ${entry.streak} rounds for ${target} each ended with an introduced blocker. Stop patching and do an architecture review, then rerun with --after-architecture-review "<one-line note of what was simplified>"`);
  }
}

function recordRound(opts, result, target) {
  const state = loadRounds(opts);
  const key = roundsKey(opts.mode, target);
  const entry = Object.hasOwn(state.targets, key) ? state.targets[key] : { streak: 0, rounds: [], resets: [] };
  const at = new Date().toISOString();
  if (opts.architectureNote !== undefined) {
    entry.streak = 0;
    entry.resets.push({ at, note: opts.architectureNote.replace(/\s+/g, ' ').trim() });
  }
  const blockers = result.findings.filter(f => f.severity === 'blocker').length;
  entry.streak = blockers > 0 ? entry.streak + 1 : 0;
  entry.rounds = [...entry.rounds, { at, sha: result.reviewed_sha ?? null, verdict: result.verdict, blockers }].slice(-ROUNDS_KEPT);
  state.targets[key] = entry;
  writeAtomic(roundsPath(opts), `${JSON.stringify(state, null, 2)}\n`);
}

function historySection(opts) {
  if (!opts.historyFile || !fs.existsSync(opts.historyFile)) return '';
  const text = fs.readFileSync(opts.historyFile, 'utf8').trim();
  if (!text) return '';
  return `\n## Review history for this unit\n\nEarlier passes, newest last. Engage with earlier findings and with any "## Review responses" rebuttals; do not re-raise a rebutted finding without new evidence.\n\n${text}\n`;
}

export function buildPrompt(opts, facts) {
  const context = readText(opts.contextFile, 'context file');
  const common = [
    'You are an independent senior reviewer for the wrt repository (operational source of truth for a small censorship-resistance OpenWrt fleet), which is your working directory.',
    'Your sandbox is read-only and has no network. Read any repository file you need; AGENTS.md holds the project rules.',
    'Cite file:line evidence. Distinguish material defects from suggestions. Never invent facts you did not read.',
  ].join('\n');
  const contextSection = `\n## Delivery contract and questions\n\n${context.trim()}\n`;
  switch (opts.mode) {
    case 'plan':
      return [
        common,
        `\n## Task\n\nReview the implementation plan at ${opts.target} against the delivery contract below and the real repository.`,
        SEVERITY_RUBRIC,
        invariantsSection(opts),
        'Return verdict APPROVED when no blocker remains. Still list every should-fix and nit: they are handed to the implementer, so withholding them loses them. Return REVISE only when at least one blocker remains.',
        PLAN_SCOPE_RULE,
        contextSection, historySection(opts),
      ].join('\n');
    case 'pr':
      return [
        common,
        `\n## Task\n\nReview pull request ${facts.prUrl} at head ${facts.sha} against base ${facts.base}.`,
        `The checked-out working tree is that head. The complete diff is in ${facts.diffFile}. Read changed and related files directly.`,
        'Look for correctness, security, contract, concurrency and test-coverage defects.',
        SEVERITY_RUBRIC,
        invariantsSection(opts),
        `Return verdict SHIP only when no material concern remains; suggestions may remain. Otherwise return REVISE. Set reviewed_sha to exactly ${facts.sha}.`,
        contextSection, historySection(opts),
      ].join('\n');
    case 'consult':
      return [
        common,
        `\n## Task\n\nArchitecture consultation for ${opts.target} at head ${facts.sha}, which is the checked-out working tree. Answer the questions below candidly in "answer".`,
        `The issue body, with its acceptance criteria, is in ${facts.issueFile}.`,
        opts.planFile ? `The approved implementation plan is at ${opts.planFile}.` : '',
        'Check the working tree against the acceptance criteria before you answer.',
        'Return verdict SHIP only if you have no remaining concern at all; otherwise REVISE, stating the concern in the answer.',
        `Set reviewed_sha to exactly ${facts.sha}.`,
        contextSection, historySection(opts),
      ].join('\n');
    case 'plan-author': {
      const note = opts.revisionNoteFile ? readText(opts.revisionNoteFile, 'revision note') : '';
      const existing = fs.existsSync(opts.planFile) ? `The current plan draft is at ${opts.planFile}. Return a complete revised plan, not a diff.` : 'There is no draft yet. Write the complete plan.';
      return [
        common,
        `\n## Task\n\nAuthor the complete standalone implementation plan for ${opts.target}. Follow AGENTS.md (including its Public repository rules and Go Development sections) and the relevant ADRs under docs/.`,
        existing,
        `The issue body is in ${facts.issueFile}.`,
        'Return plan_status READY with the full Markdown plan in plan_markdown and blocker null.',
        'Return plan_status BLOCKED with the missing decision in blocker and an empty plan_markdown only when a product or architecture decision is genuinely unrecorded.',
        'Record every review finding you reject under a "## Review responses" section at the end of the plan, with your evidence.',
        contextSection,
        note ? `\n## Findings to address in this revision\n\n${note.trim()}\n` : '',
        historySection(opts),
      ].join('\n');
    }
    default:
      throw usage(`unknown mode ${opts.mode}`);
  }
}

// ---------------------------------------------------------------- process seams

function bin(name) {
  return process.env[`CODEX_REVIEW_${name.toUpperCase()}_BIN`] || name;
}

function run(command, args, options = {}) {
  const result = spawnSync(bin(command), args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...options });
  if (result.error) throw new Error(`${command} failed to start: ${result.error.message}`);
  if (result.status !== 0) throw new Error(`${command} ${args[0]} exited ${result.status}: ${String(result.stderr).trim().slice(-500)}`);
  return result.stdout;
}

function git(repo, args) {
  return spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' } });
}

function writeAtomic(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(temp, content, { mode: 0o600 });
  fs.renameSync(temp, file);
}

function runCodex(opts, prompt, schemaFile, answerFile, logFile) {
  const effort = opts.effort ?? 'medium';
  const args = [
    'exec', '-m', opts.model || process.env.CODEX_REVIEW_MODEL || DEFAULT_MODEL,
    '-c', `model_reasoning_effort="${effort}"`,
    '-s', 'read-only', '-C', opts.repo, '--ephemeral',
    '--output-schema', schemaFile, '-o', answerFile, '-',
  ];
  const timeoutMs = Number(opts.attemptTimeout ?? 1800) * 1000;
  const result = spawnSync(bin('codex'), args, { input: prompt, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: timeoutMs, killSignal: 'SIGTERM' });
  fs.appendFileSync(logFile, `--- attempt exit=${result.status} signal=${result.signal ?? ''}\n${result.stdout ?? ''}\n${result.stderr ?? ''}\n`);
  if (result.error && result.error.code === 'ETIMEDOUT') return `codex timed out after ${timeoutMs / 1000}s`;
  if (result.error) return `codex failed to start: ${result.error.message}`;
  if (result.status !== 0) return `codex exited ${result.status}`;
  return null;
}

// ---------------------------------------------------------------- facts

// The reviewer reads the working tree, so a verdict binds to it only when the checkout is
// exactly the reviewed commit with no tracked change. Checked before and after the review.
function checkoutMismatch(repo, sha) {
  const head = git(repo, ['rev-parse', 'HEAD']).stdout.trim();
  if (head !== sha) return `local HEAD ${head || '<none>'} is not ${sha}; check out that commit first`;
  const status = git(repo, ['status', '--porcelain', '--untracked-files=no']);
  if (status.status !== 0) return 'cannot read the working-tree status';
  if (status.stdout.trim() !== '') return 'the working tree has tracked changes; commit or remove them first';
  return null;
}

function prFacts(opts, base) {
  let view;
  try {
    view = JSON.parse(run('gh', ['pr', 'view', opts.target, '--json', 'headRefOid,baseRefName,url,state']));
  } catch (error) {
    throw usage(`cannot read PR ${opts.target}: ${error.message}`);
  }
  if (view.state !== 'OPEN') throw usage(`PR ${opts.target} is ${view.state}, not OPEN`);
  const mismatch = checkoutMismatch(opts.repo, view.headRefOid);
  if (mismatch) throw usage(`${mismatch} (the PR head; check out the PR branch)`);
  const diff = git(opts.repo, ['diff', `origin/${view.baseRefName}...HEAD`]);
  if (diff.status !== 0) throw usage(`cannot diff against origin/${view.baseRefName}; fetch it first`);
  const diffFile = `${base}.diff`;
  writeAtomic(diffFile, diff.stdout);
  return { prUrl: view.url, sha: view.headRefOid, base: view.baseRefName, diffFile };
}

function issueFacts(opts, base) {
  let issue;
  try {
    issue = JSON.parse(run('gh', ['issue', 'view', opts.target, '--json', 'title,body,url']));
  } catch (error) {
    throw usage(`cannot read issue ${opts.target}: ${error.message}`);
  }
  const issueFile = `${base}.issue.md`;
  writeAtomic(issueFile, `# ${issue.title}\n\n${issue.url}\n\n${issue.body}\n`);
  return { issueFile };
}

function gatherFacts(opts, base) {
  if (opts.mode === 'pr') return prFacts(opts, base);
  if (opts.mode === 'plan-author') return issueFacts(opts, base);
  if (opts.mode === 'consult') {
    const mismatch = checkoutMismatch(opts.repo, opts.expectSha);
    if (mismatch) throw usage(mismatch);
    if (opts.planFile && !fs.existsSync(opts.planFile)) throw usage(`plan file ${opts.planFile} does not exist`);
    return { ...issueFacts(opts, base), sha: opts.expectSha };
  }
  if (!fs.existsSync(opts.target)) throw usage(`plan file ${opts.target} does not exist`);
  return {};
}

// ---------------------------------------------------------------- outputs

function renderFinding(f) {
  const lines = [`- [${f.severity}] (${f.origin ?? 'introduced'}) ${f.where}: ${f.claim}`];
  if (f.downgrade_reason) lines.push(`  - downgraded from ${f.original_severity}: ${f.downgrade_reason}`);
  if (f.failure_scenario?.trim()) lines.push(`  - scenario: ${f.failure_scenario}`);
  if (f.violated_contract?.trim()) lines.push(`  - contract: ${f.violated_contract}`);
  if (f.faults?.length) lines.push(`  - faults (${f.faults.length}): ${f.faults.join('; ')}`);
  if (f.invariant?.trim()) lines.push(`  - invariant: ${f.invariant}`);
  if (f.invariant_note) lines.push(`  - invariant note: ${f.invariant_note}`);
  if (f.repro?.trim()) lines.push('  - repro:', ...f.repro.trimEnd().split('\n').map(l => `    ${l}`));
  return lines.join('\n');
}

const isIssue = f => f.origin && f.origin !== 'introduced';

// Introduced findings first, then a separate block for findings to file as issues.
function renderFindings(findings = []) {
  const own = findings.filter(f => !isIssue(f));
  const issues = findings.filter(isIssue);
  const parts = [own.length ? own.map(renderFinding).join('\n') : '- none'];
  if (issues.length) parts.push(`File as issues (not PR work):\n\n${issues.map(renderFinding).join('\n')}`);
  return parts.join('\n\n');
}

function appendHistory(opts, result) {
  if (!opts.historyFile) return;
  const when = new Date().toISOString();
  const head = result.reviewed_sha ? ` at ${result.reviewed_sha}` : '';
  let body;
  if (opts.mode === 'plan-author') {
    const round = opts.revisionNoteFile ? `Independent review of the previous draft:\n\n${fs.readFileSync(opts.revisionNoteFile, 'utf8').trim()}\n\n` : '';
    body = `${round}plan_status ${result.plan_status}${result.blocker ? `: ${result.blocker}` : ''}`;
  }
  else if (opts.mode === 'consult') body = `verdict ${result.verdict}\n\n${result.answer}`;
  else body = `verdict ${result.verdict}\n\n${renderFindings(result.findings)}`;
  const note = opts.architectureNote !== undefined && ['pr', 'plan'].includes(opts.mode)
    ? `\nArchitecture review before this round: ${opts.architectureNote.replace(/\s+/g, ' ').trim()}\n` : '';
  fs.mkdirSync(path.dirname(opts.historyFile), { recursive: true });
  fs.appendFileSync(opts.historyFile, `${note}\n### ${opts.mode} pass${head} (${when})\n\n${body}\n`, { mode: 0o600 });
}

function publishComment(opts, result, base) {
  const body = [
    `### Codex review (${result.model})`,
    '',
    `Reviewed head: \`${result.reviewed_sha}\``,
    '',
    renderFindings(result.findings),
    '',
    `VERDICT: ${result.verdict}`,
    '',
  ].join('\n');
  const file = `${base}.comment.md`;
  writeAtomic(file, body);
  const url = run('gh', ['pr', 'comment', opts.target, '--body-file', file]).trim().split('\n').pop();
  return url || null;
}

// ---------------------------------------------------------------- review

export function review(opts) {
  opts = { ...opts, repo: path.resolve(opts.repo ?? process.cwd()) };
  const base = opts.out.replace(/\.json$/, '');
  const logFile = `${base}.codex.log`;
  const result = { schema: 1, run_id: process.env.CODEX_REVIEW_RUN_ID || null, mode: opts.mode, target: opts.target, model: opts.model || process.env.CODEX_REVIEW_MODEL || DEFAULT_MODEL, attempts: 0 };
  if (opts.invariantsFile) result.invariants_file = opts.invariantsFile;
  let facts;
  let prompt;
  let canonical;
  let invText;
  try {
    invariantsSection(opts);
    invText = opts.invariantsFile ? readText(opts.invariantsFile, 'invariants file') : '';
    facts = gatherFacts(opts, base);
    canonical = opts.mode === 'pr' ? facts.prUrl : canonicalTarget(opts.mode, opts.target);
    checkRoundLimit(opts, canonical);
    prompt = buildPrompt(opts, facts);
  } catch (error) {
    return { ...result, status: error.invalidRequest ? 'invalid_request' : 'incomplete', error: error.message };
  }
  const schemaFile = `${base}.schema.json`;
  const answerFile = `${base}.answer.json`;
  writeAtomic(schemaFile, JSON.stringify(SCHEMAS[opts.mode]));
  writeAtomic(`${base}.prompt.md`, prompt);
  fs.writeFileSync(logFile, '');

  let lastError = null;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    result.attempts = attempt;
    fs.rmSync(answerFile, { force: true });
    const failure = runCodex(opts, prompt, schemaFile, answerFile, logFile);
    if (failure) { lastError = failure; continue; }
    let answer;
    try {
      answer = JSON.parse(fs.readFileSync(answerFile, 'utf8'));
    } catch {
      lastError = 'codex produced no parseable answer';
      continue;
    }
    const invalid = validateAnswer(opts.mode, answer, { sha: facts.sha });
    if (invalid) { lastError = invalid; continue; }
    try {
      const merged = { ...result, ...answer };
      if (['pr', 'plan'].includes(opts.mode) && Array.isArray(answer.findings)) {
        merged.findings = applyBlockerRules(answer.findings).map(f => checkInvariant(f, invText, opts.invariantsFile));
        const verdict = recomputeVerdict(opts.mode, merged.findings);
        if (verdict !== answer.verdict) { merged.reviewer_verdict = answer.verdict; merged.verdict = verdict; }
      }
      return finish(opts, merged, facts, base, canonical);
    } catch (error) {
      return { ...result, status: 'incomplete', error: `post-review check failed: ${error.message}` };
    }
  }
  return { ...result, status: 'incomplete', error: lastError };
}

function finish(opts, result, facts, base, canonical) {
  if (facts.sha) {
    const mismatch = checkoutMismatch(opts.repo, facts.sha);
    if (mismatch) return { ...result, status: 'incomplete', error: `checkout changed during review: ${mismatch}` };
  }
  if (opts.mode === 'pr') {
    // The head must not move while the review ran: a review of an older head certifies nothing.
    const now = JSON.parse(run('gh', ['pr', 'view', opts.target, '--json', 'headRefOid'])).headRefOid;
    if (now !== facts.sha) return { ...result, status: 'incomplete', error: `PR head moved from ${facts.sha} to ${now} during review` };
    result.comment_url = null;
    result.comment_error = null;
    if (opts.publish) {
      // The verdict stands without the comment; the coordinator reports a failed publication.
      try {
        result.comment_url = publishComment(opts, result, base);
      } catch (error) {
        result.comment_error = error.message;
      }
    }
  }
  if (opts.mode === 'plan-author') {
    if (result.plan_status === 'READY') writeAtomic(opts.planFile, result.plan_markdown.endsWith('\n') ? result.plan_markdown : `${result.plan_markdown}\n`);
    delete result.plan_markdown;
  }
  appendHistory(opts, result);
  if (opts.historyFile && ['pr', 'plan'].includes(opts.mode)) recordRound(opts, result, canonical);
  return { ...result, status: 'completed', error: null };
}

// ---------------------------------------------------------------- detach / wait

function pidFile(out) { return `${out}.pid`; }

function alive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

function readRun(out) {
  try {
    const run = JSON.parse(fs.readFileSync(pidFile(out), 'utf8'));
    return Number.isInteger(run.pid) && typeof run.runId === 'string' ? run : null;
  } catch {
    return null;
  }
}

// One live runner per --out path, and every result names the run that wrote it: a runner
// left over from an earlier launch can never have its result read as this run's.
export function detach(argv, out) {
  const previous = readRun(out);
  if (previous && alive(previous.pid)) {
    return { status: 'invalid_request', error: `runner ${previous.pid} is still writing ${out}; wait for it instead of starting another` };
  }
  fs.rmSync(out, { force: true });
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const runId = `${Date.now()}-${process.pid}-${Math.random().toString(16).slice(2)}`;
  const log = fs.openSync(`${out}.runner.log`, 'w');
  const child = spawn(process.execPath, [SCRIPT, ...argv.filter(a => a !== '--detach')], {
    detached: true, stdio: ['ignore', log, log], env: { ...process.env, CODEX_REVIEW_RUN_ID: runId },
  });
  child.unref();
  fs.writeFileSync(pidFile(out), JSON.stringify({ pid: child.pid, runId }));
  return { status: 'started', out, pid: child.pid, run_id: runId };
}

function readResult(out, runId) {
  if (!fs.existsSync(out)) return null;
  const result = JSON.parse(fs.readFileSync(out, 'utf8'));
  return result.run_id === runId ? result : null;
}

export async function wait(out, timeoutSeconds, poll = 2000) {
  const deadline = Date.now() + timeoutSeconds * 1000;
  const run = readRun(out);
  if (!run) return { status: 'invalid_request', error: `no detached review was started for ${out}` };
  for (;;) {
    const done = readResult(out, run.runId);
    if (done) return done;
    if (!alive(run.pid)) {
      // The runner may have written the result between the two checks.
      const late = readResult(out, run.runId);
      if (late) return late;
      return { status: 'incomplete', error: `review runner ${run.pid} exited without a result for this run; see ${out}.runner.log` };
    }
    if (Date.now() >= deadline) return { status: 'running', out, pid: run.pid };
    await new Promise(resolve => setTimeout(resolve, poll));
  }
}

// ---------------------------------------------------------------- main

export async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    const result = { status: 'invalid_request', error: error.message };
    process.stdout.write(`${JSON.stringify(result)}\n`);
    return EXIT.invalid_request;
  }
  let result;
  if (opts.mode === 'wait') {
    result = await wait(opts.out, Number(opts.timeout ?? 540));
  } else if (opts.detach) {
    result = detach(argv, opts.out);
    process.stdout.write(`${JSON.stringify(result)}\n`);
    return result.status === 'started' ? EXIT.completed : EXIT.invalid_request;
  } else {
    result = review(opts);
    writeAtomic(opts.out, `${JSON.stringify(result, null, 2)}\n`);
  }
  process.stdout.write(`${JSON.stringify(result)}\n`);
  return EXIT[result.status] ?? EXIT.incomplete;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === SCRIPT) {
  process.exitCode = await main(process.argv.slice(2));
}
