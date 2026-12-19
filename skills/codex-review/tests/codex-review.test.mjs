// codex-review.mjs is the external-review transport. These run the real CLI as a
// child process against fake `codex` and `gh` executables and a real temporary git
// repository, so the assertions cover what the coordinator actually depends on: the
// result file, the exit code, fail-closed validation, SHA binding, and the review history.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseArgs, checkInvariant, validateAnswer, applyBlockerRules, recomputeVerdict, wait, EXIT, DEFAULT_MODEL } from '../scripts/codex-review.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(here, '../scripts/codex-review.mjs');

// A fake codex: each call consumes the next scripted response and records its argv and stdin.
const FAKE_CODEX = `#!/usr/bin/env node
const fs = require('fs');
const dir = process.env.FAKE_DIR;
const responses = JSON.parse(fs.readFileSync(dir + '/codex-responses.json', 'utf8'));
const counter = dir + '/codex-count';
const n = fs.existsSync(counter) ? Number(fs.readFileSync(counter, 'utf8')) : 0;
fs.writeFileSync(counter, String(n + 1));
const args = process.argv.slice(2);
const stdin = fs.readFileSync(0, 'utf8');
fs.appendFileSync(dir + '/codex-calls.jsonl', JSON.stringify({ args, stdin }) + '\\n');
const r = responses[Math.min(n, responses.length - 1)];
const out = args[args.indexOf('-o') + 1];
if (r.touch) fs.appendFileSync(r.touch, "changed\\n");
if (r.answer !== undefined) fs.writeFileSync(out, typeof r.answer === 'string' ? r.answer : JSON.stringify(r.answer));
process.exit(r.exit ?? 0);
`;

// A fake gh: answers pr view / issue view / pr comment from a state file, records every call.
const FAKE_GH = `#!/usr/bin/env node
const fs = require('fs');
const dir = process.env.FAKE_DIR;
const state = JSON.parse(fs.readFileSync(dir + '/gh-state.json', 'utf8'));
const args = process.argv.slice(2);
fs.appendFileSync(dir + '/gh-calls.jsonl', JSON.stringify(args) + '\\n');
const views = dir + '/gh-pr-views';
if (args[0] === 'pr' && args[1] === 'view') {
  const n = fs.existsSync(views) ? Number(fs.readFileSync(views, 'utf8')) : 0;
  fs.writeFileSync(views, String(n + 1));
  const head = n > 0 && state.headAfter ? state.headAfter : state.pr.headRefOid;
  process.stdout.write(JSON.stringify({ ...state.pr, headRefOid: head }));
} else if (args[0] === 'issue' && args[1] === 'view') {
  process.stdout.write(JSON.stringify(state.issue));
} else if (args[0] === 'pr' && args[1] === 'comment') {
  if (state.commentFails) { process.stderr.write('comment refused'); process.exit(1); }
  fs.copyFileSync(args[args.indexOf('--body-file') + 1], dir + '/comment.md');
  process.stdout.write(state.commentUrl + '\\n');
} else {
  process.exit(9);
}
`;

function sh(cwd, ...args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
}

function setup({ codex = [], gh = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'codex-review-'));
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  sh(repo, 'init', '-q', '-b', 'main');
  sh(repo, 'config', 'user.email', 'test@example.invalid');
  sh(repo, 'config', 'user.name', 'test');
  fs.writeFileSync(path.join(repo, 'a.txt'), 'one\n');
  sh(repo, 'add', '.');
  sh(repo, 'commit', '-q', '-m', 'base');
  sh(repo, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
  sh(repo, 'switch', '-q', '-c', 'wip');
  fs.writeFileSync(path.join(repo, 'a.txt'), 'two\n');
  sh(repo, 'commit', '-q', '-am', 'change');
  const sha = sh(repo, 'rev-parse', 'HEAD');

  for (const [name, body] of [['codex', FAKE_CODEX], ['gh', FAKE_GH]]) {
    fs.writeFileSync(path.join(dir, name), body, { mode: 0o755 });
  }
  fs.writeFileSync(path.join(dir, 'codex-responses.json'), JSON.stringify(codex));
  fs.writeFileSync(path.join(dir, 'gh-state.json'), JSON.stringify({
    pr: { headRefOid: sha, baseRefName: 'main', url: 'https://github.com/o/r/pull/7', state: 'OPEN' },
    issue: { title: 'Do the thing', body: 'Issue body text', url: 'https://github.com/o/r/issues/5' },
    commentUrl: 'https://github.com/o/r/pull/7#issuecomment-1',
    ...gh,
  }));
  const context = path.join(dir, 'context.md');
  fs.writeFileSync(context, 'Contract: keep the thing read-only.\n');
  const plan = path.join(dir, 'plan.md');
  fs.writeFileSync(plan, '# Plan\n\nStep one.\n');
  return { dir, repo, sha, context, plan, out: path.join(dir, 'out', 'result.json'), history: path.join(dir, 'history.md') };
}

function cli(env, args) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    cwd: env.repo,
    env: { ...process.env, FAKE_DIR: env.dir, CODEX_REVIEW_CODEX_BIN: path.join(env.dir, 'codex'), CODEX_REVIEW_GH_BIN: path.join(env.dir, 'gh'), CODEX_REVIEW_MODEL: '' },
  });
  const stdout = r.stdout.trim().split('\n').pop();
  return { code: r.status, stdout: stdout ? JSON.parse(stdout) : null, stderr: r.stderr };
}

const lines = file => fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
const codexCalls = env => lines(path.join(env.dir, 'codex-calls.jsonl'));
const ghCalls = env => lines(path.join(env.dir, 'gh-calls.jsonl'));
const result = env => JSON.parse(fs.readFileSync(env.out, 'utf8'));

const blocker = { severity: 'blocker', where: 'a.txt:1', claim: 'two is wrong', origin: 'introduced', failure_scenario: 'input one yields two', violated_contract: 'a.txt stays one', faults: [], repro: '', invariant: '' };
const nit = { severity: 'nit', where: 'a.txt:1', claim: 'reword', origin: 'introduced', failure_scenario: '', violated_contract: '', faults: [], repro: '', invariant: '' };

// ------------------------------------------------------------------- arguments

test('arguments are validated before any process starts', () => {
  for (const argv of [
    [], ['nope', '--out', 'o'], ['plan', 'p'], ['plan', 'p', '--out', 'o'],
    ['plan', '--context-file', 'c', '--out', 'o'], ['plan-author', 'u', '--context-file', 'c', '--out', 'o'],
    ['plan', 'p', '--context-file', 'c', '--out', 'o', '--publish'],
    ['pr', 'u', '--context-file', 'c', '--out', 'o', '--expect-sha', 'abc'],
    ['consult', 'u', '--context-file', 'c', '--out', 'o', '--expect-sha', 'abc'],
    ['consult', 'u', '--context-file', 'c', '--out', 'o'],
    ['plan', 'p', '--context-file', 'c', '--out', 'o', '--plan-file', 'f'],
    ['plan', 'p', 'q', '--context-file', 'c', '--out', 'o'], ['plan', 'p', '--context-file', 'c', '--out', 'o', '--wat'],
    ['plan', 'p', '--context-file', 'c', '--context-file', 'd', '--out', 'o'], ['plan', 'p', '--context-file'],
    ['wait', 'x', '--out', 'o'], ['plan', 'p', '--context-file', 'c', '--out', 'o', '--revision-note-file', 'n'],
  ]) {
    assert.throws(() => parseArgs(argv), /./, JSON.stringify(argv));
  }
  assert.deepEqual(parseArgs(['wait', '--out', 'o', '--timeout', '5']), { mode: 'wait', publish: false, detach: false, out: 'o', timeout: '5' });
});

test('an invalid request exits 2 with a JSON reason and never calls codex', () => {
  const env = setup();
  const r = cli(env, ['plan', '/nonexistent/plan.md', '--context-file', env.context, '--out', env.out]);
  assert.equal(r.code, EXIT.invalid_request);
  assert.equal(r.stdout.status, 'invalid_request');
  assert.match(result(env).error, /does not exist/);
  assert.equal(codexCalls(env).length, 0);

  const bad = cli(env, ['plan']);
  assert.equal(bad.code, EXIT.invalid_request);
  assert.match(bad.stdout.error, /--out is required/);
});

// ------------------------------------------------------------------- plan mode

test('plan review: a valid answer completes, runs codex read-only on Sol, and records history', () => {
  const env = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [blocker, nit] } }] });
  fs.writeFileSync(env.history, '### earlier pass\n\nverdict REVISE\n');
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--history-file', env.history, '--out', env.out]);

  assert.equal(r.code, EXIT.completed);
  const res = result(env);
  assert.equal(res.status, 'completed');
  assert.equal(res.verdict, 'REVISE');
  assert.deepEqual(res.findings, [blocker, nit]);
  assert.equal(res.attempts, 1);
  assert.equal(res.model, DEFAULT_MODEL);

  const [call] = codexCalls(env);
  const arg = flag => call.args[call.args.indexOf(flag) + 1];
  assert.equal(call.args[0], 'exec');
  assert.equal(arg('-m'), DEFAULT_MODEL);
  assert.equal(arg('-s'), 'read-only');
  assert.equal(arg('-c'), 'model_reasoning_effort="medium"');
  assert.ok(call.args.includes('--ephemeral'));
  assert.equal(fs.realpathSync(arg('-C')), fs.realpathSync(env.repo));
  assert.match(call.stdin, /Contract: keep the thing read-only/);
  assert.match(call.stdin, new RegExp(env.plan.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(call.stdin, /Review history for this unit[\s\S]*earlier pass/);
  assert.match(call.stdin, /"blocker"/);
  // The plan scope rule: a finding that asks the plan to exceed a non-goal or a documented
  // guarantee is at most should-fix, and a cited downgrade stands unless contested.
  assert.match(call.stdin, /at most "should-fix"/);
  assert.match(call.stdin, /Severity: <should-fix\|nit> — <basis>/);

  const history = fs.readFileSync(env.history, 'utf8');
  assert.match(history, /### plan pass/);
  assert.match(history, /\[blocker\] \(introduced\) a\.txt:1: two is wrong/);
  assert.match(history, /scenario: input one yields two/);
  assert.match(history, /contract: a\.txt stays one/);
});

test('plan review: a malformed answer is retried once, then reported incomplete — never approval', () => {
  const env = setup({ codex: [{ answer: 'not json' }, { answer: { verdict: 'APPROVED', findings: [{ severity: 'huge', where: 'x', claim: 'y', origin: 'introduced', failure_scenario: '', violated_contract: '', faults: [], repro: '', invariant: '' }] } }] });
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--history-file', env.history, '--out', env.out]);

  assert.equal(r.code, EXIT.incomplete);
  const res = result(env);
  assert.equal(res.status, 'incomplete');
  assert.equal(res.attempts, 2);
  assert.match(res.error, /findings are malformed/);
  assert.equal(res.verdict, undefined);
  assert.equal(codexCalls(env).length, 2);
  assert.ok(!fs.existsSync(env.history), 'an incomplete pass writes no history');
});

test('plan review: a codex failure on the first attempt is recovered by the retry', () => {
  const env = setup({ codex: [{ exit: 1 }, { answer: { verdict: 'APPROVED', findings: [] } }] });
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--out', env.out, '--model', 'gpt-test', '--effort', 'high']);

  assert.equal(r.code, EXIT.completed);
  assert.equal(result(env).verdict, 'APPROVED');
  assert.equal(result(env).attempts, 2);
  const [call] = codexCalls(env);
  assert.equal(call.args[call.args.indexOf('-m') + 1], 'gpt-test');
  assert.equal(call.args[call.args.indexOf('-c') + 1], 'model_reasoning_effort="high"');
  assert.match(fs.readFileSync(env.out.replace(/\.json$/, '.codex.log'), 'utf8'), /attempt exit=1/);
});

// ------------------------------------------------------------------- pr mode

test('pr review: binds the verdict to the PR head, hands codex the diff, and publishes a comment', () => {
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, findings: [nit] } }]));
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--out', env.out]);

  assert.equal(r.code, EXIT.completed, JSON.stringify(r.stdout));
  const res = result(env);
  assert.equal(res.verdict, 'SHIP');
  assert.equal(res.reviewed_sha, env.sha);
  assert.equal(res.comment_url, 'https://github.com/o/r/pull/7#issuecomment-1');
  assert.equal(res.comment_error, null);

  const [call] = codexCalls(env);
  assert.match(call.stdin, new RegExp(`at head ${env.sha}`));
  assert.doesNotMatch(call.stdin, /Severity: <should-fix\|nit>/, 'the plan scope rule is for plan reviews only');
  const diffFile = env.out.replace(/\.json$/, '.diff');
  assert.match(call.stdin, new RegExp(diffFile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(fs.readFileSync(diffFile, 'utf8'), /^\+two$/m);

  const comment = fs.readFileSync(path.join(env.dir, 'comment.md'), 'utf8');
  assert.match(comment, new RegExp(`Reviewed head: \`${env.sha}\``));
  assert.match(comment, /VERDICT: SHIP\n$/);
  assert.deepEqual(ghCalls(env).map(c => c.slice(0, 2).join(' ')), ['pr view', 'pr view', 'pr comment']);
});

test('pr review: a reviewed_sha that is not the PR head fails closed', () => {
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: '0'.repeat(40), findings: [] } }]));
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--out', env.out]);

  assert.equal(r.code, EXIT.incomplete);
  assert.match(result(env).error, /does not match/);
  assert.equal(codexCalls(env).length, 2, 'retried once');
  assert.ok(!ghCalls(env).some(c => c[1] === 'comment'), 'nothing is published');
});

test('pr review: a head that moved during the review certifies nothing', () => {
  const env = setup({ gh: { headAfter: 'f'.repeat(40) } });
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, findings: [] } }]));
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--history-file', env.history, '--out', env.out]);

  assert.equal(r.code, EXIT.incomplete);
  assert.match(result(env).error, /PR head moved/);
  assert.ok(!fs.existsSync(env.history));
});

test('pr review: refuses when the local checkout is not the PR head, or the PR is closed', () => {
  const env = setup({ gh: { pr: { headRefOid: 'e'.repeat(40), baseRefName: 'main', url: 'u', state: 'OPEN' } } });
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--out', env.out]);
  assert.equal(r.code, EXIT.invalid_request);
  assert.match(result(env).error, /check out the PR branch/);
  assert.equal(codexCalls(env).length, 0);

  const closed = setup({ gh: { pr: { headRefOid: 'x', baseRefName: 'main', url: 'u', state: 'MERGED' } } });
  const c = cli(closed, ['pr', 'https://github.com/o/r/pull/7', '--context-file', closed.context, '--out', closed.out]);
  assert.equal(c.code, EXIT.invalid_request);
  assert.match(result(closed).error, /MERGED, not OPEN/);
});

test('pr review: a failed comment publication keeps the verdict and reports the failure', () => {
  const env = setup({ gh: { commentFails: true } });
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'REVISE', reviewed_sha: env.sha, findings: [blocker] } }]));
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--out', env.out]);

  assert.equal(r.code, EXIT.completed);
  const res = result(env);
  assert.equal(res.verdict, 'REVISE');
  assert.equal(res.comment_url, null);
  assert.match(res.comment_error, /comment refused/);
});

// ------------------------------------------------------------------- consult mode

test('consult: the verdict must name the expected head', () => {
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, answer: 'The approach is sound.' } }]));
  const r = cli(env, ['consult', 'https://github.com/o/r/issues/5', '--context-file', env.context, '--expect-sha', env.sha, '--history-file', env.history, '--out', env.out]);

  assert.equal(r.code, EXIT.completed);
  assert.equal(result(env).verdict, 'SHIP');
  assert.match(fs.readFileSync(env.history, 'utf8'), /### consult pass at [0-9a-f]{40}[\s\S]*approach is sound/);

  assert.match(validateAnswer('consult', { verdict: 'SHIP', reviewed_sha: 'other', answer: 'x' }, { sha: env.sha }), /does not match/);
  assert.match(validateAnswer('consult', { verdict: 'SHIP', reviewed_sha: env.sha, answer: ' ' }, { sha: env.sha }), /empty/);
});

// ------------------------------------------------------------------- plan-author mode

test('plan-author: READY writes the plan atomically and supplies the issue body to codex', () => {
  const env = setup({ codex: [{ answer: { plan_status: 'READY', blocker: null, plan_markdown: '# New plan\n\n## Review responses\n- none' } }] });
  const note = path.join(env.dir, 'note.md');
  fs.writeFileSync(note, '## Independent review pass 1 — unverified findings\n- fix the cache\n');
  const r = cli(env, ['plan-author', 'https://github.com/o/r/issues/5', '--plan-file', env.plan, '--context-file', env.context, '--revision-note-file', note, '--out', env.out]);

  assert.equal(r.code, EXIT.completed);
  const res = result(env);
  assert.equal(res.plan_status, 'READY');
  assert.equal(res.plan_markdown, undefined, 'the plan lives in the plan file, not the result');
  assert.equal(fs.readFileSync(env.plan, 'utf8'), '# New plan\n\n## Review responses\n- none\n');

  const [call] = codexCalls(env);
  assert.equal(call.args[call.args.indexOf('-c') + 1], 'model_reasoning_effort="medium"');
  assert.match(call.stdin, /current plan draft is at/);
  assert.match(call.stdin, /fix the cache/);
  const issueFile = env.out.replace(/\.json$/, '.issue.md');
  assert.match(fs.readFileSync(issueFile, 'utf8'), /Issue body text/);
});

test('plan-author: BLOCKED leaves the plan untouched; READY without a plan is invalid', () => {
  const env = setup({ codex: [{ answer: { plan_status: 'BLOCKED', blocker: 'no decision on the cache key', plan_markdown: '' } }] });
  const r = cli(env, ['plan-author', 'https://github.com/o/r/issues/5', '--plan-file', env.plan, '--context-file', env.context, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.equal(result(env).blocker, 'no decision on the cache key');
  assert.equal(fs.readFileSync(env.plan, 'utf8'), '# Plan\n\nStep one.\n');

  assert.match(validateAnswer('plan-author', { plan_status: 'READY', blocker: null, plan_markdown: '' }), /READY without a plan/);
  assert.match(validateAnswer('plan-author', { plan_status: 'BLOCKED', blocker: null, plan_markdown: '' }), /BLOCKED without a blocker/);
  assert.match(validateAnswer('plan-author', { plan_status: 'MAYBE' }), /READY or BLOCKED/);
  assert.match(validateAnswer('plan', null), /not a JSON object/);
  assert.match(validateAnswer('pr', { verdict: 'APPROVED' }), /SHIP or REVISE/);
});

// ------------------------------------------------------------------- detach / wait

test('detach returns at once and wait returns the finished result', async () => {
  const env = setup({ codex: [{ answer: { verdict: 'APPROVED', findings: [] } }] });
  fs.mkdirSync(path.dirname(env.out), { recursive: true });
  fs.writeFileSync(env.out, '{"status":"completed","stale":true}');
  const started = cli(env, ['plan', env.plan, '--context-file', env.context, '--out', env.out, '--detach']);
  assert.equal(started.code, EXIT.completed);
  assert.equal(started.stdout.status, 'started');

  const done = await wait(env.out, 20, 50);
  assert.equal(done.status, 'completed');
  assert.equal(done.verdict, 'APPROVED');
  assert.equal(done.stale, undefined, 'a stale result from an earlier run is never read back');

  const viaCli = cli(env, ['wait', '--out', env.out, '--timeout', '1']);
  assert.equal(viaCli.code, EXIT.completed);
  assert.equal(viaCli.stdout.verdict, 'APPROVED');
});

test('wait reports running, a dead runner, and a review that was never started', async () => {
  const env = setup();
  const out = path.join(env.dir, 'w', 'r.json');
  fs.mkdirSync(path.dirname(out), { recursive: true });

  assert.equal((await wait(out, 0, 10)).status, 'invalid_request');

  fs.writeFileSync(`${out}.pid`, JSON.stringify({ pid: process.pid, runId: 'r1' }));
  // A result written by a different run is never this run's answer.
  fs.writeFileSync(out, JSON.stringify({ status: 'completed', run_id: 'r0', verdict: 'SHIP' }));
  const running = await wait(out, 0, 10);
  assert.equal(running.status, 'running');
  const viaCli = cli(env, ['wait', '--out', out, '--timeout', '0']);
  assert.equal(viaCli.code, EXIT.running);

  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  fs.writeFileSync(`${out}.pid`, JSON.stringify({ pid: Number(dead.stdout), runId: 'r1' }));
  const gone = await wait(out, 5, 10);
  assert.equal(gone.status, 'incomplete');
  assert.match(gone.error, /exited without a result/);
});

// ------------------------------------------------------------------- review findings (PR #256)

test('pr and consult refuse a checkout with tracked changes, and a change during review voids the verdict', () => {
  const dirty = setup();
  fs.appendFileSync(path.join(dirty.repo, 'a.txt'), 'uncommitted\n');
  const r = cli(dirty, ['pr', 'https://github.com/o/r/pull/7', '--context-file', dirty.context, '--out', dirty.out]);
  assert.equal(r.code, EXIT.invalid_request);
  assert.match(result(dirty).error, /tracked changes/);
  const c = cli(dirty, ['consult', 'https://github.com/o/r/issues/5', '--context-file', dirty.context, '--expect-sha', dirty.sha, '--out', dirty.out]);
  assert.equal(c.code, EXIT.invalid_request);
  assert.equal(codexCalls(dirty).length, 0);

  const moved = setup();
  fs.writeFileSync(path.join(moved.dir, 'codex-responses.json'), JSON.stringify([
    { touch: path.join(moved.repo, 'a.txt'), answer: { verdict: 'SHIP', reviewed_sha: moved.sha, findings: [] } },
  ]));
  const m = cli(moved, ['pr', 'https://github.com/o/r/pull/7', '--context-file', moved.context, '--publish', '--history-file', moved.history, '--out', moved.out]);
  assert.equal(m.code, EXIT.incomplete);
  assert.match(result(moved).error, /checkout changed during review/);
  assert.ok(!ghCalls(moved).some(call => call[1] === 'comment'), 'nothing is published');
  assert.ok(!fs.existsSync(moved.history));
});

test('consult binds to the checked-out commit and carries the contract and the plan', () => {
  const wrong = setup();
  const r = cli(wrong, ['consult', 'https://github.com/o/r/issues/5', '--context-file', wrong.context, '--expect-sha', 'a'.repeat(40), '--out', wrong.out]);
  assert.equal(r.code, EXIT.invalid_request);
  assert.match(result(wrong).error, /is not a{40}/);

  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'REVISE', reviewed_sha: env.sha, answer: 'Acceptance item 2 is missing.' } }]));
  const ok = cli(env, ['consult', 'https://github.com/o/r/issues/5', '--context-file', env.context, '--expect-sha', env.sha, '--plan-file', env.plan, '--out', env.out]);
  assert.equal(ok.code, EXIT.completed);
  const [call] = codexCalls(env);
  const issueFile = env.out.replace(/\.json$/, '.issue.md');
  assert.match(fs.readFileSync(issueFile, 'utf8'), /Issue body text/);
  assert.ok(call.stdin.includes(issueFile), 'the issue body reaches the consultation');
  assert.ok(call.stdin.includes(`The approved implementation plan is at ${env.plan}`));
});

test('plan-author: READY with a blocker is not a plan', () => {
  assert.match(validateAnswer('plan-author', { plan_status: 'READY', blocker: 'no decision on the cache key', plan_markdown: '# Plan' }), /READY must carry blocker null/);
  const env = setup({ codex: [{ answer: { plan_status: 'READY', blocker: 'no decision', plan_markdown: '# Plan' } }] });
  const r = cli(env, ['plan-author', 'https://github.com/o/r/issues/5', '--plan-file', env.plan, '--context-file', env.context, '--out', env.out]);
  assert.equal(r.code, EXIT.incomplete);
  assert.equal(fs.readFileSync(env.plan, 'utf8'), '# Plan\n\nStep one.\n', 'the plan is not written');
});

test('plan-author: the history records the reviewer round the revision addressed', () => {
  const env = setup({ codex: [{ answer: { plan_status: 'READY', blocker: null, plan_markdown: '# Plan v2' } }] });
  const note = path.join(env.dir, 'note.md');
  fs.writeFileSync(note, '## Independent review pass 1 — unverified findings\n- [blocker] the cache key is unbounded\n');
  const r = cli(env, ['plan-author', 'https://github.com/o/r/issues/5', '--plan-file', env.plan, '--context-file', env.context, '--revision-note-file', note, '--history-file', env.history, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.match(fs.readFileSync(env.history, 'utf8'), /Independent review of the previous draft:[\s\S]*cache key is unbounded[\s\S]*plan_status READY/);
});

test('detach refuses while an earlier runner for the same result is still alive', () => {
  const env = setup();
  fs.mkdirSync(path.dirname(env.out), { recursive: true });
  fs.writeFileSync(`${env.out}.pid`, JSON.stringify({ pid: process.pid, runId: 'r-old' }));
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--out', env.out, '--detach']);
  assert.equal(r.code, EXIT.invalid_request);
  assert.match(r.stdout.error, /still writing/);
  assert.equal(JSON.parse(fs.readFileSync(`${env.out}.pid`, 'utf8')).runId, 'r-old', 'the live run is left alone');
});

// ------------------------------------------------------------------- blocker rules

const finding = (over = {}) => ({ ...blocker, ...over });

test('schema validation: findings need origin, failure_scenario and violated_contract', () => {
  const ok = { verdict: 'REVISE', findings: [blocker, nit] };
  assert.equal(validateAnswer('plan', ok), null);
  for (const drop of ['origin', 'failure_scenario', 'violated_contract']) {
    const { [drop]: _gone, ...partial } = blocker;
    assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [partial] }), /findings are malformed/, drop);
  }
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ origin: 'elsewhere' })] }), /malformed/);
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ failure_scenario: 3 })] }), /malformed/);
});

test('the prompts and schemas carry the blocker definition and the new fields', () => {
  const env = setup({ codex: [{ answer: { verdict: 'APPROVED', findings: [] } }] });
  cli(env, ['plan', env.plan, '--context-file', env.context, '--out', env.out]);
  const [call] = codexCalls(env);
  assert.match(call.stdin, /concrete failure scenario/);
  assert.match(call.stdin, /never blockers/);
  assert.match(call.stdin, /When a severity is borderline, use "should-fix"\./);
  assert.doesNotMatch(call.stdin, /genuinely borderline/);
  const schema = JSON.parse(fs.readFileSync(env.out.replace(/\.json$/, '.schema.json'), 'utf8'));
  const item = schema.properties.findings.items;
  assert.deepEqual(item.required.slice(-6), ['origin', 'failure_scenario', 'violated_contract', 'faults', 'repro', 'invariant']);
  assert.deepEqual(item.properties.faults, { type: 'array', items: { type: 'string' } });
  assert.match(call.stdin, /INDEPENDENT fault/);
  assert.match(call.stdin, /multi-fault scenario without a reproducer/);
  assert.match(call.stdin, /one finding per root cause/);
  assert.deepEqual(item.properties.origin.enum, ['introduced', 'pre-existing', 'out-of-scope']);
});

test('downgrade paths: empty scenario, empty contract, pre-existing, out-of-scope', () => {
  const cases = [
    [{ failure_scenario: '  ' }, /failure_scenario/],
    [{ violated_contract: '' }, /violated_contract/],
    [{ origin: 'pre-existing' }, /origin pre-existing/],
    [{ origin: 'out-of-scope' }, /origin out-of-scope/],
  ];
  for (const [over, reason] of cases) {
    const [out] = applyBlockerRules([finding(over)]);
    assert.equal(out.severity, 'should-fix');
    assert.equal(out.original_severity, 'blocker');
    assert.match(out.downgrade_reason, reason);
  }
  assert.deepEqual(applyBlockerRules([blocker, nit]), [blocker, nit], 'valid findings are untouched');
});

test('verdict recomputation: an introduced blocker gives REVISE, none gives SHIP or APPROVED', () => {
  assert.equal(recomputeVerdict('pr', [blocker]), 'REVISE');
  assert.equal(recomputeVerdict('pr', [nit]), 'SHIP');
  assert.equal(recomputeVerdict('plan', []), 'APPROVED');
  assert.equal(recomputeVerdict('plan', [blocker]), 'REVISE');
});

test('plan review: downgraded blockers flip REVISE to APPROVED and the history shows why', () => {
  const stale = finding({ origin: 'pre-existing', claim: 'old bug' });
  const env = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [stale] } }] });
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--history-file', env.history, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  const res = result(env);
  assert.equal(res.verdict, 'APPROVED');
  assert.equal(res.reviewer_verdict, 'REVISE');
  assert.equal(res.findings[0].severity, 'should-fix');
  assert.equal(res.findings[0].original_severity, 'blocker');
  assert.match(res.findings[0].downgrade_reason, /pre-existing/);
  const history = fs.readFileSync(env.history, 'utf8');
  assert.match(history, /verdict APPROVED/);
  assert.match(history, /File as issues \(not PR work\):[\s\S]*\[should-fix\] \(pre-existing\) a\.txt:1: old bug/);
  assert.match(history, /downgraded from blocker/);
});

test('pr review: a remaining introduced blocker keeps REVISE; issue findings go in a separate comment block', () => {
  const stale = finding({ origin: 'out-of-scope', claim: 'unrelated bug' });
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, findings: [blocker, stale] } }]));
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--history-file', env.history, '--out', env.out]);
  assert.equal(r.code, EXIT.completed, JSON.stringify(r.stdout));
  const res = result(env);
  assert.equal(res.verdict, 'REVISE');
  assert.equal(res.reviewer_verdict, 'SHIP');
  const comment = fs.readFileSync(path.join(env.dir, 'comment.md'), 'utf8');
  const [main, issues] = comment.split('File as issues (not PR work):');
  assert.match(main, /\[blocker\] \(introduced\) a\.txt:1: two is wrong/);
  assert.match(main, /contract: a\.txt stays one/);
  assert.doesNotMatch(main, /unrelated bug/);
  assert.match(issues, /\(out-of-scope\) a\.txt:1: unrelated bug/);
  assert.match(comment, /VERDICT: REVISE\n$/);
  assert.match(fs.readFileSync(env.history, 'utf8'), /File as issues/);
});

test('pr review: no issue findings means no "file as issues" block', () => {
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, findings: [nit] } }]));
  cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--out', env.out]);
  assert.doesNotMatch(fs.readFileSync(path.join(env.dir, 'comment.md'), 'utf8'), /File as issues/);
});

test('consult: a findings key is rejected and the reviewer verdict is kept', () => {
  assert.match(validateAnswer('consult', { verdict: 'REVISE', reviewed_sha: 'x', answer: 'a', findings: [] }), /no findings/);
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'REVISE', reviewed_sha: env.sha, answer: 'concern', findings: [] } }, { answer: { verdict: 'REVISE', reviewed_sha: env.sha, answer: 'concern' } }]));
  const r = cli(env, ['consult', 'https://github.com/o/r/issues/5', '--context-file', env.context, '--expect-sha', env.sha, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.equal(result(env).verdict, 'REVISE');
  assert.equal(result(env).attempts, 2);
});

test('rendering keeps scenario and contract of downgraded findings, in history and comment', () => {
  const noScenario = finding({ failure_scenario: '', claim: 'vague' });
  const stale = finding({ origin: 'pre-existing', claim: 'old bug', failure_scenario: 'old input crashes', violated_contract: 'old contract' });
  const env = setup();
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'REVISE', reviewed_sha: env.sha, findings: [noScenario, stale] } }]));
  cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--history-file', env.history, '--out', env.out]);
  const res = result(env);
  assert.equal(res.verdict, 'SHIP');
  for (const text of [fs.readFileSync(path.join(env.dir, 'comment.md'), 'utf8'), fs.readFileSync(env.history, 'utf8')]) {
    const [main, issues] = text.split('File as issues (not PR work):');
    assert.match(main, /\(introduced\) a\.txt:1: vague[\s\S]*downgraded from blocker: blocker without a failure_scenario[\s\S]*contract: a\.txt stays one/);
    assert.match(issues, /old bug[\s\S]*scenario: old input crashes[\s\S]*contract: old contract/);
  }
});

test('a finding with a key that only the script may set is rejected', async () => {
  const mod = await import('../scripts/codex-review.mjs');
  if (typeof mod.validateAnswer !== 'function') return;
  const finding = { severity: 'blocker', where: 'a.go:1', claim: 'x', origin: 'introduced', failure_scenario: 's', violated_contract: 'c', faults: [], repro: '', invariant: '', original_severity: 'blocker', downgrade_reason: 'forged' };
  const answer = { verdict: 'REVISE', reviewed_sha: 'a'.repeat(40), findings: [finding] };
  const err = mod.validateAnswer('pr', answer, { sha: 'a'.repeat(40) });
  assert.ok(err, 'a forged downgrade field must make the answer invalid');
});

// ------------------------------------------------------------------- severity bar, invariants, round limit

const multi = (over = {}) => finding({ faults: ['rpc reply lost', 'xray restarts between writes'], ...over });
const prArgs = env => ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--history-file', env.history, '--out', env.out];
const prAnswer = (env, findings) => fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: findings.some(f => f.severity === 'blocker') ? 'REVISE' : 'SHIP', reviewed_sha: env.sha, findings } }]));

test('schema validation: faults, repro and invariant are required and typed', () => {
  assert.equal(validateAnswer('plan', { verdict: 'REVISE', findings: [multi({ repro: 'func TestX(t *testing.T) {}', invariant: 'INV-1' })] }), null);
  for (const drop of ['faults', 'repro', 'invariant']) {
    const { [drop]: _gone, ...partial } = blocker;
    assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [partial] }), /malformed/, drop);
  }
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ faults: 'one' })] }), /malformed/);
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ faults: [1] })] }), /malformed/);
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ repro: null })] }), /malformed/);
});

test('severity bar: a multi-fault blocker without a repro is downgraded and the verdict recomputed', () => {
  const [out] = applyBlockerRules([multi()]);
  assert.equal(out.severity, 'should-fix');
  assert.equal(out.original_severity, 'blocker');
  assert.equal(out.downgrade_reason, 'multi-fault scenario without a reproducer');
  assert.equal(applyBlockerRules([multi({ repro: '  ' })])[0].severity, 'should-fix', 'a blank repro is no repro');

  const env = setup();
  prAnswer(env, [multi()]);
  const r = cli(env, prArgs(env));
  assert.equal(r.code, EXIT.completed, JSON.stringify(r.stdout));
  const res = result(env);
  assert.equal(res.verdict, 'SHIP');
  assert.equal(res.reviewer_verdict, 'REVISE');
  assert.match(fs.readFileSync(env.history, 'utf8'), /downgraded from blocker: multi-fault scenario without a reproducer[\s\S]*faults \(2\): rpc reply lost; xray restarts between writes/);

  const plan = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [multi()] } }] });
  assert.equal(cli(plan, ['plan', plan.plan, '--context-file', plan.context, '--out', plan.out]).code, EXIT.completed);
  assert.equal(result(plan).verdict, 'APPROVED');
});

test('severity bar: a multi-fault blocker with a repro, or a single-fault blocker, stays', () => {
  const withRepro = multi({ repro: 'func TestLost(t *testing.T) {\n\tt.Fatal("x")\n}', invariant: 'INV-7' });
  assert.deepEqual(applyBlockerRules([withRepro]), [withRepro]);
  const single = finding({ faults: ['tailscaled LocalAPI unreachable'] });
  assert.deepEqual(applyBlockerRules([single]), [single]);

  const env = setup();
  prAnswer(env, [withRepro]);
  const inv = path.join(env.dir, 'inv.md');
  fs.writeFileSync(inv, 'INV-7: x\n');
  const r = cli(env, ['pr', 'https://github.com/o/r/pull/7', '--context-file', env.context, '--publish', '--invariants-file', inv, '--history-file', env.history, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.equal(result(env).verdict, 'REVISE');
  for (const text of [fs.readFileSync(path.join(env.dir, 'comment.md'), 'utf8'), fs.readFileSync(env.history, 'utf8')]) {
    assert.match(text, /faults \(2\): rpc reply lost; xray restarts between writes/);
    assert.match(text, /invariant: INV-7/);
    assert.match(text, /repro:\n {4}func TestLost/);
  }
});

test('invariants file: its content reaches the prompt, and a missing or empty file is an invalid request', () => {
  const env = setup({ codex: [{ answer: { verdict: 'APPROVED', findings: [] } }] });
  const inv = path.join(env.dir, 'inv.md');
  fs.writeFileSync(inv, 'INV-1: the override is never lost.\n');
  const r = cli(env, ['plan', env.plan, '--context-file', env.context, '--invariants-file', inv, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.match(codexCalls(env)[0].stdin, /Invariants the change must keep[\s\S]*INV-1: the override is never lost\./);
  assert.equal(result(env).invariants_file, inv);

  const missing = setup();
  const m = cli(missing, ['plan', missing.plan, '--context-file', missing.context, '--invariants-file', '/nonexistent/inv.md', '--out', missing.out]);
  assert.equal(m.code, EXIT.invalid_request);
  assert.match(result(missing).error, /cannot read invariants file/);
  assert.equal(codexCalls(missing).length, 0);

  const empty = setup();
  fs.writeFileSync(path.join(empty.dir, 'e.md'), ' \n');
  const e = cli(empty, ['plan', empty.plan, '--context-file', empty.context, '--invariants-file', path.join(empty.dir, 'e.md'), '--out', empty.out]);
  assert.equal(e.code, EXIT.invalid_request);
  assert.match(result(empty).error, /is empty/);
  assert.throws(() => parseArgs(['consult', 'u', '--context-file', 'c', '--out', 'o', '--expect-sha', 'a'.repeat(40), '--invariants-file', 'i']), /pr and plan/);
});

test('answers with unknown top-level keys or a malformed reviewed_sha are rejected', () => {
  assert.match(validateAnswer('plan', { verdict: 'APPROVED', findings: [], reviewed_sha: 'x' }), /unexpected keys: reviewed_sha/);
  assert.match(validateAnswer('pr', { verdict: 'SHIP', reviewed_sha: 'a'.repeat(40), findings: [], extra: 1 }), /unexpected keys/);
  assert.match(validateAnswer('pr', { verdict: 'SHIP', reviewed_sha: 'x\ny', findings: [] }), /40-character/);
  assert.match(validateAnswer('pr', { verdict: 'SHIP', reviewed_sha: { a: 1 }, findings: [] }), /reviewed_sha must be a string/);
  assert.match(validateAnswer('consult', { verdict: 'SHIP', reviewed_sha: { a: 1 }, answer: 'a' }, { sha: 'a'.repeat(40) }), /reviewed_sha must be a string/);
  assert.equal(validateAnswer('plan-author', { plan_status: 'BLOCKED', blocker: 'b', plan_markdown: '', x: 1 }), null, 'plan-author is as before this PR');
  assert.equal(validateAnswer('consult', { verdict: 'SHIP', reviewed_sha: 'a'.repeat(40), answer: 'ok', summary: 's' }, { sha: 'a'.repeat(40) }), null, 'consult is as before this PR');
  assert.match(validateAnswer('plan', { verdict: 'APPROVED', findings: [], constructor: 1 }), /unexpected keys: constructor/);
  assert.match(validateAnswer('plan', { verdict: 'APPROVED', findings: [], toString: 1 }), /unexpected keys: toString/);
});

test('invariant: a wrong type is malformed, and without an invariants file it is blanked but the finding stays', () => {
  assert.match(validateAnswer('plan', { verdict: 'REVISE', findings: [finding({ invariant: 3 })] }), /malformed/);
  const env = setup();
  prAnswer(env, [finding({ invariant: 'INV-9' })]);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  const res = result(env);
  assert.equal(res.findings[0].severity, 'blocker');
  assert.equal(res.findings[0].invariant, '');
});


const rounds = env => JSON.parse(fs.readFileSync(`${env.history}.rounds.json`, 'utf8'));

test('round limit: two blocker rounds refuse the third; the flag allows it and restarts the streak', () => {
  const env = setup();
  prAnswer(env, [blocker]);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  const key = 'pr:https://github.com/o/r/pull/7';
  assert.equal(rounds(env).targets[key].streak, 2);
  assert.match(fs.readFileSync(env.history, 'utf8'), /^\n### pr pass at [0-9a-f]{40} \([^)]*\)\n\nverdict REVISE\n/);

  const calls = codexCalls(env).length;
  assert.equal(cli(env, prArgs(env)).code, EXIT.invalid_request);
  assert.match(result(env).error, /Stop patching and do an architecture review.*--after-architecture-review/);
  assert.equal(codexCalls(env).length, calls, 'codex is not called');

  const ok = cli(env, [...prArgs(env), '--after-architecture-review', 'dropped\n the   second writer']);
  assert.equal(ok.code, EXIT.completed, JSON.stringify(ok.stdout));
  assert.match(fs.readFileSync(env.history, 'utf8'), /\nArchitecture review before this round: dropped the second writer\n\n### pr pass/);
  const entry = rounds(env).targets[key];
  assert.equal(entry.streak, 1, 'the flagged round counts as the first of a new streak');
  assert.equal(entry.resets[0].note, 'dropped the second writer');
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  assert.equal(cli(env, prArgs(env)).code, EXIT.invalid_request);
  assert.throws(() => parseArgs(['pr', 'u', '--context-file', 'c', '--out', 'o', '--after-architecture-review', 'n']), /needs --history-file/);
});

test('round limit: a SHIP round resets the streak; targets and modes have their own; no history file means no limit', () => {
  const env = setup();
  prAnswer(env, [blocker]);
  cli(env, prArgs(env));
  prAnswer(env, [nit]);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  assert.equal(rounds(env).targets['pr:https://github.com/o/r/pull/7'].streak, 0);
  prAnswer(env, [blocker]);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed, 'blocker, SHIP, blocker is not two in a row');
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  assert.equal(cli(env, prArgs(env)).code, EXIT.invalid_request);

  // Another target in the same sidecar is untouched.
  const state = rounds(env);
  state.targets['pr:https://github.com/o/r/pull/99'] = { streak: 0, rounds: [], resets: [] };
  fs.writeFileSync(`${env.history}.rounds.json`, JSON.stringify(state));
  const planArgs = ['plan', env.plan, '--context-file', env.context, '--history-file', env.history, '--out', env.out];
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'REVISE', findings: [blocker] } }]));
  assert.equal(cli(env, planArgs).code, EXIT.completed, 'plan mode has its own streak');

  const free = setup();
  prAnswer(free, [blocker]);
  const noHistory = ['pr', 'https://github.com/o/r/pull/7', '--context-file', free.context, '--out', free.out];
  for (let i = 0; i < 3; i += 1) assert.equal(cli(free, noHistory).code, EXIT.completed);
  assert.ok(!fs.existsSync(`${free.history}.rounds.json`));
});

test('round limit: a PR number and its URL share a streak (the gh URL is canonical)', () => {
  const env = setup();
  prAnswer(env, [blocker]);
  const args = target => ['pr', target, '--context-file', env.context, '--history-file', env.history, '--out', env.out];
  assert.equal(cli(env, args('7')).code, EXIT.completed);
  assert.equal(cli(env, args('https://github.com/o/r/pull/7')).code, EXIT.completed);
  assert.equal(cli(env, args('7')).code, EXIT.invalid_request);
});

test('same plan path aliases share a streak', () => {
  const env = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [blocker] } }] });
  const args = target => ['plan', target, '--context-file', env.context, '--history-file', env.history, '--out', env.out];
  assert.equal(cli(env, args(env.plan)).code, EXIT.completed);
  assert.equal(cli(env, args(env.plan)).code, EXIT.completed);
  assert.equal(cli(env, args(path.relative(env.repo, env.plan))).code, EXIT.invalid_request);
});

test('a corrupt rounds file is an invalid request that names the file', () => {
  for (const content of ['not json', '{"version":2,"targets":{}}', '{"version":1,"targets":[]}', '{"version":1,"targets":{"a":{"streak":-1,"rounds":[],"resets":[]}}}', '{"version":1,"targets":{"a":{"streak":"2","rounds":[],"resets":[]}}}']) {
    const env = setup();
    prAnswer(env, [blocker]);
    fs.writeFileSync(`${env.history}.rounds.json`, content);
    const r = cli(env, prArgs(env));
    assert.equal(r.code, EXIT.invalid_request, content);
    assert.match(result(env).error, /rounds\.json is .*fix or delete it/);
    assert.equal(codexCalls(env).length, 0);
  }
});

test('the rounds file holds no reviewer text and is private', () => {
  const env = setup();
  const token = 'UNIQUE-TOKEN-7731';
  prAnswer(env, [finding({ where: token, claim: token, failure_scenario: token, violated_contract: token, faults: [token], repro: token, invariant: token })]);
  assert.equal(cli(env, prArgs(env)).code, EXIT.completed);
  const raw = fs.readFileSync(`${env.history}.rounds.json`, 'utf8');
  assert.doesNotMatch(raw, /UNIQUE-TOKEN/);
  const entry = JSON.parse(raw).targets['pr:https://github.com/o/r/pull/7'];
  assert.deepEqual(Object.keys(entry.rounds[0]).sort(), ['at', 'blockers', 'sha', 'verdict']);
  assert.equal(fs.statSync(`${env.history}.rounds.json`).mode & 0o777, 0o600);
});

test('the history file carries no markers and consult history is untouched by the round state', () => {
  const env = setup();
  const text = 'keep <!-- plain comment --> and\n<!-- codex-review-round {"x":1} -->\nend';
  fs.writeFileSync(path.join(env.dir, 'codex-responses.json'), JSON.stringify([{ answer: { verdict: 'SHIP', reviewed_sha: env.sha, answer: text } }]));
  const r = cli(env, ['consult', 'https://github.com/o/r/issues/5', '--context-file', env.context, '--expect-sha', env.sha, '--history-file', env.history, '--out', env.out]);
  assert.equal(r.code, EXIT.completed);
  assert.match(fs.readFileSync(env.history, 'utf8'), /^\n### consult pass at [0-9a-f]{40} \([^)]*\)\n\nverdict SHIP\n\nkeep <!-- plain comment --> and\n<!-- codex-review-round \{"x":1\} -->\nend\n$/);
  assert.ok(!fs.existsSync(`${env.history}.rounds.json`), 'consult keeps no round state');
});

test('invariant ids must occur in the invariants file; otherwise they are blanked with a note', () => {
  const env = setup();
  const inv = path.join(env.dir, 'inv.md');
  fs.writeFileSync(inv, 'INV-1: the override is never lost.\n');
  prAnswer(env, [finding({ invariant: 'INV-1' }), finding({ invariant: 'INV-99', claim: 'other' })]);
  const r = cli(env, [...prArgs(env), '--invariants-file', inv]);
  assert.equal(r.code, EXIT.completed);
  const [good, bad] = result(env).findings;
  assert.equal(good.invariant, 'INV-1');
  assert.equal(good.invariant_note, undefined);
  assert.equal(bad.invariant, '');
  assert.equal(bad.invariant_note, 'id not in the invariants file');
  assert.equal(bad.severity, 'blocker', 'the finding keeps its severity');
  assert.match(fs.readFileSync(env.history, 'utf8'), /invariant note: id not in the invariants file/);
});

// ------------------------------------------------------------------- PR #71 round 3

test('result cannot overwrite round state', () => {
  const env = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [blocker] } }] });
  const out = `${env.history}.rounds.json`;
  const args = ['plan', env.plan, '--context-file', env.context, '--history-file', env.history, '--out', out];
  const run = cli(env, args);
  assert.equal(run.code, EXIT.invalid_request, 'reject the collision before reviewing');
  assert.equal(codexCalls(env).length, 0);
});

test('--out may not reach the history file, the rounds file or a derived file; symlinked history keeps one sidecar', () => {
  const env = setup();
  const base = ['plan', env.plan, '--context-file', env.context, '--history-file', env.history];
  for (const out of [env.history, `${env.history}.rounds.json`]) {
    assert.equal(cli(env, [...base, '--out', out]).code, EXIT.invalid_request, out);
  }
  const derived = path.join(env.dir, 'r.codex.log');
  assert.equal(cli(env, ['plan', env.plan, '--context-file', env.context, '--history-file', derived, '--out', path.join(env.dir, 'r.json')]).code, EXIT.invalid_request, 'a derived file may not be the history file');
  assert.equal(codexCalls(env).length, 0);

  const link = setup({ codex: [{ answer: { verdict: 'REVISE', findings: [blocker] } }] });
  const args = history => ['plan', link.plan, '--context-file', link.context, '--history-file', history, '--out', link.out];
  assert.equal(cli(link, args(link.history)).code, EXIT.completed);
  assert.equal(cli(link, args(link.history)).code, EXIT.completed);
  const alias = path.join(link.dir, 'alias.md');
  fs.symlinkSync(link.history, alias);
  assert.equal(cli(link, args(alias)).code, EXIT.invalid_request, 'the symlink shares the sidecar of the real file');
});

test('invariant ids match as whole tokens', () => {
  const text = 'INV-10: other.\nINV_A-1 stays.\n- `INV.2` (dot)\n';
  assert.equal(checkInvariant(finding({ invariant: 'INV-1' }), text, 'f').invariant, '');
  assert.equal(checkInvariant(finding({ invariant: 'INV-1' }), text, 'f').invariant_note, 'id not in the invariants file');
  assert.equal(checkInvariant(finding({ invariant: 'INV-10' }), text, 'f').invariant, 'INV-10');
  assert.equal(checkInvariant(finding({ invariant: 'INV.2' }), text, 'f').invariant, 'INV.2');
  assert.equal(checkInvariant(finding({ invariant: 'INVx2' }), text, 'f').invariant, '', 'the dot is not a wildcard');
});

test('the rubric states the documented-use and faults-in-scope bars', () => {
  const env = setup({ codex: [{ answer: { verdict: 'APPROVED', findings: [] } }] });
  cli(env, ['plan', env.plan, '--context-file', env.context, '--out', env.out]);
  const { stdin } = codexCalls(env)[0];
  assert.match(stdin, /must fail in the documented use of the change/);
  assert.match(stdin, /every entry of a blocker's "faults" must be one of them/);
});
