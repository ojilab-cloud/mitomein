import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parse } from 'yaml';

const workflow = parse(readFileSync(new URL('../.github/workflows/mitomein-build.yml', import.meta.url), 'utf8'));
const trusted = {
  CALLER_REPOSITORY: 'ojilab-cloud/mitomein',
  CALLER_WORKFLOW: 'ojilab-cloud/mitomein/.github/workflows/release.yml@refs/heads/main',
  CALLER_EVENT: 'push', CALLER_REF: 'refs/heads/main', RUNNER_ENVIRONMENT: 'github-hosted',
  BUILD_ARTIFACT_ID: '12345',
};
function sandbox(fn) {
  const root = mkdtempSync(join(tmpdir(), 'mitomein-builder-'));
  try { return fn(root); } finally { rmSync(root, { recursive: true, force: true }); }
}
function run(step, root, extra = {}) {
  return spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step.run], {
    env: { PATH: process.env.PATH, ...trusted, RUNNER_TEMP: root, GITHUB_OUTPUT: join(root, 'outputs'), ...extra },
    encoding: 'utf8', timeout: 5000,
  });
}

test('fixed builder guards reject other callers and invalid artifact IDs', () => {
  for (const job of Object.values(workflow.jobs)) {
    sandbox(root => assert.equal(run(job.steps[0], root).status, 0));
    for (const extra of [
      { CALLER_REPOSITORY: 'attacker/mitomein' },
      { CALLER_WORKFLOW: 'ojilab-cloud/mitomein/.github/workflows/other.yml@refs/heads/main' },
      { CALLER_EVENT: 'pull_request' }, { CALLER_EVENT: 'workflow_dispatch' },
      { CALLER_REF: 'refs/heads/topic' }, { CALLER_REF: 'refs/tags/main' },
      { RUNNER_ENVIRONMENT: 'self-hosted' },
    ]) sandbox(root => assert.notEqual(run(job.steps[0], root, extra).status, 0));
  }
  for (const id of ['', '0', '-1', '1,2', '12x', '1\nother=2', '$(touch bad)']) {
    sandbox(root => assert.notEqual(run(workflow.jobs.attest.steps[0], root, { BUILD_ARTIFACT_ID: id }).status, 0));
  }
});

const subject = workflow.jobs.attest.steps.find(s => s.id === 'subject');
test('signing hashes opaque bytes without executing or expanding them', () => sandbox(root => {
  mkdirSync(join(root, 'incoming'));
  mkdirSync(join(root, 'release'));
  const bytes = Buffer.from('not a tar\n$(touch should-not-exist)\n');
  writeFileSync(join(root, 'incoming', 'arbitrary-name'), bytes);
  const result = run(subject, root);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(readFileSync(join(root, 'release', 'release.tar')), bytes);
  assert.equal(readFileSync(join(root, 'outputs'), 'utf8'), `digest=${createHash('sha256').update(bytes).digest('hex')}\n`);
}));

test('signing rejects ambiguous, linked and out-of-bounds inputs', () => {
  const setups = [
    () => {},
    p => writeFileSync(join(p, 'empty'), ''),
    p => { writeFileSync(join(p, 'one'), 'x'); writeFileSync(join(p, 'two'), 'x'); },
    p => mkdirSync(join(p, 'nested')),
    p => symlinkSync('/etc/hosts', join(p, 'link')),
    p => { writeFileSync(join(p, 'large'), ''); truncateSync(join(p, 'large'), 134217729); },
  ];
  for (const setup of setups) sandbox(root => {
    mkdirSync(join(root, 'incoming'));
    mkdirSync(join(root, 'release'));
    setup(join(root, 'incoming'));
    assert.notEqual(run(subject, root).status, 0);
  });
});
