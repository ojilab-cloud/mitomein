import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parse } from 'yaml';

const source = readFileSync(new URL('../.github/workflows/mitomein-build.yml', import.meta.url), 'utf8');
const workflow = parse(source, { uniqueKeys: true });

function validate(w) {
  assert.deepEqual(Object.keys(w.on), ['workflow_call']);
  assert.deepEqual(Object.keys(w.on.workflow_call), ['outputs']);
  assert.deepEqual(w.on.workflow_call.outputs, {
    'release-artifact-id': {
      description: 'Artifact containing release.tar.',
      value: '${{ jobs.attest.outputs.release-artifact-id }}',
    },
    'provenance-artifact-id': {
      description: 'Artifact containing release.tar.sigstore.json.',
      value: '${{ jobs.attest.outputs.provenance-artifact-id }}',
    },
    'release-digest': {
      description: 'SHA-256 computed by the isolated attestation job.',
      value: '${{ jobs.attest.outputs.release-digest }}',
    },
  });
  assert.deepEqual(w.permissions, {});
  assert.equal(w.env, undefined);
  assert.equal(w.concurrency, undefined); // Do not cancel a caller or another attempt.
  assert.deepEqual(Object.keys(w.jobs), ['build', 'attest']);
  assert.deepEqual(w.jobs.build.permissions, { contents: 'read' });
  assert.deepEqual(w.jobs.attest.permissions, { 'id-token': 'write', attestations: 'write' });
  assert.deepEqual(w.jobs.attest.needs, 'build');
  for (const job of Object.values(w.jobs)) {
    assert.equal(job['runs-on'], 'ubuntu-24.04');
    assert.equal(job.if, undefined); // An untrusted caller must fail, not skip successfully.
    assert.equal(job.environment, undefined);
    assert.equal(job.container, undefined);
    assert.equal(job.services, undefined);
    assert.equal(job.env, undefined);
    assert.equal(job.defaults, undefined);
    assert.ok(job['timeout-minutes'] > 0);
    for (const step of job.steps) {
      for (const key of Object.keys(step.env ?? {})) assert.doesNotMatch(key, /^(?:RUNNER|GITHUB)_/);
      assert.equal(step.if, undefined);
      assert.equal(step['continue-on-error'], undefined);
      assert.doesNotMatch(JSON.stringify(step), /\b(?:inputs|vars|secrets)\s*\./);
      if (step.uses) assert.match(step.uses, /^actions\/[a-z-]+@[a-f0-9]{40}$/);
      if (step.run) {
        assert.equal(step.shell, 'bash');
        assert.doesNotMatch(step.run, /\$\{\{/);
      }
    }
    assert.match(job.steps[0].run, /CALLER_REPOSITORY/);
    assert.match(job.steps[0].run, /CALLER_WORKFLOW/);
    assert.match(job.steps[0].run, /CALLER_EVENT/);
    assert.match(job.steps[0].run, /CALLER_REF/);
  }
  const callerEnv = {
    CALLER_REPOSITORY: '${{ github.repository }}',
    CALLER_WORKFLOW: '${{ github.workflow_ref }}',
    CALLER_EVENT: '${{ github.event_name }}',
    CALLER_REF: '${{ github.ref }}',
  };
  assert.deepEqual(w.jobs.build.steps[0].env, callerEnv);
  assert.deepEqual(w.jobs.attest.steps[0].env, {
    ...callerEnv, BUILD_ARTIFACT_ID: '${{ needs.build.outputs.artifact-id }}',
  });
  assert.deepEqual(w.jobs.attest.outputs, {
    'release-artifact-id': '${{ steps.release.outputs.artifact-id }}',
    'provenance-artifact-id': '${{ steps.provenance.outputs.artifact-id }}',
    'release-digest': '${{ steps.subject.outputs.digest }}',
  });
  const build = w.jobs.build.steps;
  const checkout = build.find(s => s.uses?.startsWith('actions/checkout@'));
  assert.deepEqual(checkout.with, { 'persist-credentials': false });
  const node = build.find(s => s.uses?.startsWith('actions/setup-node@'));
  assert.deepEqual(node.with, { 'node-version-file': '.node-version', 'package-manager-cache': false });
  const buildStep = build.find(s => s.name === 'Build without signing permissions');
  assert.equal(buildStep.env, undefined);
  assert.equal(buildStep['working-directory'], undefined);
  assert.match(buildStep.run,
    /pnpm install --frozen-lockfile --ignore-scripts\n.*node scripts\/build-release\.mjs/);
  assert.ok(build.every(s => !s.uses?.includes('cache@')));
  const upload = build.find(s => s.id === 'upload');
  assert.equal(upload.with.archive, false);
  assert.match(upload.with.path, /github\.run_id.*github\.run_attempt/);
  assert.deepEqual(w.jobs.build.outputs, { 'artifact-id': '${{ steps.upload.outputs.artifact-id }}' });
  const signing = w.jobs.attest.steps;
  assert.deepEqual(signing.filter(s => s.uses).map(s => s.uses.split('@')[0]),
    ['actions/download-artifact', 'actions/attest', 'actions/upload-artifact', 'actions/upload-artifact']);
  for (const s of signing.filter(s => s.run)) {
    assert.doesNotMatch(s.run, /\b(?:tar|unzip|node|pnpm|npm|curl|wget|eval|source)\s/);
  }
  const download = signing.find(s => s.uses?.startsWith('actions/download-artifact@'));
  assert.deepEqual(download.with, {
    'artifact-ids': '${{ needs.build.outputs.artifact-id }}',
    path: '${{ runner.temp }}/incoming', 'skip-decompress': true, 'digest-mismatch': 'error',
  });
  assert.deepEqual(signing.find(s => s.id === 'attest').with, {
    'subject-name': 'release.tar', 'subject-digest': 'sha256:${{ steps.subject.outputs.digest }}',
  });
  for (const s of [...build, ...signing].filter(s => s.uses?.startsWith('actions/upload-artifact@'))) {
    assert.equal(s.with.overwrite, false);
    assert.equal(s.with['if-no-files-found'], 'error');
    assert.equal(s.with['retention-days'], 1);
    if (s.id !== 'upload') assert.match(s.with.name, /github\.run_id.*github\.run_attempt/);
  }
}

test('builder keeps permissions, source, artifact transport and signing boundaries', () => validate(workflow));

test('every workflow action or reusable workflow is pinned to a complete SHA', () => {
  const directory = new URL('../.github/workflows/', import.meta.url);
  for (const filename of readdirSync(directory).filter(name => /\.ya?ml$/.test(name))) {
    const document = parse(readFileSync(new URL(filename, directory), 'utf8'), { uniqueKeys: true });
    for (const job of Object.values(document.jobs)) {
      for (const entry of [job, ...(job.steps ?? [])]) {
        if (entry.uses) assert.match(entry.uses, /^[^@]+@[a-f0-9]{40}$/, `${filename}: ${entry.uses}`);
      }
    }
  }
});

test('policy rejects unsafe workflow changes', () => {
  const changes = [
    w => { w.jobs.build.permissions['id-token'] = 'write'; },
    w => { w.jobs.attest.permissions.contents = 'read'; },
    w => { w.on.workflow_call.inputs = {}; },
    w => { w.jobs.build.steps[1].uses = 'actions/checkout@main'; },
    w => { w.jobs.build.steps[1].with['persist-credentials'] = true; },
    w => { w.jobs.attest.steps[1].with['skip-decompress'] = false; },
    w => { w.jobs.attest.steps[1].with.name = 'release'; },
    w => { w.jobs.attest.steps[3].with = {}; },
    w => { w.jobs.attest.steps[2].run += '\ntar xf release.tar'; },
    w => { w.jobs.attest.steps[2].run += '\necho ${{ github.ref }}'; },
    w => { w.jobs.attest.steps[0].env.EXTRA = '${{ secrets.SIGNING_KEY }}'; },
    w => { w.jobs.attest.steps[5].with.overwrite = true; },
    w => { w.jobs.attest['runs-on'] = 'self-hosted'; },
    w => { w.jobs.build.steps.find(s => s.name === 'Build without signing permissions').env = { NODE_OPTIONS: '--import=./untrusted.mjs' }; },
    w => { w.jobs.build.steps.find(s => s.name === 'Build without signing permissions')['working-directory'] = 'somewhere-else'; },
    w => {
      for (const job of Object.values(w.jobs)) Object.assign(job.steps[0].env, {
        CALLER_REPOSITORY: 'ojilab-cloud/mitomein',
        CALLER_WORKFLOW: 'ojilab-cloud/mitomein/.github/workflows/release.yml@refs/heads/main',
        CALLER_EVENT: 'push', CALLER_REF: 'refs/heads/main', RUNNER_ENVIRONMENT: 'github-hosted',
      });
    },
    ...['build', 'attest'].flatMap(job => [
      w => { w.jobs[job].steps[0].env.CALLER_REPOSITORY = 'ojilab-cloud/mitomein'; },
      w => { w.jobs[job].steps[0].env.CALLER_WORKFLOW = 'ojilab-cloud/mitomein/.github/workflows/release.yml@refs/heads/main'; },
      w => { w.jobs[job].steps[0].env.CALLER_EVENT = 'push'; },
      w => { w.jobs[job].steps[0].env.CALLER_EVENT = '${{ inputs.event }}'; },
      w => { w.jobs[job].steps[0].env.CALLER_REF = 'refs/heads/main'; },
      w => { w.jobs[job].steps[0].env.CALLER_REF = '${{ github.base_ref }}'; },
    ]),
    // Check every step, not just the guards: later steps must not override
    // runner-supplied identity or redirect GITHUB_OUTPUT before hashing.
    ...['build', 'attest'].flatMap(job => workflow.jobs[job].steps.flatMap((_, index) => [
      w => { w.jobs[job].steps[index].env = { ...w.jobs[job].steps[index].env, RUNNER_ENVIRONMENT: 'github-hosted' }; },
      w => { w.jobs[job].steps[index].env = { ...w.jobs[job].steps[index].env, GITHUB_OUTPUT: '/tmp/forged-output' }; },
    ])),
    w => { w.jobs.attest.steps[0].env.BUILD_ARTIFACT_ID = '1'; },
    ...['release-artifact-id', 'provenance-artifact-id', 'release-digest'].flatMap(key => [
      w => { w.on.workflow_call.outputs[key].value = '${{ jobs.build.outputs.' + key + ' }}'; },
      w => { w.jobs.attest.outputs[key] = '${{ needs.build.outputs.artifact-id }}'; },
    ]),
  ];
  for (const change of changes) {
    const candidate = structuredClone(workflow);
    change(candidate);
    assert.throws(() => validate(candidate));
  }
});

const trusted = {
  CALLER_REPOSITORY: 'ojilab-cloud/mitomein',
  CALLER_WORKFLOW: 'ojilab-cloud/mitomein/.github/workflows/release.yml@refs/heads/main',
  CALLER_EVENT: 'push', CALLER_REF: 'refs/heads/main', RUNNER_ENVIRONMENT: 'github-hosted',
  BUILD_ARTIFACT_ID: '12345', GITHUB_RUN_ID: '42', GITHUB_RUN_ATTEMPT: '1',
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

test('both real guards reject other repositories, workflows, events, refs and runners', () => {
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
test('signing hashes even invalid tar bytes without executing or expanding them', () => sandbox(root => {
  mkdirSync(join(root, 'incoming'));
  mkdirSync(join(root, 'release'));
  const bytes = Buffer.from('not a tar\n$(touch should-not-exist)\n');
  writeFileSync(join(root, 'incoming', 'arbitrary-name'), bytes);
  const result = run(subject, root);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(readFileSync(join(root, 'release', 'release.tar')), bytes);
  assert.equal(readFileSync(join(root, 'outputs'), 'utf8'), `digest=${createHash('sha256').update(bytes).digest('hex')}\n`);
}));

test('signing rejects empty, multiple, nested, linked and oversized inputs', () => {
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

test('reruns change raw artifact names without overwriting earlier attempts', () => sandbox(root => {
  // Execute the actual transfer shell against a synthetic pack output.
  const step = workflow.jobs.build.steps.find(s => s.name === 'Prepare raw transfer');
  const cwd = join(root, 'workspace');
  mkdirSync(join(cwd, 'dist'), { recursive: true });
  writeFileSync(join(cwd, 'dist', 'release.tar'), 'opaque');
  for (const attempt of ['1', '2']) {
    const result = spawnSync('bash', ['-euo', 'pipefail', '-c', step.run], {
      cwd, env: { PATH: process.env.PATH, RUNNER_TEMP: root, GITHUB_RUN_ID: '42', GITHUB_RUN_ATTEMPT: attempt },
      encoding: 'utf8', timeout: 5000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(readFileSync(join(root, `build-42-${attempt}.tar`), 'utf8'), 'opaque');
  }
}));
