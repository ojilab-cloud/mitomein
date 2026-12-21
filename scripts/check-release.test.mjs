import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parse } from 'yaml';
import { verifyPolicy } from './lib/release-policy.mjs';

const policy = JSON.parse(readFileSync(new URL('../release/expectations.json', import.meta.url)));
const release = parse(readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8'));
const ci = parse(readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8'));
const sha = 'a'.repeat(40);
const digest = createHash('sha256').update('opaque tar').digest('hex');
const signer = policy.allowedSignerDigests[0];
const repository = `https://github.com/${policy.repository}`;
const fixture = [{ verificationResult: {
  signature: { certificate: {
    issuer: 'https://token.actions.githubusercontent.com', sourceRepositoryURI: repository,
    sourceRepositoryDigest: sha, sourceRepositoryRef: policy.sourceRef,
    buildSignerURI: `https://github.com/${policy.signerWorkflow}@${signer}`,
    buildSignerDigest: signer, buildConfigURI: `${repository}/${policy.buildConfigPath}@${policy.sourceRef}`,
    buildConfigDigest: sha, buildTrigger: 'push', runnerEnvironment: 'github-hosted',
    sourceRepositoryVisibilityAtSigning: 'public',
  } },
  verifiedTimestamps: [{ type: 'Tlog' }],
  statement: { _type: 'https://in-toto.io/Statement/v1', predicateType: policy.predicateType,
    subject: [{ name: 'release.tar', digest: { sha256: digest } }],
    predicate: { buildDefinition: { buildType: 'https://actions.github.io/buildtypes/workflow/v1',
      externalParameters: { workflow: { repository, ref: policy.sourceRef, path: policy.buildConfigPath } },
    } },
  },
} }];

function validate(w) {
  assert.deepEqual(w.on, { push: { branches: ['main'] } });
  assert.deepEqual(w.permissions, {});
  assert.deepEqual(w.concurrency, { group: 'release-${{ github.sha }}', 'cancel-in-progress': false });
  assert.deepEqual(w.jobs.ci, { ...ci.jobs.check, permissions: { contents: 'read' } });
  assert.equal(w.jobs.build.needs, 'ci');
  assert.equal(w.jobs.build.uses, `ojilab-cloud/mitomein/.github/workflows/mitomein-build.yml@${signer}`);
  assert.match(signer, /^[a-f0-9]{40}$/);
  assert.deepEqual(w.jobs.build.permissions, { contents: 'read', 'id-token': 'write', attestations: 'write' });
  assert.equal(w.jobs.build.with, undefined);
  assert.equal(w.jobs.build.secrets, undefined);
  assert.deepEqual(w.jobs.verify.permissions, { contents: 'read' });
  assert.equal(w.jobs.verify.needs, 'build');
  assert.deepEqual(w.jobs.publish.needs, ['build', 'verify']);
  assert.deepEqual(w.jobs.publish.permissions, { contents: 'write' });
  for (const [name, job] of Object.entries(w.jobs)) {
    assert.equal(job.if, undefined);
    assert.equal(job['continue-on-error'], undefined);
    assert.equal(job.env, undefined);
    if (name === 'build') continue;
    assert.equal(job['runs-on'], 'ubuntu-24.04');
    for (const step of job.steps) {
      assert.equal(step.if, undefined);
      assert.equal(step['continue-on-error'], undefined);
      if (step.run) assert.doesNotMatch(step.run, /\$\{\{/);
      if (step.uses) assert.match(step.uses, /^[^@]+@[a-f0-9]{40}$/);
    }
  }
  const steps = w.jobs.publish.steps;
  assert.equal(steps.length, 2);
  assert.match(steps[0].uses, /^actions\/download-artifact@/);
  assert.equal(steps[0].with['artifact-ids'], '${{ needs.build.outputs.release-artifact-id }},${{ needs.build.outputs.provenance-artifact-id }}');
  assert.equal(steps[0].with['digest-mismatch'], 'error');
  assert.doesNotMatch(steps[1].run.replace(/^\s*#.*$/gm, ''), /(?:^|[;|\n])\s*(?:tar|unzip|node|pnpm|eval|source)\s|--clobber/);
}

test('release enforces same-SHA CI, pinned builder and isolated permissions', () => validate(release));
test('builder SHA is an ancestor of the checked source (CI must fetch full history)', () => {
  assert.equal(ci.jobs.check.steps[0].with['fetch-depth'], 0);
  assert.equal(spawnSync('git', ['merge-base', '--is-ancestor', signer, 'HEAD']).status, 0);
});
test('release static policy rejects boundary regressions', () => {
  for (const change of [
    w => { w.on.workflow_dispatch = {}; },
    w => { w.jobs.build.needs = []; },
    w => { w.jobs.build.uses = './.github/workflows/mitomein-build.yml'; },
    w => { w.jobs.build.with = { source: sha }; },
    w => { w.jobs.build.secrets = 'inherit'; },
    w => { w.jobs.publish.permissions['id-token'] = 'write'; },
    w => { w.jobs.verify.permissions.contents = 'write'; },
    w => { w.jobs.publish.needs = 'build'; },
    w => { w.jobs.ci.steps.at(-1).run = 'true'; },
    w => { w.concurrency['cancel-in-progress'] = true; },
  ]) {
    const changed = structuredClone(release); change(changed);
    assert.throws(() => validate(changed));
  }
});

test('verified policy accepts exact expected identity and subject', () => verifyPolicy(fixture, policy, sha, digest, signer));
test('policy rejects missing, changed and unknown identity or predicate data', () => {
  const extensions = fixture[0].verificationResult.signature.certificate;
  for (const key of Object.keys(extensions)) {
    for (const value of [undefined, 'wrong']) {
      const changed = structuredClone(fixture);
      changed[0].verificationResult.signature.certificate[key] = value;
      assert.throws(() => verifyPolicy(changed, policy, sha, digest, signer), key);
    }
  }
  for (const change of [
    v => { v.verifiedTimestamps = []; },
    v => { v.statement.subject = []; },
    v => { v.statement.subject.push(v.statement.subject[0]); },
    v => { v.statement.subject[0].name = 'other.tar'; },
    v => { v.statement.subject[0].digest.sha256 = '0'.repeat(64); },
    v => { v.statement.predicateType = 'other'; },
    v => { v.statement.predicate.buildDefinition.buildType = 'other'; },
    v => { v.statement.predicate.buildDefinition.externalParameters.inputs = {}; },
    v => { v.statement.predicate.buildDefinition.externalParameters.workflow.extra = true; },
    v => { v.statement.predicate.buildDefinition.externalParameters.workflow.ref = 'refs/heads/topic'; },
  ]) {
    const changed = structuredClone(fixture); change(changed[0].verificationResult);
    assert.throws(() => verifyPolicy(changed, policy, sha, digest, signer));
  }
  assert.throws(() => verifyPolicy([], policy, sha, digest, signer));
  assert.throws(() => verifyPolicy(fixture, policy, sha, digest, 'b'.repeat(40)));
});

function sandbox(fn) {
  const root = mkdtempSync(join(tmpdir(), 'mitomein-release-'));
  try { return fn(root); } finally { rmSync(root, { recursive: true, force: true }); }
}
test('CLI fails closed on gh failure or absent attestation and passes all identity flags', () => sandbox(root => {
  writeFileSync(join(root, 'release.tar'), 'opaque tar');
  writeFileSync(join(root, 'policy.json'), JSON.stringify(policy));
  writeFileSync(join(root, 'fixture.json'), JSON.stringify(fixture));
  writeFileSync(join(root, 'gh'), '#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGS"\ncat "$FIXTURE"\nexit "$STATUS"\n');
  chmodSync(join(root, 'gh'), 0o755);
  const args = ['scripts/verify-release.mjs', join(root, 'release.tar'), '--policy', join(root, 'policy.json'), '--source', sha, '--bundle', join(root, 'bundle.json')];
  const env = { ...process.env, PATH: `${root}:${process.env.PATH}`, ARGS: join(root, 'args'), FIXTURE: join(root, 'fixture.json'), STATUS: '0' };
  const run = () => spawnSync(process.execPath, args, { env, encoding: 'utf8' });
  assert.equal(run().status, 0);
  const actual = readFileSync(env.ARGS, 'utf8').trim().split('\n');
  for (const [flag, value] of [['--repo', policy.repository], ['--signer-workflow', policy.signerWorkflow], ['--signer-digest', signer], ['--source-ref', policy.sourceRef], ['--source-digest', sha], ['--bundle', join(root, 'bundle.json')]]) {
    assert.equal(actual[actual.indexOf(flag) + 1], value);
  }
  assert.ok(actual.includes('--deny-self-hosted-runners'));
  env.STATUS = '1'; assert.notEqual(run().status, 0); // Valid-looking JSON on failed gh is never accepted.
  env.STATUS = '0'; writeFileSync(env.FIXTURE, '[]'); assert.notEqual(run().status, 0);
  writeFileSync(env.FIXTURE, JSON.stringify(fixture));
  writeFileSync(join(root, 'release.tar'), 'tampered'); assert.notEqual(run().status, 0);
}));

// Exercise the actual publication shell with a fake GitHub API. This verifies
// control flow and failure handling, not real Sigstore or GitHub interoperability.
const fakeGh = `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const a = process.argv.slice(2), file = process.env.STATE;
const s = JSON.parse(fs.readFileSync(file));
function save() { fs.writeFileSync(file, JSON.stringify(s)); }
function missing() { console.error('gh: Not Found (HTTP 404)'); process.exit(1); }
function json(x) { console.log(JSON.stringify(x)); }
if (a[0] === 'api') {
  const endpoint = a.find(x => x.startsWith('repos/'));
  if (s.apiFailure) { console.error('HTTP 503'); process.exit(1); }
  if (endpoint.includes('/git/ref/')) { if (!s.tag) missing(); json({object:{type:'commit',sha:s.tag}}); }
  else if (endpoint.endsWith('/git/refs')) { if(s.tag) process.exit(1); s.tag=process.env.GITHUB_SHA; save(); }
  else if (endpoint.includes('/releases/tags/')) { if(!s.release) missing(); json({draft:s.draft, assets:s.assets.map((x,i)=>({name:x.name,id:i+1}))}); }
  else if (endpoint.includes('/releases/assets/')) { const id=Number(endpoint.split('/').pop()); process.stdout.write(s.assets[id-1].bytes); }
  else process.exit(2);
} else if (a[0] === 'release') {
  if(a[1]==='create') { s.release=true; s.draft=true; save(); }
  else if(a[1]==='upload') { const name=path.basename(a[3]); if(s.assets.some(x=>x.name===name)) process.exit(1); s.assets.push({name,bytes:fs.readFileSync(a[3],'utf8')}); save(); }
  else if(a[1]==='edit') { s.draft=false; s.published=true; save(); }
  else process.exit(2);
} else process.exit(2);
`;
const hash = text => createHash('sha256').update(text).digest('hex');
function publish(root, state, options = {}) {
  const work = join(root, 'work');
  mkdirSync(join(work, 'release'), { recursive: true });
  writeFileSync(join(work, 'release', 'release.tar'), options.tar ?? 'opaque tar');
  writeFileSync(join(work, 'release', 'release.tar.sigstore.json'), 'new bundle');
  writeFileSync(join(root, 'state.json'), JSON.stringify(state));
  writeFileSync(join(root, 'gh'), fakeGh); chmodSync(join(root, 'gh'), 0o755);
  const result = spawnSync('bash', ['-euo', 'pipefail', '-c', release.jobs.publish.steps[1].run], {
    env: { ...process.env, PATH: `${root}:${process.env.PATH}`, RUNNER_TEMP: work,
      GITHUB_REPOSITORY: policy.repository, GITHUB_SHA: sha, STATE: join(root, 'state.json'),
      EXPECTED_DIGEST: digest, VERIFIED_BUNDLE_DIGEST: hash(options.bundle ?? 'new bundle') },
    encoding: 'utf8', timeout: 10000,
  });
  return { result, state: JSON.parse(readFileSync(join(root, 'state.json'))) };
}
test('publication creates draft, uploads both assets and publishes; identical rerun is a no-op', () => sandbox(root => {
  const first = publish(root, { assets: [] });
  assert.equal(first.result.status, 0, first.result.stderr);
  assert.equal(first.state.published, true);
  assert.equal(first.state.assets.length, 2);
  const second = publish(root, first.state);
  assert.equal(second.result.status, 0, second.result.stderr);
  assert.deepEqual(second.state, first.state);
}));
test('publication resumes partial drafts and retains an earlier verified bundle', () => {
  for (const assets of [[], [{ name: 'release.tar', bytes: 'opaque tar' }], [{ name: 'release.tar.sigstore.json', bytes: 'old verified bundle' }]]) sandbox(root => {
    const output = publish(root, { tag: sha, release: true, draft: true, assets }, { bundle: assets.some(x=>x.name.endsWith('.json')) ? 'old verified bundle' : 'new bundle' });
    assert.equal(output.result.status, 0, output.result.stderr);
    assert.equal(output.state.published, true);
  });
});
test('publication rejects tag collision, asset mismatch, missing public asset and API failure without overwriting', () => {
  for (const state of [
    { tag: 'b'.repeat(40), assets: [] },
    { tag: sha, release: true, draft: true, assets: [{ name: 'release.tar', bytes: 'wrong' }] },
    { tag: sha, release: true, draft: true, assets: [{ name: 'release.tar.sigstore.json', bytes: 'wrong' }] },
    { tag: sha, release: true, draft: false, assets: [] },
    { apiFailure: true, assets: [] },
  ]) sandbox(root => {
    const output = publish(root, state);
    assert.notEqual(output.result.status, 0);
    assert.notEqual(output.state.published, true);
    for (const asset of state.assets) assert.deepEqual(output.state.assets.find(x => x.name === asset.name), asset);
  });
  sandbox(root => assert.notEqual(publish(root, { assets: [] }, { tar: 'tampered' }).result.status, 0));
});
