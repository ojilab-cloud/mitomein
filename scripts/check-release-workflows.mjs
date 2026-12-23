import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { parse } from 'yaml';

const workflow = name => parse(readFileSync(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8'), { uniqueKeys: true });
const release = workflow('release');
const ci = workflow('ci');
assert.deepEqual(release.on, { push: { branches: ['main'] } });
assert.deepEqual(release.permissions, {});
assert.deepEqual(release.concurrency, { group: 'release-${{ github.sha }}', 'cancel-in-progress': false });
assert.deepEqual(Object.keys(release.jobs), ['ci', 'build', 'publish']);
assert.deepEqual(release.jobs.ci, { ...ci.jobs.check, permissions: { contents: 'read' } });
const { build, publish } = release.jobs;
assert.equal(build.needs, 'ci');
assert.match(build.uses, /^ojilab-cloud\/mitomein\/\.github\/workflows\/mitomein-build\.yml@[a-f0-9]{40}$/);
assert.deepEqual(build.permissions, { contents: 'read', 'id-token': 'write', attestations: 'write' });
assert.equal(build.with, undefined);
assert.equal(build.secrets, undefined);
const pin = build.uses.split('@')[1];
// GitHub can resolve fork-network commits; require the fixed builder in source history.
execFileSync('git', ['merge-base', '--is-ancestor', pin, 'HEAD']);
const builderSource = execFileSync('git', ['show', `${pin}:.github/workflows/mitomein-build.yml`], { encoding: 'utf8' });
assert.equal(readFileSync(new URL('../.github/workflows/mitomein-build.yml', import.meta.url), 'utf8'), builderSource);
const builder = parse(builderSource, { uniqueKeys: true });
assert.deepEqual(builder.permissions, {});
assert.equal(builder.on.workflow_call.inputs, undefined);
assert.equal(builder.on.workflow_call.secrets, undefined);
assert.deepEqual(Object.keys(builder.jobs), ['build', 'attest']);
assert.deepEqual(builder.jobs.build.permissions, { contents: 'read' });
assert.deepEqual(builder.jobs.attest.permissions, { 'id-token': 'write', attestations: 'write' });
assert.equal(builder.jobs.attest.needs, 'build');
assert.doesNotMatch(builderSource, /\b(?:inputs|vars|secrets)\s*\./);
for (const job of Object.values(builder.jobs)) {
  assert.equal(job['runs-on'], 'ubuntu-24.04');
  for (const entry of [job, ...job.steps]) {
    assert.equal(entry.if, undefined);
    assert.equal(entry['continue-on-error'], undefined);
  }
  for (const step of job.steps) {
    assert.doesNotMatch(step.uses ?? '', /cache@/);
    if (step.uses?.startsWith('actions/setup-node@')) assert.equal(step.with['package-manager-cache'], false);
  }
}
assert.equal(publish.needs, 'build');
assert.deepEqual(publish.permissions, { contents: 'write' });
assert.equal(publish['runs-on'], 'ubuntu-24.04');
assert.equal(publish.steps.length, 2);
const [download, publication] = publish.steps;
assert.match(download.uses, /^actions\/download-artifact@/);
assert.deepEqual(download.with, {
  'artifact-ids': '${{ needs.build.outputs.release-artifact-id }},${{ needs.build.outputs.provenance-artifact-id }}',
  path: '${{ runner.temp }}/release', 'merge-multiple': true, 'digest-mismatch': 'error',
});
assert.doesNotMatch(publication.run.replace(/^\s*#.*$/gm, ''), /(?:^|[;|\n])\s*(?:tar|unzip|node|pnpm|eval|source)\s|--clobber|\$\{\{/);
for (const job of Object.values(release.jobs)) {
  assert.equal(job.if, undefined);
  assert.equal(job['continue-on-error'], undefined);
  for (const step of job.steps ?? []) {
    assert.equal(step.if, undefined);
    assert.equal(step['continue-on-error'], undefined);
  }
}
for (const name of readdirSync(new URL('../.github/workflows/', import.meta.url)).filter(name => /\.ya?ml$/.test(name))) {
  const document = workflow(name.replace(/\.ya?ml$/, ''));
  for (const job of Object.values(document.jobs)) {
    for (const entry of [job, ...(job.steps ?? [])]) {
      if (entry.uses) assert.match(entry.uses, /^[^@]+@[a-f0-9]{40}$/, `${name}: ${entry.uses}`);
    }
  }
}
console.log('Release workflow boundaries and fixed builder verified.');
