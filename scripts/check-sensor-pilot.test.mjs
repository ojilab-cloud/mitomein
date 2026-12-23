import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';

const workflow = name => parse(readFileSync(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8'));
const pilot = workflow('sensor-pilot');
const ci = workflow('ci');
const guard = "github.repository == 'ojilab-cloud/mitomein' && github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')";

function validate(w) {
  assert.deepEqual(Object.keys(w).sort(), ['concurrency', 'jobs', 'name', 'on', 'permissions']);
  assert.deepEqual(w.on, { push: { branches: ['main'] }, workflow_dispatch: null });
  assert.deepEqual(w.permissions, {});
  assert.deepEqual(w.concurrency, { group: 'sensor-pilot-${{ github.sha }}', 'cancel-in-progress': false });
  assert.deepEqual(Object.keys(w.jobs), ['check']);
  const job = w.jobs.check;
  assert.deepEqual(Object.keys(job).sort(), ['environment', 'if', 'permissions', 'runs-on', 'steps', 'timeout-minutes']);
  assert.equal(job.if, guard);
  assert.equal(job['runs-on'], 'ubuntu-24.04');
  assert.equal(job['timeout-minutes'], ci.jobs.check['timeout-minutes']);
  assert.equal(job.environment, 'cicd-sensor');
  assert.deepEqual(job.permissions, { contents: 'read', 'id-token': 'write' });
  const [auth, sensor, ...checks] = job.steps;
  assert.deepEqual(auth, {
    id: 'auth', name: 'Authenticate to Shisho Cloud for trace delivery',
    uses: 'flatt-security/shisho-cloud-action@85917b87b9344f2d6de761ac2c8ef4433775bcf3',
    with: { 'bot-id': '${{ vars.TAKUMI_SENSOR_BOT_ID }}', 'export-token': true, 'expires-in-minutes': 25 },
  });
  assert.ok(auth.with['expires-in-minutes'] > job['timeout-minutes']);
  assert.deepEqual(sensor, {
    name: 'Start cicd-sensor (Takumi Manager)',
    uses: 'cicd-sensor/cicd-sensor-action@a3012dd223e148a4d941e5fe456d275c9127746c',
    with: {
      'cicd-sensor-version': 'v0.0.50',
      'manager-url': 'https://manager.cicdsensor.cloud.shisho.dev',
      'manager-token': '${{ steps.auth.outputs.token }}',
      'enable-html-report': false, 'enable-debug': false, 'enable-attestation-artifact': false,
    },
  });
  assert.deepEqual(checks, ci.jobs.check.steps);
  assert.equal(checks[0].with['persist-credentials'], false);
  assert.equal(checks[0].with['fetch-depth'], 0);
  for (const step of checks) {
    assert.equal(step.env, undefined);
    assert.equal(step.if, undefined);
    assert.equal(step['continue-on-error'], undefined);
    assert.doesNotMatch(JSON.stringify(step), /steps\.auth|secrets\.|github\.token|GITHUB_ENV|GITHUB_OUTPUT/);
    if (step.uses) assert.match(step.uses, /@[a-f0-9]{40}$/);
  }
  assert.equal(checks.at(-1).run, 'pnpm run check');
}

test('sensor pilot confines OIDC to official main checks and keeps CI in sync', () => validate(pilot));

test('main guard excludes forks, PRs, merge groups, tags and non-main dispatches', () => {
  for (const repository of ['ojilab-cloud/mitomein', 'fork/mitomein']) {
    for (const ref of ['refs/heads/main', 'refs/heads/topic', 'refs/tags/main', 'refs/pull/1/merge']) {
      for (const event_name of ['push', 'workflow_dispatch', 'pull_request', 'pull_request_target', 'merge_group', 'workflow_call']) {
        const allowed = repository === 'ojilab-cloud/mitomein' && ref === 'refs/heads/main'
          && ['push', 'workflow_dispatch'].includes(event_name);
        assert.equal(runInNewContext(pilot.jobs.check.if, { github: { repository, ref, event_name } }), allowed);
      }
    }
  }
});

test('sensor pilot rejects scope, permission, output and check drift', () => {
  const mutations = [
    w => { w.concurrency.group = 'sensor-pilot-${{ github.ref }}'; },
    w => { w.concurrency['cancel-in-progress'] = true; },
    w => { w.on.pull_request = null; },
    w => { w.on.push.branches = ['**']; },
    w => { w.on.workflow_dispatch = { inputs: { ref: { required: true } } }; },
    w => { w.jobs.check.if = "github.ref == 'refs/heads/main'"; },
    w => { w.jobs.check.if = guard.replace('refs/heads/main', 'refs/heads/topic'); },
    w => { w.permissions = { 'id-token': 'write' }; },
    w => { w.jobs.check.permissions.contents = 'write'; },
    w => { w.jobs.check.permissions.attestations = 'write'; },
    w => { w.jobs.check.environment = 'production'; },
    w => { w.jobs.check['runs-on'] = 'self-hosted'; },
    w => { w.jobs.check.env = { TOKEN: '${{ steps.auth.outputs.token }}' }; },
    w => { w.jobs.check.outputs = { token: '${{ steps.auth.outputs.token }}' }; },
    w => { w.jobs.check.steps[0].uses = 'flatt-security/shisho-cloud-action@v1'; },
    w => { w.jobs.check.steps[0].with['export-token'] = false; },
    w => { w.jobs.check.steps[1].with['cicd-sensor-version'] = 'latest'; },
    ...['enable-html-report', 'enable-debug', 'enable-attestation-artifact'].map(key => w => { w.jobs.check.steps[1].with[key] = true; }),
    w => { w.jobs.check.steps[2].with['persist-credentials'] = true; },
    w => { w.jobs.check.steps[2].with.ref = 'topic'; },
    w => { w.jobs.check.steps.at(-1).run = 'echo skipped'; },
    w => { w.jobs.check.steps.at(-1)['continue-on-error'] = true; },
    w => { w.jobs.check.steps.push({ run: 'echo "${{ steps.auth.outputs.token }}"' }); },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(pilot);
    mutate(changed);
    assert.throws(() => validate(changed));
  }
});
