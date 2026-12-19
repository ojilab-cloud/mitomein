import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';

// Both commands are local credential lookups, never GitHub API/Git operations.
// Capture their output in memory, and use boolean assertions to avoid printing
// credentials on failures. The entry marker also detects a failing child start.
const probe = `
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const [marker, mode] = process.argv.slice(1);
writeFileSync(marker + '-started', '');
const decoy = /oauth_token: (.+)/.exec(readFileSync(join(process.env.XDG_CONFIG_HOME, 'gh/hosts.yml'), 'utf8'))[1];
const expected = mode === 'wrapped' ? process.env.GH_TOKEN : decoy;
assert.ok(Boolean(expected), 'expected credential must exist');
assert.ok(mode !== 'wrapped' || expected !== decoy, 'wrapped credential must not be the decoy');
assert.ok(mode !== 'control' || process.env.GH_TOKEN === undefined, 'control must not have an environment token');
const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' };
function lookup(program, args, input) {
  const result = spawnSync(program, args, { env, cwd: process.env.HOME, input, encoding: 'utf8', timeout: 10000 });
  assert.ok(result.status === 0, 'local credential lookup failed');
  assert.ok(result.stderr === '', 'credential lookup wrote diagnostics');
  return result.stdout;
}
const git = lookup('git', ['credential', 'fill'], 'protocol=https\\nhost=github.com\\n\\n');
assert.ok(git.split('\\n').includes('username=' + (mode === 'wrapped' ? 'x-access-token' : 'synthetic-decoy')), 'Git must use gh helper username');
assert.ok(git.split('\\n').includes('password=' + expected), 'Git selected the wrong credential');
const gh = lookup('gh', ['auth', 'token', '--hostname', 'github.com']);
assert.ok(gh.trim() === expected, 'gh selected the wrong credential');
writeFileSync(marker, '');
`;

const h = await createCliHttpsHarness();
try {
  const decoy = 'gho_decoy_synthetic_cli_git_only';
  const fixtures = [];
  function scope(name) {
    const scope = h.scope(name);
    mkdirSync(join(scope.home, 'gh'), { mode: 0o700 });
    const hosts = join(scope.home, 'gh/hosts.yml');
    writeFileSync(hosts, `github.com:\n    oauth_token: ${decoy}\n    user: synthetic-decoy\n    git_protocol: https\n`, { mode: 0o600 });
    fixtures.push(hosts);
    writeFileSync(join(scope.home, '.gitconfig'), '[credential "https://github.com"]\n\thelper =\n\thelper = !gh auth git-credential\n');
    return scope;
  }
  // Even prerequisite checks get an isolated HOME: gh can write device state.
  const prerequisites = scope('prerequisites');
  for (const [program, args] of [['git', ['--version']], ['gh', ['--version']]]) {
    const result = spawnSync(program, args, {
      env: { PATH: process.env.PATH, HOME: prerequisites.home, XDG_CONFIG_HOME: prerequisites.home },
      cwd: prerequisites.home, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(result.status, 0, `${program} must be installed on PATH; this test cannot be skipped`);
  }
  async function run(scope, markerName, options = {}) {
    const marker = join(scope.path, markerName);
    return h.command(scope, { ...options, markerName,
      childArgv: [process.execPath, '--input-type=module', '-e', probe, marker, 'wrapped'] });
  }
  function executed(result, expected) {
    assert.equal(existsSync(result.marker + '-started'), expected, 'unexpected child startup state');
    assert.equal(existsSync(result.marker), expected, 'unexpected credential selection result');
  }
  async function reported(n) {
    assert.equal(await h.count('issuances'), n);
    assert.equal(h.providerCalls, n);
    const rows = (await h.db.prepare('SELECT revocation_actor, revocation_state FROM issuances').all()).results;
    assert.ok(rows.every(row => row.revocation_actor === 'recipient' && row.revocation_state === 'unknown'),
      'each issuance must have a recipient report, not an unverified provider revocation claim');
  }

  const oneShotScope = scope('one-shot');
  const oneShot = await run(oneShotScope, 'permit', { decision: 'approve' });
  assert.equal(oneShot.code, 0, 'one-shot Git/gh run failed');
  executed(oneShot, true);
  await reported(1);

  const reusable = scope('reusable');
  const login = await h.command(reusable, { command: 'login', session: 'dev', decision: 'approve' });
  assert.equal(login.code, 0, 'session login failed');
  const recordPath = join(reusable.home, 'mitomein/dev');
  const record = readFileSync(recordPath);
  const seed = record.subarray(5, 37).toString('base64url');
  const logins = await h.count('cli_logins');
  const workloads = await h.count('workload_sessions');
  for (const marker of ['reuse-a', 'reuse-b']) {
    const result = await run(reusable, marker, { session: 'dev' });
    assert.equal(result.code, 0, 'session Git/gh run failed');
    executed(result, true);
    assert.equal(result.pairing, undefined);
    assert.ok(readFileSync(recordPath).equals(record), 'reuse changed the saved session');
  }
  assert.equal(await h.count('cli_logins'), logins);
  assert.equal(await h.count('workload_sessions'), workloads);
  await reported(3);

  const denied = await run(scope('console-denied'), 'denied', { decision: 'deny' });
  assert.equal(denied.code, 3, 'Console denial must reject login');
  executed(denied, false);
  await reported(3);

  const policy = JSON.parse((await h.db.prepare("SELECT content FROM policy_versions WHERE id = 'pv'").first()).content);
  policy.rules = policy.rules.map(rule => ({ ...rule, effect: 'Deny' }));
  await h.db.prepare("UPDATE policy_versions SET revoked_at = ? WHERE id = 'pv'").bind(h.now()).run();
  await h.db.prepare("INSERT INTO policy_versions VALUES ('pv-deny', 'policy', 2, ?, ?, NULL)")
    .bind(JSON.stringify(policy), h.now() + 1000).run();
  await h.db.prepare("INSERT INTO policy_approvals VALUES ('pa-deny', 'pv-deny', 'human', 'admin', ?, ?, NULL)")
    .bind(h.now() - 1, h.now() + 1000).run();
  const policyDenied = await run(reusable, 'policy-denied', { session: 'dev' });
  assert.equal(policyDenied.code, 4, 'Policy Deny must reject credential acquisition');
  executed(policyDenied, false);
  assert.equal((await h.db.prepare('SELECT outcome FROM decisions ORDER BY rowid DESC LIMIT 1').first()).outcome, 'deny');
  await reported(3);

  // The exact same helper/hosts fixture selects the personal decoy outside run.
  const controlMarker = join(oneShotScope.path, 'control');
  const control = spawnSync(process.execPath, ['--input-type=module', '-e', probe, controlMarker, 'control'], {
    env: { PATH: process.env.PATH, HOME: oneShotScope.home, XDG_CONFIG_HOME: oneShotScope.home, TMPDIR: oneShotScope.home },
    encoding: 'utf8', timeout: 30000,
  });
  h.outputs.push({ stdout: control.stdout ?? '', stderr: control.stderr ?? '' });
  assert.equal(control.status, 0, 'unwrapped control lookup failed');
  assert.equal(control.stdout, '', 'control must not print credentials');
  assert.equal(control.stderr, '', 'control must not print diagnostics');
  executed({ marker: controlMarker }, true);

  // These inputs deliberately contain the decoy. Remove them before the broad
  // persistence scan rather than exempting credential config files from it.
  for (const hosts of fixtures) rmSync(hosts);
  await h.assertSafe([decoy, seed], new Set([recordPath]));
  console.log('Real CLI Git/gh acceptance passed: one-shot Permit, two session reuses, Console/Policy denial, decoy control and no credential leakage.');
} finally {
  await h.close();
}
