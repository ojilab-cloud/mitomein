import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';
import { cliPermitPolicyId } from './lib/cli-delegation-fixture.mjs';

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

  // A decision made from the URL on stderr must reach the pending request,
  // not a request that has already timed out by the time output is flushed.
  writeFileSync(join(reusable.path, 'repositories.json'), JSON.stringify({
    owner: 'example', organizationId: 2, installationId: 1, repositories: { repo: 3 }, session: 'dev',
  }));
  writeFileSync(reusable.configPath, JSON.stringify({ ...reusable.runConfig, providerRevocation: 'recipient', approvalWaitSeconds: 10 }));
  async function standard(args, reject = false) {
    const child = spawn(h.executable, ['github', ...args], {
      cwd: reusable.path, stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000,
      env: { PATH: reusable.path, HOME: reusable.home, GH_TOKEN: decoy, XDG_RUNTIME_DIR: reusable.home, MITOMEIN_CONFIG: reusable.configPath },
    });
    const exit = once(child, 'close');
    let stdout = '';
    child.stdout.on('data', data => { stdout += data; });
    const lines = [];
    for await (const line of createInterface({ input: child.stderr })) {
      lines.push(line);
      if (!reject || !line.includes('#request=')) continue;
      const url = new URL(line.slice(line.indexOf('https://')));
      assert.equal(url.origin, h.origin);
      const path = `/v1/console/requests/${url.hash.slice('#request='.length)}`;
      const detail = (await h.browser(path)).json();
      assert.equal(detail.state, 'pending');
      assert.equal((await h.browser(`${path}/decision`, { action: 'reject', contentHash: detail.contentHash })).status, 200);
      reject = false;
    }
    assert.equal(reject, false, `missing approval link: ${lines.join(' ')}`);
    h.outputs.push({ stdout, stderr: lines.join('\n') });
    assert.equal(stdout, '');
    return (await exit)[0];
  }
  const approval = 'a'.repeat(43);
  await h.db.prepare('UPDATE delegation_policies SET revoked_at = ? WHERE id = ?').bind(h.now(), cliPermitPolicyId).run();
  await h.db.prepare(`INSERT INTO delegation_policies
    (id, human_id, name, description, condition, permission_set_id, rule, expires_at, max_grant_duration, created_at, revoked_at)
    SELECT ?, human_id, 'individual', description, condition, permission_set_id, 'ApprovalRequest', expires_at,
      max_grant_duration, created_at, NULL FROM delegation_policies WHERE id = ?`).bind(approval, cliPermitPolicyId).run();
  const clone = ['git', 'clone', 'https://github.com/example/repo.git'];
  const api = ['gh', 'api', 'repos/example/repo'];
  assert.equal(await standard(clone, true), 4);
  assert.equal(await standard(api, true), 4);
  assert.equal(await standard(['gh', 'api', 'graphql']), 2);
  assert.equal(await standard(['gh', 'extension', 'list']), 2);
  assert.equal(await standard(['git', 'clone', 'https://github.com/example/other.git']), 2);

  // Revocation removes the delegation basis. There is no explicit Deny policy
  // and a valid, reusable login alone must not authorize a credential.
  await h.db.prepare('UPDATE delegation_policies SET revoked_at = ? WHERE id = ?').bind(h.now(), approval).run();
  assert.equal(await standard(clone), 4);
  assert.equal(await standard(api), 4);
  const policyDenied = await run(reusable, 'policy-revoked', { session: 'dev' });
  assert.equal(policyDenied.code, 4, 'a revoked delegation must reject credential acquisition');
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
  console.log('Real CLI Git/gh acceptance passed: one-shot Permit, two session reuses, Console denial, delegation revocation, decoy control and no credential leakage.');
} finally {
  await h.close();
}
