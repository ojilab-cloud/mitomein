import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';
import { cliPermitPolicyId } from './lib/cli-delegation-fixture.mjs';

// Exercise the real CLI and Broker/workerd/D1, with only synthetic OP/GitHub/TLS.
const h = await createCliHttpsHarness();
try {
  const scope = h.scope('identity');
  const staleScope = h.scope('old-session-copy');
  const name = 'work';
  const recordPath = join(scope.home, 'mitomein', name);
  const stalePath = join(staleScope.home, 'mitomein', name);
  const recordPaths = new Set([recordPath, stalePath]);
  const seeds = [];
  const consoleChange = async change => {
    const response = await h.browser('/v1/console/delegation', change);
    assert.equal(response.status, 201);
    return response.json();
  };
  const login = async () => {
    const result = await h.command(scope, { command: 'login', session: name, decision: 'approve' });
    assert.equal(result.code, 0, result.stderr);
    const bytes = readFileSync(recordPath);
    seeds.push(bytes.subarray(5, 37).toString('base64url'));
    const session = await h.db.prepare('SELECT * FROM workload_sessions WHERE key_thumbprint = ?')
      .bind(bytes.subarray(45, 88).toString()).first();
    assert.ok(session);
    return { bytes, session };
  };
  const run = async (target, markerName, expectedCode) => {
    const calls = h.providerCalls;
    const issuances = await h.count('issuances');
    const grants = await h.count('grants');
    const result = await h.command(target, { session: name, markerName });
    assert.equal(result.code, expectedCode, result.stderr);
    assert.equal(existsSync(result.marker), expectedCode === 0);
    assert.equal(h.providerCalls, calls + (expectedCode === 0 ? 1 : 0));
    assert.equal(await h.count('issuances'), issuances + (expectedCode === 0 ? 1 : 0));
    assert.equal(await h.count('grants'), grants + (expectedCode === 0 ? 1 : 0));
  };

  // Remove the harness's all-CLI permission so it cannot mask session binding.
  await consoleChange({ kind: 'policy_revoke', id: cliPermitPolicyId });
  const first = await login();
  assert.equal(h.providerCalls, 0, 'pairing alone must not issue a credential');
  const set = await consoleChange({ kind: 'set_create', name: 'Identity proof', description: '',
    permissions: ['metadata:read', 'contents:write'].map(operation => ({
      provider: 'github', resource: 'github:repository:3', operation: `github:${operation}`,
    })) });
  const sessionPolicy = await consoleChange({ kind: 'policy_create', name: 'Only first session', description: '',
    condition: { kind: 'cli-session', sessionId: first.session.id }, permissionSetId: set.id,
    rule: 'Permit', expiresAt: null, maxGrantDuration: 240 });
  await run(scope, 'first-session-permitted', 0);

  // Preserve a synthetic old key to test Broker rejection, not just local deletion.
  mkdirSync(join(staleScope.home, 'mitomein'), { mode: 0o700 });
  writeFileSync(stalePath, first.bytes, { mode: 0o600 });
  const second = await login();
  assert.notEqual(second.session.id, first.session.id);
  assert.notEqual(second.session.human_session_id, first.session.human_session_id);
  assert.notEqual(second.session.key_thumbprint, first.session.key_thumbprint);
  const oldHuman = await h.db.prepare('SELECT revoked_at FROM human_sessions WHERE id = ?')
    .bind(first.session.human_session_id).first();
  assert.notEqual(oldHuman.revoked_at, null, 'same-name login must log out the old session');
  const policy = await h.db.prepare('SELECT condition, revoked_at FROM delegation_policies WHERE id = ?')
    .bind(sessionPolicy.id).first();
  assert.deepEqual(JSON.parse(policy.condition), { kind: 'cli-session', sessionId: first.session.id });
  assert.equal(policy.revoked_at, null, 'non-inheritance must not rely on revoking the policy');
  await run(scope, 'same-name-does-not-inherit', 4);
  const denied = await h.db.prepare(`SELECT d.outcome FROM decisions d JOIN permission_requests r
    ON d.request_id = r.id WHERE r.session_id = ?`).bind(second.session.id).first();
  assert.equal(denied.outcome, 'deny', 'new authenticated session must fail policy evaluation');

  // A deliberate all-CLI policy allows the new session, but never a revoked one.
  await consoleChange({ kind: 'policy_create', name: 'All authenticated CLI sessions', description: '',
    condition: { kind: 'cli' }, permissionSetId: set.id, rule: 'Permit', expiresAt: null, maxGrantDuration: 240 });
  await run(scope, 'explicit-all-cli-permitted', 0);
  const beforeOld = h.requests.length;
  await run(staleScope, 'old-key-must-not-issue', 4);
  assert.ok(h.requests.length > beforeOld, 'old key must reach Broker authentication');
  assert.equal(existsSync(stalePath), false, 'rejected old session record must be removed');

  const revoke = await h.browser('/v1/console/cli-sessions', { sessionId: second.session.id });
  assert.equal(revoke.status, 200);
  const beforeRevoked = h.requests.length;
  await run(scope, 'revoked-new-key-must-not-issue', 4);
  assert.ok(h.requests.length > beforeRevoked, 'revoked session must reach Broker authentication');
  await h.assertSafe(seeds, recordPaths);
  console.log('CLI session identity passed: same-name new Principal/key, no session-policy inheritance, explicit all-CLI permission, and no new issuance from either revoked session (offline).');
} finally {
  await h.close();
}
