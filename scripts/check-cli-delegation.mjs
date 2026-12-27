import assert from 'node:assert/strict';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';

const h = await createCliHttpsHarness();
try {
  const scope = h.scope('delegation');
  const login = await h.command(scope, { command: 'login', session: 'dev', decision: 'approve' });
  assert.equal(login.code, 0, login.stderr);
  const workload = await h.db.prepare('SELECT id FROM workload_sessions').first();
  const initialSets = await h.count('permission_sets');
  const initialPolicies = await h.count('delegation_policies');
  const management = async (command, args) => {
    const result = await h.command(scope, { command, session: 'dev', managementArgs: args });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.pairing, undefined, 'management must reuse the authenticated session');
    return result;
  };
  const propose = async (command, args) => {
    const writesBefore = h.requests.filter(request => request.method === 'POST' && request.path === '/v1/delegation').length;
    const result = await management(command, args);
    assert.equal(h.requests.filter(request => request.method === 'POST' && request.path === '/v1/delegation').length,
      writesBefore + 1, 'a management write must not be automatically resent');
    const proposal = JSON.parse(result.stdout);
    assert.equal(proposal.pending, true, 'CLI writes must only propose a change');
    assert.match(proposal.id, /^[A-Za-z0-9_-]{43}$/);
    return proposal.id;
  };
  const accept = async id => {
    const response = await h.browser('/v1/console/delegation', { kind: 'proposal_accept', proposalId: id });
    assert.equal(response.status, 201);
    const target = response.json();
    assert.match(target.id, /^[A-Za-z0-9_-]{43}$/);
    return target.id;
  };
  await management('permissions', ['list']);
  assert.ok(h.requests.some(request => request.path === '/v1/permissions'));
  const setProposal = await propose('permission-set', ['create', 'Smoke read', '--permission', 'github:repository:3=github:metadata:read']);
  assert.equal(await h.count('permission_sets'), initialSets, 'CLI must not create a permission set directly');
  assert.equal(await h.count('delegation_policies'), initialPolicies);
  const setId = await accept(setProposal);
  assert.equal(await h.count('permission_sets'), initialSets + 1);
  await management('permission-set', ['list']);
  await management('permission-set', ['show', setId]);
  const reused = await h.browser('/v1/console/delegation', { kind: 'proposal_accept', proposalId: setProposal });
  assert.equal(reused.status, 409, 'a proposal may be accepted only once');
  assert.equal(await h.count('permission_sets'), initialSets + 1);
  const policyProposal = await propose('policy', ['create', 'Smoke session', '--permission-set', setId,
    '--cli-session', 'self', '--rule', 'Permit', '--max-grant-duration', '240']);
  assert.equal(await h.count('delegation_policies'), initialPolicies, 'CLI must not activate a policy directly');
  const storedProposal = await h.db.prepare('SELECT session_id, change FROM delegation_proposals WHERE id = ?').bind(policyProposal).first();
  assert.equal(storedProposal.session_id, workload.id);
  assert.deepEqual(JSON.parse(storedProposal.change).condition, { kind: 'cli-session', sessionId: workload.id });
  const policyId = await accept(policyProposal);
  const policy = await h.db.prepare('SELECT condition, revoked_at FROM delegation_policies WHERE id = ?').bind(policyId).first();
  assert.deepEqual(JSON.parse(policy.condition), { kind: 'cli-session', sessionId: workload.id });
  assert.equal(policy.revoked_at, null);
  await management('policy', ['list']);
  await management('policy', ['show', policyId]);
  const revokeProposal = await propose('policy', ['revoke', policyId]);
  assert.equal((await h.db.prepare('SELECT revoked_at FROM delegation_policies WHERE id = ?').bind(policyId).first()).revoked_at, null);
  assert.equal(await accept(revokeProposal), policyId);
  assert.notEqual((await h.db.prepare('SELECT revoked_at FROM delegation_policies WHERE id = ?').bind(policyId).first()).revoked_at, null);
  assert.equal(await h.count('grants'), 0, 'management must not issue a Grant');
  assert.equal(h.providerCalls, 0, 'management must not issue a provider credential');
  assert.ok(h.requests.filter(request => request.method === 'POST' && !request.path.startsWith('/v1/console/')
    && request.path !== '/v1/cli-logins' && !request.path.endsWith('/session')).every(request => request.path === '/v1/delegation'));
  const abandonedProposal = await propose('permission-set', ['clone', setId, 'Unaccepted clone']);
  const logout = await h.command(scope, { command: 'logout', session: 'dev' });
  assert.equal(logout.code, 0, logout.stderr);
  const expiredSource = await h.browser('/v1/console/delegation', { kind: 'proposal_accept', proposalId: abandonedProposal });
  assert.equal(expiredSource.status, 409, 'a logged-out CLI session must not supply an acceptable proposal');
  assert.equal(await h.count('permission_sets'), initialSets + 1);
  await h.assertSafe();
  console.log('Real CLI delegation acceptance passed: signed discovery, proposal-only writes, explicit Console approval, single-use acceptance, exact self session binding, revocation, logged-out source rejection, and no credential issuance.');
} finally {
  await h.close();
}
