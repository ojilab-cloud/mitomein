import assert from 'node:assert/strict';

// Exercise the Console's normal authority boundary, including policy validation.
export async function seedCliDelegation(browser) {
  async function change(body) {
    const response = await browser('/v1/console/delegation', body);
    assert.equal(response.status, 201, body.kind);
    return response.json();
  }
  const set = await change({ kind: 'set_create', name: 'Offline repository read', description: '',
    permissions: ['contents:read', 'metadata:read'].map(operation => ({
      provider: 'github', resource: 'github:repository:3', operation: `github:${operation}`,
    })) });
  const policy = (rule, condition = { kind: 'cli' }) => change({ kind: 'policy_create', name: `${rule} ${condition.kind}`,
    description: '', condition, permissionSetId: set.id, rule, expiresAt: null });
  const revoke = id => change({ kind: 'policy_revoke', id });
  const permit = await policy('Permit');
  return { policy, revoke, permit };
}
