import { describe, expect, it } from 'vitest';
import { parseAuthorityCommand, validAuthorityCapability } from '../src/domain/authority.js';
import { parsePolicyContent } from '../src/domain/policy-content.js';

const capability = { resource: 'github:repository:1', operation: 'github:contents:read' };
const base = { id: 'a'.repeat(43), targetHumanId: 'alice', targetId: 'basis' };
const policy = { delegator: 'alice', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 100,
  maxGrantDuration: 60, rules: [{ ...capability, effect: 'Permit' }] };

describe('authority provider admission and shared Policy grammar', () => {
  it.each([
    ['github:repository:1', 'github:contents:read'], ['github:repository:9007199254740991', 'github:contents:write'],
    ['github:repository:1', 'github:workflows:write'], ['github:organization:1', 'github:members:read'],
    ['github:organization:1', 'github:organization_administration:write'],
  ])('accepts exact supported capability %s %s', (resource, operation) => {
    expect(validAuthorityCapability({ resource, operation })).toBe(true);
  });
  it.each([
    ['github:repository:*', 'github:contents:read'], ['github:repository:0', 'github:contents:read'],
    ['github:repository:01', 'github:contents:read'], ['github:repository:-1', 'github:contents:read'],
    ['github:repository:9007199254740992', 'github:contents:read'], ['github:repository:1.5', 'github:contents:read'],
    ['github:organization:1', 'github:contents:read'], ['github:repository:1', 'github:members:read'],
    ['github:repository:1', 'github:metadata:write'], ['github:repository:1', 'github:checks:write'],
    ['github:repository:1', 'github:statuses:write'], ['github:repository:1', 'github:workflows:read'],
    ['github:repository:1', 'github:unknown:read'], ['github:repository:1', 'github:contents:admin'],
    ['other:repository:1', 'github:contents:read'], ['toString', 'github:contents:read'],
    ['__proto__', 'github:contents:read'], ['github:repository:1', 'other:contents:read'],
  ])('rejects unsupported or malformed capability %s %s', (resource, operation) => {
    expect(validAuthorityCapability({ resource, operation })).toBe(false);
  });
  it('writes content accepted by the exact same grammar used in evaluation', () => {
    const command = parseAuthorityCommand({ ...base, kind: 'policy_version_create', policy, expiresAt: 1000 });
    expect(command).not.toBeNull();
    expect(parsePolicyContent(JSON.parse(command!.payload))).toEqual(policy);
    expect(parsePolicyContent({ ...policy, recipients: ['workload'] })).toBeNull();
  });
  it.each([
    { id: 'short' }, { targetHumanId: '' }, { actorHumanId: 'alice' }, { occurredAt: 1 },
    { expiresAt: undefined }, { expiresAt: null }, { expiresAt: 1.5 }, { expiresAt: -1 }, { expiresAt: Number.MAX_SAFE_INTEGER + 1 },
    { capabilities: [capability] }, { payload: '{}' },
    { replacesId: '' }, { replacesId: 1 },
  ])('rejects malformed self-policy approval commands %j', overrides => {
    expect(parseAuthorityCommand({ ...base, kind: 'policy_approve', expiresAt: 1000, ...overrides })).toBeNull();
  });
  it.each([
    { delegator: 'bob' }, { validFrom: -1 }, { validFrom: 1000 }, { validFrom: 1.5 }, { maxGrantDuration: 0 },
    { principalSet: { kind: 'fixed-recipients' } }, { principalSet: { kind: 'delegator-cli-workloads', extra: true } },
    { rules: [{ ...capability, effect: 'Unknown' }] }, { rules: [{ ...capability, effect: ['Permit'] }] },
    { rules: [policy.rules[0], policy.rules[0]] },
    { rules: [{ ...capability, effect: 'Deny', extra: true }] }, { extra: true },
  ])('rejects malformed Policy commands %j', overrides => {
    expect(parseAuthorityCommand({ ...base, kind: 'policy_version_create', expiresAt: 1000, policy: { ...policy, ...overrides } })).toBeNull();
  });
  it.each(['workflows', 'administration', 'secrets', 'repository_hooks', 'members', 'organization_administration',
    'organization_secrets', 'organization_hooks', 'organization_self_hosted_runners'])('never admits mandatory Permit for %s', permission => {
    const organization = ['members', 'organization_administration', 'organization_secrets', 'organization_hooks', 'organization_self_hosted_runners'].includes(permission);
    for (const kind of organization ? ['organization'] : ['repository', 'repositories']) {
      const rule = { resource: `github:${kind}:1`, operation: `github:${permission}:write` };
      for (const effect of ['Permit', 'RequireApproval', 'Deny']) {
        const command = parseAuthorityCommand({ ...base, kind: 'policy_version_create', expiresAt: 1000,
          policy: { ...policy, rules: [{ ...rule, effect }] } });
        expect(command !== null).toBe(effect !== 'Permit');
      }
    }
  });
  it('normalizes replacement absence but does not accept fields on other kinds', () => {
    expect(parseAuthorityCommand({ ...base, kind: 'policy_approve', expiresAt: 1000 })?.replacesId).toBeNull();
    expect(parseAuthorityCommand({ ...base, kind: 'policy_approve', expiresAt: 1000, replacesId: null })?.replacesId).toBeNull();
    expect(parseAuthorityCommand({ ...base, kind: 'policy_revoke', expiresAt: 1000 })).toBeNull();
    expect(parseAuthorityCommand({ ...base, kind: 'administrator_grant' })).toBeNull();
    expect(parseAuthorityCommand({ ...base, kind: 'administrator_grant', targetId: 'b'.repeat(43) })).toBeNull();
  });
});
