import { expect, it } from 'vitest';
import { isCapability, parsePolicyCondition } from '../src/domain/policy-content.js';
import { evaluatePolicy, type DelegationPolicy, type Evidence } from '../src/domain/policy.js';
import { cliRegistration } from './support/registration.js';
import { resolveRepositoryRules } from '../src/github/repository-policy.js';
import { prepareInstallationTokenRequest, type ResolvedScope } from '../src/github/scope.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const scope: ResolvedScope = { installationId: 1, organizationId: 7, repositoryIds: [42, 43], permissions: { metadata: 'read', contents: 'read' } };
const group = { resource: 'github:repositories:7', operation: 'github:contents:read' };
const policy: DelegationPolicy = { id: 'policy', delegator: 'owner', permissionSetId: 'set', condition: { kind: 'cli' }, rule: 'Permit', validFrom: 0, validUntil: null, maxGrantDuration: 600, permissions: [group] };

it('expands only matching organization repository groups within the verified installation', () => {
  const organization = { resource: 'github:organization:7', operation: 'github:members:read' };
  const foreignGroup = { ...group, resource: 'github:repositories:8' };
  const unsupported = { ...group, operation: 'github:members:read' };
  const explicit = { ...group, resource: 'github:repository:99' };
  const snapshot = { policies: verified([{ ...policy, permissions: [group, organization, foreignGroup, unsupported, explicit] }]) };
  const before = structuredClone(snapshot);
  expect(resolveRepositoryRules(snapshot, scope)).toEqual({ policies: verified([{ ...policy, permissions: [
    { ...group, resource: 'github:repository:42' }, { ...group, resource: 'github:repository:43' }, organization, foreignGroup, unsupported, explicit,
  ] }]) });
  expect(snapshot).toEqual(before);
  const unavailable = { status: 'unavailable', reason: 'offline' } as const;
  expect(resolveRepositoryRules({ policies: unavailable }, scope)).toEqual({ policies: unavailable });
});

it('requires all provider-expanded permissions and preserves provider mandatory approval', () => {
  for (const mandatory of [false, true]) {
    const resolved = { ...scope, permissions: { metadata: 'read' as const, contents: 'read' as const, ...(mandatory ? { workflows: 'write' as const } : {}) } };
    const prepared = prepareInstallationTokenRequest(verified(resolved));
    expect(prepared.status).toBe('prepared');
    if (prepared.status !== 'prepared') throw new Error('Expected prepared scope');
    const policies = resolveRepositoryRules({ policies: verified([{ ...policy, permissions: Object.entries(resolved.permissions).map(([name, level]) => ({ resource: group.resource, operation: `github:${name}:${level}` })) }]) }, resolved);
    const registration = cliRegistration('workload', 'owner', 100);
    const input = { now: 10, request: verified({ id: 'request', delegator: 'owner', workload: 'workload', binding: registration.binding, recipient: 'workload', expiresAt: 30, grantExpiresAt: 60, effectiveCapabilities: verified(prepared.capabilities) }), registration: verified(registration), ...policies, mandatoryApproval: prepared.mandatoryApproval };
    expect(evaluatePolicy(input)).toMatchObject({ status: 'evaluated', decision: mandatory ? 'RequireApproval' : 'Permit' });
    // Group expansion must not authorize an unverified repository.
    if (input.request.status !== 'verified') throw new Error('Expected verified request');
    expect(evaluatePolicy({ ...input, request: verified({ ...input.request.value, effectiveCapabilities: verified([...prepared.capabilities, { ...group, resource: 'github:repository:99' }]) }) })).toMatchObject({ decision: 'Deny' });
  }
});

it('admits only exact condition and capability grammar, without legacy policy fields', () => {
  expect(parsePolicyCondition({ kind: 'cli' })).toEqual({ kind: 'cli' });
  expect(parsePolicyCondition({ kind: 'cli-session', sessionId: 'session-id' })).toEqual({ kind: 'cli-session', sessionId: 'session-id' });
  for (const malformed of [null, [], { kind: 'cli', sessionId: 'ignored' }, { kind: 'cli-session', sessionId: '' }, { kind: 'cli-session', sessionId: 'a\u0000b' }, { kind: 'cli-session', sessionId: 'a'.repeat(513) }, { kind: 'cli-session', sessionId: '\ud800' }, { kind: 'cli-session', label: 'same-label' }, { kind: 'delegator-cli-workloads' }]) expect(parsePolicyCondition(malformed)).toBeNull();
  expect(isCapability(group)).toBe(true);
  expect(isCapability({ ...group, effect: 'Permit' })).toBe(false);
  expect(isCapability({ resource: '', operation: 'read' })).toBe(false);
});
