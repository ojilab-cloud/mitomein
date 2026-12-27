import { describe, expect, it } from 'vitest';
import { parseChange, validAuthorityCapability } from '../src/domain/authority.js';
const permission = { provider: 'github', resource: 'github:repository:42', operation: 'github:contents:read' };
const policy = { kind: 'policy_create', name: 'Read', description: '', condition: { kind: 'cli' }, permissionSetId: 's', rule: 'Permit', expiresAt: null };
describe('immutable delegation admission', () => {
  it('trims names and defaults grant duration without adding client IDs', () => {
    expect(parseChange({ ...policy, name: ' Read ' })).toEqual({ ...policy, name: 'Read', maxGrantDuration: 600 });
    expect(parseChange({ ...policy, id: 'client' })).toBeNull();
  });
  it('requires nonempty distinct bounded permissions with supported provider/resource pairs', () => {
    const change = { kind: 'set_create', name: 'Read', description: '', permissions: [permission] };
    expect(parseChange(change)).toEqual(change);
    for (const permissions of [[], [permission, permission], Array(257).fill(permission), [{ ...permission, provider: 'other' }], [{ ...permission, resource: 'github:organization:42' }]]) {
      expect(parseChange({ ...change, permissions })).toBeNull();
    }
    expect(validAuthorityCapability(permission)).toBe(false);
  });
  it('rejects old rules, mutable operations, malformed conditions and invalid durations', () => {
    for (const change of [{ ...policy, rule: 'Deny' }, { ...policy, condition: { kind: 'cli-session', label: 'self' } },
      { ...policy, maxGrantDuration: 0 }, { ...policy, maxGrantDuration: 3601 }, { ...policy, expiresAt: 1.1 },
      { ...policy, name: '  ' }, { ...policy, description: 'unsafe\ntext' }, { ...policy, version: 1 }, { kind: 'set_update', id: 's' }]) {
      expect(parseChange(change)).toBeNull();
    }
  });
  it('accepts exact session IDs and nullable policy expiry', () => {
    expect(parseChange({ ...policy, condition: { kind: 'cli-session', sessionId: 'workload' }, maxGrantDuration: 3600 })).not.toBeNull();
  });
});
