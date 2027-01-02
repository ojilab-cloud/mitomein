import { expect, it } from 'vitest';
import { evaluateDelegatedCapabilities, evaluatePolicy, type Capability, type DelegationPolicy, type EvaluationInput } from '../src/domain/policy.js';

import { cliRegistration } from './support/registration.js';

const atoms: Capability[] = [{ resource: 'r1', operation: 'read' }, { resource: 'r1', operation: 'write' }, { resource: 'r2', operation: 'read' }];
const verified = <T>(value: T) => ({ status: 'verified' as const, value });
function snapshot(policies: DelegationPolicy[], sessionId: string, mandatory: Capability[] = []): EvaluationInput {
  const registration = cliRegistration(sessionId, 'owner', 100);
  return { now: 10, request: verified({ id: 'request', delegator: 'owner', workload: sessionId, binding: registration.binding, recipient: sessionId, expiresAt: 20, grantExpiresAt: 50, effectiveCapabilities: verified(atoms) }), registration: verified(registration), policies: verified(policies), mandatoryApproval: verified(mandatory) };
}

it('keeps the pure union provider-independent, exact, and free of redundant dependencies', () => {
  expect(evaluateDelegatedCapabilities([], [])).toEqual({ decision: 'NotDelegated', policies: [] });
  for (let configuration = 0; configuration < 512; configuration++) {
    const policies = [0, 1, 2].map(index => ({ id: `p${index}`, delegator: 'owner', permissionSetId: 'set', condition: { kind: 'cli' as const }, rule: 'Permit' as const, validFrom: 0, validUntil: null, maxGrantDuration: 40, permissions: atoms.filter((_, atom) => (configuration >> (index * 3)) & (1 << atom)) }));
    const covered = atoms.every(atom => policies.some(p => p.permissions.includes(atom)));
    const result = evaluateDelegatedCapabilities(atoms, policies);
    expect(result.decision).toBe(covered ? 'Permit' : 'NotDelegated');
    expect(evaluateDelegatedCapabilities([...atoms].reverse(), [...policies].reverse())).toEqual(result);
    if (!covered) continue;
    expect(result.policies.flatMap(p => p.capabilities)).toHaveLength(3);
    for (const reference of result.policies) {
      const remaining = policies.filter(p => result.policies.some(r => r.policyId === p.id) && p.id !== reference.policyId);
      expect(atoms.every(atom => remaining.some(p => p.permissions.includes(atom)))).toBe(false);
    }
  }
});

it('exhaustively agrees with an independent per-atom union and exact session-binding oracle', () => {
  // Each atom independently has no policy, approval, Permit, or both. The second
  // dimension varies owner/session/time scope without reusing evaluator helpers.
  for (let configuration = 0; configuration < 64; configuration++) {
    for (const sessionId of ['session-a', 'session-b']) {
      for (const binding of ['cli', 'session-a', 'session-b', 'foreign-owner', 'short-ttl', 'expired']) {
        const policies: DelegationPolicy[] = [];
        const choices = atoms.map((_, index) => (configuration >> (index * 2)) & 3);
        for (const [index, atom] of atoms.entries()) {
          for (const rule of ['Permit', 'ApprovalRequest'] as const) {
            if (!(choices[index]! & (rule === 'Permit' ? 2 : 1))) continue;
            policies.push({ id: `${index}-${rule}`, delegator: binding === 'foreign-owner' ? 'other' : 'owner', permissionSetId: 'set', condition: binding === 'session-a' || binding === 'session-b' ? { kind: 'cli-session', sessionId: binding } : { kind: 'cli' }, rule, validFrom: 0, validUntil: binding === 'expired' ? 10 : null, maxGrantDuration: binding === 'short-ttl' ? 39 : 40, permissions: [atom] });
          }
        }
        const eligible = binding === 'cli' || binding === sessionId;
        const expected = !eligible || choices.some(choice => choice === 0) ? 'Deny' : choices.some(choice => choice === 1) ? 'RequireApproval' : 'Permit';
        const value = snapshot(policies, sessionId);
        const result = evaluatePolicy(value);
        expect(result, JSON.stringify({ configuration, sessionId, binding })).toMatchObject({ status: 'evaluated', decision: expected });
        expect(evaluatePolicy({ ...value, policies: verified([...policies].reverse()) })).toEqual(result);
        if (result.status === 'evaluated' && result.decision !== 'Deny') {
          expect(result.policies.flatMap(p => p.capabilities)).toHaveLength(atoms.length);
          for (const reference of result.policies) {
            const source = policies.find(p => p.id === reference.policyId)!;
            expect(reference.capabilities).toEqual(source.permissions);
            if (source.rule === 'ApprovalRequest') expect(choices[Number(source.id[0])]).toBe(1);
          }
          expect(evaluatePolicy(snapshot(policies, sessionId, [atoms[0]!]))).toMatchObject({ decision: 'RequireApproval' });
        }
      }
    }
  }
});
