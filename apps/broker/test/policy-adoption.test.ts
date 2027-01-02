import * as fc from 'fast-check';
import { expect, it } from 'vitest';
import { prepareDelegation, type AdoptedPolicy, type Application } from '../src/domain/delegation-candidate.js';
import { adoptPolicies } from '../src/domain/policy-adoption.js';

const now = 100;
const applicant = { principal: 'workload', delegator: 'owner', binding: { method: 'synthetic', id: 'binding', keyThumbprint: 'key', validUntil: 1000 } };
const registration = { ...applicant, active: true };
const conditionHolds = (c: string) => c === 'unknown' ? null : c === 'binding';
const identify = () => ({ delegator: { issuer: 'mitomein', subject: 'owner' }, delegatee: { issuer: 'synthetic', subject: 'workload' } });

// Small ranges, so that near misses in a single field are common.
const mostly = <T>(value: T, ...others: T[]) => fc.oneof({ weight: 4, arbitrary: fc.constant(value) }, fc.constantFrom(...others));
const permission = fc.record({ rprv: mostly('provider', 'x'), resource: fc.constantFrom('a', 'b'), operation: mostly('read', 'write') }, { noNullPrototype: true });
const conditions = mostly<Application['requests'][number]['conditions']>([], [{ type: 'path', value: 'a' }], [{ type: 'path', value: 'b' }]);
const policies = fc.uniqueArray(fc.record<AdoptedPolicy<string>>({
  id: fc.constantFrom('p1', 'p2', 'p3', 'p4', 'p5'), delegator: mostly('owner', 'x'), condition: mostly('binding', 'x'),
  rule: fc.constantFrom('Permit', 'ApprovalRequest'), validFrom: mostly(0, now, now + 1), validUntil: mostly<number | null>(null, now, now + 1),
  audiences: mostly(['verifier'], ['x'], ['x', 'verifier']), permissions: fc.array(permission, { minLength: 1, maxLength: 3 }), conditions, active: mostly(true, false),
}, { noNullPrototype: true }), { selector: p => p.id, maxLength: 5 });
const application = fc.array(fc.record({ permission, conditions }, { noNullPrototype: true }), { minLength: 1, maxLength: 3 })
  .map((requests): Application => ({ id: 'application', applicant, audience: 'verifier', expiresAt: 200, requests }));
const classification = fc.func(mostly<boolean | undefined>(false, true, undefined));

it('adopts for each Permission exactly what the issuing side accepts, preferring a Permit', async () => {
  await fc.assert(fc.property(application, policies, classification, (app, list, approvalRequired) => {
    const adopt = (ps: typeof list) => adoptPolicies({ now, application: app, registration, policies: ps, conditionHolds, approvalRequired });
    const adopted = adopt(list);
    expect(adopted).toHaveLength(app.requests.length);
    app.requests.forEach(({ permission, conditions }, i) => {
      const accepted = list.filter(policy => !(policy.rule === 'Permit' && approvalRequired(permission) !== false)
        && prepareDelegation({ now, issuer: 'da', delegationId: 'd', subject: applicant, registration, application: app, permission, policy, conditionHolds, identify,
          approval: policy.rule === 'Permit' ? null : { id: 'approval', approver: 'owner', application: app, audience: 'verifier',
            reviewed: [{ permission, conditions, policyId: policy.id }], validUntil: null, active: true } }));
      const chosen = adopted[i]!;
      if (accepted.length === 0) expect(chosen).toBeNull();
      else {
        expect(accepted).toContain(chosen);
        expect(chosen.rule).toBe(accepted.some(p => p.rule === 'Permit') ? 'Permit' : 'ApprovalRequest');
      }
    });
    expect(adopt([...list].reverse())).toEqual(adopted);
  }), { numRuns: 1000 });
});

it('makes no choice while any condition is not understood', () => {
  const policy: AdoptedPolicy<string> = { id: 'p1', delegator: 'owner', condition: 'binding', rule: 'Permit', validFrom: 0, validUntil: null,
    audiences: ['verifier'], permissions: [{ rprv: 'provider', resource: 'a', operation: 'read' }], conditions: [], active: true };
  const app: Application = { id: 'application', applicant, audience: 'verifier', expiresAt: 200, requests: [{ permission: policy.permissions[0]!, conditions: [] }] };
  const adopt = (ps: AdoptedPolicy<string>[]) => adoptPolicies({ now, application: app, registration, policies: ps, conditionHolds, approvalRequired: () => false });
  expect(adopt([policy])).toEqual([policy]);
  expect(() => adopt([policy, { ...policy, id: 'p2', condition: 'unknown' }])).toThrow('Unsupported');
});
