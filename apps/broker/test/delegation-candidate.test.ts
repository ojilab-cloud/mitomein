import * as fc from 'fast-check';
import { expect, it } from 'vitest';
import type { AuthenticatedSubject, CurrentRegistration } from '../src/domain/authenticated-subject.js';
import { prepareDelegation, type AdoptedPolicy, type Application, type RequestApproval } from '../src/domain/delegation-candidate.js';

type Mutable<T> = T extends object ? { -readonly [K in keyof T]: Mutable<T[K]> } : T;
type Facts = Mutable<{ subject: AuthenticatedSubject; registration: CurrentRegistration; application: Application;
  policy: AdoptedPolicy<string>; approval: RequestApproval | null }>;

const now = 1_800_000_000;
const permission = { rprv: 'provider', resource: 'repo/1', operation: 'write' };
const other = { rprv: 'provider', resource: 'repo/2', operation: 'read' };
const identify = ({ delegator, principal, binding }: AuthenticatedSubject) =>
  ({ delegator: { issuer: 'mitomein', subject: delegator }, delegatee: { issuer: binding.method, subject: principal } });
const prepare = (facts: Facts, names: Parameters<typeof prepareDelegation>[0]['identify'] = identify) => prepareDelegation({ ...facts, now, issuer: 'da', delegationId: 'delegation', permission, identify: names,
  // An unknown condition is neither true nor false.
  conditionHolds: (c, r) => c === 'unknown' ? null : c === r.binding.id });

// Everything established, for a Permit and for an approval of this very application.
const deadline = fc.integer({ min: 1, max: 700 }).map(seconds => now + seconds);
const conditionList = fc.array(fc.record({ type: fc.constantFrom('path', 'branch'), value: fc.string() }, { noNullPrototype: true }), { maxLength: 2 });
const facts = (approved: boolean): fc.Arbitrary<Facts> => fc.record({
  subjectUntil: deadline, registrationUntil: deadline, policyUntil: fc.option(deadline), approvalUntil: fc.option(deadline), conditions: conditionList,
}).map(({ subjectUntil, registrationUntil, policyUntil, approvalUntil, conditions }) => {
  const applicant = (validUntil: number) => ({ principal: 'workload', delegator: 'owner', binding: { method: 'synthetic', id: 'binding', keyThumbprint: 'key', validUntil } });
  const value: Facts = {
    subject: applicant(subjectUntil), registration: { ...applicant(registrationUntil), active: true },
    // The deadline seen at acceptance is history and must not matter.
    application: { id: 'application', applicant: applicant(0), audience: 'verifier', expiresAt: now + 1, requests: [{ permission: other, conditions: [] }, { permission, conditions }] },
    policy: { id: 'policy', delegator: 'owner', rule: approved ? 'ApprovalRequest' : 'Permit', audiences: ['another', 'verifier'], permissions: [permission, other],
      condition: 'binding', conditions, validFrom: now, validUntil: policyUntil, active: true },
    approval: approved ? { id: 'approval', approver: 'owner', application: { id: 'application', applicant: applicant(0) }, audience: 'verifier',
      reviewed: [{ permission: other, conditions: [], policyId: 'other-policy' }, { permission, conditions, policyId: 'policy' }], validUntil: approvalUntil, active: true } : null,
  };
  // Shared references would let one change reach several facts.
  return JSON.parse(JSON.stringify(value)) as Facts;
});

it.each([false, true])('states exactly the established facts and outlives no adopted deadline (approved: %s)', async approved => {
  await fc.assert(fc.property(facts(approved), f => {
    const deadlines = [now + 300, f.subject.binding.validUntil, f.registration.binding.validUntil, f.policy.validUntil, f.approval?.validUntil];
    expect(prepare(f)).toEqual({
      assertion: { issuer: 'da', audience: 'verifier', presenterKey: 'key', issuedAt: now, expiresAt: Math.min(...deadlines.filter(t => typeof t === 'number')),
        delegation: { id: 'delegation', delegator: { issuer: 'mitomein', subject: 'owner' }, delegatee: { issuer: 'synthetic', subject: 'workload' },
          permission, conditions: f.application.requests[1]!.conditions } },
      basis: { application: { id: 'application', applicant: f.application.applicant }, policyId: 'policy', approvalId: approved ? 'approval' : null },
    });
    expect(prepare(f, () => null)).toBeNull();
  }));
});

type Change = (f: Facts) => void;
const applicantChanges = (who: string, applicant: (f: Facts) => Facts['subject']): [string, Change][] => [
  [`another delegatee in ${who}`, f => { applicant(f).principal = 'x'; }],
  [`another delegator in ${who}`, f => { applicant(f).delegator = 'x'; }],
  [`another binding in ${who}`, f => { applicant(f).binding.id = 'x'; }],
  [`the same binding ID of another method in ${who}`, f => { applicant(f).binding.method = 'x'; }],
  [`another key in ${who}`, f => { applicant(f).binding.keyThumbprint = 'x'; }],
];
const condition = (value: string) => ({ type: 'path', value });
const common: [string, Change][] = [
  ...applicantChanges('the authentication', f => f.subject),
  ...applicantChanges('the current registration', f => f.registration),
  ['an authentication just ended', f => { f.subject.binding.validUntil = now; }],
  ['a registration just ended', f => { f.registration.binding.validUntil = now; }],
  ['a revoked registration', f => { f.registration.active = false; }],
  ['an application just closed', f => { f.application.expiresAt = now; }],
  ['an unusable application deadline', f => { f.application.expiresAt = NaN; }],
  ['a Permission that was not applied for', f => { f.application.requests.pop(); }],
  ['an ambiguous application', f => { f.application.requests.push(f.application.requests[1]!); }],
  ['an audience the Policy does not name', f => { f.policy.audiences.pop(); }],
  ['a Permission the Policy does not contain', f => { f.policy.permissions.shift(); }],
  ['a Policy of another delegator', f => { f.policy.delegator = 'x'; }],
  ['a revoked Policy', f => { f.policy.active = false; }],
  ['a Policy not yet valid', f => { f.policy.validFrom = now + 1; }],
  ['a Policy just expired', f => { f.policy.validUntil = now; }],
  ['a Policy for another binding', f => { f.policy.condition = 'x'; }],
  ['a Policy condition that is not understood', f => { f.policy.condition = 'unknown'; }],
  ['a condition missing from the application', f => { f.policy.conditions.push(condition('x')); }],
  ['a condition that differs from the Policy', f => { f.policy.conditions = [condition('a')]; f.application.requests[1]!.conditions = [condition('b')];
    if (f.approval) f.approval.reviewed[1]!.conditions = [condition('b')]; }],
];
const permit: [string, Change][] = [
  ['a Permit with an approval', f => { f.approval = { id: 'approval', approver: 'owner', application: f.application, audience: 'verifier', reviewed: [], validUntil: null, active: true }; }],
];
const approval: [string, Change][] = [
  ['no approval', f => { f.approval = null; }],
  ...applicantChanges('the approved application', f => f.approval!.application.applicant),
  ['an approval of another application', f => { f.approval!.application.id = 'x'; }],
  ['an approval for another audience', f => { f.approval!.audience = 'x'; }],
  ['an approval covering only the other Permission', f => { f.approval!.reviewed.pop(); }],
  ['an approval reviewed under another Policy', f => { f.approval!.reviewed[1]!.policyId = 'x'; }],
  ['an approval reviewed with other conditions', f => { f.approval!.reviewed[1]!.conditions.push(condition('x')); }],
  ['an approval by someone else', f => { f.approval!.approver = 'x'; }],
  ['a revoked approval', f => { f.approval!.active = false; }],
  ['an approval just expired', f => { f.approval!.validUntil = now; }],
];

it.each([
  ...[...common, ...permit].map(([name, change]) => ({ rule: 'Permit', name, change })),
  ...[...common, ...approval].map(([name, change]) => ({ rule: 'ApprovalRequest', name, change })),
])('$rule: prepares nothing for $name', async ({ rule, change }) => {
  await fc.assert(fc.property(facts(rule === 'ApprovalRequest'), f => {
    expect(prepare(f)).not.toBeNull();
    change(f);
    expect(prepare(f)).toBeNull();
  }), { numRuns: 20 });
});
