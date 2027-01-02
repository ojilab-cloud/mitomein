import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { authorizeExercise } from '../src/domain/delegated-exercise.js';
import type { AuthenticatedAssertion } from '../src/domain/delegation-assertion.js';

const now = 1_000_000;

/** A complete case: `flags[i]` says whether the Provider requires approval of permission i,
 * and only the first `requested` permissions are asked for; the rest are implied. */
function complete(flags: readonly boolean[], requested: number) {
  const principal = (subject: string) => ({ issuer: 'https://idp.example', subject });
  const permissions = flags.map((_, i) => ({ rprv: 'rprv', resource: `resource-${i}`, operation: 'read' }));
  return {
    now,
    presentation: { createdAt: now, expiresAt: now + 60, presenterKeyThumbprint: 'key', request: {
      recipient: principal('workload'), permissions: permissions.slice(0, requested).map(p => ({ ...p })), assertions: flags.map((_, i) => `jws-${i}`) } },
    assertions: permissions.map((permission, i) => ({ issuer: 'da', audience: 'verifier', presenterKey: 'key',
      issuedAt: now, expiresAt: now + 300, delegation: { id: `delegation-${i}`, delegator: principal('human'), delegatee: principal('workload'),
        permission: { ...permission }, conditions: [{ type: 'known', value: 'yes' }] } })),
    authority: { delegator: principal('human'), permissions: permissions.map((permission, i) => ({ permission: { ...permission }, held: true, approvalRequired: flags[i]! })) },
    approvals: flags.flatMap((required, i) => required ? [{ issuer: 'da', delegationId: `delegation-${i}`,
      delegator: principal('human'), delegatee: principal('workload'), permission: { ...permissions[i]! } }] : []),
  };
}
type Case = ReturnType<typeof complete>;
const decide = (c: Case) => authorizeExercise(c.now, c.presentation, c.assertions as unknown as AuthenticatedAssertion[],
  { status: 'verified', value: c.authority }, c.approvals, ({ type, value }) => type === 'known' ? value === 'yes' : undefined);

const flags = fc.array(fc.boolean(), { minLength: 1, maxLength: 4 });
const cases = fc.tuple(flags, fc.nat()).map(([f, n]) => ({ flags: f, requested: 1 + n % f.length }));

/** Each breaks one requirement at position `i` and leaves the others satisfied. */
const defects: Record<string, (c: Case, i: number) => void> = {
  'missing assertion': (c, i) => { c.assertions.splice(i, 1); c.presentation.request.assertions.splice(i, 1); },
  'assertion that failed verification': (c, i) => { c.assertions[i] = null as never; },
  'failed assertion beside a complete set': c => { c.assertions.push(null as never); c.presentation.request.assertions.push('jws-failed'); },
  'failed assertion dropped by the caller': c => { c.presentation.request.assertions.push('jws-failed'); },
  'assertion for a permission outside the effective set': (c, i) => {
    const extra = structuredClone(c.assertions[i]!);
    extra.delegation.permission.operation = 'write';
    c.assertions.push(extra); c.presentation.request.assertions.push('jws-extra');
  },
  'unmet condition beside an unconditional duplicate': (c, i) => {
    const extra = structuredClone(c.assertions[i]!);
    extra.delegation.conditions[0]!.value = 'no';
    c.assertions.push(extra); c.presentation.request.assertions.push('jws-extra');
  },
  'unknown condition': (c, i) => { c.assertions[i]!.delegation.conditions[0]!.type = 'unknown'; },
  'another presenter key': (c, i) => { c.assertions[i]!.presenterKey = 'other'; },
  'expired assertion': (c, i) => { c.assertions[i]!.expiresAt = now; },
  'expired proof of possession': c => { c.presentation.expiresAt = now; },
  'request outside the effective set': c => { c.presentation.request.permissions[0]!.resource = 'other'; },
  'nothing requested': c => { c.presentation.request.permissions = []; },
  'another recipient': c => { c.presentation.request.recipient.subject = 'other'; },
  'authority of another delegator': c => { c.authority.delegator.subject = 'other'; },
  'permission no longer held': (c, i) => { c.authority.permissions[i]!.held = false; },
  'undelegated implied permission': c => {
    c.authority.permissions.push({ permission: { rprv: 'rprv', resource: 'implied', operation: 'read' }, held: true, approvalRequired: false });
  },
};
/** Identities that must agree across assertions; position 1 or later differs from the first. */
const mixtures: Record<string, (c: Case, i: number) => void> = {
  audience: (c, i) => { c.assertions[i]!.audience = 'other'; },
  'delegator subject': (c, i) => { c.assertions[i]!.delegation.delegator.subject = 'other'; },
  'delegator issuer': (c, i) => { c.assertions[i]!.delegation.delegator.issuer = 'other'; },
  delegatee: (c, i) => { c.assertions[i]!.delegation.delegatee.subject = 'other'; },
};
const approvalDefects: Record<string, (c: Case) => void> = {
  // The marker is deliberately acceptable as a condition, so only the approval is missing.
  'only a signed marker': c => { c.approvals = []; c.assertions.forEach(a => a.delegation.conditions.push({ type: 'known', value: 'yes' })); },
  'another Delegation': c => { c.approvals[0]!.delegationId = 'delegation-other'; },
  'another DA': c => { c.approvals[0]!.issuer = 'other'; },
  'another delegator': c => { c.approvals[0]!.delegator.subject = 'other'; },
  'another delegatee': c => { c.approvals[0]!.delegatee.subject = 'other'; },
  'another permission': c => { c.approvals[0]!.permission.operation = 'write'; },
};

describe('exercise of several delegations in one request', () => {
  it('relies on exactly one delegation for each effective permission, in any order of proofs', async () => {
    await fc.assert(fc.property(cases, fc.boolean(), ({ flags: f, requested }, reversed) => {
      const c = complete(f, requested);
      if (reversed) c.assertions.reverse();
      expect(decide(c)).toEqual({ delegator: c.authority.delegator, delegatee: c.presentation.request.recipient,
        grounds: c.authority.permissions.map(({ permission }, i) => ({ permission, issuer: 'da', delegationId: `delegation-${i}` })) });
    }));
  });

  it.each(Object.entries(defects))('refuses everything for: %s', async (_, damage) => {
    await fc.assert(fc.property(cases, fc.nat(), ({ flags: f, requested }, n) => {
      const c = complete(f, requested);
      damage(c, n % f.length);
      expect(decide(c)).toBeNull();
    }));
  });

  it.each(Object.entries(mixtures))('never combines proofs that differ in %s', async (_, damage) => {
    await fc.assert(fc.property(cases.filter(c => c.flags.length > 1), fc.nat(), ({ flags: f, requested }, n) => {
      // Approval is not required, so that it cannot be what refuses the mixture.
      const c = complete(f.map(() => false), requested);
      damage(c, 1 + n % (f.length - 1));
      expect(decide(c)).toBeNull();
    }));
  });

  it.each(Object.entries(approvalDefects))('does not take as a required approval: %s', async (_, damage) => {
    await fc.assert(fc.property(cases.filter(c => c.flags.includes(true)), ({ flags: f, requested }) => {
      const c = complete(f, requested);
      damage(c);
      expect(decide(c)).toBeNull();
    }));
  });

  it('refuses when the Provider rules could not be confirmed or nothing was presented', () => {
    const c = complete([false], 1);
    const assertions = c.assertions as unknown as AuthenticatedAssertion[];
    expect(authorizeExercise(now, c.presentation, assertions, { status: 'unavailable', reason: 'timeout' }, [], () => true)).toBeNull();
    c.assertions = []; c.presentation.request.assertions = []; c.authority.permissions = [];
    expect(decide(c)).toBeNull();
  });
});
