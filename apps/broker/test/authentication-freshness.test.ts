import { describe, expect, it } from 'vitest';
import { evaluateAuthenticationFreshness, type AuthenticationFreshnessEvidence, type FreshnessLimits, type FreshnessSelection } from '../src/domain/authentication-freshness.js';
import { advanceDaIssuanceTime, createDaIssuanceState, issueDaDelegation, type DaIssuanceChecks, type DaIssueRequest } from '../src/domain/da-issuance.js';
import type { Evidence } from '../src/domain/policy.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const permissions = [{ resource: 'repository:1', operation: 'write' }];
const context = { request: 'request', delegator: { kind: 'human' as const, id: 'owner' }, delegatee: 'workload', recipient: 'local', useMode: 'direct' as const };
const request: DaIssueRequest = { context, permissions, ttl: 40, redelegates: false, parentId: null, approvalId: 'approval' };
const policy: FreshnessLimits = { attestationMaxAge: 20, uvMaxAge: 50 };
function observations(): AuthenticationFreshnessEvidence {
  return { authentication: { context, actor: 'workload', sessionId: 'session', sessionUntil: 100 },
    attestation: { kind: 'attestation', observedAt: 10, validUntil: 90 }, uv: { kind: 'uv', observedAt: 0, validUntil: 90 } };
}
function initial() {
  return createDaIssuanceState({ human: 'owner', maxTtl: 40, now: 10 }, verified({ human: 'owner',
    policies: [{ binding: context, allowsRedelegation: false, policy: { id: 'policy', delegator: 'owner', permissionSetId: 'set',
      condition: { kind: 'cli' as const }, rule: 'ApprovalRequest' as const, validFrom: 0, validUntil: 100, maxGrantDuration: 40, permissions } }],
    approvals: [{ id: 'approval', context, permissions, validFrom: 0, validUntil: 45, allowsRedelegation: false }] }));
}
function issue(now: number, evidence: Evidence<AuthenticationFreshnessEvidence>, selection: FreshnessSelection | null = null,
  state = initial()) {
  const checks: DaIssuanceChecks = { authentication: evaluateAuthenticationFreshness(now, evidence, policy, selection),
    presenter: verified({ context, presenterKeyRef: 'key', sessionUntil: 100 }),
    verifier: verified({ context, permissions, audience: 'broker' }), authority: verified(permissions), mandatoryApproval: verified([]) };
  return issueDaDelegation(advanceDaIssuanceTime(state, now), request, checks);
}

describe('independent authentication freshness composed with DA issuance', () => {
  it('refreshes only the observed factor, preserving approval and earlier delegations', () => {
    const evidence = observations();
    const first = issue(10, verified(evidence));
    expect(first.status).toBe('issued');
    if (first.status !== 'issued') throw new Error('Expected first issuance');
    expect(first.delegation.expiresAt).toBe(30);
    const before = structuredClone(first.state);
    const attestationRefreshed = { ...evidence, attestation: { ...evidence.attestation, observedAt: 40 } };
    const second = issue(40, verified(attestationRefreshed), null, first.state);
    expect(second.status).toBe('issued');
    if (second.status !== 'issued') throw new Error('Expected second issuance');
    expect(second.delegation.expiresAt).toBe(45);
    expect(second.state.approvals).toEqual(before.approvals);
    expect(second.state.delegations[0]).toEqual(first.delegation);
    expect(first.state).toEqual(before);
    expect(issue(50, verified({ ...attestationRefreshed, attestation: { ...attestationRefreshed.attestation, observedAt: 50 } })))
      .toMatchObject({ status: 'rejected', reason: 'unavailable' });
    const uvRefreshed = { ...evidence, uv: { ...evidence.uv, observedAt: 29 } };
    const third = issue(29, verified(uvRefreshed));
    expect(third).toMatchObject({ status: 'issued', delegation: { expiresAt: 30 } });
    expect(issue(30, verified(uvRefreshed))).toMatchObject({ status: 'rejected', reason: 'unavailable' });
    expect(issue(45, verified({ ...attestationRefreshed, uv: { ...evidence.uv, observedAt: 44 } })))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
  });

  it('allows selection only to tighten Policy, with absence retaining both Policy limits', () => {
    for (const selection of [null, {}, { attestationMaxAge: 200 }, { uvMaxAge: 500 }]) {
      expect(issue(10, verified(observations()), selection)).toMatchObject({ status: 'issued', delegation: { expiresAt: 30 } });
    }
    expect(issue(10, verified(observations()), { attestationMaxAge: 5 }))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 15 } });
    expect(issue(10, verified(observations()), { uvMaxAge: 12 }))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 12 } });
    for (const invalid of [0, -1, 1.5, NaN, Infinity, undefined, null]) {
      for (const field of ['attestationMaxAge', 'uvMaxAge'] as const) {
        const selection: FreshnessSelection = {};
        Object.assign(selection, { [field]: invalid });
        expect(issue(10, verified(observations()), selection)).toMatchObject({ status: 'rejected' });
      }
      if (typeof invalid === 'number') {
        expect(evaluateAuthenticationFreshness(10, verified(observations()), { ...policy, attestationMaxAge: invalid }, null).status).toBe('unavailable');
      }
    }
  });

  it('requires verified applicable evidence and rejects future, expired and unrepresentable time bounds', () => {
    expect(issue(10, { status: 'unavailable', reason: 'UV missing or applicability unconfirmed' })).toMatchObject({ status: 'rejected' });
    const evidence = observations();
    for (const attestation of [
      { ...evidence.attestation, observedAt: 11 }, { ...evidence.attestation, validUntil: 10 },
      { ...evidence.attestation, observedAt: NaN }, { ...evidence.attestation, validUntil: Infinity },
    ]) expect(issue(10, verified({ ...evidence, attestation }))).toMatchObject({ status: 'rejected' });
    expect(evaluateAuthenticationFreshness(Number.MAX_SAFE_INTEGER - 1, verified({ ...evidence,
      attestation: { ...evidence.attestation, observedAt: Number.MAX_SAFE_INTEGER - 1, validUntil: Number.MAX_SAFE_INTEGER } }), policy, null).status).toBe('unavailable');
    expect(issue(10, verified({ ...evidence, authentication: { ...evidence.authentication, sessionUntil: 10 } }))).toMatchObject({ status: 'rejected' });
    expect(issue(10, verified({ ...evidence, uv: { ...evidence.uv, validUntil: 11 } })))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 11 } });
  });
});
