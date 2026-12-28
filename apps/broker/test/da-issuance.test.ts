import { describe, expect, it } from 'vitest';
import { advanceDaIssuanceTime, createDaIssuanceState, issueDaDelegation, withdrawDaEvidence,
  type DaApproval, type DaBinding, type DaContext, type DaIssueRequest, type DaIssuanceChecks, type DaIssuanceResult,
  type DaIssuanceState, type DaPolicy } from '../src/domain/da-issuance.js';
import type { Capability, Evidence } from '../src/domain/policy.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const read: Capability = { resource: 'repository:1', operation: 'read' };
const write: Capability = { resource: 'repository:1', operation: 'write' };
const other: Capability = { resource: 'repository:2', operation: 'write' };
const root: DaContext = { request: 'request-root', delegator: { kind: 'human', id: 'owner' }, delegatee: 'w1', recipient: 'local', useMode: 'direct' };
const child: DaContext = { request: 'request-child', delegator: { kind: 'workload', id: 'w1' }, delegatee: 'w2', recipient: 'proxy', useMode: 'proxy' };
const grandchild: DaContext = { request: 'request-grandchild', delegator: { kind: 'workload', id: 'w2' }, delegatee: 'w3', recipient: 'local', useMode: 'direct' };
const independent: DaContext = { ...root, request: 'independent', recipient: 'independent-local' };
function policy(id: string, binding: DaBinding, permissions: readonly Capability[], rule: 'Permit' | 'ApprovalRequest' = 'Permit'): DaPolicy {
  return { binding, allowsRedelegation: true, policy: { id, delegator: 'owner', permissionSetId: `set-${id}`,
    condition: { kind: 'cli' }, rule, validFrom: 0, validUntil: 100, maxGrantDuration: 30, permissions } };
}
function approval(id: string, context: DaContext): DaApproval {
  return { id, context, permissions: [read, write], validFrom: 0, validUntil: 80, allowsRedelegation: true };
}
function initial(policies?: readonly DaPolicy[], approvals?: readonly DaApproval[]): DaIssuanceState {
  return createDaIssuanceState({ human: 'owner', maxTtl: 40, now: 1 }, verified({ human: 'owner', policies: policies ?? [
    policy('root-read', root, [read], 'ApprovalRequest'), policy('root-write', root, [write]),
    policy('child', child, [read, write], 'ApprovalRequest'), policy('grandchild', grandchild, [read]),
    policy('independent', independent, [read, write]),
  ], approvals: approvals ?? [approval('approval-root', root), approval('approval-child', child)] }));
}
function request(context = root, parentId: string | null = null): DaIssueRequest {
  return { context, parentId, permissions: [read, write], ttl: 20, redelegates: true,
    approvalId: context === root ? 'approval-root' : context === child ? 'approval-child' : null };
}
function checks(req: DaIssueRequest): DaIssuanceChecks {
  return { authentication: verified({ context: req.context,
    actor: req.parentId === null ? req.context.delegatee : req.context.delegator.id, sessionId: 'session', sessionUntil: 90 }),
  verifier: verified({ context: req.context, permissions: req.permissions, audience: 'local-broker' }),
  presenter: verified({ context: req.context, presenterKeyRef: `key-${req.context.delegatee}`, sessionUntil: 90 }),
  authority: verified([read, write]), mandatoryApproval: verified([]) };
}
function issue(state: DaIssuanceState, req = request(), input = checks(req)): Extract<DaIssuanceResult, { status: 'issued' }> {
  const result = issueDaDelegation(state, req, input);
  expect(result.status).toBe('issued');
  if (result.status !== 'issued') throw new Error(`Expected issuance, received ${result.reason}`);
  return result;
}
function withdraw(state: DaIssuanceState, kind: 'policy' | 'approval', id: string): DaIssuanceState {
  return withdrawDaEvidence(state, verified({ human: 'owner', reference: { kind, id } }));
}
function chain() {
  const first = issue(initial());
  const second = issue(advanceDaIssuanceTime(first.state, 2), { ...request(child, first.delegation.id), ttl: 12 });
  const thirdRequest = { ...request(grandchild, second.delegation.id), permissions: [read], ttl: 30, redelegates: false };
  const third = issue(advanceDaIssuanceTime(second.state, 3), thirdRequest);
  return { first, second, third, thirdRequest };
}

describe('offline DA pre-signing issuance', () => {
  it('fixes verifier and delegatee key from trusted checks, not extra request properties', () => {
    const req = request();
    const input = checks(req);
    const result = issue(initial(), Object.assign(req, { audience: 'requester-verifier', presenterKeyRef: 'requester-key' }), input);
    expect(result.delegation).toMatchObject({ audience: 'local-broker', presenterKeyRef: 'key-w1' });
    if (input.verifier.status !== 'verified' || input.presenter.status !== 'verified') throw new Error('Expected verified fixture');
    Object.assign(input.verifier.value, { audience: 'changed-after-issuance' });
    Object.assign(input.presenter.value, { presenterKeyRef: 'changed-after-issuance' });
    Object.assign(result.delegation, { audience: 'changed-returned-copy', presenterKeyRef: 'changed-returned-copy' });
    expect(result.state.delegations[0]).toMatchObject({ audience: 'local-broker', presenterKeyRef: 'key-w1' });
  });

  it.each(['verifier', 'presenter'] as const)('rejects unavailable %s even with an authenticated parent request', field => {
    const parent = issue(initial());
    const req = request(child, parent.delegation.id);
    const result = issueDaDelegation(parent.state, req, { ...checks(req), [field]: { status: 'unavailable', reason: 'Not verified' } });
    expect(result).toMatchObject({ status: 'rejected', reason: 'unavailable', state: parent.state });
  });

  it.each(['verifier', 'presenter'] as const)('binds %s evidence to the same request and delegatee', field => {
    const parent = issue(initial());
    const req = request(child, parent.delegation.id);
    for (const context of [{ ...child, request: 'another-request' }, { ...child, delegatee: 'w1' }, { ...child, recipient: 'another-recipient' }]) {
      const input = checks(req);
      const evidence = input[field];
      if (evidence.status !== 'verified') throw new Error('Expected verified fixture');
      const result = issueDaDelegation(parent.state, req, { ...input, [field]: verified({ ...evidence.value, context }) });
      expect(result).toMatchObject({ status: 'rejected', reason: 'authentication' });
    }
  });

  it('rejects target evidence for different permissions, without relying on scope or policy rejection', () => {
    const req = request();
    for (const permissions of [[read], [read, write, other]]) {
      expect(issueDaDelegation(initial(), req, { ...checks(req), verifier: verified({ context: req.context, permissions, audience: 'local-broker' }) }))
        .toMatchObject({ status: 'rejected', reason: 'authentication' });
    }
  });

  it.each(['audience', 'presenterKeyRef'] as const)('rejects empty and non-primitive trusted %s', field => {
    const req = request();
    for (const value of ['', {}, [], 42, true, null, new String('local-broker'), new Number(42)]) {
      const input = checks(req);
      const evidence = field === 'audience' ? input.verifier : input.presenter;
      if (evidence.status !== 'verified') throw new Error('Expected verified fixture');
      Object.assign(evidence.value, { [field]: value });
      expect(issueDaDelegation(initial(), req, input)).toMatchObject({ status: 'rejected', reason: 'authentication' });
    }
  });

  it('uses the child key session deadline independently of the parent requester session', () => {
    const parent = issue(initial());
    const req = request(child, parent.delegation.id);
    const input = { ...checks(req), presenter: verified({ context: child, presenterKeyRef: 'child-key', sessionUntil: 5 }) };
    expect(issue(parent.state, req, input).delegation).toMatchObject({ presenterKeyRef: 'child-key', expiresAt: 5 });
    for (const sessionUntil of [1, NaN, Infinity, 2.5]) {
      expect(issueDaDelegation(parent.state, req, { ...input, presenter: verified({ context: child, presenterKeyRef: 'child-key', sessionUntil }) })).toMatchObject({ status: 'rejected', reason: 'authentication' });
    }
  });
  it('issues two independent IDs from one immutable approval without extending the first record', () => {
    const start = initial();
    const before = structuredClone(start);
    const first = issue(start);
    const second = issue(advanceDaIssuanceTime(first.state, 2));
    expect(first.delegation).toMatchObject({ id: 'delegation-0', approvalId: 'approval-root', issuedAt: 1, expiresAt: 21 });
    expect(second.delegation).toMatchObject({ id: 'delegation-1', approvalId: 'approval-root', issuedAt: 2, expiresAt: 22 });
    expect(second.state.delegations[0]).toEqual(first.delegation);
    expect(second.state.approvals).toEqual(before.approvals);
    expect(start).toEqual(before);
    expect(first.delegation.policies).toEqual([
      { policyId: 'root-read', capabilities: [read] }, { policyId: 'root-write', capabilities: [write] },
    ]);
  });

  it('attenuates permissions, expiry and redelegation through actual parent records', () => {
    const { first, second, third } = chain();
    expect(first.delegation.expiresAt).toBe(21);
    expect(second.delegation).toMatchObject({ parentId: first.delegation.id, expiresAt: 14, permissions: [read, write] });
    expect(third.delegation).toMatchObject({ parentId: second.delegation.id, issuedAt: 3, expiresAt: 14, permissions: [read], redelegates: false });
    expect(third.state.delegations.slice(0, 2)).toEqual([first.delegation, second.delegation]);
  });

  it.each([
    ['approval', 'approval-root'], ['approval', 'approval-child'], ['policy', 'root-read'], ['policy', 'root-write'], ['policy', 'child'],
  ] as const)('refuses all later descendants after ancestor %s %s withdrawal, preserving independent delegation and facts', (kind, id) => {
    const { third, thirdRequest } = chain();
    const before = structuredClone(third.state);
    const revoked = withdraw(advanceDaIssuanceTime(third.state, 4), kind, id);
    const again = issueDaDelegation(revoked, thirdRequest, checks(thirdRequest));
    expect(again).toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
    expect(again.state.delegations).toEqual(before.delegations);
    expect(again.state.approvals).toEqual(before.approvals);
    expect(again.state.policies).toEqual(before.policies);
    const unrelated = issue(revoked, request(independent));
    expect(unrelated.delegation).toMatchObject({ context: independent, approvalId: null, expiresAt: 24 });
    expect(unrelated.state.delegations.slice(0, 3)).toEqual(before.delegations);
    expect(unrelated.state.withdrawals).toEqual([{ kind, id }]);
  });

  it('checks the entire actual chain at different depths, not just the nearest parent', () => {
    const contexts: DaContext[] = Array.from({ length: 12 }, (_, i) => ({ request: `depth-${i}`,
      delegator: { kind: 'workload', id: `w${i + 1}` }, delegatee: `w${i + 2}`, recipient: 'local', useMode: 'direct' }));
    const base = initial();
    let state = initial([...base.policies, ...contexts.map((c, i) => policy(`depth-policy-${i}`, c, [read]))]);
    const first = issue(state);
    state = first.state;
    let parentId = first.delegation.id;
    const requests: DaIssueRequest[] = [];
    for (const context of contexts) {
      const req = { ...request(context, parentId), permissions: [read], approvalId: null };
      requests.push(req);
      const next = issue(state, req);
      state = next.state;
      parentId = next.delegation.id;
    }
    const revoked = withdraw(state, 'approval', 'approval-root');
    for (const req of requests) expect(issueDaDelegation(revoked, req, checks(req)))
      .toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
    expect(revoked.delegations).toEqual(state.delegations);
    expect(revoked.delegations.map(d => d.expiresAt)).toEqual(Array(13).fill(21));
  });

  it('cannot replace a withdrawn ancestor source even when an equivalent live policy exists', () => {
    const base = initial();
    const duplicate = policy('z-equivalent', root, [read], 'ApprovalRequest');
    const start = initial([...base.policies, duplicate, policy('unrelated', root, [other])]);
    const first = issue(start);
    expect(first.delegation.policies.map(p => p.policyId)).toEqual(['root-read', 'root-write']);
    const childReq = request(child, first.delegation.id);
    issue(withdraw(first.state, 'policy', 'z-equivalent'), childReq);
    issue(withdraw(first.state, 'policy', 'unrelated'), childReq);
    expect(issueDaDelegation(withdraw(first.state, 'policy', 'root-read'), childReq, checks(childReq)))
      .toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
  });

  it('orders issue and withdrawal even at the same time, retaining the earlier issuance', () => {
    const start = initial();
    expect(issueDaDelegation(withdraw(start, 'approval', 'approval-root'), request(), checks(request())))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
    const first = issue(start);
    const revoked = withdraw(first.state, 'approval', 'approval-root');
    expect(revoked.delegations).toEqual([first.delegation]);
    expect(issueDaDelegation(revoked, request(), checks(request()))).toMatchObject({ status: 'rejected', reason: 'approval' });
    expect(withdraw(revoked, 'approval', 'approval-root')).toBe(revoked);
  });

  it.each(['ttl', 'session', 'policy', 'approval', 'policy-duration', 'parent'] as const)('uses the minimum %s bound, not the requested lifetime', bound => {
    const base = initial();
    const policies = base.policies.map(p => p.policy.id === 'root-read' ? { ...p, policy: { ...p.policy,
      validUntil: bound === 'policy' ? 6 : 100, maxGrantDuration: bound === 'policy-duration' ? 5 : 30 } } : p);
    const approvals = base.approvals.map(a => ({ ...a, validUntil: bound === 'approval' ? 6 : 80 }));
    const req = { ...request(), ttl: bound === 'ttl' ? 5 : 20 };
    const input = checks(req);
    const authentication = verified({ context: root, actor: 'w1', sessionId: 'session', sessionUntil: bound === 'session' ? 6 : 90 });
    const first = issue(initial(policies, approvals), req, { ...input, authentication });
    if (bound === 'parent') {
      const childReq = { ...request(child, first.delegation.id), ttl: 40 };
      expect(issue(advanceDaIssuanceTime(first.state, 2), childReq).delegation.expiresAt).toBe(21);
    } else expect(first.delegation.expiresAt).toBe(6);
  });

  it('issues just before an approval deadline but refuses at the exact deadline without changing earlier records', () => {
    const first = issue(advanceDaIssuanceTime(initial(), 79));
    expect(first.delegation.expiresAt).toBe(80);
    const end = advanceDaIssuanceTime(first.state, 80);
    expect(issueDaDelegation(end, request(), checks(request()))).toMatchObject({ status: 'rejected', reason: 'approval' });
    expect(end.delegations).toEqual([first.delegation]);
  });

  it('rechecks current Human authority and mandatory Provider approval even under Permit', () => {
    const req = request(independent);
    const input = checks(req);
    expect(issueDaDelegation(initial(), req, { ...input, mandatoryApproval: verified([read]) }))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
    const approved = initial(undefined, [approval('provider', independent)]);
    issue(approved, { ...req, approvalId: 'provider' }, { ...input, mandatoryApproval: verified([read]) });
    expect(issueDaDelegation(approved, req, { ...input, authority: verified([read]) }))
      .toMatchObject({ status: 'rejected', reason: 'scope' });
  });

  it.each(['authority', 'authentication', 'mandatoryApproval'] as const)('fails closed when %s cannot be verified', field => {
    const req = request();
    expect(issueDaDelegation(initial(), req, { ...checks(req), [field]: { status: 'unavailable', reason: 'offline' } }))
      .toMatchObject({ status: 'rejected', reason: 'unavailable' });
  });

  it.each([
    ['empty', { permissions: [] }], ['excessive TTL', { ttl: 41 }], ['zero TTL', { ttl: 0 }], ['fractional TTL', { ttl: 1.5 }],
  ] as const)('rejects %s without allocating an ID', (_label, change) => {
    const req = { ...request(), ...change };
    const start = initial();
    expect(issueDaDelegation(start, req, checks(req))).toMatchObject({ status: 'rejected', reason: 'input', state: start });
    expect(start.serial).toBe(0);
  });

  it.each(['request', 'recipient', 'useMode', 'delegatee'] as const)('binds individual approval to %s', field => {
    const context: DaContext = { ...root, [field]: field === 'useMode' ? 'proxy' : 'changed' };
    const base = initial();
    const policies = base.policies.map(p => p.policy.id.startsWith('root-') ? { ...p, binding: context } : p);
    const req = { ...request(), context };
    expect(issueDaDelegation(initial(policies), req, checks(req))).toMatchObject({ status: 'rejected', reason: 'approval' });
  });

  it('checks policy session conditions, validity and redelegation permission before additive extraction', () => {
    const base = initial();
    const variants: DaPolicy[] = [
      { ...base.policies[0]!, allowsRedelegation: false },
      { ...base.policies[0]!, policy: { ...base.policies[0]!.policy, condition: { kind: 'cli-session', sessionId: 'other-session' } } },
      { ...base.policies[0]!, policy: { ...base.policies[0]!.policy, validFrom: 2 } },
      { ...base.policies[0]!, policy: { ...base.policies[0]!.policy, validUntil: 1 } },
    ];
    for (const variant of variants) {
      expect(issueDaDelegation(initial([variant, ...base.policies.slice(1)]), request(), checks(request())))
        .toMatchObject({ status: 'rejected', reason: 'policy' });
    }
    issue(initial([variants[0]!, ...base.policies.slice(1)]), { ...request(), redelegates: false });
  });

  it('does not treat a parent ID as authentication, permission or signing authority', () => {
    const first = issue(initial());
    const req = request(child, first.delegation.id);
    const input = checks(req);
    expect(issueDaDelegation(first.state, req, { ...input, authentication: verified({ context: child, actor: 'w2', sessionId: 'session', sessionUntil: 90 }) }))
      .toMatchObject({ status: 'rejected', reason: 'parent' });
    const wrongDelegator = { ...req, context: { ...child, delegator: { kind: 'workload' as const, id: 'outsider' } } };
    expect(issueDaDelegation(first.state, wrongDelegator, checks(wrongDelegator))).toMatchObject({ status: 'rejected', reason: 'parent' });
    const excess = { ...req, permissions: [other] };
    expect(issueDaDelegation(first.state, excess, { ...checks(excess), authority: verified([other]) }))
      .toMatchObject({ status: 'rejected', reason: 'parent' });
    const stopped = issue(initial(), { ...request(), redelegates: false });
    const stoppedReq = request(child, stopped.delegation.id);
    expect(issueDaDelegation(stopped.state, stoppedReq, checks(stoppedReq))).toMatchObject({ status: 'rejected', reason: 'parent' });
    expect(issueDaDelegation(advanceDaIssuanceTime(first.state, 21), req, input)).toMatchObject({ status: 'rejected', reason: 'parent' });
  });

  it('rejects unsupported parent references, mismatched authentication and missing approval', () => {
    const req = request();
    expect(issueDaDelegation(initial(), { ...req, approvalId: null }, checks(req)))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
    const unknownParent = request(child, 'not-issued');
    expect(issueDaDelegation(initial(), unknownParent, checks(unknownParent)))
      .toMatchObject({ status: 'rejected', reason: 'parent' });
    expect(issueDaDelegation(initial(), req, { ...checks(req), authentication: verified({ context: { ...root, request: 'other' },
      actor: 'w1', sessionId: 'session', sessionUntil: 90 }) })).toMatchObject({ status: 'rejected', reason: 'authentication' });
    expect(issueDaDelegation(initial(), req, { ...checks(req), authentication: verified({ context: root,
      actor: 'w1', sessionId: 'session', sessionUntil: 1 }) })).toMatchObject({ status: 'rejected', reason: 'authentication' });
  });

  it('rejects another Human and backwards time; initial evidence is copied, not aliased', () => {
    expect(() => createDaIssuanceState({ human: 'owner', now: 1, maxTtl: 40 }, verified({ human: 'other', policies: [], approvals: [] }))).toThrow();
    const start = initial();
    expect(() => withdrawDaEvidence(start, verified({ human: 'other', reference: { kind: 'policy', id: 'root-read' } }))).toThrow();
    expect(() => advanceDaIssuanceTime(start, 0)).toThrow();
    const policyInput = structuredClone(policy('test', independent, [read]));
    const state = initial([policyInput]);
    expect(state.policies[0]).not.toBe(policyInput);
    const req = { ...request(independent), permissions: [read] };
    const issued = issue(state, req);
    expect(issued.delegation.context).not.toBe(req.context);
    expect(issued.delegation.permissions).not.toBe(req.permissions);
  });
});
