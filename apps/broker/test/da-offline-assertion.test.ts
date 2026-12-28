import { describe, expect, it, vi } from 'vitest';
import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { inspectAssertion, signAssertion, signAssertionText } from './support/da-wire.js';
import { advanceDaIssuanceTime, createDaIssuanceState, issueDaDelegation, withdrawDaEvidence,
  type DaContext, type DaIssueRequest, type DaIssuanceChecks, type DaIssuanceResult,
  type DaPolicy } from '../src/domain/da-issuance.js';
import type { Capability, Evidence } from '../src/domain/policy.js';

import { createDaAssertionSigner, verifyOffline, type Assertion, type SignedAssertion, type ExpectedUse } from '../src/domain/da-assertion.js';
const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const keys = () => crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as Promise<CryptoKeyPair>;

async function signIssued(result: DaIssuanceResult, privateKey: CryptoKey): Promise<SignedAssertion | null> {
  if (result.status !== 'issued') return null;
  const sign = createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey,
    readDelegation: async id => result.state.delegations.find(d => d.id === id) ?? null });
  return sign(result.delegation.id);
}

const read: Capability = { resource: 'repository:1', operation: 'read' };
const write: Capability = { resource: 'repository:1', operation: 'write' };
const contexts: readonly DaContext[] = [
  { request: 'root-request', delegator: { kind: 'human', id: 'owner' }, delegatee: 'w1', recipient: 'local', useMode: 'direct' },
  { request: 'child-request', delegator: { kind: 'workload', id: 'w1' }, delegatee: 'w2', recipient: 'local', useMode: 'direct' },
  { request: 'grandchild-request', delegator: { kind: 'workload', id: 'w2' }, delegatee: 'w3', recipient: 'local', useMode: 'direct' },
];
function fixture() {
  const policies: readonly DaPolicy[] = contexts.map((binding, i) => ({ binding, allowsRedelegation: true,
    policy: { id: `policy-${i}`, delegator: 'owner', permissionSetId: `set-${i}`, condition: { kind: 'cli' },
      rule: 'ApprovalRequest', validFrom: 0, validUntil: 100, maxGrantDuration: 30, permissions: [read, write] } }));
  const approvals = contexts.map((context, i) => ({ id: `approval-${i}`, context, permissions: [read, write],
    validFrom: 0, validUntil: 20, allowsRedelegation: true }));
  const state = createDaIssuanceState({ human: 'owner', maxTtl: 30, now: 1 }, verified({ human: 'owner', policies, approvals }));
  return { state };
}
function request(depth: number, parentId: string | null = null): DaIssueRequest {
  return { context: contexts[depth]!, parentId, permissions: [read], ttl: 30, redelegates: true, approvalId: `approval-${depth}` };
}
function checks(req: DaIssueRequest): DaIssuanceChecks {
  return { authentication: verified({ context: req.context, actor: req.parentId === null ? req.context.delegatee : req.context.delegator.id,
    sessionId: 'session', sessionUntil: 90 }),
    verifier: verified({ context: req.context, permissions: req.permissions, audience: 'local-broker' }),
    presenter: verified({ context: req.context, presenterKeyRef: 'session-public-key-reference', sessionUntil: 90 }),
    authority: verified([read, write]), mandatoryApproval: verified([]) };
}
function issued(result: DaIssuanceResult): Extract<DaIssuanceResult, { status: 'issued' }> {
  if (result.status !== 'issued') throw new Error('Expected an actual issued record');
  return result;
}
function chain() {
  const first = issued(issueDaDelegation(fixture().state, request(0), checks(request(0))));
  const secondRequest = request(1, first.delegation.id);
  const second = issued(issueDaDelegation(advanceDaIssuanceTime(first.state, 2), secondRequest, checks(secondRequest)));
  const thirdRequest = request(2, second.delegation.id);
  const third = issued(issueDaDelegation(advanceDaIssuanceTime(second.state, 3), thirdRequest, checks(thirdRequest)));
  return { first, second, third, thirdRequest };
}
const expected: ExpectedUse = { audience: 'local-broker', presenterKeyRef: 'session-public-key-reference', delegatee: 'w3',
  recipient: 'local', useMode: 'direct', permissions: [read] };
async function sample() {
  const history = chain();
  const pair = await keys();
  const signed = await signIssued(history.third, pair.privateKey);
  if (!signed) throw new Error('Expected a signed assertion');
  return { ...history, pair, signed, assertion: inspectAssertion(signed), trusted: { issuer: 'instance-da', keys: [{ kid: 'configured-da-key', publicKey: pair.publicKey }] } };
}

describe('DA signing from committed records and disconnected verification', () => {
  it.each([
    'format', 'version', 'issuer', 'delegation', 'delegation.id', 'delegation.audience', 'delegation.presenterKeyRef',
    'delegation.context', 'delegation.context.request', 'delegation.context.delegator', 'delegation.context.delegator.kind',
    'delegation.context.delegator.id', 'delegation.context.delegatee', 'delegation.context.recipient', 'delegation.context.useMode',
    'delegation.permissions', 'delegation.permissions.0.resource', 'delegation.permissions.0.operation',
    'delegation.issuedAt', 'delegation.expiresAt', 'delegation.redelegates', 'delegation.parentId', 'delegation.approvalId',
    'delegation.policies', 'delegation.policies.0.policyId', 'delegation.policies.0.capabilities',
  ])('rejects a trusted-key signature missing required member %s', async path => {
    const { assertion, pair, trusted } = await sample();
    const parts = path.split('.');
    let target = assertion as unknown as Record<string, unknown>;
    for (const part of parts.slice(0, -1)) target = target[part] as Record<string, unknown>;
    delete target[parts.at(-1)!];
    expect(await verifyOffline(await signAssertion(assertion, pair.privateKey), trusted, expected, 3)).toBe(false);
  });

  it('rejects unsupported type/version, extra members and ambiguous signed payloads', async () => {
    const { assertion, pair, trusted } = await sample();
    for (const change of [{ format: 'JWT' }, { version: 2 }, { version: '1' }, { extra: 'unknown' }]) {
      expect(await verifyOffline(await signAssertion({ ...assertion, ...change }, pair.privateKey), trusted, expected, 3)).toBe(false);
    }
    const text = JSON.stringify(assertion);
    for (const invalid of [text.replace('"version":1', '"version":2,"version":1'), 'null', '[]', '{}']) {
      expect(await verifyOffline(await signAssertionText(invalid, pair.privateKey), trusted, expected, 3)).toBe(false);
    }
  });

  it('can only sign stored bindings for an ID, even after issuance inputs and returned copies change', async () => {
    const req = request(0);
    const input = checks(req);
    const result = issued(issueDaDelegation(fixture().state, req, input));
    const pair = await keys();
    const sign = createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey: pair.privateKey,
      readDelegation: async id => result.state.delegations.find(d => d.id === id) ?? null });
    const first = await sign(result.delegation.id);
    if (!first) throw new Error('Expected stored assertion');
    if (input.verifier.status !== 'verified' || input.presenter.status !== 'verified') throw new Error('Expected verified fixture');
    Object.assign(input.verifier.value, { audience: 'another-verifier' });
    Object.assign(input.presenter.value, { presenterKeyRef: 'another-key' });
    Object.assign(result.delegation, { audience: 'another-verifier', presenterKeyRef: 'another-key' });
    // @ts-expect-error Signing accepts only an ID, not alternate binding values.
    const again = await sign(inspectAssertion(first).delegation.id, { audience: 'another-verifier', presenterKeyRef: 'another-key' });
    expect(inspectAssertion(again!)).toEqual(inspectAssertion(first));
    const trusted = { issuer: 'instance-da', keys: [{ kid: 'configured-da-key', publicKey: pair.publicKey }] };
    const use = { ...expected, delegatee: 'w1' };
    expect(await verifyOffline(again!, trusted, use, 1)).toBe(true);
    expect(await verifyOffline(again!, trusted, { ...use, audience: 'another-verifier' }, 1)).toBe(false);
    expect(await verifyOffline(again!, trusted, { ...use, presenterKeyRef: 'another-key' }, 1)).toBe(false);
    expect(await sign('not-committed')).toBeNull();
    await expect(sign(new String(inspectAssertion(first).delegation.id) as unknown as string)).rejects.toThrow('Invalid delegation ID');
    // @ts-expect-error A record body is not an identifier from committed storage.
    await expect(sign(result.delegation)).rejects.toThrow('Invalid delegation ID');
  });

  it('rejects a failed or mismatched committed-record lookup rather than signing caller content', async () => {
    const { pair, third } = await sample();
    const sign = createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey: pair.privateKey,
      readDelegation: async () => third.delegation });
    await expect(sign('another-id')).rejects.toThrow('Delegation ID mismatch');
    const unavailable = createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey: pair.privateKey,
      readDelegation: async () => { throw new Error('Store unavailable'); } });
    await expect(unavailable(third.delegation.id)).rejects.toThrow('Store unavailable');
  });
  it('signs the actual immutable issued record and verifies without connecting to the DA', async () => {
    const { signed, trusted, third } = await sample();
    const network = vi.spyOn(globalThis, 'fetch').mockImplementation(() => { throw new Error('Network forbidden'); });
    try {
      expect(inspectAssertion(signed).delegation).toEqual(third.delegation);
      expect(inspectAssertion(signed).delegation).toMatchObject({ id: 'delegation-2', issuedAt: 3, expiresAt: 20,
        parentId: 'delegation-1', approvalId: 'approval-2', policies: [{ policyId: 'policy-2', capabilities: [read] }] });
      expect(await verifyOffline(signed, trusted, expected, 3)).toBe(true);
      expect(await verifyOffline(signed, trusted, expected, 19)).toBe(true);
      expect(network).not.toHaveBeenCalled();
    } finally {
      network.mockRestore();
    }
  });

  it.each([2, 20, 21, NaN, Infinity, 3.5])('rejects a not-yet-valid, expired, or invalid verification time %s', async now => {
    const { signed, trusted } = await sample();
    expect(await verifyOffline(signed, trusted, expected, now)).toBe(false);
  });

  it.each([
    ['audience', { audience: 'another-broker' }], ['presenter key reference', { presenterKeyRef: 'another-session-key' }],
    ['delegatee', { delegatee: 'another-workload' }], ['recipient', { recipient: 'another-recipient' }],
    ['use mode', { useMode: 'proxy' }], ['operation', { permissions: [write] }],
    ['resource', { permissions: [{ resource: 'repository:2', operation: 'read' }] }],
    ['additional permission', { permissions: [read, write] }], ['empty permissions', { permissions: [] }],
  ] satisfies readonly (readonly [string, Partial<ExpectedUse>])[])('rejects a valid signature for a mismatched %s', async (_name, change) => {
    const { signed, trusted } = await sample();
    expect(await verifyOffline(signed, trusted, { ...expected, ...change }, 3)).toBe(false);
  });

  const mutations: readonly (readonly [string, (a: Assertion) => Assertion])[] = [
    ['issuer', a => ({ ...a, issuer: 'other-da' })],
    ['audience', a => ({ ...a, delegation: { ...a.delegation, audience: 'other-broker' } })],
    ['presenter reference', a => ({ ...a, delegation: { ...a.delegation, presenterKeyRef: 'other-key' } })],
    ['ID', a => ({ ...a, delegation: { ...a.delegation, id: 'other-id' } })],
    ['issued time', a => ({ ...a, delegation: { ...a.delegation, issuedAt: 2 } })],
    ['expiry', a => ({ ...a, delegation: { ...a.delegation, expiresAt: 21 } })],
    ['permissions', a => ({ ...a, delegation: { ...a.delegation, permissions: [write] } })],
    ['approval reference', a => ({ ...a, delegation: { ...a.delegation, approvalId: 'other-approval' } })],
    ['policy reference', a => ({ ...a, delegation: { ...a.delegation, policies: [{ policyId: 'other-policy', capabilities: [read] }] } })],
    ['policy capability evidence', a => ({ ...a, delegation: { ...a.delegation, policies: [{ policyId: 'policy-2', capabilities: [write] }] } })],
    ['parent reference', a => ({ ...a, delegation: { ...a.delegation, parentId: null } })],
    ['redelegation', a => ({ ...a, delegation: { ...a.delegation, redelegates: false } })],
    ...(['request', 'delegatee', 'recipient', 'useMode', 'delegator'] as const).map(field => [field, (a: Assertion): Assertion => ({ ...a,
      delegation: { ...a.delegation, context: { ...a.delegation.context,
        [field]: field === 'delegator' ? { kind: 'workload', id: 'other-workload' } : field === 'useMode' ? 'proxy' : 'other' } } })] as const),
  ];
  it.each(mutations)('rejects changed signed %s even when the verifier expects that changed binding', async (_name, change) => {
    const { signed, trusted } = await sample();
    const assertion = change(inspectAssertion(signed));
    const segments = signed.split('.');
    const tampered = `${segments[0]}.${base64urlEncode(new TextEncoder().encode(JSON.stringify(assertion)))}.${segments[2]}`;
    const changedExpectation: ExpectedUse = { audience: assertion.delegation.audience, presenterKeyRef: assertion.delegation.presenterKeyRef,
      delegatee: assertion.delegation.context.delegatee, recipient: assertion.delegation.context.recipient,
      useMode: assertion.delegation.context.useMode, permissions: assertion.delegation.permissions };
    expect(await verifyOffline(tampered, { ...trusted, issuer: assertion.issuer }, changedExpectation, 3)).toBe(false);
  });

  it('rejects damaged signatures, untrusted DA keys, issuer mismatch and other algorithms without fallback', async () => {
    const { signed, trusted, third, pair } = await sample();
    expect(pair.privateKey.extractable).toBe(false);
    const segments = signed.split('.');
    const damaged = base64urlDecode(segments[2]!);
    damaged[0] = damaged[0]! ^ 1;
    expect(await verifyOffline(`${segments[0]}.${segments[1]}.${base64urlEncode(damaged)}`, trusted, expected, 3)).toBe(false);
    expect(await verifyOffline(`${segments[0]}.${segments[1]}.`, trusted, expected, 3)).toBe(false);
    const otherDa = await keys();
    expect(await verifyOffline(signed, { ...trusted, keys: [{ kid: 'configured-da-key', publicKey: otherDa.publicKey }] }, expected, 3)).toBe(false);
    expect(await verifyOffline(signed, { ...trusted, issuer: 'another-instance' }, expected, 3)).toBe(false);
    const ed = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']) as CryptoKeyPair;
    expect(await verifyOffline(signed, { ...trusted, keys: [{ kid: 'configured-da-key', publicKey: ed.publicKey }] }, expected, 3)).toBe(false);
    expect(await verifyOffline(signed, { ...trusted, keys: [{ kid: 'configured-da-key', publicKey: otherDa.privateKey }] }, expected, 3)).toBe(false);
    await expect(signIssued(third, ed.privateKey)).rejects.toThrow('Unsupported DA signing key');
    await expect(signIssued(third, pair.publicKey)).rejects.toThrow('Unsupported DA signing key');
  });

  it('requires explicit unambiguous registered kids and rejects malformed trust without fallback', async () => {
    const { signed, trusted, pair, third } = await sample();
    const original = trusted.keys[0]!;
    for (const keys of [[], [{ ...original, kid: 'unregistered' }], [original, original],
      [original, { ...original, kid: ' ' }], [{ ...original, kid: '' }]]) {
      expect(await verifyOffline(signed, { ...trusted, keys }, expected, 3)).toBe(false);
    }
    for (const kid of ['', ' ', new String('key')]) {
      expect(() => createDaAssertionSigner({ issuer: trusted.issuer, kid: kid as string, privateKey: pair.privateKey,
        readDelegation: async () => third.delegation })).toThrow('Unsupported DA signing key');
    }
    const sign = createDaAssertionSigner({ issuer: trusted.issuer, kid: 'explicit-next-key', privateKey: pair.privateKey,
      readDelegation: async () => third.delegation });
    const next = (await sign(third.delegation.id))!;
    expect(await verifyOffline(next, trusted, expected, 3)).toBe(false);
    expect(await verifyOffline(next, { ...trusted, keys: [{ ...original, kid: 'explicit-next-key' }] }, expected, 3)).toBe(true);
  });

  it.each(['policy', 'approval'] as const)('refuses to sign a new descendant after each ancestor %s withdrawal; issued assertions retain their deadline', async kind => {
    const { signed, trusted, third, thirdRequest, pair } = await sample();
    for (const depth of [0, 1]) {
      const state = withdrawDaEvidence(advanceDaIssuanceTime(third.state, 4),
        verified({ human: 'owner', reference: { kind, id: `${kind}-${depth}` } }));
      const rejected = issueDaDelegation(state, thirdRequest, checks(thirdRequest));
      expect(rejected).toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
      expect(await signIssued(rejected, pair.privateKey)).toBeNull();
      expect(state.delegations).toEqual(third.state.delegations);
      expect(await verifyOffline(signed, trusted, expected, 19)).toBe(true);
      expect(await verifyOffline(signed, trusted, expected, 20)).toBe(false);
    }
  });
});
