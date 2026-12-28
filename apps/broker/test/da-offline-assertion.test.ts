import { describe, expect, it, vi } from 'vitest';
import { advanceDaIssuanceTime, createDaIssuanceState, issueDaDelegation, withdrawDaEvidence,
  type DaContext, type DaDelegation, type DaIssueRequest, type DaIssuanceChecks, type DaIssuanceResult,
  type DaPolicy } from '../src/domain/da-issuance.js';
import type { Capability, Evidence } from '../src/domain/policy.js';

// Test-only in-memory representation, not JWS or a proposed public wire contract.
// The DA owns the sole signing key. Workloads receive assertions, never that key.
interface Assertion {
  readonly format: 'offline-da-experiment';
  readonly issuer: string;
  readonly audience: string;
  readonly presenterKeyRef: string;
  readonly delegation: DaDelegation;
}
interface SignedAssertion {
  readonly assertion: Assertion;
  readonly signature: ArrayBuffer;
}
interface ExpectedUse {
  readonly audience: string;
  readonly presenterKeyRef: string;
  readonly delegatee: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
  readonly permissions: readonly Capability[];
}
const bytes = (value: Assertion): Uint8Array<ArrayBuffer> => new TextEncoder().encode(JSON.stringify(value));
const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const keys = () => crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as Promise<CryptoKeyPair>;

async function signIssued(result: DaIssuanceResult, privateKey: CryptoKey): Promise<SignedAssertion | null> {
  if (result.status !== 'issued') return null;
  if (privateKey.type !== 'private' || privateKey.algorithm.name !== 'ML-DSA-65') throw new Error('Unsupported DA signing key');
  const assertion: Assertion = structuredClone({ format: 'offline-da-experiment', issuer: 'instance-da',
    audience: 'local-broker', presenterKeyRef: 'session-public-key-reference', delegation: result.delegation });
  return { assertion, signature: await crypto.subtle.sign('ML-DSA-65', privateKey, bytes(assertion)) };
}

// The verifier has only an independently trusted public key, local expectations,
// and time. It has no DA state, key discovery, withdrawal lookup, or network input.
async function verifyOffline(signed: SignedAssertion, trusted: { readonly issuer: string; readonly publicKey: CryptoKey },
  expected: ExpectedUse, now: number): Promise<boolean> {
  const { assertion, signature } = structuredClone(signed);
  const { delegation: d } = assertion;
  if (trusted.publicKey.type !== 'public' || trusted.publicKey.algorithm.name !== 'ML-DSA-65'
    || assertion.format !== 'offline-da-experiment' || assertion.issuer !== trusted.issuer
    || assertion.audience !== expected.audience || assertion.presenterKeyRef !== expected.presenterKeyRef
    || d.context.delegatee !== expected.delegatee || d.context.recipient !== expected.recipient || d.context.useMode !== expected.useMode
    || !Number.isSafeInteger(now) || !Number.isSafeInteger(d.issuedAt) || !Number.isSafeInteger(d.expiresAt)
    || d.issuedAt < 0 || d.issuedAt >= d.expiresAt || now < d.issuedAt || now >= d.expiresAt
    || expected.permissions.length === 0 || d.permissions.length !== expected.permissions.length
    || !d.permissions.every(c => expected.permissions.some(e => e.resource === c.resource && e.operation === c.operation))
    || !expected.permissions.every(e => d.permissions.some(c => e.resource === c.resource && e.operation === c.operation))) return false;
  try {
    return await crypto.subtle.verify('ML-DSA-65', trusted.publicKey, signature, bytes(assertion));
  } catch {
    return false;
  }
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
    sessionId: 'session', sessionUntil: 90 }), authority: verified([read, write]), mandatoryApproval: verified([]) };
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
  return { ...history, pair, signed, trusted: { issuer: 'instance-da', publicKey: pair.publicKey } };
}

describe('test-only DA signing and disconnected verification', () => {
  it('signs the actual immutable issued record and verifies without connecting to the DA', async () => {
    const { signed, trusted, third } = await sample();
    const network = vi.spyOn(globalThis, 'fetch').mockImplementation(() => { throw new Error('Network forbidden'); });
    try {
      expect(signed.assertion.delegation).toEqual(third.delegation);
      expect(signed.assertion.delegation).toMatchObject({ id: 'delegation-2', issuedAt: 3, expiresAt: 20,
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
    ['audience', a => ({ ...a, audience: 'other-broker' })],
    ['presenter reference', a => ({ ...a, presenterKeyRef: 'other-key' })],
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
    const assertion = change(signed.assertion);
    const changedExpectation: ExpectedUse = { audience: assertion.audience, presenterKeyRef: assertion.presenterKeyRef,
      delegatee: assertion.delegation.context.delegatee, recipient: assertion.delegation.context.recipient,
      useMode: assertion.delegation.context.useMode, permissions: assertion.delegation.permissions };
    expect(await verifyOffline({ ...signed, assertion }, { ...trusted, issuer: assertion.issuer }, changedExpectation, 3)).toBe(false);
  });

  it('rejects damaged signatures, untrusted DA keys, issuer mismatch and other algorithms without fallback', async () => {
    const { signed, trusted, third, pair } = await sample();
    expect(pair.privateKey.extractable).toBe(false);
    const damaged = new Uint8Array(signed.signature.slice(0));
    damaged[0] = damaged[0]! ^ 1;
    expect(await verifyOffline({ ...signed, signature: damaged.buffer }, trusted, expected, 3)).toBe(false);
    expect(await verifyOffline({ ...signed, signature: new ArrayBuffer(0) }, trusted, expected, 3)).toBe(false);
    const otherDa = await keys();
    expect(await verifyOffline(signed, { ...trusted, publicKey: otherDa.publicKey }, expected, 3)).toBe(false);
    expect(await verifyOffline(signed, { ...trusted, issuer: 'another-instance' }, expected, 3)).toBe(false);
    const ed = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']) as CryptoKeyPair;
    expect(await verifyOffline(signed, { ...trusted, publicKey: ed.publicKey }, expected, 3)).toBe(false);
    expect(await verifyOffline(signed, { ...trusted, publicKey: otherDa.privateKey }, expected, 3)).toBe(false);
    await expect(signIssued(third, ed.privateKey)).rejects.toThrow('Unsupported DA signing key');
    await expect(signIssued(third, pair.publicKey)).rejects.toThrow('Unsupported DA signing key');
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
