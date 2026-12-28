import { verifyMlDsa65 } from '@mitomein/http-message-signatures';
import type { DaDelegation } from './da-issuance.js';
import type { Capability } from './policy.js';

/** Internal experiment, not a public JSON/JWS input contract. */
export interface Assertion {
  readonly format: 'offline-da-experiment';
  readonly issuer: string;
  readonly delegation: DaDelegation;
}
export interface SignedAssertion {
  readonly assertion: Assertion;
  readonly signature: ArrayBuffer;
}
export interface ExpectedUse {
  readonly audience: string;
  readonly presenterKeyRef: string;
  readonly delegatee: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
  readonly permissions: readonly Capability[];
}
export const daString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
export const daCapabilities = (value: readonly Capability[]): boolean => Array.isArray(value)
  && value.every(c => c !== null && typeof c === 'object' && daString(c.resource) && daString(c.operation));

/** Reject non-primitive identifiers before JSON serialization or equality checks. */
export function validDaAssertion(a: Assertion): boolean {
  const d = a.delegation;
  const c = d.context;
  return a.format === 'offline-da-experiment' && daString(a.issuer) && daString(d.audience) && daString(d.presenterKeyRef)
    && daString(d.id) && daString(c.request) && daString(c.delegator.id)
    && (c.delegator.kind === 'human' || c.delegator.kind === 'workload')
    && daString(c.delegatee) && daString(c.recipient) && (c.useMode === 'direct' || c.useMode === 'proxy')
    && daTime(d.issuedAt) && daTime(d.expiresAt) && daCapabilities(d.permissions)
    && typeof d.redelegates === 'boolean' && (d.parentId === null || daString(d.parentId))
    && (d.approvalId === null || daString(d.approvalId)) && Array.isArray(d.policies)
    && d.policies.every(p => p !== null && typeof p === 'object' && daString(p.policyId) && daCapabilities(p.capabilities));
}
export const assertionBytes = (value: Assertion): Uint8Array<ArrayBuffer> => {
  if (!validDaAssertion(value)) throw new Error('Invalid DA assertion');
  return new Uint8Array(new TextEncoder().encode(JSON.stringify(value)));
};
export const withinDaScope = (a: readonly Capability[], b: readonly Capability[]): boolean =>
  a.every(x => b.some(y => x.resource === y.resource && x.operation === y.operation));
export const daTime = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** Internal DA signing boundary. The configured reader owns immutable committed
 * records; callers supply only an ID, never assertion fields or a record body. */
export function createDaAssertionSigner(config: {
  readonly issuer: string;
  readonly privateKey: CryptoKey;
  readonly readDelegation: (id: string) => Promise<DaDelegation | null>;
}): (delegationId: string) => Promise<SignedAssertion | null> {
  const { issuer, privateKey, readDelegation } = config;
  if (!daString(issuer) || privateKey.type !== 'private' || privateKey.algorithm.name !== 'ML-DSA-65') throw new Error('Unsupported DA signing key');
  return async delegationId => {
    if (!daString(delegationId)) throw new Error('Invalid delegation ID');
    const record = await readDelegation(delegationId);
    if (record === null) return null;
    const delegation = structuredClone(record);
    if (delegation.id !== delegationId) throw new Error('Delegation ID mismatch');
    const assertion: Assertion = { format: 'offline-da-experiment', issuer, delegation };
    const bytes = assertionBytes(assertion);
    return { assertion, signature: await crypto.subtle.sign('ML-DSA-65', privateKey, bytes) };
  };
}

/** Checks a typed internal assertion against an independently configured DA key. */
export async function verifyOffline(signed: SignedAssertion, trusted: { readonly issuer: string; readonly publicKey: CryptoKey },
  expected: ExpectedUse, now: number): Promise<boolean> {
  try {
    const { assertion, signature } = structuredClone(signed);
    if (!validDaAssertion(assertion) || !(signature instanceof ArrayBuffer)
      || !daString(trusted.issuer) || !daString(expected.audience) || !daString(expected.presenterKeyRef)
      || !daString(expected.delegatee) || !daString(expected.recipient) || !daCapabilities(expected.permissions)) return false;
    const { delegation: d } = assertion;
    if (assertion.format !== 'offline-da-experiment' || assertion.issuer !== trusted.issuer
      || d.audience !== expected.audience || d.presenterKeyRef !== expected.presenterKeyRef
      || d.context.delegatee !== expected.delegatee || d.context.recipient !== expected.recipient || d.context.useMode !== expected.useMode
      || !daTime(now) || !daTime(d.issuedAt) || !daTime(d.expiresAt)
      || d.issuedAt >= d.expiresAt || now < d.issuedAt || now >= d.expiresAt
      || expected.permissions.length === 0 || d.permissions.length !== expected.permissions.length
      || !withinDaScope(d.permissions, expected.permissions) || !withinDaScope(expected.permissions, d.permissions)) return false;
    return await verifyMlDsa65(trusted.publicKey, new Uint8Array(signature), assertionBytes(assertion));
  } catch { return false; }
}
