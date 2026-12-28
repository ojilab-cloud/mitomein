import { signJwt, verifyJws } from '@mitomein/jws';
import type { DaDelegation } from './da-issuance.js';
import type { Capability } from './policy.js';

/** Internal experiment, not a public JSON/JWS input contract. */
export interface Assertion {
  readonly format: 'offline-da-experiment';
  readonly version: 1;
  readonly issuer: string;
  readonly delegation: DaDelegation;
}
/** Internal compact JWS candidate; not a published wire contract. */
export type SignedAssertion = string;
export const DA_ASSERTION_TYP = 'mitomein-da-experiment+jws';
const DA_KEY_ID = 'configured-da-key';
export interface ExpectedUse {
  readonly audience: string;
  readonly presenterKeyRef: string;
  readonly delegatee: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
  readonly permissions: readonly Capability[];
}
export const daString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const members = (value: unknown, names: readonly string[]): boolean => value !== null && typeof value === 'object'
  && !Array.isArray(value) && Object.keys(value).sort().join() === [...names].sort().join();
export const daCapabilities = (value: readonly Capability[]): boolean => Array.isArray(value)
  && value.every(c => members(c, ['resource', 'operation']) && daString(c.resource) && daString(c.operation));

/** Reject non-primitive identifiers before JSON serialization or equality checks. */
export function validDaAssertion(a: Assertion): boolean {
  const d = a.delegation;
  const c = d.context;
  return members(a, ['format', 'version', 'issuer', 'delegation'])
    && members(d, ['id', 'audience', 'presenterKeyRef', 'context', 'permissions', 'issuedAt', 'expiresAt', 'redelegates', 'parentId', 'policies', 'approvalId'])
    && members(c, ['request', 'delegator', 'delegatee', 'recipient', 'useMode']) && members(c.delegator, ['kind', 'id'])
    && a.format === 'offline-da-experiment' && a.version === 1 && daString(a.issuer) && daString(d.audience) && daString(d.presenterKeyRef)
    && daString(d.id) && daString(c.request) && daString(c.delegator.id)
    && (c.delegator.kind === 'human' || c.delegator.kind === 'workload')
    && daString(c.delegatee) && daString(c.recipient) && (c.useMode === 'direct' || c.useMode === 'proxy')
    && daTime(d.issuedAt) && daTime(d.expiresAt) && daCapabilities(d.permissions)
    && typeof d.redelegates === 'boolean' && (d.parentId === null || daString(d.parentId))
    && (d.approvalId === null || daString(d.approvalId)) && Array.isArray(d.policies)
    && d.policies.every(p => members(p, ['policyId', 'capabilities']) && daString(p.policyId) && daCapabilities(p.capabilities));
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
    const assertion: Assertion = { format: 'offline-da-experiment', version: 1, issuer, delegation };
    assertionBytes(assertion);
    return signJwt({ alg: 'ML-DSA-65', kid: DA_KEY_ID, privateKey }, DA_ASSERTION_TYP, assertion);
  };
}

/** Verify the received compact signing input before interpreting its payload. */
export async function readDaAssertion(signed: SignedAssertion, trusted: { readonly issuer: string; readonly publicKey: CryptoKey }): Promise<Assertion | null> {
  try {
    if (!daString(signed) || !daString(trusted.issuer)) return null;
    const verified = await verifyJws(signed, { algorithms: ['ML-DSA-65'], typ: DA_ASSERTION_TYP,
      keys: [{ alg: 'ML-DSA-65', kid: DA_KEY_ID, publicKey: trusted.publicKey }] });
    const assertion = verified.payload as unknown as Assertion;
    if (!validDaAssertion(assertion) || assertion.issuer !== trusted.issuer) return null;
    return assertion;
  } catch { return null; }
}

/** Checks the authenticated payload against independently configured use bindings. */
export async function verifyOffline(signed: SignedAssertion, trusted: { readonly issuer: string; readonly publicKey: CryptoKey },
  expected: ExpectedUse, now: number): Promise<boolean> {
  try {
    const assertion = await readDaAssertion(signed, trusted);
    if (assertion === null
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
    return true;
  } catch { return false; }
}
