import { MAX_TOKEN_LENGTH, signJwt, verifyJws } from '@mitomein/jws';
import type { DaDelegation } from './da-issuance.js';
import type { Capability } from './policy.js';

/** Signed payload v1. The protected typ identifies the protocol. */
export interface Assertion {
  readonly version: 1;
  readonly issuer: string;
  readonly delegation: DaDelegation;
}
export type SignedAssertion = string;
export const DA_ASSERTION_TYP = 'mitomein-delegation-assertion+jws';
/** Preconfigured for one instance; never selected from assertion claims or URLs. */
export interface DaVerificationTrust {
  readonly issuer: string;
  /** Empty means stop all assertion verification after this configuration is applied. */
  readonly keys: readonly { readonly kid: string; readonly publicKey: CryptoKey }[];
}
const keyId = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;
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
  && !Array.isArray(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
export const daCapabilities = (value: readonly Capability[]): boolean => Array.isArray(value)
  && value.every(c => members(c, ['resource', 'operation']) && daString(c.resource) && daString(c.operation));

/** Reject non-primitive identifiers before JSON serialization or equality checks. */
export function validDaAssertion(a: Assertion): boolean {
  const d = a.delegation;
  const c = d.context;
  return members(a, ['version', 'issuer', 'delegation'])
    && members(d, ['id', 'audience', 'presenterKeyRef', 'context', 'permissions', 'issuedAt', 'expiresAt', 'redelegates', 'parentId', 'policies', 'approvalId'])
    && members(c, ['request', 'delegator', 'delegatee', 'recipient', 'useMode']) && members(c.delegator, ['kind', 'id'])
    && a.version === 1 && daString(a.issuer) && daString(d.audience) && daString(d.presenterKeyRef)
    && daString(d.id) && daString(c.request) && daString(c.delegator.id)
    && (c.delegator.kind === 'human' || c.delegator.kind === 'workload')
    && daString(c.delegatee) && daString(c.recipient) && (c.useMode === 'direct' || c.useMode === 'proxy')
    && daTime(d.issuedAt) && daTime(d.expiresAt) && daCapabilities(d.permissions)
    && typeof d.redelegates === 'boolean' && (d.parentId === null || daString(d.parentId))
    && (d.approvalId === null || daString(d.approvalId)) && Array.isArray(d.policies)
    && d.policies.every(p => members(p, ['policyId', 'capabilities']) && daString(p.policyId) && daCapabilities(p.capabilities));
}
export const withinDaScope = (a: readonly Capability[], b: readonly Capability[]): boolean =>
  a.every(x => b.some(y => x.resource === y.resource && x.operation === y.operation));
export const daTime = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** Internal DA signing boundary. The configured reader owns immutable committed
 * records; callers supply only an ID, never assertion fields or a record body. */
export function createDaAssertionSigner(config: {
  readonly issuer: string;
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly readDelegation: (id: string) => Promise<DaDelegation | null>;
}): (delegationId: string) => Promise<SignedAssertion | null> {
  const { issuer, kid, privateKey, readDelegation } = config;
  if (!daString(issuer) || !keyId(kid) || privateKey.type !== 'private' || privateKey.algorithm.name !== 'ML-DSA-65'
    || !privateKey.usages.includes('sign')) throw new Error('Unsupported DA signing key');
  return async delegationId => {
    if (!daString(delegationId)) throw new Error('Invalid delegation ID');
    const record = await readDelegation(delegationId);
    if (record === null) return null;
    const delegation = structuredClone(record);
    if (delegation.id !== delegationId) throw new Error('Delegation ID mismatch');
    const assertion: Assertion = { version: 1, issuer, delegation };
    if (!validDaAssertion(assertion)) throw new Error('Invalid DA assertion');
    const compact = await signJwt({ alg: 'ML-DSA-65', kid, privateKey }, DA_ASSERTION_TYP, assertion);
    // Never truncate a committed delegation to fit the verifier's wire limit.
    if (compact.length > MAX_TOKEN_LENGTH) throw new Error('DA assertion exceeds compact JWS limit');
    return compact;
  };
}

/** Verify the received compact signing input before interpreting its payload. */
export async function readDaAssertion(signed: SignedAssertion, trusted: DaVerificationTrust): Promise<Assertion | null> {
  try {
    const issuer = trusted.issuer;
    const keys = trusted.keys.map(key => ({ alg: 'ML-DSA-65' as const, kid: key.kid, publicKey: key.publicKey }));
    if (!daString(signed) || !daString(issuer) || keys.length === 0
      || new Set(keys.map(key => key.kid)).size !== keys.length
      || keys.some(key => !keyId(key.kid) || key.publicKey.type !== 'public'
        || key.publicKey.algorithm.name !== 'ML-DSA-65' || !key.publicKey.usages.includes('verify'))) return null;
    const verified = await verifyJws(signed, { algorithms: ['ML-DSA-65'], typ: DA_ASSERTION_TYP, keys });
    const assertion = verified.payload as unknown as Assertion;
    if (!validDaAssertion(assertion) || assertion.issuer !== issuer) return null;
    return assertion;
  } catch { return null; }
}

/** Use-binding checks only; callers must first authenticate with readDaAssertion. */
export function matchesDaUse(assertion: Assertion, expected: ExpectedUse, now: number): boolean {
  try {
    if (!daString(expected.audience) || !daString(expected.presenterKeyRef)
      || !daString(expected.delegatee) || !daString(expected.recipient) || !daCapabilities(expected.permissions)) return false;
    const { delegation: d } = assertion;
    if (d.audience !== expected.audience || d.presenterKeyRef !== expected.presenterKeyRef
      || d.context.delegatee !== expected.delegatee || d.context.recipient !== expected.recipient || d.context.useMode !== expected.useMode
      || !daTime(now) || !daTime(d.issuedAt) || !daTime(d.expiresAt)
      || d.issuedAt >= d.expiresAt || now < d.issuedAt || now >= d.expiresAt
      || expected.permissions.length === 0 || d.permissions.length !== expected.permissions.length
      || !withinDaScope(d.permissions, expected.permissions) || !withinDaScope(expected.permissions, d.permissions)) return false;
    return true;
  } catch { return false; }
}

/** Authenticate the compact bytes once, then check independently configured bindings. */
export async function verifyOffline(signed: SignedAssertion, trusted: DaVerificationTrust,
  expected: ExpectedUse, now: number): Promise<boolean> {
  const assertion = await readDaAssertion(signed, trusted);
  return assertion !== null && matchesDaUse(assertion, expected, now);
}
