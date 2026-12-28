import { verifyMlDsa65 } from '@mitomein/http-message-signatures';
import type { DaDelegation } from './da-issuance.js';
import type { Capability } from './policy.js';

/** Internal experiment, not a public JSON/JWS input contract. */
export interface Assertion {
  readonly format: 'offline-da-experiment';
  readonly issuer: string;
  readonly audience: string;
  readonly presenterKeyRef: string;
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
export const assertionBytes = (value: Assertion): Uint8Array<ArrayBuffer> => new Uint8Array(new TextEncoder().encode(JSON.stringify(value)));
export const withinDaScope = (a: readonly Capability[], b: readonly Capability[]): boolean =>
  a.every(x => b.some(y => x.resource === y.resource && x.operation === y.operation));
export const daTime = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** Checks a typed internal assertion against an independently configured DA key. */
export async function verifyOffline(signed: SignedAssertion, trusted: { readonly issuer: string; readonly publicKey: CryptoKey },
  expected: ExpectedUse, now: number): Promise<boolean> {
  const { assertion, signature } = structuredClone(signed);
  const { delegation: d } = assertion;
  if (assertion.format !== 'offline-da-experiment' || assertion.issuer !== trusted.issuer
    || assertion.audience !== expected.audience || assertion.presenterKeyRef !== expected.presenterKeyRef
    || d.context.delegatee !== expected.delegatee || d.context.recipient !== expected.recipient || d.context.useMode !== expected.useMode
    || !daTime(now) || !daTime(d.issuedAt) || !daTime(d.expiresAt)
    || d.issuedAt >= d.expiresAt || now < d.issuedAt || now >= d.expiresAt
    || expected.permissions.length === 0 || d.permissions.length !== expected.permissions.length
    || !withinDaScope(d.permissions, expected.permissions) || !withinDaScope(expected.permissions, d.permissions)) return false;
  return verifyMlDsa65(trusted.publicKey, new Uint8Array(signature), assertionBytes(assertion));
}
