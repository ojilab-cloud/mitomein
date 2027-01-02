import { InvalidJwsError, MAX_TOKEN_LENGTH, signJwt, verifyJws, type JwsVerificationKey } from '@mitomein/jws';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { exactKeys, isObject } from './request-content.js';

/** Identifiers are opaque and compared exactly, without normalization. */
export interface Principal { readonly issuer: string; readonly subject: string }
export interface Permission { readonly rprv: string; readonly resource: string; readonly operation: string }
export interface Condition { readonly type: string; readonly value: string }

/** One Permission for one audience: docs/contracts/delegation/authority.html#delegation-issuance
 * It states what the delegator entrusted, never that the delegator holds the Permission or
 * that an approval required by the Provider was given. Times are Unix seconds. */
export interface DelegationAssertion {
  readonly issuer: string;
  readonly audience: string;
  /** JWK Thumbprint of the key the presenter must prove possession of. */
  readonly presenterKey: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly delegation: {
    readonly id: string;
    readonly delegator: Principal;
    readonly delegatee: Principal;
    readonly permission: Permission;
    readonly conditions: readonly Condition[];
  };
}

declare const authenticated: unique symbol;
/** The signature, issuer, audience and shape are checked. Not an acceptance: time, proof of
 * possession, replay, conditions and the Provider's own rules are still unchecked. */
export type AuthenticatedAssertion = DelegationAssertion & { readonly [authenticated]: true };

/** A DA trusted in advance. `publicKey` is the base64url `pub` of an ML-DSA-65 JWK. */
export interface TrustedIssuer { readonly issuer: string; readonly publicKey: string }

// The protected header is signed, so the version is too. Change it with any change to the
// claims; the prototypes use other values and are never accepted here.
const ASSERTION_TYP = 'mitomein-da-assertion-v1+jws';

const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.isWellFormed();
const time = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const texts = (v: unknown, ...keys: string[]): boolean => isObject(v) && exactKeys(v, keys) && keys.every(k => text(v[k]));

function isAssertion(v: unknown): v is DelegationAssertion {
  if (!isObject(v) || !exactKeys(v, ['issuer', 'audience', 'presenterKey', 'issuedAt', 'expiresAt', 'delegation'])) return false;
  const d = v.delegation;
  return text(v.issuer) && text(v.audience) && text(v.presenterKey)
    && time(v.issuedAt) && time(v.expiresAt) && v.issuedAt < v.expiresAt
    && isObject(d) && exactKeys(d, ['id', 'delegator', 'delegatee', 'permission', 'conditions'])
    && text(d.id) && texts(d.delegator, 'issuer', 'subject') && texts(d.delegatee, 'issuer', 'subject')
    && texts(d.permission, 'rprv', 'resource', 'operation')
    && Array.isArray(d.conditions) && d.conditions.every(c => isObject(c) && exactKeys(c, ['type', 'value'])
      && text(c.type) && typeof c.value === 'string' && c.value.isWellFormed());
}

/** Signs what the DA has already decided; it evaluates no policy, approval or lifetime. */
export async function createAssertionSigner(issuer: string, keys: CryptoKeyPair): Promise<(assertion: DelegationAssertion) => Promise<string>> {
  const kid = await jwkThumbprint(await crypto.subtle.exportKey('jwk', keys.publicKey) as JsonWebKey);
  const key = { alg: 'ML-DSA-65', kid, privateKey: keys.privateKey } as const;
  return async assertion => {
    if (!isAssertion(assertion) || assertion.issuer !== issuer) throw new Error('Invalid delegation assertion');
    const signed = await signJwt(key, ASSERTION_TYP, assertion);
    if (signed.length > MAX_TOKEN_LENGTH) throw new Error('Delegation assertion is too long');
    return signed;
  };
}

/** Uses only this configuration, never DA state. An issuer may have several keys during a
 * rotation; with no trusted issuer every assertion is rejected. */
export async function createAssertionVerifier(audience: string, trusted: readonly TrustedIssuer[]): Promise<(signed: string) => Promise<AuthenticatedAssertion | null>> {
  const issuers = new Map<string, string>();
  const keys: JwsVerificationKey[] = [];
  for (const { issuer, publicKey: pub } of trusted) {
    const jwk = { kty: 'AKP', alg: 'ML-DSA-65', pub };
    const kid = await jwkThumbprint(jwk);
    if (!text(issuer) || issuers.has(kid)) throw new Error('Invalid trusted issuer');
    issuers.set(kid, issuer);
    keys.push({ kid, alg: 'ML-DSA-65', publicKey: await crypto.subtle.importKey('jwk', jwk, 'ML-DSA-65', false, ['verify']) });
  }
  return async signed => {
    try {
      const { header, payload } = await verifyJws(signed, { keys, algorithms: ['ML-DSA-65'], typ: ASSERTION_TYP });
      return isAssertion(payload) && payload.issuer === issuers.get(header.kid) && payload.audience === audience
        ? payload as DelegationAssertion as AuthenticatedAssertion : null;
    } catch (error) {
      if (error instanceof InvalidJwsError) return null;
      throw error;
    }
  };
}

/** Whether the delegation is for exactly this Permission and all its conditions hold.
 * `holds` decides from verified facts; anything but true, such as an unknown type, refuses. */
export function delegationAllows({ delegation: { permission: p, conditions } }: AuthenticatedAssertion, requested: Permission,
  holds: (condition: Condition) => boolean | undefined): boolean {
  return p.rprv === requested.rprv && p.resource === requested.resource && p.operation === requested.operation
    && conditions.every(condition => holds(condition) === true);
}
