import { verifyMlDsa65 } from '@mitomein/http-message-signatures';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { daCapabilities, daString, daTime, readDaAssertion, matchesDaUse, withinDaScope, type DaVerificationTrust, type SignedAssertion } from './da-assertion.js';
import type { Capability, Evidence } from './policy.js';

export interface DaExchangeRequest {
  readonly audience: string;
  readonly delegatee: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
  readonly permissions: readonly Capability[];
  readonly expiresAt: number;
}
export interface DaPresentation {
  readonly signed: SignedAssertion;
  readonly nonce: string;
  readonly presenterJwk: Readonly<Record<string, unknown>>;
  readonly proof: ArrayBuffer;
  readonly request: DaExchangeRequest;
}
export interface DaExchangeLedger {
  /** Persist an unused verifier-generated nonce; collisions must fail, never overwrite. */
  create(nonce: string, audience: string, issuedAt: number, expiresAt: number): Promise<void>;
  /** Atomically consume the nonce and claim (issuer, delegationId). Check nonce
   * audience and [issuedAt, expiresAt) at now. Neither may already be used.
   * Claims survive restarts and must never be released after failures. */
  claim(input: { readonly nonce: string; readonly audience: string; readonly issuer: string;
    readonly delegationId: string; readonly now: number }): Promise<boolean>;
}
export type DaRevocation = 'confirmed' | 'unknown' | 'not-attempted';
export interface DaProviderResult<T> {
  readonly value: T;
  /** The trusted adapter derives this from the actual Provider response, including
   * all targets and implicit rights; never echo the request as evidence. */
  readonly observed: Evidence<{ readonly permissions: readonly Capability[]; readonly expiresAt: number }>;
  /** Confirm only a Provider-confirmed revocation of this issued credential. */
  readonly revoke?: () => Promise<'confirmed' | 'unknown'>;
}
export interface DaExchangePlan<T> {
  readonly permissions: readonly Capability[];
  readonly expiresAt: number;
  /** The trusted adapter must enforce precisely these effective rights/deadline. */
  readonly issue: () => Promise<DaProviderResult<T>>;
}
export interface DaExchangeConfig<T> {
  readonly trusted: DaVerificationTrust;
  readonly audience: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
  readonly ceiling: readonly Capability[];
  readonly expiresAt: number;
  readonly nonceTtl: number;
  readonly now: () => number;
  readonly ledger: DaExchangeLedger;
  /** Resolve ALL effective Provider rights before any irreversible action.
   * Uncertain scope, deadline or enforcement must return unavailable. */
  readonly prepare: (request: DaExchangeRequest) => Promise<Evidence<DaExchangePlan<T>>>;
}
export type DaExchangeResult<T> =
  | { readonly status: 'issued'; readonly value: T }
  | { readonly status: 'rejected'; readonly reason: 'binding' | 'proof' | 'scope' | 'expiry' | 'unenforceable' | 'used' }
  | { readonly status: 'unavailable' }
  | { readonly status: 'outcome-unknown'; readonly revocation: 'not-attempted' }
  | { readonly status: 'withheld'; readonly reason: 'provider-result' | 'expiry'; readonly revocation: DaRevocation };

const validRequest = (r: DaExchangeRequest): boolean => daString(r.audience) && daString(r.delegatee)
  && daString(r.recipient) && (r.useMode === 'direct' || r.useMode === 'proxy')
  && daCapabilities(r.permissions) && daTime(r.expiresAt);

/** Internal proof transcript; no public protocol or canonical JSON contract. */
export function daExchangeProofBytes(signed: SignedAssertion, nonce: string, request: DaExchangeRequest): Uint8Array<ArrayBuffer> {
  if (!daString(nonce) || !daString(signed) || !validRequest(request)) throw new Error('Invalid DA proof input');
  return new Uint8Array(new TextEncoder().encode(JSON.stringify(['mitomein-da-exchange-v2', nonce, signed, request])));
}

/** Independent verifier: no DA connection, session lookup, discovery or signing key. */
export function createDaExchangeVerifier<T>(input: DaExchangeConfig<T>): {
  challenge: () => Promise<{ readonly nonce: string; readonly expiresAt: number }>;
  exchange: (presentation: DaPresentation) => Promise<DaExchangeResult<T>>;
} {
  const config = { ...input, trusted: { issuer: input.trusted.issuer,
    keys: input.trusted.keys.map(key => ({ ...key })) }, ceiling: structuredClone(input.ceiling) };
  if (!daString(config.audience) || !daString(config.recipient) || !daString(config.trusted.issuer) || !daTime(config.expiresAt)
    || !daTime(config.nonceTtl) || config.nonceTtl === 0 || !daCapabilities(config.ceiling) || config.ceiling.length === 0
    || !['direct', 'proxy'].includes(config.useMode)) throw new Error('Invalid verifier configuration');
  const live = (now: number, start: number, end: number): boolean => daTime(now) && now >= start && now < end;
  return {
    async challenge() {
      const now = config.now();
      const expiresAt = Math.min(now + config.nonceTtl, config.expiresAt);
      if (!daTime(now) || !daTime(now + config.nonceTtl) || now >= expiresAt) throw new Error('Verifier deadline reached');
      const nonce = crypto.randomUUID();
      await config.ledger.create(nonce, config.audience, now, expiresAt);
      return { nonce, expiresAt };
    },
    async exchange(presentation) {
      // Snapshot before the first await: the proof, decisions and adapter receive
      // the same request even if its owner changes the original while verifying.
      const reject = (reason: Extract<DaExchangeResult<T>, { status: 'rejected' }>['reason']): DaExchangeResult<T> => ({ status: 'rejected', reason });
      try {
        const p = structuredClone(presentation);
        const { request: r, signed } = p;
        if (!validRequest(r) || !daString(signed) || !daString(p.nonce)
          || !(p.proof instanceof ArrayBuffer)) return reject('binding');
        const assertion = await readDaAssertion(signed, config.trusted);
        if (assertion === null) return reject('binding');
        const d = assertion.delegation;
        if (!d.id || !r.delegatee || r.audience !== config.audience || r.recipient !== config.recipient || r.useMode !== config.useMode) return reject('binding');
        const now = config.now();
        const end = Math.min(d.expiresAt, config.expiresAt, r.expiresAt);
        if (!daTime(r.expiresAt) || r.expiresAt > d.expiresAt || r.expiresAt > config.expiresAt || !live(now, d.issuedAt, end)) return reject('expiry');
        if (r.permissions.length === 0 || !withinDaScope(r.permissions, d.permissions) || !withinDaScope(r.permissions, config.ceiling)) return reject('scope');
        const jwk = p.presenterJwk;
        if (jwk['kty'] !== 'AKP' || jwk['alg'] !== 'ML-DSA-65' || typeof jwk['pub'] !== 'string' || 'priv' in jwk) return reject('proof');
        const ref = await jwkThumbprint(jwk);
        if (!matchesDaUse(assertion, { ...r, presenterKeyRef: ref, permissions: d.permissions }, now)) return reject('binding');
        const publicJwk = { kty: 'AKP', alg: 'ML-DSA-65', pub: jwk['pub'] };
        const key = await crypto.subtle.importKey('jwk', publicJwk, 'ML-DSA-65', false, ['verify']);
        if (!await verifyMlDsa65(key, new Uint8Array(p.proof), daExchangeProofBytes(signed, p.nonce, r))) return reject('proof');
        const resolved = await config.prepare(structuredClone(r));
        if (resolved.status !== 'verified') return reject('unenforceable');
        const plan = resolved.value;
        const effective = structuredClone({ permissions: plan.permissions, expiresAt: plan.expiresAt });
        const issue = plan.issue;
        if (!daCapabilities(effective.permissions) || effective.permissions.length === 0 || !withinDaScope(effective.permissions, r.permissions)
          || !withinDaScope(r.permissions, effective.permissions) || !daTime(effective.expiresAt)
          || effective.expiresAt > end) return reject('unenforceable');
        const claimTime = config.now();
        if (!live(claimTime, Math.max(now, d.issuedAt), Math.min(end, effective.expiresAt))) return reject('expiry');
        if (!await config.ledger.claim({ nonce: p.nonce, audience: config.audience, issuer: config.trusted.issuer, delegationId: d.id, now: claimTime })) return reject('used');
        // Claims are permanent, even if the Provider throws or the response is lost.
        // Recheck after storage latency; an expired claim is burned, not retried.
        const issueTime = config.now();
        if (!live(issueTime, claimTime, Math.min(end, effective.expiresAt))) return reject('expiry');
        let result: DaProviderResult<T>;
        try { result = await issue(); }
        catch { return { status: 'outcome-unknown', revocation: 'not-attempted' }; }
        let revoke: DaProviderResult<T>['revoke'];
        let reason: 'provider-result' | 'expiry' = 'provider-result';
        try {
          revoke = result.revoke;
          const observed = structuredClone(result.observed);
          if (observed.status === 'verified') {
            const actual = observed.value;
            if (daCapabilities(actual.permissions) && actual.permissions.length > 0
              && withinDaScope(actual.permissions, effective.permissions) && withinDaScope(effective.permissions, actual.permissions)
              && daTime(actual.expiresAt) && actual.expiresAt === effective.expiresAt) {
              reason = 'expiry';
              if (live(config.now(), issueTime, Math.min(end, actual.expiresAt))) return { status: 'issued', value: result.value };
            }
          }
        } catch { /* Malformed observations and clock failures never expose the value. */ }
        let revocation: DaRevocation = 'not-attempted';
        if (typeof revoke === 'function') {
          let timer: ReturnType<typeof setTimeout> | undefined;
          try {
            // Cleanup is best effort, not a substitute for pre-issuance enforcement.
            const outcome = await Promise.race([Promise.resolve().then(() => revoke!()),
              new Promise<'unknown'>(resolve => { timer = setTimeout(() => resolve('unknown'), 5000); })]);
            revocation = outcome === 'confirmed' ? 'confirmed' : 'unknown';
          } catch { revocation = 'unknown'; }
          finally { if (timer !== undefined) clearTimeout(timer); }
        }
        return { status: 'withheld', reason, revocation };
      } catch {
        // This includes a lost claim response: never proceed or issue on uncertainty.
        return { status: 'unavailable' };
      }
    },
  };
}
