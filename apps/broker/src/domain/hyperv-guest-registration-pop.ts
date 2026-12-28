import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';

const possession = Symbol('Guest registration key possession only');
/** Not enrollment evidence. No Human authentication, approval, current host lookup,
 * challenge consumption, or authenticated host/VM association is performed here. */
export interface GuestRegistrationPoP {
  readonly [possession]: true;
  readonly host: string;
  readonly vm: string;
  readonly uid: number;
  readonly workload: string;
  readonly publicJwk: Readonly<{ kty: 'AKP'; alg: 'ML-DSA-65'; pub: string }>;
  readonly thumbprint: string;
}
/** Expected values come from the caller's challenge/registration context, not
 * from the packet. This internal prototype is intentionally not a registry verifier. */
export interface GuestRegistrationContext {
  readonly brokerOrigin: string;
  readonly challenge: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly host: string;
  readonly vm: string;
  readonly uid: number;
  readonly workload: string;
  readonly now: number;
}
function decode(value: unknown, length?: number): Uint8Array | undefined {
  if (typeof value !== 'string' || value.length > 16384) return undefined;
  const bytes = base64urlDecode(value);
  return base64urlEncode(bytes) === value && (length === undefined || bytes.length === length) ? bytes : undefined;
}
const integer = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const identifier = (v: unknown): v is string => typeof v === 'string' && /^[!-~]{1,256}$/.test(v);

export async function verifyGuestRegistrationPoP(packet: unknown, expected: GuestRegistrationContext): Promise<GuestRegistrationPoP | undefined> {
  try {
    // Copy the context before asynchronous crypto; it is not a validity lease.
    const e = { ...expected };
    const origin = new URL(e.brokerOrigin);
    if (origin.protocol !== 'https:' || origin.origin !== e.brokerOrigin
      || !decode(e.challenge, 32) || !integer(e.now) || !integer(e.issuedAt) || !integer(e.expiresAt)
      || e.issuedAt > e.now || e.expiresAt <= e.now || e.expiresAt <= e.issuedAt || e.expiresAt - e.issuedAt > 300
      || !integer(e.uid) || e.uid > 0xffffffff || ![e.host, e.vm, e.workload].every(identifier)) return undefined;
    if (packet === null || typeof packet !== 'object' || Array.isArray(packet)) return undefined;
    const p = packet as Record<string, unknown>;
    if (Object.keys(p).length !== 4 || !['payload', 'signature', 'uid', 'thumbprint'].every(k => Object.hasOwn(p, k))
      || p.uid !== e.uid || typeof p.thumbprint !== 'string') return undefined;
    const payload = decode(p.payload), signature = decode(p.signature, 3309);
    if (!payload || !signature) return undefined;
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload));
    if (!Array.isArray(parsed) || parsed.length !== 10) return undefined;
    const [domain, brokerOrigin, challenge, issuedAt, expiresAt, host, vm, uid, workload, pub]: unknown[] = parsed;
    if (domain !== 'mitomein-hyperv-guest-registration-v1' || brokerOrigin !== e.brokerOrigin || challenge !== e.challenge
      || issuedAt !== e.issuedAt || expiresAt !== e.expiresAt || host !== e.host || vm !== e.vm || uid !== e.uid
      || workload !== e.workload || !decode(pub, 1952) || typeof pub !== 'string') return undefined;
    const publicJwk = Object.freeze({ kty: 'AKP', alg: 'ML-DSA-65', pub } as const);
    const thumbprint = await jwkThumbprint(publicJwk);
    if (p.thumbprint !== thumbprint) return undefined;
    const key = await crypto.subtle.importKey('jwk', publicJwk, 'ML-DSA-65', false, ['verify']);
    if (!await crypto.subtle.verify('ML-DSA-65', key, new Uint8Array(signature), new Uint8Array(payload))) return undefined;
    return Object.freeze({ [possession]: true as const, host: e.host, vm: e.vm, uid: e.uid, workload: e.workload, publicJwk, thumbprint });
  } catch { return undefined; }
}
