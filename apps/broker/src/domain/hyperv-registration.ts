import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import type { ConsoleSession } from '../store/login.js';
import { HypervEnrollmentStore } from '../store/hyperv-enrollment.js';
import type { HypervRegistrationVerifier } from '../store/hyperv-registry.js';
import { exactKeys, isObject } from './request-content.js';

export const HYPERV_REGISTRATION_DOMAIN = 'mitomein-hyperv-host-registration-v1';
/** Local Windows assertions, not independent TPM attestation or Human consent.
 * Order: version, provider, hardware, TPM version, PCP name obtained, machine key,
 * export policy, key usage (sign only), dedicated service access verified. */
export const HYPERV_PROTECTION_REPORT = Object.freeze([
  'windows-pcp-tpm2-v1', 'Microsoft Platform Crypto Provider', true, 2, true, true, 0, 2, true,
] as const);
export async function hypervDigest(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}
function decode(value: unknown, maximum: number): Uint8Array | undefined {
  if (typeof value !== 'string' || value.length > maximum) return undefined;
  try {
    const bytes = base64urlDecode(value);
    return base64urlEncode(bytes) === value ? bytes : undefined;
  } catch { return undefined; }
}

/** The authenticated context is supplied by the handler, never by candidate fields. */
export function createHypervRegistrationVerifier(context: {
  session: ConsoleSession; origin: string; now: number; store: HypervEnrollmentStore;
}): HypervRegistrationVerifier {
  const { session: source, origin, now, store } = context;
  const session = { ...source };
  const unavailable = () => ({ status: 'unavailable', reason: 'Host registration not confirmed' } as const);
  return {
    async verifyHost(candidate) {
      try {
        if (!isObject(candidate) || !exactKeys(candidate, ['payload', 'signature', 'fingerprint', 'confirmedPhysicalTpm'])
          || candidate.confirmedPhysicalTpm !== true || typeof candidate.fingerprint !== 'string'
          || !/^[a-f0-9]{64}$/.test(candidate.fingerprint)) return unavailable();
        const payload = decode(candidate.payload, 8192), signature = decode(candidate.signature, 86);
        if (!payload || signature?.length !== 64 || session.expiresAt <= now) return unavailable();
        const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload));
        if (!Array.isArray(parsed) || parsed.length !== 7) return unavailable();
        const [domain, brokerOrigin, challenge, issuedAt, expiresAt, encodedPoint, report]: unknown[] = parsed;
        if (domain !== HYPERV_REGISTRATION_DOMAIN || brokerOrigin !== origin
          || typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)
          || typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || issuedAt > now
          || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= now
          || expiresAt <= issuedAt || expiresAt > issuedAt + 300 || expiresAt > session.expiresAt
          || !Array.isArray(report) || report.length !== HYPERV_PROTECTION_REPORT.length
          || !HYPERV_PROTECTION_REPORT.every((value, index) => report[index] === value)) return unavailable();
        const publicKey = decode(encodedPoint, 87);
        if (publicKey?.length !== 65 || publicKey[0] !== 4 || await hypervDigest(publicKey) !== candidate.fingerprint) return unavailable();
        const key = await crypto.subtle.importKey('raw', new Uint8Array(publicKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
        if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(signature), new Uint8Array(payload))) return unavailable();
        const challengeHash = await hypervDigest(new TextEncoder().encode(challenge));
        if (!await store.matches(challengeHash, session.humanId, session.id, issuedAt, expiresAt, now)) return unavailable();
        return { status: 'verified', value: { humanId: session.humanId, publicKey, humanConfirmedHostTpmReport: true,
          confirmation: { sessionId: session.id, challengeHash, payloadDigest: await hypervDigest(payload) } } };
      } catch { return unavailable(); }
    },
    async verifyGuest() { return unavailable(); },
    async verifyRemoval(candidate) {
      if (!isObject(candidate) || !exactKeys(candidate, ['id', 'confirmed']) || candidate.confirmed !== true
        || typeof candidate.id !== 'string' || !/^[a-f0-9-]{36}$/.test(candidate.id) || session.expiresAt <= now) return unavailable();
      return { status: 'verified', value: { humanId: session.humanId, kind: 'host', id: candidate.id,
        confirmation: { sessionId: session.id } } };
    },
  };
}
