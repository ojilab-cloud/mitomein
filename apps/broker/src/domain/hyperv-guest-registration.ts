import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import type { ConsoleSession } from '../store/login.js';
import { HypervGuestEnrollmentStore } from '../store/hyperv-guest-enrollment.js';
import type { HypervRegistrationVerifier, HypervRegistry } from '../store/hyperv-registry.js';
import { matchGuestRegistrationObservation } from './hyperv-guest-observation.js';
import { hypervDigest } from './hyperv-registration.js';
import { exactKeys, isObject } from './request-content.js';

export interface HypervGuestTarget {
  readonly host: string;
  readonly vm: string;
  readonly uid: number;
  readonly workload: string;
  /** Independently obtained, full case-sensitive thumbprint; never packet-derived. */
  readonly thumbprint: string;
}
export interface HypervGuestChallenge {
  readonly brokerOrigin: string;
  readonly challenge: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}
const time = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
function target(value: unknown): HypervGuestTarget | undefined {
  if (!isObject(value) || !exactKeys(value, ['host', 'vm', 'uid', 'workload', 'thumbprint'])
    || ![value.host, value.vm, value.workload].every(v => typeof v === 'string' && /^[!-~]{1,256}$/.test(v))
    || !time(value.uid) || value.uid > 0xffffffff || typeof value.thumbprint !== 'string') return undefined;
  const bytes = base64urlDecode(value.thumbprint);
  if (bytes.length !== 32 || base64urlEncode(bytes) !== value.thumbprint) return undefined;
  return { host: value.host as string, vm: value.vm as string, uid: value.uid,
    workload: value.workload as string, thumbprint: value.thumbprint };
}
async function targetDigest(origin: string, t: HypervGuestTarget): Promise<string> {
  return hypervDigest(new TextEncoder().encode(JSON.stringify([
    'mitomein-hyperv-guest-target-v1', origin, t.host, t.vm, t.uid, t.workload, t.thumbprint,
  ])));
}

/** Internal authority for an already authenticated Console session, not an HTTP
 * authenticator. No router is wired. The caller owns Cookie/CSRF authentication;
 * current session/owner checks are repeated here and atomically at persistence. */
export function createHypervGuestRegistrationVerifier(context: {
  readonly session: ConsoleSession;
  readonly origin: string;
  readonly now: () => number;
  readonly store: HypervGuestEnrollmentStore;
  readonly registry: Pick<HypervRegistry, 'resolveHost'>;
}): HypervRegistrationVerifier & { challenge(candidate: unknown): Promise<HypervGuestChallenge | undefined> } {
  const { origin, now: clock, store, registry } = context;
  const session = { ...context.session };
  const unavailable = () => ({ status: 'unavailable', reason: 'Guest registration not confirmed' } as const);
  const configured = () => new URL(origin).protocol === 'https:' && new URL(origin).origin === origin;
  return {
    async challenge(candidate) {
      try {
        const t = target(structuredClone(candidate)), issuedAt = clock();
        if (!configured() || !t || !time(issuedAt) || !time(session.expiresAt)) return undefined;
        const expiresAt = Math.min(issuedAt + 300, session.expiresAt);
        if (expiresAt <= issuedAt || !await store.activeSession(session.humanId, session.id, issuedAt)) return undefined;
        const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
        const hash = await hypervDigest(new TextEncoder().encode(challenge)), digest = await targetDigest(origin, t);
        const now = clock();
        if (!time(now) || now < issuedAt || now >= expiresAt) return undefined;
        await store.challenge(hash, session.humanId, session.id, t.host, digest, issuedAt, expiresAt);
        return { brokerOrigin: origin, challenge, issuedAt, expiresAt };
      } catch { return undefined; }
    },
    async verifyHost() { return unavailable(); },
    async verifyGuest(candidate) {
      try {
        const c: unknown = structuredClone(candidate), now = clock();
        if (!configured() || !time(now) || !isObject(c)
          || !exactKeys(c, ['target', 'challenge', 'issuedAt', 'expiresAt', 'pop', 'observation', 'confirmed'])
          || c.confirmed !== true || typeof c.challenge !== 'string' || !time(c.issuedAt) || !time(c.expiresAt)
          || c.expiresAt > session.expiresAt || !isObject(c.observation)
          || !exactKeys(c.observation, ['payload', 'signature'])
          || !(c.observation.payload instanceof Uint8Array) || !(c.observation.signature instanceof Uint8Array)) return unavailable();
        const observation = { payload: new Uint8Array(c.observation.payload), signature: new Uint8Array(c.observation.signature) };
        const t = target(c.target);
        if (!t || !await store.activeSession(session.humanId, session.id, now)) return unavailable();
        const hash = await hypervDigest(new TextEncoder().encode(c.challenge)), digest = await targetDigest(origin, t);
        if (!await store.matches(hash, session.humanId, session.id, t.host, digest, c.issuedAt, c.expiresAt, now)) return unavailable();
        const result = await matchGuestRegistrationObservation({ pop: c.pop, observation,
          target: { ...t, humanId: session.humanId, brokerOrigin: origin, challenge: c.challenge,
            issuedAt: c.issuedAt, expiresAt: c.expiresAt } }, { registry, now: clock });
        if (!result || result.checkedAt < now) return unavailable();
        return { status: 'verified', value: { humanId: session.humanId, host: result.host, vm: result.vm,
          osUser: String(result.uid), workload: result.workload, publicJwk: result.publicJwk,
          confirmation: { sessionId: session.id, challengeHash: hash, targetDigest: digest,
            popDigest: result.popDigest, observationDigest: result.observationDigest,
            checkedAt: result.checkedAt, validUntil: Math.min(result.validUntil, session.expiresAt) } } };
      } catch { return unavailable(); }
    },
    async verifyRemoval(candidate) {
      try {
        const c: unknown = structuredClone(candidate), now = clock();
        if (!configured() || !time(now) || now >= session.expiresAt || !isObject(c)
          || !exactKeys(c, ['id', 'confirmed']) || c.confirmed !== true
          || typeof c.id !== 'string' || !/^[a-f0-9-]{36}$/.test(c.id)
          || !await store.activeSession(session.humanId, session.id, now)) return unavailable();
        return { status: 'verified', value: { kind: 'guest', humanId: session.humanId, id: c.id,
          confirmation: { sessionId: session.id, checkedAt: now, validUntil: session.expiresAt } } };
      } catch { return unavailable(); }
    },
  };
}
