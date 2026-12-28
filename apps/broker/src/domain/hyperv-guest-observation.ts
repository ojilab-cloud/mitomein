import type { HypervRegistry } from '../store/hyperv-registry.js';
import { verifyGuestRegistrationPoP, type GuestRegistrationContext } from './hyperv-guest-registration-pop.js';
import { hypervDigest } from './hyperv-registration.js';

const matched = Symbol('Guest registration observation match only');
/** Not enrollment authority, runtime attestation, or a validity lease. The caller
 * must authenticate/confirm the Human and atomically recheck the session, parent,
 * challenge, target and expiry when persisting and consuming the challenge. */
export interface GuestRegistrationObservationMatch {
  readonly [matched]: true;
  readonly kind: 'guest-registration-observation-match';
  readonly humanId: string;
  readonly host: string;
  readonly vm: string;
  readonly uid: number;
  readonly workload: string;
  readonly thumbprint: string;
  readonly publicJwk: Readonly<{ kty: 'AKP'; alg: 'ML-DSA-65'; pub: string }>;
  readonly popDigest: string;
  readonly observationDigest: string;
  readonly observedAt: number;
  readonly checkedAt: number;
  /** Earliest proof deadline; never permission to skip a commit-time check. */
  readonly validUntil: number;
}
export interface GuestRegistrationObservationTarget extends Omit<GuestRegistrationContext, 'now'> {
  readonly humanId: string;
  /** Full, case-sensitive thumbprint independently obtained by the Human. */
  readonly thumbprint: string;
}
export interface GuestRegistrationHostPacket {
  readonly payload: Uint8Array;
  /** P-256 ECDSA/SHA-256, P1363 r || s. */
  readonly signature: Uint8Array;
}
const time = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/** Non-connected registration-only composition over #144 and current host lookup.
 * Expected target and fingerprint must not be inferred from the received packets.
 * Host success asserts socket/inventory VM observation, never guest UID/process
 * observation or exclusion of relaying by a process in the observed VM. */
export async function matchGuestRegistrationObservation(input: {
  readonly pop: unknown;
  readonly observation: GuestRegistrationHostPacket;
  readonly target: GuestRegistrationObservationTarget;
}, deps: { readonly registry: Pick<HypervRegistry, 'resolveHost'>; readonly now: () => number }):
Promise<GuestRegistrationObservationMatch | undefined> {
  try {
    // One snapshot precedes every async operation, including the digest of the
    // exact canonical PoP strings. Never reread caller-owned packet properties.
    const { pop: packet, observation, target } = structuredClone(input);
    const now = deps.now();
    if (!time(now) || typeof target.humanId !== 'string' || !target.humanId.trim()
      || typeof target.thumbprint !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(target.thumbprint)
      || !(observation.payload instanceof Uint8Array) || observation.payload.length > 4096
      || !(observation.signature instanceof Uint8Array) || observation.signature.length !== 64) return undefined;
    // structuredClone retains shared backing stores; private copies also isolate
    // Uint8Arrays backed by SharedArrayBuffer before the first await.
    const payload = new Uint8Array(observation.payload), signature = new Uint8Array(observation.signature);
    const pop = await verifyGuestRegistrationPoP(packet, { ...target, now });
    if (!pop || pop.thumbprint !== target.thumbprint) return undefined;
    // #144 has accepted the exact object shape and canonical base64url strings.
    const canonical = packet as { payload: string; signature: string };
    const popDigest = await hypervDigest(new TextEncoder().encode(JSON.stringify([
      'mitomein-hyperv-guest-pop-digest-v1', canonical.payload, canonical.signature,
    ])));
    const current = await deps.registry.resolveHost(target.humanId, target.host);
    if (current.status !== 'verified' || current.value.humanId !== target.humanId || current.value.host !== target.host) return undefined;
    const point = new Uint8Array(current.value.publicKey);
    if (point.length !== 65 || point[0] !== 4) return undefined;
    const key = await crypto.subtle.importKey('raw', point, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key,
      signature, payload)) return undefined;
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload));
    if (!Array.isArray(parsed) || parsed.length !== 8) return undefined;
    const [domain, origin, host, vm, challenge, digest, observedAt, validUntil]: unknown[] = parsed;
    if (domain !== 'mitomein-hyperv-guest-observation-v1' || origin !== target.brokerOrigin
      || host !== target.host || vm !== target.vm || challenge !== target.challenge || digest !== popDigest
      || !time(observedAt) || !time(validUntil) || observedAt < target.issuedAt || observedAt > now
      || validUntil <= observedAt || validUntil > observedAt + 300 || validUntil > target.expiresAt) return undefined;
    const observationDigest = await hypervDigest(payload);
    const deadline = Math.min(target.expiresAt, validUntil);
    const checkedAt = deps.now();
    if (!time(checkedAt) || checkedAt < now || checkedAt >= deadline) return undefined;
    return Object.freeze({ [matched]: true as const, kind: 'guest-registration-observation-match',
      humanId: target.humanId, host: pop.host, vm: pop.vm, uid: pop.uid, workload: pop.workload,
      thumbprint: pop.thumbprint, publicJwk: pop.publicJwk, popDigest, observationDigest,
      observedAt, checkedAt, validUntil: deadline });
  } catch { return undefined; }
}
