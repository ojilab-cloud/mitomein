import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import type { RegisteredHypervHost } from '../domain/hyperv-host-evidence.js';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from './index.js';
import { HypervEnrollmentStore, type HypervConfirmation, type HypervRemovalConfirmation } from './hyperv-enrollment.js';
import { HypervGuestEnrollmentStore, type HypervGuestConfirmation, type HypervGuestRemovalConfirmation } from './hyperv-guest-enrollment.js';

export interface HypervHostEnrollment {
  readonly humanId: string;
  readonly publicKey: Uint8Array;
  /** Human checked the local TPM report on the physical host, not remote attestation. */
  readonly humanConfirmedHostTpmReport: true;
  /** Authenticated by the trusted Console verifier. */
  readonly confirmation: HypervConfirmation;
}
export interface HypervGuestIdentity {
  readonly humanId: string;
  readonly host: string;
  readonly vm: string;
  /** Human-registered OS account identity bound to this guest key, not a
   * host-observed signer UID or process ID. */
  readonly osUser: string;
  readonly workload: string;
  readonly publicJwk: Readonly<{ kty: 'AKP'; alg: 'ML-DSA-65'; pub: string }>;
}
export interface HypervGuestEnrollment extends HypervGuestIdentity {
  readonly confirmation: HypervGuestConfirmation;
}
export type HypervRemoval = Readonly<{ humanId: string; id: string }> & (
  | Readonly<{ kind: 'host'; confirmation: HypervRemovalConfirmation }>
  | Readonly<{ kind: 'guest'; confirmation: HypervGuestRemovalConfirmation }>
);
/** Trusted authority, not an input parser. Host success requires the registered
 * Human's explicit approval and physical TPM protection of this exact key.
 * Guest success requires that Human's registered OS user/Workload/key mapping
 * and authenticated VM/key association with the exact parent registration ID.
 * It does not claim host-side observation of the signer's guest UID/process.
 * Removal requires the same Human's authenticated decision for this ID.
 * No production authority is supplied by this module. */
export interface HypervRegistrationVerifier {
  verifyHost(candidate: unknown): Promise<Evidence<HypervHostEnrollment>>;
  verifyGuest(candidate: unknown): Promise<Evidence<HypervGuestEnrollment>>;
  verifyRemoval(candidate: unknown): Promise<Evidence<HypervRemoval>>;
}
export interface CurrentHypervHost extends RegisteredHypervHost {
  readonly humanId: string;
}
export interface CurrentHypervGuest extends HypervGuestIdentity {
  readonly id: string;
  readonly presenterKeyRef: string;
}
const nonempty = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.trim() === v;
const time = (v: number): boolean => Number.isSafeInteger(v) && v >= 0;
const unavailable = <T>(): Evidence<T> => ({ status: 'unavailable', reason: 'Current registration unavailable' });

/** Internal D1 registration boundary. Never wire an untrusted verifier here.
 * All mutations pass the configured authority; no raw persistence API or upsert
 * is exposed. Resolutions are current snapshots, not leases or authorization. */
export class HypervRegistry {
  constructor(private readonly db: StoreDatabase, private readonly verifier: HypervRegistrationVerifier,
    private readonly confirmationClock?: () => number) {}

  static fromD1(db: D1Database, verifier: HypervRegistrationVerifier, confirmationClock?: () => number): HypervRegistry {
    // D1Database (without withSession) routes every operation to the primary.
    return new HypervRegistry(db, verifier, confirmationClock);
  }

  async registerHost(candidate: unknown, now: number): Promise<string | null> {
    try {
      if (!time(now)) return null;
      const evidence = structuredClone(await this.verifier.verifyHost(structuredClone(candidate)));
      if (evidence.status !== 'verified') return null;
      const h = evidence.value;
      if (!nonempty(h.humanId) || h.humanConfirmedHostTpmReport !== true || !(h.publicKey instanceof Uint8Array)
        || h.publicKey.length !== 65 || h.publicKey[0] !== 4) return null;
      const point = new Uint8Array(h.publicKey);
      await crypto.subtle.importKey('raw', point, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      const id = crypto.randomUUID();
      now = this.confirmationClock?.() ?? now;
      if (!time(now)) return null;
      await new HypervEnrollmentStore(this.db).register(id, h.humanId, base64urlEncode(point), h.confirmation, now);
      return id;
    } catch { return null; }
  }

  async registerGuest(candidate: unknown, now: number): Promise<string | null> {
    try {
      if (!time(now)) return null;
      const evidence = structuredClone(await this.verifier.verifyGuest(structuredClone(candidate)));
      if (evidence.status !== 'verified') return null;
      const g = evidence.value;
      if (![g.humanId, g.host, g.vm, g.osUser, g.workload].every(nonempty)
        || g.publicJwk?.kty !== 'AKP' || g.publicJwk.alg !== 'ML-DSA-65') return null;
      // Keep only public members; a verifier cannot accidentally persist secrets.
      const jwk = { kty: g.publicJwk.kty, alg: g.publicJwk.alg, pub: g.publicJwk.pub };
      const thumbprint = await jwkThumbprint(jwk);
      await crypto.subtle.importKey('jwk', jwk, 'ML-DSA-65', false, ['verify']);
      // Guest confirmations require a fresh commit clock, never the caller's
      // pre-crypto timestamp. The SQL action checks proof/session/parent atomically.
      if (!this.confirmationClock) return null;
      now = this.confirmationClock();
      if (!time(now) || !g.confirmation || now < g.confirmation.checkedAt || now >= g.confirmation.validUntil) return null;
      const id = crypto.randomUUID();
      await new HypervGuestEnrollmentStore(this.db).register(id, { ...g, publicJwk: jwk }, thumbprint, g.confirmation, now);
      return id;
    } catch { return null; }
  }

  async remove(candidate: unknown, now: number): Promise<boolean> {
    try {
      if (!time(now)) return false;
      const evidence = structuredClone(await this.verifier.verifyRemoval(structuredClone(candidate)));
      if (evidence.status !== 'verified') return false;
      const r = evidence.value;
      if (!nonempty(r.humanId) || !nonempty(r.id)) return false;
      if (r.kind === 'host') {
        now = this.confirmationClock?.() ?? now;
        if (!time(now)) return false;
        await new HypervEnrollmentStore(this.db).remove(r.id, r.humanId, r.confirmation, now);
        return true;
      }
      if (r.kind !== 'guest' || !this.confirmationClock) return false;
      now = this.confirmationClock();
      if (!time(now) || !r.confirmation || now < r.confirmation.checkedAt || now >= r.confirmation.validUntil) return false;
      await new HypervGuestEnrollmentStore(this.db).remove(r.id, r.humanId, r.confirmation, now);
      return true;
    } catch { return false; }
  }

  async resolveHost(humanId: string, host: string): Promise<Evidence<CurrentHypervHost>> {
    try {
      const result = await this.db.prepare(`SELECT public_key FROM hyperv_hosts
        WHERE id = ? AND human_id = ? AND revoked_at IS NULL AND (SELECT count(*) FROM humans) = 1`)
        .bind(host, humanId).all<{ public_key: string }>();
      const row = result.results[0];
      if (!row) return unavailable();
      return { status: 'verified', value: { host, humanId, publicKey: base64urlDecode(row.public_key) } };
    } catch { return unavailable(); }
  }

  async resolveGuest(humanId: string, host: string, id: string): Promise<Evidence<CurrentHypervGuest>> {
    const pair = await HypervRegistry.resolvePair(this.db, humanId, host, id);
    return pair.status === 'verified' ? { status: 'verified', value: pair.value.guest } : pair;
  }

  /** A single primary read, without granting the request verifier enrollment authority. */
  static async resolvePair(db: StoreDatabase, humanId: string, host: string, id: string): Promise<Evidence<{
    readonly host: CurrentHypervHost; readonly guest: CurrentHypervGuest;
  }>> {
    try {
      const result = await db.prepare(`SELECT h.public_key, g.vm_id, g.os_user, g.workload, g.public_jwk, g.thumbprint
        FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
        WHERE g.id = ? AND h.id = ? AND h.human_id = ? AND g.revoked_at IS NULL AND h.revoked_at IS NULL
          AND (SELECT count(*) FROM humans) = 1`).bind(id, host, humanId)
        .all<{ public_key: string; vm_id: string; os_user: string; workload: string; public_jwk: string; thumbprint: string }>();
      const row = result.results[0];
      if (!row) return unavailable();
      const publicJwk = JSON.parse(row.public_jwk) as HypervGuestIdentity['publicJwk'];
      return { status: 'verified', value: {
        host: { humanId, host, publicKey: base64urlDecode(row.public_key) },
        guest: Object.freeze({ id, humanId, host, vm: row.vm_id, osUser: row.os_user,
          workload: row.workload, publicJwk: Object.freeze(publicJwk), presenterKeyRef: row.thumbprint }),
      } };
    } catch { return unavailable(); }
  }
}
