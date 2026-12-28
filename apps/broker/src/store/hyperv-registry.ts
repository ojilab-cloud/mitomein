import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import type { RegisteredHypervHost } from '../domain/hyperv-host-evidence.js';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from './index.js';
import { HypervEnrollmentStore, type HypervConfirmation, type HypervRemovalConfirmation } from './hyperv-enrollment.js';

export interface HypervHostEnrollment {
  readonly humanId: string;
  readonly publicKey: Uint8Array;
  /** Human checked the local TPM report on the physical host, not remote attestation. */
  readonly humanConfirmedHostTpmReport: true;
  /** Present only when the trusted Console verifier authenticated this confirmation. */
  readonly confirmation?: HypervConfirmation;
}
export interface HypervGuestEnrollment {
  readonly humanId: string;
  readonly host: string;
  readonly vm: string;
  /** Human-registered OS account identity bound to this guest key, not a
   * host-observed signer UID or process ID. */
  readonly osUser: string;
  readonly workload: string;
  readonly publicJwk: Readonly<{ kty: 'AKP'; alg: 'ML-DSA-65'; pub: string }>;
}
export interface HypervRemoval {
  readonly humanId: string;
  readonly kind: 'host' | 'guest';
  readonly id: string;
  readonly confirmation?: HypervRemovalConfirmation;
}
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
export interface CurrentHypervGuest extends HypervGuestEnrollment {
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

  static fromD1(db: D1Database, verifier: HypervRegistrationVerifier): HypervRegistry {
    // D1Database (without withSession) routes every operation to the primary.
    return new HypervRegistry(db, verifier);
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
      if (h.confirmation) {
        now = this.confirmationClock?.() ?? now;
        if (!time(now)) return null;
        await new HypervEnrollmentStore(this.db).register(id, h.humanId, base64urlEncode(point), h.confirmation, now);
        return id;
      }
      const result = await this.db.prepare(`INSERT INTO hyperv_hosts(id, human_id, public_key, created_at)
        SELECT ?, ?, ?, ? WHERE (SELECT count(*) FROM humans) = 1 AND EXISTS (SELECT 1 FROM humans WHERE id = ?)
        ON CONFLICT DO NOTHING RETURNING id`).bind(id, h.humanId, base64urlEncode(point), now, h.humanId).all<{ id: string }>();
      return result.results[0]?.id ?? null;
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
      const id = crypto.randomUUID();
      const result = await this.db.prepare(`INSERT INTO hyperv_guests
        (id, host_id, vm_id, os_user, workload, public_jwk, thumbprint, created_at)
        SELECT ?, h.id, ?, ?, ?, ?, ?, ? FROM hyperv_hosts h
        WHERE h.id = ? AND h.human_id = ? AND h.revoked_at IS NULL AND h.created_at <= ?
          AND (SELECT count(*) FROM humans) = 1
        ON CONFLICT DO NOTHING RETURNING id`).bind(id, g.vm, g.osUser, g.workload, JSON.stringify(jwk), thumbprint,
        now, g.host, g.humanId, now).all<{ id: string }>();
      return result.results[0]?.id ?? null;
    } catch { return null; }
  }

  async remove(candidate: unknown, now: number): Promise<boolean> {
    try {
      if (!time(now)) return false;
      const evidence = structuredClone(await this.verifier.verifyRemoval(structuredClone(candidate)));
      if (evidence.status !== 'verified') return false;
      const r = evidence.value;
      if (!nonempty(r.humanId) || !nonempty(r.id)) return false;
      if (r.confirmation) {
        if (r.kind !== 'host') return false;
        now = this.confirmationClock?.() ?? now;
        if (!time(now)) return false;
        await new HypervEnrollmentStore(this.db).remove(r.id, r.humanId, r.confirmation, now);
        return true;
      }
      const owner = r.kind === 'host' ? 'human_id = ?' : r.kind === 'guest'
        ? 'EXISTS (SELECT 1 FROM hyperv_hosts h WHERE h.id = hyperv_guests.host_id AND h.human_id = ?)' : null;
      if (!owner) return false;
      const table = r.kind === 'host' ? 'hyperv_hosts' : 'hyperv_guests';
      const result = await this.db.prepare(`UPDATE ${table} SET revoked_at = ?
        WHERE id = ? AND revoked_at IS NULL AND created_at <= ? AND ${owner}
          AND (SELECT count(*) FROM humans) = 1 RETURNING id`).bind(now, r.id, now, r.humanId).all();
      return result.results.length === 1;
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
    try {
      const result = await this.db.prepare(`SELECT g.vm_id, g.os_user, g.workload, g.public_jwk, g.thumbprint
        FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
        WHERE g.id = ? AND h.id = ? AND h.human_id = ? AND g.revoked_at IS NULL AND h.revoked_at IS NULL
          AND (SELECT count(*) FROM humans) = 1`).bind(id, host, humanId)
        .all<{ vm_id: string; os_user: string; workload: string; public_jwk: string; thumbprint: string }>();
      const row = result.results[0];
      if (!row) return unavailable();
      const publicJwk = JSON.parse(row.public_jwk) as HypervGuestEnrollment['publicJwk'];
      return { status: 'verified', value: Object.freeze({ id, humanId, host, vm: row.vm_id, osUser: row.os_user,
        workload: row.workload, publicJwk: Object.freeze(publicJwk), presenterKeyRef: row.thumbprint }) };
    } catch { return unavailable(); }
  }
}
