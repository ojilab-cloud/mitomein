import type { HypervGuestIdentity } from './hyperv-registry.js';
import type { StoreDatabase } from './index.js';

export interface HypervGuestConfirmation {
  readonly sessionId: string;
  readonly challengeHash: string;
  readonly targetDigest: string;
  readonly popDigest: string;
  readonly observationDigest: string;
  readonly checkedAt: number;
  readonly validUntil: number;
}
export interface HypervGuestRemovalConfirmation {
  readonly sessionId: string;
  readonly checkedAt: number;
  readonly validUntil: number;
}
/** Verified enrollment persistence only; no public candidate or authority lookup. */
export class HypervGuestEnrollmentStore {
  constructor(private readonly db: StoreDatabase) {}

  async activeSession(humanId: string, sessionId: string, now: number): Promise<boolean> {
    return (await this.db.prepare(`SELECT id FROM human_sessions WHERE id = ? AND human_id = ?
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > ? AND (SELECT count(*) FROM humans) = 1`)
      .bind(sessionId, humanId, now).all()).results.length === 1;
  }

  async challenge(hash: string, humanId: string, sessionId: string, host: string, targetDigest: string,
    issuedAt: number, expiresAt: number): Promise<void> {
    await this.db.prepare(`DELETE FROM hyperv_guest_challenges WHERE challenge_hash IN
      (SELECT challenge_hash FROM hyperv_guest_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 100)`)
      .bind(issuedAt).all();
    await this.db.prepare(`INSERT INTO hyperv_guest_challenges
      (challenge_hash,human_id,human_session_id,host_id,target_digest,issued_at,expires_at) VALUES(?,?,?,?,?,?,?)`)
      .bind(hash, humanId, sessionId, host, targetDigest, issuedAt, expiresAt).all();
  }

  async matches(hash: string, humanId: string, sessionId: string, host: string, targetDigest: string,
    issuedAt: number, expiresAt: number, now: number): Promise<boolean> {
    return (await this.db.prepare(`SELECT challenge_hash FROM hyperv_guest_challenges
      WHERE challenge_hash = ? AND human_id = ? AND human_session_id = ? AND host_id = ? AND target_digest = ?
        AND issued_at = ? AND expires_at = ? AND issued_at <= ? AND expires_at > ?`)
      .bind(hash, humanId, sessionId, host, targetDigest, issuedAt, expiresAt, now, now).all()).results.length === 1;
  }

  async register(id: string, guest: HypervGuestIdentity, thumbprint: string, confirmation: HypervGuestConfirmation, now: number): Promise<void> {
    if (!this.db.batch) throw Error('Atomic guest registration unavailable');
    await this.db.batch([
      this.db.prepare(`INSERT INTO hyperv_guests
        (id,host_id,vm_id,os_user,workload,public_jwk,thumbprint,created_at) VALUES(?,?,?,?,?,?,?,?)`)
        .bind(id, guest.host, guest.vm, guest.osUser, guest.workload, JSON.stringify(guest.publicJwk), thumbprint, now),
      this.db.prepare(`INSERT INTO hyperv_guest_actions
        (id,guest_id,human_id,human_session_id,kind,occurred_at,challenge_hash,target_digest,pop_digest,
          observation_digest,checked_at,valid_until,confirmation_version)
        VALUES(?,?,?,?,'register',?,?,?,?,?,?,?,'guest-fingerprint-pop-observation-v1')`)
        .bind(crypto.randomUUID(), id, guest.humanId, confirmation.sessionId, now, confirmation.challengeHash,
          confirmation.targetDigest, confirmation.popDigest, confirmation.observationDigest, confirmation.checkedAt, confirmation.validUntil),
    ]);
  }

  async remove(id: string, humanId: string, confirmation: HypervGuestRemovalConfirmation, now: number): Promise<void> {
    await this.db.prepare(`INSERT INTO hyperv_guest_actions
      (id,guest_id,human_id,human_session_id,kind,occurred_at,checked_at,valid_until,confirmation_version)
      VALUES(?,?,?,?,'remove',?,?,?,'explicit-guest-removal-v1')`)
      .bind(crypto.randomUUID(), id, humanId, confirmation.sessionId, now, confirmation.checkedAt, confirmation.validUntil).all();
  }
}
