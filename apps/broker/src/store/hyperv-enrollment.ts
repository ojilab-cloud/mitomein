import type { StoreDatabase } from './index.js';

export interface HypervConfirmation {
  readonly sessionId: string;
  readonly challengeHash: string;
  readonly payloadDigest: string;
}
export interface HypervRemovalConfirmation { readonly sessionId: string }

/** Shares the registry's verified mutation path; never accepts raw HTTP candidates. */
export class HypervEnrollmentStore {
  constructor(private readonly db: StoreDatabase) {}

  async challenge(hash: string, humanId: string, sessionId: string, issuedAt: number, expiresAt: number): Promise<void> {
    await this.db.prepare(`DELETE FROM hyperv_registration_challenges WHERE challenge_hash IN
      (SELECT challenge_hash FROM hyperv_registration_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 100)`)
      .bind(issuedAt).all();
    await this.db.prepare(`INSERT INTO hyperv_registration_challenges
      (challenge_hash,human_id,human_session_id,issued_at,expires_at) VALUES(?,?,?,?,?)`)
      .bind(hash, humanId, sessionId, issuedAt, expiresAt).all();
  }

  async matches(hash: string, humanId: string, sessionId: string, issuedAt: number, expiresAt: number, now: number): Promise<boolean> {
    return (await this.db.prepare(`SELECT challenge_hash FROM hyperv_registration_challenges
      WHERE challenge_hash = ? AND human_id = ? AND human_session_id = ? AND issued_at = ? AND expires_at = ?
        AND issued_at <= ? AND expires_at > ?`)
      .bind(hash, humanId, sessionId, issuedAt, expiresAt, now, now).all()).results.length === 1;
  }

  async register(id: string, humanId: string, publicKey: string, confirmation: HypervConfirmation, now: number): Promise<void> {
    if (!this.db.batch) throw new Error('Atomic registration unavailable');
    await this.db.batch([
      this.db.prepare(`INSERT INTO hyperv_hosts(id,human_id,public_key,created_at) VALUES(?,?,?,?)`)
        .bind(id, humanId, publicKey, now),
      this.db.prepare(`INSERT INTO hyperv_registration_actions
        (id,host_id,human_id,human_session_id,kind,occurred_at,payload_digest,challenge_hash,confirmation_version)
        VALUES(?,?,?,?,'register',?,?,?,'physical-tpm-fingerprint-v1')`)
        .bind(crypto.randomUUID(), id, humanId, confirmation.sessionId, now, confirmation.payloadDigest, confirmation.challengeHash),
    ]);
  }

  async remove(id: string, humanId: string, confirmation: HypervRemovalConfirmation, now: number): Promise<void> {
    await this.db.prepare(`INSERT INTO hyperv_registration_actions
      (id,host_id,human_id,human_session_id,kind,occurred_at,payload_digest,challenge_hash,confirmation_version)
      VALUES(?,?,?,?,'remove',?,NULL,NULL,'explicit-host-removal-v1')`)
      .bind(crypto.randomUUID(), id, humanId, confirmation.sessionId, now).all();
  }

  async hosts(humanId: string): Promise<{ id: string; publicKey: string; createdAt: number; revokedAt: number | null }[]> {
    return (await this.db.prepare(`SELECT id,public_key AS publicKey,created_at AS createdAt,revoked_at AS revokedAt
      FROM hyperv_hosts WHERE human_id = ? AND (SELECT count(*) FROM humans) = 1 ORDER BY created_at,id`)
      .bind(humanId).all<{ id: string; publicKey: string; createdAt: number; revokedAt: number | null }>()).results;
  }
}
