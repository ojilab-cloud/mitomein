import type { StoreDatabase } from './index.js';
import { MAINTENANCE_BATCH_SIZE } from './maintenance.js';

/** Values taken from a presentation whose signature, binding and times are already verified. */
export interface VerifiedPresentation {
  readonly audience: string;
  readonly presenterKeyThumbprint: string;
  readonly nonce: string;
  /** Signed expiry of the proof of possession, in Unix seconds. */
  readonly expiresAt: number;
}

/** All verifiers of an audience must share this database. Restoring an older copy
 * loses records: stop accepting until every proof signed before the restore expires. */
export class PresentationReplayStore {
  constructor(private readonly db: StoreDatabase) {}

  /** Proceed only on true. False is a replay, or a proof too old to tell apart from one.
   * An exception leaves the outcome unknown: reject, and never retry automatically.
   * Records are not released when later processing fails. */
  // The insert trigger in 0016 also refuses anything at or below the deletion floor.
  async consume(p: VerifiedPresentation): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO presentation_replays
      (audience, presenter_key_thumbprint, nonce, expires_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT DO NOTHING RETURNING nonce`)
      .bind(p.audience, p.presenterKeyThumbprint, p.nonce, p.expiresAt).all();
    return results.length === 1;
  }

  /** Delete a bounded batch of expired records; now is trusted Unix time in seconds.
   * The floor is committed before any deletion, so a verifier whose clock is behind
   * this one cannot accept a deleted request again. A fast clock can only cause
   * rejections, and D1's own clock bounds how far it can move the floor. */
  async prune(now: number): Promise<void> {
    await this.db.prepare(`UPDATE presentation_replay_floor SET expired_through = MIN(?, unixepoch())
      WHERE expired_through < MIN(?, unixepoch())`).bind(now, now).all();
    await this.db.prepare(`DELETE FROM presentation_replays
      WHERE (audience, presenter_key_thumbprint, nonce) IN (
        SELECT audience, presenter_key_thumbprint, nonce FROM presentation_replays
        WHERE expires_at <= (SELECT expired_through FROM presentation_replay_floor)
        ORDER BY expires_at LIMIT ?
      )`).bind(MAINTENANCE_BATCH_SIZE).all();
  }
}
