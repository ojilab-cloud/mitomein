import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { time } from './hyperv-direct.js';
import type { StoreDatabase } from './index.js';
import type { WebauthnActor } from './webauthn-registration.js';

export interface HypervUvScope {
  readonly humanId: string;
  readonly host: string;
  /** From verified host evidence, never from the guest's own statement. */
  readonly loginGeneration: string;
}
export interface CurrentHypervUv {
  /** The WebAuthn registration whose key verified the UV. */
  readonly registrationId: string;
  /** Issue time of the challenge that led to the UV. Its age counts from here. */
  readonly startedAt: number;
  readonly acceptedAt: number;
  readonly validUntil: number;
}
/** What the Human needs to recognize the request. The login generation is left out:
 * it is opaque and nothing on screen could be compared with it. */
export interface HypervUvAttempt {
  readonly id: string;
  readonly host: string;
  readonly guest: string;
  readonly vm: string;
  readonly osUser: string;
  readonly workload: string;
  readonly organizationId: number;
  readonly repositoryId: number;
  readonly createdAt: number;
  readonly expiresAt: number;
}
export interface SelectedHypervUvAttempt {
  readonly id: string;
  readonly registrationId: string;
  readonly credentialId: string;
  readonly publicKey: string;
  readonly challenge: string;
  readonly expiresAt: number;
}
const attemptLifetime = 600, uvLifetime = 86400, maxListed = 100;

/** Binds: now, now, now, human. Live attempts `a` of the Human whose permit `l`,
 * including its registrations and GitHub link, and whose WebAuthn registration still hold. */
const liveAttempt = `a.created_at <= ? AND a.expires_at > ? AND EXISTS (
  SELECT 1 FROM hyperv_direct_issuable l JOIN webauthn_current_registrations r ON r.human_id = l.human_id
  WHERE l.id = a.permit_id AND r.id = a.uv_registration_id AND l.valid_until > ? AND l.human_id = ?)`;
/** Binds: human, host, login generation. Accepted UV `v` whose registrations still hold;
 * the caller adds the times. */
const currentVerification = `hyperv_user_verifications v
  JOIN webauthn_current_registrations w ON w.id = v.uv_registration_id AND w.human_id = v.human_id
  JOIN hyperv_hosts h ON h.id = v.host_id AND h.human_id = v.human_id AND h.revoked_at IS NULL
  WHERE v.human_id = ? AND v.host_id = ? AND v.login_generation = ?`;
/** Binds: challenge, permit, human, host, guest, now x 4, human, host, login generation, now.
 * An unused challenge `c` whose permit `l` could still issue, for a login without UV,
 * and the Human's current WebAuthn registration `r`. */
const confirmable = `hyperv_direct_challenges c JOIN hyperv_direct_issuable l ON l.id = c.permit_id AND l.binding_id = c.binding_id
    AND l.github_user_id = c.github_user_id AND l.unlink_count = c.unlink_count
  JOIN webauthn_current_registrations r ON r.human_id = l.human_id
  WHERE c.challenge = ? AND l.id = ? AND l.human_id = ? AND l.host_id = ? AND l.guest_id = ?
    AND c.issued_at <= ? AND c.expires_at > ? AND l.valid_from <= ? AND l.valid_until > ?
    AND (SELECT count(*) FROM hyperv_direct_issuances i WHERE i.permit_id = l.id) < l.max_issuances
    AND NOT EXISTS (SELECT 1 FROM ${currentVerification} AND v.valid_until > ?)`;
/** Binds: login generation, now. */
const waiting = `EXISTS (SELECT 1 FROM hyperv_uv_attempts a WHERE a.permit_id = l.id AND a.login_generation = ?
  AND a.uv_registration_id = r.id AND a.expires_at > ?)`;
/** Binds: session, human, now. */
const liveSession = `EXISTS (SELECT 1 FROM human_sessions s WHERE s.id = ? AND s.human_id = ?
  AND s.kind = 'console' AND s.revoked_at IS NULL AND s.expires_at > ?)`;
const generation = (value: string): boolean => {
  try { return base64urlDecode(value).length === 32; } catch { return false; }
};

/** Normal UV per Human, host and login generation. Null is a definite refusal. A throw
 * means the outcome is unknown: read the current state again instead of retrying. */
export class HypervUserVerificationStore {
  constructor(private readonly db: StoreDatabase) {}

  /** The UV usable for a request on a challenge issued at `challengeIssuedAt`, or null
   * if there certainly is none. It must have been accepted in an earlier second, so the
   * candidates are fixed and repeated reads return the same one until it ends. This
   * does not show that the login still exists. */
  async verified(t: HypervUvScope & { readonly challengeIssuedAt: number; readonly now: number }): Promise<CurrentHypervUv | null> {
    if (!time(t.now) || !time(t.challengeIssuedAt) || t.challengeIssuedAt > t.now || !generation(t.loginGeneration)) throw new Error('Invalid UV scope');
    const { results } = await this.db.prepare(`SELECT v.uv_registration_id AS registrationId, v.started_at AS startedAt,
        v.accepted_at AS acceptedAt, v.valid_until AS validUntil
      FROM ${currentVerification} AND v.accepted_at < ? AND v.valid_until > ?
      ORDER BY v.valid_until DESC, v.id LIMIT 1`).bind(t.humanId, t.host, t.loginGeneration, t.challengeIssuedAt, t.now).all<CurrentHypervUv>();
    return results[0] ?? null;
  }

  /** Call only after verifying the guest's request and the host evidence for this
   * challenge, and after `verified` returned null. True: the challenge is consumed and
   * the Human has an attempt to confirm, either a new one or the one already waiting for
   * this permit, login and registration, whose deadline stays. No issuance is used up.
   * False: nothing changed. That includes a Human without a registered key, a permit
   * with no issuance left, and a login that has UV: a challenge issued no later than
   * that UV cannot use it, and needs a new request rather than another confirmation. */
  async requestConfirmation(t: HypervUvScope & { readonly challenge: string; readonly permitId: string; readonly guest: string;
    readonly now: number }): Promise<boolean> {
    const { now } = t;
    if (!time(now) || !generation(t.loginGeneration)) throw new Error('Invalid UV request');
    const binds = [t.challenge, t.permitId, t.humanId, t.host, t.guest, now, now, now, now,
      t.humanId, t.host, t.loginGeneration, now, t.loginGeneration, now];
    const created = await this.db.prepare(`INSERT INTO hyperv_uv_attempts
      (id, permit_id, login_generation, origin_challenge, origin_issued_at, created_at, expires_at, uv_registration_id)
      SELECT ?, l.id, ?, c.challenge, c.issued_at, ?, min(c.issued_at + ${attemptLifetime}, l.valid_until), r.id
      FROM ${confirmable} AND NOT ${waiting} RETURNING id`)
      .bind(random(), t.loginGeneration, now, ...binds).all();
    if (created.results.length === 1) return true;
    // Decided again in full: the waiting attempt may have ended since.
    const joined = await this.db.prepare(`DELETE FROM hyperv_direct_challenges WHERE challenge IN (
      SELECT c.challenge FROM ${confirmable} AND ${waiting}) RETURNING challenge`).bind(...binds).all();
    return joined.results.length === 1;
  }

  async list(humanId: string, now: number): Promise<HypervUvAttempt[]> {
    return (await this.db.prepare(`SELECT a.id, p.host_id AS host, p.guest_id AS guest, g.vm_id AS vm, g.os_user AS osUser, g.workload,
        p.organization_id AS organizationId, p.repository_id AS repositoryId, a.created_at AS createdAt, a.expires_at AS expiresAt
      FROM hyperv_uv_attempts a JOIN hyperv_direct_permits p ON p.id = a.permit_id JOIN hyperv_guests g ON g.id = p.guest_id
      WHERE ${liveAttempt} ORDER BY a.created_at DESC, a.id LIMIT ${maxListed}`)
      .bind(now, now, now, humanId).all<HypervUvAttempt>()).results;
  }

  /** The Human's explicit choice of one attempt. Fixes the session and a new WebAuthn
   * challenge, without extending the deadline. */
  async select(id: string, actor: WebauthnActor, now: number): Promise<SelectedHypervUvAttempt | null> {
    const { results } = await this.db.prepare(`UPDATE hyperv_uv_attempts AS a SET human_session_id = ?, assertion_challenge = ?
      WHERE a.id = ? AND ${liveAttempt} AND ${liveSession} RETURNING id`)
      .bind(actor.sessionId, random(), id, now, now, now, actor.humanId, actor.sessionId, actor.humanId, now).all();
    return results.length === 1 ? this.selected(id, actor, now) : null;
  }

  /** What the signature must match. `accept` checks all of it again. */
  async selected(id: string, actor: WebauthnActor, now: number): Promise<SelectedHypervUvAttempt | null> {
    const { results } = await this.db.prepare(`SELECT a.id, w.id AS registrationId, w.credential_id AS credentialId, w.public_key AS publicKey,
        a.assertion_challenge AS challenge, a.expires_at AS expiresAt
      FROM hyperv_uv_attempts a JOIN webauthn_current_registrations w ON w.id = a.uv_registration_id AND w.human_id = ?
      WHERE a.id = ? AND a.human_session_id = ? AND ${liveAttempt}`)
      .bind(actor.humanId, id, actor.sessionId, now, now, now, actor.humanId).all<SelectedHypervUvAttempt>();
    return results[0] ?? null;
  }

  /** Call only after verifying a UV signature by `verified.publicKey` over
   * `verified.challenge`. One statement checks everything, records the UV and its
   * audit, and ends the attempt. */
  async accept(verified: SelectedHypervUvAttempt, actor: WebauthnActor, now: number): Promise<{ readonly validUntil: number } | null> {
    const { results } = await this.db.prepare(`INSERT INTO hyperv_user_verifications
      (id, human_id, host_id, login_generation, uv_registration_id, human_session_id, started_at, accepted_at, valid_until)
      SELECT a.id, p.human_id, p.host_id, a.login_generation, w.id, a.human_session_id, a.origin_issued_at, ?, a.origin_issued_at + ${uvLifetime}
      FROM hyperv_uv_attempts a JOIN hyperv_direct_permits p ON p.id = a.permit_id
      JOIN webauthn_current_registrations w ON w.id = a.uv_registration_id AND w.human_id = p.human_id
      WHERE a.id = ? AND a.human_session_id = ? AND a.uv_registration_id = ? AND a.assertion_challenge = ?
        AND ${liveAttempt} AND ${liveSession}
      RETURNING valid_until AS validUntil`)
      .bind(now, verified.id, actor.sessionId, verified.registrationId, verified.challenge, now, now, now, actor.humanId,
        actor.sessionId, actor.humanId, now).all<{ validUntil: number }>();
    return results[0] ?? null;
  }
}

const random = (): string => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
