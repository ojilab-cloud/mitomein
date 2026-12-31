import { base64urlDecode } from '@mitomein/base64url';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from './index.js';
import { hashCredential } from './login.js';

/** The Console session that authenticated this very request. */
export interface WebauthnActor {
  readonly humanId: string;
  readonly sessionId: string;
}
export interface NewWebauthnAttempt extends WebauthnActor {
  readonly id: string;
  readonly browserBindingHash: string;
  readonly challenge: string;
}
/** Identifies one attempt from the browser that started it. */
export interface WebauthnAttemptSelector extends WebauthnActor {
  readonly browserBindingHash: string;
}
/** Taken from a verified registration response. Both are canonical base64url. */
export interface WebauthnCredential {
  readonly credentialId: string;
  /** Uncompressed P-256 point. */
  readonly publicKey: string;
}
export interface WebauthnAuthorization {
  readonly stateHash: string;
  readonly nonce: string;
  readonly codeVerifier: string;
}
export interface ConsumedWebauthnAuthorization {
  readonly id: string;
  readonly humanId: string;
  readonly nonce: string;
  readonly codeVerifier: string;
}
export interface PendingWebauthnConfirmation extends WebauthnCredential {
  readonly id: string;
  readonly challenge: string;
  readonly expiresAt: number;
}
export interface CurrentWebauthnKey extends Record<'credentialId' | 'publicKey', Uint8Array> {
  readonly registrationId: string;
  readonly humanId: string;
}
const attemptLifetime = 600;
/** Binds: now. Expects `s` for human_sessions. */
const liveSession = `s.kind = 'console' AND s.revoked_at IS NULL AND s.expires_at > ? AND (SELECT count(*) FROM humans) = 1`;
/** Binds: now, now, now. Restricts webauthn_registration_attempts `a` to live attempts of live sessions. */
const liveAttempt = `a.started_at <= ? AND a.expires_at > ?
  AND EXISTS (SELECT 1 FROM human_sessions s WHERE s.id = a.human_session_id AND ${liveSession})`;
/** Binds: credential hash, key hash. A removed credential or key never returns. */
const unregistered = `NOT EXISTS (SELECT 1 FROM webauthn_registrations r
  WHERE r.revoked_at IS NULL OR r.credential_hash = ? OR r.public_key_hash = ?)`;

export async function webauthnKeyFingerprint(publicKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(base64urlDecode(publicKey)));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

/** Callers verify the request, the authenticator's responses and the ID token first.
 * Each method rechecks the session, attempt and time in the statement that decides.
 * Undefined, null and false are definite refusals. A throw means the outcome is
 * unconfirmed: read the current state again instead of retrying. */
export class WebauthnRegistrationStore {
  constructor(private readonly db: StoreDatabase) {}

  /** Attempts never replace each other: another browser's attempt has its own binding. */
  async begin(attempt: NewWebauthnAttempt, now: number): Promise<number | undefined> {
    const { results } = await this.db.prepare(`INSERT INTO webauthn_registration_attempts
      (id, human_session_id, browser_binding_hash, creation_challenge, started_at, expires_at)
      SELECT ?, s.id, ?, ?, ?, min(?, s.expires_at) FROM human_sessions s
      WHERE s.id = ? AND s.human_id = ? AND ${liveSession}
        AND NOT EXISTS (SELECT 1 FROM webauthn_registrations WHERE revoked_at IS NULL)
      RETURNING expires_at AS expiresAt`)
      .bind(attempt.id, attempt.browserBindingHash, attempt.challenge, now, now + attemptLifetime,
        attempt.sessionId, attempt.humanId, now).all<{ expiresAt: number }>();
    return results[0]?.expiresAt;
  }

  /** Fixes the key once, together with the authorization that is requested for it. */
  async fix(attempt: NewWebauthnAttempt, credential: WebauthnCredential, authorization: WebauthnAuthorization,
    now: number): Promise<number | undefined> {
    const { results } = await this.db.prepare(`UPDATE webauthn_registration_attempts AS a
      SET credential_id = ?, public_key = ?, state_hash = ?, nonce = ?, code_verifier = ?
      WHERE a.id = ? AND a.human_session_id = ? AND a.browser_binding_hash = ? AND a.creation_challenge = ?
        AND a.state_hash IS NULL AND ${liveAttempt} AND ${unregistered}
      RETURNING expires_at AS expiresAt`)
      .bind(credential.credentialId, credential.publicKey, authorization.stateHash, authorization.nonce, authorization.codeVerifier,
        attempt.id, attempt.sessionId, attempt.browserBindingHash, attempt.challenge, now, now, now,
        await hashCredential(credential.credentialId), await webauthnKeyFingerprint(credential.publicKey))
      .all<{ expiresAt: number }>();
    return results[0]?.expiresAt;
  }

  /** Spends the state before any code exchange. The callback may arrive without
   * the Strict session cookie, so the original session is found through the attempt. */
  async consume(stateHash: string, browserBindingHash: string, now: number): Promise<ConsumedWebauthnAuthorization | undefined> {
    const { results } = await this.db.prepare(`UPDATE webauthn_registration_attempts AS a SET state_consumed_at = ?
      WHERE a.state_hash = ? AND a.browser_binding_hash = ? AND a.state_consumed_at IS NULL AND ${liveAttempt}
      RETURNING id, (SELECT human_id FROM human_sessions WHERE id = human_session_id) AS humanId,
        nonce, code_verifier AS codeVerifier`)
      .bind(now, stateHash, browserBindingHash, now, now, now).all<ConsumedWebauthnAuthorization>();
    return results[0];
  }

  /** Records that the attempt's own Human completed its authorization. Registers nothing. */
  async authorize(id: string, humanId: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE webauthn_registration_attempts AS a
      SET authorized_at = ?, nonce = NULL, code_verifier = NULL
      WHERE a.id = ? AND a.state_consumed_at <= ? AND a.authorized_at IS NULL AND ${liveAttempt}
        AND EXISTS (SELECT 1 FROM human_sessions h WHERE h.id = a.human_session_id AND h.human_id = ?)
      RETURNING id`).bind(now, id, now, now, now, now, humanId).all();
    return results.length === 1;
  }

  /** A failed authorization can never be continued, so nothing of it is kept. */
  async discard(id: string): Promise<void> {
    await this.db.prepare('DELETE FROM webauthn_registration_attempts WHERE id = ?').bind(id).all();
  }

  /** Replaces the attempt's earlier challenge without extending its deadline. */
  async challenge(selector: WebauthnAttemptSelector, challenge: string, now: number): Promise<PendingWebauthnConfirmation | undefined> {
    const { results } = await this.db.prepare(`UPDATE webauthn_registration_attempts AS a SET assertion_challenge = ?
      WHERE a.human_session_id = ? AND a.browser_binding_hash = ? AND a.authorized_at IS NOT NULL AND ${liveAttempt}
      RETURNING id, credential_id AS credentialId, public_key AS publicKey, assertion_challenge AS challenge, expires_at AS expiresAt`)
      .bind(challenge, selector.sessionId, selector.browserBindingHash, now, now, now).all<PendingWebauthnConfirmation>();
    return results[0];
  }

  /** What the final signature must match. `register` checks all of it again. */
  async pending(id: string, selector: WebauthnAttemptSelector, now: number): Promise<PendingWebauthnConfirmation | undefined> {
    const { results } = await this.db.prepare(`SELECT id, credential_id AS credentialId, public_key AS publicKey,
        assertion_challenge AS challenge, expires_at AS expiresAt FROM webauthn_registration_attempts a
      WHERE a.id = ? AND a.human_session_id = ? AND a.browser_binding_hash = ? AND a.assertion_challenge IS NOT NULL AND ${liveAttempt}`)
      .bind(id, selector.sessionId, selector.browserBindingHash, now, now, now).all<PendingWebauthnConfirmation>();
    return results[0];
  }

  /** Call only after verifying a UV signature by `confirmed.publicKey` over `confirmed.challenge`.
   * One statement checks everything and records the registration, its audit and the attempt's end. */
  async register(confirmed: PendingWebauthnConfirmation, selector: WebauthnAttemptSelector, now: number): Promise<string | null> {
    const id = crypto.randomUUID(), credentialHash = await hashCredential(confirmed.credentialId);
    const keyHash = await webauthnKeyFingerprint(confirmed.publicKey);
    const { results } = await this.db.prepare(`INSERT INTO webauthn_registrations
      (id, human_id, credential_hash, public_key_hash, credential_id, public_key, created_at, created_session_id)
      SELECT ?, h.human_id, ?, ?, a.credential_id, a.public_key, ?, h.id
      FROM webauthn_registration_attempts a JOIN human_sessions h ON h.id = a.human_session_id
      WHERE a.id = ? AND h.id = ? AND h.human_id = ? AND a.browser_binding_hash = ? AND a.authorized_at IS NOT NULL
        AND a.assertion_challenge = ? AND a.credential_id = ? AND a.public_key = ? AND ${liveAttempt} AND ${unregistered}
      RETURNING id`)
      .bind(id, credentialHash, keyHash, now, confirmed.id, selector.sessionId, selector.humanId, selector.browserBindingHash,
        confirmed.challenge, confirmed.credentialId, confirmed.publicKey, now, now, now, credentialHash, keyHash).all();
    return results.length === 1 ? id : null;
  }

  /** Permanent. The same statement erases the credential ID and key. */
  async remove(registrationId: string, actor: WebauthnActor, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE webauthn_registrations SET revoked_at = ?, revoked_session_id = ?,
        credential_id = NULL, public_key = NULL
      WHERE id = ? AND human_id = ? AND revoked_at IS NULL AND created_at <= ?
        AND EXISTS (SELECT 1 FROM human_sessions s WHERE s.id = ? AND s.human_id = ? AND ${liveSession})
      RETURNING id`)
      .bind(now, actor.sessionId, registrationId, actor.humanId, now, actor.sessionId, actor.humanId, now).all();
    return results.length === 1;
  }

  async list(humanId: string): Promise<{ id: string; publicKey: string | null; createdAt: number; revokedAt: number | null }[]> {
    return (await this.db.prepare(`SELECT id, public_key AS publicKey, created_at AS createdAt, revoked_at AS revokedAt
      FROM webauthn_registrations WHERE human_id = ? AND (SELECT count(*) FROM humans) = 1 ORDER BY created_at, id`)
      .bind(humanId).all<{ id: string; publicKey: string | null; createdAt: number; revokedAt: number | null }>()).results;
  }

  /** The key to verify with, as of this read only. Whatever acts on the result must
   * join webauthn_current_registrations by this registration ID in its own
   * deciding statement; the key or credential ID alone does not identify it. */
  async resolve(humanId: string, registrationId: string): Promise<Evidence<CurrentWebauthnKey>> {
    try {
      const { results } = await this.db.prepare(`SELECT credential_id, public_key FROM webauthn_current_registrations
        WHERE id = ? AND human_id = ?`).bind(registrationId, humanId).all<{ credential_id: string; public_key: string }>();
      const row = results[0];
      if (row) return { status: 'verified', value: { registrationId, humanId,
        credentialId: base64urlDecode(row.credential_id), publicKey: base64urlDecode(row.public_key) } };
    } catch { /* A failed read is not evidence of a current registration. */ }
    return { status: 'unavailable', reason: 'Current registration unavailable' };
  }
}
