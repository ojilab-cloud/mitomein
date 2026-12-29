import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from './index.js';
import { hashCredential } from './login.js';

export interface WebauthnActor {
  readonly humanId: string;
  /** The Console session that authenticated this very request. */
  readonly sessionId: string;
}
export interface VerifiedWebauthnRegistration extends WebauthnActor {
  /** Read from the verified response's client data, never from a separate field. */
  readonly challenge: string;
  readonly credentialId: Uint8Array;
  /** Uncompressed P-256 point taken from the verified authenticator data. */
  readonly publicKey: Uint8Array;
}
export interface VerifiedWebauthnRemoval extends WebauthnActor {
  readonly registrationId: string;
}
/** Trusted verification, not input parsing. Each method must authenticate the
 * Console session and the Human's decision for that exact operation, including
 * cross-site request checks. `registration` must also have verified the
 * authenticator response under the RP's accepted policy. The store cannot detect
 * an implementation that skips this. No product implementation exists. */
export interface WebauthnRegistrationAuthority {
  challenge(candidate: unknown): Promise<Evidence<WebauthnActor>>;
  registration(candidate: unknown): Promise<Evidence<VerifiedWebauthnRegistration>>;
  removal(candidate: unknown): Promise<Evidence<VerifiedWebauthnRemoval>>;
}
export interface CurrentWebauthnKey {
  readonly registrationId: string;
  readonly humanId: string;
  readonly credentialId: Uint8Array;
  readonly publicKey: Uint8Array;
}
const challengeLifetime = 300;
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.trim() === v;
const time = (v: number): boolean => Number.isSafeInteger(v) && v >= 0;
/** Binds: session ID, Human ID, now. */
const liveSession = `s.id = ? AND s.human_id = ? AND s.kind = 'console' AND s.revoked_at IS NULL
  AND s.expires_at > ? AND (SELECT count(*) FROM humans) = 1`;

/** Internal #191 trial. The schema is supplied by tests, not by product migrations.
 * A registration is an identity, not user verification or permission to delegate.
 * Null and false mean a definite refusal. A throw means the outcome is unconfirmed:
 * read the current state again instead of retrying. */
export class WebauthnRegistrationStore {
  /** The clock is read after verification, so slow verification cannot extend a deadline. */
  constructor(private readonly db: StoreDatabase, private readonly authority: WebauthnRegistrationAuthority,
    private readonly clock: () => number) {}

  /** Replaces this session's earlier unused challenge. */
  async challenge(candidate: unknown): Promise<{ readonly challenge: string; readonly expiresAt: number } | null> {
    const confirmed = structuredClone(await this.authority.challenge(candidate));
    if (confirmed.status !== 'verified') return null;
    const { humanId, sessionId } = confirmed.value, now = this.clock();
    if (!text(humanId) || !text(sessionId) || !time(now)) return null;
    // Expired rows grant nothing; bounded cleanup only limits retention.
    await this.db.prepare(`DELETE FROM webauthn_registration_challenges WHERE human_session_id IN
      (SELECT human_session_id FROM webauthn_registration_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 100)`)
      .bind(now).all();
    const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const { results } = await this.db.prepare(`INSERT INTO webauthn_registration_challenges
      (human_session_id, challenge_hash, issued_at, expires_at)
      SELECT s.id, ?, ?, min(?, s.expires_at) FROM human_sessions s WHERE ${liveSession}
      ON CONFLICT (human_session_id) DO UPDATE SET challenge_hash = excluded.challenge_hash,
        issued_at = excluded.issued_at, expires_at = excluded.expires_at
      RETURNING expires_at`)
      .bind(await hashCredential(challenge), now, now + challengeLifetime, sessionId, humanId, now)
      .all<{ expires_at: number }>();
    return results[0] ? { challenge, expiresAt: results[0].expires_at } : null;
  }

  /** One statement checks the session, Human and challenge, and records the
   * registration, its audit and the challenge's consumption. */
  async register(candidate: unknown): Promise<string | null> {
    const confirmed = structuredClone(await this.authority.registration(candidate));
    if (confirmed.status !== 'verified') return null;
    const r = confirmed.value;
    if (![r.humanId, r.sessionId, r.challenge].every(text)
      || !(r.credentialId instanceof Uint8Array) || r.credentialId.length < 1 || r.credentialId.length > 1023
      || !(r.publicKey instanceof Uint8Array) || r.publicKey.length !== 65 || r.publicKey[0] !== 4) return null;
    try {
      await crypto.subtle.importKey('raw', new Uint8Array(r.publicKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    } catch { return null; }
    const id = crypto.randomUUID(), credentialId = base64urlEncode(r.credentialId), publicKey = base64urlEncode(r.publicKey);
    const hash = await hashCredential(r.challenge), credentialHash = await hashCredential(credentialId);
    const now = this.clock();
    if (!time(now)) return null;
    const { results } = await this.db.prepare(`INSERT INTO webauthn_registrations
      (id, human_id, credential_hash, credential_id, public_key, created_at, created_session_id)
      SELECT ?, s.human_id, ?, ?, ?, ?, s.id
      FROM human_sessions s JOIN webauthn_registration_challenges c ON c.human_session_id = s.id
      WHERE ${liveSession} AND c.challenge_hash = ? AND c.issued_at <= ? AND c.expires_at > ?
        AND NOT EXISTS (SELECT 1 FROM webauthn_registrations r WHERE r.credential_hash = ?
          OR (r.public_key = ? AND r.revoked_at IS NULL))
      RETURNING id`)
      .bind(id, credentialHash, credentialId, publicKey, now, r.sessionId, r.humanId, now, hash, now, now, credentialHash, publicKey)
      .all();
    return results.length === 1 ? id : null;
  }

  /** Permanent. The same statement erases the credential ID and key, leaving only the
   * hash that refuses the credential, and cancels the Human's unused registration challenges. */
  async remove(candidate: unknown): Promise<boolean> {
    const confirmed = structuredClone(await this.authority.removal(candidate));
    if (confirmed.status !== 'verified') return false;
    const { humanId, sessionId, registrationId } = confirmed.value, now = this.clock();
    if (![humanId, sessionId, registrationId].every(text) || !time(now)) return false;
    const { results } = await this.db.prepare(`UPDATE webauthn_registrations SET revoked_at = ?, revoked_session_id = ?,
        credential_id = NULL, public_key = NULL
      WHERE id = ? AND human_id = ? AND revoked_at IS NULL AND created_at <= ?
        AND EXISTS (SELECT 1 FROM human_sessions s WHERE ${liveSession})
      RETURNING id`)
      .bind(now, sessionId, registrationId, humanId, now, sessionId, humanId, now).all();
    return results.length === 1;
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
