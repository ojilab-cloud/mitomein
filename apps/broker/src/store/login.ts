import { findHumanPrincipal, type HumanIdentity } from '../http/oidc-rp.js';
import type { StoreDatabase } from './index.js';

export interface PendingConsoleLogin {
  stateHash: string;
  nonce: string;
  codeVerifier: string;
  browserBindingHash: string;
  expiresAt: number;
}

export interface ConsoleSession {
  id: string;
  humanId: string;
  expiresAt: number;
}

/** Stores no browser credentials, authorization codes, ID tokens, or client secrets. */
export class ConsoleLoginStore {
  constructor(private readonly db: StoreDatabase) {}

  async begin(login: PendingConsoleLogin): Promise<void> {
    await this.db.prepare(`INSERT INTO oidc_logins
      (state_hash, nonce, code_verifier, browser_binding_hash, expires_at)
      VALUES (?, ?, ?, ?, ?)`).bind(login.stateHash, login.nonce, login.codeVerifier,
      login.browserBindingHash, login.expiresAt).all();
  }

  /** This is the linearization point, before any code exchange. Failed exchanges stay consumed. */
  async consume(stateHash: string, browserBindingHash: string, now: number): Promise<Pick<PendingConsoleLogin, 'nonce' | 'codeVerifier' | 'expiresAt'> | undefined> {
    const { results } = await this.db.prepare(`UPDATE oidc_logins SET consumed_at = ?
      WHERE state_hash = ? AND browser_binding_hash = ? AND consumed_at IS NULL AND expires_at > ?
      RETURNING nonce, code_verifier AS codeVerifier, expires_at AS expiresAt`).bind(now, stateHash, browserBindingHash, now)
      .all<Pick<PendingConsoleLogin, 'nonce' | 'codeVerifier' | 'expiresAt'>>();
    return results.length === 1 ? results[0] : undefined;
  }

  async findHuman(identity: HumanIdentity): Promise<string | undefined> {
    const { results } = await this.db.prepare(`SELECT id, issuer, subject FROM humans
      WHERE issuer = ? AND subject = ? AND (SELECT count(*) FROM humans) = 1`)
      .bind(identity.issuer, identity.subject).all<{ id: string; issuer: string; subject: string }>();
    return findHumanPrincipal(identity, results.map(row => ({
      id: row.id, identity: { issuer: row.issuer, subject: row.subject },
    })))?.id;
  }

  async createSession(session: ConsoleSession, tokenHash: string): Promise<void> {
    const { results } = await this.db.prepare(`INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash)
      SELECT ?, id, 'console', ?, ? FROM humans WHERE id = ? AND (SELECT count(*) FROM humans) = 1
      RETURNING id`).bind(session.id, session.expiresAt, tokenHash, session.humanId).all();
    if (results.length !== 1) throw new Error('Human registration unavailable');
  }

  async session(tokenHash: string, now: number): Promise<ConsoleSession | undefined> {
    const { results } = await this.db.prepare(`SELECT id, human_id AS humanId, expires_at AS expiresAt
      FROM human_sessions WHERE token_hash = ? AND kind = 'console' AND revoked_at IS NULL AND expires_at > ?
      AND (SELECT count(*) FROM humans) = 1
      AND EXISTS (SELECT 1 FROM humans WHERE id = human_sessions.human_id)`)
      .bind(tokenHash, now).all<ConsoleSession>();
    return results.length === 1 ? results[0] : undefined;
  }

  async revokeSession(session: ConsoleSession, now: number): Promise<void> {
    await this.db.prepare(`INSERT INTO revocations
      (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
      SELECT 'human_session', id, human_id, ?, id, ? FROM human_sessions
      WHERE id = ? AND human_id = ? AND kind = 'console' AND revoked_at IS NULL`)
      .bind(`human-session:${session.id}`, now, session.id, session.humanId).all();
  }
}

export async function hashCredential(value: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}
