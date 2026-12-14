import type { StoreDatabase } from './index.js';

export interface CliLogin {
  id: string;
  keyThumbprint: string;
  publicKey: string;
  redirectUri: string;
  cliChallenge: string;
  expiresAt: number;
  humanId?: string | null;
}

/** Experimental H3 persistence. No authority or production configuration is provisioned here. */
export class CliLoginStore {
  constructor(private readonly db: StoreDatabase) {}

  /** Candidate P policy only: a registered Human with at least one currently valid delegation permission. */
  async hasActiveDelegationPermission(humanId: string, now: number): Promise<boolean> {
    if (!Number.isSafeInteger(now) || now < 0) return false;
    const { results } = await this.db.prepare(`SELECT h.id FROM humans h
      WHERE h.id = ? AND EXISTS (SELECT 1 FROM delegation_permissions dp
        WHERE dp.human_id = h.id AND dp.revoked_at IS NULL AND dp.expires_at > ?)`)
      .bind(humanId, now).all();
    return results.length === 1;
  }

  async begin(login: CliLogin): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO cli_logins
      (id, key_thumbprint, public_key, redirect_uri, cli_challenge, expires_at)
      SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM workload_sessions WHERE key_thumbprint = ?)
      ON CONFLICT (id) DO NOTHING RETURNING id`)
      .bind(login.id, login.keyThumbprint, login.publicKey, login.redirectUri, login.cliChallenge,
        login.expiresAt, login.keyThumbprint).all();
    return results.length === 1;
  }

  async find(id: string): Promise<CliLogin | undefined> {
    const { results } = await this.db.prepare(`SELECT id, key_thumbprint AS keyThumbprint, public_key AS publicKey,
      redirect_uri AS redirectUri, cli_challenge AS cliChallenge, expires_at AS expiresAt, human_id AS humanId
      FROM cli_logins WHERE id = ? AND public_key IS NOT NULL`).bind(id).all<CliLogin>();
    return results[0];
  }

  async start(id: string, state: string, nonce: string, verifier: string, binding: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET state_hash = ?, nonce_hash = ?,
      verifier_hash = ?, browser_binding_hash = ? WHERE id = ? AND expires_at > ? AND state_hash IS NULL
      AND consumed_at IS NULL RETURNING id`).bind(state, nonce, verifier, binding, id, now).all();
    return results.length === 1;
  }

  /** Consume before OP I/O. An invalid or interrupted callback cannot be retried. */
  async consumeCallback(state: string, nonce: string, verifier: string, binding: string, now: number): Promise<CliLogin | undefined> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET callback_consumed_at = ?
      WHERE state_hash = ? AND nonce_hash = ? AND verifier_hash = ? AND browser_binding_hash = ?
      AND expires_at > ? AND callback_consumed_at IS NULL AND consumed_at IS NULL
      RETURNING id, key_thumbprint AS keyThumbprint, public_key AS publicKey, redirect_uri AS redirectUri,
        cli_challenge AS cliChallenge, expires_at AS expiresAt`).bind(now, state, nonce, verifier, binding, now).all<CliLogin>();
    return results[0];
  }

  async authorize(id: string, human: string, codeHash: string, expires: number, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET human_id = ?, code_hash = ?, code_expires_at = ?
      WHERE id = ? AND callback_consumed_at IS NOT NULL AND code_hash IS NULL AND consumed_at IS NULL
      AND expires_at > ? AND ? > ? AND ? <= expires_at RETURNING id`)
      .bind(human, codeHash, expires, id, now, expires, now, expires).all();
    return results.length === 1;
  }

  /** The migration trigger creates both sessions in this same atomic statement. */
  async redeem(id: string, key: string, codeHash: string, challenge: string, humanSessionId: string,
    workloadSessionId: string, sessionExpiresAt: number, workloadExpiresAt: number, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET consumed_at = ?, human_session_id = ?,
      workload_session_id = ?, session_expires_at = ?, workload_expires_at = ?
      WHERE id = ? AND key_thumbprint = ? AND code_hash = ? AND cli_challenge = ? AND human_id IS NOT NULL
      AND code_expires_at > ? AND expires_at > ? AND consumed_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM workload_sessions WHERE key_thumbprint = ?) RETURNING id`)
      .bind(now, humanSessionId, workloadSessionId, sessionExpiresAt, workloadExpiresAt,
        id, key, codeHash, challenge, now, now, key).all();
    return results.length === 1;
  }
}
