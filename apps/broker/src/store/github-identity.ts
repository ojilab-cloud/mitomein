import type { GithubIdentity, TokenRevocation } from '../github/user-oauth.js';
import type { StoreDatabase } from './index.js';

export interface GithubLinkAttempt {
  stateHash: string; humanId: string; humanSessionId: string; codeVerifier: string;
  browserBindingHash: string; expiresAt: number;
}
export type LinkOutcome = 'linked' | 'unregistered' | 'mismatch' | 'failed';

export class GithubIdentityStore {
  constructor(private readonly db: StoreDatabase) {}

  async begin(attempt: GithubLinkAttempt): Promise<void> {
    await this.db.prepare(`INSERT INTO github_link_attempts
      (state_hash, human_id, human_session_id, code_verifier, browser_binding_hash, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`).bind(attempt.stateHash, attempt.humanId, attempt.humanSessionId,
      attempt.codeVerifier, attempt.browserBindingHash, attempt.expiresAt).all();
  }

  async consume(stateHash: string, bindingHash: string, now: number): Promise<GithubLinkAttempt | undefined> {
    // Read transient material first, then atomically claim and erase it. Only the UPDATE winner can use it.
    const { results } = await this.db.prepare(`SELECT human_id AS humanId, human_session_id AS humanSessionId,
      code_verifier AS codeVerifier, expires_at AS expiresAt FROM github_link_attempts
      WHERE state_hash = ? AND browser_binding_hash = ? AND consumed_at IS NULL AND expires_at > ?`)
      .bind(stateHash, bindingHash, now).all<Omit<GithubLinkAttempt, 'stateHash' | 'browserBindingHash'>>();
    if (results.length !== 1) return undefined;
    const claimed = await this.db.prepare(`UPDATE github_link_attempts SET consumed_at = ?, code_verifier = NULL
      WHERE state_hash = ? AND browser_binding_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING state_hash`)
      .bind(now, stateHash, bindingHash, now).all();
    return claimed.results.length === 1 ? { ...results[0]!, stateHash, browserBindingHash: bindingHash } : undefined;
  }

  async sessionValid(attempt: GithubLinkAttempt, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`SELECT id FROM human_sessions WHERE id = ? AND human_id = ?
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > ?`)
      .bind(attempt.humanSessionId, attempt.humanId, now).all();
    return results.length === 1;
  }

  async status(humanId: string) {
    const { results } = await this.db.prepare(`SELECT expected_github_user_id AS expectedUserId,
      linked_github_user_id AS userId, linked_login AS login, linked_at AS linkedAt
      FROM github_accounts WHERE human_id = ?`).bind(humanId)
      .all<{ expectedUserId: number; userId: number | null; login: string | null; linkedAt: number | null }>();
    const row = results[0];
    return { expectedUserId: row?.expectedUserId ?? null,
      linked: row?.userId === null || !row ? null : { userId: row.userId, login: row.login!, linkedAt: row.linkedAt! } };
  }

  async link(humanId: string, identity: GithubIdentity, now: number): Promise<Exclude<LinkOutcome, 'failed'>> {
    const updated = await this.db.prepare(`UPDATE github_accounts SET linked_github_user_id = ?, linked_login = ?, linked_at = ?
      WHERE human_id = ? AND expected_github_user_id = ? RETURNING human_id`)
      .bind(identity.userId, identity.login, now, humanId, identity.userId).all();
    if (updated.results.length === 1) return 'linked';
    return (await this.status(humanId)).expectedUserId === null ? 'unregistered' : 'mismatch';
  }

  async unlink(humanId: string, sessionId: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO github_identity_unlinks
      (human_id, github_user_id, human_session_id, unlinked_at)
      SELECT human_id, linked_github_user_id, ?, ? FROM github_accounts
      WHERE human_id = ? AND linked_at IS NOT NULL RETURNING id`)
      .bind(sessionId, now, humanId).all();
    return results.length === 1;
  }

  async finish(stateHash: string, outcome: LinkOutcome, observedId?: number, revocation?: TokenRevocation): Promise<void> {
    await this.db.prepare(`UPDATE github_link_attempts SET outcome = ?, observed_github_user_id = ?, token_revocation = ?
      WHERE state_hash = ? AND consumed_at IS NOT NULL AND outcome IS NULL`)
      .bind(outcome, observedId ?? null, revocation ?? null, stateHash).all();
  }
}
