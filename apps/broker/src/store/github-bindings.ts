import type { TokenRevocation } from '../github/user-oauth.js';
import type { StoreDatabase } from './index.js';

export interface BindingAttempt {
  id: string; stateHash: string; operation: 'bind' | 'unbind'; humanId: string; humanSessionId: string;
  installationId: number; organizationId: number; bindingId: string | null;
  codeVerifier: string; browserBindingHash: string; expiresAt: number;
}
export type BindingOutcome = 'bound' | 'unbound' | 'identity-mismatch' | 'not-admin' |
  'installation-unavailable' | 'conflict' | 'failed';
export interface InstallationCandidate {
  installationId: number; accountId: number; accountLogin: string;
  suspended: boolean; removed: boolean; binding: { id: string; boundAt: number } | null;
}

export class GithubBindingStore {
  constructor(private readonly db: StoreDatabase) {}

  async installations(): Promise<InstallationCandidate[]> {
    const { results } = await this.db.prepare(`SELECT i.installation_id AS installationId, i.account_id AS accountId,
      i.account_login AS accountLogin, i.suspended_at AS suspendedAt, i.removed_at AS removedAt,
      b.id AS bindingId, b.bound_at AS boundAt FROM github_installations i
      LEFT JOIN github_installation_bindings b ON b.installation_id = i.installation_id AND b.unbound_at IS NULL
      WHERE i.account_type = 'Organization'
      UNION ALL SELECT b.installation_id, b.organization_id, NULL, NULL, NULL, b.id, b.bound_at
      FROM github_installation_bindings b WHERE b.unbound_at IS NULL AND NOT EXISTS
        (SELECT 1 FROM github_installations i WHERE i.installation_id = b.installation_id)
      ORDER BY installationId`).all<{ installationId: number; accountId: number; accountLogin: string | null;
        suspendedAt: number | null; removedAt: number | null; bindingId: string | null; boundAt: number | null }>();
    return results.map(row => ({ installationId: row.installationId, accountId: row.accountId,
      accountLogin: row.accountLogin ?? String(row.accountId), suspended: row.suspendedAt !== null, removed: row.removedAt !== null,
      binding: row.bindingId === null ? null : { id: row.bindingId, boundAt: row.boundAt! } }));
  }

  async detected(id: number): Promise<{ organizationId: number } | undefined> {
    const { results } = await this.db.prepare(`SELECT account_id AS organizationId FROM github_installations
      WHERE installation_id = ? AND account_type = 'Organization' AND removed_at IS NULL AND suspended_at IS NULL`)
      .bind(id).all<{ organizationId: number }>();
    return results[0];
  }

  /** Compare the exact binding and its creator at the mutation, together with the current
   * Console session. The existing trigger records the audit in the same statement.
   */
  async unbindOwn(id: string, humanId: string, sessionId: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE github_installation_bindings
      SET unbound_by = ?, unbound_at = ? WHERE id = ? AND bound_by = ? AND unbound_at IS NULL AND bound_at <= ?
      AND EXISTS (SELECT 1 FROM human_sessions WHERE id = ? AND human_id = ? AND kind = 'console'
        AND revoked_at IS NULL AND expires_at > ?) RETURNING id`)
      .bind(humanId, now, id, humanId, now, sessionId, humanId, now).all();
    return results.length === 1;
  }

  async boundTo(id: string, humanId: string): Promise<boolean> {
    const { results } = await this.db.prepare(`SELECT 1 FROM github_installation_bindings
      WHERE id = ? AND bound_by = ? AND unbound_at IS NULL`).bind(id, humanId).all();
    return results.length === 1;
  }

  async conflict(installationId: number, organizationId: number): Promise<boolean> {
    const { results } = await this.db.prepare(`SELECT id FROM github_installation_bindings
      WHERE unbound_at IS NULL AND (installation_id = ? OR organization_id = ?)`)
      .bind(installationId, organizationId).all();
    return results.length !== 0;
  }

  async begin(a: BindingAttempt): Promise<void> {
    await this.db.prepare(`INSERT INTO github_binding_attempts
      (id, state_hash, operation, human_id, human_session_id, installation_id, organization_id, binding_id,
        code_verifier, browser_binding_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(a.id, a.stateHash, a.operation, a.humanId, a.humanSessionId, a.installationId, a.organizationId,
        a.bindingId, a.codeVerifier, a.browserBindingHash, a.expiresAt).all();
  }

  async consume(stateHash: string, bindingHash: string, now: number): Promise<BindingAttempt | undefined> {
    const { results } = await this.db.prepare(`SELECT id, operation, human_id AS humanId, human_session_id AS humanSessionId,
      installation_id AS installationId, organization_id AS organizationId, binding_id AS bindingId,
      code_verifier AS codeVerifier, expires_at AS expiresAt FROM github_binding_attempts
      WHERE state_hash = ? AND browser_binding_hash = ? AND consumed_at IS NULL AND expires_at > ?`)
      .bind(stateHash, bindingHash, now).all<Omit<BindingAttempt, 'stateHash' | 'browserBindingHash'>>();
    if (results.length !== 1) return undefined;
    const claimed = await this.db.prepare(`UPDATE github_binding_attempts SET consumed_at = ?, code_verifier = NULL
      WHERE state_hash = ? AND browser_binding_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING id`)
      .bind(now, stateHash, bindingHash, now).all();
    return claimed.results.length === 1 ? { ...results[0]!, stateHash, browserBindingHash: bindingHash } : undefined;
  }

  async finish(a: BindingAttempt, outcome: BindingOutcome, userId?: number, role?: string, revocation?: TokenRevocation): Promise<void> {
    await this.db.prepare(`UPDATE github_binding_attempts SET outcome = ?, observed_github_user_id = ?, observed_role = ?,
      token_revocation = ? WHERE id = ? AND consumed_at IS NOT NULL AND outcome IS NULL`)
      .bind(outcome, userId ?? null, role ?? null, revocation ?? null, a.id).all();
  }

  /** The outcome trigger commits the decision, binding mutation and audit together.
   * Recheck local identity/session at that exact commit, not just before network IO.
   */
  async complete(a: BindingAttempt, userId: number, revocation: TokenRevocation, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE github_binding_attempts SET outcome = ?,
      observed_github_user_id = ?, observed_role = 'admin', token_revocation = ?
      WHERE id = ? AND consumed_at IS NOT NULL AND outcome IS NULL AND expires_at > ?
      AND EXISTS (SELECT 1 FROM human_sessions WHERE id = ? AND human_id = ? AND kind = 'console'
        AND revoked_at IS NULL AND expires_at > ?)
      AND EXISTS (SELECT 1 FROM github_accounts WHERE human_id = ? AND linked_github_user_id = ?)
      RETURNING id`).bind(a.operation === 'bind' ? 'bound' : 'unbound', userId, revocation, a.id, now,
        a.humanSessionId, a.humanId, now, a.humanId, userId).all();
    return results.length === 1;
  }
}
