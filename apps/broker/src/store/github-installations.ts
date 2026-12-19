import type { StoreDatabase } from './index.js';

export interface GitHubInstallationObservation {
  installationId: number;
  accountId: number;
  accountLogin: string;
  accountType: 'Organization' | 'User';
  repositorySelection: 'all' | 'selected';
  permissions: Readonly<Record<string, string>>;
  suspendedAt: number | null;
  /** Trusted time of the GitHub read, not the event's timestamp or completion time. */
  observedAt: number;
}

export interface GitHubInstallationBinding {
  id: string;
  installationId: number;
  organizationId: number;
  boundBy: string;
  authorityReference: string;
  boundAt: number;
}

/** Persistence only: observations never create, restore or remove Human bindings.
 * Console binding authorization is owned by GithubBindingStore and its OAuth handlers.
 */
export class GitHubInstallationStore {
  constructor(private readonly db: StoreDatabase) {}

  static fromD1(database: D1Database): GitHubInstallationStore {
    return new GitHubInstallationStore(database);
  }

  async observe(observation: GitHubInstallationObservation): Promise<boolean> {
    const permissions = JSON.stringify(Object.fromEntries(
      Object.entries(observation.permissions).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0),
    ));
    const { results } = await this.db.prepare(`INSERT INTO github_installations
      (installation_id, account_id, account_login, account_type, repository_selection,
        permissions, suspended_at, removed_at, observed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
      ON CONFLICT (installation_id) DO UPDATE SET
        account_id = excluded.account_id, account_login = excluded.account_login,
        account_type = excluded.account_type, repository_selection = excluded.repository_selection,
        permissions = excluded.permissions, suspended_at = excluded.suspended_at,
        removed_at = NULL, observed_at = excluded.observed_at
      WHERE excluded.observed_at >= github_installations.observed_at
      RETURNING installation_id`).bind(
      observation.installationId, observation.accountId, observation.accountLogin,
      observation.accountType, observation.repositorySelection, permissions,
      observation.suspendedAt, observation.observedAt,
    ).all();
    return results.length === 1;
  }

  /** A 404 for an unknown ID needs no row; there is no account observation to store. */
  async markRemoved(installationId: number, observedAt: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE github_installations
      SET removed_at = ?, observed_at = ?
      WHERE installation_id = ? AND observed_at <= ? RETURNING installation_id`)
      .bind(observedAt, observedAt, installationId, observedAt).all();
    return results.length === 1;
  }

  /** Invoke only after a complete, successful paginated listing. */
  async markMissingRemoved(presentInstallationIds: readonly number[], observedAt: number): Promise<number> {
    const { results } = await this.db.prepare(`UPDATE github_installations
      SET removed_at = ?, observed_at = ? WHERE observed_at <= ?
        AND installation_id NOT IN (SELECT value FROM json_each(?)) RETURNING installation_id`)
      .bind(observedAt, observedAt, observedAt, JSON.stringify(presentInstallationIds)).all();
    return results.length;
  }

  /** Lookup is independent of detection. Callers must still verify GitHub's live state. */
  async findBinding(installationId: number, organizationId: number): Promise<GitHubInstallationBinding | null> {
    const { results } = await this.db.prepare(`SELECT id, installation_id AS installationId,
      organization_id AS organizationId, bound_by AS boundBy,
      authority_reference AS authorityReference, bound_at AS boundAt
      FROM github_installation_bindings
      WHERE installation_id = ? AND organization_id = ? AND unbound_at IS NULL`)
      .bind(installationId, organizationId).all<GitHubInstallationBinding>();
    return results[0] ?? null;
  }

  /** Caller authenticates and authorizes the Human; the trigger audits atomically. */
  async unbind(id: string, humanId: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE github_installation_bindings
      SET unbound_by = ?, unbound_at = ? WHERE id = ? AND unbound_at IS NULL RETURNING id`)
      .bind(humanId, now, id).all();
    return results.length === 1;
  }
}
