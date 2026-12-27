import type { GitHubInstallationBinding } from './github-installations.js';
import type { StoreDatabase } from './index.js';

/** Provider discovery is display-only and deliberately independent from management state. */
export class PresetStore {
  constructor(private readonly db: StoreDatabase) {}
  async bindings(human: string) {
    return (await this.db.prepare(`SELECT id, installation_id AS installationId, organization_id AS organizationId,
      bound_by AS boundBy, authority_reference AS authorityReference, bound_at AS boundAt
      FROM github_installation_bindings WHERE bound_by = ? AND unbound_at IS NULL ORDER BY id`)
      .bind(human).all<GitHubInstallationBinding>()).results;
  }
}
