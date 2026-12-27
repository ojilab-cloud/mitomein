import { presetName } from '../domain/policy-content.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { isSupportedPermissionLevel, permissionResourceKind } from '../github/scope.js';
import type { GitHubInstallationBinding } from './github-installations.js';
import type { StoreDatabase } from './index.js';

interface Change {
  provider: 'github'; name: string; baseVersion: number; permissions: string[];
}

/** A deletion appends a tombstone. A preset may include both read and write because policy operations are exact. */
export function parseChange(input: unknown): Change | null {
  if (!isObject(input) || !exactKeys(input, ['provider', 'name', 'baseVersion', 'permissions'])
    || input.provider !== 'github' || !presetName(input.name) || typeof input.baseVersion !== 'number'
    || !Number.isSafeInteger(input.baseVersion + 1) || !Number.isInteger(input.baseVersion) || input.baseVersion < 0
    || !Array.isArray(input.permissions) || (!input.permissions.length && !input.baseVersion)
    || new Set(input.permissions).size !== input.permissions.length) return null;
  const kinds = new Set<string>();
  for (const p of input.permissions) {
    if (typeof p !== 'string') return null;
    const [name, level, extra] = p.split(':');
    if (!name || !level || extra !== undefined || !isSupportedPermissionLevel(name, level)) return null;
    kinds.add(permissionResourceKind(name)!);
  }
  return kinds.size > 1 ? null : { provider: 'github', name: input.name, baseVersion: input.baseVersion, permissions: input.permissions };
}

export class PresetStore {
  constructor(private readonly db: StoreDatabase) {}

  async bindings(human: string) {
    return (await this.db.prepare(`SELECT id, installation_id AS installationId, organization_id AS organizationId,
      bound_by AS boundBy, authority_reference AS authorityReference, bound_at AS boundAt
      FROM github_installation_bindings WHERE bound_by = ? AND unbound_at IS NULL ORDER BY id`)
      .bind(human).all<GitHubInstallationBinding>()).results;
  }

  async catalog(human: string, now: number) {
    const presets = await this.db.prepare(`SELECT provider, name, version, actor_session_id IS NULL AS builtin, permissions
      FROM permission_sets p WHERE version = (SELECT max(version) FROM permission_sets
        WHERE name = p.name AND provider = p.provider) AND json_array_length(permissions) > 0 ORDER BY name`)
      .all<{ provider: string; name: string; version: number; builtin: number; permissions: string }>();
    const changes = await this.db.prepare(`SELECT payload FROM permission_set_proposals WHERE human_id = ? AND expires_at > ? ORDER BY name`)
      .bind(human, now).all<{ payload: string }>();
    return {
      presets: presets.results.map(p => ({ ...p, builtin: Boolean(p.builtin), permissions: JSON.parse(p.permissions) as string[] })),
      proposals: changes.results.map(p => JSON.parse(p.payload) as Change),
    };
  }

  async save(session: string, change: Change, now: number) {
    await this.db.prepare(`INSERT INTO permission_sets(provider, name, version, permissions, actor_session_id, created_at)
      VALUES (?, ?, ?, ?, ?, ?)`).bind(change.provider, change.name, change.baseVersion + 1,
        JSON.stringify(change.permissions), session, now).all();
  }

  /** Only a Console save can turn a proposal into a preset. Expired proposals are never listed. */
  async propose(human: string, change: Change, now: number) {
    await this.db.prepare('DELETE FROM permission_set_proposals WHERE expires_at <= ?').bind(now).all();
    const { results } = await this.db.prepare(`INSERT INTO permission_set_proposals(human_id, name, payload, expires_at)
      SELECT ?, ?, ?, ? WHERE (SELECT count(*) FROM permission_set_proposals) < 50
        AND coalesce((SELECT max(version) FROM permission_sets WHERE name = ?), 0) = ?
        AND NOT EXISTS (SELECT 1 FROM permission_sets WHERE name = ? AND (actor_session_id IS NULL OR json_array_length(permissions) = 0))
      ON CONFLICT(human_id, name) DO UPDATE SET payload = excluded.payload, expires_at = excluded.expires_at RETURNING name`)
      .bind(human, change.name, JSON.stringify(change), now + 900, change.name, change.baseVersion, change.name).all();
    return results.length === 1;
  }
}
