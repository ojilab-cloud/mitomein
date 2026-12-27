import type { GithubAppConfig } from '../config/github.js';
import type { GitHubInstallationBinding } from '../store/github-installations.js';
import { readGithubInstallation } from './installation-read.js';
import { classifyPermission, isSupportedPermissionLevel, permissionResourceKind } from './scope.js';

export interface Permission {
  name: string;
  level: string;
  resource: 'repository' | 'organization' | 'unknown';
  levels: string[];
  mandatory: boolean;
}

const rank = (level: string): number => level === 'read' ? 1 : level === 'write' ? 2 : level === 'admin' ? 3 : 4;

/** Discover a display catalog from live installations, not authorization evidence.
 * Callers supply active Human bindings; unavailable provider evidence rejects the entire catalog.
 */
export async function discoverGithubPermissions(deps: {
  app: GithubAppConfig;
  bindings: readonly GitHubInstallationBinding[];
  humanId: string;
  fetch: (url: string, init?: RequestInit) => Promise<Response>;
  now: number;
  timeoutMs?: number;
}): Promise<Permission[]> {
  try {
    if (!deps.humanId || !Number.isSafeInteger(deps.now) || deps.now < 60
      || (deps.timeoutMs !== undefined && (!Number.isSafeInteger(deps.timeoutMs) || deps.timeoutMs <= 0))) {
      throw new Error('Invalid discovery configuration');
    }
    const maxima = new Map<string, string>();
    const seen = new Set<number>();
    for (const binding of deps.bindings) {
      if (binding.boundBy !== deps.humanId || seen.has(binding.installationId)) continue;
      seen.add(binding.installationId);
      const installation = await readGithubInstallation(deps, binding.installationId);
      if (!installation || installation.suspendedAt !== null || installation.accountType !== 'Organization'
        || installation.accountId !== binding.organizationId) continue;
      for (const [name, level] of Object.entries(installation.permissions)) {
        const current = maxima.get(name);
        if (current === undefined || rank(level) > rank(current) || (rank(level) === rank(current) && level > current)) {
          maxima.set(name, level);
        }
      }
    }
    return [...maxima].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([name, level]) => ({
      name, level, resource: permissionResourceKind(name) ?? 'unknown',
      levels: ['read', 'write'].filter(candidate => isSupportedPermissionLevel(name, candidate)
        && (candidate === level || (candidate === 'read' && level === 'write'))),
      mandatory: classifyPermission(name) === 'mandatory',
    }));
  } catch {
    // Provider errors can contain credentials; never propagate their diagnostics.
    throw new Error('GitHub permission discovery unavailable');
  }
}
