import { exactKeys, isObject } from '../domain/request-content.js';
import type { ResolvedScope } from '../github/scope.js';

export interface GithubRepositoryTarget { readonly id: number; readonly name: string; readonly ownerId: number }
export interface GithubTarget {
  readonly organizationId: number;
  readonly organizationLogin: string;
  readonly installationId: number;
  readonly repositories: readonly GithubRepositoryTarget[];
}
export interface GithubTargets { lookup(scope: ResolvedScope): GithubTarget | undefined }
export const maxGithubRepositories = 10;
const id = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

/** Operator-owned trust root. One invalid or ambiguous entry disables the entire table. */
export function githubTargets(raw: unknown): GithubTargets | undefined {
  if (typeof raw !== 'string') return undefined;
  try {
    const value: unknown = JSON.parse(raw);
    if (!Array.isArray(value) || value.length === 0) return undefined;
    const rows: GithubTarget[] = [];
    const repositoryIds = new Set<number>();
    const names = new Set<string>();
    const organizations = new Set<number>();
    const logins = new Set<string>();
    const installations = new Set<number>();
    for (const row of value) {
      if (!isObject(row) || !exactKeys(row, ['organizationId', 'organizationLogin', 'installationId', 'repositories'])
        || !id(row.organizationId) || !id(row.installationId) || typeof row.organizationLogin !== 'string'
        || !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/.test(row.organizationLogin)
        || row.organizationLogin.includes('--') || !Array.isArray(row.repositories) || row.repositories.length === 0
        || organizations.has(row.organizationId) || logins.has(row.organizationLogin.toLowerCase()) || installations.has(row.installationId)) return undefined;
      organizations.add(row.organizationId); logins.add(row.organizationLogin.toLowerCase()); installations.add(row.installationId);
      const repositories: GithubRepositoryTarget[] = [];
      for (const repo of row.repositories) {
        if (!isObject(repo) || !exactKeys(repo, ['id', 'name']) || !id(repo.id) || typeof repo.name !== 'string'
          || !/^[a-zA-Z0-9_.-]{1,100}$/.test(repo.name) || repo.name === '.' || repo.name === '..') return undefined;
        const name = `${row.organizationLogin}/${repo.name}`.toLowerCase();
        if (repositoryIds.has(repo.id) || names.has(name)) return undefined;
        repositoryIds.add(repo.id); names.add(name);
        repositories.push(Object.freeze({ id: repo.id, name: repo.name, ownerId: row.organizationId }));
      }
      rows.push(Object.freeze({ organizationId: row.organizationId, organizationLogin: row.organizationLogin,
        installationId: row.installationId, repositories: Object.freeze(repositories) }));
    }
    return { lookup(scope) {
      if (!Array.isArray(scope.repositoryIds) || scope.repositoryIds.length === 0 || scope.repositoryIds.length > maxGithubRepositories
        || new Set(scope.repositoryIds).size !== scope.repositoryIds.length) return undefined;
      const row = rows.find(r => r.organizationId === scope.organizationId && r.installationId === scope.installationId);
      if (!row || !scope.repositoryIds.every(id => row.repositories.some(r => r.id === id))) return undefined;
      return { ...row, repositories: row.repositories.filter(r => scope.repositoryIds.includes(r.id)) };
    } };
  } catch { return undefined; }
}
