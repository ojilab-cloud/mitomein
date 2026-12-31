import { createInstallationToken, revokeInstallationToken } from './installation-token.js';
import { verifyInstallationTokenScope, type ResolvedScope } from './scope.js';

const record = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const login = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,254}[A-Za-z0-9])?$/.test(v);

/** Current names for display only. IDs remain the authority. A repository missing
 * from `privateRepositoryIds` is public, internal or of unknown visibility.
 * Visibility can change at any time, so it holds for this response only. */
export interface GithubOwnerEvidence {
  readonly organizationLogin: string;
  readonly repositoryNames: ReadonlyMap<number, string>;
  readonly privateRepositoryIds: ReadonlySet<number>;
}

/** What became of the read-only probe IAT. `unknown` includes one that GitHub may have
 * issued without the Broker receiving it. It can stay valid for up to an hour unless
 * `not_issued` or `confirmed`. */
export type ProbeRevocation = 'not_issued' | 'confirmed' | 'failed' | 'unknown';

/** Owner evidence is independent of App permissions. Non-owner delegation is not supported in this MVP.
 * The read-only probe is never persisted or returned and is revoked even when evidence is unavailable.
 */
export async function verifyGithubOwner(input: ResolvedScope, userId: number, deps: {
  readonly jwt: string;
  readonly fetch: typeof fetch;
  readonly now: () => number;
  readonly signal: AbortSignal;
  readonly timeoutMs: number;
  /** The last call holds. After a deadline that is `unknown`, set before the probe. */
  readonly onProbe?: ((revocation: ProbeRevocation) => void) | undefined;
}): Promise<GithubOwnerEvidence | null> {
  // Organization policies require membership evidence for every requested repository.
  const probeScope: ResolvedScope = { ...input,
    permissions: { metadata: 'read', members: 'read' } };
  deps.onProbe?.('unknown');
  const minted = await createInstallationToken({ installationId: input.installationId,
    body: { repository_ids: probeScope.repositoryIds, permissions: probeScope.permissions } }, {
    jwt: async () => deps.jwt, now: deps.now, timeoutMs: deps.timeoutMs,
    fetch: (url, init) => { const fetcher = deps.fetch; return fetcher(url, { ...init, signal: deps.signal }); },
  });
  if (minted.status === 'failed') deps.onProbe?.('not_issued');
  if (minted.status !== 'issued') return null;
  try {
    if (deps.signal.aborted || verifyInstallationTokenScope({ status: 'verified', value: probeScope }, minted.response, input).status !== 'matched') return null;
    const repositoryNames = new Map<number, string>(), privateRepositoryIds = new Set<number>();
    if (minted.response.status === 'verified') {
      for (const { id, name, private: isPrivate } of (minted.response.value as { repositories: { id: number; name?: string; private?: true }[] }).repositories) {
        if (isPrivate) privateRepositoryIds.add(id);
        if (name !== undefined && /^[A-Za-z0-9._-]{1,100}$/.test(name)) repositoryNames.set(id, name);
      }
    }
    const read = async (path: string): Promise<unknown> => {
      if (deps.signal.aborted) throw new Error('Owner evidence deadline exceeded');
      const fetcher = deps.fetch;
      const response = await fetcher(`https://api.github.com${path}`, { method: 'GET', redirect: 'manual', signal: deps.signal,
        headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'mitomein-broker', Authorization: `Bearer ${minted.token.reveal()}` } });
      if (response.status !== 200) throw new Error('Owner evidence unavailable');
      return response.json();
    };
    return await new Promise<GithubOwnerEvidence | null>((resolve, reject) => {
      const abort = () => reject(new Error('Owner evidence deadline exceeded'));
      deps.signal.addEventListener('abort', abort, { once: true });
      void (async () => {
        const user = await read(`/user/${userId}`);
        const organization = await read(`/organizations/${input.organizationId}`);
        if (!record(user) || user.id !== userId || user.type !== 'User' || !login(user.login)
          || !record(organization) || organization.id !== input.organizationId || !login(organization.login)) return null;
        const membership = await read(`/orgs/${organization.login}/memberships/${user.login}`);
        return record(membership) && membership.state === 'active' && membership.role === 'admin'
          && record(membership.user) && membership.user.id === userId && membership.user.login === user.login
          && record(membership.organization) && membership.organization.id === input.organizationId
          && membership.organization.login === organization.login
          ? { organizationLogin: organization.login, repositoryNames, privateRepositoryIds } : null;
      })().then(resolve, reject).finally(() => deps.signal.removeEventListener('abort', abort));
    });
  } finally {
    // Not inside the optional call, which would skip the revocation without a listener.
    const revocation = await revokeInstallationToken(minted.token, { fetch: deps.fetch, timeoutMs: deps.timeoutMs });
    deps.onProbe?.(revocation);
  }
}
