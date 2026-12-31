import type { GithubAppConfig } from '../config/github.js';
import type { GitHubInstallationStore } from '../store/github-installations.js';
import type { GithubIdentityStore } from '../store/github-identity.js';
import { verifyGithubOwner, type GithubOwnerEvidence, type ProbeRevocation } from './owner.js';
import type { Evidence } from '../domain/policy.js';
import { githubAppJwt } from './app-auth.js';
import { githubTimeoutMs } from './installation-token.js';
import { prepareInstallationTokenRequest, type ResolvedScope } from './scope.js';

/** The verified scope with the link it was verified on and current display names. */
export interface ResolvedGithubTarget extends GithubOwnerEvidence {
  readonly scope: ResolvedScope;
  readonly bindingId: string;
  readonly githubUserId: number;
}
/** `onProbe` learns what became of the probe IAT even when the target is unavailable. */
export type GithubTargetResolver = (input: ResolvedScope, humanId: string,
  onProbe?: (revocation: ProbeRevocation) => void) => Promise<Evidence<ResolvedGithubTarget>>;
export type GithubScopeResolver = (input: ResolvedScope, humanId: string) => Promise<Evidence<ResolvedScope>>;
export const unavailableGithubScopeResolver: GithubScopeResolver = async () =>
  ({ status: 'unavailable', reason: 'github-resolver-unconfigured' });
const record = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Checks live owner authority independently from the installation permission ceiling.
 * The caller supplies the authenticated Delegator, including when rechecking an existing Grant.
 */
export function createGithubScopeResolver(deps: ResolverDependencies): GithubScopeResolver {
  const resolve = createGithubTargetResolver(deps);
  return async (input, humanId) => {
    const target = await resolve(input, humanId);
    return target.status === 'verified' ? { status: 'verified', value: target.value.scope } : target;
  };
}
interface ResolverDependencies {
  readonly app: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  readonly store: Pick<GitHubInstallationStore, 'findBinding'>;
  readonly identityStore: Pick<GithubIdentityStore, 'status'>;
  readonly fetch: typeof fetch;
  readonly now: () => number;
  readonly timeoutMs?: number;
}
/** The same checks for a Human who must see which target the IDs denote. */
export function createGithubTargetResolver(deps: ResolverDependencies): GithubTargetResolver {
  return async (input, humanId, onProbe) => {
    onProbe?.('not_issued');
    const unavailable = { status: 'unavailable', reason: 'github-target-unavailable' } as const;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    try {
      if (prepareInstallationTokenRequest({ status: 'verified', value: input }).status !== 'prepared') return unavailable;
      const ms = deps.timeoutMs ?? githubTimeoutMs;
      if (!Number.isSafeInteger(ms) || ms <= 0) return unavailable;
      return await Promise.race([
        (async () => {
          if (typeof humanId !== 'string' || !humanId) return unavailable;
          const binding = await deps.store.findBinding(input.installationId, input.organizationId);
          if (!binding || binding.boundBy !== humanId) return unavailable;
          const identity = await deps.identityStore.status(humanId);
          if (!identity.linked || identity.linked.userId !== identity.expectedUserId) return unavailable;
          const app = await deps.app;
          if (!app) return unavailable;
          const jwt = await githubAppJwt(app.key, app.clientId, deps.now());
          const fetch = deps.fetch;
          if (controller.signal.aborted) return unavailable;
          const response = await fetch(`https://api.github.com/app/installations/${input.installationId}`, {
            method: 'GET', redirect: 'manual', signal: controller.signal,
            headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
              'User-Agent': 'mitomein-broker', Authorization: `Bearer ${jwt}` },
          });
          if (response.status !== 200) return unavailable;
          const value: unknown = await response.json();
          if (!record(value) || value.id !== input.installationId || !record(value.account)
            || value.account.type !== 'Organization' || value.account.id !== input.organizationId
            || value.suspended_at !== null || !record(value.permissions)) return unavailable;
          const permissions = value.permissions;
          if (Object.entries(input.permissions).some(([name, level]) => permissions[name] !== level
            && !(level === 'read' && permissions[name] === 'write'))) return unavailable;
          const owner = await verifyGithubOwner(input, identity.linked.userId, { jwt, fetch, now: deps.now,
            signal: controller.signal, timeoutMs: ms, onProbe });
          if (!owner) return unavailable;
          // A concurrent unlink or unbind must not reuse the authority observed before the network reads.
          const currentBinding = await deps.store.findBinding(input.installationId, input.organizationId);
          const currentIdentity = await deps.identityStore.status(humanId);
          if (controller.signal.aborted || currentBinding?.id !== binding.id || currentBinding.boundBy !== humanId
            || currentIdentity.linked?.userId !== identity.linked.userId
            || currentIdentity.linked.linkedAt !== identity.linked.linkedAt
            || currentIdentity.expectedUserId !== identity.expectedUserId) return unavailable;
          return { status: 'verified', value: { scope: input, bindingId: binding.id,
            githubUserId: identity.linked.userId, ...owner } } as const;
        })(),
        new Promise<typeof unavailable>(resolve => { timer = setTimeout(() => { controller.abort(); resolve(unavailable); }, ms); }),
      ]);
    } catch { return unavailable; }
    finally { controller.abort(); if (timer !== undefined) clearTimeout(timer); }
  };
}
