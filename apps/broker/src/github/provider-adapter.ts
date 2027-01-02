import type { GithubAppConfig } from '../config/github.js';
import type { Permission as ManagedPermission } from '../domain/authority.js';
import type { AuthenticatedSubject } from '../domain/authenticated-subject.js';
import type { Application } from '../domain/delegation-candidate.js';
import type { ConfirmedApproval, ConsistentPresentation } from '../domain/delegated-exercise.js';
import type { Condition, Permission } from '../domain/delegation-assertion.js';
import type { ProviderAdapter } from '../http/delegated-credentials.js';
import type { GithubBindingStore } from '../store/github-bindings.js';
import { integrationCondition } from '../store/verified-issuance.js';
import { githubAppJwt } from './app-auth.js';
import { createInstallationToken, revokeInstallationToken } from './installation-token.js';
import { resolveRepositoryRules } from './repository-policy.js';
import type { GithubScopeResolver } from './resolver.js';
import { classifyPermission, isSupportedPermissionLevel, prepareInstallationTokenRequest, verifyInstallationTokenScope, type PermissionLevel, type ResolvedScope } from './scope.js';

export const GITHUB_RPRV = 'github';
/** Its value is the ID of the organization binding that the delegator reviewed. Permissions name
 * only a repository, so without it an approval would carry over to a later binding. */
export const GITHUB_BINDING_CONDITION = 'github:installation-binding';

/** This adapter exposes Developer permissions and Workflow Editor, not the broader scope
 * preparation module's management permissions. Levels and mandatory approval use that module. */
const permissionNames = new Set(['metadata', 'actions', 'checks', 'contents', 'issues', 'pull_requests', 'statuses', 'workflows']);

function operation(permission: Permission): { name: string; level: PermissionLevel } | null {
  const [, name, level] = /^github:([^:]+):([^:]+)$/.exec(permission.operation) ?? [];
  return permission.rprv === GITHUB_RPRV && name && permissionNames.has(name) && isSupportedPermissionLevel(name, level)
    ? { name, level } : null;
}

function repository(permission: Permission): number | null {
  const id = Number(/^github:repository:([1-9][0-9]*)$/.exec(permission.resource)?.[1]);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

/** A token has one level per permission name. Conflicting levels cannot be silently folded
 * together, and metadata is explicit delegation, never an automatically added permission. */
function scopeFor(permissions: readonly Permission[]): Pick<ResolvedScope, 'repositoryIds' | 'permissions'> | null {
  const repositoryId = permissions[0] && repository(permissions[0]);
  if (!repositoryId) return null;
  const levels: Record<string, PermissionLevel> = {};
  for (const permission of permissions) {
    const parsed = operation(permission);
    if (!parsed || repository(permission) !== repositoryId || levels[parsed.name] && levels[parsed.name] !== parsed.level) return null;
    levels[parsed.name] = parsed.level;
  }
  return levels.metadata === 'read' ? { repositoryIds: [repositoryId], permissions: levels } : null;
}

/** The Broker resolves repository groups before matching exact permissions. The verifier
 * independently checks current ownership and effective scope at exercise time. */
export function githubApplication(bindings: Pick<GithubBindingStore, 'boundTo' | 'installations'> | undefined,
  resolve: GithubScopeResolver) {
  const supports = (p: Permission) => repository(p) !== null && operation(p) !== null;
  return {
    approvalRequired: (p: Permission) => supports(p) ? classifyPermission(p.operation.split(':')[1]!) !== 'preapproved' : undefined,
    async accepts({ delegator }: AuthenticatedSubject, { permission, conditions }: Application['requests'][number]) {
      const [condition] = conditions;
      if (!bindings || !supports(permission) || conditions.length !== 1 || !condition || !githubConditionHolds(condition)) return false;
      return bindings.boundTo(condition.value, delegator);
    },
    async resolvePolicies<T extends { permissions: readonly ManagedPermission[] }>({ applicant, requests }: Application, policies: readonly T[]) {
      const input = scopeFor(requests.map(r => r.permission));
      const id = requests[0]?.conditions[0]?.value;
      if (!bindings || !input || !id || !requests.every(r => r.conditions.length === 1
        && r.conditions[0]?.type === GITHUB_BINDING_CONDITION && r.conditions[0]?.value === id)
        || !await bindings.boundTo(id, applicant.delegator)) return [];
      const binding = (await bindings.installations()).find(row => row.binding?.id === id);
      if (!binding) return [];
      const scope = await resolve({ installationId: binding.installationId, organizationId: binding.accountId,
        ...input }, applicant.delegator);
      if (scope.status !== 'verified' || !await bindings.boundTo(id, applicant.delegator)) throw new Error('GitHub target unavailable');
      const resolved = resolveRepositoryRules({ policies: { status: 'verified', value: policies } }, scope.value).policies;
      if (resolved.status !== 'verified') throw new Error('GitHub policy unavailable');
      return resolved.value;
    },
  };
}

/** Accepts only the form. The adapter compares the value with the binding that issues, so never
 * use this for a proof of another RPrv. */
export const githubConditionHolds = ({ type, value }: Condition): boolean | undefined =>
  type === GITHUB_BINDING_CONDITION ? value.length > 0 : undefined;

/** The one repository and binding that every proof names; null for anything else. */
function target({ assertions }: ConsistentPresentation, requested: readonly Permission[]):
  (Pick<ResolvedScope, 'repositoryIds' | 'permissions'> & { bindingId: string }) | null {
  const bindings = new Set<string | undefined>();
  for (const { delegation: { conditions } } of assertions) {
    const named = conditions.filter(({ type }) => type === GITHUB_BINDING_CONDITION);
    bindings.add(named.length === 1 ? named[0]!.value : undefined);
  }
  const proven = assertions.map(({ delegation }) => delegation.permission);
  const scope = scopeFor([...proven, ...requested]);
  const [bindingId] = bindings;
  return bindings.size === 1 && bindingId && scope && requested.length > 0
    && proven.some(p => p.operation === 'github:metadata:read') ? { ...scope, bindingId } : null;
}

/** Issues a token for one explicitly delegated repository and exact permissions. Workflow
 * editing remains mandatory approval; an assertion alone is never evidence of that approval.
 * docs/contracts/github/index.html#target-resolution */
export function createGithubProviderAdapter({ delegators, app, resolve, confirm, bindings, fetch, now }: {
  /** The issuer under which a delegator's subject is a Human ID of this Broker. */
  readonly delegators: string;
  readonly app: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  readonly resolve: GithubScopeResolver;
  readonly confirm?: (proofs: ConsistentPresentation['assertions']) => Promise<readonly ConfirmedApproval[]>;
  readonly bindings: Pick<GithubBindingStore, 'installations'>;
  readonly fetch: typeof globalThis.fetch;
  /** Unix seconds. */
  readonly now: () => number;
}): ProviderAdapter {
  return {
    // A binding never changes except to be released, so the one resolved is the one that issues.
    condition: integrationCondition`EXISTS (SELECT 1 FROM github_installation_bindings b
      JOIN github_accounts a ON a.human_id = b.bound_by AND a.linked_github_user_id = a.expected_github_user_id
      WHERE b.id = i.integration AND b.bound_by = i.delegator_subject AND b.unbound_at IS NULL)`,
    // GitHub fixes the lifetime at one hour; the rest allows for clock differences.
    maxLifetime: 3660,
    async resolve(presented, requested) {
      const { delegator } = presented;
      const named = delegator.issuer === delegators ? target(presented, requested) : null;
      const binding = named && (await bindings.installations()).find(({ binding }) => binding?.id === named.bindingId);
      if (!named || !binding) {
        return { integration: named?.bindingId ?? '', approvals: [], issue: async () => ({ status: 'failed' }),
          authority: { status: 'verified', value: { delegator, requested,
            permissions: requested.map(permission => ({ permission, held: false, approvalRequired: false })) } } };
      }

      const input: ResolvedScope = { installationId: binding.installationId, organizationId: binding.accountId,
        repositoryIds: named.repositoryIds, permissions: named.permissions };
      const scope = await resolve(input, delegator.subject);
      const prepared = prepareInstallationTokenRequest(scope);
      if (scope.status !== 'verified' || prepared.status !== 'prepared' || prepared.mandatoryApproval.status !== 'verified') {
        return { integration: named.bindingId, approvals: [], issue: async () => ({ status: 'failed' }),
          authority: { status: 'unavailable', reason: 'github-target-unavailable' } };
      }
      const mandatory = prepared.mandatoryApproval.value;
      const effective = prepared.capabilities.map(({ resource, operation }): Permission => ({ rprv: GITHUB_RPRV, resource, operation }));
      return {
        integration: named.bindingId,
        approvals: mandatory.length && confirm ? await confirm(presented.assertions) : [],
        authority: { status: 'verified', value: { delegator, requested, permissions: effective.map(permission => ({ permission, held: true,
          approvalRequired: mandatory.some(c => c.resource === permission.resource && c.operation === permission.operation) })) } },
        async issue() {
          const issued = await createInstallationToken(prepared.request, { fetch, now, jwt: async () => {
            const config = await app;
            if (!config) throw new Error('GitHub App is not configured');
            return githubAppJwt(config.key, config.clientId, now());
          } });
          if (issued.status !== 'issued') return { status: issued.status };
          const { token, expiresAt, response } = issued;
          return { status: 'issued', credential: token, expiresAt, revoke: () => revokeInstallationToken(token, { fetch }),
            // The comparison is exact, so a match shows these permissions and no others.
            observed: () => verifyInstallationTokenScope(scope, response, scope.value).status === 'matched'
              ? { status: 'verified', value: effective } : { status: 'unavailable', reason: 'github-scope-mismatch' } };
        },
      };
    },
  };
}
