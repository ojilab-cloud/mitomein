import type { DaPolicy } from '../domain/da-issuance.js';
import type { DaExchangePlan, DaExchangeRequest } from '../domain/da-exchange.js';
import type { Evidence } from '../domain/policy.js';
import { withinDaScope } from '../domain/da-assertion.js';
import { resolveRepositoryRules } from './repository-policy.js';
import { prepareInstallationTokenRequest, type PreparedScope, type ResolvedScope } from './scope.js';

export interface GithubDaScope {
  readonly scope: ResolvedScope;
  readonly prepared: PreparedScope;
  readonly policies: readonly DaPolicy[];
}

/** Internal bridge only. Resolution/owner evidence and confirmed DA bindings must
 * already be trusted. This neither authenticates a Human nor creates DA evidence.
 * Keep installation/organization IDs alongside atoms: atoms cannot recover them. */
export function prepareGithubDaScope(scope: Evidence<ResolvedScope>, policies: readonly DaPolicy[]): Evidence<GithubDaScope> {
  const prepared = prepareInstallationTokenRequest(scope);
  if (prepared.status !== 'prepared' || scope.status !== 'verified') {
    return { status: 'unavailable', reason: prepared.status === 'rejected' ? prepared.reason : 'unresolved-target' };
  }
  const resolved = resolveRepositoryRules({ policies: { status: 'verified', value: policies.map(p => p.policy) } }, scope.value).policies;
  if (resolved.status !== 'verified') return resolved;
  return { status: 'verified', value: structuredClone({ scope: scope.value, prepared,
    policies: policies.map((p, i) => ({ ...p, policy: resolved.value[i]! })) }) };
}

/** No direct IAT plan is currently enforceable. GitHub fixes expiry at issuance
 * plus one hour, and offers no requested absolute deadline. Even equality at
 * preparation cannot bound subsequent issuance latency. Do not mint a token and
 * then use response checks or best-effort revocation as deadline enforcement. */
export function prepareGithubDaDirectExchange(scope: Evidence<ResolvedScope>, request: DaExchangeRequest): Evidence<DaExchangePlan<never>> {
  const resolved = prepareGithubDaScope(scope, []);
  if (resolved.status !== 'verified') return resolved;
  const effective = resolved.value.prepared.capabilities;
  if (!withinDaScope(effective, request.permissions) || !withinDaScope(request.permissions, effective)) {
    return { status: 'unavailable', reason: 'github-effective-scope-mismatch' };
  }
  return { status: 'unavailable', reason: 'github-fixed-hour-unenforceable' };
}
