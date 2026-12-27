import type { Capability, EvaluationInput } from '../domain/policy.js';
import { isSupportedPermissionLevel, permissionResourceKind, type ResolvedScope } from './scope.js';

export function repositoryOperation(operation: string): boolean {
  const match = /^github:([a-z_]+):(read|write)$/.exec(operation);
  return !!match && permissionResourceKind(match[1]!) === 'repository'
    && isSupportedPermissionLevel(match[1]!, match[2]);
}

type PolicyEvidence = Pick<EvaluationInput, 'policies'>;

/** Expand repository groups only within the installation scope verified by GitHub.
 * Organization permissions and explicit repository atoms are never reinterpreted.
 */
export function resolveRepositoryRules({ policies }: PolicyEvidence, scope: ResolvedScope): PolicyEvidence {
  const group = `github:repositories:${scope.organizationId}`;
  const expand = (permission: Capability): Capability[] =>
    permission.resource === group && repositoryOperation(permission.operation)
      ? scope.repositoryIds.map(id => ({ ...permission, resource: `github:repository:${id}` }))
      : [permission];
  return {
    policies: policies.status === 'verified'
      ? { status: 'verified', value: policies.value.map(policy => ({ ...policy, permissions: policy.permissions.flatMap(expand) })) }
      : policies,
  };
}
