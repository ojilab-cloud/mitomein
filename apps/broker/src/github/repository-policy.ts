import type { Capability, EvaluationInput } from '../domain/policy.js';
import type { ResolvedScope } from './scope.js';

export function repositoryRead(operation: string): boolean {
  return operation === 'github:metadata:read' || operation === 'github:contents:read';
}

type PolicyEvidence = Pick<EvaluationInput, 'authority' | 'policies'>;

/** Resolve organization read rules only against the exact repository set verified by GitHub.
 * Keep overlapping rules so an explicit denial or approval requirement still takes precedence.
 */
export function resolveRepositoryRules({ authority, policies }: PolicyEvidence, scope: ResolvedScope): PolicyEvidence {
  const group = `github:repositories:${scope.organizationId}`;
  const expand = <T extends Capability>(rule: T): T[] =>
    rule.resource === group && repositoryRead(rule.operation)
      ? scope.repositoryIds.map(id => ({ ...rule, resource: `github:repository:${id}` }))
      : [rule];
  return {
    authority: authority.status === 'verified' && authority.value !== null
      ? { status: 'verified', value: { ...authority.value, capabilities: authority.value.capabilities.flatMap(expand) } }
      : authority,
    policies: policies.status === 'verified'
      ? { status: 'verified', value: policies.value.map(policy => ({ ...policy, rules: policy.rules.flatMap(expand) })) }
      : policies,
  };
}
