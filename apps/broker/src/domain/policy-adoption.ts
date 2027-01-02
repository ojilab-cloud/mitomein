import type { CurrentRegistration } from './authenticated-subject.js';
import type { Permission } from './delegation-assertion.js';
import { entryFor, sameConditions, samePermission, type AdoptedPolicy, type Application } from './delegation-candidate.js';
import type { ConditionRule } from './policy.js';

/** Whether the Provider requires an approval; undefined when it is not known. */
export type ApprovalRequired = (permission: Permission) => boolean | undefined;

/** Chooses the one Policy each Permission of an application will rest on, in the order applied
 * for. Permissions are matched separately, so conditions and sources are never mixed. null only
 * records that nothing supports that Permission; what follows for the others is not decided here.
 * Throws when a condition is not understood, because the choice could then differ. */
export function adoptPolicies<C>({ now, application, registration, policies, conditionHolds, approvalRequired }: {
  readonly now: number;
  readonly application: Application;
  readonly registration: CurrentRegistration;
  /** As currently recorded for the delegator. */
  readonly policies: readonly AdoptedPolicy<C>[];
  readonly conditionHolds: ConditionRule<C>;
  readonly approvalRequired: ApprovalRequired;
}): readonly (AdoptedPolicy<C> | null)[] {
  const eligible = policies.filter(policy => {
    const holds = conditionHolds(policy.condition, registration);
    if (holds === null) throw new Error('Unsupported delegation policy condition');
    return holds && policy.active && policy.delegator === application.applicant.delegator
      && policy.validFrom <= now && (policy.validUntil === null || now < policy.validUntil)
      && policy.audiences.includes(application.audience);
    // A Permit wins over an ApprovalRequest; the ID only makes the choice repeatable.
  }).sort((a, b) => Number(a.rule !== 'Permit') - Number(b.rule !== 'Permit') || (a.id < b.id ? -1 : 1));
  return application.requests.map(({ permission, conditions }) => entryFor(application.requests, permission)
    && eligible.find(policy => policy.permissions.some(p => samePermission(p, permission))
      && sameConditions(policy.conditions, conditions)
      // Confirmed as a Permit before the Provider came to require an approval, or not known.
      && (policy.rule !== 'Permit' || approvalRequired(permission) === false)) || null);
}
