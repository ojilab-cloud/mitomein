import { assertionExpiresAt } from './assertion-time.js';
import type { AuthenticatedSubject, CurrentRegistration } from './authenticated-subject.js';
import type { Condition, DelegationAssertion, Permission, Principal } from './delegation-assertion.js';
import type { ConditionRule, DelegationPolicy } from './policy.js';

/** One Permission with the conditions the verifier will have to enforce. */
interface Entrusted { readonly permission: Permission; readonly conditions: readonly Condition[] }

/** IDs are chosen per applicant, so an application is identified only by both together. */
interface ApplicationIdentity { readonly id: string; readonly applicant: AuthenticatedSubject }

/** Fixed when the application was accepted. */
export interface Application extends ApplicationIdentity {
  readonly audience: string;
  readonly expiresAt: number;
  readonly requests: readonly Entrusted[];
}

/** The Policy the evaluation adopted for one Permission, as currently recorded. `condition`
 * selects the delegatee here, while `conditions` are signed for the verifier to decide. */
export interface AdoptedPolicy<C> extends Pick<DelegationPolicy<C>, 'id' | 'delegator' | 'condition' | 'rule' | 'validFrom' | 'validUntil'> {
  readonly audiences: readonly string[];
  readonly permissions: readonly Permission[];
  readonly conditions: readonly Condition[];
  /** False once revoked. */
  readonly active: boolean;
}

/** The delegator's decision on one reviewed application, as currently recorded. */
export interface RequestApproval {
  readonly id: string;
  readonly approver: string;
  readonly application: ApplicationIdentity;
  readonly audience: string;
  /** Everything reviewed, each with the Policy it was reviewed under. */
  readonly reviewed: readonly (Entrusted & { readonly policyId: string })[];
  readonly validUntil: number | null;
  /** False once revoked. */
  readonly active: boolean;
}

/** Unsigned and uncommitted. The committing side must recheck `basis` against revocation in
 * the same step that records it, and release the signed assertion only after that. */
export interface DelegationCandidate {
  readonly assertion: DelegationAssertion;
  readonly basis: { readonly application: ApplicationIdentity; readonly policyId: string; readonly approvalId: string | null };
}

const sameApplicant = (a: AuthenticatedSubject, b: AuthenticatedSubject): boolean =>
  a.principal === b.principal && a.delegator === b.delegator && a.binding.method === b.binding.method
  && a.binding.id === b.binding.id && a.binding.keyThumbprint === b.binding.keyThumbprint;
export const samePermission = (a: Permission, b: Permission): boolean =>
  a.rprv === b.rprv && a.resource === b.resource && a.operation === b.operation;
export const sameConditions = (a: readonly Condition[], b: readonly Condition[]): boolean =>
  a.length === b.length && a.every((c, i) => c.type === b[i]!.type && c.value === b[i]!.value);
/** The single entry for a Permission; an ambiguous list has none. */
export function entryFor<E extends Entrusted>(entries: readonly E[], permission: Permission): E | undefined {
  const found = entries.filter(e => samePermission(e.permission, permission));
  return found.length === 1 ? found[0] : undefined;
}

/** Rechecks the basis adopted for one Permission of one application; null if anything is not
 * established. It does not choose a Policy, and knows nothing of what the Provider requires:
 * the management side forbids such Permits and the verifier enforces the rest at exercise. */
export function prepareDelegation<C>({ now, issuer, delegationId, subject, registration, application, permission, policy, approval, conditionHolds, identify }: {
  readonly now: number;
  readonly issuer: string;
  readonly delegationId: string;
  /** Authenticated for this call, with possession of the key proven. */
  readonly subject: AuthenticatedSubject;
  /** Read again from the current records. */
  readonly registration: CurrentRegistration;
  readonly application: Application;
  readonly permission: Permission;
  readonly policy: AdoptedPolicy<C>;
  /** Null exactly when the Policy is a Permit. */
  readonly approval: RequestApproval | null;
  readonly conditionHolds: ConditionRule<C>;
  /** Supplied by the authentication adapter, which alone knows the issuers of its local names.
   * null means that it has no product identity for the applicant. */
  readonly identify: (applicant: AuthenticatedSubject) => { readonly delegator: Principal; readonly delegatee: Principal } | null;
}): DelegationCandidate | null {
  const { applicant, audience } = application;
  const request = entryFor(application.requests, permission);
  if (!sameApplicant(subject, applicant) || !sameApplicant(registration, applicant) || !registration.active
    || !Number.isSafeInteger(application.expiresAt) || now >= application.expiresAt || !request) return null;

  if (!policy.active || policy.delegator !== applicant.delegator || !(policy.validFrom <= now)
    || !policy.audiences.includes(audience) || !policy.permissions.some(p => samePermission(p, permission))
    || !sameConditions(policy.conditions, request.conditions)
    || conditionHolds(policy.condition, registration) !== true) return null;

  if (policy.rule === 'ApprovalRequest') {
    const reviewed = approval && entryFor(approval.reviewed, permission);
    if (!reviewed || !approval.active || approval.approver !== applicant.delegator
      || approval.application.id !== application.id || !sameApplicant(approval.application.applicant, applicant)
      || approval.audience !== audience || reviewed.policyId !== policy.id
      || !sameConditions(reviewed.conditions, request.conditions)) return null;
  } else if (policy.rule !== 'Permit' || approval !== null) return null;

  // Also refuses a deadline that has already been reached.
  const expiresAt = assertionExpiresAt(now, [subject.binding.validUntil, registration.binding.validUntil, policy.validUntil,
    ...(approval ? [approval.validUntil] : [])]);
  const identities = identify(applicant);
  if (expiresAt === null || !identities) return null;
  const { delegator, delegatee } = identities;
  return {
    assertion: { issuer, audience, presenterKey: applicant.binding.keyThumbprint, issuedAt: now, expiresAt,
      delegation: { id: delegationId, delegator, delegatee, permission: request.permission, conditions: request.conditions } },
    basis: { application: { id: application.id, applicant }, policyId: policy.id, approvalId: approval?.id ?? null },
  };
}
