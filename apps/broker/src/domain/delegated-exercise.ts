import { proofTimesAccepted } from './assertion-time.js';
import { delegationAllows, type AuthenticatedAssertion, type Condition, type Permission, type Principal } from './delegation-assertion.js';
import type { Evidence } from './policy.js';

/** A request whose signature by the presenter key is verified. The recipient and
 * permissions are signed, but remain the presenter's claims. */
export interface ExercisePresentation {
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly presenterKeyThumbprint: string;
  readonly request: {
    readonly recipient: Principal;
    readonly permissions: readonly Permission[];
    readonly assertions: readonly string[];
  };
}

/** The Provider's own rules applied to this request, confirmed now and for this delegator.
 * Every permission the Credential would really carry is listed, including implied ones. */
export interface EffectiveAuthority {
  readonly delegator: Principal;
  readonly permissions: readonly {
    readonly permission: Permission;
    /** The delegator holds it now. */
    readonly held: boolean;
    readonly approvalRequired: boolean;
  }[];
}

/** The delegator's explicit approval of the one application that this Delegation came from.
 * The verifier confirms it separately; nothing in an assertion is evidence of it. */
export interface ConfirmedApproval {
  readonly issuer: string;
  readonly delegationId: string;
  readonly delegator: Principal;
  readonly delegatee: Principal;
  readonly permission: Permission;
}

/** The Delegation relied on for each effective permission, for issuance and audit. */
export interface AuthorizedExercise {
  readonly delegator: Principal;
  readonly delegatee: Principal;
  readonly grounds: readonly { readonly permission: Permission; readonly issuer: string; readonly delegationId: string }[];
}

const samePrincipal = (a: Principal, b: Principal): boolean => a.issuer === b.issuer && a.subject === b.subject;
const samePermission = (a: Permission, b: Permission): boolean =>
  a.rprv === b.rprv && a.resource === b.resource && a.operation === b.operation;

/** All or nothing: null unless every requirement of this request is met. Call at presentation
 * and again, with a fresh `now` and fresh evidence, immediately before the payout. The
 * presentation must be recorded against replay between the two calls.
 * The issued Credential must still be compared with `grounds` before it is handed over.
 * `assertions` are the verification results of `request.assertions`, in the same order.
 * Only handing the Credential directly to the delegatee is supported.
 * docs/contracts/delegation/authority.html#assertion-verification */
export function authorizeExercise(now: number, presentation: ExercisePresentation,
  assertions: readonly (AuthenticatedAssertion | null)[], authority: Evidence<EffectiveAuthority>,
  approvals: readonly ConfirmedApproval[], holds: (condition: Condition) => boolean | undefined): AuthorizedExercise | null {
  const { request } = presentation;
  const first = assertions[0];
  if (!first || authority.status !== 'verified' || assertions.length !== request.assertions.length) return null;
  const { delegator, delegatee } = first.delegation;
  const effective = authority.value.permissions;
  if (!samePrincipal(authority.value.delegator, delegator) || !samePrincipal(request.recipient, delegatee)
    || request.permissions.length === 0
    || !request.permissions.every(p => effective.some(e => samePermission(e.permission, p)))) return null;

  const verified: AuthenticatedAssertion[] = [];
  for (const a of assertions) {
    // One that serves no effective permission, or whose own conditions fail, refuses the
    // request even when another assertion covers the same permission.
    if (!a || a.audience !== first.audience || a.presenterKey !== presentation.presenterKeyThumbprint
      || !samePrincipal(a.delegation.delegator, delegator) || !samePrincipal(a.delegation.delegatee, delegatee)
      || !proofTimesAccepted(now, a, presentation)
      || !effective.some(e => delegationAllows(a, e.permission, holds))) return null;
    verified.push(a);
  }

  const grounds: AuthorizedExercise['grounds'][number][] = [];
  for (const { permission, held, approvalRequired } of effective) {
    const ground = verified.find(({ issuer, delegation: d }) => samePermission(d.permission, permission)
      && (approvalRequired === false || approvals.some(approval => approval.issuer === issuer && approval.delegationId === d.id
        && samePrincipal(approval.delegator, delegator) && samePrincipal(approval.delegatee, delegatee)
        && samePermission(approval.permission, permission))));
    if (held !== true || !ground) return null;
    grounds.push({ permission, issuer: ground.issuer, delegationId: ground.delegation.id });
  }
  return { delegator, delegatee, grounds };
}
