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

/** The parties and proofs of a presentation that is consistent in itself. Not an authorization. */
export interface ConsistentPresentation {
  readonly delegator: Principal;
  readonly delegatee: Principal;
  readonly assertions: readonly AuthenticatedAssertion[];
}

/** The Provider's own rules applied to one request, confirmed now and for this delegator.
 * Every permission the Credential would really carry is listed, including implied ones. */
export interface EffectiveAuthority {
  readonly delegator: Principal;
  /** What the Provider's rules were asked about, recorded by the resolver. */
  readonly requested: readonly Permission[];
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
  readonly grounds: readonly {
    readonly permission: Permission; readonly issuer: string; readonly delegationId: string;
    /** The Provider required the explicit approval, which was confirmed. */
    readonly approvalRequired: boolean;
  }[];
}

const samePrincipal = (a: Principal, b: Principal): boolean => a.issuer === b.issuer && a.subject === b.subject;
const samePermission = (a: Permission, b: Permission): boolean =>
  a.rprv === b.rprv && a.resource === b.resource && a.operation === b.operation;
const includesAll = (all: readonly Permission[], some: readonly Permission[]): boolean =>
  some.every(p => all.some(q => samePermission(p, q)));

/** Everything that needs neither the Provider nor the replay record. Call it first, then record
 * the presentation against replay, and only then ask the Provider. It covers
 * times, parties, recipient, conditions, and a proof for each requested permission.
 * `assertions` are the verification results of `request.assertions`, in the same order.
 * Only handing the Credential directly to the delegatee is supported. */
export function checkPresentation(now: number, presentation: ExercisePresentation,
  assertions: readonly (AuthenticatedAssertion | null)[],
  holds: (condition: Condition, rprv: string) => boolean | undefined): ConsistentPresentation | null {
  const { request } = presentation;
  const first = assertions[0];
  if (!first || assertions.length !== request.assertions.length) return null;
  const { delegator, delegatee } = first.delegation;
  const verified: AuthenticatedAssertion[] = [];
  for (const a of assertions) {
    // One whose own conditions fail refuses the request even when another covers its permission.
    if (!a || a.audience !== first.audience || a.presenterKey !== presentation.presenterKeyThumbprint
      || !samePrincipal(a.delegation.delegator, delegator) || !samePrincipal(a.delegation.delegatee, delegatee)
      || !proofTimesAccepted(now, a, presentation)
      || !delegationAllows(a, a.delegation.permission, c => holds(c, a.delegation.permission.rprv))) return null;
    verified.push(a);
  }
  return samePrincipal(request.recipient, delegatee) && request.permissions.length > 0
    && includesAll(verified.map(a => a.delegation.permission), request.permissions)
    ? { delegator, delegatee, assertions: verified } : null;
}

/** All or nothing: null unless every requirement of this request is met. Call it immediately
 * before the payout, with a fresh `now` and the evidence obtained after recording against
 * replay. It repeats `checkPresentation`, so the times are always checked again.
 * The issued Credential must still be compared with `grounds` before it is handed over.
 * docs/contracts/delegation/authority.html#assertion-verification */
export function authorizeExercise(now: number, presentation: ExercisePresentation,
  assertions: readonly (AuthenticatedAssertion | null)[], holds: (condition: Condition, rprv: string) => boolean | undefined,
  authority: Evidence<EffectiveAuthority>, approvals: readonly ConfirmedApproval[]): AuthorizedExercise | null {
  const checked = checkPresentation(now, presentation, assertions, holds);
  if (!checked || authority.status !== 'verified') return null;
  const { delegator, delegatee } = checked;
  const { requested, permissions: effective } = authority.value;
  const asked = presentation.request.permissions;
  // Every proof, and so every requested permission, must be part of the effective set.
  if (!samePrincipal(authority.value.delegator, delegator) || !includesAll(requested, asked) || !includesAll(asked, requested)
    || !includesAll(effective.map(e => e.permission), checked.assertions.map(a => a.delegation.permission))) return null;

  const grounds: AuthorizedExercise['grounds'][number][] = [];
  for (const { permission, held, approvalRequired } of effective) {
    const ground = checked.assertions.find(({ issuer, delegation: d }) => samePermission(d.permission, permission)
      && (approvalRequired === false || approvals.some(approval => approval.issuer === issuer && approval.delegationId === d.id
        && samePrincipal(approval.delegator, delegator) && samePrincipal(approval.delegatee, delegatee)
        && samePermission(approval.permission, permission))));
    if (held !== true || !ground) return null;
    grounds.push({ permission, issuer: ground.issuer, delegationId: ground.delegation.id, approvalRequired });
  }
  return { delegator, delegatee, grounds };
}

/** Whether a Credential carries exactly what was authorized, neither more nor less. `observed`
 * is every permission the Provider's response shows, including implied ones. */
export function carriesExactly({ grounds }: AuthorizedExercise, observed: Evidence<readonly Permission[]>): boolean {
  const authorized = grounds.map(ground => ground.permission);
  return observed.status === 'verified' && includesAll(authorized, observed.value) && includesAll(observed.value, authorized);
}
