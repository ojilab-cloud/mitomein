import { evaluateDelegatedCapabilities, type Capability, type DelegationPolicy, type Evidence, type PolicyReference } from './policy.js';

export type DaPrincipal = { readonly kind: 'human' | 'workload'; readonly id: string };
export interface DaBinding {
  readonly delegator: DaPrincipal;
  readonly delegatee: string;
  readonly recipient: string;
  readonly useMode: 'direct' | 'proxy';
}
export interface DaContext extends DaBinding { readonly request: string }
export type HypervTarget = { readonly host: string } & (
  | { readonly kind: 'all-vms' }
  | { readonly kind: 'vm'; readonly vm: string; readonly presenterKeyRef: string; readonly guestRegistrationId: string }
);
export interface DaPolicy {
  readonly policy: Omit<DelegationPolicy, 'condition'> & {
    readonly condition: DelegationPolicy['condition'] | { readonly kind: 'hyperv'; readonly target: HypervTarget };
  };
  readonly binding: DaBinding;
  readonly allowsRedelegation: boolean;
}
export interface DaApproval {
  readonly id: string;
  readonly context: DaContext;
  readonly permissions: readonly Capability[];
  readonly validFrom: number;
  readonly validUntil: number;
  readonly allowsRedelegation: boolean;
}
export type DaEvidenceReference = { readonly kind: 'policy' | 'approval'; readonly id: string };
export interface DaDelegation {
  readonly id: string;
  readonly audience: string;
  readonly presenterKeyRef: string;
  readonly context: DaContext;
  readonly permissions: readonly Capability[];
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly redelegates: boolean;
  readonly parentId: string | null;
  readonly policies: readonly PolicyReference[];
  readonly approvalId: string | null;
}
export interface DaIssuanceState {
  readonly human: string;
  readonly maxTtl: number;
  readonly now: number;
  readonly serial: number;
  readonly policies: readonly DaPolicy[];
  readonly approvals: readonly DaApproval[];
  readonly withdrawals: readonly DaEvidenceReference[];
  readonly delegations: readonly DaDelegation[];
}
export interface DaIssueRequest {
  readonly context: DaContext;
  readonly permissions: readonly Capability[];
  readonly ttl: number;
  readonly redelegates: boolean;
  readonly parentId: string | null;
  readonly approvalId: string | null;
}
export interface DaIssuanceChecks {
  /** Authenticator binds the complete request context. Root actor is the delegatee;
   * child actor is the parent delegatee, not the child or a supplied parent ID. */
  readonly authentication: Evidence<{ readonly context: DaContext; readonly actor: string; readonly sessionId: string; readonly sessionUntil: number; readonly environmentPolicyId?: string }>;
  /** Trusted target-condition evaluation, not a requester-selected verifier. */
  readonly verifier: Evidence<{ readonly context: DaContext; readonly permissions: readonly Capability[]; readonly audience: string }>;
  /** Authenticator has verified the delegatee's own key for this request.
   * A parent's authenticated request alone is not evidence of the child's key. */
  readonly presenter: Evidence<{ readonly context: DaContext; readonly presenterKeyRef: string; readonly sessionUntil: number }>;
  readonly authority: Evidence<readonly Capability[]>;
  readonly mandatoryApproval: Evidence<readonly Capability[]>;
}
export type DaIssuanceResult =
  | { readonly status: 'issued'; readonly state: DaIssuanceState; readonly delegation: DaDelegation }
  | { readonly status: 'rejected'; readonly state: DaIssuanceState; readonly reason: 'input' | 'unavailable' | 'authentication' | 'scope' | 'policy' | 'approval' | 'parent' | 'ancestor-evidence' | 'expiry' };

const sameAtom = (a: Capability, b: Capability): boolean => a.resource === b.resource && a.operation === b.operation;
const within = (a: readonly Capability[], b: readonly Capability[]): boolean => a.every(x => b.some(y => sameAtom(x, y)));
const sameBinding = (a: DaBinding, b: DaBinding): boolean => a.delegator.kind === b.delegator.kind && a.delegator.id === b.delegator.id
  && a.delegatee === b.delegatee && a.recipient === b.recipient && a.useMode === b.useMode;
const sameContext = (a: DaContext, b: DaContext): boolean => a.request === b.request && sameBinding(a, b);
const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const withdrawn = (s: DaIssuanceState, kind: DaEvidenceReference['kind'], id: string): boolean => s.withdrawals.some(r => r.kind === kind && r.id === id);
const policyLive = (s: DaIssuanceState, p: DaPolicy): boolean => !withdrawn(s, 'policy', p.policy.id)
  && p.policy.validFrom <= s.now && (p.policy.validUntil === null || s.now < p.policy.validUntil);
const nonempty = (s: string): boolean => typeof s === 'string' && s.length > 0;
const validHypervTarget = (t: HypervTarget): boolean => nonempty(t.host)
  && (t.kind === 'all-vms' || (t.kind === 'vm' && nonempty(t.vm) && nonempty(t.presenterKeyRef) && nonempty(t.guestRegistrationId)));
const approvalLive = (s: DaIssuanceState, a: DaApproval): boolean => !withdrawn(s, 'approval', a.id) && a.validFrom <= s.now && s.now < a.validUntil;

/** Internal, offline pre-signing prototype. The confirmed snapshot is an A-03
 * input, not authentication or a DAO. Only the instance DA runs these transitions.
 * No Assertion, signature, credential, HTTP route or production store is created. */
export function createDaIssuanceState(config: { readonly human: string; readonly maxTtl: number; readonly now: number },
  confirmed: Evidence<{ readonly human: string; readonly policies: readonly DaPolicy[]; readonly approvals: readonly DaApproval[] }>): DaIssuanceState {
  if (!config.human || !time(config.now) || !time(config.maxTtl) || config.maxTtl === 0
    || confirmed.status !== 'verified' || confirmed.value.human !== config.human) throw new Error('Invalid DA configuration or confirmed evidence');
  const { policies, approvals } = confirmed.value;
  if (new Set(policies.map(p => p.policy.id)).size !== policies.length || new Set(approvals.map(a => a.id)).size !== approvals.length
    || policies.some(({ policy: p }) => p.delegator !== config.human || !time(p.validFrom)
      || (p.validUntil !== null && (!time(p.validUntil) || p.validUntil <= p.validFrom))
      || !time(p.maxGrantDuration) || p.maxGrantDuration < 1 || p.maxGrantDuration > 3600
      || (p.rule !== 'Permit' && p.rule !== 'ApprovalRequest')
      || (p.condition.kind !== 'cli' && p.condition.kind !== 'cli-session' && p.condition.kind !== 'hyperv')
      || (p.condition.kind === 'hyperv' && !validHypervTarget(p.condition.target)))
    || approvals.some(a => !time(a.validFrom) || !time(a.validUntil) || a.validUntil <= a.validFrom)) throw new Error('Invalid confirmed evidence');
  return structuredClone({ ...config, serial: 0, policies, approvals, withdrawals: [], delegations: [] });
}

export function advanceDaIssuanceTime(state: DaIssuanceState, now: number): DaIssuanceState {
  if (!time(now) || now < state.now) throw new Error('DA time must not go backwards');
  return { ...state, now };
}

/** A confirmed withdrawal is independent of the immutable approval and records. */
export function withdrawDaEvidence(state: DaIssuanceState,
  confirmation: Evidence<{ readonly human: string; readonly reference: DaEvidenceReference }>): DaIssuanceState {
  if (confirmation.status !== 'verified' || confirmation.value.human !== state.human) throw new Error('Withdrawal is not confirmed by the instance Human');
  const reference = confirmation.value.reference;
  if (reference.kind !== 'policy' && reference.kind !== 'approval') throw new Error('Invalid evidence reference');
  if (withdrawn(state, reference.kind, reference.id)) return state;
  return { ...state, withdrawals: [...state.withdrawals, structuredClone(reference)] };
}

/** Synchronous state transition is the prototype's serialization point (A-05).
 * Callers must use the returned state, never commit a result from a stale state.
 * Production transactional storage and authentication remain separate work. */
export function issueDaDelegation(state: DaIssuanceState, request: DaIssueRequest, checks: DaIssuanceChecks): DaIssuanceResult {
  const reject = (reason: Extract<DaIssuanceResult, { status: 'rejected' }>['reason']): DaIssuanceResult => ({ status: 'rejected', state, reason });
  if (!time(request.ttl) || request.ttl < 1 || request.ttl > state.maxTtl || !time(state.now + request.ttl)
    || !Number.isSafeInteger(state.serial + 1) || request.permissions.length === 0) return reject('input');
  if (checks.authentication.status !== 'verified' || checks.verifier.status !== 'verified' || checks.presenter.status !== 'verified'
    || checks.authority.status !== 'verified' || checks.mandatoryApproval.status !== 'verified') return reject('unavailable');
  const auth = checks.authentication.value;
  const verifier = checks.verifier.value;
  const presenter = checks.presenter.value;
  if (!sameContext(auth.context, request.context) || !time(auth.sessionUntil) || auth.sessionUntil <= state.now
    || !sameContext(verifier.context, request.context) || !within(request.permissions, verifier.permissions) || !within(verifier.permissions, request.permissions)
    || typeof verifier.audience !== 'string' || verifier.audience.length === 0
    || !sameContext(presenter.context, request.context) || typeof presenter.presenterKeyRef !== 'string' || presenter.presenterKeyRef.length === 0
    || !time(presenter.sessionUntil) || presenter.sessionUntil <= state.now) return reject('authentication');
  if (!within(request.permissions, checks.authority.value)) return reject('scope');
  const parent = request.parentId === null ? null : state.delegations.find(d => d.id === request.parentId);
  if (request.parentId !== null && !parent) return reject('parent');
  if (parent) {
    if (request.context.delegator.kind !== 'workload' || request.context.delegator.id !== parent.context.delegatee
      || auth.actor !== parent.context.delegatee || !parent.redelegates || !within(request.permissions, parent.permissions)
      || parent.issuedAt > state.now || parent.expiresAt <= state.now) return reject('parent');
  } else if (request.context.delegator.kind !== 'human' || request.context.delegator.id !== state.human || auth.actor !== request.context.delegatee) return reject('authentication');

  // Derive dependencies from the actual immutable parent records. The requester
  // cannot omit a grandparent or replace a withdrawn policy with an equivalent one.
  const seen = new Set<string>();
  let ancestor = parent;
  while (ancestor) {
    if (seen.has(ancestor.id)) return reject('ancestor-evidence');
    seen.add(ancestor.id);
    if (ancestor.policies.some(r => {
      const p = state.policies.find(p => p.policy.id === r.policyId);
      return !p || !policyLive(state, p);
    }) || (ancestor.approvalId !== null && !state.approvals.some(a => a.id === ancestor!.approvalId && approvalLive(state, a)))) return reject('ancestor-evidence');
    const next = ancestor.parentId === null ? null : state.delegations.find(d => d.id === ancestor!.parentId);
    if (next === undefined) return reject('ancestor-evidence');
    ancestor = next;
  }

  const eligible = state.policies.filter(p => policyLive(state, p) && sameBinding(p.binding, request.context)
    && (auth.environmentPolicyId === undefined
      ? p.policy.condition.kind === 'cli' || (p.policy.condition.kind === 'cli-session' && p.policy.condition.sessionId === auth.sessionId)
      : p.policy.condition.kind === 'hyperv' && p.policy.id === auth.environmentPolicyId)
    && (!request.redelegates || p.allowsRedelegation));
  const evaluated = evaluateDelegatedCapabilities(request.permissions, eligible.map(p => p.policy));
  if (evaluated.decision === 'NotDelegated') return reject('policy');
  const needsApproval = evaluated.decision === 'ApprovalRequest'
    || request.permissions.some(c => checks.mandatoryApproval.status === 'verified' && checks.mandatoryApproval.value.some(a => sameAtom(a, c)));
  const approval = request.approvalId === null ? null : state.approvals.find(a => a.id === request.approvalId);
  if (needsApproval ? !approval || !approvalLive(state, approval) || !sameContext(approval.context, request.context)
    || !within(request.permissions, approval.permissions) || (request.redelegates && !approval.allowsRedelegation) : request.approvalId !== null) return reject('approval');
  const sources = evaluated.policies.map(r => eligible.find(p => p.policy.id === r.policyId)!);
  const expiresAt = Math.min(state.now + request.ttl, auth.sessionUntil, presenter.sessionUntil, parent?.expiresAt ?? Infinity,
    approval?.validUntil ?? Infinity, ...sources.flatMap(p => [p.policy.validUntil ?? Infinity, state.now + p.policy.maxGrantDuration]));
  if (!time(expiresAt) || expiresAt <= state.now) return reject('expiry');
  const delegation: DaDelegation = structuredClone({ id: `delegation-${state.serial}`, audience: verifier.audience,
    presenterKeyRef: presenter.presenterKeyRef, context: request.context, permissions: request.permissions,
    issuedAt: state.now, expiresAt, redelegates: request.redelegates, parentId: request.parentId,
    policies: evaluated.policies, approvalId: request.approvalId });
  return { status: 'issued', delegation, state: { ...state, serial: state.serial + 1, delegations: [...state.delegations, structuredClone(delegation)] } };
}
