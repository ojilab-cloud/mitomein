import type { AuthenticatedSubject, CurrentRegistration } from './authenticated-subject.js';
import { parsePolicyCondition } from './policy-content.js';

/** Exact, provider-resolved resource/operation pairs; no wildcard or implied permissions. */
export interface Capability {
  readonly resource: string;
  readonly operation: string;
}

export type Evidence<T> =
  | { readonly status: 'verified'; readonly value: T }
  | { readonly status: 'unavailable'; readonly reason: string };

/** The signature/replay verifier supplies this binding, not the requesting client. */
export interface VerifiedRequest {
  readonly id: string;
  readonly delegator: string;
  readonly workload: string;
  readonly binding: AuthenticatedSubject['binding'];
  readonly recipient: string;
  readonly expiresAt: number;
  readonly grantExpiresAt: number;
  readonly effectiveCapabilities: Evidence<readonly Capability[]>;
}

export type PolicyCondition = { readonly kind: 'cli' } | { readonly kind: 'cli-session'; readonly sessionId: string };

/** Immutable policies from the owner's current, active snapshot. */
export interface DelegationPolicy<Condition = PolicyCondition> {
  readonly id: string;
  readonly delegator: string;
  readonly permissionSetId: string;
  readonly condition: Condition;
  readonly rule: 'Permit' | 'ApprovalRequest';
  readonly validFrom: number;
  readonly validUntil: number | null;
  readonly maxGrantDuration: number;
  readonly permissions: readonly Capability[];
}

export interface EvaluationInput<Condition = PolicyCondition> {
  readonly now: number;
  readonly request: Evidence<VerifiedRequest>;
  readonly registration: Evidence<CurrentRegistration>;
  /** Owner and provider upper bounds are verified outside this evaluator. */
  readonly policies: Evidence<readonly DelegationPolicy<Condition>[]>;
  /** Provider classification is an additional restriction, never a permission source. */
  readonly mandatoryApproval: Evidence<readonly Capability[]>;
}

export interface PolicyReference {
  readonly policyId: string;
  readonly capabilities: readonly Capability[];
}

/** Decides whether a condition holds for verified registration facts.
 * null means the condition is not understood, which fails the whole evaluation. */
export type ConditionRule<Condition> = (condition: Condition, registration: CurrentRegistration) => boolean | null;

/** CLI conditions hold only for registrations verified by the CLI adapter, even if IDs coincide. */
export const cliCondition: ConditionRule<PolicyCondition> = (condition, { binding }) => {
  const parsed = parsePolicyCondition(condition);
  if (!parsed) return null;
  return binding.method === 'cli' && (parsed.kind === 'cli' || parsed.sessionId === binding.id);
};

/** The 'session' names below are the published reason codes; they apply to any registration. */
export type EvaluationResult =
  | { readonly status: 'failed'; readonly stage: 'request' | 'session' | 'policies' | 'effectiveCapabilities' | 'mandatoryApproval' | 'input'; readonly reason: string }
  | { readonly status: 'evaluated'; readonly decision: 'Deny'; readonly reason: 'session-inactive' | 'session-mismatch' | 'request-expired' | 'authority-out-of-scope'; readonly policies: readonly PolicyReference[] }
  | { readonly status: 'evaluated'; readonly decision: 'Permit' | 'RequireApproval'; readonly reason: 'preapproved' | 'approval-required'; readonly policies: readonly PolicyReference[] };

const same = (a: Capability, b: Capability): boolean => a.resource === b.resource && a.operation === b.operation;
const compare = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;
const capabilityOrder = (a: Capability, b: Capability): number => compare(a.resource, b.resource) || compare(a.operation, b.operation);

/** Provider-independent additive union. Callers supply only policies eligible for
 * the owner, session and requested lifetime. One sufficient source per atom is
 * retained; overlap with ApprovalRequest cannot weaken a Permit.
 */
export function evaluateDelegatedCapabilities(capabilities: readonly Capability[], policies: readonly Pick<DelegationPolicy, 'id' | 'rule' | 'permissions'>[]): {
  readonly decision: 'Permit' | 'ApprovalRequest' | 'NotDelegated';
  readonly policies: readonly PolicyReference[];
} {
  const ordered = [...policies].sort((a, b) => Number(a.rule !== 'Permit') - Number(b.rule !== 'Permit') || compare(a.id, b.id));
  const atoms = [...capabilities].sort(capabilityOrder).filter((c, index, all) => index === 0 || !same(c, all[index - 1]!));
  if (atoms.length === 0) return { decision: 'NotDelegated', policies: [] };
  const support = atoms.map(atom => ({ atom, candidates: ordered.filter(p => p.permissions.some(c => same(c, atom))) }));
  if (support.some(s => s.candidates.length === 0)) return { decision: 'NotDelegated', policies: [] };
  // Keep only sources with the strongest rule for each atom. Provider mandatory
  // approval is intentionally applied later and cannot change these permissions.
  const preferred = support.map(s => ({ atom: s.atom, candidates: s.candidates.filter(p => p.rule === s.candidates[0]!.rule) }));
  const selected = new Set(preferred.map(s => s.candidates[0]!.id));
  // A policy selected for one atom may also support another selected policy's
  // atoms. Prune such dependencies before recording revocation provenance.
  for (const id of [...selected].sort(compare).reverse()) {
    if (preferred.every(s => s.candidates.some(p => p.id !== id && selected.has(p.id)))) selected.delete(id);
  }
  const references = new Map<string, Capability[]>();
  for (const { atom, candidates } of preferred) {
    const source = candidates.find(p => selected.has(p.id))!;
    const supported = references.get(source.id) ?? [];
    supported.push({ resource: atom.resource, operation: atom.operation });
    references.set(source.id, supported);
  }
  return { decision: preferred.some(s => s.candidates[0]!.rule === 'ApprovalRequest') ? 'ApprovalRequest' : 'Permit', policies: [...references].sort(([a], [b]) => compare(a, b)).map(([policyId, supported]) => ({ policyId, capabilities: supported })) };
}

/** Evaluation of the product's CLI conditions with the common rules. */
export const evaluatePolicy = (input: EvaluationInput): EvaluationResult => evaluateDelegation(input, cliCondition);

/** Pure evaluation of a current verified snapshot, independent of how the subject authenticated.
 * Never creates or approves a Grant. */
export function evaluateDelegation<Condition>(input: EvaluationInput<Condition>, conditionHolds: ConditionRule<Condition>): EvaluationResult {
  const { request, registration, policies, mandatoryApproval, now } = input;
  if (request.status === 'unavailable') return { status: 'failed', stage: 'request', reason: request.reason };
  if (registration.status === 'unavailable') return { status: 'failed', stage: 'session', reason: registration.reason };
  if (policies.status === 'unavailable') return { status: 'failed', stage: 'policies', reason: policies.reason };
  if (mandatoryApproval.status === 'unavailable') return { status: 'failed', stage: 'mandatoryApproval', reason: mandatoryApproval.reason };
  const req = request.value;
  if (req.effectiveCapabilities.status === 'unavailable') return { status: 'failed', stage: 'effectiveCapabilities', reason: req.effectiveCapabilities.reason };
  const capabilities = req.effectiveCapabilities.value;
  const current = registration.value;
  if (![now, req.expiresAt, req.grantExpiresAt, req.binding.validUntil, current.binding.validUntil].every(Number.isSafeInteger)
    || capabilities.length === 0 || req.grantExpiresAt <= now
    || policies.value.some(p => !Number.isSafeInteger(p.validFrom)
      || (p.validUntil !== null && (!Number.isSafeInteger(p.validUntil) || p.validFrom >= p.validUntil))
      || !Number.isSafeInteger(p.maxGrantDuration) || p.maxGrantDuration < 1 || p.maxGrantDuration > 3600)) {
    return { status: 'failed', stage: 'input', reason: 'Invalid evaluation bounds or empty effective permissions' };
  }
  const conditions = policies.value.map(p => conditionHolds(p.condition, current));
  if (new Set(policies.value.map(p => p.id)).size !== policies.value.length
    || conditions.includes(null)
    || policies.value.some(p => p.rule !== 'Permit' && p.rule !== 'ApprovalRequest')) {
    return { status: 'failed', stage: 'policies', reason: 'Ambiguous or unsupported delegation policy' };
  }
  const deny = (reason: Extract<EvaluationResult, { decision: 'Deny' }>['reason']): EvaluationResult => ({ status: 'evaluated', decision: 'Deny', reason, policies: [] });
  // Neither the deadline seen at authentication nor the recorded one may extend the other.
  const validUntil = Math.min(req.binding.validUntil, current.binding.validUntil);
  if (!current.active || validUntil <= now) return deny('session-inactive');
  if (req.binding.method !== current.binding.method || req.binding.id !== current.binding.id
    || req.binding.keyThumbprint !== current.binding.keyThumbprint || req.delegator !== current.delegator
    || req.workload !== current.principal || req.recipient !== current.principal) return deny('session-mismatch');
  if (req.expiresAt <= now) return deny('request-expired');
  if (req.grantExpiresAt > validUntil) return deny('authority-out-of-scope');
  const eligible = policies.value.filter((p, index) => conditions[index] === true && p.delegator === req.delegator && p.validFrom <= now
    && (p.validUntil === null || (now < p.validUntil && req.grantExpiresAt <= p.validUntil))
    && req.grantExpiresAt - now <= p.maxGrantDuration);
  const delegated = evaluateDelegatedCapabilities(capabilities, eligible);
  if (delegated.decision === 'NotDelegated') return deny('authority-out-of-scope');
  const approval = delegated.decision === 'ApprovalRequest' || capabilities.some(c => mandatoryApproval.value.some(a => same(a, c)));
  return { status: 'evaluated', decision: approval ? 'RequireApproval' : 'Permit', reason: approval ? 'approval-required' : 'preapproved', policies: delegated.policies };
}
