import { evaluateAuthenticationFreshness, type AuthenticationFreshnessEvidence, type FreshnessLimits, type FreshnessSelection } from './authentication-freshness.js';
import { advanceDaIssuanceTime, issueDaDelegation, type DaIssueRequest, type DaPolicy, type DaIssuanceChecks, type DaIssuanceResult, type DaIssuanceState } from './da-issuance.js';
import type { Evidence } from './policy.js';
import type { HypervDaRequestBinding } from './hyperv-host-evidence.js';

export const defaultEnvironmentFreshness: FreshnessLimits = Object.freeze({ attestationMaxAge: 300, uvMaxAge: 86400 });
interface LoginScope {
  readonly human: string;
  readonly host: string;
  readonly loginGeneration: string;
}
interface VmScope {
  readonly vm: string;
  readonly runGeneration: string;
  readonly workload: string;
  readonly presenterKeyRef: string;
}
export interface CurrentEnvironment extends LoginScope, VmScope {
  /** Trusted authority resolved this currently active registration for this VM,
   * Workload and presenter key under the registered Human and host. */
  readonly guestRegistrationId: string;
  readonly login: 'active' | 'locked' | 'logged-out';
  readonly running: boolean;
  readonly revoked: boolean;
  readonly hostRegistered: boolean;
  readonly vmPermissionUntil: number;
  readonly loginUntil: number;
}
export interface EnvironmentEvidence {
  readonly authentication: AuthenticationFreshnessEvidence['authentication'];
  readonly attestation: AuthenticationFreshnessEvidence['attestation'] & VmScope & {
    readonly host: string; readonly requestBinding: HypervDaRequestBinding;
  };
  readonly uv: AuthenticationFreshnessEvidence['uv'] & LoginScope & (
    | { readonly mode: 'reusable' }
    | (VmScope & { readonly mode: 'operation'; readonly id: string; readonly operation: DaIssueRequest;
      readonly sessionId: string; readonly audience: string })
  );
}
export interface EnvironmentPolicy {
  readonly policyId: string;
  readonly limits: FreshnessSelection;
  readonly uvMode: 'reusable' | 'operation';
}
export interface EnvironmentIssueInput {
  /** Same trusted request/possession verifier used by the host-evidence adapter. */
  readonly request: Evidence<HypervDaRequestBinding>;
  readonly evidence: Evidence<EnvironmentEvidence>;
  readonly current: Evidence<CurrentEnvironment>;
  /** Trusted Policy evaluation for the complete request, not requester preferences. */
  readonly policy: Evidence<EnvironmentPolicy>;
  readonly selection: FreshnessSelection | null;
  readonly checks: Omit<DaIssuanceChecks, 'authentication'>;
}
const sameLogin = (a: LoginScope, b: LoginScope): boolean =>
  a.human === b.human && a.host === b.host && a.loginGeneration === b.loginGeneration;
const sameVm = (a: VmScope, b: VmScope): boolean => a.vm === b.vm && a.runGeneration === b.runGeneration
  && a.workload === b.workload && a.presenterKeyRef === b.presenterKeyRef;
const nonempty = (s: string): boolean => typeof s === 'string' && s.length > 0;
const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const validSelection = (s: FreshnessSelection): boolean => Object.values(s).every(n => typeof n === 'number' && time(n) && n > 0);
const sameOperation = (a: DaIssueRequest, b: DaIssueRequest): boolean => {
  const x = a.context, y = b.context;
  return x.request === y.request && x.delegator.kind === y.delegator.kind && x.delegator.id === y.delegator.id
    && x.delegatee === y.delegatee && x.recipient === y.recipient && x.useMode === y.useMode
    && a.ttl === b.ttl && a.redelegates === b.redelegates && a.parentId === b.parentId && a.approvalId === b.approvalId
    && a.permissions.every(p => b.permissions.some(q => p.resource === q.resource && p.operation === q.operation))
    && b.permissions.every(p => a.permissions.some(q => p.resource === q.resource && p.operation === q.operation));
};

/** Internal root-VM prototype. Inputs come from trusted verifiers and current
 * authorities, never decoded requester claims. This does not verify a TPM/UV. */
function evaluateEnvironmentAuthentication(now: number, request: DaIssueRequest, input: EnvironmentIssueInput,
  policies: readonly DaPolicy[]): DaIssuanceChecks['authentication'] {
  const unavailable = (): DaIssuanceChecks['authentication'] => ({ status: 'unavailable', reason: 'Environment authentication not established' });
  if (input.evidence.status !== 'verified' || input.current.status !== 'verified' || input.policy.status !== 'verified'
    || input.checks.presenter.status !== 'verified' || input.checks.verifier.status !== 'verified') return unavailable();
  if (input.request.status !== 'verified') return unavailable();
  const e = input.evidence.value, c = input.current.value, p = input.policy.value;
  const expected = input.request.value, attested = e.attestation.requestBinding;
  if (![expected.requestDigest, expected.challenge, expected.workload, expected.presenterKeyRef].every(nonempty)
    || expected.requestDigest !== attested.requestDigest || expected.challenge !== attested.challenge
    || expected.workload !== attested.workload || expected.presenterKeyRef !== attested.presenterKeyRef
    || !sameOperation(expected.operation, attested.operation)
    || expected.workload !== c.workload || expected.presenterKeyRef !== c.presenterKeyRef) return unavailable();
  const selected = policies.find(candidate => candidate.policy.id === p.policyId);
  if (!selected || selected.policy.condition.kind !== 'hyperv') return unavailable();
  const target = selected.policy.condition.target;
  if (target.host !== c.host || (target.kind !== 'all-vms' && (target.kind !== 'vm'
    || target.vm !== c.vm || target.presenterKeyRef !== c.presenterKeyRef
    || !nonempty(target.guestRegistrationId) || target.guestRegistrationId !== c.guestRegistrationId))) return unavailable();
  if (![c.human, c.host, c.loginGeneration, c.vm, c.runGeneration, c.workload, c.presenterKeyRef, c.guestRegistrationId].every(nonempty)
    || !c.hostRegistered || c.revoked || !c.running || (c.login !== 'active' && c.login !== 'locked')
    || !time(c.vmPermissionUntil) || !time(c.loginUntil) || c.vmPermissionUntil <= now || c.loginUntil <= now
    || request.parentId !== null || request.context.delegator.kind !== 'human' || request.context.delegator.id !== c.human
    || request.context.delegatee !== c.workload || e.authentication.actor !== c.workload
    || input.checks.presenter.value.presenterKeyRef !== c.presenterKeyRef
    || e.attestation.host !== c.host || !sameVm(e.attestation, c) || !sameLogin(e.uv, c)
    || !validSelection(p.limits) || (p.uvMode !== 'reusable' && p.uvMode !== 'operation')
    || (e.uv.mode !== 'reusable' && e.uv.mode !== 'operation')
    || (p.uvMode === 'operation' && e.uv.mode !== 'operation')
    || (e.uv.mode === 'operation' && (!nonempty(e.uv.id) || !sameOperation(e.uv.operation, request)
      || !sameVm(e.uv, c) || !nonempty(e.uv.sessionId) || e.uv.sessionId !== e.authentication.sessionId
      || !nonempty(e.uv.audience) || e.uv.audience !== input.checks.verifier.value.audience))) return unavailable();
  const limits = {
    attestationMaxAge: Math.min(defaultEnvironmentFreshness.attestationMaxAge, p.limits.attestationMaxAge ?? Infinity),
    uvMaxAge: Math.min(defaultEnvironmentFreshness.uvMaxAge, p.limits.uvMaxAge ?? Infinity),
  };
  const authentication = evaluateAuthenticationFreshness(now, { status: 'verified', value: {
    authentication: { ...e.authentication, sessionUntil: Math.min(e.authentication.sessionUntil, c.vmPermissionUntil, c.loginUntil) },
    attestation: e.attestation, uv: e.uv,
  } }, limits, input.selection);
  return authentication.status === 'verified'
    ? { status: 'verified', value: { ...authentication.value, environmentPolicyId: selected.policy.id } }
    : authentication;
}

export type ConsumeOperationUv = (id: string) => 'consumed' | 'already-used' | 'unknown';

/** One in-process owner serializes DA transitions. The trusted synchronous consume
 * port must atomically claim a globally unique verifier-issued UV ID; unknown is
 * terminal. Durable consumption and DA commit are not implemented here. */
export class EnvironmentDaIssuer {
  #state: DaIssuanceState;
  // Mutation is confined to the serialization owner; stale snapshots cannot issue.
  readonly #attempted = new Set<string>();
  readonly #consume: ConsumeOperationUv;
  #issuing = false;
  constructor(state: DaIssuanceState, consume: ConsumeOperationUv) {
    this.#state = structuredClone(state);
    this.#consume = consume;
  }
  snapshot(): DaIssuanceState { return structuredClone(this.#state); }
  issue(now: number, input: EnvironmentIssueInput): DaIssuanceResult {
    const rejected = (): DaIssuanceResult => ({ status: 'rejected', state: this.snapshot(), reason: 'unavailable' });
    if (this.#issuing || !time(now) || now < this.#state.now) return rejected();
    this.#issuing = true;
    try {
      // Snapshot before invoking any external port, which cannot replace the operation.
      const i = structuredClone(input);
      this.#state = advanceDaIssuanceTime(this.#state, now);
      if (i.request.status !== 'verified') return rejected();
      const r = i.request.value.operation;
      const authentication = evaluateEnvironmentAuthentication(this.#state.now, r, i, this.#state.policies);
      const candidate = issueDaDelegation(this.#state, r, { ...i.checks, authentication });
      if (candidate.status !== 'issued') return structuredClone(candidate);
      if (i.evidence.status !== 'verified') return rejected();
      const uv = i.evidence.value.uv;
      if (uv.mode === 'operation') {
        if (this.#attempted.has(uv.id)) return rejected();
        this.#attempted.add(uv.id);
        try { if (this.#consume(uv.id) !== 'consumed') return rejected(); }
        catch { return rejected(); }
      }
      this.#state = candidate.state;
      return structuredClone(candidate);
    } finally { this.#issuing = false; }
  }
}
