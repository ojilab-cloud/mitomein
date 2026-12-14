/** Exact, provider-resolved resource/operation pairs; no wildcard or implied permissions. */
export interface Capability {
  readonly resource: string;
  readonly operation: string;
}

export type Evidence<T> =
  | { readonly status: "verified"; readonly value: T }
  | { readonly status: "unavailable"; readonly reason: string };

/** The signature/replay verifier supplies this binding, not the requesting client. */
export interface VerifiedRequest {
  readonly id: string;
  readonly delegator: string;
  readonly workload: string;
  readonly session: string;
  readonly recipient: string;
  readonly expiresAt: number;
  readonly grantExpiresAt: number;
  readonly effectiveCapabilities: Evidence<readonly Capability[]>;
}

export interface Session {
  readonly id: string;
  readonly delegator: string;
  readonly workload: string;
  readonly recipient: string;
  readonly active: boolean;
  readonly loginActive: boolean;
  readonly expiresAt: number;
}

export interface DelegationAuthority {
  readonly id: string;
  readonly delegator: string;
  readonly active: boolean;
  readonly capabilities: readonly Capability[];
}

export interface PolicyRule extends Capability {
  readonly effect: "Permit" | "RequireApproval" | "Deny";
}

export interface PolicyVersion {
  readonly id: string;
  readonly version: string;
  readonly approvalId: string | null;
  readonly active: boolean;
  readonly validFrom: number;
  readonly validUntil: number;
  readonly delegator: string;
  readonly principalSet: { readonly kind: "delegator-cli-workloads" };
  readonly maxGrantDuration: number;
  readonly rules: readonly PolicyRule[];
}

export interface EvaluationInput {
  readonly now: number;
  readonly request: Evidence<VerifiedRequest>;
  readonly session: Evidence<Session>;
  /** null means the current authority is known to be absent, not a lookup failure. */
  readonly authority: Evidence<DelegationAuthority | null>;
  readonly policies: Evidence<readonly PolicyVersion[]>;
  /** Provider/domain classification supplied explicitly; this core defines no policy defaults. */
  readonly mandatoryApproval: Evidence<readonly Capability[]>;
}

export interface PolicyReference {
  readonly id: string;
  readonly version: string;
  readonly approvalId: string;
}

export type EvaluationResult =
  | { readonly status: "failed"; readonly stage: "request" | "session" | "authority" | "policies" | "effectiveCapabilities" | "mandatoryApproval" | "input"; readonly reason: string }
  | { readonly status: "evaluated"; readonly decision: "Deny"; readonly reason: "session-inactive" | "session-mismatch" | "request-expired" | "authority-absent" | "authority-out-of-scope" | "explicit-deny" | "no-whole-request-policy"; readonly policies: readonly PolicyReference[] }
  | { readonly status: "evaluated"; readonly decision: "Permit" | "RequireApproval"; readonly reason: "preapproved" | "approval-required"; readonly policies: readonly PolicyReference[] };

function same(a: Capability, b: Capability): boolean {
  return a.resource === b.resource && a.operation === b.operation;
}

function covers(scope: readonly Capability[], requested: readonly Capability[]): boolean {
  return requested.every((capability) => scope.some((allowed) => same(allowed, capability)));
}

function reference(policy: PolicyVersion): PolicyReference {
  // Only approved versions reach decision evaluation.
  return { id: policy.id, version: policy.version, approvalId: policy.approvalId! };
}

/** Pure evaluation of a current, verified snapshot. Never creates a Grant or approves a request. */
export function evaluatePolicy(input: EvaluationInput): EvaluationResult {
  const { request, session, authority, policies, mandatoryApproval, now } = input;
  if (request.status === "unavailable") return { status: "failed", stage: "request", reason: request.reason };
  if (session.status === "unavailable") return { status: "failed", stage: "session", reason: session.reason };
  if (authority.status === "unavailable") return { status: "failed", stage: "authority", reason: authority.reason };
  if (policies.status === "unavailable") return { status: "failed", stage: "policies", reason: policies.reason };
  if (mandatoryApproval.status === "unavailable") return { status: "failed", stage: "mandatoryApproval", reason: mandatoryApproval.reason };
  const req = request.value;
  if (req.effectiveCapabilities.status === "unavailable") {
    return { status: "failed", stage: "effectiveCapabilities", reason: req.effectiveCapabilities.reason };
  }
  const capabilities = req.effectiveCapabilities.value;
  if (![now, req.expiresAt, req.grantExpiresAt, session.value.expiresAt].every(Number.isFinite)
    || capabilities.length === 0 || req.grantExpiresAt <= now
    || policies.value.some((p) => ![p.validFrom, p.validUntil, p.maxGrantDuration].every(Number.isFinite)
      || p.validFrom >= p.validUntil || p.maxGrantDuration <= 0)) {
    return { status: "failed", stage: "input", reason: "Invalid evaluation bounds or empty effective permissions" };
  }
  const deny = (reason: Extract<EvaluationResult, { decision: "Deny" }>["reason"], matched: readonly PolicyVersion[] = []): EvaluationResult =>
    ({ status: "evaluated", decision: "Deny", reason, policies: matched.map(reference) });
  const currentSession = session.value;
  if (!currentSession.active || !currentSession.loginActive || currentSession.expiresAt <= now) return deny("session-inactive");
  if (req.session !== currentSession.id || req.delegator !== currentSession.delegator
    || req.workload !== currentSession.workload || req.recipient !== currentSession.recipient) return deny("session-mismatch");
  if (req.expiresAt <= now) return deny("request-expired");
  const currentAuthority = authority.value;
  if (currentAuthority === null || !currentAuthority.active) return deny("authority-absent");
  if (currentAuthority.delegator !== req.delegator || !covers(currentAuthority.capabilities, capabilities)) return deny("authority-out-of-scope");

  const active = policies.value.filter((p) => p.active && p.approvalId !== null && p.validFrom <= now && now < p.validUntil);
  if (new Set(active.map((p) => p.id)).size !== active.length) {
    return { status: "failed", stage: "policies", reason: "Ambiguous current policy version" };
  }
  if (active.some((p) => p.principalSet?.kind !== "delegator-cli-workloads"
    || Object.hasOwn(p, "recipients"))) {
    return { status: "failed", stage: "policies", reason: "Unsupported policy principal set" };
  }
  const applicable = active.filter((p) => p.delegator === req.delegator
    && currentSession.delegator === p.delegator);
  const denied = applicable.filter((p) => p.rules.some((r) => r.effect === "Deny" && capabilities.some((c) => same(r, c))));
  if (denied.length > 0) return deny("explicit-deny", denied);
  const whole = applicable.filter((p) => req.grantExpiresAt <= Math.min(p.validUntil, currentSession.expiresAt)
    && req.grantExpiresAt - now <= p.maxGrantDuration
    && covers(p.rules.filter((r) => r.effect !== "Deny"), capabilities));
  if (whole.length === 0) return deny("no-whole-request-policy");
  const approvalPolicies = applicable.filter((p) => p.rules.some((r) => r.effect === "RequireApproval" && capabilities.some((c) => same(r, c))));
  const needsApproval = approvalPolicies.length > 0 || capabilities.some((c) => mandatoryApproval.value.some((a) => same(a, c)));
  return {
    status: "evaluated",
    decision: needsApproval ? "RequireApproval" : "Permit",
    reason: needsApproval ? "approval-required" : "preapproved",
    policies: [...new Set([...whole, ...approvalPolicies])].map(reference),
  };
}
