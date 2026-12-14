import { describe, expect, it } from "vitest";
import {
  evaluatePolicy,
  type Capability,
  type DelegationAuthority,
  type EvaluationInput,
  type Evidence,
  type PolicyVersion,
  type Session,
  type VerifiedRequest,
} from "../src/domain/policy";

const read = { resource: "installation:1/repository:1", operation: "contents:read" };
const push = { resource: "installation:1/repository:1", operation: "contents:write" };
const workflow = { resource: "installation:1/repository:1", operation: "workflows:write" };
const metadata = { resource: "installation:1/repository:1", operation: "metadata:read" };
const otherRepo = { ...read, resource: "installation:1/repository:2" };
const verified = <T>(value: T): Evidence<T> => ({ status: "verified", value });
const unavailable = { status: "unavailable", reason: "Test evidence unavailable" } as const;
const session: Session = {
  id: "session-1", delegator: "human-1", workload: "workload-1", recipient: "recipient-1",
  active: true, loginActive: true, expiresAt: 500,
};
const authority: DelegationAuthority = {
  id: "authority-1", delegator: "human-1", active: true,
  capabilities: [read, push, workflow, metadata, otherRepo],
};
const request: VerifiedRequest = {
  id: "request-1", delegator: "human-1", workload: "workload-1", session: "session-1",
  recipient: "recipient-1", expiresAt: 200, grantExpiresAt: 300,
  effectiveCapabilities: verified([read]),
};
function policy(changes: Partial<PolicyVersion> = {}): PolicyVersion {
  return {
    id: "policy-1", version: "v1", approvalId: "approval-1", active: true,
    validFrom: 0, validUntil: 600, delegator: "human-1", principalSet: { kind: "delegator-cli-workloads" },
    maxGrantDuration: 300,
    rules: [read, push].map((c) => ({ ...c, effect: "Permit" })),
    ...changes,
  };
}
function input(changes: Partial<EvaluationInput> = {}): EvaluationInput {
  return {
    now: 100, request: verified(request), session: verified(session), authority: verified(authority),
    policies: verified([policy()]), mandatoryApproval: verified([workflow]), ...changes,
  };
}
function requesting(capabilities: readonly Capability[], changes: Partial<EvaluationInput> = {}): EvaluationInput {
  return input({ request: verified({ ...request, effectiveCapabilities: verified(capabilities) }), ...changes });
}
function expectDecision(value: EvaluationInput, decision: "Permit" | "RequireApproval" | "Deny", reason?: string) {
  expect(evaluatePolicy(value)).toMatchObject({ status: "evaluated", decision, ...(reason ? { reason } : {}) });
}

describe("whole-request policy evaluation", () => {
  it("fails closed on unknown principal sets and never broadens legacy recipient restrictions", () => {
    for (const malformed of [
      { ...policy(), principalSet: { kind: "unknown" } },
      { ...policy(), recipients: ["another-recipient"] },
    ]) {
      expect(evaluatePolicy(input({ policies: verified([malformed as PolicyVersion]) })))
        .toMatchObject({ status: "failed", stage: "policies" });
    }
  });

  it("permits only the requested scope and returns the approved version as evidence", () => {
    expect(evaluatePolicy(input())).toEqual({
      status: "evaluated", decision: "Permit", reason: "preapproved",
      policies: [{ id: "policy-1", version: "v1", approvalId: "approval-1" }],
    });
  });

  it("matches resource-operation pairs rather than independent sets", () => {
    const crossed = { resource: otherRepo.resource, operation: push.operation };
    expectDecision(requesting([crossed], {
      authority: verified({ ...authority, capabilities: [push, otherRepo] }),
    }), "Deny", "authority-out-of-scope");
    expectDecision(requesting([crossed], {
      authority: verified({ ...authority, capabilities: [crossed] }),
      policies: verified([policy({ rules: [{ ...push, effect: "Permit" }, { ...otherRepo, effect: "Permit" }] })]),
    }), "Deny", "no-whole-request-policy");
  });

  it("does not union different policies even when each requested operation is allowed somewhere", () => {
    const policies = [
      policy({ rules: [{ ...read, effect: "Permit" }] }),
      policy({ id: "policy-2", rules: [{ ...push, effect: "RequireApproval" }] }),
    ];
    expectDecision(requesting([read, push], { policies: verified(policies) }), "Deny", "no-whole-request-policy");
    expectDecision(requesting([read], { policies: verified(policies) }), "Permit");
    expectDecision(requesting([push], { policies: verified(policies) }), "RequireApproval");
  });

  it("evaluates every implicit provider permission and rejects the entire request if any lacks a basis", () => {
    expectDecision(requesting([read, metadata]), "Deny", "no-whole-request-policy");
    expectDecision(requesting([read, metadata], {
      policies: verified([policy({ rules: [read, metadata].map((c) => ({ ...c, effect: "Permit" })) })]),
    }), "Permit");
  });

  it("does not carry another request's permit forward", () => {
    expectDecision(input(), "Permit");
    expectDecision(requesting([otherRepo]), "Deny");
    expectDecision(requesting([read, otherRepo]), "Deny");
  });

  it("makes any explicit Deny override both permit and approval, regardless of policy order", () => {
    const permit = policy({ rules: [read, push, workflow].map((c) => ({ ...c, effect: "Permit" })) });
    const deny = policy({ id: "deny", rules: [{ ...read, effect: "Deny" }] });
    for (const policies of [[permit, deny], [deny, permit]]) {
      expectDecision(requesting([read, workflow], { policies: verified(policies) }), "Deny", "explicit-deny");
    }
  });

  it("gives Deny precedence over overlapping rules in the same policy", () => {
    expectDecision(input({ policies: verified([policy({ rules: [
      { ...read, effect: "Permit" }, { ...read, effect: "RequireApproval" }, { ...read, effect: "Deny" },
    ] })]) }), "Deny", "explicit-deny");
  });

  it("is deterministic and leaves all input state unchanged", () => {
    const snapshot = input();
    const before = structuredClone(snapshot);
    const first = evaluatePolicy(snapshot);
    expect(evaluatePolicy(snapshot)).toEqual(first);
    expect(snapshot).toEqual(before);
  });

  it("requires approval for the whole request when any operation requires it", () => {
    expectDecision(requesting([read, push], {
      policies: verified([policy({ rules: [{ ...read, effect: "Permit" }, { ...push, effect: "RequireApproval" }] })]),
    }), "RequireApproval");
  });

  it("does not allow a permissive policy to bypass an applicable approval rule", () => {
    expectDecision(requesting([read, push], {
      policies: verified([policy(), policy({ id: "approval", rules: [{ ...push, effect: "RequireApproval" }] })]),
    }), "RequireApproval");
  });

  it("cannot preapprove operations classified as mandatory approval", () => {
    expectDecision(requesting([read, workflow], {
      policies: verified([policy({ rules: [read, workflow].map((c) => ({ ...c, effect: "Permit" })) })]),
    }), "RequireApproval");
    // Classification is not a permission source.
    expectDecision(requesting([workflow]), "Deny", "no-whole-request-policy");
  });
});

describe("current authorization and conditions", () => {
  it.each([null, { ...authority, active: false }])("rejects absent or revoked authority", (current) => {
    expectDecision(input({ authority: verified(current) }), "Deny", "authority-absent");
  });

  it("does not let policy approval expand reduced or another human's authority", () => {
    expectDecision(requesting([push], { authority: verified({ ...authority, capabilities: [read] }) }), "Deny", "authority-out-of-scope");
    expectDecision(input({ authority: verified({ ...authority, delegator: "human-2" }) }), "Deny", "authority-out-of-scope");
  });

  it.each([
    { active: false }, { loginActive: false }, { expiresAt: 100 },
  ])("rejects inactive sessions: %j", (changes) => {
    expectDecision(input({ session: verified({ ...session, ...changes }) }), "Deny", "session-inactive");
  });

  it.each([
    { id: "session-2" }, { delegator: "human-2" }, { workload: "workload-2" }, { recipient: "recipient-2" },
  ])("requires verified request and session bindings to agree: %j", (changes) => {
    expectDecision(input({ session: verified({ ...session, ...changes }) }), "Deny", "session-mismatch");
  });

  it("rejects requests at their expiry boundary", () => {
    expectDecision(input({ now: request.expiresAt }), "Deny", "request-expired");
  });

  it.each([
    { active: false }, { approvalId: null }, { validFrom: 101 }, { validUntil: 100 },
    { delegator: "human-2" },
    { maxGrantDuration: 199 }, { validUntil: 299 },
  ])("does not use inapplicable policies: %j", (changes) => {
    expectDecision(input({ policies: verified([policy(changes)]) }), "Deny", "no-whole-request-policy");
  });

  it("bounds grants by session expiry and accepts exact policy constraint boundaries", () => {
    expectDecision(input({ session: verified({ ...session, expiresAt: 299 }) }), "Deny");
    expectDecision(input({ policies: verified([policy({ validFrom: 100, validUntil: 300, maxGrantDuration: 200 })]) }), "Permit");
  });

  it("does not apply a different human's or recipient's Deny rule", () => {
    expectDecision(input({ policies: verified([policy(), policy({ id: "other", delegator: "human-2", rules: [{ ...read, effect: "Deny" }] })]) }), "Permit");
  });

  it("does not infer current decisions from historical approvals or administrator tenure", () => {
    const current = policy();
    const historical = policy({ version: "v0", active: false, rules: [{ ...read, effect: "Deny" }] });
    expect(evaluatePolicy(input({ policies: verified([historical, current]) }))).toEqual(evaluatePolicy(input()));
  });
});

describe("evaluation failure is not policy denial or an approval fallback", () => {
  it.each(["request", "session", "authority", "policies", "mandatoryApproval"] as const)("fails closed on missing %s evidence", (stage) => {
    expect(evaluatePolicy(input({ [stage]: unavailable }))).toEqual({ status: "failed", stage, reason: unavailable.reason });
  });

  it("fails if effective permissions cannot be resolved", () => {
    expect(evaluatePolicy(input({ request: verified({ ...request, effectiveCapabilities: unavailable }) }))).toEqual({
      status: "failed", stage: "effectiveCapabilities", reason: unavailable.reason,
    });
  });

  it("fails if the current policy version is ambiguous", () => {
    expect(evaluatePolicy(input({ policies: verified([policy(), policy({ version: "v2" })]) }))).toMatchObject({ status: "failed", stage: "policies" });
  });

  it.each([NaN, Infinity, -Infinity])("rejects non-finite evaluation times: %s", (now) => {
    expect(evaluatePolicy(input({ now }))).toMatchObject({ status: "failed", stage: "input" });
  });

  it("fails on an empty effective scope or invalid bounds", () => {
    expect(evaluatePolicy(requesting([]))).toMatchObject({ status: "failed", stage: "input" });
    expect(evaluatePolicy(input({ policies: verified([policy({ maxGrantDuration: -1 })]) }))).toMatchObject({ status: "failed", stage: "input" });
  });

  it("denies known absence of policy, rather than reporting a lookup failure", () => {
    expectDecision(input({ policies: verified([]) }), "Deny", "no-whole-request-policy");
  });
});
