export const id = "a".repeat(43), other = "b".repeat(43), policyId = "p".repeat(43), reviewHash = "h".repeat(43);
const permission = { rprv: "rprv", resource: "repository", operation: "admin" };
export const application = (changes: object = {}, content: object = {}) => ({ content: { id, receivedAt: 100, expiresAt: 300, audience: "verifier",
  verified: { method: "cli", principal: "workload", bindingId: "binding", keyThumbprint: "thumb", delegator: "alice" }, declared: { applicationId: "chosen", intent: "release" },
  requests: [{ permission, conditions: [], policy: { id: policyId, rule: "ApprovalRequest", validUntil: null } }], ...content },
  reviewHash, state: "pending", decision: null as object | null, policyWithdrawals: [null], ...changes });
