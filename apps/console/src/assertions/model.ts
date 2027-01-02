// Independent runtime validation of what the Broker shows about the basis of Delegation Assertions.
// Identifiers are opaque: they are shown as received, never interpreted.
export interface Permission { readonly rprv: string; readonly resource: string; readonly operation: string }
export interface Condition { readonly type: string; readonly value: string }
export type PolicyCondition = { readonly kind: "cli" } | { readonly kind: "cli-session"; readonly sessionId: string };
export type Rule = "Permit" | "ApprovalRequest";
export interface Act { readonly sessionId: string; readonly at: number }
export interface PolicyDraft {
  readonly condition: PolicyCondition; readonly audiences: readonly string[]; readonly permissions: readonly Permission[];
  readonly conditions: readonly Condition[]; readonly rule: Rule; readonly validUntil: number | null;
}
/** The one shape of rule the Console composes itself: reading a single GitHub repository, from one
 * CLI session, approved per application, and only while the chosen installation binding stands.
 * null when the input does not name exactly that. */
export function githubReadPolicy(input: { readonly origin: string; readonly bindingId: string; readonly repositoryId: string;
  readonly sessionId: string; readonly validUntil: number | null }): PolicyDraft | null {
  const { origin, bindingId, repositoryId, sessionId, validUntil } = input;
  if (!bindingId || !sessionId || !/^[1-9][0-9]*$/.test(repositoryId) || !Number.isSafeInteger(Number(repositoryId))) return null;
  const resource = `github:repository:${repositoryId}`;
  return { condition: { kind: "cli-session", sessionId }, audiences: [`${origin}/v1/credentials`],
    permissions: ["github:contents:read", "github:metadata:read"].map(operation => ({ rprv: "github", resource, operation })),
    conditions: [{ type: "github:installation-binding", value: bindingId }], rule: "ApprovalRequest", validUntil };
}
export interface Policy extends PolicyDraft { readonly id: string; readonly confirmed: Act; readonly withdrawn: Act | null }
export interface PolicyList { readonly now: number; readonly policies: readonly Policy[] }
export interface RequestedPermission {
  readonly permission: Permission; readonly conditions: readonly Condition[];
  /** null only says that no policy supported the Permission when the application was received. */
  readonly policy: { readonly id: string; readonly rule: Rule; readonly validUntil: number | null; readonly withdrawn: Act | null } | null;
}
const states = ["pending", "approved", "rejected", "withdrawn", "expired", "not_awaiting_decision"] as const;
export type ApplicationState = typeof states[number];
export interface Application {
  readonly id: string; readonly receivedAt: number; readonly expiresAt: number; readonly audience: string;
  readonly verified: { readonly method: string; readonly principal: string; readonly bindingId: string; readonly keyThumbprint: string; readonly delegator: string };
  readonly declared: { readonly applicationId: string; readonly intent: string | null };
  readonly requests: readonly RequestedPermission[];
  readonly reviewHash: string; readonly state: ApplicationState;
  readonly decision: (Act & { readonly outcome: "approved" | "rejected"; readonly withdrawn: Act | null }) | null;
}
export interface ApplicationPage { readonly now: number; readonly applications: readonly Application[]; readonly next: string | null }

function record(value: unknown, ...names: string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)
    || Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name))) throw Error("Unexpected members");
  return value as Record<string, unknown>;
}
function string(value: unknown): string {
  if (typeof value !== "string") throw Error("Invalid text");
  return value;
}
function text(value: unknown): string {
  if (!string(value)) throw Error("Empty text");
  return value as string;
}
function array<T>(value: unknown, parse: (item: unknown) => T): T[] {
  if (!Array.isArray(value)) throw Error("Invalid array");
  return value.map(parse);
}
function some<T>(value: unknown, parse: (item: unknown) => T): T[] {
  const items = array(value, parse);
  if (!items.length) throw Error("Empty array");
  return items;
}
function nullable<T>(value: unknown, parse: (item: unknown) => T): T | null { return value === null ? null : parse(value); }
function instant(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw Error("Invalid time");
  return value;
}
/** Internal identifiers and hashes: 32 bytes in base64url. */
export function token(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) throw Error("Invalid identifier");
  return value;
}
/** Where one application is reviewed. A locator grants nothing. */
export const locator = (id: string): string => `/#assertion-request=${token(id)}`;
export function parseAssertionLocator(fragment: string): { kind: "assertion-request"; id: string } | null {
  const id = /^#assertion-request=([A-Za-z0-9_-]{43})$/.exec(fragment)?.[1];
  return id && fragment.endsWith(id) ? { kind: "assertion-request", id } : null;
}
function distinct<T extends { readonly id: string }>(items: T[]): T[] {
  if (new Set(items.map(item => item.id)).size !== items.length) throw Error("Duplicate identifier");
  return items;
}
function permission(value: unknown): Permission {
  const p = record(value, "rprv", "resource", "operation");
  return { rprv: text(p.rprv), resource: text(p.resource), operation: text(p.operation) };
}
function condition(value: unknown): Condition {
  const c = record(value, "type", "value");
  return { type: text(c.type), value: string(c.value) };
}
function act(value: unknown): Act {
  const a = record(value, "sessionId", "at");
  return { sessionId: text(a.sessionId), at: instant(a.at) };
}
function rule(value: unknown): Rule {
  if (value !== "Permit" && value !== "ApprovalRequest") throw Error("Unknown rule");
  return value;
}
function policyCondition(value: unknown): PolicyCondition {
  if (typeof value === "object" && value !== null && "kind" in value && value.kind === "cli-session") {
    return { kind: "cli-session", sessionId: text(record(value, "kind", "sessionId").sessionId) };
  }
  if (record(value, "kind").kind !== "cli") throw Error("Unknown condition");
  return { kind: "cli" };
}
export function parsePolicies(value: unknown): PolicyList {
  const body = record(value, "now", "policies");
  return { now: instant(body.now), policies: distinct(array(body.policies, item => {
    const p = record(item, "id", "condition", "audiences", "permissions", "conditions", "rule", "validUntil", "confirmed", "withdrawn");
    return { id: token(p.id), condition: policyCondition(p.condition), audiences: some(p.audiences, text), permissions: some(p.permissions, permission),
      conditions: array(p.conditions, condition), rule: rule(p.rule), validUntil: nullable(p.validUntil, instant),
      confirmed: act(p.confirmed), withdrawn: nullable(p.withdrawn, act) };
  })) };
}
function application(value: unknown): Application {
  const shown = record(value, "content", "reviewHash", "state", "decision", "policyWithdrawals");
  const c = record(shown.content, "id", "receivedAt", "expiresAt", "audience", "verified", "declared", "requests");
  const v = record(c.verified, "method", "principal", "bindingId", "keyThumbprint", "delegator");
  const d = record(c.declared, "applicationId", "intent");
  const withdrawals = array(shown.policyWithdrawals, item => nullable(item, act));
  const requests = some(c.requests, item => record(item, "permission", "conditions", "policy")).map((r, i): RequestedPermission => {
    const withdrawn = withdrawals[i];
    if (withdrawn === undefined || withdrawn !== null && r.policy === null) throw Error("Withdrawal without a policy");
    return { permission: permission(r.permission), conditions: array(r.conditions, condition), policy: nullable(r.policy, item => {
      const p = record(item, "id", "rule", "validUntil");
      return { id: token(p.id), rule: rule(p.rule), validUntil: nullable(p.validUntil, instant), withdrawn };
    }) };
  });
  if (withdrawals.length !== requests.length) throw Error("Withdrawal without a request");
  const decision = nullable(shown.decision, item => {
    const { outcome, sessionId, at, withdrawn } = record(item, "outcome", "sessionId", "at", "withdrawn");
    if (outcome !== "approved" && (outcome !== "rejected" || withdrawn !== null)) throw Error("Invalid decision");
    return { outcome, ...act({ sessionId, at }), withdrawn: nullable(withdrawn, act) } as const;
  });
  const state = states.find(name => name === shown.state);
  const undecided = state === "pending" || state === "expired" || state === "not_awaiting_decision";
  if (!state || (decision ? state !== (decision.withdrawn ? "withdrawn" : decision.outcome) : !undecided)) throw Error("Inconsistent state");
  return { id: token(c.id), receivedAt: instant(c.receivedAt), expiresAt: instant(c.expiresAt), audience: text(c.audience),
    verified: { method: text(v.method), principal: text(v.principal), bindingId: text(v.bindingId), keyThumbprint: text(v.keyThumbprint), delegator: text(v.delegator) },
    declared: { applicationId: text(d.applicationId), intent: nullable(d.intent, string) },
    requests, reviewHash: token(shown.reviewHash), state, decision };
}
export function parsePending(value: unknown): ApplicationPage {
  const body = record(value, "now", "applications");
  const applications = distinct(array(body.applications, application));
  if (applications.some(item => item.state !== "pending")) throw Error("Not awaiting a decision");
  return { now: instant(body.now), applications, next: null };
}
export function parseHistory(value: unknown): ApplicationPage {
  const body = record(value, "now", "applications", "next");
  const next = nullable(body.next, text);
  if (next !== null && !/^[0-9]{1,15}\.[A-Za-z0-9_-]{43}$/.test(next)) throw Error("Invalid cursor");
  return { now: instant(body.now), applications: distinct(array(body.applications, application)), next };
}
export function parseReview(value: unknown, id: string): Application {
  const body = record(value, "now", "application");
  instant(body.now);
  const shown = application(body.application);
  if (shown.id !== id) throw Error("Application mismatch");
  return shown;
}
