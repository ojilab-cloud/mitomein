import { parseGrounds } from "../audit/model.js";

// Independent runtime validation of what the Broker shows about the basis of Delegation Assertions.
// Identifiers are opaque: they are shown as received, never interpreted.
export interface Permission { readonly rprv: string; readonly resource: string; readonly operation: string }
export interface Condition { readonly type: string; readonly value: string }
export type Rule = "Permit" | "ApprovalRequest";
export interface Act { readonly sessionId: string; readonly at: number }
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

function shape(value: unknown, ...names: string[]): Record<string, unknown> {
  const obj = record(value);
  keys(obj, names);
  return obj;
}
function string(value: unknown): string {
  if (typeof value !== "string" || !value.isWellFormed()) throw Error("Invalid text");
  return value;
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
function distinct<T extends { readonly id: string }>(items: T[]): T[] {
  if (new Set(items.map(item => item.id)).size !== items.length) throw Error("Duplicate identifier");
  return items;
}
function permission(value: unknown): Permission {
  const p = shape(value, "rprv", "resource", "operation");
  return { rprv: text(p.rprv), resource: text(p.resource), operation: text(p.operation) };
}
function condition(value: unknown): Condition {
  const c = shape(value, "type", "value");
  return { type: text(c.type), value: string(c.value) };
}
function act(value: unknown): Act {
  const a = shape(value, "sessionId", "at");
  return { sessionId: text(a.sessionId), at: instant(a.at) };
}
function rule(value: unknown): Rule {
  if (value !== "Permit" && value !== "ApprovalRequest") throw Error("Unknown rule");
  return value;
}
function application(value: unknown): Application {
  const shown = shape(value, "content", "reviewHash", "state", "decision", "policyWithdrawals");
  const c = shape(shown.content, "id", "receivedAt", "expiresAt", "audience", "verified", "declared", "requests");
  const v = shape(c.verified, "method", "principal", "bindingId", "keyThumbprint", "delegator");
  const d = shape(c.declared, "applicationId", "intent");
  const withdrawals = array(shown.policyWithdrawals, item => nullable(item, act));
  const requests = some(c.requests, item => shape(item, "permission", "conditions", "policy")).map((r, i): RequestedPermission => {
    const withdrawn = withdrawals[i];
    if (withdrawn === undefined || withdrawn !== null && r.policy === null) throw Error("Withdrawal without a policy");
    return { permission: permission(r.permission), conditions: array(r.conditions, condition), policy: nullable(r.policy, item => {
      const p = shape(item, "id", "rule", "validUntil");
      return { id: token(p.id), rule: rule(p.rule), validUntil: nullable(p.validUntil, instant), withdrawn };
    }) };
  });
  if (withdrawals.length !== requests.length) throw Error("Withdrawal without a request");
  const decision = nullable(shown.decision, item => {
    const { outcome, sessionId, at, withdrawn } = shape(item, "outcome", "sessionId", "at", "withdrawn");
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
  const body = shape(value, "now", "applications");
  const applications = distinct(array(body.applications, application));
  if (applications.some(item => item.state !== "pending")) throw Error("Not awaiting a decision");
  return { now: instant(body.now), applications, next: null };
}
export function parseHistory(value: unknown): ApplicationPage {
  const body = shape(value, "now", "applications", "next");
  const next = nullable(body.next, text);
  if (next !== null && !/^(0|[1-9][0-9]{0,14})\.[A-Za-z0-9_-]{43}$/.test(next)) throw Error("Invalid cursor");
  return { now: instant(body.now), applications: distinct(array(body.applications, application, 100)), next };
}
export function parseReview(value: unknown, id: string): Application {
  const body = shape(value, "now", "application");
  instant(body.now);
  const shown = application(body.application);
  if (shown.id !== id) throw Error("Application mismatch");
  return shown;
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Invalid object");
  return value as Record<string, unknown>;
}
function keys(value: Record<string, unknown>, names: string[]): void {
  if (Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name))) throw new Error("Unexpected members");
}
function text(value: unknown, max = Infinity): string {
  const parsed = string(value);
  if (!parsed.length || parsed.length > max) throw new Error("Invalid text");
  return parsed;
}
function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) throw new Error("Invalid integer");
  return value;
}
function array<T>(value: unknown, parse: (item: unknown) => T, max = Infinity): T[] {
  if (!Array.isArray(value) || value.length > max) throw new Error("Invalid array");
  return value.map(parse);
}
// Permission names in the inventory of previously issued GitHub tokens.
const permissionTargets = {
  metadata: 'repository', checks: 'repository', statuses: 'repository',
  contents: 'repository', pull_requests: 'repository', issues: 'repository', actions: 'repository',
  workflows: 'repository', administration: 'repository', secrets: 'repository', repository_hooks: 'repository',
  organization_administration: 'organization', members: 'organization', organization_secrets: 'organization',
  organization_hooks: 'organization', organization_self_hosted_runners: 'organization',
} as const;
function repositoryScope(github: Record<string, unknown>) {
  const permissions: Record<string, "read" | "write"> = Object.create(null) as Record<string, "read" | "write">;
  for (const [name, level] of Object.entries(record(github.permissions))) {
    text(name, 100);
    if ((level !== "read" && level !== "write") || !Object.hasOwn(permissionTargets, name)
      || (name === 'workflows' && level !== 'write')
      || (['metadata', 'checks', 'statuses'].includes(name) && level !== 'read')) throw new Error("Invalid permission");
    permissions[name] = level;
  }
  const repositoryIds = array(github.repositoryIds, integer);
  if (!Object.keys(permissions).length || !repositoryIds.length || new Set(repositoryIds).size !== repositoryIds.length) throw new Error("Missing or duplicate scope");
  return { repositoryIds, permissions };
}
function timestamp(value: unknown): number {
  const seconds = instant(value);
  if (seconds > 8640000000000) throw Error("Invalid date");
  return seconds;
}
export function parseOverview(value: unknown) {
  const data = record(value);
  keys(data, ["now", "requests", "tokens"]);
  const now = timestamp(data.now);
  const requests = array(data.requests, item => {
    const row = record(item);
    keys(row, ["id", "intent", "createdAt", "state", "approvalExpiresAt"]);
    const approvalExpiresAt = timestamp(row.approvalExpiresAt);
    if (row.state !== "pending" || approvalExpiresAt <= now) throw Error("Not awaiting approval");
    return { id: token(row.id), intent: nullable(row.intent, string), createdAt: timestamp(row.createdAt), state: row.state, approvalExpiresAt } as const;
  }, 5);
  const tokens = record(data.tokens);
  keys(tokens, ["count", "uncertain", "nextExpiry"]);
  const nextExpiry = tokens.nextExpiry === null ? null : timestamp(tokens.nextExpiry);
  if ((nextExpiry === null) !== (tokens.count === 0) || nextExpiry !== null && nextExpiry <= now) throw Error("Invalid expiry");
  return { now, requests, tokens: { count: instant(tokens.count), uncertain: instant(tokens.uncertain), nextExpiry } };
}
export function parseTokens(value: unknown) {
  const data = record(value);
  keys(data, ["now", "tokens"]);
  const now = timestamp(data.now);
  const tokens = array(data.tokens, item => {
    const row = record(item);
    const status = row.status;
    const expiresAt = row.expiresAt === null ? null : timestamp(row.expiresAt);
    if (status !== "active" && status !== "uncertain" || (expiresAt === null ? status === "active" : expiresAt <= now)) throw Error("Invalid token state");
    const common = { id: text(row.id), issuedAt: timestamp(row.issuedAt), status, expiresAt } as const;
    if (row.kind === "issuance") {
      keys(row, ["kind", "id", "issuedAt", "expiresAt", "status", "grounds"]);
      return { ...common, grounds: parseGrounds(row.grounds) };
    }
    keys(row, ["id", "requestId", "intent", "repositoryIds", "permissions", "issuedAt", "expiresAt", "status"]);
    return { ...common, requestId: token(row.requestId), intent: text(row.intent), ...repositoryScope(row) };
  });
  return { now, tokens };
}

export interface CliLoginDetail {
  label: string;
  initiatorIp: string | null;
  initiatorCountry: string | null;
  createdAt: number;
  expiresAt: number;
  sessionLifetimeSeconds: number;
  maxSessionHours?: number;
}
export type CliLoginDecision = { decision: "approve"; confirmationCode: string; sessionHours?: number } | { decision: "deny" };
export function normalizeConfirmationCode(value: string): string | null {
  const code = value.replace(/[\s-]/g, "").toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
  return /^[0-9A-HJKMNP-TV-Z]{8}$/.test(code) ? `${code.slice(0, 4)}-${code.slice(4)}` : null;
}
export function parseCliLogin(value: unknown): CliLoginDetail {
  const detail = record(value);
  keys(detail, ["label", "initiatorIp", "initiatorCountry", "createdAt", "expiresAt", "sessionLifetimeSeconds",
    ...(Object.hasOwn(detail, "maxSessionHours") ? ["maxSessionHours"] : [])]);
  const maxSessionHours = detail.maxSessionHours;
  if (maxSessionHours !== undefined && (typeof maxSessionHours !== "number" || !Number.isInteger(maxSessionHours)
    || maxSessionHours < 0 || maxSessionHours > 24)) throw new Error("Invalid session hour ceiling");
  const label = text(detail.label, 64);
  if (!/^[\x20-\x7e]+$/.test(label)) throw new Error("Invalid label");
  const createdAt = integer(detail.createdAt);
  const expiresAt = integer(detail.expiresAt);
  if (expiresAt <= createdAt) throw new Error("Invalid login expiry");
  return {
    label, initiatorIp: detail.initiatorIp === null ? null : text(detail.initiatorIp),
    initiatorCountry: detail.initiatorCountry === null ? null : text(detail.initiatorCountry),
    createdAt, expiresAt, sessionLifetimeSeconds: integer(detail.sessionLifetimeSeconds),
    ...(typeof maxSessionHours === "number" ? { maxSessionHours } : {}),
  };
}
export function parseLocator(fragment: string): { kind: "request"; id: string } | { kind: "cli-login"; id: string; requestedHours?: number } | null {
  const match = /^#(request|cli-login)=([A-Za-z0-9_-]{43})(?:&session-ttl=([1-9]|1[0-9]|2[0-4])h)?$/.exec(fragment);
  if (!match || match[0] !== fragment || match[1] === "request" && match[3] !== undefined) return null;
  if (match[1] === "request") return { kind: "request", id: match[2]! };
  return { kind: "cli-login", id: match[2]!, ...(match[3] === undefined ? {} : { requestedHours: Number(match[3]) }) };
}
