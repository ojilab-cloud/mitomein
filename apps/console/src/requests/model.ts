// Independent runtime validation of the Broker's original hash-bound content representation.
export type RequestState = "pending" | "approved" | "rejected" | "cancelled" | "expired";
interface GithubScope {
  installationId: number;
  organizationId: number;
  repositoryIds: number[];
  permissions: Record<string, "read" | "write">;
}
export interface RequestContent {
  schema: "mitomein-request-content-v1";
  requestId: string;
  workload: string;
  delegator: string;
  recipient: string;
  intent: string;
  environment: string;
  github: GithubScope;
  capabilities: { resource: string; operation: string }[];
  approvalExpiresAt: number;
  grantExpiresAt: number;
  maxIssuances: number;
  providerMaxDurationSeconds: 3600;
  submission: {
    idempotencyKey: string;
    intent: string;
    environment: string;
    github: GithubScope;
    grantDurationSeconds: number;
  };
}
export interface RequestDetail {
  content: RequestContent;
  contentHash: string;
  state: RequestState;
  decision: "require_approval";
  impacts: string[];
  resolvedAt: number | null;
}
export interface RequestPage {
  requests: RequestDetail[];
  nextCursor: string | null;
}
function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Invalid object");
  return value as Record<string, unknown>;
}
function keys(value: Record<string, unknown>, names: string[]): void {
  if (Object.keys(value).length !== names.length || names.some(name => !Object.hasOwn(value, name))) throw new Error("Unexpected members");
}
function text(value: unknown, max = Infinity): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max || !value.isWellFormed()) throw new Error("Invalid text");
  return value;
}
function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) throw new Error("Invalid integer");
  return value;
}
function array<T>(value: unknown, parse: (item: unknown) => T, max = Infinity): T[] {
  if (!Array.isArray(value) || value.length > max) throw new Error("Invalid array");
  return value.map(parse);
}
// Mirrors the wire contract, not Broker authorization. Producer/consumer tests cover
// every supported permission to detect drift without importing server code into the UI.
const permissionTargets = {
  metadata: 'repository', checks: 'repository', statuses: 'repository',
  contents: 'repository', pull_requests: 'repository', issues: 'repository', actions: 'repository',
  workflows: 'repository', administration: 'repository', secrets: 'repository', repository_hooks: 'repository',
  organization_administration: 'organization', members: 'organization', organization_secrets: 'organization',
  organization_hooks: 'organization', organization_self_hosted_runners: 'organization',
} as const;
function repositoryScope(github: Record<string, unknown>, verified: boolean) {
  const permissions: Record<string, "read" | "write"> = Object.create(null) as Record<string, "read" | "write">;
  for (const [name, level] of Object.entries(record(github.permissions))) {
    text(name, 100);
    if ((level !== "read" && level !== "write") || (verified && (!Object.hasOwn(permissionTargets, name)
      || (name === 'workflows' && level !== 'write')
      || (['metadata', 'checks', 'statuses'].includes(name) && level !== 'read')))) throw new Error("Invalid permission");
    permissions[name] = level;
  }
  const repositoryIds = array(github.repositoryIds, integer);
  if (!Object.keys(permissions).length || !repositoryIds.length || new Set(repositoryIds).size !== repositoryIds.length) throw new Error("Missing or duplicate scope");
  return { repositoryIds, permissions };
}
function githubScope(value: unknown, verified: boolean): GithubScope {
  const github = record(value);
  keys(github, ["installationId", "organizationId", "repositoryIds", "permissions"]);
  return { installationId: integer(github.installationId), organizationId: integer(github.organizationId), ...repositoryScope(github, verified) };
}
export function parseRequest(value: unknown): RequestDetail {
  const detail = record(value);
  keys(detail, ["content", "contentHash", "state", "decision", "impacts", "resolvedAt"]);
  if (detail.decision !== "require_approval") throw new Error("Not an individual decision");
  const state = detail.state;
  if (typeof state !== "string" || (state !== "pending" && state !== "approved" && state !== "rejected" && state !== "cancelled" && state !== "expired")) throw new Error("Unknown request state");
  const contentHash = text(detail.contentHash);
  if (!/^[A-Za-z0-9_-]{43}$/.test(contentHash)) throw new Error("Invalid content hash");
  const resolvedAt = detail.resolvedAt === null ? null : detail.resolvedAt;
  if (resolvedAt !== null && (typeof resolvedAt !== 'number' || !Number.isSafeInteger(resolvedAt) || resolvedAt < 0)) throw new Error("Invalid resolution time");
  if ((state === "pending") !== (resolvedAt === null)) throw new Error("Inconsistent resolution");
  const c = record(detail.content);
  keys(c, ["schema", "requestId", "workload", "delegator", "recipient", "intent", "environment", "github", "capabilities", "approvalExpiresAt", "grantExpiresAt", "maxIssuances", "providerMaxDurationSeconds", "submission"]);
  if (c.schema !== "mitomein-request-content-v1") throw new Error("Unknown content schema");
  if (c.providerMaxDurationSeconds !== 3600) throw new Error("Invalid provider lifetime");
  const github = githubScope(c.github, true);
  const expected = new Set<string>();
  for (const [name, level] of Object.entries(github.permissions)) {
    const target = permissionTargets[name as keyof typeof permissionTargets];
    const resources = target === 'repository' ? github.repositoryIds.map(id => `github:repository:${id}`)
      : [`github:organization:${github.organizationId}`];
    for (const resource of resources) expected.add(`${resource}\0github:${name}:${level}`);
  }
  // Cardinality comes from the validated scope expansion, not an unrelated array limit.
  // Consume each expected pair once, but retain original order for content-hash fidelity.
  const capabilities = array(c.capabilities, value => {
    const capability = record(value);
    keys(capability, ["resource", "operation"]);
    const resource = text(capability.resource);
    const operation = text(capability.operation);
    if (!expected.delete(`${resource}\0${operation}`)) throw new Error("Unexpected or duplicate capability");
    return { resource, operation };
  }, expected.size);
  if (expected.size !== 0) throw new Error("Missing capabilities");
  const s = record(c.submission);
  keys(s, ["idempotencyKey", "intent", "environment", "github", "grantDurationSeconds"]);
  const idempotencyKey = text(s.idempotencyKey, 256);
  if (idempotencyKey.includes("\0")) throw new Error("Invalid retry key");
  return {
    contentHash, state, decision: "require_approval", resolvedAt, impacts: array(detail.impacts, value => text(value), Object.keys(github.permissions).length * 2),
    content: {
      schema: "mitomein-request-content-v1", requestId: text(c.requestId), workload: text(c.workload),
      delegator: text(c.delegator), recipient: text(c.recipient), intent: text(c.intent, 2000), environment: text(c.environment, 2000),
      github, capabilities, approvalExpiresAt: integer(c.approvalExpiresAt), grantExpiresAt: integer(c.grantExpiresAt),
      maxIssuances: integer(c.maxIssuances), providerMaxDurationSeconds: 3600,
      submission: { idempotencyKey, intent: text(s.intent, 2000), environment: text(s.environment, 2000),
        github: githubScope(s.github, false), grantDurationSeconds: integer(s.grantDurationSeconds) },
    },
  };
}
function count(value: unknown): number { return value === 0 ? 0 : integer(value); }
function timestamp(value: unknown): number {
  const seconds = count(value);
  if (seconds > 8640000000000) throw Error("Invalid date");
  return seconds;
}
function requestId(value: unknown): string {
  const id = text(value);
  if (!parseLocator(`#request=${id}`)) throw Error("Invalid request ID");
  return id;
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
    return { id: requestId(row.id), intent: text(row.intent), createdAt: timestamp(row.createdAt), state: row.state, approvalExpiresAt } as const;
  }, 5);
  const tokens = record(data.tokens);
  keys(tokens, ["count", "uncertain", "nextExpiry"]);
  const nextExpiry = tokens.nextExpiry === null ? null : timestamp(tokens.nextExpiry);
  if ((nextExpiry === null) !== (tokens.count === 0) || nextExpiry !== null && nextExpiry <= now) throw Error("Invalid expiry");
  return { now, requests, tokens: { count: count(tokens.count), uncertain: count(tokens.uncertain), nextExpiry } };
}
export function parseTokens(value: unknown) {
  const data = record(value);
  keys(data, ["now", "tokens"]);
  const now = timestamp(data.now);
  const tokens = array(data.tokens, item => {
    const row = record(item);
    keys(row, ["id", "requestId", "intent", "repositoryIds", "permissions", "issuedAt", "expiresAt", "status"]);
    const status = row.status;
    const expiresAt = row.expiresAt === null ? null : timestamp(row.expiresAt);
    if (status !== "active" && status !== "uncertain" || (expiresAt === null ? status === "active" : expiresAt <= now)) throw Error("Invalid token state");
    return { id: text(row.id), requestId: requestId(row.requestId), intent: text(row.intent), issuedAt: timestamp(row.issuedAt),
      status, expiresAt, ...repositoryScope(row, true) };
  });
  return { now, tokens };
}

export function parseList(value: unknown): RequestPage {
  const page = record(value);
  keys(page, ["requests", "nextCursor"]);
  const requests = array(page.requests, parseRequest, 100);
  if (new Set(requests.map(item => item.content.requestId)).size !== requests.length) throw new Error("Duplicate request");
  const nextCursor = page.nextCursor === null ? null : text(page.nextCursor, 2048);
  if (nextCursor !== null && (!/^[A-Za-z0-9_-]+$/.test(nextCursor) || requests.length !== 100)) throw new Error("Invalid cursor");
  return { requests, nextCursor };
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
export const stateLabels: Record<RequestState, string> = {
  pending: "承認待ち", approved: "承認済み", rejected: "拒否済み", cancelled: "取り消し済み", expired: "期限切れ",
};
