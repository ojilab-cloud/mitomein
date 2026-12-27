export interface Permission { provider: "github"; resource: string; operation: string }
export interface PermissionSet { id: string; name: string; description: string; permissions: Permission[]; createdAt: number; retiredAt: number | null }
export type Condition = { kind: "cli" } | { kind: "cli-session"; sessionId: string };
export interface Policy { id: string; name: string; description: string; condition: Condition; permissionSetId: string; rule: "Permit" | "ApprovalRequest"; expiresAt: number | null; maxGrantDuration: number; createdAt: number; revokedAt: number | null }
export interface WorkloadSession { id: string; label: string; expiresAt: number }
export type Change = { kind: "set_create"; name: string; description: string; permissions: Permission[] } | { kind: "set_retire"; id: string } | { kind: "policy_create"; name: string; description: string; condition: Condition; permissionSetId: string; rule: Policy["rule"]; expiresAt: number | null; maxGrantDuration: number } | { kind: "policy_revoke"; id: string };
export type Mutation = Change | { kind: "proposal_accept"; proposalId: string };
export interface Proposal { id: string; sessionId: string; expiresAt: number; change: Change }
export interface AuthorityState { now: number; humanId: string; sets: PermissionSet[]; policies: Policy[]; sessions: WorkloadSession[]; proposals: Proposal[] }
export interface DiscoveredPermission { name: string; level: string; resource: "repository" | "organization" | "unknown"; levels: string[]; mandatory: boolean }
export function record(value: unknown): Record<string, unknown> { if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid object"); return value as Record<string, unknown>; }
function exact(value: unknown, keys: string[]): Record<string, unknown> { const row = record(value); if (Object.keys(row).length !== keys.length || keys.some(key => !Object.hasOwn(row, key))) throw Error("Invalid fields"); return row; }
function text(value: unknown): string { if (typeof value !== "string" || /\p{Cc}/u.test(value)) throw Error("Invalid text"); return value; }
function id(value: unknown): string { const result = text(value); if (!result.length) throw Error("Invalid ID"); return result; }
function timestamp(value: unknown): number { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > 8640000000000) throw Error("Invalid time"); return value; }
function nullableTime(value: unknown): number | null { return value === null ? null : timestamp(value); }
function array<T>(value: unknown, parse: (item: unknown) => T): T[] { if (!Array.isArray(value)) throw Error("Invalid array"); return value.map(parse); }
function unique<T extends { id: string }>(rows: T[]): T[] { if (new Set(rows.map(row => row.id)).size !== rows.length) throw Error("Duplicate ID"); return rows; }
function named(row: Record<string, unknown>): { name: string; description: string } { const name = text(row.name); const description = text(row.description); if (!name.trim() || name !== name.trim() || name.length > 100 || description.length > 500) throw Error("Invalid name"); return { name, description }; }
export function permissionKey(value: Permission): string { return `${value.provider}\n${value.resource}\n${value.operation}`; }
export function parsePermission(value: unknown): Permission { const row = exact(value, ["provider", "resource", "operation"]); const resource = text(row.resource); const operation = text(row.operation); if (row.provider !== "github" || !/^github:(repository|repositories|organization):[1-9][0-9]*$/.test(resource) || !Number.isSafeInteger(Number(resource.split(":")[2])) || !/^github:[a-z_]+:(read|write)$/.test(operation)) throw Error("Invalid permission"); return { provider: "github", resource, operation }; }
function permissions(value: unknown): Permission[] { const result = array(value, parsePermission); if (result.length < 1 || result.length > 256 || new Set(result.map(permissionKey)).size !== result.length) throw Error("Invalid permissions"); return result; }
function condition(value: unknown): Condition { const row = record(value); if (row.kind === "cli") { exact(value, ["kind"]); return { kind: "cli" }; } exact(value, ["kind", "sessionId"]); if (row.kind !== "cli-session") throw Error("Invalid condition"); return { kind: "cli-session", sessionId: id(row.sessionId) }; }
function policyFields(row: Record<string, unknown>): Omit<Policy, "id" | "createdAt" | "revokedAt"> { if (row.rule !== "Permit" && row.rule !== "ApprovalRequest") throw Error("Invalid rule"); const maxGrantDuration = timestamp(row.maxGrantDuration); if (maxGrantDuration < 1 || maxGrantDuration > 3600) throw Error("Invalid duration"); return { ...named(row), condition: condition(row.condition), permissionSetId: id(row.permissionSetId), rule: row.rule, expiresAt: nullableTime(row.expiresAt), maxGrantDuration }; }
export function parseChange(value: unknown): Change { const row = record(value); switch (row.kind) {
  case "set_create": exact(value, ["kind", "name", "description", "permissions"]); return { kind: row.kind, ...named(row), permissions: permissions(row.permissions) };
  case "set_retire": case "policy_revoke": exact(value, ["kind", "id"]); return { kind: row.kind, id: id(row.id) };
  case "policy_create": exact(value, ["kind", "name", "description", "condition", "permissionSetId", "rule", "expiresAt", "maxGrantDuration"]); return { kind: row.kind, ...policyFields(row) };
  default: throw Error("Invalid change");
} }
export function parseAuthorityState(value: unknown): AuthorityState {
  const row = exact(value, ["now", "humanId", "sets", "policies", "sessions", "proposals"]);
  const sets = unique(array(row.sets, item => { const set = exact(item, ["id", "name", "description", "permissions", "createdAt", "retiredAt"]); return { id: id(set.id), ...named(set), permissions: permissions(set.permissions), createdAt: timestamp(set.createdAt), retiredAt: nullableTime(set.retiredAt) }; }));
  const policies = unique(array(row.policies, item => { const policy = exact(item, ["id", "name", "description", "condition", "permissionSetId", "rule", "expiresAt", "maxGrantDuration", "createdAt", "revokedAt"]); return { id: id(policy.id), ...policyFields(policy), createdAt: timestamp(policy.createdAt), revokedAt: nullableTime(policy.revokedAt) }; }));
  const sessions = unique(array(row.sessions, item => { const session = exact(item, ["id", "label", "expiresAt"]); return { id: id(session.id), label: text(session.label), expiresAt: timestamp(session.expiresAt) }; }));
  const proposals = unique(array(row.proposals, item => { const proposal = exact(item, ["id", "sessionId", "expiresAt", "change"]); return { id: id(proposal.id), sessionId: id(proposal.sessionId), expiresAt: timestamp(proposal.expiresAt), change: parseChange(proposal.change) }; }));
  if (policies.some(policy => !sets.some(set => set.id === policy.permissionSetId))) throw Error("Missing Permission Set");
  return { now: timestamp(row.now), humanId: id(row.humanId), sets, policies, sessions, proposals };
}
export function parsePermissions(value: unknown): DiscoveredPermission[] { const row = exact(value, ["permissions"]); return array(row.permissions, item => { const permission = exact(item, ["name", "level", "resource", "levels", "mandatory"]); const name = text(permission.name); const level = text(permission.level); if (!["repository", "organization", "unknown"].includes(String(permission.resource)) || typeof permission.mandatory !== "boolean") throw Error("Invalid discovery"); return { name, level, resource: permission.resource as DiscoveredPermission["resource"], levels: array(permission.levels, text), mandatory: permission.mandatory }; }); }
export function live(policy: Policy, now: number): boolean { return policy.revokedAt === null && (policy.expiresAt === null || policy.expiresAt > now); }
export function referenced(state: AuthorityState, setId: string): boolean { return state.policies.some(policy => policy.permissionSetId === setId && live(policy, state.now)); }
export function operationOf(permission: DiscoveredPermission, level = permission.level): string { return `github:${permission.name}:${level}`; }
export function allowsPermit(set: PermissionSet, catalog: DiscoveredPermission[]): boolean { return set.permissions.every(permission => catalog.some(item => operationOf(item) === permission.operation && !item.mandatory && item.resource === (permission.resource.startsWith("github:organization:") ? "organization" : "repository"))); }
