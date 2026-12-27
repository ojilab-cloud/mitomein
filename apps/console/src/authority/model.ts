import { parseBindings, type PresetBinding } from "../presets/model.js";

export interface Capability { resource: string; operation: string }
export type Effect = "Permit" | "RequireApproval" | "Deny";
export interface Rule extends Capability { effect: Effect }
export interface Policy {
  delegator: string; principalSet: { kind: "delegator-cli-workloads" };
  validFrom: number; maxGrantDuration: number; rules: Rule[]; presetBindings?: PresetBinding[];
}
export interface Human { id: string; issuer: string; subject: string }
export interface Delegation {
  id: string; humanId: string; version: number; scope: string;
  authorityReference: string; expiresAt: number; revokedAt: number | null;
}
export interface PolicyVersion {
  id: string; policyId: string; version: number; content: string; expiresAt: number; revokedAt: number | null;
}
export interface Approval {
  id: string; policyVersionId: string; humanId: string; authorityReference: string;
  approvedAt: number; expiresAt: number; revokedAt: number | null;
}
export interface Administrator {
  id: string; humanId: string; grantedByActionId: string | null; authorityReference: string;
  grantedAt: number; revokedAt: number | null; revokedByActionId: string | null;
}
export type ActionKind = "delegation_set" | "delegation_revoke" | "policy_version_create"
  | "policy_approve" | "policy_revoke" | "administrator_grant" | "administrator_revoke";
export interface Action {
  id: string; kind: ActionKind; actorHumanId: string; actorAdministratorId: string; actorSessionId: string;
  targetHumanId: string; targetId: string; replacesId: string | null;
  payload: string; expiresAt: number | null; occurredAt: number;
}
export interface AuthorityState {
  administratorId: string; now: number; humans: [Human]; administrators: Administrator[];
  delegations: Delegation[]; policies: PolicyVersion[]; approvals: Approval[]; actions: Action[];
}
type Target = { id: string; targetHumanId: string; targetId: string };
export type Mutation = Target & (
  | { kind: "policy_version_create"; policy: Policy; expiresAt: number }
  | { kind: "policy_approve"; expiresAt: number; replacesId: string | null }
  | { kind: "policy_revoke" }
);

export function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Invalid authority response");
  return value as Record<string, unknown>;
}
const text = (value: unknown): value is string => typeof value === "string" && value.length > 0;
const integer = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const nullableText = (value: unknown) => value === null || text(value);
const nullableTime = (value: unknown) => value === null || integer(value);
const kinds: ActionKind[] = ["delegation_set", "delegation_revoke", "policy_version_create", "policy_approve", "policy_revoke", "administrator_grant", "administrator_revoke"];
export function parseAction(value: unknown): Action {
  const row = record(value);
  if (!["id", "actorHumanId", "actorAdministratorId", "actorSessionId", "targetHumanId", "targetId", "payload"].every(key => text(row[key]))
    || !kinds.includes(row.kind as ActionKind) || !nullableText(row.replacesId) || !nullableTime(row.expiresAt) || !integer(row.occurredAt)) throw new Error("Invalid action");
  return row as unknown as Action;
}
export function parseCapabilities(value: unknown): Capability[] {
  if (!Array.isArray(value)) throw new Error("Invalid capabilities");
  return value.map(item => {
    const row = record(item);
    if (!text(row.resource) || !text(row.operation)) throw new Error("Invalid capability");
    return { resource: row.resource, operation: row.operation };
  });
}
export function parsePolicy(content: string): Policy {
  const row = record(JSON.parse(content));
  if (Object.keys(row).some(key => !["delegator", "principalSet", "validFrom", "maxGrantDuration", "rules", "presetBindings"].includes(key))
    || Object.keys(record(row.principalSet)).some(key => key !== "kind")
    || !text(row.delegator) || record(row.principalSet).kind !== "delegator-cli-workloads"
    || !integer(row.validFrom) || !integer(row.maxGrantDuration) || row.maxGrantDuration === 0 || !Array.isArray(row.rules)) throw new Error("Invalid policy");
  const rules = row.rules.map((item): Rule => {
    const capability = parseCapabilities([item])[0]!;
    const effect = record(item).effect;
    if (Object.keys(record(item)).some(key => !["resource", "operation", "effect"].includes(key))
      || (effect !== "Permit" && effect !== "RequireApproval" && effect !== "Deny")) throw new Error("Invalid rule");
    return { ...capability, effect };
  });
  return { delegator: row.delegator, principalSet: { kind: "delegator-cli-workloads" }, validFrom: row.validFrom, maxGrantDuration: row.maxGrantDuration, rules,
    ...(row.presetBindings === undefined ? {} : { presetBindings: parseBindings(row.presetBindings) }) };
}
export function parseAuthorityState(value: unknown): AuthorityState {
  const data = record(value);
  if (!text(data.administratorId) || !integer(data.now)) throw new Error("Invalid authority state");
  function rows<T>(key: string, strings: string[], times: string[], nullableTimes: string[], nullableStrings: string[] = []): T[] {
    const values = data[key];
    if (!Array.isArray(values)) throw new Error("Invalid authority rows");
    return values.map(value => {
      const row = record(value);
      if (!strings.every(key => text(row[key])) || !times.every(key => integer(row[key]))
        || !nullableTimes.every(key => nullableTime(row[key])) || !nullableStrings.every(key => nullableText(row[key]))) throw new Error("Invalid authority row");
      return row as T;
    });
  }
  const humans = rows<Human>("humans", ["id", "issuer", "subject"], [], []);
  const human = humans[0];
  if (humans.length !== 1 || human === undefined) throw new Error("Invalid instance owner");
  const state: AuthorityState = {
    administratorId: data.administratorId, now: data.now,
    humans: [human],
    administrators: rows("administrators", ["id", "humanId", "authorityReference"], ["grantedAt"], ["revokedAt"], ["grantedByActionId", "revokedByActionId"]),
    delegations: rows("delegations", ["id", "humanId", "scope", "authorityReference"], ["version", "expiresAt"], ["revokedAt"]),
    policies: rows("policies", ["id", "policyId", "content"], ["version", "expiresAt"], ["revokedAt"]),
    approvals: rows("approvals", ["id", "policyVersionId", "humanId", "authorityReference"], ["approvedAt", "expiresAt"], ["revokedAt"]),
    actions: Array.isArray(data.actions) ? data.actions.map(parseAction) : (() => { throw new Error("Invalid actions"); })(),
  };
  for (const row of state.delegations) parseCapabilities(record(JSON.parse(row.scope)).capabilities);
  for (const row of state.policies) parsePolicy(row.content);
  return state;
}
export const live = (row: { revokedAt: number | null; expiresAt: number }, now: number): boolean => row.revokedAt === null && row.expiresAt > now;
export function approved(state: AuthorityState, policy: PolicyVersion): boolean {
  return live(policy, state.now) && state.approvals.some(row => row.policyVersionId === policy.id && live(row, state.now) && row.approvedAt <= state.now);
}
export function policyStatus(state: AuthorityState, policy: PolicyVersion): string {
  if (policy.revokedAt !== null) return "取消済み";
  if (policy.expiresAt <= state.now) return "期限切れ";
  if (approved(state, policy)) return "承認済み";
  return state.approvals.some(row => row.policyVersionId === policy.id) ? "承認失効" : "未承認";
}
export const capabilityKey = (capability: Capability): string => JSON.stringify([capability.resource, capability.operation]);
export function ruleDiff(before: Rule[], after: Rule[]): { capability: Capability; before: Effect | null; after: Effect | null }[] {
  const old = new Map(before.map(rule => [capabilityKey(rule), rule]));
  const next = new Map(after.map(rule => [capabilityKey(rule), rule]));
  return [...new Set([...old.keys(), ...next.keys()])].filter(key => old.get(key)?.effect !== next.get(key)?.effect)
    .map(key => ({ capability: (next.get(key) ?? old.get(key))!, before: old.get(key)?.effect ?? null, after: next.get(key)?.effect ?? null }));
}
