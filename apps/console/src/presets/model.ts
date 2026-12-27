import { capabilityKey, record, type Effect, type Rule } from "../authority/model.js";

export interface Preset { provider: "github"; name: string; version: number; builtin: boolean; permissions: string[] }
export interface Permission { name: string; level: string; resource: "repository" | "organization" | "unknown"; levels: string[]; mandatory: boolean }
export interface Change { provider: "github"; name: string; baseVersion: number; permissions: string[] }
export interface PresetBinding { provider: "github"; name: string; version: number; resource: string; effect: Effect }
export interface Catalog { presets: Preset[]; permissions: Permission[]; proposals: Change[] }
export interface BoundRules { rules: Rule[]; presetBindings?: PresetBinding[] }
const name = (value: unknown): value is string => typeof value === "string" && /^[a-z][a-z0-9-]{0,62}$/.test(value);
const version = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === "string");

export function parseBindings(value: unknown): PresetBinding[] {
  if (!Array.isArray(value)) throw new Error("Invalid preset bindings");
  return value.map(item => {
    const row = record(item);
    if (Object.keys(row).some(key => !["provider", "name", "version", "resource", "effect"].includes(key))
      || row.provider !== "github" || !name(row.name) || !version(row.version) || row.version === 0
      || typeof row.resource !== "string" || !/^github:(repository|repositories|organization):[1-9][0-9]*$/.test(row.resource)
      || !Number.isSafeInteger(Number(row.resource.split(":")[2]))
      || !["Permit", "RequireApproval", "Deny"].includes(String(row.effect))) throw new Error("Invalid preset binding");
    return { provider: "github", name: row.name, version: row.version, resource: row.resource, effect: row.effect as Effect };
  });
}
export function parseCatalog(value: unknown): Catalog {
  const row = record(value);
  if (!Array.isArray(row.presets) || !Array.isArray(row.permissions) || !Array.isArray(row.proposals)) throw new Error("Invalid preset catalog");
  const presets = row.presets.map(item => {
    const value = record(item);
    if (value.provider !== "github" || !name(value.name) || !version(value.version) || value.version === 0 || typeof value.builtin !== "boolean" || !strings(value.permissions)) throw new Error("Invalid preset");
    return value as unknown as Preset;
  });
  const permissions = row.permissions.map(item => {
    const value = record(item);
    if (typeof value.name !== "string" || typeof value.level !== "string" || !strings(value.levels) || typeof value.mandatory !== "boolean" || !["repository", "organization", "unknown"].includes(String(value.resource))) throw new Error("Invalid permission");
    return value as unknown as Permission;
  });
  const proposals = row.proposals.map(item => {
    const value = record(item);
    if (value.provider !== "github" || !name(value.name) || !version(value.baseVersion) || !strings(value.permissions)) throw new Error("Invalid proposal");
    return value as unknown as Change;
  });
  return { presets, permissions, proposals };
}

export function applyPreset(initial: BoundRules, preset: Preset, resource: string, effect: Effect): BoundRules {
  const binding = parseBindings([{ provider: preset.provider, name: preset.name, version: preset.version, resource, effect }])[0]!;
  const rules = initial.rules.map(row => ({ ...row }));
  for (const permission of preset.permissions) {
    const next = { resource, operation: `github:${permission}`, effect };
    const existing = rules.find(row => capabilityKey(row) === capabilityKey(next));
    if (existing !== undefined && existing.effect !== effect) throw new Error(`効果が競合: ${permission} (${existing.effect} / ${effect})`);
    if (existing === undefined) rules.push(next);
  }
  const presetBindings = [...(initial.presetBindings ?? [])];
  if (!presetBindings.some(row => JSON.stringify(row) === JSON.stringify(binding))) presetBindings.push(binding);
  return { rules, presetBindings };
}

/** Frozen references do not contain a permission list. Detach conservatively on edits to their resource/effect, retaining all remaining rules. */
export function detachChangedBindings(initial: BoundRules, next: Rule[]): PresetBinding[] {
  return (initial.presetBindings ?? []).filter(binding => !initial.rules.some(rule => rule.resource === binding.resource && rule.effect === binding.effect
    && !next.some(value => capabilityKey(value) === capabilityKey(rule) && value.effect === rule.effect)));
}
