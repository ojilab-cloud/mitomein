import { expect, it } from "vitest";
import { applyPreset, detachChangedBindings, type Preset, type PresetBinding } from "../src/presets/model.js";
import { parsePolicy, type Rule } from "../src/authority/model.js";

const preset: Preset = { provider: "github", name: "writer", version: 2, builtin: false, permissions: ["metadata:read", "contents:write"] };
const binding: PresetBinding = { provider: "github", name: "writer", version: 2, resource: "github:repositories:88", effect: "Permit" };
const rules: Rule[] = [
  { resource: "github:repositories:88", operation: "github:metadata:read", effect: "Permit" },
  { resource: "github:repositories:88", operation: "github:contents:write", effect: "Permit" },
];

it("expands a pinned repository set without mutating the original or duplicating rules", () => {
  const original = { rules: [rules[0]!], presetBindings: [] };
  const next = applyPreset(original, preset, binding.resource, binding.effect);
  expect(next).toEqual({ rules, presetBindings: [binding] });
  expect(applyPreset(next, preset, binding.resource, binding.effect)).toEqual(next);
  expect(original).toEqual({ rules: [rules[0]!], presetBindings: [] });
});

it("keeps read and write as separate exact operations and does not invent metadata", () => {
  const next = applyPreset({ rules: [] }, { ...preset, permissions: ["contents:read", "contents:write"] }, "github:repository:3", "Permit");
  expect(next.rules).toEqual([
    { resource: "github:repository:3", operation: "github:contents:read", effect: "Permit" },
    { resource: "github:repository:3", operation: "github:contents:write", effect: "Permit" },
  ]);
});

it("rejects conflicting effects rather than changing existing rules", () => {
  expect(() => applyPreset({ rules: [{ ...rules[1]!, effect: "Deny" }] }, preset, binding.resource, "Permit")).toThrow("効果が競合");
});

it("detaches a reference after a covered rule is removed or its effect changes, preserving other rules", () => {
  const original = { rules, presetBindings: [binding] };
  expect(detachChangedBindings(original, [rules[0]!])).toEqual([]);
  expect(detachChangedBindings(original, [rules[0]!, { ...rules[1]!, effect: "Deny" }])).toEqual([]);
  expect(detachChangedBindings(original, [...rules, { resource: "github:repository:4", operation: "github:issues:read", effect: "Deny" }])).toEqual([binding]);
});

it("retains frozen bindings and rules while parsing a policy without consulting the live catalog", () => {
  const legacy = { delegator: "owner", principalSet: { kind: "delegator-cli-workloads" }, validFrom: 1, maxGrantDuration: 300, rules };
  expect(parsePolicy(JSON.stringify(legacy))).toEqual(legacy);
  expect(parsePolicy(JSON.stringify({ ...legacy, presetBindings: [binding] }))).toEqual({ ...legacy, presetBindings: [binding] });
});
