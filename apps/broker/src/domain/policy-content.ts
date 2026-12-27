import type { Capability, PolicyVersion } from './policy.js';
import { exactKeys, isObject } from './request-content.js';

export interface PresetBinding {
  provider: 'github'; name: string; version: number; resource: string;
  effect: PolicyVersion['rules'][number]['effect'];
}
export const presetName = (value: unknown): value is string => typeof value === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(value);
function validBindings(value: unknown): value is PresetBinding[] {
  return Array.isArray(value) && value.every(b => isObject(b) && exactKeys(b, ['provider', 'name', 'version', 'resource', 'effect'])
    && b.provider === 'github' && presetName(b.name) && integer(b.version) && b.version > 0 && typeof b.resource === 'string'
    && typeof b.effect === 'string' && ['Permit', 'Deny', 'RequireApproval'].includes(b.effect));
}

export interface PolicyContent {
  presetBindings?: readonly PresetBinding[];
  delegator: string;
  principalSet: { kind: 'delegator-cli-workloads' };
  validFrom: number;
  maxGrantDuration: number;
  rules: PolicyVersion['rules'];
}
export const isCapability = (c: unknown): c is Capability => isObject(c)
  && typeof c.resource === 'string' && c.resource.length > 0 && typeof c.operation === 'string' && c.operation.length > 0;
const integer = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n);

/** Shared storage grammar: accepting a Policy for writing must not poison evaluation.
 * Provider-specific admission restrictions do not reinterpret legacy stored policies.
 */
export function parsePolicyContent(p: unknown): PolicyContent | null {
  if (!isObject(p)) return null;
  const keys = ['delegator', 'principalSet', 'validFrom', 'maxGrantDuration', 'rules'];
  if (Object.hasOwn(p, 'presetBindings')) {
    if (!validBindings(p.presetBindings)) return null;
    keys.push('presetBindings');
  }
  if (!exactKeys(p, keys)
    || typeof p.delegator !== 'string' || !isObject(p.principalSet)
    || !exactKeys(p.principalSet, ['kind']) || p.principalSet.kind !== 'delegator-cli-workloads'
    || !integer(p.validFrom) || !integer(p.maxGrantDuration) || p.maxGrantDuration <= 0
    || !Array.isArray(p.rules) || !p.rules.every(r => isCapability(r)
      && isObject(r) && exactKeys(r, ['resource', 'operation', 'effect'])
      && typeof r.effect === 'string' && ['Permit', 'Deny', 'RequireApproval'].includes(r.effect))) return null;
  return p as unknown as PolicyContent;
}
