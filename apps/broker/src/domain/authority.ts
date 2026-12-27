import { classifyPermission, isSupportedPermissionLevel, permissionResourceKind } from '../github/scope.js';
import { exactKeys, isObject } from './request-content.js';
import { parsePolicyCondition } from './policy-content.js';

export interface Permission { provider: 'github'; resource: string; operation: string }
export type PolicyCondition = { kind: 'cli' } | { kind: 'cli-session'; sessionId: string };
export type Change = { kind: 'set_create'; name: string; description: string; permissions: Permission[] }
  | { kind: 'set_retire'; id: string }
  | { kind: 'policy_create'; name: string; description: string; condition: PolicyCondition;
    permissionSetId: string; rule: 'Permit' | 'ApprovalRequest'; expiresAt: number | null; maxGrantDuration: number }
  | { kind: 'policy_revoke'; id: string };
export interface PermissionSet { id: string; name: string; description: string; permissions: Permission[]; createdAt: number; retiredAt: number | null }
export interface ManagedPolicy { id: string; name: string; description: string; condition: PolicyCondition; permissionSetId: string;
  rule: 'Permit' | 'ApprovalRequest'; expiresAt: number | null; maxGrantDuration: number; createdAt: number; revokedAt: number | null }
export interface ManagedSession { id: string; label: string; expiresAt: number }
export interface Proposal { id: string; sessionId: string; expiresAt: number; change: Change }
export const authorityOperationId = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v);
const text = (v: unknown, max: number): v is string => typeof v === 'string' && v.length <= max && v.isWellFormed() && !/[\u0000-\u001f\u007f-\u009f]/u.test(v);
const id = (v: unknown): v is string => text(v, 512) && v.length > 0 && v.trim() === v;
const integer = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/** Provider admission is separate from the provider-neutral evaluator. Unknown operations fail closed. */
export function validAuthorityCapability(value: unknown): value is { resource: string; operation: string } {
  if (!isObject(value) || !exactKeys(value, ['resource', 'operation']) || typeof value.resource !== 'string' || typeof value.operation !== 'string') return false;
  const resource = /^github:(repository|repositories|organization):([1-9][0-9]*)$/.exec(value.resource);
  const operation = /^github:([a-z_]+):(read|write)$/.exec(value.operation);
  return !!resource && !!operation && Number.isSafeInteger(Number(resource[2]))
    && isSupportedPermissionLevel(operation[1]!, operation[2])
    && permissionResourceKind(operation[1]!) === (resource[1] === 'repositories' ? 'repository' : resource[1]);
}
export function parsePermissions(value: unknown): Permission[] | null {
  const parsed = parseChange({ kind: 'set_create', name: 'validation', description: '', permissions: value });
  return parsed?.kind === 'set_create' ? parsed.permissions : null;
}
export function parseCondition(value: unknown): PolicyCondition | null {
  const parsed = parsePolicyCondition(value);
  return parsed && (parsed.kind === 'cli' || id(parsed.sessionId)) ? parsed : null;
}
export const requiresApproval = (permissions: readonly Permission[]): boolean => permissions.some(p => classifyPermission(p.operation.split(':')[1]!) !== 'preapproved');
export function parseChange(value: unknown): Change | null {
  if (!isObject(value)) return null;
  if (value.kind === 'set_retire' || value.kind === 'policy_revoke') {
    return exactKeys(value, ['kind', 'id']) && id(value.id) ? { kind: value.kind, id: value.id } : null;
  }
  if (!text(value.name, 1024) || !value.name.trim() || value.name.trim().length > 100 || !text(value.description, 500)) return null;
  const name = value.name.trim(), description = value.description;
  if (value.kind === 'set_create') {
    if (!exactKeys(value, ['kind', 'name', 'description', 'permissions']) || !Array.isArray(value.permissions)
      || value.permissions.length < 1 || value.permissions.length > 256) return null;
    const permissions: Permission[] = [];
    for (const p of value.permissions) {
      if (!isObject(p) || !exactKeys(p, ['provider', 'resource', 'operation']) || p.provider !== 'github'
        || !validAuthorityCapability({ resource: p.resource, operation: p.operation })) return null;
      permissions.push({ provider: 'github', resource: p.resource as string, operation: p.operation as string });
    }
    if (new Set(permissions.map(p => JSON.stringify([p.resource, p.operation]))).size !== permissions.length) return null;
    return { kind: value.kind, name, description, permissions };
  }
  if (value.kind !== 'policy_create' || !exactKeys(value, ['kind', 'name', 'description', 'condition', 'permissionSetId', 'rule', 'expiresAt', ...(Object.hasOwn(value, 'maxGrantDuration') ? ['maxGrantDuration'] : [])])
    || !id(value.permissionSetId) || (value.rule !== 'Permit' && value.rule !== 'ApprovalRequest')
    || (value.expiresAt !== null && !integer(value.expiresAt))) return null;
  const condition = parseCondition(value.condition);
  if (!condition) return null;
  const maxGrantDuration = Object.hasOwn(value, 'maxGrantDuration') ? value.maxGrantDuration : 600;
  if (!integer(maxGrantDuration) || maxGrantDuration < 1 || maxGrantDuration > 3600) return null;
  return { kind: value.kind, name, description, condition, permissionSetId: value.permissionSetId, rule: value.rule, expiresAt: value.expiresAt, maxGrantDuration };
}
