import { classifyPermission, isSupportedPermissionLevel, permissionResourceKind } from '../github/scope.js';
import type { AuthorityActionKind } from '../store/authority.js';
import type { Capability } from './policy.js';
import { isCapability, parsePolicyContent } from './policy-content.js';
import { canonicalJson, exactKeys, isObject } from './request-content.js';

const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 8192
  && v.isWellFormed() && !v.includes('\0');
export const authorityOperationId = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v);
const integer = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v);

function githubCapability(c: Capability): boolean {
  const resource = /^github:(repository|organization):([1-9][0-9]*)$/.exec(c.resource);
  const operation = /^github:([a-z_]+):(read|write)$/.exec(c.operation);
  return !!resource && !!operation && Number.isSafeInteger(Number(resource[2]))
    && isSupportedPermissionLevel(operation[1]!, operation[2])
    && permissionResourceKind(operation[1]!) === resource[1];
}
// Unknown providers fail closed. Add a provider here only with its admission contract.
const providers: Readonly<Record<string, (capability: Capability) => boolean>> = { github: githubCapability };
export function validAuthorityCapability(value: unknown): value is Capability {
  if (!isCapability(value)) return false;
  const provider = value.resource.split(':', 1)[0]!;
  const validate = Object.hasOwn(providers, provider) ? providers[provider] : undefined;
  return validate !== undefined && validate(value);
}
function uniqueCapabilities(values: readonly Capability[]): boolean {
  return new Set(values.map(c => canonicalJson([c.resource, c.operation]))).size === values.length;
}
export function validAuthorityPolicy(value: unknown, humanId: string, expiresAt: number): boolean {
  const policy = parsePolicyContent(value);
  return !!policy && policy.delegator === humanId && policy.validFrom >= 0 && policy.validFrom < expiresAt
    && text(policy.delegator) && policy.rules.every(r => validAuthorityCapability(r)
      && (r.effect !== 'Permit' || classifyPermission(r.operation.split(':')[1]!) === 'preapproved'))
    && uniqueCapabilities(policy.rules);
}

export interface AuthorityCommand {
  id: string;
  kind: AuthorityActionKind;
  targetHumanId: string;
  targetId: string;
  replacesId: string | null;
  payload: string;
  expiresAt: number | null;
}

/** Parses only client-owned values. Actor identity and occurrence time cannot be supplied. */
export function parseAuthorityCommand(value: unknown): AuthorityCommand | null {
  if (!isObject(value) || !authorityOperationId(value.id) || !text(value.targetHumanId) || !text(value.targetId)) return null;
  const base = ['id', 'kind', 'targetHumanId', 'targetId'];
  let fields: string[];
  switch (value.kind) {
    case 'delegation_set': fields = ['capabilities', 'expiresAt']; break;
    case 'policy_version_create': fields = ['policy', 'expiresAt']; break;
    case 'policy_approve': fields = ['expiresAt']; break;
    case 'delegation_revoke': case 'policy_revoke': case 'administrator_grant': case 'administrator_revoke': fields = []; break;
    default: return null;
  }
  const replacement = value.kind === 'delegation_set' || value.kind === 'policy_approve';
  if (replacement && Object.hasOwn(value, 'replacesId')) fields.push('replacesId');
  if (!exactKeys(value, [...base, ...fields])) return null;
  const replacesId = value.replacesId ?? null;
  if (replacesId !== null && !text(replacesId)) return null;
  if (Object.hasOwn(value, 'replacesId') && value.replacesId === undefined) return null;
  const expiresAt = fields.includes('expiresAt') ? value.expiresAt : null;
  if (expiresAt !== null && (!integer(expiresAt) || expiresAt < 0)) return null;
  if (fields.includes('expiresAt') && expiresAt === null) return null;
  let payload = '{}';
  if (value.kind === 'delegation_set') {
    if (!Array.isArray(value.capabilities) || !value.capabilities.every(c => validAuthorityCapability(c)
      && isObject(c) && exactKeys(c, ['resource', 'operation'])) || !uniqueCapabilities(value.capabilities)) return null;
    payload = canonicalJson({ capabilities: value.capabilities });
  }
  if (value.kind === 'policy_version_create') {
    if (!validAuthorityPolicy(value.policy, value.targetHumanId, expiresAt as number)) return null;
    payload = canonicalJson(value.policy);
  }
  if (value.kind === 'administrator_grant' && !authorityOperationId(value.targetId)) return null;
  return { id: value.id, kind: value.kind, targetHumanId: value.targetHumanId, targetId: value.targetId,
    replacesId, payload, expiresAt: expiresAt as number | null };
}
