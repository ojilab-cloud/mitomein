import type { AuthenticatedSubject } from './authenticated-subject.js';
import type { Capability } from './policy.js';
import type { ResolvedScope } from '../github/scope.js';

export interface RequestSubmission {
  idempotencyKey: string;
  intent: string;
  environment: string;
  github: ResolvedScope;
  grantDurationSeconds: number;
}
export interface RequestContent {
  schema: 'mitomein-request-content-v1';
  requestId: string;
  workload: string;
  delegator: string;
  recipient: string;
  intent: string;
  environment: string;
  /** null means resolution failed; never present submitted selectors as verified facts. */
  github: ResolvedScope | null;
  capabilities: readonly Capability[];
  approvalExpiresAt: number;
  grantExpiresAt: number;
  maxIssuances: number;
  providerMaxDurationSeconds: 3600;
  /** Binds retries even when target resolution is unavailable. Not authorization evidence. */
  submission: RequestSubmission;
}
export type RequestTerms = Pick<RequestContent,
  'requestId' | 'github' | 'capabilities' | 'approvalExpiresAt' | 'grantExpiresAt' | 'maxIssuances'>;
/** Identity comes only from the subject; the submission is kept as a declaration. */
export function bindRequestContent(subject: AuthenticatedSubject, submission: RequestSubmission, terms: RequestTerms): RequestContent {
  return { schema: 'mitomein-request-content-v1', requestId: terms.requestId, workload: subject.principal,
    delegator: subject.delegator, recipient: subject.principal, intent: submission.intent,
    environment: submission.environment, github: terms.github, capabilities: terms.capabilities,
    approvalExpiresAt: terms.approvalExpiresAt, grantExpiresAt: terms.grantExpiresAt,
    maxIssuances: terms.maxIssuances, providerMaxDurationSeconds: 3600, submission };
}
export const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
export function exactKeys(v: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
}
const positive = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
const text = (v: unknown, max: number): v is string =>
  typeof v === 'string' && v.length > 0 && v.length <= max && v.isWellFormed();
export function parseRequestSubmission(value: unknown): RequestSubmission | null {
  if (!isObject(value) || !exactKeys(value, ['idempotencyKey', 'intent', 'environment', 'github', 'grantDurationSeconds'])
    || !text(value.idempotencyKey, 256) || value.idempotencyKey.includes('\0')
    || !text(value.intent, 2000) || !text(value.environment, 2000) || !positive(value.grantDurationSeconds)) return null;
  const g = value.github;
  if (!isObject(g) || !exactKeys(g, ['installationId', 'organizationId', 'repositoryIds', 'permissions'])
    || !positive(g.installationId) || !positive(g.organizationId) || !Array.isArray(g.repositoryIds)
    || g.repositoryIds.length === 0 || !g.repositoryIds.every(positive)
    || new Set(g.repositoryIds).size !== g.repositoryIds.length || !isObject(g.permissions)
    || Object.keys(g.permissions).length === 0
    || !Object.entries(g.permissions).every(([k, v]) => text(k, 100) && (v === 'read' || v === 'write'))) return null;
  return value as unknown as RequestSubmission;
}

/** RFC 8785 subset: null, booleans, well-formed strings, safe integers, arrays, plain JSON objects. */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string' && value.isWellFormed()) return JSON.stringify(value);
  if (typeof value === 'number' && Number.isSafeInteger(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (isObject(value)) return '{' + Object.keys(value).sort().map(k =>
    canonicalJson(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  throw new Error('Unsupported canonical JSON value');
}
export async function hash(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
  return btoa(String.fromCharCode(...digest)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function requestId(sessionId: string, idempotencyKey: string): Promise<string> {
  if (sessionId.includes('\0')) throw new Error('Invalid session ID');
  return hash('mitomein-request-v1\0' + sessionId + '\0' + idempotencyKey);
}
