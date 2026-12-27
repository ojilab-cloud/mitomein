import type { Capability, PolicyCondition } from './policy.js';
import { exactKeys, isObject } from './request-content.js';

/** Exact atom grammar. Provider admission belongs to the provider adapter. */
export const isCapability = (value: unknown): value is Capability => isObject(value)
  && exactKeys(value, ['resource', 'operation'])
  && typeof value.resource === 'string' && value.resource.length > 0
  && typeof value.operation === 'string' && value.operation.length > 0;

/** Labels are deliberately not accepted as session identifiers. The management
 * boundary must additionally resolve this ID to an active session of the owner.
 */
export function parsePolicyCondition(value: unknown): PolicyCondition | null {
  if (!isObject(value)) return null;
  if (value.kind === 'cli' && exactKeys(value, ['kind'])) return { kind: 'cli' };
  if (value.kind === 'cli-session' && exactKeys(value, ['kind', 'sessionId'])
    && typeof value.sessionId === 'string' && value.sessionId.length > 0 && value.sessionId.length <= 512
    && value.sessionId.isWellFormed() && !/[\u0000-\u001f\u007f-\u009f]/u.test(value.sessionId)) {
    return { kind: 'cli-session', sessionId: value.sessionId };
  }
  return null;
}
