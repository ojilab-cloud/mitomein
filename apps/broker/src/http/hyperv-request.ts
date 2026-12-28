import { base64urlEncode } from '@mitomein/base64url';
import { computeDigest } from '@mitomein/digest-fields';
import { signatureConfig } from '../config/signature.js';
import { daString, daTime } from '../domain/da-assertion.js';
import type { DaIssueRequest } from '../domain/da-issuance.js';
import type { HypervDaRequestBinding } from '../domain/hyperv-host-evidence.js';
import { isCapability } from '../domain/policy-content.js';
import type { Evidence } from '../domain/policy.js';
import { canonicalJson, exactKeys, isObject } from '../domain/request-content.js';
import { verifyProfile, verifyWithKey } from './signature.js';

/** Internal trial only; no route is registered in the deployed Broker. */
export const hypervRequestTrial = Object.freeze({ path: '/__trial/hyperv/request', purpose: 'mitomein-hyperv-request-trial-v1' });
export interface HypervRequestTrust {
  readonly workload: string;
  readonly publicJwk: Readonly<Record<string, unknown>>;
  /** Current verifier challenge, independently authenticated; not the HTTP nonce. */
  readonly challenge: string;
}

function operation(value: unknown): DaIssueRequest | null {
  if (!isObject(value) || !exactKeys(value, ['context', 'permissions', 'ttl', 'redelegates', 'parentId', 'approvalId'])) return null;
  const c = value.context;
  if (!isObject(c) || !exactKeys(c, ['request', 'delegator', 'delegatee', 'recipient', 'useMode'])
    || !isObject(c.delegator) || !exactKeys(c.delegator, ['kind', 'id'])
    || c.delegator.kind !== 'human' || !daString(c.delegator.id) || !daString(c.request)
    || !daString(c.delegatee) || !daString(c.recipient) || (c.useMode !== 'direct' && c.useMode !== 'proxy')
    || !Array.isArray(value.permissions) || !value.permissions.every(isCapability)
    || typeof value.ttl !== 'number' || !daTime(value.ttl) || typeof value.redelegates !== 'boolean'
    || value.parentId !== null || (value.approvalId !== null && !daString(value.approvalId))) return null;
  return { context: { request: c.request, delegator: { kind: 'human', id: c.delegator.id },
    delegatee: c.delegatee, recipient: c.recipient, useMode: c.useMode }, permissions: value.permissions,
    ttl: value.ttl, redelegates: value.redelegates, parentId: null, approvalId: value.approvalId };
}

/** Authenticate the signed raw POST, then interpret that same body. The trusted
 * caller owns guest/OS-user/key registration and challenge validity/consumption.
 * Neither this adapter nor the HTTP-signature helpers consume a nonce. */
export async function verifyHypervRequest(request: Request, trust: Evidence<HypervRequestTrust>,
  configuration: unknown, now: number): Promise<Evidence<HypervDaRequestBinding>> {
  const unavailable = (): Evidence<HypervDaRequestBinding> => ({ status: 'unavailable', reason: 'Guest request not authenticated' });
  try {
    const config = signatureConfig(configuration);
    if (!config || trust.status !== 'verified') return unavailable();
    const t = structuredClone(trust.value), incoming = request.clone();
    if (!daString(t.workload) || !daString(t.challenge) || incoming.method !== 'POST'
      || incoming.url !== config.publicOrigin + hypervRequestTrial.path || incoming.body === null) return unavailable();
    // A bounded copy also decouples later verification from the incoming stream.
    const buffer = new Uint8Array(16384), reader = incoming.body.getReader();
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size + value.length > buffer.length) { void reader.cancel().catch(() => {}); return unavailable(); }
        buffer.set(value, size); size += value.length;
      }
    } finally { reader.releaseLock(); }
    const body = buffer.slice(0, size);
    const snapshot = new Request(incoming.url, { method: 'POST', headers: incoming.headers, body });
    const profile = verifyProfile(snapshot, config, now);
    if (!profile.ok || !(await verifyWithKey(snapshot, profile.selected, t.publicJwk)).ok) return unavailable();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
    const decoded: unknown = JSON.parse(text);
    // Canonical-only trial JSON rejects duplicate names without another JSON parser.
    if (canonicalJson(decoded) !== text || !isObject(decoded) || !exactKeys(decoded, ['purpose', 'challenge', 'operation'])
      || decoded.purpose !== hypervRequestTrial.purpose || decoded.challenge !== t.challenge) return unavailable();
    const parsed = operation(decoded.operation);
    if (!parsed || parsed.context.delegatee !== t.workload) return unavailable();
    return { status: 'verified', value: { operation: parsed, workload: t.workload, challenge: t.challenge,
      presenterKeyRef: profile.selected.keyId, requestDigest: base64urlEncode(await computeDigest('sha-256', body)) } };
  } catch { return unavailable(); }
}
