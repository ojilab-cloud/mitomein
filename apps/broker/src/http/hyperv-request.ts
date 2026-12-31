import type { StoreDatabase } from '../store/index.js';
import { base64urlEncode } from '@mitomein/base64url';
import { computeDigest } from '@mitomein/digest-fields';
import { signatureConfig, type SignatureConfig } from '../config/signature.js';
import { daString, daTime } from '../domain/da-assertion.js';
import type { DaIssueRequest } from '../domain/da-issuance.js';
import { verifyHypervHostRequestEvidence, type HypervDaRequestBinding, type HypervHostEvidence,
  type HypervHostEvidenceVersion, type HypervRequestAttestation } from '../domain/hyperv-host-evidence.js';
import { HypervRegistry, type CurrentHypervGuest } from '../store/hyperv-registry.js';
import type { SignedNonce } from '../store/hyperv-direct.js';
import { isCapability } from '../domain/policy-content.js';
import type { Evidence } from '../domain/policy.js';
import { canonicalJson, exactKeys, isObject } from '../domain/request-content.js';
import { verifyProfile, verifyWithKey } from './signature.js';

/** What a guest signature is for. The signature covers both the path and the purpose,
 * so a verifier must be told its use: there is deliberately no default. */
export interface HypervGuestUse { readonly path: string; readonly purpose: string }
/** A use that also needs host evidence, in exactly one version. */
export interface HypervCredentialUse extends HypervGuestUse { readonly evidence: HypervHostEvidenceVersion }
/** Internal trial only; no route is registered in the deployed Broker. */
export const hypervRequestTrial: HypervCredentialUse = Object.freeze({ path: '/__trial/hyperv/request', purpose: 'mitomein-hyperv-request-trial-v1', evidence: 'v1' });
export interface HypervRequestTrust {
  readonly humanId: string;
  readonly host: string;
  readonly guest: string;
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

/** A bounded copy of a POST to one URL, decoupled from the incoming stream. */
export async function guestSnapshot(request: Request, url: string): Promise<{ readonly snapshot: Request; readonly body: Uint8Array<ArrayBuffer> } | null> {
  const incoming = request.clone();
  if (incoming.method !== 'POST' || incoming.url !== url || incoming.body === null) return null;
  const buffer = new Uint8Array(16384), reader = incoming.body.getReader();
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > buffer.length) { void reader.cancel().catch(() => {}); return null; }
      buffer.set(value, size); size += value.length;
    }
  } finally { reader.releaseLock(); }
  const body = buffer.slice(0, size);
  return { body, snapshot: new Request(incoming.url, { method: 'POST', headers: incoming.headers, body }) };
}

/** Canonical-only JSON rejects duplicate names without another JSON parser. */
export function guestDocument(body: Uint8Array, purpose: string, keys: readonly string[]): Record<string, unknown> | null {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
  const decoded: unknown = JSON.parse(text);
  return canonicalJson(decoded) === text && isObject(decoded) && exactKeys(decoded, ['purpose', ...keys])
    && decoded.purpose === purpose ? decoded : null;
}

// Bound retention independently of the currently selected tolerance. Raising
// this ceiling requires a new replay domain, not a configuration change.
export const maxSkew = 30;

/** Authenticates a guest request whose body names its own registration. The IDs only
 * select the current registration until its key verifies them. Success proves neither
 * freshness nor any permission: the ledger must consume the nonce. Null when refused;
 * malformed input may throw. */
export async function authenticateHypervGuest(db: StoreDatabase, request: Request, config: SignatureConfig, now: number,
  use: HypervGuestUse, keys: readonly string[]): Promise<{ readonly document: Record<string, unknown>; readonly guest: CurrentHypervGuest;
    readonly nonce: SignedNonce } | null> {
  if (config.clockSkewSeconds > maxSkew) return null;
  const received = await guestSnapshot(request, config.publicOrigin + use.path);
  if (!received) return null;
  const { snapshot, body } = received, profile = verifyProfile(snapshot, config, now);
  if (!profile.ok) return null;
  const document = guestDocument(body, use.purpose, ['humanId', 'host', 'guest', ...keys]);
  if (!document) return null;
  const { humanId, host, guest } = document, signature = profile.selected;
  if (!daString(humanId) || !daString(host) || !daString(guest)) return null;
  const pair = await HypervRegistry.resolvePair(db, humanId, host, guest);
  if (pair.status !== 'verified' || pair.value.guest.presenterKeyRef !== signature.keyId
    || !(await verifyWithKey(snapshot, signature, pair.value.guest.publicJwk)).ok) return null;
  return { document, guest: pair.value.guest, nonce: { signatureUntil: signature.retainUntil,
    nonceUntil: signature.retainUntil - config.clockSkewSeconds + maxSkew,
    nonceHash: base64urlEncode(await computeDigest('sha-256', new TextEncoder().encode(signature.nonce))) } };
}

export interface RegisteredObservation {
  readonly guest: CurrentHypervGuest;
  readonly request: HypervDaRequestBinding;
  readonly attestation: HypervRequestAttestation;
  /** Configured HTTP signature acceptance deadline, including allowed skew. */
  readonly signatureUntil: number;
}

/** The challenge authority identifies the target registrations. Their IDs must also
 * be signed by the guest so re-enrollment with the same keys cannot retarget proof.
 * This read neither consumes the challenge nor reserves authority until issuance. */
export async function verifyHypervRequest(db: StoreDatabase, request: Request, hostEvidence: HypervHostEvidence,
  trust: Evidence<HypervRequestTrust>, configuration: unknown, now: number, use: HypervCredentialUse): Promise<Evidence<RegisteredObservation>> {
  const unavailable = (): Evidence<RegisteredObservation> => ({ status: 'unavailable', reason: 'Guest request not authenticated' });
  try {
    const config = signatureConfig(configuration);
    if (!config || trust.status !== 'verified') return unavailable();
    const t = structuredClone(trust.value);
    if (hostEvidence.signature.length !== 64 || hostEvidence.payload.length > 2048) return unavailable();
    const receipt = { signature: new Uint8Array(hostEvidence.signature), payload: new Uint8Array(hostEvidence.payload) };
    if (![t.humanId, t.host, t.guest, t.challenge].every(daString)) return unavailable();
    const received = await guestSnapshot(request, config.publicOrigin + use.path);
    if (!received) return unavailable();
    const { snapshot, body } = received;
    const profile = verifyProfile(snapshot, config, now);
    if (!profile.ok) return unavailable();
    const pair = await HypervRegistry.resolvePair(db, t.humanId, t.host, t.guest);
    if (pair.status !== 'verified') return unavailable();
    const { guest, host } = pair.value;
    if (guest.presenterKeyRef !== profile.selected.keyId || !(await verifyWithKey(snapshot, profile.selected, guest.publicJwk)).ok) return unavailable();
    const decoded = guestDocument(body, use.purpose, ['host', 'guest', 'challenge', 'operation']);
    if (!decoded || decoded.challenge !== t.challenge
      || decoded.host !== host.host || decoded.guest !== guest.id) return unavailable();
    const parsed = operation(decoded.operation);
    if (!parsed || parsed.context.delegatee !== guest.workload || parsed.context.delegator.id !== guest.humanId) return unavailable();
    const binding = { operation: parsed, workload: guest.workload, challenge: t.challenge,
      presenterKeyRef: profile.selected.keyId, requestDigest: base64urlEncode(await computeDigest('sha-256', body)) };
    const observation = await verifyHypervHostRequestEvidence(receipt, { status: 'verified', value: host },
      { status: 'verified', value: binding }, use.evidence);
    if (observation.status !== 'verified' || observation.value.vm !== guest.vm) return unavailable();
    return { status: 'verified', value: { guest, request: binding, attestation: observation.value, signatureUntil: profile.selected.retainUntil } };
  } catch { return unavailable(); }
}
