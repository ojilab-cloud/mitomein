import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { computeDigest, verifyDigest } from '@mitomein/digest-fields';
import { selectSignature, signatureBase, verifyMlDsa65Request, type SignatureRequest } from '@mitomein/http-message-signatures';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { parseDictionary, serializeDictionary, serializeInnerList, type InnerList } from '@mitomein/structured-fields';
import type { Permission, Principal } from '../domain/delegation-assertion.js';

/** What one proof of possession covers as a whole, besides the method and target URI. */
export interface PresentationRequest {
  /** Who is to receive the Credential. Signed, but only the presenter's claim. */
  readonly recipient: Principal;
  readonly permissions: readonly Permission[];
  /** Compact JWS, in no particular relation to the order of `permissions`. */
  readonly assertions: readonly string[];
  /** The base64url `pub` of an ML-DSA-65 JWK. */
  readonly presenterKey: string;
}

/** `new Request(message.url, message)` sends it. */
export interface PresentationMessage extends SignatureRequest { readonly body: Uint8Array<ArrayBuffer> }

/** The presenter holds the key and signed exactly this request. Not an acceptance: times,
 * replay, the assertions and their presenter key, and the recipient are still unchecked. */
export interface AuthenticatedPresentation {
  /** Signed times in Unix seconds. */
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly nonce: string;
  readonly presenterKeyThumbprint: string;
  readonly request: PresentationRequest;
}

// Signed, so no other profile's signature is accepted here or the reverse. Change it with
// any change to the body or the signature parameters.
const TAG = 'mitomein-delegation-presentation-v1';
const COMPONENTS = ['@method', '@target-uri', 'content-digest'];
const PARAMETERS = ['created', 'expires', 'nonce', 'keyid', 'alg', 'tag'];
const NONCE_BYTES = 16;

const items: InnerList['items'] = COMPONENTS.map(value => ({ kind: 'item', value: { type: 'string', value }, params: [] }));
const text = (v: unknown): boolean => typeof v === 'string' && v.length > 0 && v.isWellFormed();
const unique = (values: readonly string[]): boolean => values.length > 0 && new Set(values).size === values.length;

/** The only accepted spelling of a request. */
function encode({ recipient: to, permissions, assertions, presenterKey }: PresentationRequest): string {
  const targets = permissions.map(({ rprv, resource, operation }) => ({ rprv, resource, operation }));
  if (![to.issuer, to.subject, presenterKey, ...assertions, ...targets.flatMap(p => Object.values(p))].every(text)
    || !unique(assertions) || !unique(targets.map(p => JSON.stringify(p)))) throw new Error('Invalid presentation request');
  return JSON.stringify({ recipient: { issuer: to.issuer, subject: to.subject }, permissions: targets, assertions: [...assertions], presenterKey });
}

/** Duplicate, unknown or reordered members, and any other spelling, differ from the re-encoding. */
function decode(body: Uint8Array): PresentationRequest {
  const received = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
  const request = JSON.parse(received) as PresentationRequest;
  if (encode(request) !== received) throw new Error('Ambiguous presentation request');
  return request;
}

/** A field with this one member in canonical form, which also excludes repeated names. */
function field(headers: Headers, name: string, label: string) {
  const received = headers.get(name) ?? '';
  const members = parseDictionary(received);
  if (members.length !== 1 || members[0]![0] !== label || serializeDictionary(members) !== received) throw new Error(`Invalid ${name}`);
  return members;
}

const publicJwk = (pub: string) => ({ kty: 'AKP', alg: 'ML-DSA-65', pub });

/** Every call makes a new request with its own nonce. To resend one, send the same message. */
export async function signPresentation(url: string, content: Omit<PresentationRequest, 'presenterKey'>, keys: CryptoKeyPair,
  times: { readonly createdAt: number; readonly expiresAt: number }): Promise<PresentationMessage> {
  const { pub: presenterKey } = await crypto.subtle.exportKey('jwk', keys.publicKey) as JsonWebKey & { pub: string };
  const body = new Uint8Array(new TextEncoder().encode(encode({ ...content, presenterKey })));
  const input: InnerList = { kind: 'inner-list', items, params: [
    ['created', { type: 'integer', value: times.createdAt }],
    ['expires', { type: 'integer', value: times.expiresAt }],
    ['nonce', { type: 'string', value: base64urlEncode(crypto.getRandomValues(new Uint8Array(NONCE_BYTES))) }],
    ['keyid', { type: 'string', value: await jwkThumbprint(publicJwk(presenterKey)) }],
    ['alg', { type: 'string', value: 'ml-dsa-65' }],
    ['tag', { type: 'string', value: TAG }],
  ] };
  const bytes = (label: string, value: Uint8Array) => serializeDictionary([[label, { kind: 'item', value: { type: 'bytes', value }, params: [] }]]);
  const headers = new Headers({ 'content-digest': bytes('sha-256', await computeDigest('sha-256', body)), 'signature-input': serializeDictionary([['sig1', input]]) });
  const message = { method: 'POST', url: new URL(url).href, headers, body };
  const base = signatureBase(message, COMPONENTS, input)!;
  headers.set('signature', bytes('sig1', new Uint8Array(await crypto.subtle.sign('ML-DSA-65', keys.privateKey, new TextEncoder().encode(base)))));
  return message;
}

/** Null for any request that is not exactly this profile, addressed to `url`, and signed by
 * the key it carries. `url` is this verifier's own setting. The caller bounds the body size.
 * Throws only when the runtime cannot verify. */
export async function verifyPresentation(url: string, message: PresentationMessage): Promise<AuthenticatedPresentation | null> {
  const parsed = await parse(url, message).catch(() => null);
  if (!parsed) return null;
  const { signature, ...presentation } = parsed;
  const key = await crypto.subtle.importKey('jwk', publicJwk(presentation.request.presenterKey), 'ML-DSA-65', false, ['verify']);
  return await verifyMlDsa65Request(key, message, signature) ? presentation : null;
}

async function parse(url: string, { method, url: target, headers, body }: PresentationMessage) {
  if (method !== 'POST' || target !== url) return null;
  const digest = field(headers, 'content-digest', 'sha-256')[0]![1];
  if (digest.kind !== 'item' || digest.value.type !== 'bytes' || digest.params.length > 0
    || !await verifyDigest('sha-256', digest.value.value, body)) return null;

  const signatures = field(headers, 'signature', 'sig1');
  const signature = selectSignature(field(headers, 'signature-input', 'sig1'), signatures, 'sig1');
  if (!signature || signatures[0]![1].params.length > 0
    || serializeInnerList({ ...signature.input, params: [] }) !== serializeInnerList({ kind: 'inner-list', items, params: [] })
    || signature.input.params.map(([name]) => name).join() !== PARAMETERS.join()) return null;
  const [created, expires, nonce, keyid, alg, tag] = signature.input.params.map(([, value]) => value);
  if (created?.type !== 'integer' || expires?.type !== 'integer'
    || nonce?.type !== 'string' || base64urlDecode(nonce.value).length !== NONCE_BYTES
    || alg?.type !== 'string' || alg.value !== 'ml-dsa-65' || tag?.type !== 'string' || tag.value !== TAG) return null;

  const request = decode(body);
  const presenterKeyThumbprint = await jwkThumbprint(publicJwk(request.presenterKey));
  if (keyid?.type !== 'string' || keyid.value !== presenterKeyThumbprint) return null;
  return { signature, createdAt: created.value, expiresAt: expires.value, nonce: nonce.value, presenterKeyThumbprint, request };
}
