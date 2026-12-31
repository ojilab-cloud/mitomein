import { base64urlDecode } from '@mitomein/base64url';
import { verifyDigest } from '@mitomein/digest-fields';
import { selectSignature, verifyMlDsa65Request, type SignatureRequest } from '@mitomein/http-message-signatures';
import { verifyJws, type JwsVerificationKey } from '@mitomein/jws';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { parseDictionary, type InnerList } from '@mitomein/structured-fields';
import { assertionType, isAssertion, object, text, time, type Assertion, type Condition, type Permission } from './claims.js';

type Presentation = SignatureRequest & { readonly body: Uint8Array };
type Delegation = Assertion['delegation'];
type ProviderFacts = Readonly<{
  holds: boolean | undefined;
  effective: readonly Permission[] | undefined;
  requiresApproval: boolean | undefined;
  approvalSatisfied: boolean | undefined;
}>;
type Replay = Readonly<{ audience: string; jkt: string; nonce: string; now: number; retainUntil: number }>;
type Config<T> = Readonly<{
  audience: string;
  url: string;
  trust: readonly Readonly<{ iss: string; pub: string }>[];
  maxAssertion: number;
  maxProof: number;
  skew: number;
  now: () => number | undefined;
  condition: (condition: Condition) => boolean | undefined;
  // The port owns atomic insert-if-absent on (audience, jkt, nonce), not on Assertion ID.
  remember: (entry: Replay) => boolean | Promise<boolean>;
  provider: (delegation: Delegation) => Promise<ProviderFacts>;
  issue: (permission: Permission) => T;
}>;

type Rejection = 'presentation' | 'assertion' | 'binding' | 'time' | 'proof' | 'condition' | 'replay' | 'provider' | 'issue';
type Result<T> = Readonly<{ accepted: true; credential: T }> | Readonly<{ accepted: false; stage: Rejection }>;

function dictionary(value: string | null) {
  if (value === null) throw new Error('Missing structured field');
  return parseDictionary(value, { onRecovery(recovery) {
    if (recovery.kind === 'duplicate-dictionary-key' || recovery.kind === 'duplicate-parameter-key') {
      throw new Error('Ambiguous structured field');
    }
  } });
}

function proofParameters(input: InnerList) {
  const required = new Set(['@method', '@target-uri', 'content-digest']);
  for (const { value, params } of input.items) {
    if (value.type !== 'string' || params.length !== 0 || !required.delete(value.value)) return;
  }
  if (required.size !== 0 || input.params.length !== 6) return;
  const params = new Map(input.params);
  const created = params.get('created');
  const expires = params.get('expires');
  const nonce = params.get('nonce');
  const keyid = params.get('keyid');
  const alg = params.get('alg');
  const tag = params.get('tag');
  if (created?.type !== 'integer' || expires?.type !== 'integer'
      || nonce?.type !== 'string' || base64urlDecode(nonce.value).length < 16
      || keyid?.type !== 'string' || alg?.type !== 'string' || alg.value !== 'ml-dsa-65'
      || tag?.type !== 'string' || tag.value !== 'da-trial-pop') return;
  return { created: created.value, expires: expires.value, nonce: nonce.value, keyid: keyid.value };
}

function live(start: number, end: number, now: number, max: number, skew: number): boolean {
  return time(start) && time(end) && start - now <= skew && now < end && end > start && end - start <= max;
}

function jwk(pub: string) {
  return { kty: 'AKP', alg: 'ML-DSA-65', pub };
}

function samePermission(a: Permission, b: Permission): boolean {
  return a.rprv === b.rprv && a.resource === b.resource && a.operation === b.operation;
}

/** Offline test oracle, with no reference to DA state, issuer code, or credentials beyond the synthetic port. */
export async function makeVerifier<T>(input: Config<T>) {
  const config = { ...input };
  if (!text(config.audience) || !time(config.maxAssertion) || config.maxAssertion === 0
      || !time(config.maxProof) || config.maxProof === 0 || !time(config.skew)) throw new Error('Invalid trial settings');
  new URL(config.url);
  const keys: JwsVerificationKey[] = [];
  const issuers = new Map<string, string>();
  for (const { iss, pub } of config.trust) {
    const publicJwk = jwk(pub);
    const kid = await jwkThumbprint(publicJwk);
    if (!text(iss) || issuers.has(kid)) throw new Error('Invalid DA trust entry');
    const publicKey = await crypto.subtle.importKey('jwk', publicJwk, 'ML-DSA-65', false, ['verify']);
    issuers.set(kid, iss);
    keys.push({ kid, alg: 'ML-DSA-65', publicKey });
  }

  return async (received: Presentation): Promise<Result<T>> => {
    let stage: Rejection = 'time';
    const reject = (): Result<T> => ({ accepted: false, stage });
    try {
      const now = config.now();
      if (!time(now)) return reject();

      stage = 'presentation';
      const request = { method: received.method, url: received.url, headers: new Headers(received.headers) };
      const body = new Uint8Array(received.body);
      if (request.method !== 'POST' || request.url !== config.url) return reject();
      const { headers } = request;
      const digests = dictionary(headers.get('content-digest'));
      const digest = digests[0]?.[1];
      if (digests.length !== 1 || digests[0]?.[0] !== 'sha-256' || digest?.kind !== 'item'
          || digest.params.length !== 0 || digest.value.type !== 'bytes'
          || !await verifyDigest('sha-256', digest.value.value, body)) return reject();
      const signatureInputs = dictionary(headers.get('signature-input'));
      const signatures = dictionary(headers.get('signature'));
      if (signatureInputs.length !== 1 || signatures.length !== 1 || signatures[0]?.[1].params.length !== 0) return reject();
      const signature = selectSignature(signatureInputs, signatures, 'sig1');
      const proof = signature && proofParameters(signature.input);
      if (!signature || !proof) return reject();
      const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
      const presentation: unknown = JSON.parse(raw);
      if (!object(presentation, 'assertion', 'presenterKey') || !text(presentation.assertion) || !text(presentation.presenterKey)) return reject();
      const { assertion, presenterKey } = presentation;
      if (raw !== JSON.stringify({ assertion, presenterKey })) return reject();

      stage = 'assertion';
      const { header, payload } = await verifyJws(assertion, { keys, algorithms: ['ML-DSA-65'], typ: assertionType });
      if (!isAssertion(payload) || payload.iss !== issuers.get(header.kid)) return reject();
      stage = 'binding';
      const publicJwk = jwk(presenterKey);
      const jkt = await jwkThumbprint(publicJwk);
      if (payload.aud !== config.audience || payload.cnf.jkt !== jkt || proof.keyid !== jkt) return reject();
      stage = 'time';
      const liveAt = (at: number) => live(payload.iat, payload.exp, at, config.maxAssertion, config.skew)
        && live(proof.created, proof.expires, at, config.maxProof, config.skew);
      const retainUntil = proof.expires + config.skew;
      if (!liveAt(now) || !time(retainUntil)) return reject();
      stage = 'proof';
      const publicKey = await crypto.subtle.importKey('jwk', publicJwk, 'ML-DSA-65', false, ['verify']);
      if (!await verifyMlDsa65Request(publicKey, request, signature)) return reject();

      stage = 'condition';
      const { delegation } = payload;
      if (!delegation.conditions.every(condition => config.condition(condition) === true)) return reject();
      stage = 'replay';
      if (!await config.remember({ audience: config.audience, jkt, nonce: proof.nonce, now, retainUntil })) return reject();
      stage = 'provider';
      const facts = await config.provider(delegation);
      if (facts.holds !== true || facts.effective?.length !== 1 || !samePermission(facts.effective[0]!, delegation.permission)
          || !(facts.requiresApproval === false || (facts.requiresApproval === true
            && delegation.approval === 'request' && facts.approvalSatisfied === true))) return reject();
      stage = 'time';
      const beforeIssue = config.now();
      if (!time(beforeIssue) || beforeIssue < now || !liveAt(beforeIssue)) return reject();
      stage = 'issue';
      return { accepted: true, credential: config.issue(delegation.permission) };
    } catch {
      return reject();
    }
  };
}
