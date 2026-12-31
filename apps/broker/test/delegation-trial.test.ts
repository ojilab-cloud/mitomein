import { createHash, randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import vectors from '../../../fixtures/da-conformance/presentations.json';
import type { Assertion } from './support/delegation-trial/claims.js';
import { signAssertion } from './support/delegation-trial/issuer.js';
import { makeVerifier } from './support/delegation-trial/verifier.js';

const { url, audience, now } = vectors;
const permission = { rprv: 'urn:trial:provider', resource: 'repo/α', operation: 'read' };
const poPComponents = ['@method', '@target-uri', 'content-digest'];
const bodyFor = (assertion: string, presenterKey: string) => JSON.stringify({ assertion, presenterKey });
let da: CryptoKeyPair;
let presenter: CryptoKeyPair;
let other: CryptoKeyPair;
let trust: typeof vectors.trust;
let pub: string;
let jkt: string;
let claims: Assertion;
let assertion: string;

const keygen = () => crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
const publicJwk = async (pair: CryptoKeyPair) => await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey & { pub: string };
beforeAll(async () => {
  [da, presenter, other] = await Promise.all([keygen(), keygen(), keygen()]);
  trust = { iss: 'urn:trial:live-da', pub: (await publicJwk(da)).pub };
  const key = await publicJwk(presenter);
  pub = key.pub;
  jkt = await jwkThumbprint(key);
  claims = {
    iss: trust.iss, aud: audience, iat: now, exp: now + 60, cnf: { jkt },
    delegation: {
      id: 'issued-in-process', delegator: { issuer: 'urn:id', subject: 'owner' }, delegatee: { issuer: 'urn:id', subject: 'runner' },
      permission, conditions: [], approval: 'policy',
    },
  };
  assertion = await signAssertion(claims, da);
});

async function signBytes(key: CryptoKey, value: string) {
  return Buffer.from(await crypto.subtle.sign('ML-DSA-65', key, new TextEncoder().encode(value)));
}

// Sign malformed-but-authentic inputs without the trusted-fixture helper's shape check.
async function rawAssertion(payload: string, options: { typ?: string; alg?: string; pair?: CryptoKeyPair } = {}) {
  const pair = options.pair ?? da;
  const kid = await jwkThumbprint(await publicJwk(pair));
  const header = { alg: options.alg ?? 'ML-DSA-65', kid, typ: options.typ ?? 'da-trial-assertion+jws' };
  const encode = (s: string) => Buffer.from(s).toString('base64url');
  const input = `${encode(JSON.stringify(header))}.${encode(payload)}`;
  return `${input}.${(await signBytes(pair.privateKey, input)).toString('base64url')}`;
}

async function presentation(options: {
  assertion?: string; body?: string; key?: CryptoKeyPair; keyid?: string; nonce?: string;
  created?: number; expires?: number; tag?: string; components?: readonly string[];
} = {}) {
  const key = options.key ?? presenter;
  const jwk = await publicJwk(key);
  const body = options.body ?? bodyFor(options.assertion ?? assertion, jwk.pub);
  const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
  const nonce = options.nonce ?? randomBytes(16).toString('base64url');
  const components = options.components ?? poPComponents;
  const params = `(${components.map(c => JSON.stringify(c)).join(' ')});created=${options.created ?? now};expires=${options.expires ?? now + 15};nonce="${nonce}";keyid="${options.keyid ?? await jwkThumbprint(jwk)}";alg="ml-dsa-65";tag="${options.tag ?? 'da-trial-pop'}"`;
  const values = new Map([['@method', 'POST'], ['@target-uri', url], ['content-digest', digest]]);
  const base = [...components.map(c => `"${c}": ${values.get(c)}`), `"@signature-params": ${params}`].join('\n');
  const signature = await signBytes(key.privateKey, base);
  return { method: 'POST', url, body: new TextEncoder().encode(body), headers: new Headers({
    'content-digest': digest, 'signature-input': `sig1=${params}`, signature: `sig1=:${signature.toString('base64')}:`,
  }) };
}

const providerFacts = {
  holds: true,
  effective: [permission],
  requiresApproval: false,
  approvalSatisfied: undefined,
} satisfies Awaited<ReturnType<Parameters<typeof makeVerifier>[0]['provider']>>;

type Config = Parameters<typeof makeVerifier<{ permission: typeof permission; expires: number }>>[0];
async function harness(options: Partial<Config> = {}) {
  const config = { audience, url, trust: [trust], now: () => now, maxAssertion: 60, maxProof: 15, skew: 2, ...options };
  const provider = vi.fn(options.provider ?? (async () => providerFacts));
  const issue = vi.fn((granted: typeof permission) => ({ permission: granted, expires: now + 120 }));
  const recorded = new Map<string, number>();
  const remember = vi.fn(options.remember ?? (({ audience, jkt, nonce, now, retainUntil }) => {
    for (const [key, expiry] of recorded) if (expiry <= now) recorded.delete(key);
    const key = JSON.stringify([audience, jkt, nonce]);
    if (recorded.has(key)) return false;
    recorded.set(key, retainUntil);
    return true;
  }));
  const verify = await makeVerifier({ ...config, provider, issue, remember, condition: options.condition ?? (() => undefined) });
  return { verify, provider, issue, remember, recorded };
}

type Harness = Awaited<ReturnType<typeof harness>>;
type Request = Awaited<ReturnType<typeof presentation>>;
async function deny(h: Harness, request: Request, stage: string, providerCalls = 0, entries = 0) {
  expect(await h.verify(request)).toEqual({ accepted: false, stage });
  expect(h.provider).toHaveBeenCalledTimes(providerCalls);
  expect(h.issue).not.toHaveBeenCalled();
  expect(h.recorded.size).toBe(entries);
  if (entries === 0 && stage !== 'replay') expect(h.remember).not.toHaveBeenCalled();
}

function withHeader(p: Request, name: string, transform: (value: string) => string): Request {
  const headers = new Headers(p.headers);
  headers.set(name, transform(headers.get(name)!));
  return { ...p, headers };
}

it('accepts the two fixed proofs over the same signed bytes without issuer code or keys', async () => {
  const limits = { now: () => vectors.now, maxAssertion: vectors.maxAssertion, maxProof: vectors.maxProof, skew: vectors.skew };
  const h = await harness({ ...limits, trust: [vectors.trust] });
  const body = new TextEncoder().encode(bodyFor(vectors.assertion, vectors.presenterKey));
  const requests = vectors.proofs.map(proof => ({
    method: vectors.method, url: vectors.url, body, headers: new Headers({ ...proof, 'content-digest': vectors.contentDigest }),
  }));
  const results = await Promise.all(requests.map(request => h.verify(request)));
  expect(results.map(r => r.accepted)).toEqual(vectors.expected.accepted);
  expect(await h.verify(requests[0]!)).toEqual({ accepted: false, stage: 'replay' });
  await deny(await harness({ ...limits, trust: [] }), requests[0]!, 'assertion');
  expect(h.issue).toHaveBeenCalledTimes(vectors.expected.credentials);
  expect(h.issue.mock.calls).toEqual([[vectors.expected.permission], [vectors.expected.permission]]);
  expect(h.recorded.size).toBe(2);
});

it('uses the same signed boundary when co-located and does not truncate Credential lifetime to Assertion expiry', async () => {
  const h = await harness();
  expect(await h.verify(await presentation())).toEqual({ accepted: true, credential: { permission, expires: now + 120 } });
  expect(h.remember).toHaveBeenCalledWith(expect.objectContaining({ audience, jkt, retainUntil: now + 17 }));
});

it('also accepts coincident Audience and RPrv strings in their separate roles', async () => {
  const p = { ...permission, rprv: audience };
  const h = await harness({ provider: async () => ({ ...providerFacts, effective: [p] }) });
  const a = await signAssertion({ ...claims, delegation: { ...claims.delegation, permission: p } }, da);
  expect((await h.verify(await presentation({ assertion: a }))).accepted).toBe(true);
});

it('rejects oversized assertions at the signing helper without truncating the permission', async () => {
  await expect(signAssertion({ ...claims, delegation: { ...claims.delegation, permission: { ...permission, resource: 'r'.repeat(8192) } } }, da))
    .rejects.toThrow('exceeds the JWS size limit');
});

it('rejects ambiguous DA trust configuration and permits empty trust to stop all assertions', async () => {
  await expect(harness({ trust: [trust, { ...trust, iss: 'urn:another' }] })).rejects.toThrow('Invalid DA trust entry');
  await deny(await harness({ trust: [] }), await presentation(), 'assertion');
});

const claimCases: readonly [string, () => string, 'assertion' | 'binding' | 'time'][] = [
  ['another issuer for a trusted key', () => JSON.stringify({ ...claims, iss: 'urn:untrusted' }), 'assertion'],
  ['duplicate member', () => JSON.stringify(claims).replace('"resource":', '"resource":"other","resource":'), 'assertion'],
  ['unknown member on a permission', () => JSON.stringify(claims).replace('"operation":', '"extra":1,"operation":'), 'assertion'],
  ['missing member', () => JSON.stringify({ ...claims, cnf: {} }), 'assertion'],
  ['Audience array', () => JSON.stringify({ ...claims, aud: [audience] }), 'assertion'],
  ['Permission array', () => JSON.stringify({ ...claims, delegation: { ...claims.delegation, permission: [permission] } }), 'assertion'],
  ['lone surrogate in a signed identifier', () => JSON.stringify({ ...claims, delegation: { ...claims.delegation, id: '\ud800' } }), 'assertion'],
  ['a different Audience', () => JSON.stringify({ ...claims, aud: permission.rprv }), 'binding'],
  ['Assertion expires at now', () => JSON.stringify({ ...claims, iat: now - 1, exp: now }), 'time'],
  ['Assertion issued too far ahead', () => JSON.stringify({ ...claims, iat: now + 3 }), 'time'],
  ['overlong Assertion validity', () => JSON.stringify({ ...claims, exp: now + 61 }), 'time'],
];
it.each(claimCases)('rejects %s with otherwise valid signatures', async (_name, payload, stage) => {
  await deny(await harness(), await presentation({ assertion: await rawAssertion(payload()) }), stage);
});

it('rejects unregistered keys, old typ, wrong alg, changed signed bytes and unsigned assertions', async () => {
  const payload = JSON.stringify(claims);
  const [header, data, signature] = assertion.split('.') as [string, string, string];
  const corruptedPayload = `${data[0] === 'A' ? 'B' : 'A'}${data.slice(1)}`;
  for (const bad of [
    await rawAssertion(payload, { pair: other }),
    await rawAssertion(payload, { typ: 'mitomein-delegation-assertion+jws' }),
    await rawAssertion(payload, { alg: 'none' }),
    `${header}.${corruptedPayload}.${signature}`,
    `${header}.${data}.`,
  ]) await deny(await harness(), await presentation({ assertion: bad }), 'assertion');
});

it('checks the presenter key, keyid and actual possession separately', async () => {
  await deny(await harness(), await presentation({ key: other }), 'binding');
  await deny(await harness(), await presentation({ keyid: 'wrong-thumbprint' }), 'binding');
  await deny(await harness(), await presentation({ key: other, keyid: jkt, body: bodyFor(assertion, pub) }), 'proof');
});

it.each([
  ['method', (p: Request) => ({ ...p, method: 'GET' })],
  ['URI', (p: Request) => ({ ...p, url: `${url}/other` })],
  ['digest', (p: Request) => withHeader(p, 'content-digest', () => `sha-256=:${Buffer.alloc(32).toString('base64')}:`)],
  ['body', (p: Request) => ({ ...p, body: new TextEncoder().encode(bodyFor(`${assertion}A`, pub)) })],
  ['second signature', (p: Request) => withHeader(p, 'signature', s => `${s}, sig2=${s.slice(5)}`)],
  ['duplicate label', (p: Request) => withHeader(p, 'signature-input', s => `${s}, ${s}`)],
  ['absent PoP', (p: Request) => { const headers = new Headers(p.headers); headers.delete('signature'); return { ...p, headers }; }],
] as const)('rejects tampering with %s before consuming the nonce', async (_name, alter) => {
  const h = await harness();
  const valid = await presentation();
  await deny(h, alter(valid), 'presentation');
  expect((await h.verify(valid)).accepted).toBe(true);
});

it('rejects a validly signed noncanonical presentation body and the wrong coverage, tag or nonce size', async () => {
  for (const bad of [
    { body: ` ${bodyFor(assertion, pub)}` },
    { body: `{"assertion":"duplicate",${bodyFor(assertion, pub).slice(1)}` },
    { components: poPComponents.slice(0, 2) },
    { tag: 'unrelated-protocol' },
    { nonce: Buffer.alloc(15).toString('base64url') },
  ]) await deny(await harness(), await presentation(bad), 'presentation');
});

it('rejects proof reuse on a different valid Assertion even with a valid digest', async () => {
  const altered = await signAssertion({ ...claims, delegation: { ...claims.delegation, id: 'another-assertion' } }, da);
  const p = await presentation();
  const changed = await presentation({ assertion: altered });
  const reused = withHeader(changed, 'signature-input', () => p.headers.get('signature-input')!);
  await deny(await harness(), withHeader(reused, 'signature', () => p.headers.get('signature')!), 'proof');
});

it('accepts at the future-skew boundary and just before expiry; does not extend either expiry', async () => {
  const future = await signAssertion({ ...claims, iat: now + 2 }, da);
  expect((await (await harness()).verify(await presentation({ assertion: future, created: now + 2 }))).accepted).toBe(true);
  const expiring = await signAssertion({ ...claims, exp: now + 1 }, da);
  expect((await (await harness()).verify(await presentation({ assertion: expiring, expires: now + 1 }))).accepted).toBe(true);
  for (const bad of [{ created: now - 1, expires: now }, { created: now + 3 }, { expires: now + 16 }]) {
    await deny(await harness(), await presentation(bad), 'time');
  }
});

it('atomically accepts at most one of two simultaneous presentations, not one per Assertion', async () => {
  const h = await harness();
  const replayed = await presentation();
  const results = await Promise.all([h.verify(replayed), h.verify(replayed)]);
  expect(results.filter(r => r.accepted)).toHaveLength(1);
  expect(results).toContainEqual({ accepted: false, stage: 'replay' });
  expect(h.provider).toHaveBeenCalledTimes(1);
  expect(h.issue).toHaveBeenCalledTimes(1);
  expect((await h.verify(await presentation())).accepted).toBe(true);
  expect(h.issue).toHaveBeenCalledTimes(2);
});

it('fails closed when replay storage is unavailable', async () => {
  await deny(await harness({ remember: async () => { throw new Error('unavailable'); } }), await presentation(), 'replay');
});

it('requires every signed condition to be understood and satisfied', async () => {
  const conditions = [{ type: 'trial-context', value: 'expected' }, { type: 'unavailable', value: true }];
  const a = await signAssertion({ ...claims, delegation: { ...claims.delegation, conditions } }, da);
  const p = await presentation({ assertion: a });
  await deny(await harness({ condition: c => c.type === 'trial-context' && c.value === 'expected' ? true : undefined }), p, 'condition');
  expect((await (await harness({ condition: c => conditions.some(x => x.type === c.type && x.value === c.value) })).verify(p)).accepted).toBe(true);
});

it.each([
  ['current permission absent', { holds: false }], ['current permission unknown', { holds: undefined }],
  ['extra implicit operation', { effective: [permission, { ...permission, operation: 'write' }] }],
  ['different resource', { effective: [{ ...permission, resource: 'repo/β' }] }],
  ['unknown effective range', { effective: undefined }],
  ['provider requires approval despite Permit', { requiresApproval: true, approvalSatisfied: true }],
  ['provider approval requirements unknown', { requiresApproval: undefined }],
] as const)('checks %s at exercise time, and retains the nonce when denied', async (_name, facts) => {
  const h = await harness({ provider: async () => ({ ...providerFacts, ...facts }) });
  const p = await presentation();
  await deny(h, p, 'provider', 1, 1);
  await deny(h, p, 'replay', 1, 1);
});

it('does not treat the Mitomein request marker as proof of Provider approval', async () => {
  const a = await signAssertion({ ...claims, delegation: { ...claims.delegation, approval: 'request' } }, da);
  const p = await presentation({ assertion: a });
  await deny(await harness({ provider: async () => ({ ...providerFacts, requiresApproval: true }) }), p, 'provider', 1, 1);
  const h = await harness({ provider: async () => ({ ...providerFacts, requiresApproval: true, approvalSatisfied: true }) });
  expect((await h.verify(p)).accepted).toBe(true);
});

it.each([['expiry', now + 1], ['backward clock', now - 1], ['unavailable clock', undefined]])('rechecks time after Provider: %s', async (_name, after) => {
  let clock: number | undefined = now;
  const h = await harness({ now: () => clock, provider: async () => { clock = after; return providerFacts; } });
  const a = await signAssertion({ ...claims, exp: now + 1 }, da);
  await deny(h, await presentation({ assertion: a }), 'time', 1, 1);
});
