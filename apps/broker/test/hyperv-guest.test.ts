import { createHash } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { canonicalJson } from '../src/domain/request-content.js';
import { ProviderToken } from '../src/github/installation-token.js';
import { hypervChallengeTrial, verifyHypervChallengeRequest } from '../src/http/hyperv-challenge.js';
import type { HypervDirectResult } from '../src/http/hyperv-direct.js';
import type { HypervGuestAuthority } from '../src/http/hyperv-guest-authority.js';
import { createHypervGuestHandlers, hostEvidenceHeader, hypervGuestUses } from '../src/http/hyperv-guest.js';
import { hypervRequestTrial } from '../src/http/hyperv-request.js';
import { applyD1Migrations } from './support/migrations.js';
import { createSigner, type SigningOptions } from './support/signer.js';
import { startWorkerd } from './support/workerd.js';

const now = 1_800_000_000, origin = 'https://broker.example';
const signature = { publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 };
const opaque = (letter: string) => letter.repeat(42) + 'A';
const challenge = opaque('c'), issuanceId = opaque('i'), secret = 'ghs_synthetic-secret';
const ids = { humanId: 'owner', host: 'host', guest: 'guest' };
const token = { issuanceId, token: secret, expiresAt: now + 3600, revocation: { target: 'github-installation-access-token' } };

let guest: Awaited<ReturnType<typeof createSigner>>, other: typeof guest, host: CryptoKeyPair;
let runtime: Awaited<ReturnType<typeof startWorkerd>>, db: D1Database;
// Stands in for the ledger only to observe what the HTTP layer lets through.
const authority = { challenge: vi.fn<HypervGuestAuthority['challenge']>(), issue: vi.fn<() => Promise<HypervDirectResult>>(),
  claimRevocation: vi.fn<HypervGuestAuthority['claimRevocation']>() };
const waitUntil = vi.fn<(work: Promise<unknown>) => void>();
const handlers = (configuration: unknown = signature) => createHypervGuestHandlers({ database: db, signature: configuration, now: () => now, waitUntil, authority: {
  challenge: authority.challenge, claimRevocation: authority.claimRevocation,
  challenged: async value => value === challenge ? { ...ids, issue: authority.issue } : null } });

const register = (local: Awaited<ReturnType<typeof runtime.getD1Database>>, id: string, key: typeof guest) =>
  local.prepare("INSERT INTO hyperv_guests VALUES (?, 'host', 'vm-1', '1000', ?, ?, ?, 1, NULL)")
    .bind(id, 'workload-' + id, JSON.stringify(key.publicJwk), key.keyId);

beforeAll(async () => {
  [guest, other] = [await createSigner(), await createSigner()];
  host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  runtime = await startWorkerd(new URL('./hyperv-request-worker.ts', import.meta.url), { env: {
    DB: { type: 'd1', id: 'isolated-hyperv-guest' }, CHALLENGE: { type: 'text', value: 'unused' } } });
  const local = await runtime.getD1Database('DB');
  await applyD1Migrations(local);
  await local.batch([
    local.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
    local.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, 1, NULL)")
      .bind(base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey)))),
    register(local, 'guest', guest),
    register(local, 'removed', other),
    local.prepare("UPDATE hyperv_guests SET revoked_at = 2 WHERE id = 'removed'"),
    register(local, 'neighbor', other),
  ]);
  db = local as unknown as D1Database;
}, 60_000);
afterAll(() => runtime?.dispose());
beforeEach(() => {
  vi.resetAllMocks();
  authority.challenge.mockResolvedValue({ challenge, expiresAt: now + 60 });
  authority.issue.mockResolvedValue({ status: 'delivered', issuanceId, token: new ProviderToken(secret), expiresAt: now + 3600 });
  authority.claimRevocation.mockResolvedValue('recorded');
});

const sign = (path: string, document: object, options: SigningOptions = {}, signer = guest) =>
  signer.sign(now, { method: 'POST', url: origin + path, body: canonicalJson(document), ...options });
const operation = { context: { request: 'request-1', delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload-guest',
  recipient: 'workload-guest', useMode: 'direct' }, permissions: [{ resource: 'repository:31', operation: 'contents:read' }],
  ttl: 60, redelegates: false, parentId: null, approvalId: null };
const credentialDocument = { purpose: hypervGuestUses.credential.purpose, host: 'host', guest: 'guest', challenge, operation };
const evidence = async (body: string) => {
  const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v2', 'host',
    createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', opaque('g'), 'workload-guest', guest.keyId, now, now + 30]));
  return base64urlEncode(payload) + '.' + base64urlEncode(new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload)));
};
const withHeader = (request: Request, name: string, value: string, append = false) => {
  const headers = new Headers(request.headers);
  headers[append ? 'append' : 'set'](name, value);
  return new Request(request.clone() as Request, { headers });
};
const credential = async (document: object = credentialDocument, options: SigningOptions = {}, path = hypervGuestUses.credential.path) =>
  withHeader(await sign(path, document, options), hostEvidenceHeader, await evidence(canonicalJson(document)));
/** The same signed message, delivered to another URL. */
const deliverTo = (request: Request, path: string) => new Request(origin + path, request.clone() as Request);
const range = (status: number) => Math.floor(status / 100);
/** The exact form the guest CLI accepts as proof that nothing was issued. */
const refusal = async (response: Response) => [range(response.status), response.headers.get('Content-Type'),
  response.headers.get('Cache-Control'), await response.text()];
const uncertain = async (response: Response) => {
  expect(response.headers.get('Content-Type')).toBe('application/problem+json');
  expect(await response.text()).not.toContain('not-requested');
  return response.status;
};
const notRequested = [4, 'application/json', 'no-store', '{"issuance":"not-requested"}'];

it('keeps product and trial signatures apart in both directions', async () => {
  const { challenge: use, credential: issue } = hypervGuestUses, target = { permitId: 'permit', ...ids };
  const valid = await handlers().challenge(await sign(use.path, { purpose: use.purpose, ...target }));
  expect([valid.status, valid.headers.get('Cache-Control'), await valid.json()]).toEqual([201, 'no-store', { challenge, expiresAt: now + 60 }]);
  expect(authority.challenge).toHaveBeenCalledOnce();
  expect(authority.challenge.mock.calls[0]).toMatchObject([target, now]);

  const trial = { purpose: hypervChallengeTrial.purpose, ...target }, product = { purpose: use.purpose, ...target };
  for (const request of [
    deliverTo(await sign(hypervChallengeTrial.path, trial), use.path), // the signed path differs
    deliverTo(await sign(hypervChallengeTrial.path, product), use.path),
    await sign(use.path, trial), // only the signed purpose differs
    await sign(use.path, product, {}, other),
  ]) expect((await handlers().challenge(request)).status).toBe(401);
  expect(authority.challenge).toHaveBeenCalledOnce();
  for (const request of [await sign(hypervChallengeTrial.path, product), deliverTo(await sign(use.path, trial), hypervChallengeTrial.path)]) {
    expect((await verifyHypervChallengeRequest(db, request, signature, now, hypervChallengeTrial)).status).toBe('unavailable');
  }

  const issueTrial = { ...credentialDocument, purpose: hypervRequestTrial.purpose };
  expect(await refusal(await handlers().credential(await credential(issueTrial)))).toEqual(notRequested);
  const moved = deliverTo(await credential(credentialDocument, {}, hypervRequestTrial.path), issue.path);
  expect(await uncertain(await handlers().credential(moved))).toBe(401);
  expect(authority.issue).not.toHaveBeenCalled();
});

it('passes only a guest request with its own host evidence to issuance', async () => {
  const response = await handlers().credential(await credential());
  expect([response.status, response.headers.get('Cache-Control'), await response.json()]).toEqual([201, 'no-store', token]);
  expect(authority.issue).toHaveBeenCalledOnce();

  const valid = await credential(), own = valid.headers.get(hostEvidenceHeader)!;
  const [payload, proof] = own.split('.') as [string, string];
  const refused: [string, Request][] = [
    ['repeated evidence', withHeader(valid, hostEvidenceHeader, own, true)],
    ['no evidence', withHeader(valid, hostEvidenceHeader, '')],
    ['oversized payload', withHeader(valid, hostEvidenceHeader, `${base64urlEncode(new Uint8Array(2049))}.${proof}`)],
    ['short signature', withHeader(valid, hostEvidenceHeader, `${payload}.${proof.slice(0, 84)}`)],
    ['padded signature', withHeader(valid, hostEvidenceHeader, own + '=')],
    ['repeated signature', withHeader(valid, 'Signature', valid.headers.get('Signature')!, true)],
    // Correctly signed, so only the length limit refuses it.
    ['oversized signature input', await credential(credentialDocument, { nonce: 'n'.repeat(1024) })],
    ['oversized body', await credential({ ...credentialDocument, extra: 'x'.repeat(16384) })],
    ['query', deliverTo(valid, hypervGuestUses.credential.path + '?a=1')],
  ];
  for (const [name, request] of refused) expect(await refusal(await handlers().credential(request)), name).toEqual(notRequested);
  // An earlier copy of these may have been issued, so the refusal must not deny it.
  const uncertainRequests: [string, number, Request][] = [
    ['evidence for another body', 401, withHeader(valid, hostEvidenceHeader, await evidence('{}'))],
    ['repeated signature input', 401, withHeader(valid, 'Signature-Input', valid.headers.get('Signature-Input')!, true)],
    ['expired signature', 401, await credential(credentialDocument, { created: now - 60, expires: now })],
    ['used or unknown challenge', 409, await credential({ ...credentialDocument, challenge: opaque('x') })],
  ];
  for (const [name, status, request] of uncertainRequests) expect(await uncertain(await handlers().credential(request)), name).toBe(status);
  expect(authority.issue).toHaveBeenCalledOnce();
});

it('states that no IAT was requested only when that is certain, and never leaks or logs a failure', async () => {
  const logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map(level => vi.spyOn(console, level));
  for (const [outcome, status] of [['rejected', 409], ['cancelled', 502], ['withheld', 502], ['failed', 502], ['unknown', 502], ['unavailable', 503]] as const) {
    authority.issue.mockResolvedValueOnce({ status: outcome });
    expect(await uncertain(await handlers().credential(await credential())), outcome).toBe(status);
  }
  authority.issue.mockResolvedValueOnce({ status: 'confirmation-required' });
  expect(await refusal(await handlers().credential(await credential()))).toEqual([4, 'application/json', 'no-store', '{"issuance":"confirmation-required"}']);
  waitUntil.mockClear();
  authority.issue.mockRejectedValueOnce(new Error(secret));
  const thrown = await handlers().credential(await credential());
  expect(range(thrown.status)).toBe(5);
  expect(await thrown.text()).not.toContain(secret);
  // The runtime keeps the issuance alive but never sees, and so never logs, its failure.
  expect(await Promise.all(waitUntil.mock.calls.map(([work]) => work))).toEqual([undefined]);
  authority.challenge.mockRejectedValueOnce(new Error(secret));
  expect((await handlers().challenge(await sign(hypervGuestUses.challenge.path,
    { purpose: hypervGuestUses.challenge.purpose, permitId: 'permit', ...ids }))).status).toBe(503);
  expect((await handlers(null).credential(await credential())).status).toBe(503);
  for (const log of logs) { expect(log).not.toHaveBeenCalled(); log.mockRestore(); }
});

it('attributes a revocation claim to the registered guest that signed it', async () => {
  const { path, purpose } = hypervGuestUses.revocation;
  const claim = (changes: object = {}, signer = guest, options: SigningOptions = {}) =>
    sign(path, { purpose, ...ids, issuanceId, result: 'confirmed', ...changes }, options, signer);
  const first = await handlers().revocation(await claim({}, guest, { nonce: 'first' }));
  expect([first.status, await first.json()]).toEqual([200, { issuanceId, result: 'confirmed' }]);
  await handlers().revocation(await claim({}, guest, { nonce: 'second' }));
  const [[a, at], [b]] = authority.claimRevocation.mock.calls as [Parameters<HypervGuestAuthority['claimRevocation']>, Parameters<HypervGuestAuthority['claimRevocation']>];
  expect([a, at]).toMatchObject([{ guest: 'guest', issuanceId, result: 'confirmed', signatureUntil: now + 60, nonceUntil: now + 90 }, now]);
  expect(a.nonceHash).toBe(createHash('sha256').update('first').digest('base64url'));
  expect(b.nonceHash).not.toBe(a.nonceHash);

  for (const [outcome, status] of [['conflict', 409], ['replayed', 409], ['missing', 404]] as const) {
    authority.claimRevocation.mockResolvedValueOnce(outcome);
    const response = await handlers().revocation(await claim());
    expect([response.status, response.headers.get('Content-Type')], outcome).toEqual([status, 'application/problem+json']);
  }
  authority.claimRevocation.mockClear();
  for (const request of [await claim({}, other), await claim({ guest: 'removed' }, other), await claim({ result: 'requested' }),
    await claim({ issuanceId: 'short' }), await claim({ purpose: hypervGuestUses.challenge.purpose })]) {
    expect(range((await handlers().revocation(request)).status)).toBe(4);
  }
  const wide = handlers({ ...signature, clockSkewSeconds: 31 });
  for (const response of [await wide.revocation(await claim()), await wide.credential(await credential()),
    await wide.challenge(await sign(hypervGuestUses.challenge.path, { purpose: hypervGuestUses.challenge.purpose, permitId: 'permit', ...ids }))]) {
    expect(response.status).toBe(503);
  }
  for (const port of Object.values(authority).slice(0, 2)) expect(port).not.toHaveBeenCalled();
  expect(authority.claimRevocation).not.toHaveBeenCalled();
});
