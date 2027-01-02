import type { DatabaseSync } from 'node:sqlite';
import { seedDelegation } from './support/delegation.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { githubAppConfig } from '../src/config/github.js';
import { createCredentialHandlers } from '../src/http/credentials.js';
import { createRequestHandlers, type VerifiedCaller } from '../src/http/requests.js';
import { BrokerStore } from '../src/store/index.js';
import { PresentationReplayStore } from '../src/store/presentation-replay.js';
import { integrationCondition, VerifiedIssuanceStore } from '../src/store/verified-issuance.js';
import { fakeGithub } from './support/fake-github.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const caller: VerifiedCaller = { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1100, nonce: 'nonce' };
const other = { ...caller, workloadSessionId: 'ws2', humanSessionId: 'cli2' };
const now = 100;
const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' as const, contents: 'write' as const } };
const post = (value: unknown = { acquisitionId: 'acquire' }) => new Request('https://broker.test', { method: 'POST', body: JSON.stringify(value) });
type Mode = 'normal' | 'name' | 'owner' | 'missing-owner' | 'missing-name' | 'extra-permission' | 'repositories' | 'past' | 'long' | '4xx' | '5xx' | 'broken' | 'timeout' | 'exception';
async function fixture(options: { mode?: Mode; missing?: boolean; invalid?: boolean; approval?: boolean; revoke?: boolean; storageOutage?: boolean;
  resolve?: 'unavailable' | 'changed' | 'throws'; revocation?: number; beforeIssue?: () => Promise<void> } = {}) {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000),
      ('cli2', 'human', 'cli', 1000), ('console', 'human', 'console', 1000);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL),
      ('ws2', 'cli2', 'key2', 'thumb2', 'ml-dsa-65', 1000, NULL);
    INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 90);`);
  db.exec(`INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
    VALUES ('human', 7, 7, 'old-user', 80);`);
  const capability = { resource: 'github:repository:3', operation: 'github:contents:write' };
  const metadata = { resource: 'github:repository:3', operation: 'github:metadata:read' };
  seedDelegation(db, { permissions: [metadata, capability], rule: options.approval ? 'ApprovalRequest' : 'Permit' });
  let clock = now;
  const adapter = sqliteAdapter(db, { beforeAll(sql) {
    if (options.storageOutage && sql.startsWith('UPDATE issuances SET state')) throw new Error('synthetic storage outage');
  } });
  const store = new BrokerStore(adapter);
  const requests = createRequestHandlers({ database: adapter, now: () => clock,
    limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 },
    resolveGithubScope: async input => ({ status: 'verified', value: input }) });
  const result = await (await requests.create(post({ idempotencyKey: 'key', intent: 'test', environment: 'test', github, grantDurationSeconds: 40 }), caller)).json() as { requestId: string; contentHash: string };
  if (options.approval) expect(await store.approve(result.requestId, result.contentHash, 'console', now)).toBe(true);
  expect(await store.issuanceStatus(result.requestId, caller.workloadSessionId)).not.toBeNull();
  const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: github.permissions } }, now, 'synthetic-client');
  const fetch: typeof globalThis.fetch = async (input, init) => {
    if (init?.method !== 'DELETE') await options.beforeIssue?.();
    const response = await fake.fetch(input, init);
    if (init?.method === 'DELETE') return options.revocation ? new Response(null, { status: options.revocation }) : response;
    if (options.revoke) await store.revoke('policy', 'policy', now,
      { humanId: 'human', authorityReference: 'admin', humanSessionId: 'console' });
    const mode = options.mode ?? 'normal';
    if (mode === 'exception' || mode === 'timeout') throw new Error(`${mode}: ${fake.token}`);
    if (mode === '4xx') return new Response(fake.token, { status: 422 });
    if (mode === '5xx') return new Response(fake.token, { status: 503 });
    if (mode === 'broken') return new Response('{', { status: 201 });
    const body = await response.json() as Record<string, unknown>;
    if (mode === 'name') body.repositories = [{ id: 3, name: 'other', owner: { id: 2 } }];
    if (mode === 'owner') body.repositories = [{ id: 3, name: 'repo-3', owner: { id: 4 } }];
    if (mode === 'missing-name') body.repositories = [{ id: 3, owner: { id: 2 } }];
    if (mode === 'missing-owner') body.repositories = [{ id: 3, name: 'repo-3' }];
    if (mode === 'extra-permission') body.permissions = { ...github.permissions, checks: 'read' };
    if (mode === 'repositories') body.repositories = [{ id: 4 }];
    if (mode === 'past' || mode === 'long') body.expires_at = new Date((now + (mode === 'past' ? 0 : 3661)) * 1000).toISOString().replace('.000Z', 'Z');
    return Response.json(body, { status: 201 });
  };
  const app = options.missing ? undefined : githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: options.invalid ? '-----BEGIN RSA PRIVATE KEY-----\ninvalid' : fake.pem });
  const bindingStore = new GitHubInstallationStore(adapter);
  const resolutionCalls: string[] = [];
  const resolver = createGithubScopeResolver({ app: app ?? Promise.resolve(undefined), store: bindingStore,
    identityStore: new GithubIdentityStore(adapter), now: () => clock,
    fetch: async (url, init) => {
      const ownerResponse = githubOwnerResponse(String(url), init, { installationId: 1, organizationId: 2, repositoryIds: [3], userId: 7 });
      if (ownerResponse) return ownerResponse;
      resolutionCalls.push(String(url));
      expect(String(url)).toBe('https://api.github.com/app/installations/1');
      expect(init?.method).toBe('GET'); expect(init?.redirect).toBe('manual');
      return Response.json({ id: 1, account: { type: 'Organization', id: 2 }, suspended_at: null, permissions: github.permissions });
    } });
  const handlers = createCredentialHandlers({ database: adapter, now: () => clock, fetch,
    ...(app ? { githubApp: app } : {}), resolveGithubScope: async (input, humanId) => {
      if (options.resolve === 'throws') throw new Error(fake.token);
      if (options.resolve === 'unavailable') return { status: 'unavailable', reason: 'test' };
      if (options.resolve === 'changed') return { status: 'verified', value: { ...input, repositoryIds: [4] } };
      return resolver(input, humanId);
    } });
  const acquire = (acquisitionId = 'acquire', who = caller) => handlers.acquire(post({ acquisitionId }), result.requestId, who);
  const status = () => store.issuanceStatus(result.requestId, caller.workloadSessionId);
  return { db, store, bindingStore, resolutionCalls, handlers, fake, id: result.requestId, acquire, status, setClock: (value: number) => { clock = value; } };
}

describe('offline credential issuance, delivery and revocation', () => {
  it('claims exactly once for eight concurrent acquisitions; only one response contains the token', async () => {
    const f = await fixture();
    const responses = await Promise.all(Array.from({ length: 8 }, () => f.acquire()));
    expect(responses.filter(r => r.status === 201)).toHaveLength(1);
    expect(responses.filter(r => r.status === 409)).toHaveLength(7);
    const bodies = await Promise.all(responses.map(r => r.text()));
    expect(bodies.filter(b => b.includes(f.fake.token))).toHaveLength(1);
    for (const r of responses) expect(r.headers.get('cache-control')).toBe('no-store');
    expect(f.fake.calls).toHaveLength(1);
    expect((await f.status())?.claimCount).toBe(1);
    expect((await f.status())?.issuances[0]).toMatchObject({ state: 'delivered', expiresAt: 3700 });
    const retry = await f.acquire();
    expect(retry.status).toBe(409);
    expect(await retry.text()).not.toContain(f.fake.token);
    expect((await f.handlers.get(f.id, caller)).status).toBe(200);
    expect(await (await f.handlers.get(f.id, caller)).text()).not.toContain(f.fake.token);
    expect(JSON.stringify(f.db.prepare('SELECT * FROM audit_events').all())).not.toContain(f.fake.token);
    expect(JSON.stringify(f.db.prepare('SELECT * FROM issuances').all())).not.toContain(f.fake.token);
  });
  it('permits a new acquisition after delivery without extending Grant; lost responses are not resent', async () => {
    const f = await fixture();
    expect((await f.acquire()).status).toBe(201);
    expect((await f.acquire()).status).toBe(409);
    expect((await f.acquire('second')).status).toBe(201);
    expect((await f.status())?.validUntil).toBe(140);
    expect(f.fake.calls).toHaveLength(2);
  });
  it('limits an individually approved Grant to one issuance even with another acquisition ID', async () => {
    const f = await fixture({ approval: true });
    expect((await f.acquire()).status).toBe(201);
    expect((await f.acquire('second')).status).toBe(409);
    expect((await f.status())?.claimCount).toBe(1);
    expect(f.fake.calls).toHaveLength(1);
  });
  it.each([{ missing: true }, { invalid: true }, { resolve: 'unavailable' as const }, { resolve: 'changed' as const }, { resolve: 'throws' as const }])
    ('does not consume a claim when configuration or re-resolution fails: %j', async options => {
      const f = await fixture(options);
      const response = await f.acquire();
      expect(response.status).toBe(options.missing || options.invalid ? 503 : 409);
      expect(await response.text()).not.toContain(f.fake.token);
      expect((await f.status())?.claimCount).toBe(0);
      expect(f.fake.calls).toHaveLength(0);
    });
  it.each([NaN, -1, 10, 1.5, Number.MAX_SAFE_INTEGER])('does not claim with untrusted time %s', async clock => {
    const f = await fixture(); f.setClock(clock);
    expect((await f.acquire()).status).toBe(503);
    expect((await f.status())?.claimCount).toBe(0);
  });
  it.each([{}, { acquisitionId: '' }, { acquisitionId: 'a'.repeat(129) }, { acquisitionId: 'a=' }, { acquisitionId: 'a', extra: 1 }])
    ('rejects malformed acquisition bodies %j', async body => {
      const f = await fixture();
      expect((await f.handlers.acquire(post(body), f.id, caller)).status).toBe(400);
      expect((await f.status())?.claimCount).toBe(0);
    });
  it.each(['4xx', '5xx', 'broken', 'timeout', 'exception'] as const)('records %s without automatic retry or token leakage', async mode => {
    const f = await fixture({ mode });
    const response = await f.acquire();
    expect(response.status).toBe(502);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(await response.text()).not.toContain(f.fake.token);
    const status = await f.status();
    expect(status?.issuances[0]).toMatchObject({ state: mode === '4xx' ? 'failed' : 'unknown',
      possiblyValidUntil: mode === '4xx' ? null : 3700 });
    expect(status?.claimCount).toBe(1);
    expect((await f.acquire()).status).toBe(409);
    if (mode !== '4xx') {
      expect((await f.acquire('next')).status).toBe(409);
      expect(f.fake.calls).toHaveLength(1);
    } else {
      expect((await f.acquire('next')).status).toBe(502);
      expect((await f.status())?.claimCount).toBe(2);
    }
  });
  it.each(['owner', 'missing-owner', 'extra-permission', 'repositories', 'past', 'long'] as const)('withholds %s and revokes exactly once', async mode => {
    const f = await fixture({ mode });
    const response = await f.acquire();
    expect(response.status).toBe(409);
    expect(await response.text()).not.toContain(f.fake.token);
    expect(f.fake.calls.map(c => c.method)).toEqual(['POST', 'DELETE']);
    expect((await f.status())?.issuances[0]).toMatchObject({ state: 'issued',
      withheldReason: mode !== 'past' && mode !== 'long' ? 'scope-mismatch' : 'expiry-out-of-range',
      revocation: { state: 'confirmed', actor: 'broker' } });
    expect((await f.acquire()).status).toBe(409);
    expect(f.fake.calls).toHaveLength(2);
  });
  it.each(['name', 'missing-name'] as const)('compares IDs rather than repository names: %s', async mode => {
    const f = await fixture({ mode });
    expect((await f.acquire()).status).toBe(201);
    expect(f.resolutionCalls).toEqual(['https://api.github.com/app/installations/1']);
    expect(f.fake.calls.map(c => c.method)).toEqual(['POST']);
  });
  it('refuses issuance after an explicit binding is released without consuming a claim', async () => {
    const f = await fixture();
    expect(await f.bindingStore.unbind('binding', 'human', now)).toBe(true);
    expect((await f.acquire()).status).toBe(409);
    expect((await f.status())?.claimCount).toBe(0);
    expect(f.resolutionCalls).toEqual([]);
    expect(f.fake.calls).toEqual([]);
  });
  it.each([401, 503])('does not present a failed/unknown broker revocation %s as confirmed', async revocation => {
    const f = await fixture({ mode: 'extra-permission', revocation });
    const response = await f.acquire();
    expect(response.status).toBe(409);
    expect(await response.text()).not.toContain(f.fake.token);
    expect((await f.status())?.issuances[0]).toMatchObject({ possiblyValidUntil: 3700,
      revocation: { state: revocation === 401 ? 'failed' : 'unknown', actor: 'broker' } });
  });
  it('revokes instead of delivering when the authorization basis changes during issuance', async () => {
    const f = await fixture({ revoke: true });
    expect((await f.acquire()).status).toBe(409);
    expect((await f.status())?.issuances[0]).toMatchObject({ state: 'issued', withheldReason: 'basis-changed', revocation: { state: 'confirmed' } });
    expect(f.fake.calls.map(c => c.method)).toEqual(['POST', 'DELETE']);
  });
  it('attempts revocation even when storing the issued result fails', async () => {
    const f = await fixture({ storageOutage: true });
    expect((await f.acquire()).status).toBe(503);
    expect(f.fake.calls.map(c => c.method)).toEqual(['POST', 'DELETE']);
    expect((await f.acquire('next')).status).toBe(409);
  });
  it('blocks new acquisitions for a Worker interrupted after claiming', async () => {
    const f = await fixture();
    expect(await f.store.claim('interrupted', f.id, 'old', 'ws', now)).toBe(true);
    expect((await f.acquire()).status).toBe(409);
    expect(f.fake.calls).toHaveLength(0);
  });
  it('blocks a different acquisition while issuance is in flight', async () => {
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const f = await fixture({ beforeIssue: async () => {
      entered.resolve();
      await release.promise;
    } });
    const first = f.acquire();
    try {
      await entered.promise;
      expect((await f.status())?.issuances[0]?.state).toBe('claimed');
      expect((await f.acquire('another')).status).toBe(409);
      expect((await f.status())?.claimCount).toBe(1);
      expect(f.fake.calls).toHaveLength(0);
    } finally {
      release.resolve();
      await first;
    }
    expect((await first).status).toBe(201);
    expect((await f.status())?.issuances[0]?.state).toBe('delivered');
    expect(f.fake.calls).toHaveLength(1);
  });
  it.each(['confirmed', 'failed', 'unknown'] as const)('records a recipient %s separately from provider confirmation', async result => {
    const f = await fixture();
    const issued = await (await f.acquire()).json() as { issuanceId: string };
    const report = await f.handlers.report(post({ result }), issued.issuanceId, caller);
    expect(report.status).toBe(200);
    expect(await report.text()).not.toContain(f.fake.token);
    expect((await f.status())?.issuances[0]?.revocation).toMatchObject({ state: result, actor: 'recipient' });
    const retry = await f.handlers.report(post({ result: 'confirmed' }), issued.issuanceId, caller);
    expect(retry.status).toBe(result === 'confirmed' ? 409 : 200);
  });
  it('hides GET, acquisition and reports from other sessions, even for the same Human', async () => {
    const f = await fixture();
    const issued = await (await f.acquire()).json() as { issuanceId: string };
    const responses = [await f.handlers.get(f.id, other), await f.acquire('other', other),
      await f.handlers.report(post({ result: 'confirmed' }), issued.issuanceId, other)];
    for (const response of responses) {
      expect(response.status).toBe(404);
      expect(await response.text()).not.toContain(f.fake.token);
    }
    expect((await f.status())?.issuances[0]?.revocation.state).toBe('not_requested');
  });
  it('keeps a report on a verified issuance to its own recipient and key, apart from the other path', async () => {
    const f = await fixture();
    const { issuanceId } = await (await f.acquire()).json() as { issuanceId: string };
    const cliIssuer = 'https://broker.test/cli';
    const database = sqliteAdapter(f.db);
    const verified = new VerifiedIssuanceStore(database, new Map([['github', integrationCondition`1`]]));
    const verifiedIssuance = async (id: string, subject = 'ws') => {
      const presentation = { audience: 'verifier', presenterKeyThumbprint: 'thumb', nonce: id };
      await new PresentationReplayStore(database).consume({ ...presentation, expiresAt: now + 5 });
      expect(await verified.claim({ id, presentation, integration: 'binding', notAfter: now + 3600, exercise: {
        delegator: { issuer: 'humans', subject: 'human' }, delegatee: { issuer: cliIssuer, subject },
        grounds: [{ permission: { rprv: 'github', resource: 'github:repository:3', operation: 'github:contents:read' }, issuer: 'da', delegationId: id, approvalRequired: false }],
      } }, now)).toBe(true);
      expect(await verified.recordProviderResult(id, 'issued', now + 3600, now)).toBe(true);
      expect(await verified.deliver(id, 'thumb', now)).toBe(true);
    };
    const handlers = createCredentialHandlers({ database, now: () => now, cliIssuer });
    const report = (id: string, who = caller, body: unknown = { result: 'confirmed' }) => handlers.report(post(body), id, who);
    const reports = () => f.db.prepare("SELECT count(*) AS n FROM verified_issuance_events WHERE step LIKE 'revocation%'").get()!['n'];

    await verifiedIssuance('verified');
    for (const who of [other, { ...caller, keyThumbprint: 'thumb2' }, { ...other, keyThumbprint: 'thumb' }]) {
      expect((await report('verified', who)).status).toBe(404);
    }
    expect((await f.handlers.report(post({ result: 'confirmed' }), 'verified', caller)).status).toBe(404);
    expect((await report('verified', caller, { result: 'confirmed', extra: true })).status).toBe(400);
    expect(reports()).toBe(0);
    const accepted = await report('verified');
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual({ issuanceId: 'verified', expiresAt: now + 3600,
      revocation: { state: 'confirmed', actor: 'recipient', updatedAt: now } });
    expect((await report('verified')).status).toBe(409);
    expect(reports()).toBe(2);

    // The same ID in both paths: ambiguous for its owner of both, so neither record changes.
    await verifiedIssuance(issuanceId);
    expect((await report(issuanceId)).status).toBe(409);
    expect(reports()).toBe(2);
    expect((await f.status())?.issuances[0]?.revocation.state).toBe('not_requested');
  });
  it('rejects recipient reports for withheld/claimed tokens and malformed reports', async () => {
    const f = await fixture({ mode: 'extra-permission' });
    await f.acquire();
    const id = (await f.status())!.issuances[0]!.issuanceId;
    expect((await f.handlers.report(post({ result: 'confirmed' }), id, caller)).status).toBe(409);
    expect((await f.handlers.report(post({ result: 'confirmed', extra: true }), id, caller)).status).toBe(400);
    expect((await f.status())?.issuances[0]?.revocation).toMatchObject({ state: 'confirmed', actor: 'broker' });
  });
});
