import { createHmac, generateKeyPairSync } from 'node:crypto';
import { Response as MiniflareResponse } from 'miniflare';
import { describe, expect, it, vi } from 'vitest';
import { createBroker } from '../src/app.js';
import { githubAppConfig } from '../src/config/github.js';
import { consumeGithubEvents } from '../src/github/installation-events.js';
import { githubWebhookLimit } from '../src/github/webhook.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { applyD1Migrations } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

const secret = "It's a Secret to Everybody";
const sign = (body: string) => `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
const payload = JSON.stringify({ installation: { id: 17 }, action: 'created', secretBody: 'do-not-store' });
const request = (body = payload, headers: Record<string, string> = {}) => new Request('https://test.invalid/v1/github/webhook', {
  method: 'POST', body, headers: { 'X-GitHub-Event': 'installation', 'X-GitHub-Delivery': 'synthetic-delivery',
    'X-Hub-Signature-256': sign(body), ...headers },
});
const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const installation = (login = 'current-org', suspended: string | null = null) => ({ id: 17,
  account: { id: 29, login, type: 'Organization' }, repository_selection: 'selected',
  permissions: { metadata: 'read' }, suspended_at: suspended });

// These stand-ins expose individual ack/retry decisions, not automatic batch success.
function batch(bodies: unknown[]) {
  const messages = bodies.map(body => ({ id: 'synthetic', timestamp: new Date(), body, attempts: 1,
    ack: vi.fn(), retry: vi.fn() }));
  return { queue: 'synthetic-events', messages, ackAll: vi.fn(), retryAll: vi.fn() };
}

describe('public GitHub webhook', () => {
  it('accepts GitHub documentation HMAC vector before ignoring ping, without parsing it as JSON', async () => {
    const send = vi.fn();
    const broker = createBroker({ githubWebhookSecret: secret, githubEvents: { send } });
    const response = await broker.fetch(request('Hello, World!', { 'X-GitHub-Event': 'ping',
      'X-Hub-Signature-256': 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17' }));
    expect(response.status).toBe(204);
    expect(send).not.toHaveBeenCalled();
  });

  it('queues only small metadata and handles all supported events without a session or D1', async () => {
    const send = vi.fn();
    const broker = createBroker({ githubWebhookSecret: secret, githubEvents: { send } });
    for (const event of ['installation', 'installation_repositories', 'installation_target']) {
      expect((await broker.fetch(request(payload, { 'X-GitHub-Event': event }))).status).toBe(202);
      expect(send).toHaveBeenLastCalledWith({ v: 1, installationId: 17, deliveryId: 'synthetic-delivery', event, action: 'created' });
    }
    expect(JSON.stringify(send.mock.calls)).not.toContain('do-not-store');
    expect((await broker.fetch(new Request('https://test.invalid/v1/github/webhook'))).status).toBe(405);
  });

  it('rejects missing, malformed, mismatched or modified signatures with no diagnostic body', async () => {
    const send = vi.fn();
    const broker = createBroker({ githubWebhookSecret: secret, githubEvents: { send } });
    for (const signature of ['', 'sha1=' + '0'.repeat(40), 'sha256=' + 'g'.repeat(64), 'sha256=' + '0'.repeat(64), sign(payload + ' ')]) {
      const response = await broker.fetch(request(payload, { 'X-Hub-Signature-256': signature }));
      expect(response.status).toBe(401);
      expect(await response.text()).not.toContain('signature');
    }
    expect(send).not.toHaveBeenCalled();
  });

  it('bounds both declared and streamed size, including multibyte bodies', async () => {
    const send = vi.fn();
    const broker = createBroker({ githubWebhookSecret: secret, githubEvents: { send } });
    expect((await broker.fetch(request(payload, { 'Content-Length': String(githubWebhookLimit + 1) }))).status).toBe(413);
    expect((await broker.fetch(request('あ'.repeat(Math.ceil(githubWebhookLimit / 3))))).status).toBe(413);
    expect((await broker.fetch(request('x'.repeat(githubWebhookLimit + 1), { 'Content-Length': '1' }))).status).toBe(413);
    expect((await broker.fetch(request('x'.repeat(githubWebhookLimit)))).status).toBe(400);
    expect(send).not.toHaveBeenCalled();
  });

  it('ignores signed unsupported events and rejects malformed JSON or installation IDs', async () => {
    const send = vi.fn();
    const broker = createBroker({ githubWebhookSecret: secret, githubEvents: { send } });
    for (const event of ['ping', 'github_app_authorization', 'repository', ''])
      expect((await broker.fetch(request('not-json', { 'X-GitHub-Event': event }))).status).toBe(204);
    for (const body of ['not-json', 'null', '{}', ...[0, -1, 1.1, '17', Number.MAX_SAFE_INTEGER + 1].map(id => JSON.stringify({ installation: { id } }))])
      expect((await broker.fetch(request(body))).status).toBe(400);
    expect(send).not.toHaveBeenCalled();
  });

  it('returns unavailable for missing configuration and failed sends', async () => {
    for (const deps of [{}, { githubWebhookSecret: secret }, { githubEvents: { send: vi.fn() } },
      { githubWebhookSecret: '', githubEvents: { send: vi.fn() } },
      { githubWebhookSecret: secret, githubEvents: { send: () => { throw new Error('secret-error'); } } }]) {
      expect((await createBroker(deps).fetch(request())).status).toBe(503);
    }
  });
});

describe('GitHub installation queue reconciliation', () => {
  it('reconciles duplicates and reverse-order events, marks 404 removed, and never writes bindings', async () => {
    const db = migratedSqlite();
    try {
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      let status = 200;
      let current = installation('renamed-org', '2026-01-01T00:00:00Z');
      let now = 200;
      const calls: string[] = [];
      const deps = { app, store, now: () => now, fetch: (async (url, init) => {
        calls.push(String(url));
        expect(init?.redirect).toBe('manual');
        expect(init?.method).toBe('GET');
        expect(new Headers(init?.headers).get('Authorization')).toMatch(/^Bearer /);
        return status === 200 ? Response.json(current) : new Response(null, { status });
      }) as typeof fetch };
      const event = { v: 1, installationId: 17 };
      const reversed = batch([{ ...event, action: 'unsuspend' }, { ...event, action: 'suspend' }, { ...event, action: 'suspend' }]);
      await consumeGithubEvents(reversed, deps);
      for (const message of reversed.messages) { expect(message.ack).toHaveBeenCalledOnce(); expect(message.retry).not.toHaveBeenCalled(); }
      expect(db.prepare('SELECT account_login, suspended_at FROM github_installations').get()).toEqual({ account_login: 'renamed-org', suspended_at: 1767225600 });
      now++; status = 404;
      const removed = batch([event, { v: 1, installationId: 99 }]);
      await consumeGithubEvents(removed, deps);
      expect(db.prepare('SELECT removed_at FROM github_installations').get()).toEqual({ removed_at: 201 });
      expect(db.prepare('SELECT count(*) AS n FROM github_installations').get()).toEqual({ n: 1 });
      now++; status = 200; current = installation();
      await consumeGithubEvents(batch([event]), deps);
      expect(db.prepare('SELECT removed_at, suspended_at FROM github_installations').get()).toEqual({ removed_at: null, suspended_at: null });
      expect(db.prepare('SELECT count(*) AS n FROM github_installation_bindings').get()).toEqual({ n: 0 });
      expect(calls).toEqual([17, 17, 17, 17, 99, 17].map(id => `https://api.github.com/app/installations/${id}`));
    } finally { db.close(); }
  });

  it('does not let a failed message prevent later messages from committing and being acknowledged', async () => {
    const db = migratedSqlite();
    try {
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      const messages = batch([{ v: 1, installationId: 99 }, { v: 1, installationId: 17 }]);
      await consumeGithubEvents(messages, { app, store, now: () => 200,
        fetch: async url => String(url).endsWith('/99') ? new Response(null, { status: 503 }) : Response.json(installation()) });
      expect(messages.messages[0]!.retry).toHaveBeenCalledWith({ delaySeconds: 60 });
      expect(messages.messages[0]!.ack).not.toHaveBeenCalled();
      expect(messages.messages[1]!.ack).toHaveBeenCalledOnce();
      expect(messages.messages[1]!.retry).not.toHaveBeenCalled();
      expect(db.prepare('SELECT installation_id FROM github_installations').all()).toEqual([{ installation_id: 17 }]);
    } finally { db.close(); }
  });

  it('does not let a slow older read overwrite a newer queue observation', async () => {
    const db = migratedSqlite();
    try {
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      let release!: (response: Response) => void;
      const pending = new Promise<Response>(resolve => { release = resolve; });
      const event = { v: 1, installationId: 17 };
      const older = consumeGithubEvents(batch([event]), { app, store, now: () => 200, fetch: async () => pending });
      await consumeGithubEvents(batch([event]), { app, store, now: () => 201, fetch: async () => Response.json(installation('new-name')) });
      release(Response.json(installation('old-name')));
      await older;
      expect(db.prepare('SELECT account_login, observed_at FROM github_installations').get()).toEqual({ account_login: 'new-name', observed_at: 201 });
    } finally { db.close(); }
  });

  it('retries provider, timeout, config and persistence failures individually and acks malformed messages', async () => {
    const db = migratedSqlite();
    try {
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      const event = { v: 1, installationId: 17 };
      const deps = { app, store, now: () => 200, timeoutMs: 20 };
      for (const fetch of [
        ...[429, 500, 503, 401, 302].map(status => async () => new Response(null, { status })),
        async () => Response.json({ ...installation(), id: 18 }),
        async () => Response.json({}), async () => new Response('bad-json'),
        async () => { throw new Error('secret-error'); }, async () => new Promise<Response>(() => {}),
        async () => new Response(new ReadableStream()),
      ]) {
        const messages = batch([event]);
        await consumeGithubEvents(messages, { ...deps, fetch });
        expect(messages.messages[0]!.retry).toHaveBeenCalledWith({ delaySeconds: 60 });
        expect(messages.messages[0]!.ack).not.toHaveBeenCalled();
      }
      for (const missing of [{ app: undefined }, { store: undefined }]) {
        const messages = batch([event]);
        await consumeGithubEvents(messages, { ...deps, ...missing, fetch: vi.fn() });
        expect(messages.messages[0]!.retry).toHaveBeenCalledWith({ delaySeconds: 60 });
      }
      const messages = batch([null, { v: 2, installationId: 17 }, { v: 1, installationId: -1 }, event]);
      const fetch = vi.fn(async () => Response.json(installation()));
      vi.spyOn(store, 'observe').mockRejectedValue(new Error('D1 unavailable'));
      await consumeGithubEvents(messages, { ...deps, fetch });
      expect(fetch).toHaveBeenCalledOnce();
      for (const message of messages.messages.slice(0, 3)) expect(message.ack).toHaveBeenCalledOnce();
      expect(messages.messages[3]!.retry).toHaveBeenCalledWith({ delaySeconds: 60 });
      expect(db.prepare('SELECT count(*) AS n FROM github_installations').get()).toEqual({ n: 0 });
    } finally { db.close(); }
  });
});

it('keeps CLI and issuance closed while github-org delivers webhooks through workerd Queue to D1', async () => {
  const urls: string[] = [];
  let status = 200;
  const runtime = await startWorkerd(new URL('../src/index.ts', import.meta.url), { env: {
    DB: { type: 'd1', id: 'webhook-test' },
    PUBLIC_ORIGIN: { type: 'text', value: 'https://test.invalid' },
    OIDC_ISSUER: { type: 'text', value: 'https://issuer.invalid' },
    OIDC_CLIENT_ID: { type: 'text', value: 'synthetic-client' },
    OIDC_HOSTED_DOMAIN: { type: 'text', value: 'example.invalid' },
    OIDC_ALGORITHMS: { type: 'text', value: 'RS256' },
    CONSOLE_SESSION_LIFETIME_SECONDS: { type: 'text', value: '600' },
    CONSOLE_LOGIN_LIFETIME_SECONDS: { type: 'text', value: '300' },
    OIDC_CLIENT_SECRET_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'SYNTHETIC_OIDC' },
    GITHUB_APP_CLIENT_SECRET_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'SYNTHETIC_CLIENT_SECRET' },
    GITHUB_APP_SLUG: { type: 'text', value: 'synthetic-app' },
    GITHUB_APP_CLIENT_ID: { type: 'text', value: 'synthetic-app' },
    GITHUB_APP_PRIVATE_KEY_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'SYNTHETIC_KEY' },
    GITHUB_WEBHOOK_SECRET_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'SYNTHETIC_WEBHOOK' },
    GITHUB_EVENTS: { type: 'queue', name: 'synthetic-events' },
  }, triggers: [{ type: 'queue', name: 'synthetic-events', maxBatchSize: 10, maxRetries: 5, maxBatchTimeout: 0 }],
  outboundService: { type: 'fetcher', handler(request) {
    urls.push(request.url);
    return status === 200 ? MiniflareResponse.json(installation()) : new MiniflareResponse(null, { status });
  } } });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await (await runtime.getSecretsStoreSecretAPI('GITHUB_APP_PRIVATE_KEY_STORE'))().create(pem);
    await (await runtime.getSecretsStoreSecretAPI('GITHUB_WEBHOOK_SECRET_STORE'))().create(secret);
    await (await runtime.getSecretsStoreSecretAPI('OIDC_CLIENT_SECRET_STORE'))().create('synthetic-oidc-secret');
    await (await runtime.getSecretsStoreSecretAPI('GITHUB_APP_CLIENT_SECRET_STORE'))().create('synthetic-client-secret');
    const id = 'a'.repeat(43);
    for (const [method, path] of [
      ['POST', '/v1/cli-logins'], ['POST', `/v1/cli-logins/${id}/session`],
      ['GET', `/v1/console/cli-logins/${id}`], ['POST', `/v1/console/cli-logins/${id}/decision`],
      ['POST', '/v1/requests'], ['POST', `/v1/grants/${id}/credentials`],
    ] as const) {
      expect((await runtime.dispatchFetch(`https://test.invalid${path}`, { method })).status).toBe(503);
    }
    // Org handlers reach session authentication instead of failing their configuration gate.
    for (const path of ['/v1/console/github/bindings', '/v1/console/github/bindings/unbind']) {
      expect((await runtime.dispatchFetch(`https://test.invalid${path}`, {
        method: 'POST', headers: { Origin: 'https://test.invalid', 'Content-Type': 'application/json' },
      })).status).toBe(401);
    }
    const req = request();
    expect((await runtime.dispatchFetch(req.url, { method: 'POST', headers: Object.fromEntries(req.headers), body: payload })).status).toBe(202);
    await vi.waitFor(async () => {
      expect(await db.prepare('SELECT account_login, removed_at FROM github_installations').first()).toEqual({ account_login: 'current-org', removed_at: null });
    }, { timeout: 5000 });
    expect(urls).toEqual(['https://api.github.com/app/installations/17']);
    expect(await db.prepare('SELECT count(*) AS n FROM github_installation_bindings').first()).toEqual({ n: 0 });
    const service = await runtime.getWorker();
    const delivery = { id: 'synthetic-retry', timestamp: new Date(), attempts: 1, body: { v: 1, installationId: 17 } };
    status = 503;
    const failed = await service.queue('synthetic-events', [delivery]);
    expect(failed.outcome).toBe('ok');
    expect(failed.explicitAcks).toEqual([]);
    expect(failed.retryMessages).toEqual([{ msgId: 'synthetic-retry', delaySeconds: 60 }]);
    status = 404;
    const removed = await service.queue('synthetic-events', [{ ...delivery, attempts: 2 }]);
    expect(removed.explicitAcks).toEqual(['synthetic-retry']);
    expect(removed.retryMessages).toEqual([]);
    expect((await db.prepare('SELECT removed_at FROM github_installations').first())?.removed_at).toBeTypeOf('number');
  } finally { await runtime.dispose(); }
}, 30_000);
