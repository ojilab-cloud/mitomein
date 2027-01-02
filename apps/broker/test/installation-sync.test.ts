import { generateKeyPairSync } from 'node:crypto';
import { Response as MiniflareResponse } from 'miniflare';
import { describe, expect, it } from 'vitest';
import worker from '../src/index.js';
import { githubAppConfig } from '../src/config/github.js';
import { syncGithubInstallations } from '../src/github/installation-sync.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { applyD1Migrations } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const installation = (id: number) => ({ id, account: { id: id + 1000, login: `account-${id}`, type: 'Organization' },
  repository_selection: 'selected', permissions: { contents: 'read', metadata: 'read' }, suspended_at: null });
const firstPage = Array.from({ length: 100 }, (_, index) => installation(index + 1));

describe('complete GitHub installation listing', () => {
  it('pages with App JWT GETs, records current values and marks only absent observations removed', async () => {
    const db = migratedSqlite();
    try {
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      const urls: string[] = [];
      const fake: typeof fetch = async (url, init) => {
        urls.push(String(url));
        expect(init?.method).toBe('GET');
        expect(init?.redirect).toBe('manual');
        expect(new Headers(init?.headers).get('Authorization')).toMatch(/^Bearer [^.]+\.[^.]+\.[^.]+$/);
        return Response.json(urls.length === 1 ? firstPage : [{ ...installation(101), account: {
          id: 1101, login: 'renamed-user', type: 'User' }, repository_selection: 'all', suspended_at: '2026-01-01T00:00:00Z' }]);
      };
      await syncGithubInstallations({ app, store, fetch: fake, now: () => 200 });
      expect(urls).toEqual([1, 2].map(page => `https://api.github.com/app/installations?per_page=100&page=${page}`));
      expect(db.prepare('SELECT count(*) AS n FROM github_installations').get()).toEqual({ n: 101 });
      expect(db.prepare('SELECT account_login, account_type, repository_selection, suspended_at FROM github_installations WHERE installation_id = 101').get())
        .toEqual({ account_login: 'renamed-user', account_type: 'User', repository_selection: 'all', suspended_at: 1767225600 });
      await syncGithubInstallations({ app, store, fetch: async () => Response.json([installation(1)]), now: () => 201 });
      expect(db.prepare('SELECT removed_at FROM github_installations WHERE installation_id = 1').get()).toEqual({ removed_at: null });
      expect(db.prepare('SELECT removed_at FROM github_installations WHERE installation_id = 101').get()).toEqual({ removed_at: 201 });
      await syncGithubInstallations({ app, store, fetch: async () => Response.json([installation(101)]), now: () => 202 });
      expect(db.prepare('SELECT removed_at, account_login FROM github_installations WHERE installation_id = 101').get())
        .toEqual({ removed_at: null, account_login: 'account-101' });
      expect(db.prepare('SELECT count(*) AS n FROM github_installation_bindings').get()).toEqual({ n: 0 });
    } finally { db.close(); }
  });

  it('honors next-page links on short pages and rejects untrusted or discontinuous next links', async () => {
    const db = migratedSqlite();
    try {
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      let calls = 0;
      await syncGithubInstallations({ app, store, now: () => 200, fetch: async () => {
        calls++;
        return Response.json([installation(calls)], calls === 1 ? { headers: {
          Link: '<https://api.github.com/app/installations?page=2&per_page=100>; rel="next"',
        } } : undefined);
      } });
      expect(calls).toBe(2);
      for (const url of ['https://attacker.invalid/app/installations?page=2&per_page=100',
        'https://api.github.com/app/installations?page=3&per_page=100']) {
        calls = 0;
        await expect(syncGithubInstallations({ app, store, now: () => 201, fetch: async () => {
          calls++;
          return Response.json([installation(3)], { headers: { Link: `<${url}>; rel="next"` } });
        } })).rejects.toThrow('GitHub installation sync failed');
        expect(calls).toBe(1);
        expect(db.prepare('SELECT installation_id, removed_at FROM github_installations ORDER BY installation_id').all())
          .toEqual([{ installation_id: 1, removed_at: null }, { installation_id: 2, removed_at: null }]);
      }
    } finally { db.close(); }
  });

  it('leaves the previous snapshot intact on failed, malformed, duplicate, redirected or timed-out pages', async () => {
    const db = migratedSqlite();
    try {
      const store = new GitHubInstallationStore(sqliteAdapter(db));
      const app = (await githubAppConfig({ clientId: 'synthetic-app', privateKeyPem: pem }))!;
      await syncGithubInstallations({ app, store, fetch: async () => Response.json([installation(999)]), now: () => 200 });
      const prior = db.prepare('SELECT * FROM github_installations').all();
      const failures = [
        async () => new Response(null, { status: 500 }),
        async () => new Response(null, { status: 429 }),
        async () => new Response(null, { status: 302, headers: { Location: 'https://attacker.invalid' } }),
        async () => new Response('invalid-json'),
        async () => Response.json({ installations: [] }),
        async () => Response.json([{ ...installation(101), account: null }]),
        async () => Response.json([installation(1)]),
        async () => { throw new Error('secret-bearing-provider-error'); },
        async () => new Promise<Response>(() => {}),
        async () => new Response(new ReadableStream(), { status: 200 }),
      ];
      for (const failure of failures) {
        let calls = 0;
        await expect(syncGithubInstallations({ app, store, now: () => 201, timeoutMs: 100,
          fetch: async () => ++calls === 1 ? Response.json(firstPage) : failure() }))
          .rejects.toThrow('GitHub installation sync failed');
        expect(calls).toBe(2);
        expect(db.prepare('SELECT * FROM github_installations').all()).toEqual(prior);
      }
    } finally { db.close(); }
  });

  it('finishes cleanup before reporting missing or unavailable Store configuration, without legacy fallback', async () => {
    const db = migratedSqlite();
    try {
      const database = sqliteAdapter(db);
      db.exec("INSERT INTO humans VALUES ('human', 'issuer', 'subject'); INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000); INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 1000, NULL); INSERT INTO used_nonces VALUES ('ws', 'old', 1)");
      await expect(worker.scheduled({ scheduledTime: 20000, cron: '', noRetry() {} }, { DB: database,
        GITHUB_APP_CLIENT_ID: 'synthetic-app', GITHUB_APP_PRIVATE_KEY: pem,
        GITHUB_APP_PRIVATE_KEY_STORE: { get() { throw new Error('secret error'); } } }))
        .rejects.toThrow('sync configuration is unavailable');
      expect(db.prepare('SELECT count(*) AS n FROM used_nonces').get()).toEqual({ n: 0 });
    } finally { db.close(); }
  });
});

it('runs scheduled sync with local D1 and Secrets Store; GitHub failure does not prevent cleanup', async () => {
  let mode: 'initial' | 'missing' | 'failed' = 'initial';
  const urls: string[] = [];
  const runtime = await startWorkerd(new URL('../src/index.ts', import.meta.url), { env: {
    DB: { type: 'd1', id: 'installation-sync-test' },
    GITHUB_APP_CLIENT_ID: { type: 'text', value: 'synthetic-app' },
    GITHUB_APP_PRIVATE_KEY_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'SYNTHETIC_KEY' },
  }, outboundService: { type: 'fetcher', handler(request) {
    urls.push(request.url);
    expect(request.method).toBe('GET');
    expect(request.headers.get('Authorization')).toMatch(/^Bearer /);
    if (mode === 'failed') return new MiniflareResponse(null, { status: 503 });
    const page = new URL(request.url).searchParams.get('page');
    return MiniflareResponse.json(mode === 'missing' ? [installation(1)] : page === '1' ? firstPage : [installation(101)]);
  } } });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    const secrets = (await runtime.getSecretsStoreSecretAPI('GITHUB_APP_PRIVATE_KEY_STORE'))();
    await secrets.create(pem);
    const service = await runtime.getWorker();
    const run = () => service.scheduled({ scheduledTime: new Date(20000), cron: '*/5 * * * *' });
    expect((await run()).outcome).toBe('ok');
    expect(await db.prepare('SELECT count(*) AS n FROM github_installations').first()).toEqual({ n: 101 });
    mode = 'missing';
    expect((await run()).outcome).toBe('ok');
    expect(await db.prepare('SELECT count(*) AS n FROM github_installations WHERE removed_at IS NOT NULL').first()).toEqual({ n: 100 });
    await db.prepare("INSERT INTO humans VALUES ('human', 'issuer', 'subject')").run();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000)").run();
    await db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 1000, NULL)").run();
    await db.prepare("INSERT INTO used_nonces VALUES ('ws', 'old', 19)").run();
    await db.prepare("INSERT INTO presentation_replays VALUES ('verifier', 'key', 'due', 20), ('verifier', 'key', 'live', 21)").run();
    mode = 'failed';
    expect((await run()).outcome).toBe('exception');
    expect((await db.prepare('SELECT nonce FROM presentation_replays').all()).results).toEqual([{ nonce: 'live' }]);
    expect(await db.prepare('SELECT count(*) AS n FROM used_nonces').first()).toEqual({ n: 0 });
    expect(await db.prepare('SELECT removed_at FROM github_installations WHERE installation_id = 1').first()).toEqual({ removed_at: null });
    expect(urls).toEqual([1, 2, 1, 1].map(page => `https://api.github.com/app/installations?per_page=100&page=${page}`));
    // Cleanup failures are reported, but do not stop the sync.
    await db.prepare('DROP TABLE presentation_replay_floor').run();
    await db.prepare('DROP TABLE assertion_responses').run();
    await db.prepare('UPDATE github_installations SET removed_at = 20 WHERE installation_id = 1').run();
    mode = 'missing';
    expect((await run()).outcome).toBe('exception');
    expect(await db.prepare('SELECT removed_at FROM github_installations WHERE installation_id = 1').first()).toEqual({ removed_at: null });
  } finally { await runtime.dispose(); }
}, 30_000);
