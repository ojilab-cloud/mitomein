import { expect, it } from 'vitest';
import { createBroker } from '../src/app.js';
import { productionDependencies } from '../src/config/env.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

it('keeps guest HTTP enrollment behind the sole-owner Cookie boundary and bounded transport', async () => {
  const db = migratedSqlite();
  try {
    const origin = 'https://console.test', token = 'a'.repeat(43);
    db.prepare("INSERT INTO humans VALUES ('owner','https://op.test','subject')").run();
    const database = sqliteAdapter(db);
    await new ConsoleLoginStore(database).createSession({ id: 'console', humanId: 'owner', expiresAt: 2000 }, await hashCredential(token));
    const broker = createBroker({ ...productionDependencies({ DB: database,
      OIDC_ISSUER: 'https://op.test', OIDC_CLIENT_ID: 'synthetic', OIDC_CLIENT_SECRET: 'synthetic',
      OIDC_HOSTED_DOMAIN: 'test', OIDC_ALGORITHMS: 'RS256', PUBLIC_ORIGIN: origin,
      CONSOLE_SESSION_LIFETIME_SECONDS: '600', CONSOLE_LOGIN_LIFETIME_SECONDS: '300',
    }), now: () => 1000 });
    const root = '/v1/console/hyperv/guests';
    const request = (path = '', method = 'POST', body = '{}') => new Request(origin + root + path, { method,
      headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json' },
      ...(method === 'POST' ? { body } : {}) });
    const list = await broker.fetch(request('', 'GET'));
    expect(list.status).toBe(200); expect(await list.json()).toEqual({ guests: [] });
    for (const path of ['', '/challenges', '/removals']) {
      const wrongMethod = await broker.fetch(request(path, 'DELETE'));
      expect(wrongMethod.status).toBe(405);
      const noCookie = request(path); noCookie.headers.delete('Cookie'); noCookie.headers.set('Authorization', 'Bearer synthetic');
      expect((await broker.fetch(noCookie)).status).toBe(401);
      for (const [header, value] of [['Origin', 'https://other.test'], ['Origin', ''], ['Content-Type', 'text/plain']]) {
        const denied = request(path); denied.headers.set(header!, value!);
        const response = await broker.fetch(denied);
        expect(response.status).toBe(403);
        expect(response.headers.get('Cache-Control')).toBe('no-store');
        expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
      }
      expect((await broker.fetch(request(path + '?packet=forbidden'))).status).toBe(400);
      expect((await broker.fetch(request(path, 'POST', '{'))).status).toBe(400);
      const limit = path === '' ? 32768 : 10240;
      const declared = request(path); declared.headers.set('Content-Length', String(limit + 1));
      expect((await broker.fetch(declared)).status).toBe(400);
      // No Content-Length: the UTF-8 byte limit, not JS string length, bounds the stream.
      expect((await broker.fetch(request(path, 'POST', JSON.stringify('あ'.repeat(Math.ceil(limit / 3)))))).status).toBe(400);
      // Bounded valid JSON reaches semantic validation instead of the transport limit.
      expect((await broker.fetch(request(path, 'POST', '{"padding":"' + 'x'.repeat(limit - 20) + '"}'))).status).toBe(409);
    }
    for (const payload of ['*', 'a', 'AA=']) {
      expect((await broker.fetch(request('', 'POST', JSON.stringify({ observation: { payload, signature: 'a'.repeat(86) } })))).status).toBe(409);
    }
    db.prepare("INSERT INTO humans VALUES ('other','https://op.test','other-subject')").run();
    // Existing Console session resolution itself rejects an ambiguous Human set.
    expect((await broker.fetch(request('', 'GET'))).status).toBe(401);
    expect((await broker.fetch(request('/challenges'))).status).toBe(401);
  } finally { db.close(); }
});
