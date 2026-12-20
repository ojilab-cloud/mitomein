import { expect, it } from 'vitest';
import { Response as RuntimeResponse } from 'miniflare';
import { applyD1Migrations } from '../support/migrations.js';
import { createFakeOp, createOpKey } from '../support/fake-op.js';
import { startWorkerd } from '../support/workerd.js';
import { consoleConfig } from './worker.js';
import { githubUserConfig, identityTime } from '../support/github-identity-config.js';

it('runs real Broker login and GitHub identity linking offline in workerd/D1, including the callback race', async () => {
  const origin = consoleConfig.consoleOrigin;
  const op = createFakeOp(consoleConfig, identityTime, await createOpKey('identity-e2e'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const token = 'ghu_offlineidentity';
  const calls: string[] = [], blocked: string[] = [];
  let observedId = 42, failUser = false, failRevoke = false;
  const runtime = await startWorkerd(new URL('./github-identity-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'identity-e2e' } },
    outboundService: { type: 'fetcher', async handler(request) {
      const url = new URL(request.url);
      if (url.origin === consoleConfig.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      calls.push(request.method + ' ' + request.url);
      if (request.method === 'POST' && request.url === 'https://github.com/login/oauth/access_token') {
        const body = new URLSearchParams(await request.text());
        expect(body.get('client_secret')).toBe(githubUserConfig.clientSecret);
        expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
        return RuntimeResponse.json({ access_token: token });
      }
      if (request.method === 'GET' && request.url === 'https://api.github.com/user') {
        expect(request.headers.get('authorization')).toBe('Bearer ' + token);
        return RuntimeResponse.json({ id: observedId, login: 'offline-person' }, { status: failUser ? 500 : 200 });
      }
      if (request.method === 'DELETE' && request.url === `https://api.github.com/applications/${githubUserConfig.clientId}/token`) {
        expect(await request.json()).toEqual({ access_token: token });
        return new RuntimeResponse(null, { status: failRevoke ? 500 : 204 });
      }
      blocked.push(request.url); throw new Error('External communication forbidden');
    } },
  });
  try {
    const db = await runtime.getD1Database('DB'); await applyD1Migrations(db);
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
    const dispatch = (path: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
    const loginStart = await dispatch('/v1/console/login');
    const authorization = await op.fetch(loginStart.headers.get('location')!);
    const login = await runtime.dispatchFetch(authorization.headers.get('location')!, { redirect: 'manual',
      headers: { Cookie: loginStart.headers.get('set-cookie')!.split(';')[0]! } });
    expect(login.status).toBe(302);
    const session = login.headers.getSetCookie().find(c => c.startsWith('__Host-mitomein-session='))!.split(';')[0]!;
    const start = async () => {
      const response = await dispatch('/v1/console/github/link', { method: 'POST', headers: {
        Cookie: session, Origin: origin, 'Content-Type': 'application/json' } });
      expect(response.status).toBe(200);
      const { authorizeUrl } = await response.json() as { authorizeUrl: string };
      const state = new URL(authorizeUrl).searchParams.get('state')!;
      return { callback: `/v1/console/github/callback?state=${state}&code=offline-code`, binding: response.headers.get('set-cookie')!.split(';')[0]! };
    };
    const complete = (attempt: { callback: string; binding: string }) => dispatch(attempt.callback, { headers: { Cookie: attempt.binding } });
    // Unregistered identity discovery does not create authority.
    expect((await complete(await start())).status).toBe(403);
    await db.prepare('INSERT INTO github_accounts (human_id, expected_github_user_id) VALUES (?, ?)').bind('human', 42).run();
    const attempt = await start(); calls.length = 0;
    const responses = await Promise.all(Array.from({ length: 8 }, () => complete(attempt)));
    expect(responses.map(r => r.status).sort()).toEqual([302, 401, 401, 401, 401, 401, 401, 401]);
    expect(calls).toEqual(['POST https://github.com/login/oauth/access_token', 'GET https://api.github.com/user',
      `DELETE https://api.github.com/applications/${githubUserConfig.clientId}/token`]);
    const status = await dispatch('/v1/console/github', { headers: { Cookie: session } });
    expect(await status.json()).toEqual({ expectedUserId: 42, linked: { userId: 42, login: 'offline-person', linkedAt: identityTime } });
    expect((await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_identity_linked'").first<{ n: number }>())!.n).toBe(1);
    calls.length = 0;
    const unlink = () => dispatch('/v1/console/github/unlink', { method: 'POST', body: '{}', headers: {
      Cookie: session, Origin: origin, 'Content-Type': 'application/json' } });
    const unlinks = await Promise.all(Array.from({ length: 8 }, unlink));
    expect(unlinks.map(r => r.status).sort()).toEqual([200, 409, 409, 409, 409, 409, 409, 409]);
    expect(await unlinks.find(r => r.status === 200)!.json()).toEqual({ expectedUserId: 42, linked: null });
    expect(calls).toEqual([]);
    expect((await db.prepare('SELECT count(*) AS n FROM github_identity_unlinks').first<{ n: number }>())!.n).toBe(1);
    expect((await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_identity_unlinked'").first<{ n: number }>())!.n).toBe(1);
    await expect(db.prepare('UPDATE github_identity_unlinks SET unlinked_at=1').run()).rejects.toThrow();
    await expect(db.prepare('DELETE FROM github_identity_unlinks').run()).rejects.toThrow();
    observedId = 7;
    expect((await complete(await start())).status).toBe(403);
    failUser = true;
    expect((await complete(await start())).status).toBe(503);
    failUser = false; failRevoke = true; observedId = 42;
    expect((await complete(await start())).status).toBe(302);
    expect((await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_identity_linked'").first<{ n: number }>())!.n).toBe(2);
    expect((await db.prepare('SELECT token_revocation FROM github_link_attempts ORDER BY rowid DESC LIMIT 1').first<{ token_revocation: string }>())!.token_revocation).toBe('unknown');
    const logoutAttempt = await start(); calls.length = 0;
    expect((await dispatch('/v1/console/logout', { method: 'POST', headers: { Cookie: session, Origin: origin, 'Content-Type': 'application/json' } })).status).toBe(200);
    expect((await complete(logoutAttempt)).status).toBe(401); expect(calls).toHaveLength(0);
    const tables = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB '_cf_*'").all<{ name: string }>();
    const snapshot = JSON.stringify(await Promise.all(tables.results.map(row => db.prepare(`SELECT * FROM "${row.name}"`).all())));
    for (const secret of [token, 'offline-code', githubUserConfig.clientSecret]) expect(snapshot).not.toContain(secret);
    expect((await db.prepare('SELECT count(*) AS n FROM github_link_attempts WHERE code_verifier IS NOT NULL').first<{ n: number }>())!.n).toBe(0);
    expect((await db.prepare('SELECT count(*) AS n FROM grants').first<{ n: number }>())!.n).toBe(0);
    expect(blocked).toEqual([]);
  } finally { await runtime.dispose(); }
}, 15000);
