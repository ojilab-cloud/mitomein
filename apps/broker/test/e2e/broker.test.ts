import { expect, it } from 'vitest';
import { Response as RuntimeResponse } from 'miniflare';
import { parseList, parseRequest } from '../../../console/src/requests/model.js';
import { applyD1Migrations } from '../support/migrations.js';
import { createFakeOp, createOpKey } from '../support/fake-op.js';
import { createSigner } from '../support/signer.js';
import { startWorkerd } from '../support/workerd.js';
import { consoleConfig } from './worker.js';

const origin = consoleConfig.consoleOrigin;
const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read', contents: 'write' } };
interface Result { requestId: string; contentHash: string; decision: string; state: string; grantId: string | null }

it('runs login, signed requests, Console decisions and rejection races offline in real workerd/D1', async () => {
  const now = 1800000000;
  let clockCalls = 0;
  let unavailable = false;
  let githubCalls = 0;
  let redirectEndpoint: string | undefined;
  const blocked: string[] = [];
  const op = createFakeOp(consoleConfig, now, await createOpKey('e2e-op'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const runtime = await startWorkerd(new URL('./worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'e2e' },
      CLOCK: { type: 'fetcher', handler() { clockCalls++; return RuntimeResponse.json(now); } },
      GITHUB: { type: 'fetcher', async handler(request) {
        githubCalls++;
        return RuntimeResponse.json(unavailable ? { status: 'unavailable', reason: 'synthetic-outage' }
          : { status: 'verified', value: await request.json() });
      } },
    },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin !== consoleConfig.issuer) {
        blocked.push(request.url);
        throw new Error('External communication forbidden');
      }
      if (new URL(request.url).pathname === redirectEndpoint) {
        return new RuntimeResponse(null, { status: 302, headers: { Location: 'https://not-allowed.test/redirect' } });
      }
      const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
        ...(request.method === 'POST' ? { body: await request.text() } : {}) });
      return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    // Human identities and an explicit organization binding are provisioned before login.
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?), (?, ?, ?)')
      .bind('human', consoleConfig.issuer, 'stable-subject', 'other', consoleConfig.issuer, 'other-subject').run();
    await db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 1)`).run();
    const dispatch = (path: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
    const login = async () => {
      const before = clockCalls;
      const start = await dispatch('/v1/console/login');
      expect(start.status).toBe(302);
      expect(clockCalls - before).toBe(1);
      const loginCookie = start.headers.get('set-cookie')!.split(';')[0]!;
      const authorization = await op.fetch(start.headers.get('location')!);
      expect(authorization.status).toBe(302);
      const callback = await runtime.dispatchFetch(authorization.headers.get('location')!, { headers: { Cookie: loginCookie }, redirect: 'manual' });
      expect(callback.status).toBe(302);
      const cookie = callback.headers.getSetCookie().find(value => value.startsWith('__Host-mitomein-session='))!.split(';')[0]!;
      expect(cookie).toMatch(/^__Host-mitomein-session=/);
      expect((await dispatch('/v1/console/session', { headers: { Cookie: cookie } })).status).toBe(200);
      return cookie;
    };
    const cookie = await login();
    op.controls.claims = { sub: 'other-subject' };
    const otherCookie = await login();
    const count = async (table: 'grants' | 'request_approvals' | 'permission_requests') =>
      (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first<{ n: number }>())!.n;
    expect(await count('grants')).toBe(0);
    expect(await count('permission_requests')).toBe(0);

    // H1/H3/H6 are not implemented by this scenario; trusted state is inserted explicitly.
    const signer = await createSigner();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ?)")
      .bind(now + 1000).run();
    await db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
      .bind(JSON.stringify(signer.publicJwk), signer.keyId, now + 1000).run();
    const capabilities = ['metadata:read', 'contents:write', 'workflows:write'].map(operation => ({ resource: 'github:repository:3', operation: `github:${operation}` }));
    for (const human of ['human', 'other']) {
      await db.prepare('INSERT INTO delegation_permissions VALUES (?, ?, 1, ?, ?, ?, NULL)')
        .bind('dp-' + human, human, JSON.stringify({ capabilities }), 'shared-admin-authority', now + 1000).run();
    }
    await db.prepare("INSERT INTO policy_versions VALUES ('pv', 'policy', 1, ?, ?, NULL)")
      .bind(JSON.stringify({ delegator: 'human', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 0,
        maxGrantDuration: 300, rules: capabilities.map(c => ({ ...c, effect: 'Permit' })) }), now + 1000).run();
    await db.prepare("INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'admin', ?, ?, NULL)")
      .bind(now - 1, now + 1000).run();
    const signedRequest = async (path: string, body?: unknown, nonce: string = crypto.randomUUID()) => signer.sign(now, {
      url: origin + path, method: body === undefined ? 'GET' : 'POST', nonce,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const send = async (request: { url: string; method: string; headers: Headers; text(): Promise<string> }) => runtime.dispatchFetch(request.url, {
      method: request.method, headers: Object.fromEntries(request.headers), redirect: 'manual',
      ...(request.method === 'POST' ? { body: await request.text() } : {}),
    });
    const signed = async (path: string, body?: unknown) => send(await signedRequest(path, body));
    const create = async (idempotencyKey: string, workflow = true) => {
      const response = await signed('/v1/requests', { idempotencyKey, intent: 'synthetic development', environment: 'offline e2e',
        github: { ...github, permissions: workflow ? { ...github.permissions, workflows: 'write' } : github.permissions }, grantDurationSeconds: 240 });
      expect(response.status).toBe(201);
      return await response.json() as Result;
    };
    const consoleGet = (path: string, credential = cookie) => dispatch('/v1/console/' + path, { headers: { Cookie: credential } });
    const decide = (result: Result, action = 'approve', options: { hash?: string; cookie?: string; noOrigin?: boolean } = {}) =>
      dispatch(`/v1/console/requests/${result.requestId}/decision`, { method: 'POST',
        headers: { Cookie: options.cookie ?? cookie, 'Content-Type': 'application/json', ...(options.noOrigin ? {} : { Origin: origin }) },
        body: JSON.stringify({ action, contentHash: options.hash ?? result.contentHash }),
      });
    const grantCount = async (id: string) => (await db.prepare('SELECT count(*) AS n FROM grants WHERE request_id = ?')
      .bind(id).first<{ n: number }>())!.n;
    const persisted = (id: string) => db.prepare('SELECT state FROM permission_requests WHERE id = ?').bind(id).first<{ state: string }>();

    const permit = await create('permit', false);
    expect(permit).toMatchObject({ decision: 'permit', state: 'approved', grantId: permit.requestId });
    expect(await count('grants')).toBe(1);
    expect(await count('request_approvals')).toBe(0);
    const pending = await create('approval');
    expect(pending).toMatchObject({ decision: 'require_approval', state: 'pending', grantId: null });
    const listResponse = await consoleGet('requests?state=pending');
    expect(listResponse.status).toBe(200);
    const list = parseList(await listResponse.json());
    expect(list.requests.map(item => item.content.requestId)).toEqual([pending.requestId]);
    const detailResponse = await consoleGet('requests/' + pending.requestId);
    expect(detailResponse.status).toBe(200);
    expect(detailResponse.headers.get('cache-control')).toBe('no-store');
    const detail = parseRequest(await detailResponse.json());
    expect(detail).toEqual(list.requests[0]);
    expect(detail.contentHash).toBe(pending.contentHash);
    expect(detail.content.capabilities).toEqual(capabilities);

    expect((await decide(pending, 'approve', { hash: 'z'.repeat(43) })).status).toBe(409);
    expect((await decide(pending, 'approve', { cookie: otherCookie })).status).toBe(404);
    expect((await consoleGet('requests/' + pending.requestId, otherCookie)).status).toBe(404);
    expect(parseList(await (await consoleGet('requests?state=pending', otherCookie)).json()).requests).toEqual([]);
    expect((await decide(pending, 'approve', { noOrigin: true })).status).toBe(403);
    expect((await persisted(pending.requestId))!.state).toBe('pending');
    expect(await grantCount(pending.requestId)).toBe(0);
    expect((await decide(pending)).status).toBe(200);
    const approved = await signed('/v1/requests/' + pending.requestId);
    expect(approved.status).toBe(200);
    expect(await approved.json()).toMatchObject({ state: 'approved', grantId: pending.requestId });
    expect(await grantCount(pending.requestId)).toBe(1);

    const replay = await signedRequest('/v1/session', undefined, 'parallel-replay');
    const replays = await Promise.all(Array.from({ length: 8 }, () => send({ url: replay.url, method: replay.method, headers: replay.headers, text: () => replay.text() })));
    expect(replays.map(r => r.status).sort()).toEqual([200, 409, 409, 409, 409, 409, 409, 409]);
    expect((await db.prepare("SELECT count(*) AS n FROM used_nonces WHERE nonce = 'parallel-replay'").first<{ n: number }>())!.n).toBe(1);

    const rejected = await create('reject');
    expect((await decide(rejected, 'reject')).status).toBe(200);
    expect(await (await signed('/v1/requests/' + rejected.requestId)).json()).toMatchObject({ state: 'rejected', grantId: null });
    expect((await decide(rejected)).status).toBe(409);
    expect(await grantCount(rejected.requestId)).toBe(0);

    const race = await create('decision-race');
    const competing = await Promise.all([decide(race), decide(race, 'reject'), signed(`/v1/requests/${race.requestId}/cancel`, {})]);
    expect(competing.filter(r => r.status === 200)).toHaveLength(1);
    expect(competing.filter(r => r.status === 409)).toHaveLength(2);
    const state = (await persisted(race.requestId))!.state;
    expect(['approved', 'rejected', 'cancelled']).toContain(state);
    expect(await grantCount(race.requestId)).toBe(state === 'approved' ? 1 : 0);
    // An approval-only race must persist exactly one Grant, not merely at most one.
    const approvals = await create('approval-race');
    const approvalRace = await Promise.all([decide(approvals), decide(approvals), decide(approvals)]);
    expect(approvalRace.map(r => r.status).sort()).toEqual([200, 409, 409]);
    expect(await grantCount(approvals.requestId)).toBe(1);

    unavailable = true;
    const beforeFailure = await count('grants');
    const failed = await create('unavailable');
    expect(failed).toMatchObject({ decision: 'failed', grantId: null });
    expect(await grantCount(failed.requestId)).toBe(0);
    expect(await count('grants')).toBe(beforeFailure);
    expect(githubCalls).toBe(6);
    expect(await count('grants')).toBe(3 + (state === 'approved' ? 1 : 0));

    // Exercise native fetch's redirect handling too, not just the Node fake-fetch contract.
    redirectEndpoint = '/.well-known/openid-configuration';
    expect((await dispatch('/v1/console/login')).status).toBe(503);
    for (const endpoint of ['/token', '/jwks']) {
      redirectEndpoint = undefined;
      const start = await dispatch('/v1/console/login');
      expect(start.status).toBe(302);
      const binding = start.headers.get('set-cookie')!.split(';')[0]!;
      const authorization = await op.fetch(start.headers.get('location')!);
      redirectEndpoint = endpoint;
      const callback = await runtime.dispatchFetch(authorization.headers.get('location')!, {
        redirect: 'manual', headers: { Cookie: binding },
      });
      expect(callback.status, endpoint).toBe(401);
    }
    redirectEndpoint = undefined;
    expect(await count('grants')).toBe(beforeFailure);

    const id = pending.requestId;
    for (const [method, path] of [
      ['GET', '/v1/session'], ['POST', '/v1/requests'], ['GET', `/v1/requests/${id}`], ['POST', `/v1/requests/${id}/cancel`],
      ['GET', '/v1/console/login'], ['GET', '/v1/console/callback'], ['GET', '/v1/console/session'], ['POST', '/v1/console/logout'],
      ['GET', '/v1/console/requests'], ['GET', `/v1/console/requests/${id}`], ['POST', `/v1/console/requests/${id}/decision`],
    ] as const) expect((await dispatch('/unconfigured' + path, { method })).status, `${method} ${path}`).toBe(503);
    expect((await dispatch('/unconfigured/healthz')).status).toBe(200);
    expect(op.calls.some(call => call.url.endsWith('/token'))).toBe(true);
    expect(op.calls.every(call => new URL(call.url).origin === consoleConfig.issuer)).toBe(true);
    expect(blocked).toEqual([]);
    // Prove the deny-by-default outbound binding is installed, without opening a network connection.
    expect((await dispatch('/__network-probe')).status).toBe(502);
    expect(blocked).toEqual(['https://not-allowed.test/']);
  } finally {
    await runtime.dispose();
  }
}, 30000);
