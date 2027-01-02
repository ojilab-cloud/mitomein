import { expect, it } from 'vitest';
import { Response as RuntimeResponse } from 'miniflare';
import { parsePending, parseReview } from '../../../console/src/requests/model.js';
import { applyD1Migrations } from '../support/migrations.js';
import { createFakeOp, createOpKey } from '../support/fake-op.js';
import { createSigner } from '../support/signer.js';
import { startWorkerd } from '../support/workerd.js';
import { consoleConfig } from './worker.js';

const origin = consoleConfig.consoleOrigin;

it('runs login, signed requests, Console decisions and rejection races offline in real workerd/D1', async () => {
  const now = 1800000000;
  let clockCalls = 0;
  let redirectEndpoint: string | undefined;
  const blocked: string[] = [];
  const op = createFakeOp(consoleConfig, now, await createOpKey('e2e-op'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const da = await createSigner();
  const runtime = await startWorkerd(new URL('./worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'e2e' },
      GITHUB: { type: 'fetcher', async handler(request) {
        return RuntimeResponse.json({ status: 'verified', value: await request.json() });
      } },
      CLOCK: { type: 'fetcher', handler() { clockCalls++; return RuntimeResponse.json(now); } },
      DELEGATION_ISSUER_PRIVATE_KEY: { type: 'text', value: JSON.stringify(await crypto.subtle.exportKey('jwk', da.keys.privateKey)) },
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
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
    await db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 1)`).run();
    const dispatch = (path: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
    const start = await dispatch('/v1/console/login');
    expect(start.status).toBe(302);
    expect(clockCalls).toBe(1);
    const loginCookie = start.headers.get('set-cookie')!.split(';')[0]!;
    const authorization = await op.fetch(start.headers.get('location')!);
    expect(authorization.status).toBe(302);
    const callback = await runtime.dispatchFetch(authorization.headers.get('location')!, { headers: { Cookie: loginCookie }, redirect: 'manual' });
    expect(callback.status).toBe(302);
    const cookie = callback.headers.getSetCookie().find(value => value.startsWith('__Host-mitomein-session='))!.split(';')[0]!;
    const otherCookie = '__Host-mitomein-session=' + 'x'.repeat(43);
    const consoleGet = (path: string, credential = cookie) => dispatch('/v1/console/' + path, { headers: { Cookie: credential } });
    expect((await consoleGet('session')).status).toBe(200);
    expect((await dispatch('/v1/console/requests', { method: 'HEAD', headers: { Cookie: cookie } })).status).toBe(200);

    const signer = await createSigner();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ?)")
      .bind(now + 1000).run();
    await db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
      .bind(JSON.stringify(signer.publicJwk), signer.keyId, now + 1000).run();
    const change = async (body: object) => {
      const response = await dispatch('/v1/console/delegation', { method: 'POST', headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      expect(response.status).toBe(201);
      return (await response.json() as { id: string }).id;
    };
    const resource = 'github:repository:3';
    const permissions = ['github:contents:read', 'github:metadata:read'].map(operation => ({ provider: 'github', resource, operation }));
    const permissionSetId = await change({ kind: 'set_create', name: 'read', description: '', permissions });
    const policyId = await change({ kind: 'policy_create', name: 'review', description: '', condition: { kind: 'cli' },
      rule: 'ApprovalRequest', permissionSetId, expiresAt: null });
    const requests = permissions.map(({ provider: rprv, resource, operation }) => ({ permission: { rprv, resource, operation },
      conditions: [{ type: 'github:installation-binding', value: 'binding' }] }));
    const signed = async (path: string, body: object) => {
      const request = await signer.sign(now, { url: origin + path, method: 'POST', nonce: crypto.randomUUID(), body: JSON.stringify(body) });
      return dispatch(path, { method: 'POST', headers: Object.fromEntries(request.headers), body: await request.text() });
    };
    const submit = (applicationId: string, entries = requests) => signed('/v1/requests', { applicationId, audience: `${origin}/v1/credentials`,
      expiresAt: now + 240, intent: 'synthetic development', requests: entries });
    const pending = async (applicationId: string) => {
      const response = await submit(applicationId);
      expect(response.status).toBe(202);
      const { id } = await response.json() as { id: string };
      const detail = await consoleGet(`requests/${id}`);
      expect(detail.status).toBe(200);
      expect(detail.headers.get('cache-control')).toBe('no-store');
      return parseReview(await detail.json(), id);
    };
    const decide = (review: Awaited<ReturnType<typeof pending>>, action = 'approve', options: { hash?: string; cookie?: string; noOrigin?: boolean } = {}) =>
      dispatch(`/v1/console/requests/${review.id}/decision`, { method: 'POST',
        headers: { Cookie: options.cookie ?? cookie, 'Content-Type': 'application/json', ...(options.noOrigin ? {} : { Origin: origin }) },
        body: JSON.stringify({ action, reviewHash: options.hash ?? review.reviewHash }),
      });
    const count = async () => (await db.prepare('SELECT count(*) AS n FROM assertion_delegations').first<{ n: number }>())!.n;
    const write = { ...requests[0]!, permission: { ...requests[0]!.permission, operation: 'github:contents:write' } };
    expect((await submit('unsupported', [...requests, write])).status).toBe(403);
    const review = await pending('approval');
    expect(review.requests).toMatchObject(requests.map(request => ({ ...request, policy: { id: policyId } })));
    expect(parsePending(await (await consoleGet('requests')).json()).applications).toEqual([review]);
    expect((await decide(review, 'approve', { hash: 'z'.repeat(43) })).status).toBe(409);
    expect((await decide(review, 'approve', { cookie: otherCookie })).status).toBe(401);
    expect((await consoleGet(`requests/${review.id}`, otherCookie)).status).toBe(401);
    expect((await consoleGet('requests', otherCookie)).status).toBe(401);
    expect((await decide(review, 'approve', { noOrigin: true })).status).toBe(403);
    expect(await count()).toBe(0);
    const approvals = await Promise.all([decide(review), decide(review), decide(review)]);
    expect(approvals.map(r => r.status).sort()).toEqual([200, 409, 409]);
    const approved = await submit('approval');
    expect(approved.status).toBe(200);
    expect(await approved.json()).toMatchObject({ status: 'issued', assertions: [expect.any(String), expect.any(String)] });
    expect(await count()).toBe(2);

    const rejected = await pending('reject');
    expect((await decide(rejected, 'reject')).status).toBe(200);
    expect(await (await submit('reject')).json()).toEqual({ status: 'rejected' });
    expect((await decide(rejected)).status).toBe(409);
    const race = await pending('decision-race');
    const competing = await Promise.all([decide(race), decide(race, 'reject')]);
    expect(competing.map(r => r.status).sort()).toEqual([200, 409]);
    const ended = await pending('logout');
    expect((await signed('/v1/session/logout', {})).status).toBe(200);
    expect((await decide(ended)).status).toBe(409);
    expect((await submit('logout')).status).toBe(401);
    expect(await count()).toBe(2);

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
    for (const [method, path] of [
      ['GET', '/v1/session'], ['GET', '/v1/console/login'], ['GET', '/v1/console/callback'],
      ['GET', '/v1/console/session'], ['POST', '/v1/console/logout'],
    ] as const) expect((await dispatch('/unconfigured' + path, { method })).status, `${method} ${path}`).toBe(503);
    expect((await dispatch('/unconfigured/healthz')).status).toBe(200);
    expect(op.calls.some(call => call.url.endsWith('/token'))).toBe(true);
    expect(op.calls.every(call => new URL(call.url).origin === consoleConfig.issuer)).toBe(true);
    expect(blocked).toEqual([]);
    expect((await dispatch('/__network-probe')).status).toBe(502);
    expect(blocked).toEqual(['https://not-allowed.test/']);
  } finally { await runtime.dispose(); }
}, 30000);
