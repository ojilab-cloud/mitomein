import { generateKeyPairSync, verify } from 'node:crypto';
import { expect, it } from 'vitest';
import { Response as RuntimeResponse } from 'miniflare';
import { applyD1Migrations } from '../support/migrations.js';
import { createFakeOp, createOpKey } from '../support/fake-op.js';
import { createSigner } from '../support/signer.js';
import { startWorkerd } from '../support/workerd.js';
import { consoleConfig } from './worker.js';

const origin = consoleConfig.consoleOrigin;
const now = 1800000000;
const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read', contents: 'write' } };
interface Grant { requestId: string; contentHash: string; decision: string; state: string; grantId: string | null }
interface Delivery { issuanceId: string; token: string; expiresAt: number; revocation: { target: string } }

it('issues and delivers signed Permit credentials, records recipient revocation, and limits approved Grants in workerd/D1 offline', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const clientId = 'synthetic-issuance-client';
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const op = createFakeOp(consoleConfig, now, await createOpKey('issuance-op'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const blocked: string[] = [];
  const providerBodies: unknown[] = [];
  const tokens: string[] = [];
  const resolved: unknown[] = [];
  const runtime = await startWorkerd(new URL('./worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'issuance-e2e' },
      CLOCK: { type: 'fetcher', handler: () => RuntimeResponse.json(now) },
      GITHUB: { type: 'fetcher', async handler(request) {
        const input = await request.json();
        resolved.push(input);
        return RuntimeResponse.json({ status: 'verified', value: input });
      } },
      GITHUB_APP_CLIENT_ID: { type: 'text', value: clientId },
      GITHUB_APP_PRIVATE_KEY: { type: 'text', value: pem },
    },
    outboundService: { type: 'fetcher', async handler(request) {
      const url = new URL(request.url);
      if (url.origin === consoleConfig.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      if (request.url !== 'https://api.github.com/app/installations/1/access_tokens' || request.method !== 'POST') {
        blocked.push(request.url);
        throw new Error('External communication forbidden');
      }
      // Independently verify the JWT signed by native workerd Web Crypto with the synthetic PKCS#8 key.
      const jwt = request.headers.get('authorization')!.replace(/^Bearer /, '');
      const [header, payload, signature] = jwt.split('.');
      expect(verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature!, 'base64url'))).toBe(true);
      expect(JSON.parse(Buffer.from(header!, 'base64url').toString())).toEqual({ alg: 'RS256', kid: 'github-app', typ: 'JWT' });
      expect(JSON.parse(Buffer.from(payload!, 'base64url').toString())).toEqual({ iss: clientId, iat: now - 60, exp: now + 540 });
      expect(request.headers.get('accept')).toBe('application/vnd.github+json');
      expect(request.headers.get('x-github-api-version')).toBe('2022-11-28');
      expect(request.headers.get('user-agent')).toBe('mitomein-broker');
      const body = await request.json() as { repository_ids: number[]; permissions: Record<string, string> };
      providerBodies.push(body);
      expect(body).toEqual({ repository_ids: [3], permissions: providerBodies.length === 1
        ? github.permissions : { ...github.permissions, workflows: 'write' } });
      const token = `synthetic-workerd-token-${providerBodies.length}`;
      tokens.push(token);
      return RuntimeResponse.json({ token, expires_at: new Date((now + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
        repository_selection: 'selected', repositories: [{ id: 3, name: 'repo-3', owner: { id: 2 } }], permissions: body.permissions }, { status: 201 });
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    // Only the Human and session bindings are provisioned; no administrator or permission list.
    const signer = await createSigner();
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
    await db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 1)`).run();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ?)")
      .bind(now + 1000).run();
    await db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
      .bind(JSON.stringify(signer.publicJwk), signer.keyId, now + 1000).run();
    const capabilities = ['metadata:read', 'contents:write', 'workflows:write'].map(operation => ({ resource: 'github:repository:3', operation: `github:${operation}` }));

    const dispatch = (path: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) =>
      runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
    const nonDeliveryBodies: string[] = [];
    const signed = async (path: string, body?: unknown) => {
      const request = await signer.sign(now, { url: origin + path, method: body === undefined ? 'GET' : 'POST',
        nonce: crypto.randomUUID(), ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      const response = await runtime.dispatchFetch(request.url, { method: request.method,
        headers: Object.fromEntries(request.headers), redirect: 'manual',
        ...(body === undefined ? {} : { body: await request.text() }) });
      if (response.status !== 201 || !path.endsWith('/credentials')) nonDeliveryBodies.push(await response.clone().text());
      return response;
    };
    const create = async (idempotencyKey: string, workflow = false) => {
      const response = await signed('/v1/requests', { idempotencyKey, intent: 'synthetic development', environment: 'offline issuance e2e',
        github: { ...github, permissions: workflow ? { ...github.permissions, workflows: 'write' } : github.permissions }, grantDurationSeconds: 240 });
      expect(response.status).toBe(201);
      return await response.json() as Grant;
    };
    const count = async (table: 'issuances' | 'grants' | 'request_approvals') =>
      (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first<{ n: number }>())!.n;
    const acquire = (grantId: string, acquisitionId: string) => signed(`/v1/grants/${grantId}/credentials`, { acquisitionId });
    const get = async (grantId: string) => {
      const response = await signed(`/v1/grants/${grantId}`);
      expect(response.status).toBe(200);
      expect(response.headers.get('cache-control')).toBe('no-store');
      return response.json();
    };
    expect(await count('issuances')).toBe(0);
    const start = await dispatch('/v1/console/login');
    expect(start.status).toBe(302);
    const binding = start.headers.get('set-cookie')!.split(';')[0]!;
    const authorization = await op.fetch(start.headers.get('location')!);
    expect(authorization.status).toBe(302);
    const callback = await runtime.dispatchFetch(authorization.headers.get('location')!, { redirect: 'manual', headers: { Cookie: binding } });
    expect(callback.status).toBe(302);
    const cookie = callback.headers.getSetCookie().find(value => value.startsWith('__Host-mitomein-session='))!.split(';')[0]!;
    const action = (command: object) => dispatch('/v1/console/delegation', { method: 'POST',
      headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify(command) });
    for (const [name, rule, permissions] of [
      ['Development', 'Permit', capabilities.filter(c => c.operation !== 'github:workflows:write')],
      ['Workflow', 'ApprovalRequest', capabilities.filter(c => c.operation === 'github:workflows:write')],
    ] as const) {
      const set = await action({ kind: 'set_create', name, description: '',
        permissions: permissions.map(permission => ({ provider: 'github', ...permission })) });
      expect(set.status).toBe(201);
      const { id: permissionSetId } = await set.json() as { id: string };
      expect((await action({ kind: 'policy_create', name, description: '', condition: { kind: 'cli' },
        permissionSetId, rule, expiresAt: now + 1000, maxGrantDuration: 300 })).status).toBe(201);
    }
    const permit = await create('permit');
    expect(permit).toMatchObject({ decision: 'permit', state: 'approved', grantId: permit.requestId });
    expect(await get(permit.requestId)).toMatchObject({ claimCount: 0, maxIssuances: 3, issuances: [] });
    const delivered = await acquire(permit.requestId, 'permit-first');
    expect(delivered.status).toBe(201);
    expect(delivered.headers.get('cache-control')).toBe('no-store');
    const delivery = await delivered.json() as Delivery;
    expect(delivery).toEqual({ issuanceId: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), token: tokens[0], expiresAt: now + 3600,
      revocation: { target: 'github-installation-access-token' } });
    const issuance = { issuanceId: delivery.issuanceId, acquisitionId: 'permit-first', state: 'delivered', claimedAt: now,
      providerResultAt: now, expiresAt: now + 3600, possiblyValidUntil: now + 3600, withheldReason: null };
    expect(await get(permit.requestId)).toMatchObject({ validUntil: now + 240, claimCount: 1, maxIssuances: 3,
      issuances: [{ ...issuance, revocation: { state: 'not_requested', actor: null } }] });
    const report = await signed(`/v1/issuances/${delivery.issuanceId}/revocation`, { result: 'confirmed' });
    expect(report.status).toBe(200);
    expect(await report.json()).toMatchObject({ ...issuance, revocation: { state: 'confirmed', actor: 'recipient', updatedAt: now } });
    expect(await get(permit.requestId)).toMatchObject({ claimCount: 1,
      issuances: [{ ...issuance, revocation: { state: 'confirmed', actor: 'recipient', updatedAt: now } }] });
    // A new valid signature does not make an acquisition retry a new provider request or redeliver a token.
    expect((await acquire(permit.requestId, 'permit-first')).status).toBe(409);
    expect(await count('issuances')).toBe(1);
    expect(providerBodies).toHaveLength(1);

    const pending = await create('individual-approval', true);
    expect(pending).toMatchObject({ decision: 'require_approval', state: 'pending', grantId: null });
    expect((await acquire(pending.requestId, 'before-approval')).status).toBe(404);
    expect(await count('issuances')).toBe(1);
    const approval = await dispatch(`/v1/console/requests/${pending.requestId}/decision`, { method: 'POST',
      headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'approve', contentHash: pending.contentHash }) });
    expect(approval.status).toBe(200);
    expect(await count('request_approvals')).toBe(1);
    expect(await count('grants')).toBe(2);
    expect(await get(pending.requestId)).toMatchObject({ claimCount: 0, maxIssuances: 1, issuances: [] });
    const first = await acquire(pending.requestId, 'approved-first');
    expect(first.status).toBe(201);
    const approvedDelivery = await first.json() as Delivery;
    expect(approvedDelivery.token).toBe(tokens[1]);
    expect(approvedDelivery.expiresAt).toBe(now + 3600);
    expect((await acquire(pending.requestId, 'approved-second')).status).toBe(409);
    expect(await get(pending.requestId)).toMatchObject({ validUntil: now + 240, claimCount: 1, maxIssuances: 1,
      issuances: [{ issuanceId: approvedDelivery.issuanceId, acquisitionId: 'approved-first', state: 'delivered' }] });
    expect(await count('issuances')).toBe(2);
    expect(providerBodies).toHaveLength(2);
    expect(resolved).toHaveLength(5); // Two creations, two successful acquisitions, and the rejected second acquisition.
    const rows = await db.prepare('SELECT * FROM issuances ORDER BY acquisition_id').all();
    expect(rows.results).toHaveLength(2);
    expect(rows.results).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: delivery.issuanceId, state: 'delivered', revocation_state: 'confirmed', revocation_actor: 'recipient' }),
      expect.objectContaining({ id: approvedDelivery.issuanceId, state: 'delivered', revocation_state: 'not_requested' }),
    ]));
    const events = await db.prepare('SELECT * FROM audit_events').all();
    for (const token of tokens) {
      expect(JSON.stringify(rows.results)).not.toContain(token);
      expect(JSON.stringify(events.results)).not.toContain(token);
      expect(nonDeliveryBodies.join('\n')).not.toContain(token);
    }
    expect(blocked).toEqual([]);
    // The outbound service also denies unmatched destinations without making a live request.
    expect((await dispatch('/__network-probe')).status).toBe(502);
    expect(blocked).toEqual(['https://not-allowed.test/']);
  } finally {
    await runtime.dispose();
  }
}, 30000);
