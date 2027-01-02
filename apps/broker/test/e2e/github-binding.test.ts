import { expect, it } from 'vitest';
import { Response as RuntimeResponse } from 'miniflare';
import { applyD1Migrations } from '../support/migrations.js';
import { createFakeOp, createOpKey } from '../support/fake-op.js';
import { githubOwnerResponse } from '../support/github-owner.js';
import { fakeGithub } from '../support/fake-github.js';
import { createSigner } from '../support/signer.js';
import { signPresentation } from '../../src/http/delegation-presentation.js';
import { startWorkerd } from '../support/workerd.js';
import { consoleConfig } from './worker.js';
import { githubUserConfig, identityTime as now } from '../support/github-identity-config.js';

it('binds GitHub, issues read assertions under managed policies and independently verifies them before delivery in workerd/D1', async () => {
  const origin = consoleConfig.consoleOrigin, audience = `${origin}/v1/credentials`;
  const da = await createSigner();
  const privateKey = await crypto.subtle.exportKey('jwk', da.keys.privateKey);
  const op = createFakeOp(consoleConfig, now, await createOpKey('binding-e2e'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read', contents: 'read' } as const };
  const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: github.permissions } }, now, githubUserConfig.clientId);
  const userToken = 'ghu_offlinebinding';
  const calls: string[] = [], blocked: string[] = [];
  let owner = true;
  const runtime = await startWorkerd(new URL('./github-binding-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'binding-e2e' }, PEM: { type: 'text', value: fake.pem },
      SIGNING_KEY: { type: 'text', value: JSON.stringify(privateKey) },
      TRUST: { type: 'text', value: JSON.stringify({ issuer: `${origin}/da`, publicKey: (da.publicJwk as { pub: string }).pub }) } },
    outboundService: { type: 'fetcher', async handler(request) {
      const url = new URL(request.url);
      if (url.origin === consoleConfig.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      calls.push(request.method + ' ' + request.url);
      if (!owner && url.pathname === '/orgs/current-org/memberships/current-user') return new RuntimeResponse(null, { status: 404 });
      const probe = githubOwnerResponse(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
        ...(request.method === 'POST' ? { body: await request.clone().text() } : {}) },
      { installationId: 1, organizationId: 2, repositoryIds: [3], userId: 42 });
      if (probe) return new RuntimeResponse(probe.body ? await probe.text() : null, { status: probe.status });
      if (request.method === 'POST' && request.url === 'https://github.com/login/oauth/access_token') return RuntimeResponse.json({ access_token: userToken });
      if (request.method === 'GET' && request.url === 'https://api.github.com/user') return RuntimeResponse.json({ id: 42, login: 'offline-person' });
      if (request.method === 'GET' && request.url === 'https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=1') {
        expect(request.headers.get('authorization')).toBe('Bearer ' + userToken);
        return RuntimeResponse.json([{ organization: { id: 2, login: 'org' }, state: 'active', role: 'admin' }]);
      }
      if (request.method === 'DELETE' && request.url === `https://api.github.com/applications/${githubUserConfig.clientId}/token`) {
        expect(await request.json()).toEqual({ access_token: userToken }); return new RuntimeResponse(null, { status: 204 });
      }
      if (request.method === 'GET' && ['https://api.github.com/app/installations/1', 'https://api.github.com/repos/org/repo-3/installation'].includes(request.url)) {
        return RuntimeResponse.json({ id: 1, account: { id: 2, login: 'org', type: 'Organization' }, suspended_at: null,
          permissions: { ...github.permissions, members: 'read' }, repository_selection: 'all' });
      }
      if (request.method === 'POST' && request.url === 'https://api.github.com/app/installations/1/access_tokens') {
        const response = await fake.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          body: await request.text(), redirect: 'manual' });
        return new RuntimeResponse(await response.text(), { status: response.status });
      }
      blocked.push(request.url); throw new Error('External communication forbidden');
    } },
  });
  try {
    const db = await runtime.getD1Database('DB'); await applyD1Migrations(db);
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
    await db.prepare('INSERT INTO github_accounts (human_id, expected_github_user_id) VALUES (?, ?)').bind('human', 42).run();
    const dispatch = (path: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
    const loginStart = await dispatch('/v1/console/login');
    const authorization = await op.fetch(loginStart.headers.get('location')!);
    const login = await runtime.dispatchFetch(authorization.headers.get('location')!, { redirect: 'manual',
      headers: { Cookie: loginStart.headers.get('set-cookie')!.split(';')[0]! } });
    expect(login.status).toBe(302);
    const session = login.headers.getSetCookie().find(c => c.startsWith('__Host-mitomein-session='))!.split(';')[0]!;
    const post = (path: string, body = {}) => dispatch('/v1/console/github/' + path, { method: 'POST', headers: {
      Cookie: session, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const complete = async (path: string, body = {}) => {
      const response = await post(path, body); expect(response.status).toBe(200);
      const { authorizeUrl } = await response.json() as { authorizeUrl: string };
      const state = new URL(authorizeUrl).searchParams.get('state')!;
      const callback = path === 'link' ? 'callback' : 'bindings/callback';
      return dispatch(`/v1/console/github/${callback}?state=${state}&code=offline-binding-code`, {
        headers: { Cookie: response.headers.get('set-cookie')!.split(';')[0]! } });
    };
    expect((await complete('link')).status).toBe(302);
    await db.prepare(`INSERT INTO github_installations
      (installation_id, account_id, account_login, account_type, repository_selection, permissions, observed_at)
      VALUES (1, 2, 'org', 'Organization', 'all', ?, ?)`).bind(JSON.stringify(github.permissions), now).run();
    expect((await complete('bindings', { installationId: 1 })).status).toBe(302);
    const binding = await db.prepare('SELECT id, authority_reference FROM github_installation_bindings').first<{ id: string; authority_reference: string }>();
    expect(binding!.authority_reference).toBe('github-binding-attempt:' + binding!.id);
    expect(await db.prepare('SELECT outcome, token_revocation, code_verifier FROM github_binding_attempts').first())
      .toMatchObject({ outcome: 'bound', token_revocation: 'revoked', code_verifier: null });

    // The CLI session is synthetic. The owner approves the policy through the Console API.
    const signer = await createSigner();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ?)").bind(now + 1000).run();
    await db.prepare("INSERT INTO workload_sessions VALUES (?, 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
      .bind('W'.repeat(43), JSON.stringify(signer.publicJwk), signer.keyId, now + 1000).run();
    const catalog = () => dispatch('/v1/console/delegation', { headers: { Cookie: session } }).then(r => r.json());
    const discovered = await dispatch('/v1/console/permissions', { headers: { Cookie: session } });
    expect(await discovered.json()).toMatchObject({ permissions: expect.arrayContaining([
      expect.objectContaining({ name: 'contents', levels: ['read'] }),
    ]) });
    const permission = (operation: string) => ({ provider: 'github', resource: 'github:repository:3', operation });
    const proposal = { kind: 'set_create', name: 'code-review', description: '',
      permissions: [{ ...permission('github:contents:read'), resource: 'github:repositories:2' }] };
    const proposed = await signer.sign(now, { url: `${origin}/v1/delegation`, method: 'POST', nonce: crypto.randomUUID(), body: JSON.stringify(proposal) });
    proposed.headers.set('Content-Type', 'application/json');
    const pending = await runtime.dispatchFetch(proposed.url, { method: 'POST', headers: Object.fromEntries(proposed.headers), body: await proposed.text() });
    expect(pending.status).toBe(202);
    const { id: proposalId } = await pending.json() as { id: string };
    expect(await catalog()).toMatchObject({ proposals: [{ id: proposalId, change: proposal }], sets: [], policies: [] });
    const change = async (command: object) => {
      const response = await dispatch('/v1/console/delegation', { method: 'POST',
        headers: { Cookie: session, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(command) });
      expect(response.status).toBe(201);
      return (await response.json() as { id: string }).id;
    };
    const code = await change({ kind: 'proposal_accept', proposalId });
    expect(await catalog()).toMatchObject({ proposals: [], sets: [{ id: code, permissions: proposal.permissions }] });
    const metadata = await change({ ...proposal, name: 'metadata', permissions: [permission('github:metadata:read')] });
    const policy = { kind: 'policy_create', description: '', condition: { kind: 'cli' }, expiresAt: null };
    await change({ ...policy, name: 'ask', permissionSetId: code, rule: 'ApprovalRequest' });
    await change({ ...policy, name: 'metadata', permissionSetId: metadata, rule: 'Permit' });
    const codePolicy = await change({ ...policy, name: 'development', permissionSetId: code, rule: 'Permit',
      condition: { kind: 'cli-session', sessionId: 'W'.repeat(43) } });
    const signed = async (path: string, body: unknown) => {
      const request = await signer.sign(now, { url: origin + path, method: 'POST', nonce: crypto.randomUUID(), body: JSON.stringify(body) });
      return runtime.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: await request.text(), redirect: 'manual' });
    };
    const permissions = ['github:contents:read', 'github:metadata:read'].map(operation => ({ rprv: 'github', resource: 'github:repository:3', operation }));
    const conditions = [{ type: 'github:installation-binding', value: binding!.id }];
    const application = { applicationId: 'binding-e2e', intent: 'offline read', audience, expiresAt: now + 240,
      requests: permissions.map(permission => ({ permission, conditions })) };
    const created = await signed('/v1/requests', application);
    expect(created.status).toBe(200);
    const { assertions } = await created.json() as { assertions: string[] };
    expect(assertions).toHaveLength(2);
    const present = async () => {
      const request = await signPresentation(audience, { recipient: { issuer: `${origin}/cli`, subject: 'W'.repeat(43) },
        permissions, assertions }, signer.keys, { createdAt: now, expiresAt: now + 60 });
      return runtime.dispatchFetch(audience, { method: 'POST', headers: Object.fromEntries(request.headers), body: new TextDecoder().decode(request.body) });
    };
    const credential = await present();
    expect(credential.status).toBe(201);
    const issued = await credential.json() as { credential: string; issuanceId: string };
    expect(issued.credential).toBe(fake.token);
    const report = await signed(`/v1/issuances/${issued.issuanceId}/revocation`, { result: 'confirmed' });
    expect(await report.json()).toMatchObject({ issuanceId: issued.issuanceId, revocation: { state: 'confirmed', actor: 'recipient' } });
    owner = false;
    expect((await present()).status).toBe(503);
    expect(await db.prepare('SELECT COUNT(*) AS n FROM verified_issuances').first()).toEqual({ n: 1 });
    owner = true;
    await change({ kind: 'policy_revoke', id: codePolicy });
    expect((await signed('/v1/requests', application)).status).toBe(403);
    const fresh = await signed('/v1/requests', { ...application, applicationId: 'fresh' });
    expect(await fresh.json()).toMatchObject({ status: 'pending' });
    const callsBeforeUnbind = calls.length;
    expect((await post('bindings/unbind', { bindingId: binding!.id })).status).toBe(204);
    expect(calls).toHaveLength(callsBeforeUnbind);
    expect(await db.prepare('SELECT unbound_by FROM github_installation_bindings').first()).toMatchObject({ unbound_by: 'human' });
    const callsBeforeRetry = calls.length;
    const deniedCredential = await present();
    expect(deniedCredential.status).toBe(403);
    expect(await deniedCredential.text()).not.toContain(fake.token);
    expect(calls).toHaveLength(callsBeforeRetry);
    expect(await db.prepare('SELECT count(*) AS n FROM verified_issuances').first()).toEqual({ n: 1 });
    expect(calls.filter(call => call.startsWith('DELETE https://api.github.com/applications/'))).toEqual(Array(2).fill(`DELETE https://api.github.com/applications/${githubUserConfig.clientId}/token`));
    const tables = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB '_cf_*'").all<{ name: string }>();
    const snapshot = JSON.stringify(await Promise.all(tables.results.map(row => db.prepare(`SELECT * FROM "${row.name}"`).all())));
    for (const secret of [userToken, fake.token, 'offline-binding-code', githubUserConfig.clientSecret]) expect(snapshot).not.toContain(secret);
    expect(blocked).toEqual([]);
  } finally { await runtime.dispose(); }
}, 30_000);
