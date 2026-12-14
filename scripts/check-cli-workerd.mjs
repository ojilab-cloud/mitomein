import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { createServer } from 'vite';
import { Response as RuntimeResponse } from 'miniflare';

// No shell, live credentials, persisted D1, production entry, or network transport.
const build = spawnSync('cargo', ['build', '--offline', '--locked', '-p', 'mitomein', '--example', 'broker-driver'], { stdio: 'inherit' });
assert.equal(build.status, 0, 'Rust driver build failed');
const metadata = spawnSync('cargo', ['metadata', '--offline', '--locked', '--no-deps', '--format-version', '1'], { encoding: 'utf8' });
assert.equal(metadata.status, 0);
const executable = join(JSON.parse(metadata.stdout).target_directory, 'debug/examples/broker-driver');
const directory = mkdtempSync(join(tmpdir(), 'mitomein-cli-workerd-'));
const server = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
let runtime;
let child;
const token = 'synthetic-cli-workerd-private-token';
const now = 1800000000;
const origin = 'https://broker.test';
const stdout = [];
const responses = [];
const requests = [];
const outbound = [];
let providerCalls = 0;
try {
  const { startWorkerd } = await server.ssrLoadModule('/apps/broker/test/support/workerd.ts');
  const { applyD1Migrations } = await server.ssrLoadModule('/apps/broker/test/support/migrations.ts');
  const { createFakeOp, createOpKey } = await server.ssrLoadModule('/apps/broker/test/support/fake-op.ts');
  const { consoleConfig } = await server.ssrLoadModule('/apps/broker/test/e2e/worker.ts');
  const { createSigner } = await server.ssrLoadModule('/apps/broker/test/support/signer.ts');
  const logoutSigner = await createSigner();
  const op = createFakeOp(consoleConfig, now, await createOpKey('cli-op'),
    [`${origin}/v1/console/callback`, `${origin}/v1/cli-logins/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  runtime = await startWorkerd(new URL('../apps/broker/test/e2e/worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'cli-workerd' },
      CLOCK: { type: 'fetcher', handler: () => RuntimeResponse.json(now) },
      GITHUB: { type: 'fetcher', async handler(request) {
        return RuntimeResponse.json({ status: 'verified', value: await request.json() });
      } },
      GITHUB_APP_CLIENT_ID: { type: 'text', value: 'synthetic-cli-app' },
      GITHUB_APP_PRIVATE_KEY: { type: 'text', value: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() },
    },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin === consoleConfig.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      if (request.url === 'https://api.github.com/app/installations/1/access_tokens' && request.method === 'POST') {
        providerCalls++;
        const body = await request.json();
        assert.deepEqual(body.repository_ids, [3]);
        return RuntimeResponse.json({ token, expires_at: new Date((now + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
          repository_selection: 'selected', repositories: [{ id: 3 }], permissions: body.permissions }, { status: 201 });
      }
      outbound.push(request.url);
      throw new Error('External communication forbidden');
    } },
  });
  child = spawn(executable, [], { stdio: ['pipe', 'pipe', 'pipe'], timeout: 60000 });
  const exit = once(child, 'exit');
  let stderr = '';
  child.stderr.on('data', data => { stderr += data; });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const next = async () => {
    const line = await lines.next();
    assert.equal(line.done, false, `driver exited: ${stderr}`);
    stdout.push(line.value);
    return JSON.parse(line.value);
  };
  const send = value => child.stdin.write(`${JSON.stringify(value)}\n`);
  const ready = await next();
  assert.equal(ready.type, 'ready');
  const db = await runtime.getD1Database('DB');
  await applyD1Migrations(db);
  await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
  const capabilities = ['contents', 'workflows'].map(name => ({ resource: 'github:repository:3', operation: `github:${name}:write` }));
  await db.prepare('INSERT INTO delegation_permissions VALUES (?, ?, 1, ?, ?, ?, NULL)')
    .bind('dp', 'human', JSON.stringify({ capabilities }), 'synthetic-admin', now + 1000).run();
  await db.prepare("INSERT INTO policy_versions VALUES ('pv', 'policy', 1, ?, ?, NULL)")
    .bind(JSON.stringify({ delegator: 'human', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 0,
      maxGrantDuration: 300, rules: capabilities.map(c => ({ ...c, effect: 'Permit' })) }), now + 1000).run();
  await db.prepare("INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'admin', ?, ?, NULL)").bind(now - 1, now + 1000).run();
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  send({ now, origin, signatureLifetime: 60, verifier, challenge });
  const dispatch = (path, init = {}) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
  const count = async table => (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first()).n;
  const noIssuance = async () => {
    assert.equal(await count('grants'), 0);
    assert.equal(await count('issuances'), 0);
    assert.equal(providerCalls, 0);
  };
  const relayLogin = async (message, expected) => {
    assert.equal(message.type, 'http');
    assert.equal(new URL(message.url).origin, origin);
    const response = await runtime.dispatchFetch(message.url, { method: message.method,
      headers: Object.fromEntries(message.headers), redirect: 'manual',
      body: Buffer.from(message.body, 'base64url') });
    assert.equal(response.status, expected);
    const body = await response.text();
    send({ status: response.status, contentType: response.headers.get('content-type'), body: Buffer.from(body).toString('base64url') });
    return JSON.parse(body);
  };
  const browser = async authorizationUrl => {
    const start = await runtime.dispatchFetch(authorizationUrl, { redirect: 'manual' });
    assert.equal(start.status, 302);
    const auth = await op.fetch(start.headers.get('location'));
    assert.equal(auth.status, 302);
    const callback = await runtime.dispatchFetch(auth.headers.get('location'), { redirect: 'manual',
      headers: { Cookie: start.headers.get('set-cookie').split(';')[0] } });
    assert.equal(callback.status, 302);
    return new URL(callback.headers.get('location'));
  };
  assert.equal(await count('workload_sessions'), 0);
  const beginMessage = await next();
  const beginBody = JSON.parse(Buffer.from(beginMessage.body, 'base64url'));
  assert.deepEqual(beginBody.publicKey, ready.publicJwk);
  const started = await relayLogin(beginMessage, 201);
  await noIssuance();
  assert.equal(await count('workload_sessions'), 0);
  const browserMessage = await next();
  assert.equal(browserMessage.type, 'browser');
  assert.equal(browserMessage.url, started.authorizationUrl);
  const loopback = await browser(browserMessage.url);
  assert.equal(loopback.origin, new URL(beginBody.redirectUri).origin);
  const reached = await fetch(loopback, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
  assert.equal(reached.status, 200);
  assert.equal(reached.headers.get('cache-control'), 'no-store');
  assert.equal(reached.headers.get('referrer-policy'), 'no-referrer');
  const loginCallback = await next();
  assert.equal(loginCallback.type, 'callback');
  assert.equal(loginCallback.loginId, started.loginId);
  assert.equal(loginCallback.code, loopback.searchParams.get('code'));
  await noIssuance();
  assert.equal(await count('workload_sessions'), 0);
  // Obtain a second authorized procedure's code through the fake OP, not SQL.
  const { kty, alg, pub } = logoutSigner.publicJwk;
  const otherBody = JSON.stringify({ publicKey: { kty, alg, pub }, redirectUri: beginBody.redirectUri, codeChallenge: challenge });
  const otherSigned = await logoutSigner.sign(now, { method: 'POST', url: origin + '/v1/cli-logins', body: otherBody, nonce: 'other-login' });
  otherSigned.headers.set('content-type', 'application/json');
  const otherBegin = await dispatch('/v1/cli-logins', { method: 'POST', headers: Object.fromEntries(otherSigned.headers), body: otherBody });
  assert.equal(otherBegin.status, 201);
  const otherStarted = await otherBegin.json();
  const otherCallback = await browser(otherStarted.authorizationUrl);
  const exchangeBody = { loginId: started.loginId, code: loginCallback.code, verifier };
  for (const invalid of [
    { wrongKey: true, body: exchangeBody },
    { body: { ...exchangeBody, verifier: 'x'.repeat(43) } },
    { body: { ...exchangeBody, code: otherCallback.searchParams.get('code') } },
  ]) {
    send({ op: 'invalid', ...invalid });
    await relayLogin(await next(), 401);
    assert.equal((await next()).type, 'invalid-result');
    assert.equal(await count('workload_sessions'), 0);
    assert.equal(await count('human_sessions'), 0);
    await noIssuance();
  }
  send({ op: 'redeem' });
  const established = await relayLogin(await next(), 201);
  assert.equal((await next()).type, 'login-result');
  assert.equal(await count('workload_sessions'), 1);
  assert.equal(await count('human_sessions'), 1);
  const stored = await db.prepare('SELECT * FROM workload_sessions WHERE id = ?').bind(established.workloadSessionId).first();
  assert.equal(stored.key_thumbprint, ready.keyId);
  assert.deepEqual(JSON.parse(stored.public_key), ready.publicJwk);
  assert.equal(await count('audit_events'), 1);
  await noIssuance();
  // A second Workload Session shares the driver's CLI Human Session; its logout
  // must also stop the driver's already-approved acquisition.
  await db.prepare("INSERT INTO workload_sessions VALUES ('logout-ws', ?, ?, ?, 'ml-dsa-65', ?, NULL)")
    .bind(established.humanSessionId, JSON.stringify(logoutSigner.publicJwk), logoutSigner.keyId, now + 1000).run();
  const start = await dispatch('/v1/console/login');
  assert.equal(start.status, 302);
  const auth = await op.fetch(start.headers.get('location'));
  assert.equal(auth.status, 302);
  const callback = await runtime.dispatchFetch(auth.headers.get('location'), { redirect: 'manual',
    headers: { Cookie: start.headers.get('set-cookie').split(';')[0] } });
  assert.equal(callback.status, 302);
  const cookie = callback.headers.getSetCookie().find(v => v.startsWith('__Host-mitomein-session=')).split(';')[0];
  const decide = async (request, action) => {
    const response = await dispatch(`/v1/console/requests/${request.requestId}/decision`, { method: 'POST',
      headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, contentHash: request.contentHash }) });
    assert.equal(response.status, 200);
  };
  const submission = (key, workflow = false, denied = false) => ({ idempotencyKey: key, intent: 'synthetic CLI workerd', environment: 'offline',
    github: { installationId: 1, organizationId: 2, repositoryIds: [denied ? 4 : 3],
      permissions: workflow ? { contents: 'write', workflows: 'write' } : { contents: 'write' } }, grantDurationSeconds: 240 });
  const logoutSession = async () => {
    const signed = await logoutSigner.sign(now, { method: 'POST', url: origin + '/v1/session/logout',
      body: '{}', nonce: 'logout' });
    const response = await dispatch('/v1/session/logout', { method: 'POST', headers: Object.fromEntries(signed.headers), body: '{}' });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { humanSessionId: established.humanSessionId });
  };
  let currentRequest;
  const command = async (input, options = {}) => {
    send(input);
    let lost = false;
    for (;;) {
      const message = await next();
      if (message.type === 'result') {
        if (!['flow', 'acquire'].includes(input.op)) assert.match(message.debug, /^Ok\(/, 'Rust client rejected Broker response');
        return message;
      }
      assert.equal(message.type, 'http');
      const path = new URL(message.url).pathname;
      assert.equal(new URL(message.url).origin, origin);
      requests.push({ path, body: message.body === null ? null : JSON.parse(Buffer.from(message.body, 'base64url')) });
      const relay = () => runtime.dispatchFetch(message.url, { method: message.method,
        headers: Object.fromEntries(message.headers), redirect: 'manual',
        ...(message.body === null ? {} : { body: Buffer.from(message.body, 'base64url') }) });
      let response;
      if (options.replay && path === '/v1/session') {
        const copies = await Promise.all(Array.from({ length: 8 }, relay));
        assert.equal(copies.filter(r => r.status === 200).length, 1);
        assert.equal(copies.filter(r => r.status === 409).length, 7);
        response = copies.find(r => r.status === 200);
      } else response = await relay();
      const body = await response.text();
      const parsed = JSON.parse(body);
      responses.push({ path, status: response.status, body: parsed });
      if (path === '/v1/requests' && response.status === 201) currentRequest = parsed;
      if (options.decision && path === '/v1/requests' && response.status === 201) await decide(parsed, options.decision);
      if (options.logout && path === '/v1/requests' && response.status === 201) await logoutSession();
      if (options.loseAcquire && path.endsWith('/credentials') && !lost) {
        assert.equal(response.status, 201);
        lost = true;
        send({ lost: true });
      } else send({ status: response.status, contentType: response.headers.get('content-type'), body: Buffer.from(body).toString('base64url') });
    }
  };
  const last = () => responses.at(-1);
  const sessionsBeforeReplay = await count('workload_sessions');
  await command({ op: 'invalid', body: exchangeBody });
  assert.equal(last().status, 401);
  assert.equal(await count('workload_sessions'), sessionsBeforeReplay);
  await noIssuance();
  await command({ op: 'session' }, { replay: true });
  assert.equal(last().status, 200);
  assert.deepEqual(last().body, { workloadSessionId: established.workloadSessionId,
    humanSessionId: established.humanSessionId, humanId: 'human', keyThumbprint: ready.keyId });
  const permitMarker = join(directory, 'permit');
  let result = await command({ op: 'flow', submission: submission('permit'), marker: permitMarker });
  assert.equal(result.started, true);
  assert.equal(result.revokes, 1);
  assert.equal(existsSync(permitMarker), true);
  const permitId = currentRequest.requestId;
  await command({ op: 'grant', id: permitId });
  assert.equal(last().status, 200);
  assert.equal(last().body.issuances[0].revocation.actor, 'recipient');
  assert.equal(last().body.issuances[0].revocation.state, 'confirmed');
  const approvedMarker = join(directory, 'approved');
  result = await command({ op: 'flow', submission: submission('approved', true), marker: approvedMarker }, { decision: 'approve' });
  assert.equal(result.started, true);
  assert.equal(result.revokes, 1);
  assert.equal(existsSync(approvedMarker), true);
  const approvedId = currentRequest.requestId;
  await command({ op: 'acquire', id: approvedId, acquisitionId: 'second-approved' });
  assert.equal(last().status, 409);
  const rejectedMarker = join(directory, 'rejected');
  result = await command({ op: 'flow', submission: submission('rejected', true), marker: rejectedMarker }, { decision: 'reject' });
  assert.equal(result.started, false);
  assert.equal(result.revokes, 0);
  assert.equal(existsSync(rejectedMarker), false);
  const denyMarker = join(directory, 'denied');
  result = await command({ op: 'flow', submission: submission('denied', false, true), marker: denyMarker });
  assert.equal(result.started, false);
  assert.equal(existsSync(denyMarker), false);
  await command({ op: 'create', submission: submission('cancel', true) });
  const cancelId = currentRequest.requestId;
  await command({ op: 'get', id: cancelId });
  assert.equal(last().status, 200);
  assert.equal(last().body.state, 'pending');
  await command({ op: 'cancel', id: cancelId });
  assert.equal(last().status, 200);
  assert.equal(last().body.state, 'cancelled');
  const before = await count('issuances');
  const callsBefore = providerCalls;
  const offset = requests.length;
  const lostMarker = join(directory, 'lost');
  result = await command({ op: 'flow', submission: submission('lost'), marker: lostMarker }, { loseAcquire: true });
  assert.equal(result.started, false);
  assert.equal(result.revokes, 0);
  assert.equal(existsSync(lostMarker), false);
  const acquisitions = requests.slice(offset).filter(r => r.path.endsWith('/credentials'));
  assert.equal(acquisitions.length, 2);
  assert.deepEqual(acquisitions[0].body, acquisitions[1].body);
  assert.equal(await count('issuances'), before + 1);
  assert.equal(providerCalls, callsBefore + 1);
  assert.equal(last().status, 409);
  assert.equal(last().body.state, 'delivered');
  assert.match(result.debug, /acquisition: Some\(Issuance\(/);
  const logoutMarker = join(directory, 'logout');
  const beforeLogout = await count('issuances');
  const callsBeforeLogout = providerCalls;
  result = await command({ op: 'flow', submission: submission('logout'), marker: logoutMarker }, { logout: true });
  assert.equal(last().status, 401);
  assert.equal(last().path.endsWith('/credentials'), true);
  assert.equal(result.started, false);
  assert.equal(result.revokes, 0);
  assert.equal(existsSync(logoutMarker), false);
  assert.equal(await count('issuances'), beforeLogout);
  assert.equal(providerCalls, callsBeforeLogout);
  await command({ op: 'acquire', id: permitId, acquisitionId: 'after-logout' });
  assert.equal(last().status, 401);
  send({ op: 'exit' });
  const [code] = await exit;
  assert.equal(code, 0, stderr);
  assert.equal(stderr.includes(token), false);
  // Inspect every user table, not just the issuance and audit projections.
  const tables = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'").all();
  for (const { name } of tables.results) {
    const rows = await db.prepare(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all();
    assert.equal(JSON.stringify(rows.results).includes(token), false, `token in D1 ${name}`);
  }
  assert.equal(stdout.join('\n').includes(token), false, 'token in driver stdout');
  assert.equal(JSON.stringify(requests).includes(token), false, 'token in decoded driver request bodies');
  for (const response of responses) {
    if (response.status === 201 && response.path.endsWith('/credentials')) {
      assert.equal(response.body.token, token);
    } else assert.equal(JSON.stringify(response).includes(token), false, 'token outside delivery');
  }
  assert.equal((await dispatch('/__network-probe')).status, 502);
  assert.deepEqual(outbound, ['https://not-allowed.test/']);
  console.log('CLI/workerd: fresh Rust login key, fake OP, real loopback callback, atomic session creation, wrong key/verifier/procedure and used-code rejection, no Grant or issuance at login, Rust signatures, Permit execution, Console approval/rejection, cancellation, replay, lost delivery, signed logout acquisition rejection, and token non-disclosure passed (offline synthetic fixtures).');
} finally {
  child?.kill();
  await runtime?.dispose();
  await server.close();
  rmSync(directory, { recursive: true, force: true });
}
