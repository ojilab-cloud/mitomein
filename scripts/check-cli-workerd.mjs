import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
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
const server = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
let runtime;
let child;
let now = 1800000000;
const origin = 'https://broker.test';
const outbound = [];
try {
  const { startWorkerd } = await server.ssrLoadModule('/apps/broker/test/support/workerd.ts');
  const { applyD1Migrations } = await server.ssrLoadModule('/apps/broker/test/support/migrations.ts');
  const { createFakeOp, createOpKey } = await server.ssrLoadModule('/apps/broker/test/support/fake-op.ts');
  const { consoleConfig } = await server.ssrLoadModule('/apps/broker/test/e2e/worker.ts');
  const { createSigner } = await server.ssrLoadModule('/apps/broker/test/support/signer.ts');
  const op = createFakeOp(consoleConfig, now, await createOpKey('cli-op'),
    [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  runtime = await startWorkerd(new URL('../apps/broker/test/e2e/worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'cli-workerd' },
      CLOCK: { type: 'fetcher', handler: () => RuntimeResponse.json(now) },
    },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin === consoleConfig.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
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
    return JSON.parse(line.value);
  };
  const send = value => child.stdin.write(`${JSON.stringify(value)}\n`);
  const ready = await next();
  assert.equal(ready.type, 'ready');
  const db = await runtime.getD1Database('DB');
  await applyD1Migrations(db);
  await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', consoleConfig.issuer, 'stable-subject').run();
  send({ now, origin, signatureLifetime: 60 });
  const dispatch = (path, init = {}) => runtime.dispatchFetch(origin + path, { ...init, redirect: 'manual' });
  const count = async table => (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first()).n;
  const noIssuance = async () => {
    assert.equal(await count('verified_issuances'), 0);
  };
  const relayLogin = async (message, expected) => {
    assert.equal(message.type, 'http');
    assert.equal(new URL(message.url).origin, origin);
    assert.equal(message.headers.some(([name]) => name.toLowerCase() === 'cookie'), false);
    const response = await runtime.dispatchFetch(message.url, { method: message.method,
      headers: Object.fromEntries(message.headers), redirect: 'manual',
      body: Buffer.from(message.body, 'base64url') });
    assert.equal(response.status, expected);
    const body = await response.text();
    send({ status: response.status, contentType: response.headers.get('content-type'),
      retryAfterSeconds: response.headers.has('retry-after') ? Number(response.headers.get('retry-after')) : null,
      body: Buffer.from(body).toString('base64url') });
    return JSON.parse(body);
  };
  // This browser owns its cookie jar. Rust's transport never receives cookies.
  const consoleCookies = new Map();
  const rememberCookies = response => {
    for (const value of response.headers.getSetCookie()) {
      const [pair] = value.split(';');
      const index = pair.indexOf('=');
      consoleCookies.set(pair.slice(0, index), pair.slice(index + 1));
    }
  };
  const cookieHeader = () => [...consoleCookies].map(([key, value]) => `${key}=${value}`).join('; ');
  const start = await dispatch('/v1/console/login');
  assert.equal(start.status, 302);
  rememberCookies(start);
  const auth = await op.fetch(start.headers.get('location'));
  assert.equal(auth.status, 302);
  const callback = await runtime.dispatchFetch(auth.headers.get('location'), { redirect: 'manual',
    headers: { Cookie: cookieHeader() } });
  assert.equal(callback.status, 302);
  rememberCookies(callback);
  const cookie = cookieHeader();
  const consoleRequest = (path, body, headers = {}) => dispatch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json', ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const decision = (login, body, headers) => consoleRequest(`/v1/console/cli-logins/${login.loginId}/decision`, body, headers);
  let nonce = 0;
  const signed = async (signer, path, body) => {
    const text = JSON.stringify(body);
    const signature = await signer.sign(now, { method: 'POST', url: origin + path, body: text, nonce: `pair-${nonce++}` });
    signature.headers.set('content-type', 'application/json');
    return dispatch(path, { method: 'POST', headers: Object.fromEntries(signature.headers), body: text });
  };
  const begin = async signer => {
    const { kty, alg, pub } = signer.publicJwk;
    const response = await signed(signer, '/v1/cli-logins', { publicKey: { kty, alg, pub }, label: 'other terminal' });
    assert.equal(response.status, 201);
    return response.json();
  };
  const pollPath = login => `/v1/cli-logins/${login.loginId}/session`;
  const sessions = async () => ({ cli: (await db.prepare("SELECT count(*) AS n FROM human_sessions WHERE kind = 'cli'").first()).n,
    workload: await count('workload_sessions') });
  assert.deepEqual(await sessions(), { cli: 0, workload: 0 });
  const beginMessage = await next();
  assert.equal(new URL(beginMessage.url).pathname, '/v1/cli-logins');
  const beginBody = JSON.parse(Buffer.from(beginMessage.body, 'base64url'));
  assert.deepEqual(beginBody, { publicKey: ready.publicJwk, label: 'synthetic SSH terminal' });
  const started = await relayLogin(beginMessage, 201);
  const pairing = await next();
  assert.equal(pairing.type, 'pairing');
  assert.equal(pairing.url, `${origin}/#cli-login=${started.loginId}`);
  assert.equal(pairing.confirmationCode, started.confirmationCode);
  const detailPath = `/v1/console/cli-logins/${started.loginId}`;
  assert.equal((await dispatch(detailPath)).status, 401);
  const detail = await consoleRequest(detailPath);
  assert.equal(detail.status, 200);
  assert.equal((await detail.json()).label, beginBody.label);
  assert.equal((await decision(started, { decision: 'approve', confirmationCode: started.confirmationCode }, { Origin: 'https://attacker.test' })).status, 403);
  const rawRustPoll = async (login, expected, wrongKey = false) => {
    send({ op: 'invalid', path: pollPath(login), body: {}, expected, wrongKey });
    const message = await next();
    assert.equal(message.headers.some(([name]) => name.toLowerCase() === 'cookie'), false);
    await relayLogin(message, expected);
    assert.equal((await next()).type, 'invalid-result');
  };
  await rawRustPoll(started, 401, true);
  const otherSigner = await createSigner();
  const other = await begin(otherSigner);
  // A valid signature for the first procedure cannot establish another intent.
  await rawRustPoll(other, 401);
  assert.equal((await decision(other, { decision: 'approve', confirmationCode: started.confirmationCode })).status, 422);
  assert.equal((await decision(other, { decision: 'deny' })).status, 200);
  assert.equal((await signed(otherSigner, pollPath(other), {})).status, 401);
  const locked = await begin(otherSigner);
  for (let i = 0; i < 5; i++) {
    assert.equal((await decision(locked, { decision: 'approve', confirmationCode: '!!!!-!!!!' })).status, 422);
  }
  assert.equal((await decision(locked, { decision: 'approve', confirmationCode: locked.confirmationCode })).status, 404);
  assert.equal((await signed(otherSigner, pollPath(locked), {})).status, 401);
  const expired = await begin(otherSigner);
  assert.deepEqual(await sessions(), { cli: 0, workload: 0 });
  await noIssuance();
  // Let the real LoginClient observe pending, then enforce Retry-After on an
  // immediate second request. Only the sleeper advances the shared test clock.
  await rawRustPoll(started, 202);
  send({ op: 'redeem' });
  const limited = await next();
  const limitedResponse = await runtime.dispatchFetch(limited.url, { method: limited.method,
    headers: Object.fromEntries(limited.headers), body: Buffer.from(limited.body, 'base64url'), redirect: 'manual' });
  assert.equal(limitedResponse.status, 429);
  assert.equal(limitedResponse.headers.get('retry-after'), '5');
  const limitedBody = await limitedResponse.text();
  send({ status: limitedResponse.status, contentType: limitedResponse.headers.get('content-type'),
    retryAfterSeconds: Number(limitedResponse.headers.get('retry-after')), body: Buffer.from(limitedBody).toString('base64url') });
  const rateLimitSleep = await next();
  assert.equal(rateLimitSleep.type, 'sleep');
  assert.equal(rateLimitSleep.seconds, 5);
  now += rateLimitSleep.seconds;
  send({ now });
  const pending = await relayLogin(await next(), 202);
  assert.deepEqual(pending, { status: 'pending', retryAfterSeconds: 5 });
  const sleep = await next();
  assert.equal(sleep.type, 'sleep');
  assert.equal(sleep.seconds, 5);
  assert.equal((await decision(started, { decision: 'approve', confirmationCode: started.confirmationCode.toLowerCase().replace('-', '') })).status, 200);
  assert.equal((await consoleRequest(detailPath)).status, 404);
  assert.equal((await decision(started, { decision: 'deny' })).status, 409);
  assert.deepEqual(await sessions(), { cli: 0, workload: 0 });
  await noIssuance();
  now += sleep.seconds;
  send({ now });
  const established = await relayLogin(await next(), 201);
  assert.equal((await next()).type, 'login-result');
  assert.deepEqual(await sessions(), { cli: 1, workload: 1 });
  const stored = await db.prepare('SELECT * FROM workload_sessions WHERE id = ?').bind(established.workloadSessionId).first();
  assert.equal(stored.key_thumbprint, ready.keyId);
  assert.deepEqual(JSON.parse(stored.public_key), ready.publicJwk);
  assert.equal(stored.human_session_id, established.humanSessionId);
  const intent = await db.prepare('SELECT * FROM cli_logins WHERE id = ?').bind(started.loginId).first();
  assert.equal(intent.human_id, 'human');
  assert.equal(intent.workload_session_id, established.workloadSessionId);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'cli_session_started'").first()).n, 1);
  await noIssuance();
  const ok = async () => {
    const result = await next();
    assert.equal(result.type, 'result');
    assert.match(result.debug, /^Ok\(/, 'Rust client rejected Broker response');
  };
  const sessionsBeforeReplay = await count('workload_sessions');
  send({ op: 'invalid', path: pollPath(started), body: {}, expected: 409 });
  await relayLogin(await next(), 409);
  await ok();
  assert.equal(await count('workload_sessions'), sessionsBeforeReplay);
  await noIssuance();
  now += 120;
  assert.equal((await signed(otherSigner, pollPath(expired), {})).status, 401);
  assert.equal((await decision(expired, { decision: 'approve', confirmationCode: expired.confirmationCode })).status, 404);
  assert.equal(await count('workload_sessions'), sessionsBeforeReplay);
  await noIssuance();
  send({ op: 'clock', now });
  await ok();
  send({ op: 'session' });
  const message = await next();
  assert.equal(message.url, `${origin}/v1/session`);
  assert.equal(message.body, null);
  assert.equal(message.headers.some(([name]) => name.toLowerCase() === 'cookie'), false);
  const copies = await Promise.all(Array.from({ length: 8 }, () => dispatch('/v1/session', {
    method: message.method, headers: Object.fromEntries(message.headers),
  })));
  assert.equal(copies.filter(r => r.status === 409).length, 7);
  const response = copies.find(r => r.status === 200);
  assert.ok(response, 'exactly one signed session request must succeed');
  const body = await response.text();
  send({ status: 200, contentType: response.headers.get('content-type'), body: Buffer.from(body).toString('base64url') });
  await ok();
  assert.deepEqual(JSON.parse(body), { workloadSessionId: established.workloadSessionId,
    humanSessionId: established.humanSessionId, humanId: 'human', keyThumbprint: ready.keyId,
    expiresAt: established.expiresAt });
  send({ op: 'exit' });
  const [code] = await exit;
  assert.equal(code, 0, stderr);
  // Inspect every user table, not just the issuance and audit projections.
  const tables = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'").all();
  for (const { name } of tables.results) {
    const rows = await db.prepare(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all();
    const serialized = JSON.stringify(rows.results);
    for (const login of [started, other, locked, expired]) {
      assert.equal(serialized.includes(login.confirmationCode), false, `confirmation code in D1 ${name}`);
      assert.equal(serialized.includes(login.confirmationCode.replace('-', '')), false, `normalized confirmation code in D1 ${name}`);
    }
  }
  assert.equal((await dispatch('/__network-probe')).status, 502);
  assert.deepEqual(outbound, ['https://not-allowed.test/']);
  console.log('CLI/workerd: fresh Rust login key, fake OP, separate Console cookie jar, signed bounded pairing polls, atomic session creation, wrong key/intent, denial, code lock, expiry and consumed-intent rejection, no issuance at login, Rust signatures and concurrent replay rejection passed (offline synthetic fixtures).');
} finally {
  child?.kill();
  await runtime?.dispose();
  await server.close();
}
