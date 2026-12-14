import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, existsSync, rmSync, mkdirSync } from 'node:fs';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'vite';
import { Response as RuntimeResponse } from 'miniflare';

// Everything is synthetic and loopback-only. No inherited trust store or live Provider.
const build = spawnSync('cargo', ['build', '--offline', '--locked', '-p', 'mitomein'], { stdio: 'inherit' });
assert.equal(build.status, 0, 'CLI build failed');
const metadata = spawnSync('cargo', ['metadata', '--offline', '--locked', '--no-deps', '--format-version', '1'], { encoding: 'utf8' });
assert.equal(metadata.status, 0);
const executable = join(JSON.parse(metadata.stdout).target_directory, 'debug/mitomein');
const directory = mkdtempSync(join(tmpdir(), 'mitomein-cli-https-'));
const vite = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
const ca = readFileSync('fixtures/tls/ca.pem');
const token = 'synthetic-cli-https-private-token';
const requests = [];
const outbound = [];
const relayErrors = [];
let providerCalls = 0;
let runtime;
let child;
let origin;
const tls = createHttpsServer({ key: readFileSync('fixtures/tls/server-key.pem'), cert: readFileSync('fixtures/tls/server.pem') }, async (request, response) => {
  try {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    requests.push({ method: request.method, path: request.url, headers: request.headers, body: body.toString() });
    const result = await runtime.dispatchFetch(origin + request.url, {
      method: request.method, headers: request.headers, redirect: 'manual',
      ...(body.length ? { body } : {}),
    });
    const headers = Object.fromEntries(result.headers);
    const cookies = result.headers.getSetCookie();
    if (cookies.length) headers['set-cookie'] = cookies;
    response.writeHead(result.status, headers);
    response.end(Buffer.from(await result.arrayBuffer()));
  } catch (error) {
    relayErrors.push(error);
    response.writeHead(500).end();
  }
});
// Untrusted-CA scenarios intentionally fail before an HTTP request exists.
tls.on('tlsClientError', () => {});
try {
  tls.listen(0, '127.0.0.1');
  await once(tls, 'listening');
  // localhost may resolve to ::1 first; the Rust resolver also tries IPv4.
  origin = `https://localhost:${tls.address().port}`;
  const now = () => Math.floor(Date.now() / 1000);
  const { startWorkerd } = await vite.ssrLoadModule('/apps/broker/test/support/workerd.ts');
  const { applyD1Migrations } = await vite.ssrLoadModule('/apps/broker/test/support/migrations.ts');
  const { createFakeOp, createOpKey } = await vite.ssrLoadModule('/apps/broker/test/support/fake-op.ts');
  const { consoleConfig } = await vite.ssrLoadModule('/apps/broker/test/e2e/worker.ts');
  const config = { ...consoleConfig, consoleOrigin: origin };
  const op = createFakeOp(config, now(), await createOpKey('cli-https-op'), [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  runtime = await startWorkerd(new URL('../apps/broker/test/e2e/worker.ts', import.meta.url), {
    env: {
      DB: { type: 'd1', id: 'cli-https' },
      PUBLIC_ORIGIN: { type: 'text', value: origin },
      CLOCK: { type: 'fetcher', handler: () => RuntimeResponse.json(now()) },
      GITHUB: { type: 'fetcher', async handler(request) {
        return RuntimeResponse.json({ status: 'verified', value: await request.json() });
      } },
      GITHUB_APP_CLIENT_ID: { type: 'text', value: 'synthetic-cli-app' },
      GITHUB_APP_PRIVATE_KEY: { type: 'text', value: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() },
    },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin === config.issuer) {
        const response = await op.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers),
          ...(request.method === 'POST' ? { body: await request.text() } : {}) });
        return new RuntimeResponse(await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      if (request.url === 'https://api.github.com/app/installations/1/access_tokens' && request.method === 'POST') {
        providerCalls++;
        const body = await request.json();
        assert.deepEqual(body.repository_ids, [3]);
        return RuntimeResponse.json({ token, expires_at: new Date((now() + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
          repository_selection: 'selected', repositories: [{ id: 3 }], permissions: body.permissions }, { status: 201 });
      }
      outbound.push(request.url);
      throw new Error('External communication forbidden');
    } },
  });
  const db = await runtime.getD1Database('DB');
  await applyD1Migrations(db);
  await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', config.issuer, 'stable-subject').run();
  const capabilities = [{ resource: 'github:repository:3', operation: 'github:contents:write' }];
  await db.prepare('INSERT INTO delegation_permissions VALUES (?, ?, 1, ?, ?, ?, NULL)')
    .bind('dp', 'human', JSON.stringify({ capabilities }), 'synthetic-admin', now() + 1000).run();
  await db.prepare("INSERT INTO policy_versions VALUES ('pv', 'policy', 1, ?, ?, NULL)")
    .bind(JSON.stringify({ delegator: 'human', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 0,
      maxGrantDuration: 300, rules: capabilities.map(c => ({ ...c, effect: 'Permit' })) }), now() + 1000).run();
  await db.prepare("INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'admin', ?, ?, NULL)").bind(now() - 1, now() + 1000).run();
  const count = async table => (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first()).n;

  // A separate browser cookie jar, sent only by this helper, never by the CLI.
  const cookies = new Map();
  const browser = (path, body) => new Promise((accept, reject) => {
    const request = httpsRequest(origin + path, { ca, family: 4, method: body === undefined ? 'GET' : 'POST',
      headers: { Cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join('; '), Origin: origin,
        'Content-Type': 'application/json' } }, response => {
      for (const value of response.headers['set-cookie'] ?? []) {
        const [pair] = value.split(';');
        const index = pair.indexOf('=');
        cookies.set(pair.slice(0, index), pair.slice(index + 1));
      }
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => accept({ status: response.statusCode, headers: response.headers,
        json: () => JSON.parse(Buffer.concat(chunks).toString()) }));
      response.on('error', reject);
    });
    request.setTimeout(10000, () => request.destroy(new Error('Browser request timed out')));
    request.on('error', reject);
    request.end(body === undefined ? undefined : JSON.stringify(body));
  });
  const start = await browser('/v1/console/login');
  assert.equal(start.status, 302);
  const auth = await op.fetch(start.headers.location);
  assert.equal(auth.status, 302);
  const callback = await browser(new URL(auth.headers.get('location')).pathname + new URL(auth.headers.get('location')).search);
  assert.equal(callback.status, 302);

  async function run(name, changeConfig = () => {}, decision) {
    const scope = join(directory, name);
    mkdirSync(scope);
    const home = join(scope, 'home');
    mkdirSync(home);
    const marker = join(scope, 'marker');
    const runConfig = { brokerOrigin: origin, trustAnchorsFile: resolve('fixtures/tls/ca.pem'), label: `synthetic ${name}`,
      signatureLifetimeSeconds: 60, connectTimeoutSeconds: 2, requestTimeoutSeconds: 10,
      loginWaitSeconds: 30, approvalWaitSeconds: 0, approvalPollIntervalSeconds: 1, providerRevocation: 'not-requested' };
    changeConfig(runConfig);
    writeFileSync(join(scope, 'config.json'), JSON.stringify(runConfig));
    writeFileSync(join(scope, 'request.json'), JSON.stringify({ intent: 'offline HTTPS CLI', environment: 'offline',
      github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { contents: 'write' } }, grantDurationSeconds: 240 }));
    child = spawn(executable, ['run', '--config', join(scope, 'config.json'), '--request', join(scope, 'request.json'), '--',
      'sh', '-c', 'test "$GH_TOKEN" = "$1" && : > "$2"', 'synthetic-child', token, marker], {
      env: { PATH: process.env.PATH, HOME: home, XDG_RUNTIME_DIR: home, XDG_CONFIG_HOME: home, TMPDIR: home },
      stdio: ['ignore', 'pipe', 'pipe'], timeout: 45000,
    });
    const exit = once(child, 'exit');
    let stdout = '';
    let stderr = '';
    let answered = false;
    let decisionPromise;
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => {
      stderr += data;
      const match = /^Open: (.+)\nCode: ([A-Z0-9]{4}-[A-Z0-9]{4})\nExpires: ([0-9]+)\n/m.exec(stderr);
      if (!match || answered || !decision) return;
      answered = true;
      decisionPromise = (async () => {
        const url = new URL(match[1]);
        assert.equal(url.origin, origin);
        assert.ok(Number(match[3]) > now());
        const id = url.hash.slice('#cli-login='.length);
        assert.ok(id && url.hash.startsWith('#cli-login='));
        const detail = await browser(`/v1/console/cli-logins/${id}`);
        assert.equal(detail.status, 200);
        assert.equal(detail.json().label, runConfig.label);
        const response = await browser(`/v1/console/cli-logins/${id}/decision`, {
          decision, ...(decision === 'approve' ? { confirmationCode: match[2] } : {}),
        });
        assert.equal(response.status, 200);
      })();
      // Observe rejection immediately, then rethrow after child cleanup.
      decisionPromise.catch(() => child?.kill());
    });
    const [code, signal] = await exit;
    child = undefined;
    await decisionPromise;
    assert.equal(signal, null, 'CLI timed out or was killed');
    assert.equal(stdout, '', 'CLI must leave stdout to the child');
    assert.equal(stdout.includes(token) || stderr.includes(token), false);
    assert.deepEqual(readdirSync(home), [], 'CLI persisted data in temporary HOME/runtime/config/tmp');
    if (decision) {
      assert.ok(answered, 'CLI did not display pairing instructions');
      for (const prefix of ['Open:', 'Code:', 'Expires:']) assert.equal(stderr.split(prefix).length - 1, 1);
    }
    return { code, marker: existsSync(marker), stderr };
  }

  const approved = await run('approved', undefined, 'approve');
  assert.equal(approved.code, 0, approved.stderr);
  assert.equal(approved.marker, true);
  assert.equal(providerCalls, 1);
  assert.equal(await count('workload_sessions'), 1);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'cli_session_started'").first()).n, 1);
  const workload = await db.prepare('SELECT * FROM workload_sessions').first();
  const cli = await db.prepare("SELECT * FROM human_sessions WHERE kind = 'cli'").first();
  assert.equal(workload.human_session_id, cli.id);
  assert.ok(cli.revoked_at !== null, 'CLI session was not logged out');
  const begin = requests.find(r => r.path === '/v1/cli-logins');
  assert.deepEqual(JSON.parse(workload.public_key), JSON.parse(begin.body).publicKey);
  const login = await db.prepare('SELECT * FROM cli_logins').first();
  assert.equal(workload.key_thumbprint, login.key_thumbprint);
  const issuance = await db.prepare('SELECT * FROM issuances').first();
  assert.equal(issuance.revocation_actor, 'recipient');
  assert.equal(issuance.revocation_state, 'unknown');
  assert.ok(approved.stderr.includes('Provider での失効は要求していない'));
  assert.ok(approved.stderr.includes('ログアウトした'));

  const denied = await run('denied', undefined, 'deny');
  assert.equal(denied.code, 3, denied.stderr);
  assert.equal(denied.marker, false);
  assert.equal(await count('workload_sessions'), 1, 'denial created a session');
  assert.equal((await db.prepare("SELECT count(*) AS n FROM human_sessions WHERE kind = 'cli'").first()).n, 1);
  assert.equal(providerCalls, 1);
  const beforeUntrusted = requests.length;
  const untrusted = await run('untrusted', c => { c.trustAnchorsFile = resolve('fixtures/tls/unrelated-ca.pem'); });
  assert.equal(untrusted.code, 3, untrusted.stderr);
  assert.equal(untrusted.marker, false);
  assert.equal(requests.length, beforeUntrusted, 'untrusted TLS delivered an HTTP request');
  const invalid = await run('invalid', c => { delete c.loginWaitSeconds; });
  assert.equal(invalid.code, 2, invalid.stderr);
  assert.equal(invalid.marker, false);
  assert.equal(requests.length, beforeUntrusted, 'invalid settings delivered an HTTP request');

  // Scan every application table, including audit data, for the synthetic credential.
  const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'").all()).results;
  for (const { name } of tables) {
    const rows = await db.prepare(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all();
    assert.equal(JSON.stringify(rows).includes(token), false, `credential persisted in ${name}`);
  }
  for (const request of requests.filter(r => !r.path.startsWith('/v1/console/'))) {
    assert.equal(request.headers.cookie, undefined, 'CLI sent browser cookies');
  }
  assert.deepEqual(outbound, []);
  assert.deepEqual(relayErrors, []);
  console.log('Real CLI HTTPS acceptance passed: Permit/child/logout, denial, untrusted CA, invalid config, no persisted credential or session key files.');
} finally {
  child?.kill();
  tls.closeAllConnections();
  await new Promise(resolve => tls.close(resolve));
  await runtime?.dispose();
  await vite.close();
  rmSync(directory, { recursive: true, force: true });
}
