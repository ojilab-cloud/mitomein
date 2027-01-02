import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, rmSync, mkdirSync, statSync } from 'node:fs';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { createServer } from 'vite';
import { Response as RuntimeResponse } from 'miniflare';
import { seedCliDelegation } from './cli-delegation-fixture.mjs';

function buildCliExecutable() {
  const build = spawnSync('cargo', ['build', '--offline', '--locked', '-p', 'mitomein'], { stdio: 'inherit' });
  assert.equal(build.status, 0, 'CLI build failed');
  const metadata = spawnSync('cargo', ['metadata', '--offline', '--locked', '--no-deps', '--format-version', '1'], { encoding: 'utf8' });
  assert.equal(metadata.status, 0);
  return join(JSON.parse(metadata.stdout).target_directory, 'debug/mitomein');
}

// Recipient revocation uses the CLI's real GitHub endpoint. Isolate every test
// that delivers a token, not just the standard adapter. Never mount host HOME.
export function isolatedCli() {
  if (process.argv[2] !== '--isolated-network') {
    const executable = buildCliExecutable();
    assert.notEqual(process.getuid(), 0, 'run this test as a non-root host user');
    const script = basename(process.argv[1]);
    const mounts = ['scripts', 'apps/broker', 'packages', 'fixtures', 'node_modules',
      'package.json', 'tsconfig.json', 'tsconfig.base.json'].flatMap(path => [
      '--mount', `type=bind,src=${resolve(path)},dst=/project/${path},readonly`,
    ]);
    if (script === 'check-cli-git.mjs') {
      const gh = spawnSync('which', ['gh'], { encoding: 'utf8' });
      assert.equal(gh.status, 0, 'gh must be installed');
      mounts.push('--mount', `type=bind,src=${gh.stdout.trim()},dst=/usr/local/bin/gh,readonly`);
    }
    const result = spawnSync('docker', ['run', '--rm', '--init', '--network', 'none',
      '--user', `${process.getuid()}:${process.getgid()}`, '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/tmp:rw,exec,mode=1777',
      ...mounts, '--mount', `type=bind,src=${executable},dst=/mitomein,readonly`,
      '--workdir', '/project', '--env', 'HOME=/tmp', '--env', 'CI=true',
      'node:24.24.0-trixie@sha256:d1ad65ef0c4244223de9fb5fb5752cf756231585484fd1de67e1d66e156ca4c5',
      'node', `scripts/${script}`, '--isolated-network'], { stdio: 'inherit' });
    assert.equal(result.error, undefined, 'Docker is required; this test cannot be skipped');
    assert.equal(result.status, 0, `isolated ${script} failed`);
    process.exit(0);
  }
  assert.notEqual(process.getuid(), 0, 'isolated test must remain non-root');
  const status = readFileSync('/proc/self/status', 'utf8');
  assert.match(status, /^CapEff:\s+0+$/m, 'isolated test must have no effective capabilities');
  assert.match(status, /^NoNewPrivs:\s+1$/m, 'isolated test must not gain privileges');
  const interfaces = readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2).filter(line => line.includes(':'));
  assert.deepEqual(interfaces.map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');
  return '/mitomein';
}

export async function createCliHttpsHarness({ assets, cliSessionMaxHours, executable = buildCliExecutable() } = {}) {
  const githubPermissions = { metadata: 'read', contents: 'read' };
  const directory = mkdtempSync(join(tmpdir(), 'mitomein-cli-https-'));
  const children = new Set();
  const vite = await createServer({ configFile: false, cacheDir: join(directory, 'vite-cache'),
    server: { middlewareMode: true, hmr: false }, appType: 'custom' });
  const ca = readFileSync('fixtures/tls/ca.pem');
  const token = 'synthetic-cli-https-private-token';
  const requests = [];
  const outbound = [];
  const relayErrors = [];
  const outputs = [];
  const confirmationCodes = [];
  let providerCalls = 0;
  let offset = 0;
  let runtime;
  let origin;
  const now = () => Math.floor(Date.now() / 1000) + offset;
  const tls = createHttpsServer({ key: readFileSync('fixtures/tls/server-key.pem'), cert: readFileSync('fixtures/tls/server.pem') }, async (request, response) => {
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      requests.push({ method: request.method, path: request.url, headers: request.headers, body: body.toString() });
      // dispatchFetch/undici drops Content-Length: 0 from GETs before workerd
      // sees them, so check the actual HTTPS headers before relaying.
      if (request.method === 'GET') {
        assert.equal(request.headers['content-length'], undefined, 'GET must have no body framing');
        assert.equal(request.headers['transfer-encoding'], undefined, 'GET must have no body framing');
      }
      const result = await runtime.dispatchFetch(origin + request.url, {
        method: request.method, headers: request.headers, redirect: 'manual', ...(body.length ? { body } : {}),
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
  tls.on('tlsClientError', () => {});
  async function close() {
    const exits = [...children].map(child => once(child, 'exit'));
    for (const child of children) child.kill();
    await Promise.all(exits);
    tls.closeAllConnections();
    await new Promise(resolve => tls.close(resolve));
    await runtime?.dispose();
    await vite.close();
    rmSync(directory, { recursive: true, force: true });
  }
  try {
    tls.listen(0, '127.0.0.1');
    await once(tls, 'listening');
    origin = `https://localhost:${tls.address().port}`;
    const { startWorkerd } = await vite.ssrLoadModule('/apps/broker/test/support/workerd.ts');
    const { applyD1Migrations } = await vite.ssrLoadModule('/apps/broker/test/support/migrations.ts');
    const { createFakeOp, createOpKey } = await vite.ssrLoadModule('/apps/broker/test/support/fake-op.ts');
    const { consoleConfig } = await vite.ssrLoadModule('/apps/broker/test/e2e/worker.ts');
    const config = { ...consoleConfig, consoleOrigin: origin };
    const op = createFakeOp(config, now(), await createOpKey('cli-https-op'), [`${origin}/v1/console/callback`]);
    op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const da = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']);
    const key = await crypto.subtle.exportKey('jwk', da.privateKey);
    runtime = await startWorkerd(new URL('../../apps/broker/test/e2e/worker.ts', import.meta.url), {
      ...(assets ? { assets: { directory: assets, hasUserWorker: true, notFoundHandling: 'none' } } : {}),
      env: {
        DB: { type: 'd1', id: 'cli-https' },
        PUBLIC_ORIGIN: { type: 'text', value: origin },
        DELEGATION_ISSUER_PRIVATE_KEY: { type: 'text', value: JSON.stringify(key) },
        DELEGATION_TRUSTED_ISSUER_A: { type: 'text', value: JSON.stringify({ issuer: `${origin}/da`, publicKey: key.pub }) },
        DELEGATION_GITHUB_READ_REPOSITORY_ID: { type: 'text', value: '3' },
        ...(cliSessionMaxHours === undefined ? {} : { CLI_SESSION_MAX_HOURS: { type: 'text', value: String(cliSessionMaxHours) } }),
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
        if (request.url === 'https://api.github.com/app/installations/1' && request.method === 'GET') {
          return RuntimeResponse.json({ id: 1, account: { id: 2, login: 'synthetic-org', type: 'Organization' },
            repository_selection: 'selected', permissions: githubPermissions, suspended_at: null });
        }
        if (request.url === 'https://api.github.com/app/installations/1/access_tokens' && request.method === 'POST') {
          providerCalls++;
          const body = await request.json();
          assert.deepEqual(body.repository_ids, [3]);
          assert.deepEqual(body.permissions, githubPermissions);
          return RuntimeResponse.json({ token, expires_at: new Date((now() + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
            repository_selection: 'selected', repositories: [{ id: 3, name: 'repo-3', owner: { id: 2 } }], permissions: body.permissions }, { status: 201 });
        }
        outbound.push(request.url);
        throw new Error('External communication forbidden');
      } },
    });
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.prepare('INSERT INTO humans VALUES (?, ?, ?)').bind('human', config.issuer, 'stable-subject').run();
    await db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 1)`).run();
    await db.prepare(`INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
      VALUES ('human', 42, 42, 'person', 1)`).run();
    const count = async table => (await db.prepare(`SELECT count(*) AS n FROM ${table}`).first()).n;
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
    const callbackUrl = new URL(auth.headers.get('location'));
    const callback = await browser(callbackUrl.pathname + callbackUrl.search);
    assert.equal(callback.status, 302);

    async function assertReported(n) {
      assert.equal(providerCalls, n);
      assert.equal(await count('verified_issuances'), n);
      const reports = await db.prepare(`SELECT count(*) AS n FROM verified_issuance_events
        WHERE step = 'revocation_result' AND actor = 'recipient' AND outcome = 'failed'`).first();
      assert.equal(reports.n, n, 'offline revocation failure must be reported once per issuance');
    }
    function scope(name) {
      const path = join(directory, name);
      mkdirSync(path, { mode: 0o700 });
      const home = join(path, 'home');
      mkdirSync(home, { mode: 0o700 });
      const runConfig = { brokerOrigin: origin, trustAnchorsFile: resolve('fixtures/tls/ca.pem'), label: `synthetic ${name}`,
        signatureLifetimeSeconds: 60, connectTimeoutSeconds: 2, requestTimeoutSeconds: 10,
        loginWaitSeconds: 30, approvalWaitSeconds: 0, approvalPollIntervalSeconds: 1, providerRevocation: 'recipient' };
      const configPath = join(path, 'config.json');
      const requestPath = join(path, 'request.json');
      writeFileSync(configPath, JSON.stringify(runConfig));
      writeFileSync(requestPath, JSON.stringify({ intent: 'offline HTTPS CLI', environment: 'offline',
        github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: githubPermissions }, grantDurationSeconds: 240 }));
      return { path, home, runConfig, configPath, requestPath };
    }
    async function command(scope, { command = 'run', session, sessionTtl, decision, onPairing, changeConfig = () => {}, runtimeDir = scope.home, markerName = 'marker', childArgv, managementArgs } = {}) {
      if (command === 'run') assert.equal(executable, '/mitomein', 'run requires network isolation');
      const runConfig = { ...scope.runConfig };
      changeConfig(runConfig);
      // A unique config permits parallel invocations in the same runtime store.
      const configPath = join(scope.path, `${command}-${markerName}-config.json`);
      writeFileSync(configPath, JSON.stringify(runConfig));
      const marker = join(scope.path, markerName);
      const args = [command, ...(managementArgs ?? []), '--config', configPath, ...(session ? ['--session', session] : [])];
      if (sessionTtl !== undefined) args.push('--session-ttl', sessionTtl);
      if (command === 'run') args.push('--request', scope.requestPath, '--', ...(childArgv ?? ['sh', '-c',
        'test "$GH_TOKEN" = "$1" && : > "$2"', 'synthetic-child', token, marker]));
      const child = spawn(executable, args, {
        env: { PATH: process.env.PATH, HOME: scope.home, ...(runtimeDir === null ? {} : { XDG_RUNTIME_DIR: runtimeDir }),
          XDG_CONFIG_HOME: scope.home, TMPDIR: scope.home },
        stdio: ['ignore', 'pipe', 'pipe'], timeout: 45000,
      });
      children.add(child);
      const exit = once(child, 'exit');
      let stdout = '';
      let stderr = '';
      let pairing;
      let decisionPromise;
      child.stdout.on('data', data => { stdout += data; });
      child.stderr.on('data', data => {
        stderr += data;
        const match = /^Open: (.+)\nCode: ([A-Z0-9]{4}-[A-Z0-9]{4})\nExpires: ([0-9]+)\n/m.exec(stderr);
        if (!match || pairing) return;
        pairing = { url: match[1], code: match[2], expiresAt: Number(match[3]) };
        confirmationCodes.push(pairing.code);
        if (!decision && !onPairing) return;
        decisionPromise = (async () => {
          if (onPairing) { await onPairing(pairing); return; }
          const url = new URL(pairing.url);
          assert.equal(url.origin, origin);
          assert.ok(pairing.expiresAt > now());
          const id = new URLSearchParams(url.hash.slice(1)).get('cli-login');
          assert.ok(id && url.hash.startsWith('#cli-login='));
          const detail = await browser(`/v1/console/cli-logins/${id}`);
          assert.equal(detail.status, 200);
          assert.equal(detail.json().label, runConfig.label);
          const response = await browser(`/v1/console/cli-logins/${id}/decision`, {
            decision, ...(decision === 'approve' ? { confirmationCode: pairing.code } : {}),
          });
          assert.equal(response.status, 200);
        })();
        decisionPromise.catch(() => child.kill());
      });
      try {
        const [code, signal] = await exit;
        await decisionPromise;
        assert.equal(signal, null, 'CLI timed out or was killed');
        if (managementArgs === undefined) assert.equal(stdout, '', 'CLI must leave stdout to the child');
        assert.equal(stdout.includes(token) || stderr.includes(token), false);
        if (decision || onPairing) {
          assert.ok(pairing, `CLI did not display pairing instructions (exit ${code}): ${stderr}`);
          for (const prefix of ['Open:', 'Code:']) assert.equal(stderr.split(prefix).length - 1, 1);
          assert.equal([...stderr.matchAll(/^Expires: [0-9]+$/gm)].length, 1, 'one pairing expiry');
        } else {
          assert.equal(pairing, undefined, 'unexpected pairing');
        }
        const output = { code, stdout, stderr, pairing, marker };
        outputs.push(output);
        return output;
      } finally {
        children.delete(child);
      }
    }
    async function assertSafe(secrets = [], recordPaths = new Set()) {
      const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'").all()).results;
      for (const { name } of tables) {
        const rows = await db.prepare(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all();
        for (const secret of [token, ...confirmationCodes, ...secrets]) {
          assert.equal(JSON.stringify(rows).includes(secret), false, `secret persisted in ${name}`);
        }
      }
      for (const output of outputs) {
        // The confirmation code belongs only in its prescribed pairing line.
        const redacted = output.stderr.replace(/^Code: [A-Z0-9]{4}-[A-Z0-9]{4}\n/gm, '');
        for (const secret of [token, ...confirmationCodes, ...secrets]) {
          assert.equal((output.stdout + redacted).includes(secret), false, 'secret leaked in CLI output');
        }
      }
      function scan(path) {
        if (statSync(path).isDirectory()) {
          for (const entry of readdirSync(path)) scan(join(path, entry));
        } else if (!recordPaths.has(path)) {
          const bytes = readFileSync(path);
          for (const secret of [token, ...confirmationCodes, ...secrets]) {
            assert.equal(bytes.includes(Buffer.from(secret)), false, 'secret persisted outside session record');
          }
        }
      }
      scan(directory);
      for (const request of requests.filter(r => r.path.startsWith('/v1/') && !r.path.startsWith('/v1/console/'))) {
        assert.equal(request.headers.cookie, undefined, 'CLI sent browser cookies');
        assert.equal(request.body.includes(token), false, 'CLI sent a provider token to the Broker');
      }
      assert.deepEqual(outbound, []);
      assert.deepEqual(relayErrors, []);
    }
    return { directory, origin, db, requests, token, outputs, now, count, scope, command, executable, assertSafe, close,
      delegate: () => seedCliDelegation(browser), assertReported,
      browser, authorize: url => op.fetch(url), browserCookies: () => [...cookies].map(([name, value]) => ({ name, value, url: origin, secure: true, httpOnly: true, sameSite: 'Strict' })), get providerCalls() { return providerCalls; }, setOffset(value) { offset = value; } };
  } catch (error) {
    await close();
    throw error;
  }
}
