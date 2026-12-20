import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createPrivateKey, generateKeyPairSync, verify } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { join, resolve } from 'node:path';

// Only loopback listeners and synthetic credentials are used. No GitHub, Broker,
// password manager, or user configuration is contacted by this acceptance test.
const build = spawnSync('cargo', ['build', '--offline', '--locked', '-p', 'mitomein-github-app'], { stdio: 'inherit' });
assert.equal(build.status, 0, 'GitHub App tool build failed');
const metadata = spawnSync('cargo', ['metadata', '--offline', '--locked', '--no-deps', '--format-version', '1'], { encoding: 'utf8' });
assert.equal(metadata.status, 0);
const executable = join(JSON.parse(metadata.stdout).target_directory, 'debug/mitomein-github-app');
assert.equal(spawnSync('script', ['--version'], { encoding: 'utf8' }).status, 0, 'util-linux script is required (PTY tests are not skipped)');
const directory = mkdtempSync(resolve('.github-app-tool-'));
const home = join(directory, 'home');
mkdirSync(home, { mode: 0o700 });
const env = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: home, XDG_RUNTIME_DIR: home, TMPDIR: home };
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const secrets = ['synthetic-manifest-client-secret', 'synthetic-manifest-webhook-secret', pem];
const manifest = { name: 'Synthetic App <offline>', url: 'https://example.invalid', public: false,
  default_permissions: { metadata: 'read', contents: 'read' }, default_events: [] };
const manifestPath = join(directory, 'manifest.json');
writeFileSync(manifestPath, JSON.stringify(manifest), { mode: 0o600 });
const app = { id: 42, slug: 'synthetic-offline-app', name: manifest.name, node_id: 'synthetic-node',
  client_id: 'synthetic-client-id', html_url: 'https://github.com/apps/synthetic-offline-app',
  owner: { id: 9, login: 'ExampleOrg', type: 'Organization' }, permissions: manifest.default_permissions, events: [], created_at: '2026-01-01T00:00:00Z' };
const installation = { id: 7, account: { id: 9, login: 'EXAMPLEORG' }, repository_selection: 'selected',
  html_url: 'https://github.com/organizations/EXAMPLEORG/settings/installations/7',
  permissions: manifest.default_permissions, events: [], suspended_at: null,
  created_at: app.created_at, updated_at: app.created_at };
const requests = [];
const serverErrors = [];
let mode = 'success';
let appReads = 0;
let installationReads = 0;
const desiredPermissions = { ...manifest.default_permissions, members: 'read' };
const tls = createHttpsServer({ key: readFileSync('fixtures/tls/server-key.pem'), cert: readFileSync('fixtures/tls/server.pem') }, async (request, response) => {
  try {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    requests.push({ method: request.method, path: request.url });
    assert.equal(request.headers.accept, 'application/vnd.github+json');
    assert.equal(request.headers['x-github-api-version'], '2022-11-28');
    assert.equal(request.headers.cookie, undefined);
    if (request.url === '/app-manifests/synthetic-code/conversions') {
      assert.equal(request.method, 'POST');
      assert.equal(request.headers.authorization, undefined);
      assert.equal(Buffer.concat(chunks).length, 0);
      const result = { ...app, client_secret: secrets[0], webhook_secret: secrets[1], pem,
        ...(mode === 'wrong-owner' ? { owner: { id: 10, login: 'OtherOrg' } } : {}) };
      response.writeHead(201, { 'Content-Type': 'application/json' }).end(JSON.stringify(result));
      return;
    }
    assert.equal(request.method, 'GET');
    const auth = /^Bearer ([A-Za-z0-9_.-]+)$/.exec(request.headers.authorization ?? '');
    assert.ok(auth, 'status must send an App JWT');
    const parts = auth[1].split('.');
    assert.equal(parts.length, 3);
    assert.deepEqual(JSON.parse(Buffer.from(parts[0], 'base64url')), { alg: 'RS256', typ: 'JWT' });
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
    assert.deepEqual(Object.keys(claims).sort(), ['exp', 'iat', 'iss']);
    assert.equal(claims.iss, app.client_id);
    assert.equal(claims.exp - claims.iat, 600);
    assert.ok(Math.abs(claims.iat - (Math.floor(Date.now() / 1000) - 60)) < 10);
    assert.equal(verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), publicKey, Buffer.from(parts[2], 'base64url')), true);
    if (mode === 'unauthorized') {
      response.writeHead(401).end('synthetic unauthorized');
      return;
    }
    let value;
    if (request.url === '/app') {
      appReads++;
      const updated = mode === 'admin-approved' || mode === 'admin-approval' || mode === 'admin-bad-url' || (mode === 'admin-apply' && appReads >= 2);
      value = { ...app, ...(updated ? { permissions: desiredPermissions } : {}) };
    } else if (request.url === '/app/installations/7') {
      installationReads++;
      value = { ...installation,
        ...(mode === 'admin-approved' || (mode === 'admin-approval' && installationReads >= 2) ? { permissions: desiredPermissions } : {}),
        ...(mode === 'admin-bad-url' ? { html_url: 'https://evil.invalid/secret' } : {}) };
    } else {
      assert.equal(request.url, '/app/installations?per_page=100&page=1', 'unexpected API request (token issuance is forbidden)');
      value = mode === 'not-installed' ? [] : [installation];
    }
    response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(value));
  } catch (error) {
    serverErrors.push(error);
    response.writeHead(500).end();
  }
});
tls.on('tlsClientError', () => {});
const children = new Set();
function run(args, { input, onOpen, pty = false, stdoutTarget } = {}) {
  // Shell quoting is confined to a PTY command containing only test paths/args.
  const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
  const child = pty
    ? spawn('script', ['-qefc', [executable, ...args].map(quote).join(' '), '/dev/null'], { env, stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 })
    : stdoutTarget
      ? spawn('bash', ['-c', stdoutTarget === 'closed' ? 'exec "$@" >&-' : 'exec "$@" > /dev/null',
        'synthetic-stdout-guard', executable, ...args], { env, stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 })
      : spawn(executable, args, { env, stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 });
  children.add(child);
  let stdout = '';
  let stderr = '';
  let browser;
  let browserError;
  child.stdout.on('data', data => { stdout += data; });
  child.stderr.on('data', data => {
    stderr += data;
    const match = /^Open: (http:\/\/127\.0\.0\.1:\d+\/[^\s]+)$/m.exec(stderr);
    if (onOpen && match && !browser) {
      browser = onOpen(match[1]);
      browser.catch(error => { browserError = error; child.kill(); });
    }
  });
  child.stdin.on('error', error => { if (error.code !== 'EPIPE') throw error; });
  child.stdin.end(input);
  return (async () => {
    try {
      const [code, signal] = await once(child, 'close');
      if (browser) await browser;
      if (browserError) throw browserError;
      assert.equal(signal, null, 'CLI timed out or was killed');
      for (const secret of secrets) assert.equal(stderr.includes(secret), false, 'secret leaked to stderr');
      return { code, stdout, stderr };
    } finally { children.delete(child); }
  })();
}
async function unusedPort() {
  const socket = createTcpServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const port = socket.address().port;
  await new Promise(resolve => socket.close(resolve));
  return port;
}
function browserRequest(url, headers = {}) {
  assert.equal(new URL(url).hostname, '127.0.0.1', 'browser must remain on loopback');
  return new Promise((accept, reject) => {
    const request = httpRequest(url, { headers, agent: false }, response => {
      let body = '';
      response.on('data', data => { body += data; });
      response.on('end', () => accept({ status: response.statusCode, headers: response.headers, body }));
      response.on('error', reject);
    });
    request.setTimeout(5000, () => request.destroy(new Error('synthetic browser timed out')));
    request.on('error', reject);
    request.end();
  });
}
const unescapeHtml = value => value.replace(/&(amp|lt|gt|quot|#39);/g, (_, entity) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[entity]);
const states = [];
async function browser(open) {
  assert.equal((await browserRequest(open, { Host: 'example.invalid' })).status, 421);
  assert.equal((await browserRequest(`${new URL(open).origin}/wrong-token`)).status, 404);
  const start = await browserRequest(open);
  assert.equal(start.status, 200);
  assert.equal(start.headers['cache-control'], 'no-store');
  assert.equal(start.headers['referrer-policy'], 'no-referrer');
  assert.equal(start.headers['content-security-policy'], "default-src 'none'; form-action https://github.com; frame-ancestors 'none'");
  assert.equal(start.body.includes('<script'), false);
  const form = /<form method="post" action="([^"]+)">/.exec(start.body);
  assert.ok(form);
  const action = new URL(unescapeHtml(form[1]));
  assert.equal(action.origin + action.pathname, 'https://github.com/organizations/ExampleOrg/settings/apps/new');
  assert.deepEqual([...action.searchParams.keys()], ['state']);
  const state = action.searchParams.get('state');
  assert.match(state, /^[A-Za-z0-9_-]{43}$/);
  states.push(state);
  const hidden = /<input type="hidden" name="manifest" value="([^"]+)">/.exec(start.body);
  assert.ok(hidden);
  assert.deepEqual(JSON.parse(unescapeHtml(hidden[1])), { ...manifest, redirect_url: `${open}/callback` });
  assert.equal((await browserRequest(`${open}/callback?code=synthetic-code&state=wrong`)).status, 400);
  assert.equal((await browserRequest(`${open}/callback?code=synthetic-code&state=${state}`)).status, 200);
}
function jsonLine(output) {
  assert.equal(output.trim().split('\n').length, 1, 'stdout must be exactly one JSON line');
  assert.ok(output.endsWith('\n'));
  return JSON.parse(output);
}
try {
  tls.listen(0, '127.0.0.1');
  await once(tls, 'listening');
  const origin = `https://localhost:${tls.address().port}`;
  const common = ['--github-api-origin', origin, '--trust-anchors', resolve('fixtures/tls/ca.pem')];
  const createArgs = async () => ['create', '--org', 'ExampleOrg', '--manifest', manifestPath,
    '--port', String(await unusedPort()), '--wait-seconds', '5', ...common];
  const statusArgs = ['status', '--org', 'exampleorg', ...common];
  const created = await run(await createArgs(), { onOpen: browser });
  assert.equal(created.code, 0, created.stderr);
  const value = jsonLine(created.stdout);
  assert.deepEqual(Object.keys(value).sort(), ['app', 'credentials', 'installUrl', 'organization', 'version']);
  assert.equal(value.version, 1);
  assert.equal(value.organization, 'ExampleOrg');
  assert.deepEqual(value.app, { id: app.id, slug: app.slug, name: app.name, nodeId: app.node_id,
    clientId: app.client_id, htmlUrl: app.html_url, ownerId: app.owner.id, ownerLogin: app.owner.login,
    permissions: app.permissions, events: app.events, createdAt: app.created_at });
  assert.equal(value.installUrl, `https://github.com/apps/${app.slug}/installations/new`);
  assert.deepEqual(Object.keys(value.credentials).sort(), ['clientSecret', 'privateKeyPem', 'privateKeyPkcs8Pem', 'webhookSecret']);
  assert.equal(value.credentials.clientSecret, secrets[0]);
  assert.equal(value.credentials.webhookSecret, secrets[1]);
  assert.equal(value.credentials.privateKeyPem, pem);
  const pkcs8 = value.credentials.privateKeyPkcs8Pem;
  assert.match(pkcs8, /^-----BEGIN PRIVATE KEY-----/);
  assert.deepEqual(createPrivateKey(pkcs8).export({ type: 'pkcs1', format: 'der' }), privateKey.export({ type: 'pkcs1', format: 'der' }));
  assert.equal(created.stderr.includes(`Install: ${value.installUrl}\n`), true);
  for (const state of states) assert.equal(created.stderr.includes(state), false);
  assert.equal(created.stderr.includes('synthetic-code'), false);

  const status = await run(statusArgs, { input: created.stdout });
  assert.equal(status.code, 0, status.stderr);
  const inspected = jsonLine(status.stdout);
  assert.deepEqual(inspected, { version: 1, organization: 'exampleorg',
    app: { id: app.id, slug: app.slug, clientId: app.client_id, ownerLogin: app.owner.login },
    installation: { id: installation.id, accountId: installation.account.id, accountLogin: installation.account.login,
      repositorySelection: 'selected', permissions: installation.permissions, events: installation.events,
      suspendedAt: null, createdAt: installation.created_at, updatedAt: installation.updated_at } });
  for (const secret of [...secrets, pkcs8]) assert.equal(status.stdout.includes(secret), false);
  for (const key of [pem, pkcs8]) {
    const result = await run([...statusArgs, '--client-id', app.client_id], { input: key });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(jsonLine(result.stdout), inspected);
  }
  const beforeMismatch = requests.length;
  const mismatch = await run([...statusArgs, '--client-id', 'different-client'], { input: created.stdout });
  assert.equal(mismatch.code, 2);
  assert.equal(mismatch.stdout, '');
  assert.equal(requests.length, beforeMismatch);
  mode = 'not-installed';
  const absent = await run(statusArgs, { input: created.stdout });
  assert.equal(absent.code, 0, absent.stderr);
  assert.equal(jsonLine(absent.stdout).installation, null);
  mode = 'unauthorized';
  const unauthorized = await run(statusArgs, { input: created.stdout });
  assert.equal(unauthorized.code, 3);
  assert.equal(unauthorized.stdout, '');
  mode = 'wrong-owner';
  const wrongOwner = await run(await createArgs(), { onOpen: browser });
  assert.equal(wrongOwner.code, 3);
  assert.equal(wrongOwner.stdout, '');
  assert.ok(wrongOwner.stderr.includes(`Recover: ${app.html_url}`));
  mode = 'success';
  const beforeTls = requests.length;
  const untrustedArgs = [...statusArgs];
  untrustedArgs[untrustedArgs.indexOf('--trust-anchors') + 1] = resolve('fixtures/tls/unrelated-ca.pem');
  const untrusted = await run(untrustedArgs, { input: created.stdout });
  assert.equal(untrusted.code, 3);
  assert.equal(untrusted.stdout, '');
  assert.equal(requests.length, beforeTls, 'untrusted TLS delivered an API request');

  const install = await run(['install-url', '--app', app.slug]);
  assert.equal(install.code, 0);
  assert.deepEqual(jsonLine(install.stdout), { version: 1, installUrl: value.installUrl });
  writeFileSync(manifestPath, JSON.stringify({ ...manifest, default_permissions: desiredPermissions }));
  const adminArgs = (action, wait = '8') => [action, '--org', 'exampleorg', '--manifest', manifestPath,
    ...(action === 'plan' ? [] : ['--wait-seconds', wait]), ...common];
  const admin = async (action, scenario, wait) => {
    mode = scenario; appReads = 0; installationReads = 0;
    const result = await run(adminArgs(action, wait), { input: created.stdout });
    for (const secret of [...secrets, pkcs8]) assert.equal(result.stdout.includes(secret), false, 'admin leaked secret');
    return result;
  };
  const diff = await admin('plan', 'admin-diff');
  assert.equal(diff.code, 4, diff.stderr);
  assert.deepEqual(jsonLine(diff.stdout).registration.diff.permissions.members, { desired: 'read', actual: null });
  const equal = await admin('plan', 'admin-approved');
  assert.equal(equal.code, 0, equal.stderr);
  assert.equal(jsonLine(equal.stdout).installation.pending, false);
  const applied = await admin('apply', 'admin-apply');
  assert.equal(applied.code, 0, applied.stderr);
  assert.ok(appReads >= 2, 'apply must re-query after manual settings guidance');
  assert.ok(applied.stderr.includes('https://github.com/organizations/ExampleOrg/settings/apps/synthetic-offline-app/permissions'));
  assert.ok(applied.stderr.includes(`App: ${app.html_url}`));
  assert.ok(applied.stderr.includes(`Approve: ${installation.html_url}`));
  assert.equal(jsonLine(applied.stdout).registration.matches, true);
  assert.equal(jsonLine(applied.stdout).installation.pending, true, 'apply must not claim organization approval');
  const approved = await admin('approval', 'admin-approval');
  assert.equal(approved.code, 0, approved.stderr);
  assert.ok(installationReads >= 2, 'approval must re-query the installation');
  assert.equal(jsonLine(approved.stdout).installation.pending, false);
  const prerequisite = await admin('approval', 'admin-diff');
  assert.equal(prerequisite.code, 4);
  assert.equal(appReads, 1, 'registration mismatch must not wait');
  assert.ok(prerequisite.stderr.includes('Run apply'));
  const timeout = await admin('apply', 'admin-diff', '1');
  assert.equal(timeout.code, 4, timeout.stderr);
  assert.equal(jsonLine(timeout.stdout).registration.matches, false);
  const approvalTimeout = await admin('approval', 'admin-approval', '1');
  assert.equal(approvalTimeout.code, 4, approvalTimeout.stderr);
  assert.equal(jsonLine(approvalTimeout.stdout).installation.pending, true);
  assert.equal(installationReads, 1, 'deadline shorter than five seconds must not accelerate polling');
  const badUrl = await admin('approval', 'admin-bad-url');
  assert.equal(badUrl.code, 3);
  assert.equal(badUrl.stdout, '');
  assert.equal(badUrl.stderr.includes('evil.invalid'), false);
  const failed = await admin('plan', 'unauthorized');
  assert.equal(failed.code, 3);
  assert.equal(failed.stdout, '');
  const notInstalled = await admin('approval', 'not-installed');
  assert.equal(notInstalled.code, 4);
  assert.ok(notInstalled.stderr.includes('Install:'));
  for (const action of ['plan', 'apply', 'approval']) {
    const before = requests.length;
    const refused = await run(adminArgs(action), { pty: true });
    assert.equal(refused.code, 2, refused.stdout + refused.stderr);
    assert.equal(requests.length, before, 'terminal stdin must be refused before API calls');
  }
  mode = 'success';
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const beforePty = requests.length;
  const pty = await run(await createArgs(), { pty: true });
  assert.equal(pty.code, 2, pty.stdout + pty.stderr);
  assert.equal((pty.stdout + pty.stderr).includes('Open:'), false, 'terminal stdout must be refused before binding');
  assert.equal(requests.length, beforePty);
  for (const stdoutTarget of ['closed', 'null']) {
    const beforeRefusal = requests.length;
    const refused = await run(await createArgs(), { stdoutTarget });
    assert.equal(refused.code, 2, `${stdoutTarget} stdout: ${refused.stderr}`);
    assert.equal(refused.stdout, '');
    assert.equal(refused.stderr.includes('Open:'), false, `${stdoutTarget} stdout must be refused before binding`);
    assert.equal(requests.length, beforeRefusal, `${stdoutTarget} stdout delivered an API request`);
  }
  const stdinPty = await run(statusArgs, { pty: true });
  assert.equal(stdinPty.code, 2, stdinPty.stdout + stdinPty.stderr);
  assert.equal(requests.length, beforePty);
  assert.deepEqual(readdirSync(home), [], 'CLI persisted credentials or settings');
  assert.deepEqual(readdirSync(directory).sort(), ['home', 'manifest.json']);
  assert.deepEqual(serverErrors, []);
  assert.deepEqual(requests.slice(0, 3), [
    { method: 'POST', path: '/app-manifests/synthetic-code/conversions' },
    { method: 'GET', path: '/app' },
    { method: 'GET', path: '/app/installations?per_page=100&page=1' },
  ]);
  console.log('Real GitHub App tool acceptance passed: loopback form/callback, TLS conversion, JSON/PKCS#8, JWT status, PEM/JSON stdin, install URL, plan diffs, manual apply and separate approval rechecks, registration/approval deadlines and prerequisites, URL/auth/TLS rejection, PTY/closed/null stdout guards, no persisted credentials. Synthetic services only.');
} finally {
  const exits = [...children].map(child => once(child, 'close'));
  for (const child of children) child.kill();
  await Promise.all(exits);
  tls.closeAllConnections();
  await new Promise(resolve => tls.close(resolve));
  rmSync(directory, { recursive: true, force: true });
}
