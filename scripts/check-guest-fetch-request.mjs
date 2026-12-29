import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Real CLI guest key -> trial request builder -> current Broker verifier/issuer in
// local workerd/D1. Host key, UV, GitHub and Human decision are synthetic. Signed
// requests stay in pipes and memory. Compare them only as booleans: assertion and
// JSON parser errors would otherwise print the signed content.
assert.equal(process.platform, 'linux');
assert.equal(process.env.CLOUDFLARE_CF_FETCH_ENABLED, 'false', 'must be fixed before Miniflare is imported');
const { createServer } = await import('vite');
const { Response: RuntimeResponse } = await import('miniflare');

const root = fileURLToPath(new URL('../', import.meta.url));
const built = spawnSync('cargo', ['build', '--locked', '--offline', '-p', 'mitomein', '--bin', 'mitomein',
  '--example', 'guest-fetch-driver'], { cwd: root, encoding: 'utf8' });
assert.equal(built.status, 0, built.stderr);
const now = 1_800_000_000; // Fixed clock of hyperv-direct-worker.ts.
const origin = 'https://broker.example', token = 'synthetic-guest-fetch-token';
const parse = (text, source) => {
  try { return JSON.parse(text); } catch { throw new Error(`${source}: invalid JSON`); }
};
const keys = mkdtempSync(join(tmpdir(), 'mitomein-guest-fetch-'));
const guestKey = name => {
  const directory = join(keys, name);
  mkdirSync(directory, { mode: 0o700 });
  const output = spawnSync(join(root, 'target/debug/mitomein'), ['guest-key', 'init', '--store-dir', directory],
    { encoding: 'utf8', env: {} });
  assert.equal(output.status, 0);
  return { directory, ...parse(output.stdout, 'guest-key init') };
};
let server, runtime;
try {
  server = await createServer({ configFile: false, logLevel: 'error', server: { middlewareMode: true }, appType: 'custom' });
  const { startWorkerd } = await server.ssrLoadModule('/apps/broker/test/support/workerd.ts');
  const { applyD1Migrations, splitSql } = await server.ssrLoadModule('/apps/broker/test/support/migrations.ts');
  const { githubOwnerResponse } = await server.ssrLoadModule('/apps/broker/test/support/github-owner.ts');
  const guest = guestKey('guest'), other = guestKey('other');
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const minted = [];
  runtime = await startWorkerd(new URL('../apps/broker/test/hyperv-direct-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'guest-fetch-request' },
      APP_PEM: { type: 'text', value: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() } },
    outboundService: { type: 'fetcher', async handler(request) {
      const url = new URL(request.url);
      assert.equal(url.origin, 'https://api.github.com', 'external access forbidden');
      const body = request.method === 'POST' ? await request.text() : undefined;
      if (url.pathname === '/app/installations/17') return RuntimeResponse.json({ id: 17,
        account: { id: 29, type: 'Organization' }, suspended_at: null, permissions: { contents: 'read', metadata: 'read', members: 'read' } });
      const probe = githubOwnerResponse(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body },
        { installationId: 17, organizationId: 29, repositoryIds: [31], userId: 7 });
      if (probe) return new RuntimeResponse(probe.status === 204 ? null : await probe.text(),
        { status: probe.status, headers: Object.fromEntries(probe.headers) });
      assert.equal(`${request.method} ${url.pathname}`, 'POST /app/installations/17/access_tokens');
      const requested = JSON.parse(body);
      minted.push(requested);
      return RuntimeResponse.json({ token, expires_at: new Date((now + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
        repository_selection: 'selected', repositories: requested.repository_ids.map(id => ({ id, owner: { id: 29 } })),
        permissions: requested.permissions }, { status: 201 });
    } },
  });
  const db = await runtime.getD1Database('DB');
  await applyD1Migrations(db);
  const schema = readFileSync(new URL('../apps/broker/test/support/hyperv-direct-schema.sql', import.meta.url), 'utf8');
  await db.batch(splitSql(schema).map(sql => db.prepare(sql)));
  const hostPoint = Buffer.from(await crypto.subtle.exportKey('raw', host.publicKey)).toString('base64url');
  await db.batch([
    db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
    db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)").bind(hostPoint, now - 60),
    db.prepare("INSERT INTO hyperv_guests VALUES ('guest', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
      .bind(JSON.stringify(guest.publicJwk), guest.thumbprint, now - 60),
    db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").bind(now),
    db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding', 17, 29, 'owner', 'fixture', 1)"),
  ]);
  const command = async (path, body) => parse(await (await runtime.dispatchFetch(`${origin}/test/${path}`,
    { method: 'POST', body: JSON.stringify(body) })).text(), path);
  assert.equal(await command('confirm', 'permit'), true);
  const issueChallenge = () => command('challenge', { at: now,
    target: { permitId: 'permit', humanId: 'owner', host: 'host', guest: 'guest' } });
  const sign = (issued, changes = {}) => {
    const output = spawnSync(join(root, 'target/debug/examples/guest-fetch-driver'), { encoding: 'utf8', env: {},
      input: JSON.stringify({ storeDir: guest.directory, origin, human: 'owner', host: 'host', guest: 'guest', workload: 'workload',
        repositoryId: 31, ttl: 20, challenge: issued.challenge, challengeExpiresAt: issued.expiresAt, now, ...changes }) });
    assert.equal(output.status, 0, 'driver refused a well-formed target');
    assert(output.stderr === '', 'driver wrote to stderr');
    const { method, url, headers, body } = parse(output.stdout, 'driver');
    return { method, url, headers: Object.fromEntries(headers), body: Buffer.from(body, 'base64') };
  };
  // The host always attests exactly what is delivered, so a refusal of an altered
  // request comes from the guest proof or the Broker's bindings, not a stale digest.
  const send = async (request, challenge) => {
    const payload = Buffer.from(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
      createHash('sha256').update(request.body).digest('base64url'), challenge, 'vm-1', 'run-1', 'workload', guest.thumbprint, now, now + 300]));
    const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload));
    const response = await runtime.dispatchFetch(request.url, { method: request.method, body: request.body, redirect: 'manual',
      headers: { ...request.headers, 'x-trial-host-payload': payload.toString('base64url'),
        'x-trial-host-signature': signature.toString('base64url'), 'x-test-challenge': challenge } });
    return parse(await response.text(), 'issuer');
  };
  const rejected = async (name, request, challenge) => {
    const before = minted.length;
    assert.equal((await send(request, challenge)).status, 'rejected', name);
    assert.equal(minted.length, before, `${name}: provider must not be called`);
  };

  const issued = await issueChallenge(), { challenge } = issued;
  const request = sign(issued);
  const changedSignature = request.headers.Signature.replace(/^sig1=:(.)/, (_, c) => `sig1=:${c === 'A' ? 'B' : 'A'}`);
  const replaced = (from, to) => {
    const body = request.body.toString().replaceAll(from, to);
    assert(body !== request.body.toString(), 'alteration must change the body');
    const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
    return { ...request, body: Buffer.from(body), headers: { ...request.headers, 'Content-Digest': digest } };
  };
  for (const [name, altered] of Object.entries({
    signature: { ...request, headers: { ...request.headers, Signature: changedSignature } },
    path: { ...request, url: `${origin}/v1/requests` },
    query: { ...request, url: `${request.url}?other=1` },
    method: { ...request, method: 'PUT' },
    write: replaced('github:contents:read', 'github:contents:write'),
    ttl: replaced('"ttl":20', '"ttl":21'),
  })) await rejected(name, altered, challenge);
  // Genuinely signed by this CLI, but not what the Broker registered or permitted.
  for (const [name, changes] of Object.entries({
    'unregistered key': { storeDir: other.directory }, origin: { origin: 'https://other.example' },
    human: { human: 'other' }, host: { host: 'other' }, guest: { guest: 'other' }, workload: { workload: 'other' },
    repository: { repositoryId: 32 }, 'other challenge': { challenge: Buffer.alloc(32, 7).toString('base64url') },
    'expired signature': { now: now - 61, challengeExpiresAt: now - 1 },
  })) {
    const signed = sign(issued, changes);
    await rejected(name, name === 'origin' ? { ...signed, url: request.url } : signed, challenge);
  }
  // Every refusal left the challenge unused: the untouched request still succeeds, once.
  const delivered = await send(request, challenge);
  assert.equal(delivered.status, 'delivered');
  assert(delivered.token === token, 'unexpected token');
  assert.deepEqual(minted, [{ repository_ids: [31], permissions: { contents: 'read', metadata: 'read' } }]);
  await rejected('replay', request, challenge);
  await rejected('re-signed used challenge', sign(issued), challenge);
  assert.equal(await db.prepare('SELECT count(*) AS n FROM workload_sessions').first('n'), 0);
  console.log('Guest fetch request: real CLI key and builder accepted once by the current Broker trial in local workerd/D1; altered, retargeted, expired and replayed requests refused. No transport, live GitHub, or Windows host.');
} finally {
  // Keys go first, so a failing runtime shutdown cannot leave them behind.
  try { rmSync(keys, { recursive: true, force: true }); }
  finally { try { await runtime?.dispose(); } finally { await server?.close(); } }
}
