import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { executeScopedProof, runScopedLive } from './lib/github-scoped-live.mjs';

const base = 'ghu_SYNTHETIC_BASE_NOT_FOR_CHILDREN';
const scoped = 'ghu_SYNTHETIC_SCOPED_ONLY';
const clientSecret = 'SYNTHETIC_CLIENT_SECRET';
const options = { clientId: 'Iv1.fixture', userId: '123', targetId: '456', repositoryId: '789',
  installationId: '987', allowed: 'fixture/allowed', denied: 'fixture/denied',
  pushBranch: 'proof', commit: 'a'.repeat(40), clientSecret };
const metadata = () => ({ token: scoped, expires_at: null, app: { client_id: options.clientId }, user: { id: 123 },
  installation: { account: { id: 456 }, repository_selection: 'selected',
    permissions: { contents: 'read', metadata: 'read' } } });
const repo = () => ({ id: 789, private: true, full_name: options.allowed, owner: { id: 456 } });

function fixture(fault) {
  const calls = [];
  const sleeps = [];
  const revoked = new Set();
  let polls = 0;
  let proofCalls = 0;
  let clock = 0;
  const deps = {
    now: () => clock,
    sleep: async ms => { sleeps.push(ms); clock += ms; },
    showDevice: value => assert.deepEqual(value, { uri: 'https://github.com/login/device', code: 'ABCD-1234' }),
    prove: async (received, token) => {
      assert.equal(received.clientSecret, undefined);
      assert.equal(received.allowed, options.allowed);
      assert.equal(token, scoped);
      proofCalls++;
      if (fault === 'child-error') throw new Error(base + scoped + clientSecret);
      return { passed: fault !== 'child-failed' };
    },
    async request(url, init) {
      const body = init.body && JSON.parse(init.body);
      calls.push({ url, ...init, body });
      assert.equal(init.redirect, 'error');
      assert.ok(init.signal instanceof AbortSignal);
      let status = 200;
      let data;
      if (url.endsWith('/login/device/code')) {
        data = { device_code: 'synthetic_device', user_code: 'ABCD-1234',
          verification_uri: 'https://github.com/login/device', expires_in: fault === 'timeout' ? 10 : 900, interval: 5 };
        if (fault === 'device-redirect') data.verification_uri = 'https://attacker.invalid';
      } else if (url.endsWith('/login/oauth/access_token')) {
        assert.equal(init.headers.Authorization, undefined);
        assert.deepEqual(body, { client_id: options.clientId, device_code: 'synthetic_device',
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code' });
        polls++;
        data = polls === 1 ? { error: 'authorization_pending' }
          : polls === 2 ? { error: 'slow_down', interval: 12 }
          : { access_token: base, refresh_token: 'SYNTHETIC_REFRESH_DISCARDED', token_type: 'bearer' };
        if (fault === 'access-denied') data = { error: 'access_denied' };
      } else if (url.endsWith('/token/scoped')) {
        assert.deepEqual(body, { access_token: base, target_id: 456,
          repository_ids: [789], permissions: { contents: 'read' } });
        assert.equal(init.headers.Authorization, `Basic ${Buffer.from(`${options.clientId}:${clientSecret}`).toString('base64')}`);
        data = metadata();
        if (fault === 'unknown-issue') throw new Error(base);
        if (fault === 'issue-status') status = 422;
        if (fault === 'issue-extra-permission') data.installation.permissions.issues = 'read';
        if (fault === 'issue-wrong-user') data.user.id = 555;
        if (fault === 'expiry-missing') delete data.expires_at;
        if (fault === 'expiry-past') data.expires_at = '1960-01-01T00:00:00Z';
        if (fault === 'expiry-valid') data.expires_at = '2099-01-01T00:00:00Z';
      } else if (url.includes('/token')) {
        assert.ok([base, scoped].includes(body.access_token));
        if (init.method === 'DELETE') {
          if (fault === 'revoke-error') throw new Error(clientSecret);
          revoked.add(body.access_token);
          status = 204;
        } else if (revoked.has(body.access_token)) {
          status = fault === 'still-valid' ? 200 : 404;
          data = {};
        } else {
          data = metadata();
          if (fault === 'check-permission') data.installation.permissions.contents = 'write';
          if (fault === 'check-target') data.installation.account.id = 555;
          if (fault === 'check-selection') data.installation.repository_selection = 'all';
          if (fault === 'check-app') data.app.client_id = 'OtherApp';
        }
      } else if (url.endsWith('/user')) {
        const token = init.headers.Authorization.replace('Bearer ', '');
        status = revoked.has(token) ? 401 : 200;
        data = { id: fault === 'identity' ? 555 : 123 };
      } else if (url.includes('/repositories?')) {
        assert.ok(url.includes('/987/'));
        assert.equal(init.headers.Authorization, `Bearer ${scoped}`);
        data = { total_count: 1, repositories: [repo()] };
        if (fault === 'repo-extra') data.total_count = 101;
        if (fault === 'repo-id') data.repositories[0].id = 555;
        if (fault === 'repo-name') data.repositories[0].full_name = 'fixture/recreated';
        if (fault === 'repo-owner') data.repositories[0].owner.id = 555;
        if (fault === 'installation') status = 404;
      } else if (url.endsWith('/repos/fixture/allowed')) {
        data = repo();
        if (fault === 'public') data.private = false;
      } else if (url.endsWith('/repos/fixture/denied')) {
        data = { id: 999, private: true, full_name: options.denied };
        if (fault === 'inaccessible-denied') status = 404;
      } else assert.fail(url);
      return { status, async json() { return data; } };
    },
  };
  return { deps, calls, sleeps, revoked, get proofCalls() { return proofCalls; } };
}

function noSecret(report) {
  const output = JSON.stringify(report);
  for (const value of [base, scoped, clientSecret, 'SYNTHETIC_REFRESH_DISCARDED', 'synthetic_device', 'ABCD-1234']) {
    assert.equal(output.includes(value), false);
  }
}

test('device flow, immutable identity, scoped body, metadata, child and both revocations', async () => {
  const f = fixture();
  const report = await runScopedLive(options, f.deps);
  assert.equal(report.passed, true);
  assert.deepEqual(f.sleeps, [5000, 5000, 12000]);
  assert.equal(f.proofCalls, 1);
  assert.equal(report.expiresAt, null);
  assert.deepEqual(report.revocations, ['scoped', 'base'].map(kind => ({ kind, deleted: true, rejected: true })));
  assert.ok(f.calls.every(c => !c.url.includes(base) && !c.url.includes(scoped) && !c.url.includes(clientSecret)));
  noSecret(report);
});

for (const fault of ['device-redirect', 'timeout', 'access-denied', 'identity', 'public', 'inaccessible-denied',
  'unknown-issue', 'issue-status', 'issue-extra-permission', 'issue-wrong-user', 'check-permission',
  'check-target', 'check-selection', 'check-app', 'expiry-missing', 'expiry-past',
  'installation', 'repo-extra', 'repo-id', 'repo-name', 'repo-owner',
  'child-error', 'child-failed', 'revoke-error', 'still-valid']) {
  test(`fails closed and cleans up known tokens: ${fault}`, async () => {
    const f = fixture(fault);
    const report = await runScopedLive(options, f.deps);
    assert.equal(report.passed, false);
    if (!['child-error', 'child-failed', 'revoke-error', 'still-valid'].includes(fault)) assert.equal(f.proofCalls, 0);
    if (['device-redirect', 'timeout', 'access-denied'].includes(fault)) assert.equal(report.revocations.length, 0);
    else assert.ok(report.revocations.some(r => r.kind === 'base'));
    if (['issue-status', 'issue-extra-permission', 'issue-wrong-user', 'check-permission', 'repo-extra', 'child-error'].includes(fault)) {
      assert.ok(f.revoked.has(scoped));
    }
    if (fault === 'unknown-issue') assert.equal(f.calls.filter(c => c.url.endsWith('/token/scoped')).length, 1);
    noSecret(report);
  });
}

test('records a finite expiration as a measurement without choosing a production ceiling', async () => {
  const report = await runScopedLive(options, fixture('expiry-valid').deps);
  assert.equal(report.passed, true);
  assert.equal(report.expiresAt, '2099-01-01T00:00:00.000Z');
  noSecret(report);
});

test('abort after issuance still uses independent cleanup request signals', async () => {
  const f = fixture();
  const controller = new AbortController();
  const report = await runScopedLive({ ...options, signal: controller.signal }, {
    ...f.deps,
    prove: async () => { controller.abort(); throw new Error('interrupted'); },
  });
  assert.equal(report.passed, false);
  assert.equal(controller.signal.aborted, true);
  assert.deepEqual(report.revocations, ['scoped', 'base'].map(kind => ({ kind, deleted: true, rejected: true })));
  assert.ok(f.calls.filter(c => c.method === 'DELETE').every(c => !c.signal.aborted));
  noSecret(report);
});

test('rejects invalid ids and injected targets before any request', async () => {
  for (const change of [{ repositoryId: '9007199254740992' }, { targetId: '-1' },
    { clientId: 'x/../../token' }, { allowed: 'https://token@github.com/x/y' }, { commit: 'bad' }]) {
    await assert.rejects(runScopedLive({ ...options, ...change }, { request() { assert.fail('network'); } }));
  }
});

test('real proof child receives scoped only, has no ambient auth, and read-only push is diagnostic', async () => {
  const root = mkdtempSync(join(tmpdir(), 'mitomein-live-dummy-'));
  try {
    const dummy = `#!${process.execPath}
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
const args = process.argv.slice(2);
const token = process.env.GH_TOKEN;
assert.ok(!token || token === ${JSON.stringify(scoped)});
for (const key of ['GITHUB_TOKEN', 'MITOMEIN_CLIENT_SECRET', 'NODE_OPTIONS', 'GIT_TRACE']) assert.equal(process.env[key], undefined);
if (args.includes('--version')) { console.log('version 2.3.4'); process.exit(0); }
if (args[0] === 'auth') { console.log('GH_TOKEN'); process.exit(token ? 0 : 1); }
if (!token) { console.log('HTTP/2.0 401 Unauthorized'); process.exit(1); }
if (args.includes('--jq')) { console.log('123'); process.exit(0); }
if (args.includes('push')) { assert.ok(args.includes('--dry-run')); process.exit(1); }
if (args.includes('clone')) mkdirSync(args.at(-1));
const denied = args.some(a => a.includes('/denied'));
console.log('HTTP/2.0 ' + (denied ? '404 Not Found' : '200 OK'));
console.error(token);
process.exit(denied ? 1 : 0);
`;
    for (const tool of ['gh', 'git']) writeFileSync(join(root, tool), dummy, { mode: 0o700 });
    const report = await executeScopedProof({ ...options, path: root }, scoped);
    assert.equal(report.passed, true);
    const push = report.results.find(r => r.name === 'scoped.git-push-dry-run');
    assert.deepEqual(push, { name: 'scoped.git-push-dry-run', met: false, outcome: 'nonzero-exit', required: false });
    noSecret(report);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
