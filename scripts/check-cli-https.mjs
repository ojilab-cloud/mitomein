import assert from 'node:assert/strict';
import { existsSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { createCliHttpsHarness, isolatedCli } from './lib/cli-https-harness.mjs';

const harness = await createCliHttpsHarness({ executable: isolatedCli() });
try {
  const { db, count, requests } = harness;
  await harness.delegate();
  async function run(name, changeConfig, decision) {
    const scope = harness.scope(name);
    const result = await harness.command(scope, { changeConfig, decision });
    assert.deepEqual(readdirSync(scope.home), [], 'one-shot CLI persisted data in HOME/runtime/config/tmp');
    return { ...result, marker: existsSync(result.marker) };
  }
  const approved = await run('approved', undefined, 'approve');
  assert.equal(approved.code, 0, approved.stderr);
  assert.equal(approved.marker, true);
  assert.equal(harness.providerCalls, 1);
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
  const application = JSON.parse(requests.find(r => r.path === '/v1/requests').body);
  const presentation = JSON.parse(requests.find(r => r.path === '/v1/credentials').body);
  assert.equal(application.audience, `${harness.origin}/v1/credentials`);
  assert.deepEqual(presentation.recipient, { issuer: `${harness.origin}/cli`, subject: workload.id });
  assert.deepEqual(presentation.permissions, application.requests.map(entry => entry.permission));
  assert.equal(presentation.assertions.length, 2);
  await harness.assertReported(1);
  assert.ok(approved.stderr.includes('失効は確認できていません'));
  assert.ok(approved.stderr.includes('ログアウトした'));

  const denied = await run('denied', undefined, 'deny');
  assert.equal(denied.code, 3, denied.stderr);
  assert.equal(denied.marker, false);
  assert.equal(await count('workload_sessions'), 1, 'denial created a session');
  assert.equal((await db.prepare("SELECT count(*) AS n FROM human_sessions WHERE kind = 'cli'").first()).n, 1);
  assert.equal(harness.providerCalls, 1);
  const beforeUntrusted = requests.length;
  const untrusted = await run('untrusted', c => { c.trustAnchorsFile = resolve('fixtures/tls/unrelated-ca.pem'); });
  assert.equal(untrusted.code, 3, untrusted.stderr);
  assert.equal(untrusted.marker, false);
  assert.equal(requests.length, beforeUntrusted, 'untrusted TLS delivered an HTTP request');
  const invalid = await run('invalid', c => { delete c.loginWaitSeconds; });
  assert.equal(invalid.code, 2, invalid.stderr);
  assert.equal(invalid.marker, false);
  assert.equal(requests.length, beforeUntrusted, 'invalid settings delivered an HTTP request');
  await harness.assertSafe();
  console.log('Real CLI HTTPS acceptance passed: Permit/child/logout, denial, untrusted CA, invalid config, no persisted credential or session key files.');
} finally {
  await harness.close();
}
