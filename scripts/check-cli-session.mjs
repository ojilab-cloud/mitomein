import assert from 'node:assert/strict';
import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';

const h = await createCliHttpsHarness();
try {
  const { db, count, requests } = h;
  const scope = h.scope('reusable');
  const name = 'work';
  const recordPath = join(scope.home, 'mitomein', name);
  const seeds = [];
  const recordPaths = new Set();
  // Inspect only the documented record envelope, without ever printing seed bytes.
  function record(path) {
    const bytes = readFileSync(path);
    assert.equal(bytes.subarray(0, 5).toString(), 'MTMS\x01');
    seeds.push(bytes.subarray(5, 37).toString('base64url'));
    recordPaths.add(path);
    return { bytes, expiresAt: Number(bytes.readBigUInt64BE(37)), thumbprint: bytes.subarray(45, 88).toString() };
  }
  const cliSession = thumbprint => db.prepare(`SELECT h.* FROM human_sessions h JOIN workload_sessions w
    ON w.human_session_id = h.id WHERE w.key_thumbprint = ?`).bind(thumbprint).first();
  async function noNetwork(options, code, target = scope) {
    const before = requests.length;
    const result = await h.command(target, options);
    assert.equal(result.code, code, result.stderr);
    assert.equal(existsSync(result.marker), false, 'unexpected child execution');
    assert.equal(requests.length, before, 'local rejection reached HTTPS relay');
    return result;
  }
  async function login(target = scope, session = name) {
    const result = await h.command(target, { command: 'login', session, decision: 'approve' });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(existsSync(result.marker), false, 'login started a child');
    const saved = record(join(target.home, 'mitomein', session));
    // Pairing expiry and Workload Session expiry are distinct protocol values.
    const storedLines = [...result.stderr.matchAll(/^Session ([a-z0-9-]+) stored\. Expires: ([0-9]+)$/gm)];
    assert.equal(storedLines.length, 1, 'one stored-session expiry');
    assert.equal(storedLines[0][1], session);
    assert.equal(Number(storedLines[0][2]), saved.expiresAt);
    const workload = await db.prepare('SELECT * FROM workload_sessions WHERE key_thumbprint = ?').bind(saved.thumbprint).first();
    assert.equal(saved.expiresAt, workload.expires_at);
    const pairingId = new URL(result.pairing.url).hash.slice('#cli-login='.length);
    const pairing = await db.prepare('SELECT * FROM cli_logins WHERE id = ?').bind(pairingId).first();
    assert.equal(result.pairing.expiresAt, pairing.expires_at);
    assert.notEqual(result.pairing.expiresAt, saved.expiresAt);
    return { result, saved, workload };
  }

  // 1. Standalone login persists only a private session, not a Grant or credential.
  const beforeLogin = { workloads: await count('workload_sessions'), humans: await count('human_sessions'),
    grants: await count('grants'), issuances: await count('issuances') };
  const first = await login();
  assert.equal(statSync(join(scope.home, 'mitomein')).mode & 0o777, 0o700);
  assert.equal(statSync(recordPath).mode & 0o777, 0o600);
  assert.equal(await count('workload_sessions'), beforeLogin.workloads + 1);
  assert.equal(await count('human_sessions'), beforeLogin.humans + 1);
  assert.equal((await cliSession(first.saved.thumbprint)).kind, 'cli');
  assert.equal(await count('grants'), beforeLogin.grants);
  assert.equal(await count('issuances'), beforeLogin.issuances);
  assert.equal(h.providerCalls, 0);

  // 2. Two sequential processes reuse the exact Workload Session, with no logout.
  const logins = await count('cli_logins');
  const workloads = await count('workload_sessions');
  for (const markerName of ['reuse-a', 'reuse-b']) {
    const result = await h.command(scope, { session: name, markerName });
    assert.equal(result.code, 0, result.stderr);
    assert.ok(existsSync(result.marker));
    assert.equal(result.stderr.includes('Code:'), false);
    assert.equal(result.stderr.includes('ログアウトした'), false);
    assert.ok(result.stderr.includes(`Session ${name} remains until ${first.saved.expiresAt}`));
    assert.ok(result.stderr.includes('Provider での失効は要求していない'));
  }
  assert.equal(await count('cli_logins'), logins);
  assert.equal(await count('workload_sessions'), workloads);
  const permissionRequests = (await db.prepare('SELECT * FROM permission_requests').all()).results;
  assert.equal(permissionRequests.length, 2);
  assert.ok(permissionRequests.every(r => r.session_id === first.workload.id));
  assert.equal((await cliSession(first.saved.thumbprint)).revoked_at, null);

  // 3. Simultaneous processes acquire two credentials using the same record.
  const beforeParallel = await count('issuances');
  const parallel = await Promise.all(['parallel-a', 'parallel-b'].map(markerName => h.command(scope, { session: name, markerName })));
  for (const result of parallel) {
    assert.equal(result.code, 0, result.stderr);
    assert.ok(existsSync(result.marker));
  }
  assert.equal(await count('issuances'), beforeParallel + 2);
  assert.equal(await count('cli_logins'), logins);
  assert.equal(await count('workload_sessions'), workloads);
  assert.equal((await cliSession(first.saved.thumbprint)).revoked_at, null);

  // 4. One-shot run ignores the existing record and logs out only its fresh key.
  const beforeOneShot = statSync(recordPath, { bigint: true });
  const oneShot = await h.command(scope, { decision: 'approve', markerName: 'one-shot' });
  assert.equal(oneShot.code, 0, oneShot.stderr);
  assert.ok(existsSync(oneShot.marker));
  assert.ok(oneShot.stderr.includes('ログアウトした'));
  assert.equal(await count('cli_logins'), logins + 1);
  assert.equal(await count('workload_sessions'), workloads + 1);
  const afterOneShot = statSync(recordPath, { bigint: true });
  assert.ok(readFileSync(recordPath).equals(first.saved.bytes), 'one-shot modified saved record');
  assert.equal(afterOneShot.mtimeNs, beforeOneShot.mtimeNs);
  assert.equal(afterOneShot.ino, beforeOneShot.ino);
  assert.equal((await cliSession(first.saved.thumbprint)).revoked_at, null);
  const otherSessions = (await db.prepare('SELECT h.revoked_at FROM human_sessions h JOIN workload_sessions w ON w.human_session_id = h.id WHERE w.id != ?')
    .bind(first.workload.id).all()).results;
  assert.equal(otherSessions.length, 1);
  assert.notEqual(otherSessions[0].revoked_at, null);

  // 5. Content binding is checked before opening transport, even with a valid CA.
  const changedCa = join(scope.path, 'changed-ca.pem');
  writeFileSync(changedCa, Buffer.concat([readFileSync('fixtures/tls/ca.pem'), readFileSync('fixtures/tls/unrelated-ca.pem')]));
  const bindingLine = `Stored session ${name} belongs to a different Broker origin or trust anchors. Log in again with this configuration.\n`;
  const caBinding = await noNetwork({ session: name, markerName: 'ca-binding', changeConfig: c => { c.trustAnchorsFile = changedCa; } }, 2);
  assert.equal(caBinding.stderr, bindingLine);
  const originBinding = await noNetwork({ session: name, markerName: 'origin-binding', changeConfig: c => { c.brokerOrigin = h.origin.replace('localhost', '127.0.0.1'); } }, 2);
  assert.equal(originBinding.stderr, bindingLine);

  // 6. Unsafe permissions and absent runtime storage cannot trigger pairing.
  chmodSync(recordPath, 0o644);
  try {
    const unsafe = await noNetwork({ session: name, markerName: 'unsafe-mode' }, 2);
    assert.equal(unsafe.stderr, 'Invalid or unavailable runtime store.\n');
  } finally {
    chmodSync(recordPath, 0o600);
  }
  const noRuntime = await noNetwork({ command: 'login', session: name, markerName: 'no-runtime', runtimeDir: null }, 2);
  assert.equal(noRuntime.stderr, 'Invalid or unavailable runtime store.\n');

  // 7. Replacement rotates the key and revokes the previous CLI Human Session.
  const replacement = await login();
  assert.notEqual(replacement.saved.thumbprint, first.saved.thumbprint);
  assert.notEqual((await cliSession(first.saved.thumbprint)).revoked_at, null);
  assert.equal((await cliSession(replacement.saved.thumbprint)).revoked_at, null);
  assert.ok(replacement.result.stderr.includes('Previous session logout confirmed: true.'));

  // 8. Logout removes locally and revokes remotely; reuse never falls back to login.
  const logout = await h.command(scope, { command: 'logout', session: name, markerName: 'logout' });
  assert.equal(logout.code, 0, logout.stderr);
  assert.equal(existsSync(recordPath), false);
  assert.notEqual((await cliSession(replacement.saved.thumbprint)).revoked_at, null);
  const missing = await noNetwork({ session: name, markerName: 'after-logout' }, 3);
  assert.equal(missing.stderr, `No stored session ${name}. Run mitomein login --session ${name}.\n`);
  const missingLogout = await noNetwork({ command: 'logout', session: name, markerName: 'logout-again' }, 3);
  assert.equal(missingLogout.stderr, `No stored session ${name}.\n`);

  // 9. Only the Broker clock advances, so local validation passes but 401 cleans up.
  const brokerScope = h.scope('broker-expiry');
  const brokerLogin = await login(brokerScope);
  h.setOffset(brokerLogin.saved.expiresAt - Math.floor(Date.now() / 1000) + 1);
  const beforeExpired = requests.length;
  const expired = await h.command(brokerScope, { session: name, markerName: 'broker-expired' });
  assert.equal(expired.code, 4, expired.stderr);
  assert.equal(existsSync(expired.marker), false);
  assert.ok(requests.length > beforeExpired, 'Broker expiry never reached Broker');
  assert.equal(existsSync(join(brokerScope.home, 'mitomein', name)), false);
  h.setOffset(0);

  // 10. Normal login above verifies the original expiry against the Broker.
  // Alter only the synthetic local record's expiry to test the CLI clock path:
  // moving the Broker clock backwards would reject signed login requests first.
  // Broker-enforced expiry is covered independently in scenario 9.
  const localScope = h.scope('local-expiry');
  const localLogin = await login(localScope);
  const localPath = join(localScope.home, 'mitomein', name);
  const expiredBytes = Buffer.from(localLogin.saved.bytes);
  expiredBytes.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) - 1), 37);
  writeFileSync(localPath, expiredBytes);
  assert.ok(readFileSync(localPath).subarray(0, 37).equals(localLogin.saved.bytes.subarray(0, 37)));
  assert.ok(readFileSync(localPath).subarray(45).equals(localLogin.saved.bytes.subarray(45)));
  const localExpired = await noNetwork({ session: name, markerName: 'local-expired' }, 3, localScope);
  assert.equal(localExpired.stderr, `Stored session ${name} expired and was removed. Log in again.\n`);
  assert.equal(existsSync(localPath), false);

  // 11. Console denial creates neither a saved record nor a Workload Session.
  const deniedScope = h.scope('denied');
  const beforeDenied = await count('workload_sessions');
  const denied = await h.command(deniedScope, { command: 'login', session: name, decision: 'deny' });
  assert.equal(denied.code, 3, denied.stderr);
  assert.ok(denied.stderr.endsWith('Login was denied, locked, or expired.\n'));
  assert.equal(existsSync(join(deniedScope.home, 'mitomein', name)), false);
  assert.equal(await count('workload_sessions'), beforeDenied);

  // 12. Seed encodings, tokens and codes never persist in any app table or
  // non-record file. Codes occur only in their required pairing stderr lines.
  await h.assertSafe(seeds, recordPaths);
  console.log('Real CLI reusable-session acceptance passed: all 12 scenarios, offline TLS, isolated storage and synthetic credentials.');
} finally {
  await h.close();
}
