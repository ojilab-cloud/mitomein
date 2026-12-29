import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

// Refuse to run anywhere a mistake could reach a real service. scripts/loopback-only.sh provides this.
assert.notEqual(process.getuid(), 0, 'must not be root');
assert.match(readFileSync('/proc/self/status', 'utf8'), /^CapEff:\s+0+$/m, 'must have no effective capabilities');
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').split('\n').filter(line => line.includes(':'))
  .map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');

const { createGuestTrial, now, parse, root } = await import('./lib/guest-trial.mjs');
const { createFakeGithub, fixtureTls, git, listen } = await import('./lib/fake-github.mjs');

// Synthetic issuance -> pipe -> real git fetch -> revocation, against a loopback fake
// GitHub. Tokens are compared only as booleans, so a failure cannot print one.
const tokens = new Map(), values = [];
const directory = mkdtempSync(join(tmpdir(), 'mitomein-guest-git-'));
process.env.TMPDIR = directory; // Miniflare state is then scanned for tokens and removed even on failure.
const testCa = join(root, 'fixtures/tls/ca.pem');
const closers = [() => rmSync(directory, { recursive: true, force: true })];

/** argv and environment of `pid` and its descendants: only processes this check started. */
function processes(pid) {
  try {
    const children = readdirSync(`/proc/${pid}/task`).flatMap(task =>
      readFileSync(`/proc/${pid}/task/${task}/children`, 'utf8').split(' ').filter(Boolean));
    return [readFileSync(`/proc/${pid}/cmdline`, 'utf8') + readFileSync(`/proc/${pid}/environ`, 'utf8'),
      ...children.flatMap(processes)];
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ESRCH') return []; // Exited meanwhile.
    throw error;
  }
}
const exposed = texts => values.some(value => texts.some(text => text.includes(value)));
const files = path => readdirSync(path, { recursive: true, withFileTypes: true }).filter(entry => entry.isFile())
  .map(entry => readFileSync(join(entry.parentPath, entry.name)));

try {
  // Both scans must be able to find a planted value.
  values.push('synthetic-planted-value');
  for (const [args, env] of [[['synthetic-planted-value'], {}], [[], { PLANTED: 'synthetic-planted-value' }]]) {
    const child = spawn('/bin/sh', ['-c', 'echo ready; read -r _', 'sh', ...args], { env, stdio: ['pipe', 'pipe', 'ignore'] });
    await once(child.stdout, 'data');
    assert(exposed(processes(child.pid)), 'process scan must detect a planted value');
    child.stdin.end();
    await once(child, 'exit');
  }
  writeFileSync(join(directory, 'planted'), values[0]);
  assert(exposed(files(directory)), 'file scan must detect a planted value');
  rmSync(join(directory, 'planted'));
  values.length = 0;

  const trial = await createGuestTrial({ example: 'guest-git-driver', token(count) {
    const value = `synthetic-guest-git-${count}-token`;
    values.push(value);
    tokens.set(value, trial.minted.at(-1).repository_ids);
    return value;
  } });
  closers.unshift(trial.close);

  let driver, scans = 0;
  const onRequest = () => {
    if (!driver) return; // The harness itself is asking whether a token still works.
    const seen = processes(driver.pid);
    // The remote helper's own argv proves that the git children were visible.
    if (seen.some(text => text.includes('remote-https'))) scans++;
    assert(!exposed(seen), 'token in argv or environment');
  };
  const github = await createFakeGithub({ directory: join(directory, 'github'), tls: fixtureTls, tokens, onRequest });
  closers.unshift(github.close);
  let strayRequests = 0;
  const stray = await listen(fixtureTls, async (_, response) => { strayRequests++; response.writeHead(200).end(); });
  closers.unshift(stray.close);

  // The same test CA cannot vouch for another host name: only the name is wrong here.
  const openssl = args => assert.equal(spawnSync('openssl', args, { cwd: directory, stdio: 'ignore' }).status, 0, 'openssl');
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca-key.pem', '-out', 'ca.pem', '-days', '2',
    '-subj', '/CN=Mitomein TEST ONLY other name CA', '-addext', 'keyUsage=critical,keyCertSign']);
  const certificate = name => {
    writeFileSync(join(directory, 'san'), `subjectAltName=DNS:${name}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n`);
    openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'key.pem', '-out', 'request.pem', '-subj', `/CN=${name}`]);
    openssl(['x509', '-req', '-in', 'request.pem', '-CA', 'ca.pem', '-CAkey', 'ca-key.pem', '-CAcreateserial', '-days', '2',
      '-out', 'cert.pem', '-extfile', 'san']);
    return { key: readFileSync(join(directory, 'key.pem')), cert: readFileSync(join(directory, 'cert.pem')) };
  };
  const otherName = await listen(certificate('other.invalid'), async (_, response) => { strayRequests++; response.end(); });
  closers.unshift(otherName.close);
  const verifiedRequests = [];
  const sameCa = await listen(certificate('localhost'), async (request, response) => {
    verifiedRequests.push(request.method);
    response.writeHead(404).end();
  });
  closers.unshift(sameCa.close);

  // Caller settings that would redirect git, add credentials, or disable TLS checks.
  const hostile = { GIT_CONFIG_COUNT: '2', GIT_CONFIG_KEY_0: `url.${stray.origin}/.insteadOf`, GIT_CONFIG_VALUE_0: `${github.origin}/`,
    GIT_CONFIG_KEY_1: 'credential.helper', GIT_CONFIG_VALUE_1: '!echo password=synthetic-other-helper', GIT_ASKPASS: '/bin/false',
    GIT_SSL_NO_VERIFY: '1', HTTPS_PROXY: stray.origin, https_proxy: stray.origin, GIT_DIR: '/nonexistent' };
  let runs = 0;
  /** One driver process. `reply` may replace the issuer's answer after the request is sent. */
  async function run({ mode = {}, claims = {}, options = {}, reply } = {}) {
    Object.assign(github.state, { mode, requests: [] });
    const before = trial.minted.length, workDir = join(directory, `run-${++runs}`);
    const issued = await trial.issueChallenge();
    driver = spawn(join(root, 'target/debug/examples/guest-git-driver'), { env: { PATH: process.env.PATH, ...hostile } });
    const timer = setTimeout(() => driver.kill('SIGKILL'), 60_000);
    const lines = [];
    let stderr = '', answered;
    driver.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    driver.stdin.on('error', () => {});
    driver.stdin.write(`${JSON.stringify({ claims: trial.claims(issued, claims),
      trial: { github: github.origin, ca: testCa, workDir, ...options } })}\n`);
    createInterface({ input: driver.stdout }).on('line', line => {
      lines.push(line);
      if (lines.length > 1) return;
      answered = trial.send(trial.received(parse(line, 'driver')), issued.challenge)
        .then(result => driver.stdin.end(typeof reply === 'function' ? reply(result)
          : reply === undefined ? `${JSON.stringify(result)}\n` : reply))
        .catch(error => { driver.kill('SIGKILL'); throw error; });
      answered.catch(() => {}); // Reported below, after the driver has exited.
    });
    const [code] = await once(driver, 'close');
    clearTimeout(timer);
    await answered;
    assert(!exposed([...lines, stderr]), 'token in output');
    if (code === 2) return { refused: true, output: lines.length, minted: trial.minted.length - before };
    assert.equal(code, 0, 'driver failed');
    assert(!exposed(files(directory)), 'token in a file');
    const report = parse(lines[1], 'driver');
    // False would mean inheritable; a value refused before the pipe exists has no probe.
    if (report.revocation && reply === undefined) assert.equal(report.siblingBefore, true);
    assert.notEqual(report.siblingDuring, false);
    return { ...report, minted: trial.minted.length - before, requests: github.state.requests, workDir };
  }
  const accepted = token => new Promise((resolve, reject) => httpsRequest(
    `${github.origin}/example/repo.git/info/refs?service=git-upload-pack`,
    { ca: readFileSync(testCa), headers: { authorization: `Basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}` } },
    response => { response.resume(); resolve(response.statusCode === 200); }).on('error', reject).end());
  const outcome = ({ issuance, git: status, revocation, minted }) => ({ issuance, git: status, revocation, minted });

  // Success, for every revocation result. Only a confirmed one ends the token.
  for (const [revoke, revocation] of [[undefined, 'confirmed'], [403, 'failed'], [500, 'unknown'], ['drop', 'unknown']]) {
    scans = 0;
    const result = await run({ mode: { revoke } });
    assert.deepEqual(outcome(result), { issuance: 'delivered', git: 0, revocation, minted: 1 });
    assert.deepEqual(result.requests, ['GET', 'GET authenticated', 'POST authenticated', 'POST authenticated', 'revoke']);
    assert.equal(scans, 4, 'every git request must be scanned while its processes live');
    const checkout = join(result.workDir, 'checkout');
    assert.equal(git(checkout, ['rev-parse', 'refs/remotes/origin/main']), github.commit);
    assert.equal(git(checkout, ['cat-file', 'blob', `${github.commit}:fixture.txt`]), 'synthetic fixture');
    assert.equal(result.possiblyValidUntil, revocation === 'confirmed' ? undefined : now + 3600);
    // An unrelated child spawned beside the running git cannot inherit the credential pipe.
    assert.equal(result.siblingDuring, true);
  }
  driver = undefined;
  github.state.mode = {};
  assert.deepEqual(await Promise.all(values.map(accepted)), [false, true, true, true], 'revoked token must be refused');

  // Failed fetches: one issuance, one authenticated attempt at most, still one revocation.
  for (const [name, mode, requests] of [
    ['authentication refused', { deny: true }, ['GET', 'GET authenticated']],
    ['name now denotes repository 32', { repositoryId: 32 }, ['GET', 'GET authenticated']],
    ['redirect before authentication', { redirectFirst: stray.origin }, ['GET']],
    ['redirect after authentication', { redirectAuthenticated: stray.origin }, ['GET', 'GET authenticated']],
  ]) {
    const result = await run({ mode });
    assert.deepEqual(outcome(result), { issuance: 'delivered', git: 128, revocation: 'confirmed', minted: 1 }, name);
    assert.deepEqual(result.requests, [...requests, 'revoke'], name);
  }
  const unknown = await run({ mode: { deny: true, revoke: 500 } });
  assert.deepEqual(outcome(unknown), { issuance: 'delivered', git: 128, revocation: 'unknown', minted: 1 });

  // TLS: neither git nor revocation may send anything to an unverified peer.
  const otherCa = join(directory, 'ca.pem');
  for (const [name, options] of [['untrusted CA', { ca: join(root, 'fixtures/tls/unrelated-ca.pem') }],
    ['wrong host name', { github: otherName.origin, ca: otherCa }]]) {
    const result = await run({ options });
    assert.deepEqual(outcome(result), { issuance: 'delivered', git: 128, revocation: 'failed', minted: 1 }, name);
    assert.deepEqual(result.requests, [], name);
  }
  // Same CA, right name: the refusal above was the name, not the CA. Its 404 is a real answer.
  assert.equal((await run({ options: { github: sameCa.origin, ca: otherCa } })).revocation, 'failed');

  assert.deepEqual(verifiedRequests, ['GET', 'DELETE'], 'the trusted peer must receive both requests');

  // Real git asks the helper about one target; only the exact one is answered.
  for (const [question, status] of [['exact', 0], ['twice', 128], ['other-repository', 128], ['path-suffix', 128], ['other-port', 128],
    ['other-host', 128], ['plain-http', 128]]) {
    const result = await run({ options: { question } });
    assert.deepEqual(outcome(result), { issuance: 'delivered', git: status, revocation: 'confirmed', minted: 1 }, question);
    assert.deepEqual(result.requests, ['revoke'], question);
  }

  // Delivered but git could not start: still one revocation.
  const notStarted = await run({ options: { missingShell: true } });
  assert.deepEqual(outcome(notStarted), { issuance: 'delivered', git: 'not-run', revocation: 'confirmed', minted: 1 });
  assert.deepEqual(notStarted.requests, ['revoke']);
  // A value that would add credential protocol lines reaches neither git nor the network.
  const malformed = await run({ reply: '{"status":"delivered","token":"synthetic\\nhost=other.invalid","expiresAt":1800003600}\n' });
  assert.deepEqual(outcome(malformed), { issuance: 'delivered', git: 'not-run', revocation: 'failed', minted: 1 });
  assert.deepEqual(malformed.requests, []);

  // Keep the actual delivered token but lose its expiry. No fetch; still revoke once.
  const incomplete = await run({ reply: result => `${JSON.stringify({ ...result, expiresAt: undefined })}\n` });
  assert.deepEqual(outcome(incomplete), { issuance: 'delivered', git: 'not-run', revocation: 'confirmed', minted: 1 });
  assert.deepEqual(incomplete.requests, ['revoke']);

  // Without a delivered token git never starts. A lost answer may still be an issuance.
  for (const [reply, issuance] of [['', 'unknown'], ['{"status":"rejected"}\n', 'rejected']]) {
    const result = await run({ reply });
    assert.deepEqual(outcome(result), { issuance, git: null, revocation: null, minted: 1 });
    assert.deepEqual(result.requests, []);
  }
  // Other destinations are refused before a request is signed or a token issued.
  for (const input of [{ claims: { repositoryId: 32 } }, ...['https://github.com', 'https://localhost.example:443',
    'https://127.0.0.1:443', 'https://localhost', 'https://x@localhost:443', 'http://localhost:443']
    .map(origin => ({ options: { github: origin } }))]) {
    assert.deepEqual(await run(input), { refused: true, output: 0, minted: 0 });
  }

  assert.equal(strayRequests, 0, 'another destination was contacted');
  assert.equal(github.failures(), 0, 'fake GitHub or process scan failed');
  const { results: tables } = await trial.db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '\\_cf%' ESCAPE '\\'").all();
  const rows = [];
  for (const { name } of tables) rows.push(JSON.stringify((await trial.db.prepare(`SELECT * FROM "${name}"`).all()).results));
  assert(rows.some(text => text.includes('synthetic-user')), 'database scan must see stored rows');
  assert(!exposed(rows), 'token in D1');
  const count = table => trial.db.prepare(`SELECT count(*) AS n FROM ${table}`).first('n');
  for (const table of ['workload_sessions', 'cli_logins', 'grants']) assert.equal(await count(table), 0, table);
  assert.equal(await count('hyperv_direct_issuances'), trial.minted.length);
  console.log(`Guest git fetch: ${runs} isolated runs; synthetic issuance reached one real git fetch over verified loopback TLS, then one revocation. No live GitHub, VM or Windows host.`);
} finally {
  for (const close of closers) await close();
}
