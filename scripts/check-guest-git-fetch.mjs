import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect } from 'node:tls';

// Refuse to run anywhere a mistake could reach a real service. scripts/loopback-only.sh provides this.
assert.notEqual(process.getuid(), 0, 'must not be root');
assert.match(readFileSync('/proc/self/status', 'utf8'), /^CapEff:\s+0+$/m, 'must have no effective capabilities');
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').split('\n').filter(line => line.includes(':'))
  .map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');

const { createGuestTrial, now, parse, root } = await import('./lib/guest-trial.mjs');
const { createFakeGithub, fixtureTls, git, listen } = await import('./lib/fake-github.mjs');
const { createBrokerRelay } = await import('./lib/guest-broker-relay.mjs');

// Signed challenge and fetch requests -> loopback HTTPS -> Broker trial -> synthetic
// issuance -> real git fetch -> revocation, against a loopback fake GitHub. Tokens and
// signed content are compared only as booleans, so a failure cannot print them.
const tokens = new Map(), values = [], signed = [];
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
// A body inside another JSON text, such as a report or a dumped row, has its quotes escaped.
const exposed = texts => [...values, ...signed.flatMap(({ signature, body }) => [signature, body, JSON.stringify(body).slice(1, -1)])]
  .some(value => texts.some(text => text.includes(value)));
const files = path => readdirSync(path, { recursive: true, withFileTypes: true }).filter(entry => entry.isFile())
  .map(entry => readFileSync(join(entry.parentPath, entry.name)));

try {
  // Both scans must be able to find each kind of planted value.
  const planted = { signature: 'sig1=:c3ludGhldGlj:', body: '{"synthetic":"planted body"}' };
  values.push('synthetic-planted-value');
  signed.push(planted);
  const plants = [values[0], planted.signature, planted.body, JSON.stringify({ report: planted.body })];
  for (const [args, env] of plants.flatMap(plant => [[[plant], {}], [[], { PLANTED: plant }]])) {
    const child = spawn('/bin/sh', ['-c', 'echo ready; read -r _', 'sh', ...args], { env, stdio: ['pipe', 'pipe', 'ignore'] });
    const exited = once(child, 'exit');
    try {
      await once(child.stdout, 'data');
      assert(exposed(processes(child.pid)), 'process scan must detect a planted value');
    } finally {
      child.stdin.end();
      await exited;
    }
  }
  for (const plant of plants) {
    writeFileSync(join(directory, 'planted'), plant);
    assert(exposed(files(directory)), 'file scan must detect a planted value');
  }
  rmSync(join(directory, 'planted'));
  assert(!exposed(files(directory)), 'control: nothing else may match');
  values.length = signed.length = 0;

  let driver, scans = 0;
  // Only the driver's own requests: another client's bytes, perhaps empty, are not secrets to look for.
  const relay = await createBrokerRelay({ tls: fixtureTls, onSigned(signature, body) { if (driver) signed.push({ signature, body }); } });
  closers.unshift(relay.close);
  const trial = await createGuestTrial({ example: 'guest-git-driver', loopbackOrigin: relay.origin, token(count) {
    const value = `synthetic-guest-git-${count}-token`;
    values.push(value);
    tokens.set(value, trial.minted.at(-1).repository_ids);
    return value;
  } });
  closers.unshift(trial.close);
  relay.connect(trial);
  /** The Broker's own record of a body proves that the scans look for what was really sent. */
  const recorded = body => trial.db.prepare('SELECT count(*) AS n FROM hyperv_direct_issuances WHERE request_digest = ?')
    .bind(createHash('sha256').update(body).digest('base64url')).first('n');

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
  /** One driver process. `broker` overrides the relay's answer to either request. */
  async function run({ mode = {}, claims = {}, options = {}, broker = {} } = {}) {
    Object.assign(github.state, { mode, requests: [] });
    Object.assign(relay.state, { mode: broker, forwarded: [] });
    const before = trial.minted.length, signedBefore = signed.length, workDir = join(directory, `run-${++runs}`);
    driver = spawn(join(root, 'target/debug/examples/guest-git-driver'), { env: { PATH: process.env.PATH, ...hostile } });
    const timer = setTimeout(() => driver.kill('SIGKILL'), 60_000);
    let stdout = '', stderr = '';
    driver.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    driver.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    driver.stdin.on('error', () => {});
    driver.stdin.end(`${JSON.stringify({ claims: { ...trial.claims({}), permit: 'permit', ...claims },
      trial: { github: github.origin, ca: testCa, brokerCa: testCa, workDir, ...options } })}\n`);
    const [code] = await once(driver, 'close');
    clearTimeout(timer);
    assert(!exposed([stdout, stderr]), 'token or signed content in output');
    const observed = { minted: trial.minted.length - before, forwarded: relay.state.forwarded };
    // Every request that arrived is being looked for, including one answered without the Broker.
    const sent = signed.slice(signedBefore), unforwarded = Object.values(broker).filter(({ before }) => before).length;
    assert.equal(sent.length, observed.forwarded.length + unforwarded, 'every signed request must be scanned for');
    assert(sent.every(({ signature }) => /^sig1=:[A-Za-z0-9+/]{64,}={0,2}:$/.test(signature)), 'signature must be scanned for');
    if (observed.minted) assert.equal(await recorded(sent.at(-1).body), 1, 'the recorded body must be scanned for');
    if (code === 2) return { refused: true, output: stdout.length, ...observed };
    assert.equal(code, 0, 'driver failed');
    assert(!exposed(files(directory)), 'token or signed content in a file');
    const report = parse(stdout, 'driver');
    // False would mean inheritable; a value refused before the pipe exists has no probe.
    if (report.git !== null && report.git !== 'not-run') assert.equal(report.siblingBefore, true);
    assert.notEqual(report.siblingDuring, false);
    if (report.issuance === 'delivered') {
      assert.equal(report.challenge, 'received');
      assert.deepEqual(relay.state.forwarded, ['challenge', 'request'], 'each request is sent exactly once');
    }
    return { ...report, ...observed, requests: github.state.requests, workDir };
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
  assert.equal(notStarted.siblingBefore, true);
  assert.deepEqual(outcome(notStarted), { issuance: 'delivered', git: 'not-run', revocation: 'confirmed', minted: 1 });
  assert.deepEqual(notStarted.requests, ['revoke']);
  // A value that would add credential protocol lines reaches neither git nor the network.
  const malformed = await run({ broker: { request: {
    after: () => '{"status":"delivered","token":"synthetic\\nhost=other.invalid","expiresAt":1800003600}' } } });
  assert.deepEqual(outcome(malformed), { issuance: 'delivered', git: 'not-run', revocation: 'failed', minted: 1 });
  assert.deepEqual(malformed.requests, []);

  // Keep the actual delivered token but lose its expiry. No fetch; still revoke once.
  const incomplete = await run({ broker: { request: { after: result => JSON.stringify({ ...result, expiresAt: undefined }) } } });
  assert.deepEqual(outcome(incomplete), { issuance: 'delivered', git: 'not-run', revocation: 'confirmed', minted: 1 });
  assert.deepEqual(incomplete.requests, ['revoke']);

  // Without a delivered token git never starts. A lost answer may still be an issuance:
  // here the Broker has always recorded a delivery that the guest cannot know about.
  const lost = answer => result => { assert(result.status === 'delivered'); return answer; };
  for (const [name, answer, issuance] of [['connection closed', undefined, 'unknown'], ['empty', '', 'unknown'],
    ['not a result', '{"status":"delivered"}', 'unknown'], ['too long', `{"status":"rejected"}${' '.repeat(65536)}`, 'unknown'],
    ['rejected', '{"status":"rejected"}', 'rejected']]) {
    const result = await run({ broker: { request: { after: lost(answer) } } });
    assert.deepEqual(outcome(result), { issuance, git: null, revocation: null, minted: 1 }, name);
    assert.deepEqual(result.forwarded, ['challenge', 'request'], name);
    assert.deepEqual(result.requests, [], name);
  }

  // Either Broker request may fail. Nothing is repeated, redirected or fetched, and
  // without a challenge the fetch request is never signed or sent.
  const redirect = response => response.writeHead(307, { location: `${stray.origin}/__trial/hyperv/request` }).end();
  const failure = response => response.writeHead(500).end('{"status":"rejected"}');
  const attempts = [];
  const counted = answer => response => { attempts.push(1); answer(response); };
  const unissued = { git: null, revocation: null, minted: 0 };
  for (const [name, stage, answer] of ['challenge', 'request'].flatMap(stage => [['closed', stage, response => response.destroy()],
    ['redirect', stage, redirect], ['server error', stage, failure]])) {
    attempts.length = 0;
    const result = await run({ broker: { [stage]: { before: counted(answer) } } }), first = stage === 'challenge';
    assert.deepEqual(outcome(result), { ...unissued, issuance: first ? 'not-requested' : 'unknown' }, `${stage}: ${name}`);
    assert.equal(result.challenge, first ? 'unknown' : 'received', `${stage}: ${name}`);
    assert.deepEqual(result.forwarded, first ? [] : ['challenge'], `${stage}: ${name}`);
    assert.equal(attempts.length, 1, `${stage}: ${name} must not be retried`);
    assert.deepEqual(result.requests, []);
  }
  for (const [name, options, challenge] of [
    ['answer lost after issue', { broker: { challenge: { after: () => undefined } } }, 'unknown'],
    ['malformed challenge', { broker: { challenge: { after: () => '{"challenge":"x"}' } } }, 'unknown'],
    ['unregistered key', { claims: { storeDir: trial.other.directory } }, 'rejected'],
    ['other permit', { claims: { permit: 'other' } }, 'rejected'],
  ]) {
    const result = await run(options);
    assert.deepEqual(outcome(result), { ...unissued, issuance: 'not-requested' }, name);
    assert.equal(result.challenge, challenge, name);
    assert.deepEqual(result.forwarded, ['challenge'], name);
    assert.deepEqual(result.requests, [], name);
  }

  // TLS to the Broker. A peer that is unverified at either request receives no HTTP.
  for (const [name, input] of [['untrusted CA', { options: { brokerCa: join(root, 'fixtures/tls/unrelated-ca.pem') } }],
    ['wrong host name', { claims: { origin: otherName.origin }, options: { brokerCa: otherCa } }]]) {
    const result = await run(input);
    assert.deepEqual(outcome(result), { ...unissued, issuance: 'not-requested' }, name);
    assert.equal(result.challenge, 'not-requested', name);
    assert.deepEqual(result.forwarded, [], name);
    assert.deepEqual(result.requests, [], name);
  }
  const bothCas = join(directory, 'both-cas.pem');
  writeFileSync(bothCas, Buffer.concat([readFileSync(testCa), readFileSync(otherCa)]));
  for (const [name, tls, brokerCa, issuance] of [['untrusted CA', certificate('localhost'), testCa, 'not-requested'],
    ['wrong host name', certificate('other.invalid'), bothCas, 'not-requested'],
    ['same CA, right name', certificate('localhost'), bothCas, 'delivered']]) {
    const result = await run({ options: { brokerCa }, broker: { challenge: { after(answer) {
      relay.setTls(tls); // The second connection meets another certificate.
      return JSON.stringify(answer);
    } } } });
    relay.setTls(fixtureTls);
    assert.equal(result.challenge, 'received', name);
    const delivered = issuance === 'delivered';
    assert.deepEqual(outcome(result), delivered ? { issuance, git: 0, revocation: 'confirmed', minted: 1 } : { ...unissued, issuance }, name);
    assert.deepEqual(result.forwarded, delivered ? ['challenge', 'request'] : ['challenge'], name);
    assert.deepEqual(result.requests, delivered
      ? ['GET', 'GET authenticated', 'POST authenticated', 'POST authenticated', 'revoke'] : [], name);
  }

  // Other destinations are refused before a request is signed or a token issued.
  for (const input of [{ claims: { repositoryId: 32 } }, ...['https://github.com', 'https://broker.example', 'https://localhost.example:443',
    'https://127.0.0.1:443', 'https://localhost', 'https://x@localhost:443', 'http://localhost:443']
    .flatMap(origin => [{ options: { github: origin } }, { claims: { origin } }])]) {
    assert.deepEqual(await run(input), { refused: true, output: 0, minted: 0, forwarded: [] });
  }
  driver = undefined;

  // Other local clients can reach the relay, but not the trial's controls or its host.
  /** Exact bytes on one verified connection: no client library adds or repairs a header. */
  const raw = (request, { method = 'POST', target = new URL(request.url).pathname, headers = {}, extra = [], body = request.body } = {}) =>
    new Promise((resolve, reject) => {
      const { port, host } = new URL(relay.origin);
      const fields = { host, 'user-agent': 'check', 'accept-encoding': 'identity', 'content-length': body.length, ...request.headers, ...headers };
      const socket = connect({ host: 'localhost', port, ca: readFileSync(testCa) }, () => socket.write(Buffer.concat([Buffer.from(
        `${method} ${target} HTTP/1.1\r\n${[...Object.entries(fields).filter(([, value]) => value !== undefined), ...extra]
          .map(([name, value]) => `${name}: ${value}\r\n`).join('')}\r\n`), body])));
      const chunks = [];
      socket.on('data', chunk => chunks.push(chunk)).on('error', reject).on('close', () => {
        const [head, text] = Buffer.concat(chunks).toString().split('\r\n\r\n');
        const status = Number(head.split(' ')[1]);
        // Undo chunking if any: every accepted answer is one JSON line.
        resolve({ status, result: status === 200 ? parse(/^(?:[0-9a-f]+\r\n)?(.*)/.exec(text)[1], 'relay') : undefined });
      });
    });
  Object.assign(relay.state, { mode: {}, forwarded: [] });
  const count = table => trial.db.prepare(`SELECT count(*) AS n FROM ${table}`).first('n');
  const ledger = async () => [trial.minted.length, ...await Promise.all(['hyperv_direct_challenges', 'hyperv_direct_challenge_nonces',
    'hyperv_direct_issuances', 'hyperv_direct_permits'].map(count))];
  // Signed here, so known without the relay.
  const known = request => { signed.push({ signature: request.headers.Signature, body: request.body.toString() }); return request; };
  const challengeRequest = known(trial.signChallenge()), untouched = await ledger();
  for (const [name, change] of Object.entries({
    'control path': { target: '/test/confirm', body: Buffer.from('"scheduled"') },
    'direct challenge': { target: '/test/challenge' },
    query: { target: '/__trial/hyperv/challenge?x=1' },
    'absolute target': { target: `${relay.origin}/__trial/hyperv/challenge` },
    'encoded path': { target: '/__trial/hyperv/%63hallenge' },
    method: { method: 'PUT' },
    'other host': { headers: { host: 'broker.example' } },
    'missing signature': { headers: { Signature: undefined } },
    'too long': { body: Buffer.alloc(16385, 32) },
    'chunked body': { headers: { 'content-length': undefined, 'transfer-encoding': 'chunked' }, body: Buffer.from('0\r\n\r\n') },
    'repeated signature': { extra: [['signature', 'sig1=:AA==:']] },
    ...Object.fromEntries(['x-test-clock', 'x-test-skew', 'x-test-pause', 'x-test-challenge', 'x-test-environment', 'x-trial-host-payload',
      'x-trial-host-signature', 'mf-original-url', 'cookie', 'authorization'].map(header => [header, { extra: [[header, '1']] }])),
  })) assert.equal((await raw(challengeRequest, change)).status, 403, name);
  assert.deepEqual(relay.state.forwarded, [], 'a refused request must not reach workerd');
  assert.deepEqual(await ledger(), untouched, 'a refused request must not change the ledger');
  // Unsigned bodies pass the relay's framing checks, but not the Broker, and are not scanned for.
  const scanned = signed.length;
  for (const body of ['', 'a']) assert.equal((await raw(challengeRequest, { body: Buffer.from(body) })).result, null);
  assert.deepEqual(relay.state.forwarded, ['challenge', 'challenge']);
  assert.deepEqual(await ledger(), untouched, 'an unsigned body must not change the ledger');
  assert.equal(signed.length, scanned);
  // The very same signed bytes were acceptable all along, exactly once.
  const { result: issued } = await raw(challengeRequest);
  assert(issued, 'control: unchanged request must be accepted');
  assert.equal((await raw(challengeRequest)).result, null, 'the Broker must refuse a repeated challenge request');

  // Genuine guest signatures over anything but the fixture's own fetch get no host evidence.
  relay.state.forwarded = [];
  const fetchRequest = changes => known(trial.sign(trial.claims(issued, changes)));
  const elsewhere = await trial.issueChallenge(); // Issued by the Broker, but not through this relay.
  const unattested = await ledger(), request = fetchRequest();
  for (const [name, changes] of Object.entries({ repository: { repositoryId: 32 }, ttl: { ttl: 21 }, human: { human: 'other' },
    workload: { workload: 'other' }, 'other challenge': { challenge: elsewhere.challenge } })) {
    assert.equal((await raw(fetchRequest(changes))).status, 403, name);
  }
  // Not even a document that differs only in its request ID, the one value that may vary.
  for (const [name, id] of [['absent', ''], ['empty', '"request":"",'], ['short', '"request":"x",'], ['not a string', '"request":null,']]) {
    const body = request.body.toString().replace(/"request":"[^"]+",/, id);
    assert(body !== request.body.toString(), 'alteration must change the body');
    assert.equal((await raw(request, { body: Buffer.from(body) })).status, 403, `request ID ${name}`);
  }
  assert.deepEqual(relay.state.forwarded, []);
  assert.deepEqual(await ledger(), unattested, 'an unattested request must not change the ledger');
  const before = trial.minted.length;
  assert.equal((await raw(request)).result.status, 'delivered', 'control: the fixture fetch must be attested');
  assert.equal(await recorded(request.body), 1, 'the ledger must record exactly the signed body');
  assert.equal((await raw(request)).status, 403, 'one challenge must be attested only once');
  assert.equal((await trial.send(request, issued.challenge)).status, 'rejected', 'the Broker must refuse a replay with valid evidence');
  // Host evidence does not replace the registered guest key.
  const { result: next } = await raw(known(trial.signChallenge()));
  assert.equal((await raw(known(trial.sign(trial.claims(next, { storeDir: trial.other.directory }))))).result.status, 'rejected');
  assert.equal(trial.minted.length, before + 1);
  assert(!exposed(files(directory)), 'token or signed content in a file');

  assert.equal(strayRequests, 0, 'another destination was contacted');
  assert.equal(github.failures(), 0, 'fake GitHub or process scan failed');
  assert.equal(relay.failures(), 0, 'relay failed');
  const storedRows = async () => {
    const { results: tables } = await trial.db.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '\\_cf%' ESCAPE '\\'").all();
    return Promise.all(tables.map(async ({ name }) => JSON.stringify((await trial.db.prepare(`SELECT * FROM "${name}"`).all()).results)));
  };
  const rows = await storedRows();
  assert(rows.some(text => text.includes('synthetic-user')), 'database scan must see stored rows');
  assert(!exposed(rows), 'token or signed content in D1');
  // Last, because it stores real signed content: the same scan must find each kind.
  await trial.db.prepare('CREATE TABLE planted (value TEXT)').run();
  for (const value of [values[0], signed[0].signature, signed[0].body]) {
    await trial.db.batch([trial.db.prepare('DELETE FROM planted'), trial.db.prepare('INSERT INTO planted VALUES (?)').bind(value)]);
    assert(exposed(await storedRows()), 'database scan must detect a planted value');
  }
  for (const table of ['workload_sessions', 'cli_logins', 'grants']) assert.equal(await count(table), 0, table);
  assert.equal(await count('hyperv_direct_issuances'), trial.minted.length);
  console.log(`Guest git fetch: ${runs} isolated runs; two guest-signed requests reached the Broker trial over verified loopback TLS, and the synthetic issuance one real git fetch, then one revocation. No live GitHub, VM or Windows host.`);
} finally {
  for (const close of closers) await close();
}
