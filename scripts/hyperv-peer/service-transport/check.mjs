import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Offline: the real C# transport and observation builder on Mono, over an
// in-memory Winsock stand-in. No socket, key, CLI, Broker or VM is used.
assert.equal(process.platform, 'linux');
const [flag, mono, ...extra] = process.argv.slice(2);
assert(flag === '--mono-root' && mono && !extra.length, 'usage: check.mjs --mono-root <extracted Mono 6.8 root>');
const here = fileURLToPath(new URL('./', import.meta.url));
const temporary = mkdtempSync(join(tmpdir(), 'mitomein-service-transport-'));
try {
  const runtime = join(mono, 'usr/bin/mono-sgen'), libraries = join(mono, 'usr/lib/mono/4.5');
  const env = { MONO_PATH: libraries, MONO_CFG_DIR: join(mono, 'etc'), HOME: temporary, LC_ALL: 'C.UTF-8' };
  const stub = join(temporary, 'synthetic-winsock.so'), fixture = join(temporary, 'SyntheticTransport.exe');
  const succeed = run => assert.equal(run.status, 0, String(run.error ?? run.stdout + run.stderr));
  succeed(spawnSync('cc', ['-std=c11', '-D_DEFAULT_SOURCE', '-Wall', '-Wextra', '-Werror', '-fno-builtin', '-shared', '-fPIC',
    '-Wl,-Bsymbolic', '-o', stub, join(here, 'synthetic-winsock.c')], { encoding: 'utf8' }));
  succeed(spawnSync(runtime, [join(libraries, 'mcs.exe'), '-langversion:5', '-warn:4', '-warnaserror', '-r:System.Core.dll', `-out:${fixture}`,
    join(here, '../service-wire/GuestRegistrationObservation.cs'),
    ...['GuestRegistrationExchange.cs', 'HyperVRegistrationSocket.cs', 'SyntheticTransport.cs'].map(name => join(here, name))], { env, encoding: 'utf8' }));
  writeFileSync(`${fixture}.config`, `<configuration><dllmap dll="Ws2_32.dll" target="${stub}"/></configuration>`);

  const now = 1_800_000_000, vm = randomUUID(), other = randomUUID();
  const origin = 'https://broker.invalid', host = randomUUID(), challenge = randomBytes(32).toString('base64url');
  // Shapes only: the host does not verify the guest signature, so random bytes suffice.
  const payload = Buffer.from(JSON.stringify(['mitomein-hyperv-guest-registration-v1', origin, challenge, now - 10, now + 200,
    host, vm, 1000, 'workload', randomBytes(1952).toString('base64url')])).toString('base64url');
  const signature = randomBytes(3309).toString('base64url');
  const size = length => Buffer.from([length >> 8, length & 255]);
  const header = 'mitomein-hyperv-guest-registration-request-v1\n';
  const frame = (p = payload, s = signature, length = p.length, h = header) => Buffer.concat([Buffer.from(h), size(length), Buffer.from(p), Buffer.from(s)]);
  const valid = frame();
  const base = { vm, family: 34, request: valid, chunk: 65536, end: 0, delay: 0, sendChunk: 65536, sendReset: 0, port: 50123, seconds: 30,
    origin, host, now, inventory: 'running', signer: 'marker', later: now, stopAfter: 0,
    failStage: 0, failCode: 0, failCount: 0 };
  const acceptFails = 1, peerSetupFails = 2, listenerWaitFails = 3;

  // [expected outcome, changed inputs, expected signer calls (default 0)]
  const answered = [{}, { chunk: 1, sendChunk: 1 }, { chunk: 7, sendChunk: 100 }, { signer: 'late', later: now + 199 },
    // Only that connection is lost; the next one is served.
    ...[acceptFails, peerSetupFails].flatMap(failStage => [10053, 10054].map(failCode => ({ failStage, failCode, failCount: 1 })))].map(change => ['Answered', change, 1]);
  const cases = [...answered,
    ...[frame(payload, signature, payload.length, header.replace('v1', 'v2')), Buffer.concat([Buffer.from('mitomein-hyperv-signed-probe-v1\n'), valid]),
      frame('', signature), frame('A'.repeat(16385)), Buffer.concat([valid, Buffer.from('\n')]), Buffer.concat([valid, valid]),
      // A guest-supplied extra member is only trailing data; there is no field for it.
      Buffer.concat([valid, Buffer.from(other)])].map(request => ['Malformed', { request }]),
    // Oversize is refused from the length alone, before the guest sends that much.
    ['Malformed', { request: Buffer.concat([Buffer.from(header), Buffer.from([255, 255])]), end: 1 }],
    ...[0, 5, header.length + 1, header.length + 100, valid.length - 1].flatMap(length =>
      [0, 2].map(end => ['Disconnected', { request: Buffer.from(frame().subarray(0, length)), end }])),
    ['Disconnected', { end: 2 }], ['Disconnected', { sendChunk: 10, sendReset: 1 }, 1],
    // Winsock claiming more bytes than requested must not be trusted.
    ['Disconnected', { end: 3 }], ['Disconnected', { request: Buffer.from(frame().subarray(0, 60)), end: 3 }], ['Disconnected', { sendChunk: 10, sendReset: 2 }, 1],
    ['Refused:Request', { request: frame(payload, signature.slice(0, -1) + '=') }],
    ['Refused:Request', { request: Buffer.from(frame()).fill(0xff, header.length + 2, header.length + 3) }],
    ['Refused:Target', { vm: other }], ['Refused:Target', { host: 'other-parent' }], ['Refused:Target', { origin: 'https://other.invalid' }],
    ['Refused:Clock', { now: now + 200 }],
    // The deadline passes, or the clock moves back, while the signer runs.
    ...[now + 200, now - 1].map(later => ['Refused:Clock', { signer: 'late', later }, 1]),
    ...['paused', 'null', 'throw'].map(inventory => ['Refused:Inventory', { inventory }]),
    ...['short', 'null', 'throw'].map(signer => ['SignerFailed', { signer }, 1]),
    // Every read makes progress, yet the total budget still ends the connection.
    ['TimedOut', { chunk: 1, delay: 20, seconds: 1 }], ['TimedOut', { request: valid.subarray(0, 60), end: 1, seconds: 1 }],
    ['TimedOut', { end: 1, seconds: 1 }], ['TimedOut', { signer: 'slow', seconds: 1 }, 1],
    ['Stopped', { request: valid.subarray(0, 60), end: 1, seconds: 120, stopAfter: 600 }],
    ['Stopped', { inventory: 'stop' }], ['Stopped', { signer: 'stop' }, 1],
    ['AcceptStopped', { family: 1, stopAfter: 400 }], ['AcceptStopped', { vm: '00000000-0000-0000-0000-000000000000', stopAfter: 400 }],
    // Listener, resource, network and unknown failures are never retried.
    ...[10022, 10024, 10038, 10050, 10055, 10060, 12345].map(failCode => [`ListenerFailed:${failCode}`, { failStage: acceptFails, failCode, failCount: 1 }]),
    ['ListenerFailed:10050', { failStage: peerSetupFails, failCode: 10050, failCount: 1 }],
    // On the listener itself even a connection code does not identify one connection.
    ['ListenerFailed:10053', { failStage: listenerWaitFails, failCode: 10053, failCount: 1 }],
    ...[10053, 10054].map(failCode => ['AcceptStopped', { failStage: acceptFails, failCode, failCount: 1e6, stopAfter: 900 }]),
  ];
  const approved = { approvedVm: vm, challenge, issuedAt: now - 10, expiresAt: now + 200 };
  const input = cases.map(([, change]) => Object.entries({ ...base, ...approved, ...change })
    .map(([name, value]) => `${name}=${Buffer.from(Buffer.isBuffer(value) ? value : String(value)).toString('base64')}`).join(' ')).join('\n') + '\n';
  const run = spawnSync(runtime, [fixture], { env, input, encoding: 'utf8', timeout: 120_000 });
  succeed(run);
  const lines = run.stdout.trimEnd().split('\n');
  assert.equal(lines.length, cases.length);

  const observation = Buffer.from(JSON.stringify(['mitomein-hyperv-guest-observation-v1', origin, host, vm, challenge,
    createHash('sha256').update(JSON.stringify(['mitomein-hyperv-guest-pop-digest-v1', payload, signature])).digest('hex'), now, now + 200]));
  const response = Buffer.concat([Buffer.from('mitomein-hyperv-guest-registration-response-v1\n'), size(observation.length),
    observation, createHash('sha512').update(observation).digest()]);
  for (const [index, [expected, change, signerCalls = 0]] of cases.entries()) {
    const label = `case ${index}: ${expected} ${Object.keys(change)}`;
    const [outcome, lookups, looked, signed, open, startups, badCalls, elapsed, service, acceptCalls, sent] = lines[index].split(' ');
    assert.equal(outcome, expected, label);
    assert.equal(Number(signed), signerCalls, `${label}: signer calls`);
    assert.deepEqual([open, startups, badCalls], ['0', '0', '0'], `${label}: sockets, Winsock references and call contract`);
    assert.equal(service, '0000c3cb-facb-11e6-bd58-64006a7986d3', label);
    if (lookups !== '0') assert.equal(looked, vm, `${label}: inventory is asked only about the accepted VM`);
    assert(Number(elapsed) < 2500, `${label}: took ${elapsed} ms`);
    // One spurious readiness, then at most one attempt per 250 ms pause.
    assert(Number(acceptCalls) <= 5, `${label}: ${acceptCalls} accept calls`);
    if (expected.startsWith('ListenerFailed')) assert.equal(acceptCalls, change.failStage === listenerWaitFails ? '0' : '2', `${label}: no retry`);
    const bytes = Buffer.from(sent.slice(1), 'base64');
    assert.deepEqual(bytes, expected === 'Answered' ? response : change.sendReset ? response.subarray(0, 10) : Buffer.alloc(0), `${label}: response`);
  }
  console.log(`Service transport: ${answered.length} exchanges answered, ${cases.length - answered.length} ended without a complete response; in-memory Winsock stand-in only.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
