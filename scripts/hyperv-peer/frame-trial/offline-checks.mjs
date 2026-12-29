import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { guestScript, parseArguments, parseInput, Refused, runTrial, TRIAL } from './guest-trial.mjs';

// Used by --offline-only. The guest script runs unmodified, but its one AF_VSOCK socket is
// replaced by an inherited local socket, so nothing can reach the Hyper-V host.
const localSocket = `
import runpy, socket, sys
Real, vsock = socket.socket, (socket.AF_VSOCK, socket.SOCK_STREAM)
class Local(Real):
    def connect(self, address):
        assert address == (2, ${TRIAL.port})
opened = []
def local(*kind):
    assert kind == vsock and not opened
    opened.append(1)
    return Local(socket.AF_UNIX, socket.SOCK_STREAM, fileno=3)
socket.socket = local
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
`;
const REQUEST = 'mitomein-hyperv-guest-registration-request-v1\n', RESPONSE = 'mitomein-hyperv-guest-registration-response-v1\n';
const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const newKey = () => crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
const now = () => Math.floor(Date.now() / 1000);

async function refusedStage(work) {
  try { await work(); } catch (error) {
    if (error instanceof Refused) return error.stage;
    throw error;
  }
  return 'accepted';
}

export async function checkOffline(broker) {
  let cases = 0;
  const expect = (label, actual, expected) => { cases++; assert.deepEqual(actual, expected, label); };
  const host = await newKey(), other = await newKey(), vm = randomUUID();
  const point = Buffer.from(await crypto.subtle.exportKey('raw', host.publicKey));
  const input = (changed = {}) => {
    const issuedAt = now();
    return { challenge: randomBytes(32).toString('base64url'), issuedAt, expiresAt: issuedAt + 240, publicPoint: point.toString('base64url'), ...changed };
  };
  const line = (value) => Buffer.from(JSON.stringify(value) + '\n');

  expect('arguments', parseArguments(['--send-once', vm]), { mode: 'send', vm });
  for (const args of [[], ['--send-once'], [vm], [vm, '--send-once'], ['--send-once', vm, '--port=50098'], ['--send-once', vm.toUpperCase()],
    ['--send-once', `{${vm}}`], ['--send-once', `${vm}\n`], ['--send-once', '00000000-0000-0000-0000-000000000000'], ['--offline-only', vm]])
    expect('refused arguments', await refusedStage(async () => parseArguments(args)), 'Arguments');

  const good = input(), text = JSON.stringify(good), offCurve = Buffer.from(point);
  offCurve[64] ^= 1;
  const parse = (bytes, at = good.issuedAt) => refusedStage(() => parseInput(Buffer.from(bytes), at));
  for (const end of ['', '\n', '\r\n']) expect('one line', await parse(text + end), 'accepted');
  // The last character of 32 encoded bytes carries unused bits; setting one is not canonical.
  const loosen = (value) => value.slice(0, -1) + String.fromCharCode(value.charCodeAt(value.length - 1) + 1);
  for (const [label, bytes] of Object.entries({
    empty: '', 'two lines': `${text}\n${text}\n`, 'blank line': `${text}\n\n`, spaced: text.replace(':', ': '), array: '[]', null: 'null',
    'byte order mark': Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text)]),
    'duplicate key': text.replace('{', `{"issuedAt":${good.issuedAt},`), 'extra key': line({ ...good, vm }), 'missing key': line({ ...good, publicPoint: undefined }),
    'short challenge': line({ ...good, challenge: randomBytes(31).toString('base64url') }),
    'padded challenge': line({ ...good, challenge: `${good.challenge}=` }), 'loose challenge': line({ ...good, challenge: loosen(good.challenge) }),
    'compressed point': line({ ...good, publicPoint: Buffer.concat([Buffer.from([2]), point.subarray(1, 33)]).toString('base64url') }),
    'point off the curve': line({ ...good, publicPoint: offCurve.toString('base64url') }),
    'text time': line({ ...good, issuedAt: String(good.issuedAt) }), 'fractional time': line({ ...good, issuedAt: good.issuedAt + 0.5, expiresAt: good.expiresAt + 0.5 }),
    'shorter window': line({ ...good, expiresAt: good.expiresAt - 1 }), 'longer window': line({ ...good, expiresAt: good.expiresAt + 1 }),
  })) expect(label, await parse(bytes), 'Input');
  for (const [at, stage] of [[good.issuedAt - 1, 'Clock'], [good.expiresAt - 1, 'accepted'], [good.expiresAt, 'Clock']])
    expect('time window', await parse(text, at), stage);

  /** Answers like the host service, built from the received bytes and the values it approved. */
  const answering = (approved, { key = host, fields = {}, alter = (bytes) => bytes, onRequest = () => {} } = {}) => (peer) => {
    peer.allowHalfOpen = true;
    peer.on('error', () => {});
    const chunks = [];
    peer.on('data', (chunk) => chunks.push(chunk));
    peer.on('end', async () => {
      const request = Buffer.concat(chunks), start = REQUEST.length + 2;
      onRequest(request);
      const split = start + request.readUInt16BE(REQUEST.length);
      const digest = createHash('sha256').update(JSON.stringify(['mitomein-hyperv-guest-pop-digest-v1',
        request.toString('latin1', start, split), request.toString('latin1', split)])).digest('hex');
      const seen = { origin: TRIAL.origin, host: TRIAL.host, vm, challenge: approved.challenge, digest, observedAt: now(), expiresAt: approved.expiresAt, ...fields };
      const payload = Buffer.from(JSON.stringify(['mitomein-hyperv-guest-observation-v1', ...Object.values(seen)]));
      const signature = Buffer.from(await crypto.subtle.sign(algorithm, key.privateKey, payload)), length = Buffer.alloc(2);
      length.writeUInt16BE(payload.length);
      peer.end(alter(Buffer.concat([Buffer.from(RESPONSE), length, payload, signature])));
    });
  };

  const temporaryRoot = mkdtempSync('/dev/shm/mitomein-frame-offline-');
  const attempt = async (value, onPeer, signal = new AbortController().signal) => {
    const progress = { sent: false };
    let match;
    const stage = await refusedStage(async () => {
      match = await runTrial({ broker, vm, input: line(value), signal, progress, temporaryRoot,
        transport: { command: ['-I', '-B', '-c', localSocket, guestScript], onPeer } });
    });
    assert.deepEqual(readdirSync(temporaryRoot), [], 'the throwaway key must be gone');
    return { stage, sent: progress.sent, match };
  };
  try {
    const approved = input();
    let requests = 0, request;
    const accepted = await attempt(approved, answering(approved, { onRequest: (bytes) => { requests++; request = bytes; } }));
    expect('real CLI, guest script and Broker matcher', [accepted.stage, accepted.sent, requests], ['accepted', true, 1]);
    const { kind, host: parent, vm: observed, uid, workload } = accepted.match;
    expect('matched target', { kind, parent, observed, uid, workload }, { kind: 'guest-registration-observation-match',
      parent: TRIAL.host, observed: vm, uid: process.getuid(), workload: TRIAL.workload });
    expect('request frame', [request.toString('latin1', 0, REQUEST.length), request.length],
      [REQUEST, REQUEST.length + 2 + request.readUInt16BE(REQUEST.length) + 4412]);

    const flip = (index) => (bytes) => { bytes[index < 0 ? bytes.length + index : index] ^= 1; return bytes; };
    for (const [label, options, stage] of [
      ['a host key other than the independent point', { key: other }, 'Match'],
      ['altered signature', { alter: flip(-1) }, 'Match'],
      ['altered payload', { alter: flip(RESPONSE.length + 10) }, 'Match'],
      ['another VM', { fields: { vm: randomUUID() } }, 'Match'],
      ['another parent', { fields: { host: 'trial-host-v2' } }, 'Match'],
      ['another challenge', { fields: { challenge: randomBytes(32).toString('base64url') } }, 'Match'],
      ['another PoP', { fields: { digest: '0'.repeat(64) } }, 'Match'],
      ['later deadline', { fields: { expiresAt: now() + 280 } }, 'Match'],
      ['observed after now', { fields: { observedAt: now() + 100 } }, 'Match'],
      ['no answer', { alter: () => Buffer.alloc(0) }, 'Transport-Closed'],
      ['cut answer', { alter: (bytes) => bytes.subarray(0, -1) }, 'Transport-Closed'],
      ['extra byte', { alter: (bytes) => Buffer.concat([bytes, Buffer.from('\n')]) }, 'Transport-Malformed'],
    ]) {
      const value = input();
      const { stage: actual, sent } = await attempt(value, answering(value, options));
      expect(label, [actual, sent], [stage, true]);
    }

    const issuedAt = now() - 238, late = input({ issuedAt, expiresAt: issuedAt + 240 });
    expect('no answer before the deadline', (await attempt(late, (peer) => peer.on('error', () => {}))).stage, 'Transport-Deadline');
    const stale = input({ issuedAt: now() - 240, expiresAt: now() });
    const unused = await attempt(stale, () => assert.fail('expired input must not start the transport'));
    expect('expired input', [unused.stage, unused.sent], ['Clock', false]);
    const interruption = new AbortController(), value = input();
    const interrupted = await attempt(value, answering(value, { onRequest: () => interruption.abort() }), interruption.signal);
    expect('interrupted while waiting', [interrupted.stage, interrupted.sent], ['Interrupted', true]);
  } finally { rmSync(temporaryRoot, { recursive: true, force: true }); }
  return cases;
}
