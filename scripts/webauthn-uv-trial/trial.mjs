// Experiment (#187): one registration and one assertion with a real platform authenticator.
// The browser reaches this loopback listener through an SSH local forward. Not a product endpoint.
import assert from 'node:assert/strict';
import { createPublicKey, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { base64urlDecode, base64urlEncode } from '../../packages/base64url/src/base64url.ts';
import {
  authenticatorRefusal, clientDataRefusal, ES256, refusal, RS256, signatureValid, UP, UV,
} from '../lib/webauthn-assertion.mjs';

// TrialPasskey.cs deletes only under this RP ID, so no other registration may ever use it.
export const RP_ID = 'mitomein-187-trial.localhost';
const PORT = 18187;
const AT = 0x40, BE = 0x08, BS = 0x10;
const LIFETIME_MS = 10 * 60_000, CEREMONY_MS = 120_000;
const page = readFileSync(new URL('page.html', import.meta.url)), script = readFileSync(new URL('page.js', import.meta.url));
const random = () => base64urlEncode(randomBytes(32));

// §6.5.1.1 fixes the CTAP2 canonical encoding of each key type, so no CBOR parser is needed.
function publicKey(cose) {
  const split = parts => {
    let at = 0;
    const values = [];
    for (const part of parts) {
      const length = typeof part === 'number' ? part : part.length / 2;
      const bytes = cose.subarray(at, at + length);
      if (typeof part === 'number') values.push(base64urlEncode(bytes));
      else if (Buffer.from(bytes).toString('hex') !== part) return undefined;
      at += length;
    }
    return at === cose.length ? values : undefined;
  };
  const ec = split(['a5010203262001215820', 32, '225820', 32]);
  if (ec) return { algorithm: ES256, jwk: { kty: 'EC', crv: 'P-256', x: ec[0], y: ec[1] } };
  const rsa = split(['a401030339010020590100', 256, '2143', 3]);
  if (rsa) return { algorithm: RS256, jwk: { kty: 'RSA', n: rsa[0], e: rsa[1] } };
  return undefined;
}

async function checkRegistration(json, expected, algorithms) {
  const { response } = json;
  const client = clientDataRefusal(base64urlDecode(response.clientDataJSON), 'webauthn.create', expected);
  if (client) return { refused: client };
  // §6.5.1: rpIdHash(32) flags(1) signCount(4) aaguid(16) idLength(2) id publicKey.
  const data = Buffer.from(base64urlDecode(response.authenticatorData));
  if (data.length < 55) return { refused: 'authenticatorData' };
  const authenticator = await authenticatorRefusal(data, RP_ID);
  if (authenticator) return { refused: authenticator };
  const flags = data[32], idEnd = 55 + data.readUInt16BE(53);
  if (!(flags & AT) || base64urlEncode(data.subarray(55, idEnd)) !== json.id) return { refused: 'credential' };
  const key = publicKey(data.subarray(idEnd));
  if (!key || !algorithms.includes(key.algorithm)) return { refused: 'publicKey' };
  const spki = createPublicKey({ key: key.jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' });
  if (base64urlEncode(spki) !== response.publicKey) return { refused: 'publicKey' };
  const facts = {
    algorithm: key.algorithm, aaguid: data.subarray(37, 53).toString('hex'), flags, signCount: data.readUInt32BE(33),
    discoverable: json.clientExtensionResults?.credProps?.rk ?? 'unknown',
  };
  // Windows may leave any other kind of key out of the list that the deletion relies on.
  if (facts.discoverable !== true) return { refused: 'notDiscoverable', facts };
  // A synced provider would copy the test key off this device.
  if (flags & (BE | BS)) return { refused: 'synced', facts };
  if (json.authenticatorAttachment !== 'platform') return { refused: 'attachment', facts };
  return { facts, credential: Object.freeze({ id: json.id, algorithm: key.algorithm, spki }) };
}

// One genuine assertion, held against wrong expectations and then altered. Returns the number refused.
async function checkRefusals(good, expected, pending) {
  const flip = (bytes, index, mask = 1) => { const copy = Uint8Array.from(bytes); copy[index] ^= mask; return copy; };
  const rewrite = change => ({ ...good, clientDataJSON:
    Uint8Array.from(Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(good.clientDataJSON).toString()), ...change }))) });
  const cleared = mask => ({ ...good, authenticatorData: flip(good.authenticatorData, 32, mask) });
  const other = 'http://other.localhost:18187';
  const genuine = [
    ['challenge', { challenge: random() }], ['origin', { origin: other }], ['rpId', { rpId: 'other.localhost' }],
    ['credential', { credential: { ...expected.credential, id: random() } }],
  ];
  for (const [reason, change] of genuine) assert.equal(await refusal(good, { ...expected, ...change }, pending), reason, `${reason}: context`);
  const altered = [
    ['UP', cleared(UP)], ['UV', cleared(UV)], ['type', rewrite({ type: 'webauthn.create' })],
    ['origin', rewrite({ origin: other })], ['challenge', rewrite({ challenge: random() })],
    ['signature', { ...good, authenticatorData: flip(good.authenticatorData, 36) }],
    ['signature', rewrite({ added: true })],
    ['signature', { ...good, signature: flip(good.signature, good.signature.length - 1) }],
  ];
  for (const [reason, assertion] of altered) {
    assert.equal(await refusal(assertion, expected, pending), reason, `${reason}: altered`);
    // Even a verifier that skipped the named step would be stopped by the signature.
    assert.equal(await signatureValid(assertion, expected.credential), false, `${reason}: altered bytes verified`);
  }
  return genuine.length + altered.length;
}

/** Listens for one trial. `done` resolves to the final report, also when a ceremony fails. */
export async function startTrial({
  port = PORT, algorithms = [ES256, RS256], lifetime = LIFETIME_MS, ceremony = CEREMONY_MS, log = () => {},
} = {}) {
  const base = `/${base64urlEncode(randomBytes(16))}`;
  const { promise: done, resolve: finish } = Promise.withResolvers();
  let origin, deadline, step = 'ready', challenge, registered, user, credentialId;
  const end = report => {
    step = 'ended';
    // Without an ID, a create may have left a key or may even still be running in the browser.
    const cleanup = credentialId ? 'delete-created' : user ? 'unknown' : 'nothing-created';
    finish({ ...report, ...registered?.facts, user, credentialId, cleanup });
    return { ended: true };
  };
  // The page aborts a ceremony `ceremony` ms after asking for it. Starting none later than this lets
  // that abort, and the answer to it, come before the trial expires.
  const tooLate = () => performance.now() + 1.5 * ceremony > deadline;
  const actions = {
    async 'register-options'() {
      if (tooLate()) return end({ result: 'stopped', step: 'create', reason: 'expired' });
      challenge = random();
      // A random user.id cannot replace an existing registration, and it identifies the key even if its ID is lost.
      user = random();
      log(`creating user=${user}`);
      return { rp: { id: RP_ID, name: 'Mitomein #187 test' },
        user: { id: user, name: 'mitomein-187-delete-after-test', displayName: 'Mitomein #187 - delete after test' },
        challenge, pubKeyCredParams: algorithms.map(alg => ({ type: 'public-key', alg })), attestation: 'none', timeout: ceremony,
        authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        hints: ['client-device'], extensions: { credProps: true } };
    },
    async register(json) {
      if (typeof json.id === 'string' && /^[\w-]{1,1400}$/.test(json.id)) log(`created=${credentialId = json.id}`);
      registered = await checkRegistration(json, { challenge, origin }, algorithms);
      return registered.refused ? end({ result: 'refused', step: 'create', reason: registered.refused }) : {};
    },
    async 'assert-options'() {
      if (tooLate()) return end({ result: 'stopped', step: 'get', reason: 'expired' });
      challenge = random();
      return { challenge, rpId: RP_ID, userVerification: 'required', timeout: ceremony,
        allowCredentials: [{ type: 'public-key', id: registered.credential.id, transports: ['internal'] }] };
    },
    async assert({ id, response }) {
      const good = Object.freeze({ id, authenticatorData: base64urlDecode(response.authenticatorData),
        clientDataJSON: base64urlDecode(response.clientDataJSON), signature: base64urlDecode(response.signature) });
      const expected = { rpId: RP_ID, origin, credential: registered.credential, challenge };
      const reason = await refusal(good, expected, new Set([challenge]));
      if (reason) return end({ result: 'refused', step: 'get', reason });
      const pending = new Set([challenge]);
      const refusals = await checkRefusals(good, expected, pending);
      const copies = await Promise.all(Array.from({ length: 8 }, () => refusal(good, expected, pending)));
      assert.deepEqual(copies.sort(), [...Array(7).fill('replay'), undefined], 'replay: copies');
      return end({ result: 'verified', assertionFlags: good.authenticatorData[32], refusals, acceptedOfEightCopies: 1 });
    },
  };
  // Each step runs once and only in this order, so a reload cannot create a second key.
  const next = { ready: 'register-options', 'register-options': 'register', register: 'assert-options', 'assert-options': 'assert' };

  async function handle(request, response) {
    const reply = (status, type = 'text/plain', body = '') => response.writeHead(status, { 'content-type': type }).end(body);
    if (request.headers.host !== new URL(origin).host) return reply(421);
    if (request.method === 'GET' && request.url === `${base}/`) return reply(200, 'text/html; charset=utf-8', page);
    if (request.method === 'GET' && request.url === `${base}/page.js`) return reply(200, 'text/javascript; charset=utf-8', script);
    const name = request.url.startsWith(`${base}/`) ? request.url.slice(base.length + 1) : '';
    if (request.method !== 'POST' || !(name === 'stop' || Object.hasOwn(actions, name))) return reply(404);
    if (request.headers.origin !== origin || request.headers['content-type'] !== 'application/json') return reply(403);
    const chunks = [];
    let size = 0;
    for await (const chunk of request) {
      if ((size += chunk.length) > 16_384) return reply(413);
      chunks.push(chunk);
    }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { return reply(400); }
    if (step === 'ended' || (name !== 'stop' && next[step] !== name)) return reply(409);
    let result;
    if (name === 'stop') {
      result = end({ result: 'stopped', step, reason: /^[A-Za-z]{1,40}$/.test(body?.reason) ? body.reason : 'unknown' });
    } else {
      step = name;
      try { result = await actions[name](body); }
      catch (error) {
        result = end({ result: 'failed', step: name, reason: error instanceof assert.AssertionError ? error.message.split('\n')[0] : error.name });
      }
    }
    return reply(200, 'application/json', JSON.stringify(result));
  }
  const server = createServer((request, response) => {
    response.setHeader('cache-control', 'no-store');
    response.setHeader('referrer-policy', 'no-referrer');
    response.setHeader('x-content-type-options', 'nosniff');
    response.setHeader('content-security-policy',
      "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    handle(request, response).catch(() => response.destroy());
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, '127.0.0.1', resolve));
  origin = `http://${RP_ID}:${server.address().port}`;
  deadline = performance.now() + lifetime;
  const timer = setTimeout(() => { if (step !== 'ended') end({ result: 'stopped', step, reason: 'expired' }); }, lifetime);
  const close = () => { clearTimeout(timer); server.close(); server.closeIdleConnections(); };
  return { url: `${origin}${base}/`, done, close };
}

if (import.meta.main) {
  assert.deepEqual(process.argv.slice(2), ['--real-device-once'], 'usage: trial.mjs --real-device-once');
  assert.notEqual(process.getuid(), 0, 'must not be root');
  const trial = await startTrial({ log: line => console.log(line) });
  console.log(`open=${trial.url}`);
  const report = await trial.done;
  trial.close();
  console.log(JSON.stringify({ ...report, node: process.version }));
  process.exitCode = report.result === 'verified' ? 0 : 1;
}
