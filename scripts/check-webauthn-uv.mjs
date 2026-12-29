// Experiment (#187): can a Broker verify a browser's UV assertion with Web Crypto alone?
// Run only as: scripts/loopback-only.sh env -i PATH=... HOME=<empty dir> node scripts/check-webauthn-uv.mjs
// Real Chrome and its CDP virtual platform authenticator. Test-only self-registration: attestation is not
// verified, so nothing here proves who holds the key or how it is protected. Not a product verifier.
import assert from 'node:assert/strict';
import { getRandomValues, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { base64urlDecode, base64urlEncode } from '../packages/base64url/src/base64url.ts';
import { ecdsaDerToRaw, refusal, signatureInput, signatureValid, UP, UV } from './lib/webauthn-assertion.mjs';

assert.notEqual(process.getuid(), 0, 'must not be root');
assert.match(readFileSync('/proc/self/status', 'utf8'), /^CapEff:\s+0+$/m, 'must have no effective capabilities');
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').split('\n').filter(line => line.includes(':'))
  .map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');

const RP_ID = 'localhost';

// Conversion vectors that a handful of random signatures would rarely produce.
const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
assert.deepEqual(ecdsaDerToRaw(hex('3007020101' + '02020080')), hex('01'.padStart(64, '0') + '80'.padStart(64, '0')));
for (const [name, bad] of Object.entries({
  empty: '', trailing: '300702010102010100', 'outer length': '3007020101020101', negative: '3006020180020101',
  'non-minimal': '300702020001020101', 'zero length': '30050200020101', truncated: '3006020101020201', tag: '3006030101020101',
  '33-byte integer': '30260221' + '01'.repeat(33) + '020101',
})) assert.equal(ecdsaDerToRaw(hex(bad)), undefined, `DER ${name} must be refused`);

const servers = [];
let browser;
async function serve() {
  const server = createServer((request, response) => {
    // ?frame=<port> embeds another localhost port with the permission a cross-origin assertion needs.
    const frame = /^\/\?frame=(\d+)$/.exec(request.url)?.[1];
    response.setHeader('content-type', 'text/html');
    response.end('<!doctype html><title>test</title>' +
      (frame ? `<iframe src="http://localhost:${frame}/" allow="publickey-credentials-get"></iframe>` : ''));
  });
  await new Promise((done, fail) => server.once('error', fail).listen(0, '127.0.0.1', done));
  servers.push(server);
  return `http://${RP_ID}:${server.address().port}`;
}
try {
  const origin = await serve(), otherOrigin = await serve();
  // Playwright disables Chrome's sandbox unless told otherwise.
  browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true });
  const context = await browser.newContext();
  await context.route('**/*', async route => {
    assert.ok([origin, otherOrigin].includes(new URL(route.request().url()).origin), 'unexpected destination');
    await route.continue();
  });
  const page = await context.newPage();
  await page.goto(origin);
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });

  const pending = new Set();
  const issue = () => { const c = base64urlEncode(getRandomValues(new Uint8Array(32))); pending.add(c); return c; };

  async function register(name) {
    const challenge = base64urlEncode(getRandomValues(new Uint8Array(32)));
    const created = await page.evaluate(async options => {
      const c = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
      const text = bytes => new Uint8Array(bytes).toBase64({ alphabet: 'base64url', omitPadding: true });
      return { id: c.id, algorithm: c.response.getPublicKeyAlgorithm(), attachment: c.authenticatorAttachment,
        spki: text(c.response.getPublicKey()), clientDataJSON: text(c.response.clientDataJSON) };
    }, {
      rp: { id: RP_ID, name: 'test' }, user: { id: base64urlEncode(Buffer.from(name)), name, displayName: name },
      challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], attestation: 'none',
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
    });
    const clientDataJSON = base64urlDecode(created.clientDataJSON);
    const client = JSON.parse(Buffer.from(clientDataJSON).toString());
    assert.deepEqual([client.type, client.challenge, client.origin, client.crossOrigin], ['webauthn.create', challenge, origin, false]);
    assert.deepEqual([created.algorithm, created.attachment], [-7, 'platform']);
    return { challenge, clientDataJSON, credential: Object.freeze({ id: created.id, algorithm: created.algorithm, spki: base64urlDecode(created.spki) }) };
  }
  async function authenticate(challenge, { credential, frame = page.mainFrame(), userVerification = 'required' }) {
    const json = await frame.evaluate(async options => {
      const c = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
      return c.toJSON();
    }, { challenge, rpId: RP_ID, userVerification, timeout: 10_000, allowCredentials: [{ type: 'public-key', id: credential.id }] });
    const { authenticatorData, clientDataJSON, signature } = json.response;
    return Object.freeze({ id: json.id, authenticatorData: base64urlDecode(authenticatorData),
      clientDataJSON: base64urlDecode(clientDataJSON), signature: base64urlDecode(signature) });
  }

  const registration = await register('first'), { credential } = registration;
  const { credential: second } = await register('second');
  const expect = (challenge, overrides = {}) => ({ rpId: RP_ID, origin, credential, challenge, ...overrides });
  let refusals = 0;
  async function refused(reason, assertion, expected) {
    assert.equal(await refusal(assertion, expected, pending), reason);
    refusals++;
  }
  // The authenticator really signed these, so only the named step can be what refuses them.
  async function refusedDespiteSignature(reason, assertion, expected) {
    assert.equal(await signatureValid(assertion, expected.credential), true, `${reason}: signature must be genuine`);
    await refused(reason, assertion, expected);
  }
  const flip = (bytes, index, mask = 1) => { const copy = Uint8Array.from(bytes); copy[index] ^= mask; return copy; };
  const rewrite = (bytes, change) => Uint8Array.from(Buffer.from(JSON.stringify(change(JSON.parse(Buffer.from(bytes).toString())))));

  const challenge = issue(), good = await authenticate(challenge, { credential }), expected = expect(challenge);
  assert.equal(good.authenticatorData[32] & (UP | UV), UP | UV);
  // An independent DER-aware implementation agrees with the converted Web Crypto path.
  assert.equal(nodeVerify('sha256', await signatureInput(good), { key: Buffer.from(credential.spki), format: 'der', type: 'spki' }, good.signature), true);

  // Genuine signatures in the wrong context.
  await refusedDespiteSignature('challenge', good, expect(issue()));
  await refusedDespiteSignature('rpId', good, expect(challenge, { rpId: 'other.localhost' }));
  const bySecond = await authenticate(challenge, { credential: second });
  await refused('credential', bySecond, expected);
  await refused('signature', { ...bySecond, id: credential.id }, expected);
  await refused('type', { ...good, clientDataJSON: registration.clientDataJSON }, expect(registration.challenge));

  // Altered after signing.
  await refused('signature', { ...good, authenticatorData: flip(good.authenticatorData, 36) }, expected);
  await refused('signature', { ...good, clientDataJSON: rewrite(good.clientDataJSON, c => ({ ...c, added: true })) }, expected);
  await refused('signature', { ...good, signature: flip(good.signature, good.signature.length - 1) }, expected);
  await refused('signature', { ...good, signature: ecdsaDerToRaw(good.signature) }, expected);
  await refused('clientData', { ...good, clientDataJSON: Uint8Array.of(0xff) }, expected);
  await refused('authenticatorData', { ...good, authenticatorData: Buffer.concat([good.authenticatorData, Buffer.alloc(1)]) }, expected);

  // The authenticator itself signs without UV, then without UP.
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  const withoutUv = await authenticate(challenge, { credential, userVerification: 'discouraged' });
  assert.equal(withoutUv.authenticatorData[32] & (UP | UV), UP);
  await refusedDespiteSignature('UV', withoutUv, expected);
  await refused('signature', { ...withoutUv, authenticatorData: flip(withoutUv.authenticatorData, 32, UV) }, expected);
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
  await cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId, isBadUP: true });
  const withoutUp = await authenticate(challenge, { credential });
  assert.equal(withoutUp.authenticatorData[32] & (UP | UV), UV);
  await refusedDespiteSignature('UP', withoutUp, expected);
  await cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId, isBadUP: false });

  // Another port shares the RP ID and can use the credential, so only the signed origin tells them apart.
  await page.goto(otherOrigin);
  const elsewhere = await authenticate(challenge, { credential });
  await refusedDespiteSignature('origin', elsewhere, expected);
  await refused('signature', { ...elsewhere, clientDataJSON: rewrite(elsewhere.clientDataJSON, c => ({ ...c, origin })) }, expected);
  // The expected origin, but embedded by another one.
  await page.goto(`${otherOrigin}/?frame=${new URL(origin).port}`);
  const frame = page.frames().find(f => f.parentFrame() === page.mainFrame() && f.url() === `${origin}/`);
  assert.ok(frame, 'the cross-origin test must run inside the expected iframe');
  const embedded = await authenticate(challenge, { credential, frame });
  await refusedDespiteSignature('crossOrigin', embedded, expected);

  // No refusal above spent the challenge. Of eight concurrent copies one succeeds, and none later.
  const results = await Promise.all(Array.from({ length: 8 }, () => refusal(good, expected, pending)));
  assert.deepEqual(results.sort(), [...Array(7).fill('replay'), undefined]);
  await refusedDespiteSignature('replay', good, expected);
  // Reuse is also refused for a fresh signature over the spent challenge; a new challenge works.
  await page.goto(origin);
  await refusedDespiteSignature('replay', await authenticate(challenge, { credential }), expected);
  const next = issue();
  assert.equal(await refusal(await authenticate(next, { credential }), expect(next), pending), undefined);
  console.log(`PASS WebAuthn UV: Chrome ${browser.version()} virtual platform authenticator, ES256 through Web Crypto, ` +
    `2 accepted, ${refusals} refused by cause, 1 of 8 concurrent copies accepted; ${process.version}.`);
} finally {
  await browser?.close();
  for (const server of servers) { server.closeAllConnections(); server.close(); }
}
