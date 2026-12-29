// Experiment (#187, #201): can a Broker verify a browser's UV assertion with Web Crypto alone, accept it once, and
// then hold it as the ordinary UV of the existing policy, only for the same logon and at most 24 hours? And does the
// #210 issuer hand over an IAT only while that UV holds?
// Run only as: scripts/loopback-only.sh env -i PATH=... HOME=<empty dir> CLOUDFLARE_CF_FETCH_ENABLED=false \
//   node scripts/check-webauthn-uv.mjs
// Real Chrome and its CDP virtual platform authenticator -> trial Worker in local workerd -> local D1. This process
// plays two parts: the untrusted applicant relaying assertions, and the trusted side that synthesizes the current
// state in D1 and has the #191 store register and remove keys. The store and its schema are the real ones, but its
// authority is synthetic: the Console session, the Human's consent and the attestation are assumed, not verified, so
// nothing here proves who holds the key or how it is protected. Not a product verifier. For the issuer, GitHub, the
// VM's state and the Human's permission are synthetic too; see lib/webauthn-uv-issuance.mjs.
// Compare signed content only as booleans: assertion errors would otherwise print it.
import assert from 'node:assert/strict';
import { createHash, getRandomValues, verify as nodeVerify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { base64urlDecode, base64urlEncode } from '../packages/base64url/src/base64url.ts';
import { ecdsaDerToRaw } from './lib/ecdsa-der.mjs';

assert.notEqual(process.getuid(), 0, 'must not be root');
assert.match(readFileSync('/proc/self/status', 'utf8'), /^CapEff:\s+0+$/m, 'must have no effective capabilities');
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').split('\n').filter(line => line.includes(':'))
  .map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');
assert.equal(process.env.CLOUDFLARE_CF_FETCH_ENABLED, 'false', 'must be fixed before Miniflare is imported');
const { Response: RuntimeResponse } = await import('miniflare');
const { startWorkerd } = await import('../apps/broker/test/support/workerd.ts');
const { readMigrations, splitSql } = await import('../apps/broker/test/support/migrations.ts');
const { createIssuance } = await import('./lib/webauthn-uv-issuance.mjs');

const RP_ID = 'localhost';
const UP = 0x01, UV = 0x04;
const COPIES = 8;
const DAY = 24 * 60 * 60, TTL = 60;
const now = 1_800_000_000;

// Conversion vectors that a handful of random signatures would rarely produce.
const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
assert.deepEqual(ecdsaDerToRaw(hex('3007020101' + '02020080')), hex('01'.padStart(64, '0') + '80'.padStart(64, '0')));
for (const [name, bad] of Object.entries({
  empty: '', trailing: '300702010102010100', 'outer length': '3007020101020101', negative: '3006020180020101',
  'non-minimal': '300702020001020101', 'zero length': '30050200020101', truncated: '3006020101020201', tag: '3006030101020101',
  '33-byte integer': '30260221' + '01'.repeat(33) + '020101',
})) assert.equal(ecdsaDerToRaw(hex(bad)), undefined, `DER ${name} must be refused`);

// SPKI of an uncompressed P-256 point: a fixed header, then the 65 bytes that the store keeps.
function p256Point(spki) {
  assert.equal(spki.length, 91);
  assert.equal(Buffer.from(spki.subarray(0, 27)).toString('hex'), '3059301306072a8648ce3d020106082a8648ce3d03010703420004');
  return spki.subarray(26);
}

// The independent oracle: OpenSSL reads the DER signature and SPKI itself and shares no code with the Worker.
function genuine({ authenticatorData, clientDataJSON, signature }, { spki }) {
  const input = Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]);
  return nodeVerify('sha256', input, { key: Buffer.from(spki), format: 'der', type: 'spki' }, signature);
}

// Miniflare does not wait for its own removal of D1's files, so a failing check would exit and leave them behind.
const scratch = mkdtempSync(join(tmpdir(), 'mitomein-webauthn-uv-'));
process.env.TMPDIR = scratch;
const servers = [];
let browser, runtime;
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

  // Reached only once the Worker has verified the signature, immediately before it accepts.
  let reached = 0, beforeAccept = async () => {};
  // Reached once the Worker has judged the held UV unusable, immediately before it discards it.
  let beforeDiscard = async () => {};
  const issuance = await createIssuance(now);
  runtime = await startWorkerd(new URL('./lib/webauthn-uv-worker.mjs', import.meta.url), { outboundService: issuance.outboundService, env: {
    ...issuance.env,
    DB: { type: 'd1', id: 'webauthn-uv' },
    BEFORE_ACCEPT: { type: 'fetcher', async handler() {
      reached++;
      await beforeAccept();
      return new RuntimeResponse(null, { status: 204 });
    } },
    BEFORE_DISCARD: { type: 'fetcher', async handler() {
      await beforeDiscard();
      return new RuntimeResponse(null, { status: 204 });
    } },
  } });
  const db = await runtime.getD1Database('DB');
  // session is what the trusted side last knew: active, locked, logged-out, disconnected, stopped or unknown.
  const STATE = 'human TEXT NOT NULL, host TEXT NOT NULL, logon TEXT NOT NULL, service TEXT NOT NULL, ' +
    'purpose TEXT NOT NULL, registration TEXT NOT NULL, origin TEXT NOT NULL, rp_id TEXT NOT NULL';
  const trialSchemas = ['webauthn-registration-schema', 'hyperv-direct-schema']
    .map(name => readFileSync(new URL(`../apps/broker/test/support/${name}.sql`, import.meta.url), 'utf8'));
  for (const source of [...readMigrations(), ...trialSchemas]) await db.batch(splitSql(source).map(sql => db.prepare(sql)));
  await db.batch([
    `CREATE TABLE current_state (only_row INTEGER PRIMARY KEY CHECK (only_row = 1), ${STATE},
      session TEXT NOT NULL, now INTEGER NOT NULL) STRICT`,
    `CREATE TABLE challenges (hash TEXT PRIMARY KEY, ${STATE},
      issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, accepted_at INTEGER) STRICT`,
    // At most one UV is held for the one logon that current_state describes. It names its challenge, which has the rest.
    `CREATE TABLE held (only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
      hash TEXT NOT NULL REFERENCES challenges (hash) ON DELETE CASCADE) STRICT`,
    // Only a lock is known to keep the same logon. Ending a UV together with the state change means that it cannot
    // return with the state, even if nobody tried to use it in between. A confirmation under way ends too.
    `CREATE TRIGGER session_interrupted AFTER UPDATE ON current_state WHEN NEW.session NOT IN ('active', 'locked')
      BEGIN DELETE FROM challenges; END`,
  ].map(sql => db.prepare(sql)));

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

  // Applicant: the Worker's two routes and the browser.
  async function post(path, body) {
    const response = await runtime.dispatchFetch(`https://trial.invalid${path}`, { method: 'POST', redirect: 'manual', body });
    assert.equal(response.status, 200, `${path}: Worker failed`);
    return response.json();
  }
  async function issue() {
    const issued = await post('/challenge');
    assert.ok(issued.challenge, 'challenge refused');
    return issued;
  }
  async function submit(assertion) {
    const encoded = Object.entries(assertion).map(([name, value]) => [name, typeof value === 'string' ? value : base64urlEncode(value)]);
    const { accepted, refused: reason } = await post('/assertion', JSON.stringify(Object.fromEntries(encoded)));
    return accepted === true ? 'accepted' : reason;
  }
  async function register(name, challenge) {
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
    assert.ok(client.type === 'webauthn.create' && client.challenge === challenge && client.origin === origin
      && client.crossOrigin === false, 'registration must answer this challenge at this origin');
    assert.deepEqual([created.algorithm, created.attachment], [-7, 'platform']);
    return { clientDataJSON, credential: Object.freeze({ id: created.id, spki: base64urlDecode(created.spki) }) };
  }
  async function authenticate({ challenge, credential }, { frame = page.mainFrame(), userVerification = 'required' } = {}) {
    const json = await frame.evaluate(async options => {
      const c = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
      return c.toJSON();
    }, { challenge, rpId: RP_ID, userVerification, timeout: 10_000, allowCredentials: [{ type: 'public-key', id: credential }] });
    const { authenticatorData, clientDataJSON, signature } = json.response;
    return Object.freeze({ id: json.id, authenticatorData: base64urlDecode(authenticatorData),
      clientDataJSON: base64urlDecode(clientDataJSON), signature: base64urlDecode(signature) });
  }

  // Trusted side: writes the current state into D1 directly, which no request can do, and registers through the store.
  const random = () => base64urlEncode(getRandomValues(new Uint8Array(32)));
  // registration is the one that the trusted side has selected for this logon.
  let initial = {
    state: { human: 'owner', host: 'host', logon: 'logon-1', service: 'service-1', purpose: 'ordinary-uv',
      registration: 'none', origin, rp_id: RP_ID, session: 'active', now },
    act: () => db.prepare("DELETE FROM humans WHERE id = 'human-2'").run(),
  };
  await db.batch([
    db.prepare("INSERT INTO humans VALUES ('owner', 'https://op.test', 'subject-1')"),
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console-1', 'owner', 'console', ?)").bind(now + 7 * DAY),
    db.prepare(`INSERT INTO current_state (only_row, ${Object.keys(initial.state)})
      VALUES (1, ${Object.keys(initial.state).map(() => '?')})`).bind(...Object.values(initial.state)),
  ]);
  async function change({ state, act }) {
    await act?.();
    if (state) await db.prepare(`UPDATE current_state SET ${Object.keys(state).map(column => `${column} = ?`).join(', ')}`)
      .bind(...Object.values(state)).run();
  }
  async function store(operation, value) {
    const at = await db.prepare('SELECT now FROM current_state').first('now');
    return post('/registration', JSON.stringify({ operation, at, value: { humanId: 'owner', sessionId: 'console-1', ...value } }));
  }
  const registrationChallenge = async () => (await store('challenge')).challenge;
  const enroll = ({ id, spki }, challenge) =>
    store('register', { challenge, credentialId: id, publicKey: base64urlEncode(p256Point(spki)) });
  async function enrollNew(name) {
    const challenge = await registrationChallenge(), { credential } = await register(name, challenge);
    const registration = await enroll(credential, challenge);
    assert.ok(registration, 'registration refused');
    return { credential, registration };
  }
  // The first key under a new credential ID. create() never repeats a key, so the authenticator is given a copy and
  // the store's synthetic authority vouches for it.
  async function enrollSameKey() {
    const id = random(), base64 = value => Buffer.from(value, 'base64url').toString('base64');
    const { credential: copy } = await cdp.send('WebAuthn.getCredential', { authenticatorId, credentialId: base64(credential.id) });
    await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: { ...copy, credentialId: base64(id), isResidentCredential: false } });
    const registration = await enroll({ id, spki: credential.spki }, await registrationChallenge());
    assert.ok(registration, 'a removed key must be registrable under a new ID');
    return registration;
  }
  const remove = async () => assert.equal(await store('remove', { registrationId: initial.state.registration }), true);
  // From here on, restoring the initial state means this registration.
  async function select(registration) {
    initial = { ...initial, state: { ...initial.state, registration } };
    await change(initial);
  }
  assert.equal((await post('/challenge')).refused, 'notCurrent');
  const { credential, registration: firstRegistration } = await enrollNew('first');
  await select(firstRegistration);
  const spent = () => db.prepare('SELECT count(accepted_at) AS n FROM challenges').first('n');

  let refusals = 0, acceptances = 0;
  async function refused(reason, assertion) {
    const before = { spent: await spent(), reached };
    assert.equal(await submit(assertion), reason);
    assert.equal(await spent(), before.spent, `${reason}: a refusal must spend nothing`);
    assert.equal(reached - before.reached, reason === 'notCurrent' ? 1 : 0, `${reason}: only a verified signature may get as far as D1's decision`);
    refusals++;
  }
  // The authenticator really signed these, so only the named step can be what refuses them.
  async function refusedDespiteSignature(reason, assertion, signer = credential) {
    assert.equal(genuine(assertion, signer), true, `${reason}: signature must be genuine`);
    await refused(reason, assertion);
  }
  async function accepted(assertion) {
    assert.equal(await submit(assertion), 'accepted');
    acceptances++;
  }
  const flip = (bytes, index, mask = 1) => { const copy = Uint8Array.from(bytes); copy[index] ^= mask; return copy; };
  const rewrite = (bytes, edit) => Uint8Array.from(Buffer.from(JSON.stringify(edit(JSON.parse(Buffer.from(bytes).toString())))));

  const issued = await issue(), good = await authenticate(issued);
  assert.ok(issued.expiresAt > now && issued.expiresAt <= now + 300, 'challenge must be short-lived');
  assert.equal(good.authenticatorData[32] & (UP | UV), UP | UV);
  assert.equal(genuine(good, credential), true);

  // The applicant cannot name any state, and a challenge needs a registration of the current human.
  assert.equal((await post('/challenge', JSON.stringify({ logon: 'logon-1' }))).refused, 'request');
  // The value decodes like the others, so only the extra field can be at fault.
  await refused('request', { ...good, logon: 'AAAA' });
  await change({ state: { human: 'human-2' } });
  assert.equal((await post('/challenge')).refused, 'notCurrent');
  await change(initial);

  // Genuine signatures in the wrong context.
  await refusedDespiteSignature('challenge', await authenticate({ ...issued, challenge: random() }));
  await refused('type', { ...good, clientDataJSON: (await register('misused', (await issue()).challenge)).clientDataJSON });
  const { credential: second, registration: secondRegistration } = await enrollNew('second');
  const bySecond = await authenticate({ ...issued, credential: second.id });
  await refusedDespiteSignature('credential', bySecond, second);
  await refused('signature', { ...bySecond, id: credential.id });
  // Selecting another registration after issue lets neither key answer: not the new one, though it really signed this
  // challenge, nor the original while it is not the selected one. The original is accepted below, once restored.
  await change({ state: { registration: secondRegistration } });
  await refusedDespiteSignature('credential', bySecond, second);
  await refusedDespiteSignature('signature', { ...bySecond, id: credential.id }, second);
  await refusedDespiteSignature('notCurrent', good);
  await change(initial);
  // What a registration ID means cannot be changed underneath a challenge or a UV that names it: the store refuses, so
  // there is no such state left for the Worker to refuse.
  for (const [column, value] of Object.entries({ id: 'other', human_id: 'human-2', credential_id: second.id,
    public_key: base64urlEncode(p256Point(second.spki)) })) {
    await assert.rejects(db.prepare(`UPDATE webauthn_registrations SET ${column} = ? WHERE id = ?`).bind(value, firstRegistration).run(),
      /webauthn: only one removal is permitted/);
  }
  assert.equal(await enroll(credential, await registrationChallenge()), null, 'a current credential must not be registered again');
  await change({ state: { rp_id: 'other.localhost' } });
  await refusedDespiteSignature('rpId', await authenticate(await issue()));
  await change(initial);

  // Altered after signing.
  await refused('signature', { ...good, authenticatorData: flip(good.authenticatorData, 36) });
  await refused('signature', { ...good, clientDataJSON: rewrite(good.clientDataJSON, c => ({ ...c, added: true })) });
  await refused('signature', { ...good, signature: flip(good.signature, good.signature.length - 1) });
  await refused('signature', { ...good, signature: ecdsaDerToRaw(good.signature) });
  // The same r and s in encodings that a lenient DER reader would accept.
  const [sequence, length, tag, rLength, ...rest] = good.signature;
  await refused('signature', { ...good, signature: Uint8Array.of(sequence, length + 1, tag, rLength + 1, 0, ...rest) });
  await refused('signature', { ...good, signature: Uint8Array.of(sequence, length + 1, tag, rLength, ...rest, 0) });
  await refused('clientData', { ...good, clientDataJSON: Uint8Array.of(0xff) });
  await refused('authenticatorData', { ...good, authenticatorData: Buffer.concat([good.authenticatorData, Buffer.alloc(1)]) });

  // The authenticator itself signs without UV, then without UP.
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  const withoutUv = await authenticate(issued, { userVerification: 'discouraged' });
  assert.equal(withoutUv.authenticatorData[32] & (UP | UV), UP);
  await refusedDespiteSignature('UV', withoutUv);
  await refused('signature', { ...withoutUv, authenticatorData: flip(withoutUv.authenticatorData, 32, UV) });
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
  await cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId, isBadUP: true });
  const withoutUp = await authenticate(issued);
  assert.equal(withoutUp.authenticatorData[32] & (UP | UV), UV);
  await refusedDespiteSignature('UP', withoutUp);
  await cdp.send('WebAuthn.setResponseOverrideBits', { authenticatorId, isBadUP: false });

  // Another port shares the RP ID and can use the credential, so only the signed origin tells them apart.
  await page.goto(otherOrigin);
  const elsewhere = await authenticate(issued);
  await refusedDespiteSignature('origin', elsewhere);
  await refused('signature', { ...elsewhere, clientDataJSON: rewrite(elsewhere.clientDataJSON, c => ({ ...c, origin })) });
  // The expected origin, but embedded by another one.
  await page.goto(`${otherOrigin}/?frame=${new URL(origin).port}`);
  const frame = page.frames().find(f => f.parentFrame() === page.mainFrame() && f.url() === `${origin}/`);
  assert.ok(frame, 'the cross-origin test must run inside the expected iframe');
  await refusedDespiteSignature('crossOrigin', await authenticate(issued, { frame }));
  await page.goto(origin);

  // Each change lands after the signature was verified, so only a decision on the state of that instant refuses it.
  // Undoing it is purely synthetic: the acceptance below then shows that this one change was the whole cause.
  const changes = {
    human: { state: { human: 'human-2' } },
    host: { state: { host: 'host-2' } },
    'logon generation': { state: { logon: 'logon-2' } },
    'service generation': { state: { service: 'service-2' } },
    purpose: { state: { purpose: 'other' } },
    'selected registration': { state: { registration: secondRegistration } },
    origin: { state: { origin: otherOrigin } },
    'RP ID': { state: { rp_id: 'other.localhost' } },
    'locked screen': { state: { session: 'locked' } },
    // The store then regards no registration as current.
    'second Human': { act: () => db.prepare("INSERT INTO humans VALUES ('human-2', 'https://op.test', 'subject-2')").run() },
    expiry: { state: { now: issued.expiresAt } },
    'clock rollback': { state: { now: now - 1 } },
  };
  for (const changed of Object.values(changes)) {
    beforeAccept = () => change(changed);
    await refusedDespiteSignature('notCurrent', good);
    await change(initial);
  }

  // No refusal above spent the challenge. In its last valid second, copies that have all been verified compete.
  await change({ state: { now: issued.expiresAt - 1 } });
  const arrived = reached, everyone = Promise.withResolvers();
  beforeAccept = async () => {
    if (reached - arrived === COPIES) everyone.resolve();
    await Promise.race([everyone.promise, delay(10_000, undefined, { ref: false }).then(() => { throw new Error('copies did not meet'); })]);
  };
  const results = await Promise.all(Array.from({ length: COPIES }, () => submit(good)));
  assert.deepEqual(results.sort(), ['accepted', ...Array(COPIES - 1).fill('notCurrent')]);
  assert.equal(await spent(), 1);
  acceptances++;
  beforeAccept = async () => {};
  await refusedDespiteSignature('notCurrent', good);
  // Reuse is also refused for a fresh signature over the spent challenge; a new challenge works.
  await refusedDespiteSignature('notCurrent', await authenticate(issued));
  await accepted(await authenticate(await issue()));

  // A new generation strands an unspent challenge of the old one, and serves its own.
  for (const state of [{ logon: 'logon-2' }, { service: 'service-2' }]) {
    const old = await authenticate(await issue());
    await change({ state });
    await refusedDespiteSignature('notCurrent', old);
    await accepted(await authenticate(await issue()));
  }
  await change(initial);

  // Removal cannot be undone, so each of these ends the initial registration and leaves its successor, if any, here.
  let successor;
  const removals = {
    removed: { act: async () => { await remove(); successor = undefined; } },
    // The selection still names the removed ID, so only the store's current registrations can tell.
    'same key registered again': { act: async () => { await remove(); successor = await enrollSameKey(); } },
    'same key registered again and selected': { act: async () => {
      await remove();
      successor = await enrollSameKey();
      await change({ state: { registration: successor } });
    } },
  };
  const selectSuccessor = async () => select(successor ?? await enrollSameKey());
  // Each lands after the signature was verified. The acceptance just before shows that nothing else was in the way.
  for (const removal of Object.values(removals)) {
    await accepted(await authenticate(await issue()));
    const answer = await authenticate(await issue());
    beforeAccept = () => change(removal);
    await refusedDespiteSignature('notCurrent', answer);
    beforeAccept = async () => {};
    if (removal === removals.removed) {
      assert.equal((await post('/challenge')).refused, 'notCurrent');
      // Only here has the original credential just been removed with no active copy of its key.
      assert.equal(await enroll(credential, await registrationChallenge()), null, 'the original credential must not return');
    }
    await selectSuccessor();
    await refusedDespiteSignature('registration', answer);
  }
  await accepted(await authenticate(await issue()));
  assert.equal(await spent(), acceptances);

  // The accepted UV as the ordinary UV of the existing policy. Its deadline counts from the issue of the challenge.
  const at = time => change({ state: { now: time } });
  const confirm = async () => accepted(await authenticate(await issue()));
  let uses = 0, ended = 0;
  async function usable(expiresAt) {
    assert.deepEqual(await post('/use'), { expiresAt });
    uses++;
  }
  const unusable = async reason => assert.deepEqual(await post('/use'), { refused: reason });
  // What refused a UV once must not give it back when undone.
  async function endedBy(changed) {
    await change(changed);
    await unusable('notCurrent');
    await change(initial);
    await unusable('absent');
    ended++;
  }
  // A logoff clears what the checks above accepted.
  await change({ state: { session: 'logged-out' } });
  await change(initial);
  assert.equal((await post('/use', '{}')).refused, 'request');

  // Neither an unanswered challenge nor a genuine signature without UV leaves anything to use.
  const late = await issue();
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  await refusedDespiteSignature('UV', await authenticate(late, { userVerification: 'discouraged' }));
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
  await unusable('absent');
  // Accepted in the challenge's last second, yet neither that delay nor any use moves the deadline.
  const lateAnswer = await authenticate(late);
  await at(late.expiresAt - 1);
  await accepted(lateAnswer);
  await usable(late.expiresAt - 1 + TTL);
  await change({ state: { session: 'locked', now: now + DAY / 2 } });
  await usable(now + DAY / 2 + TTL);
  await change({ state: { session: 'active' } });
  await usable(now + DAY / 2 + TTL);
  await at(now + DAY - 1);
  await usable(now + DAY);
  await endedBy({ state: { now: now + DAY } });

  // A refused renewal changes nothing; an accepted one starts from its own challenge.
  await confirm();
  await at(now + 3600);
  const renewed = await authenticate(await issue());
  await change({ state: { session: 'locked' } });
  await refusedDespiteSignature('notCurrent', renewed);
  await change({ state: { session: 'active', now: now + DAY - 1 } });
  await usable(now + DAY);
  await at(now + 3600);
  await accepted(renewed);
  await at(now + 3600 + DAY - 1);
  await usable(now + 3600 + DAY);
  await endedBy({ state: { now: now + 3600 + DAY } });

  // Registered again and confirmed again within the same second: the new UV holds, and ending it uncovers no old one.
  await confirm();
  await change(removals['same key registered again']);
  await selectSuccessor();
  await confirm();
  await usable(now + TTL);
  await endedBy(removals.removed);
  await selectSuccessor();

  // A new UV accepted while the old one is being refused survives that refusal, with the deadline of its own challenge.
  await confirm();
  await change(removals['same key registered again']);
  await selectSuccessor();
  const meanwhile = await authenticate(await issue());
  beforeDiscard = async () => { await at(now + 1); await accepted(meanwhile); };
  await unusable('notCurrent');
  beforeDiscard = async () => {};
  await usable(now + 1 + TTL);
  await at(now + DAY - 1);
  await usable(now + DAY);
  await endedBy(removals.removed);
  await selectSuccessor();

  // A slow answer to an older challenge neither shortens the later UV nor takes its place when that one ends.
  const slow = await authenticate(await issue());
  await at(now + 30);
  await confirm();
  await accepted(slow);
  await refusedDespiteSignature('notCurrent', slow);
  await at(now + 30 + DAY - 1);
  await usable(now + 30 + DAY);
  await at(now + 30);
  await endedBy({ state: { service: 'service-2' } });
  // But a UV from after the present clock no longer holds, so it cannot keep a valid answer out.
  const valid = await authenticate(await issue());
  await at(now + 30);
  await confirm();
  await at(now + 10);
  await accepted(valid);
  await usable(now + 10 + TTL);

  // If the challenge cannot be spent, the held UV is not replaced either.
  await at(now + 40);
  const unspendable = await authenticate(await issue());
  await db.prepare(`CREATE TRIGGER spending_fails BEFORE UPDATE OF accepted_at ON challenges
    BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`).run();
  await assert.rejects(submit(unspendable), { code: 'ERR_ASSERTION' });
  await db.prepare('DROP TRIGGER spending_fails').run();
  await at(now + DAY - 1);
  await usable(now + DAY);
  await at(now + 40);
  await accepted(unspendable);
  await at(now + DAY);
  await usable(now + 40 + DAY);
  await endedBy({ state: { now: now + 40 + DAY } });

  // Each change alone ends a UV that was usable just before. A lock does not, and expiry is covered above.
  const { 'locked screen': _lock, expiry: _expiry, ...ending } = changes;
  for (const changed of Object.values(ending)) {
    await confirm();
    await usable(now + TTL);
    await endedBy(changed);
  }
  for (const removal of Object.values(removals)) {
    await confirm();
    await usable(now + TTL);
    await endedBy(removal);
    await selectSuccessor();
    await unusable('absent');
  }
  for (const session of ['logged-out', 'disconnected', 'stopped', 'unknown']) {
    await confirm();
    await usable(now + TTL);
    await change({ state: { session } });
    assert.equal((await post('/challenge')).refused, 'notCurrent');
    // Nobody tried to use it before the same session is back.
    await change(initial);
    await unusable('absent');
    ended++;
    // The same interruption, come and gone while a verified answer waits to be accepted.
    const interrupted = await authenticate(await issue());
    beforeAccept = async () => { await change({ state: { session } }); await change(initial); };
    await refusedDespiteSignature('notCurrent', interrupted);
    beforeAccept = async () => {};
    await unusable('absent');
  }
  await confirm();
  await usable(now + TTL);

  // The same held UV, now read by the #210 issuer. Its clock always shows `now`, so an old UV is one confirmed earlier.
  // It never discards a UV itself. Until state_changed exists below, restoring the state therefore brings the UV back:
  // that shows that the one change was the whole cause of a refusal, and why the writer of the state must end the UV.
  const clear = async () => { await change({ state: { session: 'logged-out' } }); await change(initial); };
  await issuance.enroll(runtime, 'owner');
  let handedOver = 0, notClaimed = 0, withheld = 0, revivals = 0;
  async function delivers(operation, { until = now + 20, extra } = {}) {
    assert.deepEqual(await operation.send(extra), { status: 'delivered', handedOver: true, expiresAt: now + 3600, minted: 1, revoked: 0 });
    assert.deepEqual(await operation.recorded(),
      { registration: initial.state.registration, until, state: 'delivered', reason: null, revocation: 'not_requested' });
    handedOver++;
  }
  async function rejects(operation, extra) {
    assert.deepEqual(await operation.send(extra), { status: 'rejected', handedOver: false, expiresAt: undefined, minted: 0, revoked: 0 });
    assert.equal(await operation.recorded(), null, 'a refused operation must leave no claim');
    notClaimed++;
  }

  // Test inputs that choose the UV, logon or registration of the issuer's own tests choose nothing here.
  await clear();
  let operation = await issuance.prepare('owner');
  await rejects(operation);
  await rejects(operation, { 'x-test-uv-registration': initial.state.registration });
  await rejects(operation, { 'x-test-uv-registration': initial.state.registration,
    'x-test-timeline': JSON.stringify({ before: { current: { login: 'active' }, uv: { observedAt: now } } }) });
  for (const path of ['webauthn', 'challenge', 'withdraw', 'relink', 'reconfirm']) {
    assert.equal((await runtime.dispatchFetch(`https://broker.example/test/${path}`, { method: 'POST', body: '{}' })).status, 404);
  }
  await confirm();
  await delivers(operation, { extra: { 'x-test-uv-registration': secondRegistration, 'x-test-environment': 'uv-expired',
    'x-test-timeline': JSON.stringify({ before: { current: null }, after: { current: null, at: now + 301 } }) } });
  // One UV serves further operations, and a locked screen does not stop it.
  await change({ state: { session: 'locked' } });
  await delivers(await issuance.prepare('owner'));
  await change(initial);

  // Exactly 24 hours old is too old. A little younger still limits how long the authorization lasts.
  await clear();
  await at(now - DAY);
  await confirm();
  await change(initial);
  operation = await issuance.prepare('owner');
  await rejects(operation);
  await at(now - DAY + 10);
  await confirm();
  await change(initial);
  await delivers(operation, { until: now + 10 });

  // A UV of another logon, service start, host, or registration selection.
  for (const name of ['logon generation', 'service generation', 'host', 'selected registration']) {
    await clear();
    await confirm();
    operation = await issuance.prepare('owner');
    await change(changes[name]);
    await rejects(operation);
    await change(initial);
    await delivers(operation);
  }
  // The permission also names the host, so above it could have refused alone. Here only the UV is of another host.
  await clear();
  await change(changes.host);
  await confirm();
  await change(initial);
  operation = await issuance.prepare('owner');
  await rejects(operation);
  await confirm();
  await delivers(operation);

  // A UV and a pending challenge both expire, the issuer refuses, and then the recorded clock goes back.
  async function expireAndRollBack() {
    await clear();
    await at(now - DAY);
    const pending = await authenticate(await issue());
    await confirm();
    await at(now);
    await rejects(await issuance.prepare('owner'));
    await at(now - DAY + TTL - 1);
    return pending;
  }
  // The counterexample: without the rule below, both hold again.
  const expired = await expireAndRollBack();
  await usable(now - DAY + TTL - 1 + TTL);
  await accepted(expired);
  await change(initial);

  // The rule that the issuer relies on: of what the trusted side writes, only locking, unlocking and the clock moving
  // forward keep a UV or a confirmation under way. Together with session_interrupted, any other write ends both in its
  // own transaction, so nobody has to notice the change before the values return. Everything above ran without this
  // trigger on purpose: it would hide whether the comparisons alone refuse.
  // It compares the row only with its previous version. It cannot see time or changes that were never written there, a
  // restored database, or another clock that disagrees, such as the issuer's.
  await clear();
  const BOUND = ['human', 'host', 'logon', 'service', 'purpose', 'registration', 'origin', 'rp_id'];
  const version = row => BOUND.map(column => `${row}.${column}`).join(', ');
  await db.prepare(`CREATE TRIGGER state_changed AFTER UPDATE ON current_state
    WHEN (${version('NEW')}) <> (${version('OLD')}) OR NEW.now < OLD.now
    BEGIN DELETE FROM challenges; END`).run();
  const interruptions = {
    ...Object.fromEntries(['human', 'host', 'logon generation', 'service generation', 'purpose', 'selected registration',
      'origin', 'RP ID', 'clock rollback'].map(name => [name, changes[name]])),
    ...Object.fromEntries(['logged-out', 'disconnected', 'stopped', 'unknown'].map(session => [session, { state: { session } }])),
  };
  for (const [name, interruption] of Object.entries(interruptions)) {
    const comeAndGo = async () => { await change(interruption); await change(initial); };
    const pending = await authenticate(await issue());
    await confirm();
    await usable(now + TTL);
    operation = await issuance.prepare('owner');
    await comeAndGo();
    // The issuer is asked first, since /use could discard a UV itself.
    await rejects(operation);
    await unusable('absent');
    await refusedDespiteSignature('challenge', pending);
    // The same while a verified answer waits to be accepted.
    const waiting = await authenticate(await issue());
    beforeAccept = comeAndGo;
    await refusedDespiteSignature('notCurrent', waiting);
    beforeAccept = async () => {};
    await refusedDespiteSignature('challenge', waiting);
    await rejects(operation);
    // The same while the provider makes the IAT. A new UV was all that the operation lacked.
    await confirm();
    issuance.onMint(comeAndGo);
    assert.deepEqual(await operation.send(), { status: 'withheld', handedOver: false, expiresAt: undefined, minted: 1, revoked: 1 }, name);
    withheld++;
    await confirm();
    await delivers(await issuance.prepare('owner'));
    await clear();
    revivals++;
  }
  // A lock come and gone keeps both, and so does time passing.
  const throughLock = await authenticate(await issue());
  await confirm();
  await change({ state: { session: 'locked' } });
  await change({ state: { session: 'active', now: now + 1 } });
  await delivers(await issuance.prepare('owner'));
  await accepted(throughLock);
  await clear();

  // The counterexample again, step by step the same.
  const stillExpired = await expireAndRollBack();
  await unusable('absent');
  await refusedDespiteSignature('challenge', stillExpired);
  await change(initial);
  await confirm();

  // A logoff ends the UV for good; only a new one lets the operation through.
  operation = await issuance.prepare('owner');
  await change({ state: { session: 'logged-out' } });
  await rejects(operation);
  await change(initial);
  await rejects(operation);
  await confirm();
  await delivers(operation);
  // So does removal, even when the same key is registered again and selected.
  for (const removal of Object.values(removals)) {
    operation = await issuance.prepare('owner');
    await change(removal);
    await rejects(operation);
    await selectSuccessor();
    await rejects(operation);
    await confirm();
    await delivers(operation);
  }

  // The IAT exists by the time of these changes: it is revoked instead of handed over, and the claim keeps its reason.
  const duringProvider = {
    logoff: () => change({ state: { session: 'logged-out' } }),
    'logoff and a new UV of the next logon': async () => { await clear(); await change({ state: { logon: 'logon-2' } }); await confirm(); },
    'new service start': () => change(changes['service generation']),
    removal: () => change(removals.removed),
    'same key registered and confirmed again': async () => {
      await change(removals['same key registered again']);
      await selectSuccessor();
      await confirm();
    },
  };
  for (const [name, action] of Object.entries(duringProvider)) {
    await clear();
    await confirm();
    operation = await issuance.prepare('owner');
    const { registration } = initial.state;
    issuance.onMint(action);
    assert.deepEqual(await operation.send(), { status: 'withheld', handedOver: false, expiresAt: undefined, minted: 1, revoked: 1 }, name);
    assert.deepEqual(await operation.recorded(),
      { registration, until: now + 20, state: 'issued', reason: 'environment-changed', revocation: 'confirmed' }, name);
    withheld++;
    if (name === 'removal') await selectSuccessor();
    await change(initial);
  }
  await clear();
  await confirm();
  issuance.onMint(() => change({ state: { session: 'locked' } }));
  await delivers(await issuance.prepare('owner'));
  assert.deepEqual(issuance.counts, { minted: handedOver + withheld, revoked: withheld });

  console.log(`PASS WebAuthn UV: Chrome ${browser.version()} virtual platform authenticator, ES256 through workerd Web Crypto ` +
    `and local D1 with the #191 registration store, ${acceptances} accepted, ${refusals} refused by cause, 1 of ${COPIES} concurrent copies accepted; ` +
    `ordinary UV used ${uses} times, ended for good ${ended} times; #210 issuer with synthetic GitHub: ${handedOver} IATs handed over, ` +
    `${notClaimed} operations refused before a claim, ${withheld} IATs withheld and revoked, no revival after ${revivals} kinds of interruption; ${process.version}.`);
} finally {
  try { await browser?.close(); } finally {
    try { await runtime?.dispose(); } finally {
      for (const server of servers) { server.closeAllConnections(); server.close(); }
      rmSync(scratch, { recursive: true, force: true, maxRetries: 5 });
    }
  }
}
