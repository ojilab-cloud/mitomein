import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createGuestTrial, now, origin } from './lib/guest-trial.mjs';

// Real CLI guest key -> signed challenge request -> signed fetch request -> current Broker verifier/issuer in
// local workerd/D1. Host key, UV, GitHub and Human decision are synthetic. Signed
// requests stay in pipes and memory. Compare them only as booleans: assertion and
// JSON parser errors would otherwise print the signed content.
const token = 'synthetic-guest-fetch-token';
const trial = await createGuestTrial({ example: 'guest-fetch-driver', token: () => token });
try {
  const { db, minted, other, signChallenge, sendChallenge, claims, send } = trial;
  const sign = (issued, changes) => trial.sign(claims(issued, changes));
  const rejected = async (name, request, challenge) => {
    const before = minted.length;
    assert.equal((await send(request, challenge)).status, 'rejected', name);
    assert.equal(minted.length, before, `${name}: provider must not be called`);
  };

  // Builder and verifier agree on every field; tampering in transit is covered by
  // apps/broker/test/hyperv-challenge.test.ts.
  const challengeRequest = signChallenge();
  for (const [name, changes] of Object.entries({
    'unregistered key': { storeDir: other.directory }, permit: { permit: 'other' }, human: { human: 'other' },
    host: { host: 'other' }, guest: { guest: 'other' }, expired: { now: now - 60 },
  })) assert.equal(await sendChallenge(signChallenge(changes)), null, `challenge: ${name}`);
  assert.equal(await db.prepare('SELECT count(*) AS n FROM hyperv_direct_challenge_nonces').first('n'), 0);
  const issued = await sendChallenge(challengeRequest);
  assert(issued, 'challenge refused');
  assert.equal(await sendChallenge(challengeRequest), null, 'challenge replay');
  const { challenge } = issued, request = sign(issued);
  // Neither signature can stand in for the other.
  assert.equal(await sendChallenge({ ...request, url: challengeRequest.url }), null, 'fetch request as challenge request');
  await rejected('challenge request as fetch request', { ...challengeRequest, url: request.url }, challenge);
  const changedSignature = request.headers.Signature.replace(/^sig1=:(.)/, (_, c) => `sig1=:${c === 'A' ? 'B' : 'A'}`);
  const replaced = (from, to) => {
    const body = request.body.toString().replaceAll(from, to);
    assert(body !== request.body.toString(), 'alteration must change the body');
    const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
    return { ...request, body: Buffer.from(body), headers: { ...request.headers, 'Content-Digest': digest } };
  };
  for (const [name, altered] of Object.entries({
    signature: { ...request, headers: { ...request.headers, Signature: changedSignature } },
    path: { ...request, url: `${origin}/v1/requests` },
    query: { ...request, url: `${request.url}?other=1` },
    method: { ...request, method: 'PUT' },
    write: replaced('github:contents:read', 'github:contents:write'),
    ttl: replaced('"ttl":20', '"ttl":21'),
  })) await rejected(name, altered, challenge);
  // Genuinely signed by this CLI, but not what the Broker registered or permitted.
  for (const [name, changes] of Object.entries({
    'unregistered key': { storeDir: other.directory }, origin: { origin: 'https://other.example' },
    human: { human: 'other' }, host: { host: 'other' }, guest: { guest: 'other' }, workload: { workload: 'other' },
    repository: { repositoryId: 32 }, 'other challenge': { challenge: Buffer.alloc(32, 7).toString('base64url') },
    'expired signature': { now: now - 61, challengeExpiresAt: now - 1 },
  })) {
    const signed = sign(issued, changes);
    await rejected(name, name === 'origin' ? { ...signed, url: request.url } : signed, challenge);
  }
  // Every refusal left the challenge unused: the untouched request still succeeds, once.
  const delivered = await send(request, challenge);
  assert.equal(delivered.status, 'delivered');
  assert(delivered.token === token, 'unexpected token');
  assert.deepEqual(minted, [{ repository_ids: [31], permissions: { contents: 'read', metadata: 'read' } }]);
  await rejected('replay', request, challenge);
  await rejected('re-signed used challenge', sign(issued), challenge);
  assert.equal(await sendChallenge(challengeRequest), null, 'challenge replay after use');
  assert.equal(await db.prepare('SELECT count(*) AS n FROM workload_sessions').first('n'), 0);
  console.log('Guest fetch request: real CLI key obtained one challenge per signature, then its fetch request was accepted once by the current Broker trial in local workerd/D1; altered, retargeted, expired and replayed requests refused. No transport, live GitHub, or Windows host.');
} finally {
  await trial.close();
}
