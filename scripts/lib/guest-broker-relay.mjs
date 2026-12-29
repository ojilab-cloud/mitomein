import assert from 'node:assert/strict';
import { listen } from './fake-github.mjs';

const stages = new Map([['/__trial/hyperv/challenge', 'challenge'], ['/__trial/hyperv/request', 'request']]);
const signedHeaders = ['content-digest', 'content-type', 'signature', 'signature-input'];
// Exactly what HttpsTransport adds. Anything else, including a repeated name, is refused.
const receivedHeaders = [...signedHeaders, 'accept-encoding', 'content-length', 'host', 'user-agent'].sort().join();
const maxBody = 16384;

/** The only document the synthetic host attests: the fixture's own fetch. Signed trial
 * documents are canonical, so whole bytes can be compared; only the request ID varies. */
function expected(body, challenge) {
  const request = /"request":"([A-Za-z0-9_-]{43})"/.exec(body)?.[1];
  // JSON.stringify would omit an absent ID and so match a document without one.
  return request !== undefined && JSON.stringify({ challenge, guest: 'guest', host: 'host', operation: { approvalId: null,
    context: { delegatee: 'workload', delegator: { id: 'owner', kind: 'human' }, recipient: 'workload', request, useMode: 'direct' },
    parentId: null, permissions: ['contents', 'metadata'].map(name =>
      ({ operation: `github:${name}:read`, resource: 'github:repository:31' })),
    redelegates: false, ttl: 20 }, purpose: 'mitomein-hyperv-request-trial-v1' }) === body;
}

/** Test-only TLS front of the workerd trial. Guest bytes can select neither a trial
 * control nor what the synthetic host attests. It never logs, stores or resends a
 * request; `onSigned` lets the harness look for leaks in memory. */
export async function createBrokerRelay({ tls, onSigned }) {
  // `mode` is replaced per run. A stage's `before` answers without the Broker;
  // `after` sees its result and returns the answer, or undefined to lose it.
  const state = { mode: {}, forwarded: [] };
  const unused = new Set(); // Challenges this relay itself saw the Broker issue.
  let trial;
  const listener = await listen(tls, async (request, response) => {
    const names = request.rawHeaders.filter((_, index) => index % 2 === 0).map(name => name.toLowerCase());
    const stage = stages.get(request.url), refuse = () => response.writeHead(403, { connection: 'close' }).end();
    if (request.method !== 'POST' || !stage || names.sort().join() !== receivedHeaders
      || `https://${request.headers.host}` !== listener.origin || Number(request.headers['content-length']) > maxBody) return void refuse();
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    let challenge;
    if (stage === 'request') {
      challenge = [...unused].find(value => expected(body.toString(), value));
      // Removed before anything is awaited: at most one attestation per challenge.
      if (!unused.delete(challenge)) return void refuse();
    }
    onSigned(request.headers.signature, body.toString());
    const { before, after = result => JSON.stringify(result) } = state.mode[stage] ?? {};
    if (before) return void before(response);
    state.forwarded.push(stage);
    const signed = { url: listener.origin + request.url, method: 'POST', body,
      headers: Object.fromEntries(signedHeaders.map(name => [name, request.headers[name]])) };
    const result = stage === 'challenge' ? await trial.sendChallenge(signed) : await trial.send(signed, challenge);
    if (stage === 'challenge' && result) unused.add(result.challenge);
    const answer = after(result);
    if (answer === undefined) return void response.destroy();
    response.writeHead(200, { 'content-type': 'application/json', connection: 'close' }).end(answer);
  });
  return { ...listener, state, connect(value) { assert(!trial); trial = value; } };
}
