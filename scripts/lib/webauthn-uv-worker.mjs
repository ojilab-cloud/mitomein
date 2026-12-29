// Trial Worker of scripts/check-webauthn-uv.mjs: verifies a UV assertion with Web Crypto and accepts it once in D1.
// Not a product verifier. The trusted side writes current_state and registrations straight into D1; no request can.
import { base64urlDecode, base64urlEncode } from '../../packages/base64url/src/base64url.ts';
import { ecdsaDerToRaw } from './ecdsa-der.mjs';

const UP = 0x01, UV = 0x04;
const LIFETIME_SECONDS = 60;
const FIELDS = ['id', 'authenticatorData', 'clientDataJSON', 'signature'];
const sha256 = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const utf8 = text => new TextEncoder().encode(text);
const equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
// The hash is enough to find a challenge again, so D1 never holds the value that gets signed.
const challengeHash = async challenge => base64urlEncode(await sha256(utf8(challenge)));

async function issue(db) {
  const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const bound = await db.prepare(`INSERT INTO challenges
      (hash, human, host, logon, service, purpose, credential, origin, rp_id, spki, issued_at, expires_at)
    SELECT ?, s.human, s.host, s.logon, s.service, s.purpose, s.credential, s.origin, s.rp_id, r.spki, s.now, s.now + ?
    FROM current_state s JOIN registrations r ON r.credential = s.credential AND r.human = s.human
    RETURNING credential, rp_id AS rpId, expires_at AS expiresAt`)
    .bind(await challengeHash(challenge), LIFETIME_SECONDS).first();
  return bound ? { challenge, ...bound } : { refused: 'registration' };
}

function parseAssertion(text) {
  try {
    const body = JSON.parse(text);
    if (Object.keys(body).length !== FIELDS.length || !FIELDS.every(field => typeof body[field] === 'string')) return undefined;
    const { id, ...encoded } = body;
    return { id, ...Object.fromEntries(Object.entries(encoded).map(([name, value]) => [name, base64urlDecode(value)])) };
  } catch { return undefined; }
}

// The §7.2 steps in scope; backup flags, signCount and userHandle are not. Returns the first failing step so the
// check can attribute each refusal to its own cause.
async function verify(assertion, env) {
  let client;
  try { client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(assertion.clientDataJSON)); } catch { return 'clientData'; }
  if (client?.type !== 'webauthn.get') return 'type';
  if (typeof client.challenge !== 'string') return 'challenge';
  const hash = await challengeHash(client.challenge);
  // The key is the one registered at issue: one registered later under the same credential ID must not answer.
  const expected = await env.DB.prepare('SELECT credential, origin, rp_id AS rpId, spki FROM challenges WHERE hash = ?')
    .bind(hash).first();
  if (!expected) return 'challenge';
  if (assertion.id !== expected.credential) return 'credential';
  if (client.origin !== expected.origin) return 'origin';
  if (client.crossOrigin !== false || client.topOrigin !== undefined) return 'crossOrigin';
  // §6.1: rpIdHash(32) flags(1) signCount(4). No extension is requested here, so nothing may follow.
  const data = assertion.authenticatorData;
  if (data.length !== 37) return 'authenticatorData';
  if (!equal(await sha256(utf8(expected.rpId)), data.subarray(0, 32))) return 'rpId';
  const flags = data[32];
  if (!(flags & UP)) return 'UP';
  if (!(flags & UV)) return 'UV';
  // §6.3.3: the signature covers authenticatorData || SHA-256(clientDataJSON), over the received bytes.
  const raw = ecdsaDerToRaw(assertion.signature);
  if (!raw) return 'signature';
  const input = new Uint8Array([...data, ...await sha256(assertion.clientDataJSON)]);
  const key = await crypto.subtle.importKey('spki', base64urlDecode(expected.spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, input)) return 'signature';

  // Lets the check change the current state here, where a decision made from earlier reads would be stale.
  if (!(await env.BEFORE_ACCEPT.fetch('http://check.invalid/', { method: 'POST' })).ok) throw new Error('check failed');
  // One statement compares everything bound at issue with the state and clock of this instant, and spends the
  // challenge. A refusal spends nothing, and concurrent copies cannot both succeed.
  const accepted = await env.DB.prepare(`UPDATE challenges AS c SET accepted_at = s.now
    FROM current_state s, registrations r
    WHERE c.hash = ? AND c.accepted_at IS NULL AND s.now >= c.issued_at AND s.now < c.expires_at
      AND r.credential = c.credential AND r.human = c.human AND r.spki = c.spki
      AND (c.human, c.host, c.logon, c.service, c.purpose, c.credential, c.origin, c.rp_id)
        = (s.human, s.host, s.logon, s.service, s.purpose, s.credential, s.origin, s.rp_id)
    RETURNING 1 AS accepted`).bind(hash).first();
  return accepted ? undefined : 'notCurrent';
}

export default {
  async fetch(request, env) {
    try {
      const text = await request.text();
      switch (`${request.method} ${new URL(request.url).pathname}`) {
        case 'POST /challenge':
          return Response.json(text === '' ? await issue(env.DB) : { refused: 'request' });
        case 'POST /assertion': {
          const assertion = parseAssertion(text);
          const refused = assertion ? await verify(assertion, env) : 'request';
          return Response.json(refused ? { refused } : { accepted: true });
        }
        default: return new Response(null, { status: 404 });
      }
    } catch {
      // An error could quote the signed input or a row.
      return new Response(null, { status: 500 });
    }
  },
};
