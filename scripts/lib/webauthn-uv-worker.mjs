// Trial Worker of scripts/check-webauthn-uv.mjs: verifies a UV assertion with Web Crypto, accepts it once in D1, and
// lets the existing policy decide how long and for which logon the accepted UV may be reused.
// Not a product verifier. The trusted side writes current_state straight into D1; no request can. Registrations belong
// to the #208 store: its own trial Worker handles POST /registration, which stands for the trusted side's requests and
// verifies nothing. Issuing belongs to the #210 issuer: its trial Worker handles the guest's signed requests, and reads
// the person, logon and UV only through observe() below.
import { base64urlDecode, base64urlEncode } from '../../packages/base64url/src/base64url.ts';
import { createDaIssuanceState } from '../../apps/broker/src/domain/da-issuance.ts';
import { defaultEnvironmentFreshness, EnvironmentDaIssuer } from '../../apps/broker/src/domain/environment-authentication.ts';
import { hypervChallengeTrial } from '../../apps/broker/src/http/hyperv-challenge.ts';
import { hypervRequestTrial } from '../../apps/broker/src/http/hyperv-request.ts';
import directTrial from '../../apps/broker/test/hyperv-direct-worker.ts';
import registrationTrial from '../../apps/broker/test/webauthn-registration-worker.ts';
import { ecdsaDerToRaw } from './ecdsa-der.mjs';

const UP = 0x01, UV = 0x04;
const LIFETIME_SECONDS = 60;
const FIELDS = ['id', 'authenticatorData', 'clientDataJSON', 'signature'];
const sha256 = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const utf8 = text => new TextEncoder().encode(text);
const equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
// The hash is enough to find a challenge again, so D1 never holds the value that gets signed.
const challengeHash = async challenge => base64urlEncode(await sha256(utf8(challenge)));
// The bindings that the existing UV policy does not know. The store never changes the credential ID or key under a
// registration ID and never brings a removed ID back, so a current ID also means the same key. The key alone would not
// do: it can be registered again under another ID.
const sameRegistration = c => `(${c}.purpose, ${c}.registration, ${c}.origin, ${c}.rp_id) = (s.purpose, s.registration, s.origin, s.rp_id)
  AND EXISTS (SELECT 1 FROM webauthn_current_registrations r WHERE (r.id, r.human_id) = (${c}.registration, ${c}.human))`;
const matchesState = c => `(${c}.human, ${c}.host, ${c}.logon, ${c}.service) = (s.human, s.host, s.logon, s.service)
  AND ${c}.issued_at <= s.now AND ${sameRegistration(c)}`;

// The registration test fixture also has a SQL fault injector. Never forward that field from this test's requests.
function registration(env, { operation, at, value }) {
  return registrationTrial.fetch(new Request('https://registration.invalid/', {
    method: 'POST', body: JSON.stringify({ operation, at, value }),
  }), env);
}

async function issue(db) {
  const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const bound = await db.prepare(`INSERT INTO challenges
      (hash, human, host, logon, service, purpose, registration, origin, rp_id, issued_at, expires_at)
    SELECT ?, s.human, s.host, s.logon, s.service, s.purpose, r.id, s.origin, s.rp_id, s.now, s.now + ?
    FROM current_state s JOIN webauthn_current_registrations r ON r.id = s.registration AND r.human_id = s.human
    WHERE s.session = 'active'
    RETURNING (SELECT r.credential_id FROM webauthn_current_registrations r WHERE r.id = challenges.registration) AS credential,
      rp_id AS rpId, expires_at AS expiresAt`)
    .bind(await challengeHash(challenge), LIFETIME_SECONDS).first();
  return bound ? { challenge, ...bound } : { refused: 'notCurrent' };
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
  const expected = await env.DB.prepare('SELECT human, registration, origin, rp_id AS rpId FROM challenges WHERE hash = ?')
    .bind(hash).first();
  if (!expected) return 'challenge';
  // Only the registration named at issue may answer. Resolve it through the same store as enrollment.
  const response = await registration(env, { operation: 'resolve', value: {
    humanId: expected.human, registrationId: expected.registration,
  } });
  if (!response.ok) throw new Error('registration lookup failed');
  const registered = await response.json();
  if (!registered) return 'registration';
  if (assertion.id !== registered.credentialId) return 'credential';
  const publicKey = base64urlDecode(registered.publicKey);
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
  const key = await crypto.subtle.importKey('raw', publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, input)) return 'signature';

  // Lets the check change the current state here, where a decision made from earlier reads would be stale.
  if (!(await env.BEFORE_ACCEPT.fetch('http://check.invalid/', { method: 'POST' })).ok) throw new Error('check failed');
  // Everything bound at issue is compared with the state, registrations and clock of this instant. A refusal spends
  // nothing, and concurrent copies cannot both succeed. Nobody can answer on a locked desktop, so only 'active' will do.
  const acceptable = `c.hash = ? AND c.accepted_at IS NULL AND s.now < c.expires_at AND s.session = 'active' AND ${matchesState('c')}`;
  // One transaction, so both statements judge the same state: the answer replaces the held UV and spends its challenge,
  // or does neither. A slow answer to an older challenge is spent too, but must not shorten a later UV that still holds.
  const [, spent] = await env.DB.batch([
    env.DB.prepare(`INSERT OR REPLACE INTO held (only_row, hash) SELECT 1, c.hash FROM current_state s, challenges c
      WHERE ${acceptable} AND NOT EXISTS (SELECT 1 FROM held h JOIN challenges k ON k.hash = h.hash
        WHERE k.issued_at > c.issued_at AND ${matchesState('k')})`).bind(hash),
    env.DB.prepare(`UPDATE challenges AS c SET accepted_at = s.now FROM current_state s
      WHERE ${acceptable} RETURNING 1 AS accepted`).bind(hash),
  ]);
  return spent.results.length === 1 ? undefined : 'notCurrent';
}

// Everything the policy needs besides the UV and the logon is synthetic and always in order: one VM, its attestation,
// a Permit and one request. Only the UV and the logon can therefore make it refuse.
function evaluate({ now, human, host, loginGeneration, login }, uv) {
  const verified = value => ({ status: 'verified', value });
  const NEVER = Number.MAX_SAFE_INTEGER, TTL = 60;
  const vm = { vm: 'vm-1', runGeneration: 'run-1', workload: 'workload-1', presenterKeyRef: 'key-1' };
  const permissions = [{ resource: 'repository:1', operation: 'read' }];
  const binding = { delegator: { kind: 'human', id: human }, delegatee: vm.workload, recipient: vm.workload, useMode: 'direct' };
  const context = { request: 'request-1', ...binding };
  const request = { operation: { context, permissions, ttl: TTL, redelegates: false, parentId: null, approvalId: null },
    requestDigest: 'digest-1', challenge: 'request-challenge-1', workload: vm.workload, presenterKeyRef: vm.presenterKeyRef };
  const state = createDaIssuanceState({ human, maxTtl: TTL, now }, verified({ human, approvals: [], policies: [{
    binding, allowsRedelegation: false, policy: { id: 'policy-1', delegator: human, permissionSetId: 'set-1',
      condition: { kind: 'hyperv', target: { kind: 'all-vms', host } }, rule: 'Permit',
      validFrom: 0, validUntil: null, maxGrantDuration: TTL, permissions } }] }));
  return new EnvironmentDaIssuer(state, () => { throw new Error('ordinary UV is never consumed'); }).issue(now, {
    request: verified(request), policy: verified({ policyId: 'policy-1', limits: {}, uvMode: 'reusable' }), selection: null,
    current: verified({ human, host, loginGeneration, login, ...vm, guestRegistrationId: 'guest-1', running: true,
      revoked: false, hostRegistered: true, vmPermissionUntil: NEVER, loginUntil: NEVER }),
    evidence: uv.status !== 'verified' ? uv : verified({
      authentication: { context, actor: vm.workload, sessionId: 'session-1', sessionUntil: NEVER },
      attestation: { kind: 'attestation', observedAt: now, validUntil: NEVER, host, ...vm, requestBinding: request },
      uv: uv.value }),
    checks: { presenter: verified({ context, presenterKeyRef: vm.presenterKeyRef, sessionUntil: NEVER }),
      verifier: verified({ context, permissions, audience: 'broker' }), authority: verified(permissions), mandatoryApproval: verified([]) },
  });
}

// The one held UV and the state, read in the same statement. It judges only what the existing policy does not know.
async function readHeld(db) {
  const row = await db.prepare(`SELECT c.hash, s.now, s.human, s.host, s.logon, s.service, s.session, c.issued_at AS observedAt,
      c.human AS uvHuman, c.host AS uvHost, c.logon AS uvLogon, c.service AS uvService, c.registration, ${sameRegistration('c')} AS registered
    FROM current_state s, held h JOIN challenges c ON c.hash = h.hash`).first();
  if (!row) return undefined;
  // The policy knows one login generation. A new start of the service or a new logon must each make a new one.
  const generation = (logon, service) => JSON.stringify([logon, service]);
  return { hash: row.hash, now: row.now, registration: row.registration,
    logon: { human: row.human, host: row.host, login: row.session, loginGeneration: generation(row.logon, row.service) },
    uv: row.registered ? { status: 'verified', value: {
      // The person answered at some unknown moment after the challenge was issued, so its issue is the only safe start.
      kind: 'uv', mode: 'reusable', observedAt: row.observedAt, validUntil: row.observedAt + defaultEnvironmentFreshness.uvMaxAge,
      human: row.uvHuman, host: row.uvHost, loginGeneration: generation(row.uvLogon, row.uvService),
    } } : { status: 'unavailable', reason: 'registration changed' } };
}

// What the issuer learns of the person, logon and UV, before the claim and again after the provider replied. The issuer
// decides on the logon, generation and expiry by its own clock, and its claim and delivery check the registration again.
// Its refusals discard nothing. That is safe only if the trusted side keeps its part: it updates the one state row for
// every change it learns of, and that same transaction ends the UV and pending challenges (state_changed and
// session_interrupted in the check). A change or passage of time that it never wrote is not covered.
async function observe(db) {
  const held = await readHeld(db);
  if (held?.uv.status !== 'verified') return { status: 'unavailable', reason: 'no UV holds' };
  return { status: 'verified', value: { logon: held.logon, uv: held.uv.value, uvRegistrationId: held.registration } };
}

// A decision on a snapshot: a real issuance has to check again when it commits.
async function use(env) {
  const row = await readHeld(env.DB);
  if (!row) return { refused: 'absent' };
  const result = evaluate({ now: row.now, ...row.logon }, row.uv);
  if (result.status === 'issued') return { expiresAt: result.delegation.expiresAt };
  // Lets the check accept another UV here, after this one was judged.
  if (!(await env.BEFORE_DISCARD.fetch('http://check.invalid/', { method: 'POST' })).ok) throw new Error('check failed');
  // Once refused, a UV must stay refused even if the state or the clock returns. Only the one judged above is discarded:
  // times cannot tell it from one accepted since.
  await env.DB.prepare('DELETE FROM held WHERE hash = ?').bind(row.hash).run();
  return { refused: 'notCurrent' };
}

export default {
  async fetch(request, env) {
    try {
      const { pathname } = new URL(request.url);
      // The issuer's other test commands stay unreachable, apart from the Human's synthetic permission.
      if ([hypervChallengeTrial.path, hypervRequestTrial.path, '/test/confirm'].includes(pathname)) {
        return await directTrial.fetch(request, { ...env, LOGON: () => observe(env.DB) });
      }
      const text = await request.text();
      switch (`${request.method} ${pathname}`) {
        case 'POST /challenge':
          return Response.json(text === '' ? await issue(env.DB) : { refused: 'request' });
        case 'POST /assertion': {
          const assertion = parseAssertion(text);
          const refused = assertion ? await verify(assertion, env) : 'request';
          return Response.json(refused ? { refused } : { accepted: true });
        }
        case 'POST /use':
          return Response.json(text === '' ? await use(env) : { refused: 'request' });
        case 'POST /registration': {
          const command = JSON.parse(text);
          if (!['challenge', 'register', 'remove'].includes(command?.operation)) return Response.json({ refused: 'request' });
          return registration(env, command);
        }
        default: return new Response(null, { status: 404 });
      }
    } catch {
      // An error could quote the signed input or a row.
      return new Response(null, { status: 500 });
    }
  },
};
