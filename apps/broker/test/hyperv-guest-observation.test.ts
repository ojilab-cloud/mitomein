import { createHash } from 'node:crypto';
import { beforeAll, expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { matchGuestRegistrationObservation, type GuestRegistrationObservationTarget } from '../src/domain/hyperv-guest-observation.js';
import type { HypervHostObservation } from '../src/domain/hyperv-host-evidence.js';
import { HypervRegistry, type HypervGuestEnrollment } from '../src/store/hyperv-registry.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const text = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
let hostKey: CryptoKeyPair, guestKey: CryptoKeyPair, pub: string;
let target: GuestRegistrationObservationTarget;
beforeAll(async () => {
  hostKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  guestKey = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
  pub = (await crypto.subtle.exportKey('jwk', guestKey.publicKey) as JsonWebKey & { pub: string }).pub;
  target = { brokerOrigin: 'https://broker.test', humanId: 'human', host: 'registered-host', vm: 'vm',
    uid: 1000, workload: 'workload', challenge: base64urlEncode(new Uint8Array(32).fill(7)),
    issuedAt: 100, expiresAt: 400, thumbprint: await jwkThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub }) };
});
async function fixture() {
  const db = migratedSqlite();
  db.prepare('INSERT INTO humans VALUES (?,?,?)').run('human', 'https://op.test', 'subject');
  const point = base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', hostKey.publicKey)));
  db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run(target.host, target.humanId, point, 1);
  const unavailable = async () => ({ status: 'unavailable', reason: 'No enrollment authority' } as const);
  const registry = new HypervRegistry(sqliteAdapter(db), { verifyHost: unavailable, verifyGuest: unavailable, verifyRemoval: unavailable });
  const payload = base64urlEncode(text(['mitomein-hyperv-guest-registration-v1', target.brokerOrigin,
    target.challenge, target.issuedAt, target.expiresAt, target.host, target.vm, target.uid, target.workload, pub]));
  const signature = base64urlEncode(new Uint8Array(await crypto.subtle.sign('ML-DSA-65', guestKey.privateKey,
    new Uint8Array(Buffer.from(payload, 'base64url')))));
  const pop = { payload, signature, uid: target.uid, thumbprint: target.thumbprint };
  const digest = sha(text(['mitomein-hyperv-guest-pop-digest-v1', payload, signature]));
  const fields = ['mitomein-hyperv-guest-observation-v1', target.brokerOrigin, target.host, target.vm,
    target.challenge, digest, 110, 180];
  async function signed(values: unknown[] = fields) {
    const payload = text(values);
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, hostKey.privateKey, payload));
    return { payload, signature };
  }
  return { db, registry, pop, digest, fields, signed, input: { pop, target: { ...target }, observation: await signed() } };
}

it('matches real signatures to the independently fixed target and current owner host without registering or granting', async () => {
  const f = await fixture();
  try {
    const result = await matchGuestRegistrationObservation(f.input, { registry: f.registry, now: () => 120 });
    expect(result).toMatchObject({ kind: 'guest-registration-observation-match', humanId: 'human', host: target.host,
      vm: target.vm, uid: 1000, workload: 'workload', thumbprint: target.thumbprint,
      popDigest: f.digest, observationDigest: sha(f.input.observation.payload), observedAt: 110, checkedAt: 120, validUntil: 180 });
    expect(Object.isFrozen(result)).toBe(true);
    expect(Object.isFrozen(result!.publicJwk)).toBe(true);
    // @ts-expect-error An observation match is not approved enrollment evidence.
    const enrollment: HypervGuestEnrollment = result!;
    // @ts-expect-error Registration observations are not runtime host attestation.
    const runtime: HypervHostObservation = result!;
    void enrollment; void runtime;
    for (const table of ['hyperv_guests', 'hyperv_registration_actions', 'hyperv_registration_challenges',
      'workload_sessions', 'grants', 'issuances', 'delegation_policies', 'audit_events']) {
      expect(f.db.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 0 });
    }
    f.db.prepare('UPDATE hyperv_hosts SET revoked_at = 121 WHERE id = ?').run(target.host);
    expect(await matchGuestRegistrationObservation(f.input, { registry: f.registry, now: () => 122 })).toBeUndefined();
  } finally { f.db.close(); }
});

it('rejects retargeting, altered real signatures and every signed host field mismatch', async () => {
  const f = await fixture();
  try {
    const deps = { registry: f.registry, now: () => 120 };
    for (const [key, value] of Object.entries({ humanId: 'other', host: 'old-registration', vm: 'other-vm', uid: 1001,
      workload: 'other-workload', thumbprint: 'A'.repeat(43), brokerOrigin: 'https://other.test',
      challenge: base64urlEncode(new Uint8Array(32).fill(8)), issuedAt: 99, expiresAt: 399 })) {
      expect(await matchGuestRegistrationObservation({ ...f.input, target: { ...target, [key]: value } }, deps), key).toBeUndefined();
    }
    for (let i = 0; i < f.fields.length; i++) {
      const fields = [...f.fields];
      fields[i] = i === 6 ? 121 : i === 7 ? 401 : 'different';
      expect(await matchGuestRegistrationObservation({ ...f.input, observation: await f.signed(fields) }, deps), `field ${i}`).toBeUndefined();
    }
    const badSignature = structuredClone(f.input);
    badSignature.observation.signature[0]! ^= 1;
    expect(await matchGuestRegistrationObservation(badSignature, deps)).toBeUndefined();
    const altered = structuredClone(f.input);
    altered.observation.payload[0]! ^= 1;
    expect(await matchGuestRegistrationObservation(altered, deps)).toBeUndefined();
    const changedSignature = new Uint8Array(Buffer.from(f.pop.signature, 'base64url'));
    changedSignature[0]! ^= 1;
    for (const pop of [{ ...f.pop, payload: f.pop.payload + '=' }, { ...f.pop, signature: f.pop.signature + '=' },
      { ...f.pop, signature: base64urlEncode(changedSignature) }, { ...f.pop, uid: 0 }, { ...f.pop, thumbprint: 'A'.repeat(43) }]) {
      expect(await matchGuestRegistrationObservation({ ...f.input, pop }, deps)).toBeUndefined();
    }
    const another = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const wrongSignature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, another.privateKey, f.input.observation.payload));
    expect(await matchGuestRegistrationObservation({ ...f.input, observation: { ...f.input.observation, signature: wrongSignature } }, deps)).toBeUndefined();
    f.db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run('other-id', 'human',
      base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', another.publicKey))), 1);
    expect(await matchGuestRegistrationObservation({ ...f.input, target: { ...target, host: 'other-id' } }, deps)).toBeUndefined();
  } finally { f.db.close(); }
});

it('checks expiry again after asynchronous work, rejects invalid observation intervals and fails closed on lookup errors', async () => {
  const f = await fixture();
  try {
    for (const end of [180, 400, 119, NaN]) {
      let calls = 0;
      expect(await matchGuestRegistrationObservation(f.input, { registry: f.registry, now: () => ++calls === 1 ? 120 : end })).toBeUndefined();
    }
    for (const [observed, until] of [[99, 180], [121, 180], [110, 110], [110, 411], [110, 401], [110, 120], [110.5, 180]]) {
      const fields = [...f.fields]; fields[6] = observed!; fields[7] = until!;
      expect(await matchGuestRegistrationObservation({ ...f.input, observation: await f.signed(fields) }, { registry: f.registry, now: () => 120 })).toBeUndefined();
    }
    expect(await matchGuestRegistrationObservation(f.input, { registry: f.registry, now: () => 400 })).toBeUndefined();
    expect(await matchGuestRegistrationObservation(f.input, { registry: { async resolveHost() { throw Error('Unavailable'); } }, now: () => 120 })).toBeUndefined();
    // A valid signature authenticates the received bytes, not a reconstructed JSON serialization.
    const payload = new TextEncoder().encode(' ' + JSON.stringify(f.fields));
    expect(await matchGuestRegistrationObservation({ ...f.input, observation: { payload, signature: f.input.observation.signature } },
      { registry: f.registry, now: () => 120 })).toBeUndefined();
  } finally { f.db.close(); }
});

it('snapshots all packet bytes and canonical PoP digest inputs before asynchronous verification', async () => {
  const f = await fixture();
  try {
    const shared = new Uint8Array(new SharedArrayBuffer(f.input.observation.payload.length));
    shared.set(f.input.observation.payload);
    const input = { ...f.input, observation: { ...f.input.observation, payload: shared } };
    const pending = matchGuestRegistrationObservation(input, { registry: f.registry, now: () => 120 });
    f.input.pop.payload = 'changed'; f.input.pop.signature = 'changed'; f.input.pop.thumbprint = 'changed';
    Object.assign(f.input.target, { vm: 'changed' }); shared.fill(0); f.input.observation.signature.fill(0);
    expect(await pending).toMatchObject({ popDigest: f.digest, vm: 'vm', thumbprint: target.thumbprint, validUntil: 180 });
  } finally { f.db.close(); }
});
