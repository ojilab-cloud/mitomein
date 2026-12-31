import { afterAll, beforeAll, expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import type { RegisteredObservation } from '../src/http/hyperv-request.js';
import { createHypervGuestAuthority } from '../src/http/hyperv-guest-issuer.js';
import { HypervDirectPermitStore } from '../src/store/hyperv-direct-permits.js';
import { HypervGuestLedger } from '../src/store/hyperv-guest-ledger.js';
import { applyD1Migrations } from './support/migrations.js';
import { uvRegistrations } from './support/uv-registration.js';
import { startWorkerd } from './support/workerd.js';

// Product migrations only: the trial's schema, view and marks are absent here.
const now = 1_800_000_000, target = { humanId: 'owner', host: 'host', guest: 'guest' };
const random = () => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
const signed = (at = now) => ({ nonceHash: random(), signatureUntil: at + 60, nonceUntil: at + 90 });
let runtime: Awaited<ReturnType<typeof startWorkerd>>, db: D1Database, uv: string, clock = now;
let ledger: HypervGuestLedger;

const register = (id: string) => db.prepare(`INSERT INTO hyperv_guests VALUES (?, 'host', 'vm-1', '1000', ?, '{}', ?, ?, NULL)`)
  .bind(id, `workload-${id}`, random(), now - 60);
beforeAll(async () => {
  runtime = await startWorkerd(new URL('./hyperv-request-worker.ts', import.meta.url), { env: {
    DB: { type: 'd1', id: 'isolated-hyperv-ledger' }, CHALLENGE: { type: 'text', value: 'unused' } } });
  db = await runtime.getD1Database('DB') as unknown as D1Database;
  await applyD1Migrations(db);
  await db.batch([
    db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
    db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)").bind('A'.repeat(87), now - 60),
    register('guest'), register('neighbor'), register('leaving'),
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', ?)").bind(now + 600),
    db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").bind(now - 60),
    db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding', 17, 29, 'owner', 'fixture', 1)"),
  ]);
  uv = (await uvRegistrations(db, 'console').register(now - 60)).id;
  ledger = new HypervGuestLedger(db, () => clock);
}, 60_000);
afterAll(() => runtime?.dispose());

const permitValues = (id: string, guest: string, authority: string) => db.prepare(`INSERT INTO hyperv_direct_permits
  VALUES (?, 'owner', 'host', ?, 29, 17, 31, 'binding', 7, 0, ?, ?, 300, ?, NULL)`).bind(id, guest, now, now + 600, authority);
/** What 0018 records for a consent to issue, without the Console. */
async function consent(guest = 'guest') {
  const id = random();
  await db.batch([db.prepare(`INSERT INTO hyperv_direct_issuance_confirmations
    (id, permit_id, human_session_id, occurred_at, confirmation_version, max_issuances)
    VALUES (?, ?, 'console', ?, 'explicit-direct-iat-issuance-v2', 1)`).bind(`confirm-${id}`, id, now), permitValues(id, guest, `confirm-${id}`)]);
  return id;
}
async function reserve(permitId: string, guest = 'guest') {
  const { challenge } = (await ledger.challenge({ ...target, guest, permitId, ...signed() }, now))!;
  const { basis } = (await ledger.challenged(challenge, now))!;
  const id = random();
  return { id, challenge, claim: () => ledger.claim(id, basis, uv, { id: `request-${id}`, digest: 'digest', challenge }, now + 20, now) };
}
async function deliver(permitId: string, guest = 'guest') {
  const { id, claim } = await reserve(permitId, guest);
  expect(await claim()).toBe(true);
  expect(await ledger.request(id, now)).toBe(true);
  expect(await ledger.result(id, 'issued', now + 3600, now)).toBe(true);
  expect(await ledger.deliver(id, now)).toBe(true);
  return id;
}
const withdraw = (id: string) => new HypervDirectPermitStore(db).withdraw({ sessionId: 'console', humanId: 'owner' }, id, now);
const events = async (id: string) => (await db.prepare('SELECT event FROM audit_events WHERE entity_id = ? ORDER BY id').bind(id)
  .all<{ event: string }>()).results.map(r => r.event.replace('hyperv_direct_', ''));
const rows = async (...tables: string[]) => (await db.batch(tables.map(t => db.prepare(`SELECT * FROM ${t}`)))).map(r => r.results);
const reports = () => rows('hyperv_direct_revocation_claims', 'hyperv_direct_revocation_nonces', 'hyperv_direct_revocation_clocks', 'audit_events');

it('issues only on a consent to issue, consumes a signature once, and never on a read permit', async () => {
  const id = await consent(), request = { ...target, permitId: id, ...signed() };
  const parallel = await Promise.all(Array.from({ length: 4 }, () => ledger.challenge(request, now)));
  expect(parallel.filter(Boolean)).toHaveLength(1);
  for (const [name, changes, verifiedAt] of [['guest', { guest: 'neighbor' }, now], ['permit', { permitId: random() }, now],
    ['expired', { signatureUntil: now }, now], ['clock went back', {}, now + 1]] as const) {
    expect(await ledger.challenge({ ...request, ...signed(), ...changes }, verifiedAt), name).toBeNull();
  }

  const read = random(), row = (permit: string) => db.prepare(`INSERT INTO hyperv_direct_issuances
    (id, permit_id, request_id, request_digest, challenge, binding_id, github_user_id, unlink_count, uv_registration_id, valid_until, claimed_at, state)
    VALUES (?, ?, 'r', 'd', ?, 'binding', 7, 0, ?, ?, ?, 'claimed')`).bind(random(), permit, random(), uv, now + 20, now).run();
  await db.batch([db.prepare(`INSERT INTO hyperv_direct_permit_actions VALUES ('read', ?, 'console', 'confirm', ?, 'explicit-direct-read-permit-v1')`)
    .bind(read, now), permitValues(read, 'guest', 'read')]);
  expect(await ledger.challenge({ ...request, permitId: read, ...signed() }, now)).toBeNull();
  await expect(row(read)).rejects.toThrow('claim limit');
  await withdraw(id);
  await expect(row(id)).rejects.toThrow('claim limit');
  expect(await ledger.challenge({ ...request, ...signed() }, now)).toBeNull();
});

it('issues only for the registration and challenge of the looked-up row', async () => {
  const { challenge } = (await ledger.challenge({ ...target, permitId: await consent(), ...signed() }, now))!;
  const unused = async (): Promise<never> => { throw new Error('Must be refused earlier'); };
  const found = (await createHypervGuestAuthority(db, { provider: { now: () => clock, jwt: unused, fetch: unused },
    resolveGithubTarget: unused, userVerification: { verified: unused, requestConfirmation: unused } }).challenged(challenge, now))!;
  expect(found).toMatchObject(target);
  const observed = (guest: object, signedChallenge = challenge) => ({ guest: { id: 'guest', humanId: 'owner', host: 'host', vm: 'vm-1', workload: 'workload', ...guest },
    signatureUntil: now + 60, attestation: { host: 'host', vm: 'vm-1', loginGeneration: random(), observedAt: now, validUntil: now + 60 },
    request: { challenge: signedChallenge, operation: { context: { request: 'r', delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload', recipient: 'workload', useMode: 'direct' },
      permissions: ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` })),
      ttl: 20, redelegates: false, parentId: null, approvalId: null } } }) as unknown as RegisteredObservation;
  for (const other of [observed({ id: 'neighbor' }), observed({ host: 'other' }), observed({ humanId: 'other' }), observed({}, random())]) {
    expect(await found.issue(other)).toEqual({ status: 'rejected' });
  }
  // Control: the matching one goes on to the UV, whose failure issues nothing.
  expect(await found.issue(observed({}))).toEqual({ status: 'unavailable' });
  expect(await db.prepare('SELECT count(*) AS n FROM hyperv_direct_issuances WHERE challenge = ?').bind(challenge).first('n')).toBe(0);
});

it('claims once per permit whatever becomes of the claim, also in parallel', async () => {
  const contested = await consent();
  const attempts = await Promise.all(Array.from({ length: 6 }, () => reserve(contested)));
  // Waiting for UV before the claim consumes nothing.
  expect(await db.prepare('SELECT count(*) AS n FROM hyperv_direct_issuances WHERE permit_id = ?').bind(contested).first('n')).toBe(0);
  const won = await Promise.all(attempts.map(a => a.claim()));
  expect(won.filter(Boolean)).toHaveLength(1);

  for (const [end, expected] of [
    [(id: string) => ledger.cancel(id, 'failed', now), ['claimed', 'probe_revocation_failed', 'cancelled']],
    [(id: string) => ledger.cancel(id, 'not_issued', now), ['claimed', 'cancelled']],
    [async (id: string) => { await ledger.request(id, now); await ledger.result(id, 'failed', null, now); },
      ['claimed', 'probe_revocation_confirmed', 'failed']],
    [async (id: string) => { await ledger.request(id, now); await ledger.result(id, 'unknown', null, now); },
      ['claimed', 'probe_revocation_confirmed', 'unknown']],
    [(id: string) => ledger.cancel(id, 'unknown', now), ['claimed', 'probe_revocation_unknown', 'cancelled']],
    [async (id: string) => {
      await ledger.request(id, now);
      await ledger.result(id, 'issued', now + 3600, now);
      await ledger.withhold(id, 'basis-changed', now);
      await ledger.revocation(id, 'requested', now);
      await ledger.revocation(id, 'confirmed', now + 1);
    }, ['claimed', 'probe_revocation_confirmed', 'issued', 'withheld', 'revocation_requested', 'revocation_confirmed']],
  ] as const) {
    const permit = await consent(), first = await reserve(permit), second = await reserve(permit);
    expect(await first.claim()).toBe(true);
    await end(first.id);
    expect(await second.claim()).toBe(false);
    expect(await events(first.id)).toEqual(expected);
    // The schema refuses a second claim without relying on the store.
    await expect(db.prepare(`INSERT INTO hyperv_direct_issuances (id, permit_id, request_id, request_digest, challenge, binding_id,
      github_user_id, unlink_count, uv_registration_id, valid_until, claimed_at, state) SELECT ?, permit_id, 'other', 'd', 'other', binding_id,
      github_user_id, unlink_count, uv_registration_id, valid_until, claimed_at, 'claimed' FROM hyperv_direct_issuances WHERE id = ?`)
      .bind(random(), first.id).run()).rejects.toThrow('claim limit');
  }
});

it('records a guest revocation claim apart from the Broker result, once per signature', async () => {
  const permit = await consent(), id = await deliver(permit);
  const issuance = () => db.prepare('SELECT * FROM hyperv_direct_issuances WHERE id = ?').bind(id).first();
  const delivered = await issuance(), first = { guest: 'guest', issuanceId: id, result: 'confirmed' as const, ...signed() };
  await withdraw(permit);

  const undelivered = await reserve(await consent());
  await undelivered.claim();
  await ledger.request(undelivered.id, now);
  await ledger.result(undelivered.id, 'issued', now + 3600, now);
  const untouched = await reports();
  expect(await ledger.claimRevocation({ ...first, guest: 'neighbor' }, now)).toBe('missing');
  expect(await ledger.claimRevocation({ ...first, issuanceId: random() }, now)).toBe('missing');
  expect(await ledger.claimRevocation({ ...first, issuanceId: undelivered.id }, now)).toBe('missing');
  expect(await ledger.claimRevocation({ ...first, signatureUntil: now }, now)).toBe('replayed');
  expect(await ledger.claimRevocation(first, now + 1)).toBe('replayed');
  expect(await reports()).toEqual(untouched);

  // The permit was withdrawn, but the delivery and the registration still hold.
  const parallel = await Promise.all(Array.from({ length: 4 }, () => ledger.claimRevocation(first, now)));
  expect(parallel.sort()).toEqual(['recorded', 'replayed', 'replayed', 'replayed']);
  expect(await ledger.claimRevocation({ ...first, ...signed() }, now)).toBe('recorded');
  const recorded = await reports();
  expect(await ledger.claimRevocation({ ...first, ...signed(), result: 'failed' }, now)).toBe('conflict');
  expect(await ledger.claimRevocation({ ...first, result: 'failed' }, now)).toBe('replayed');
  expect(await reports()).toEqual(recorded);
  expect(recorded[0]).toEqual([{ issuance_id: id, result: 'confirmed', claimed_at: now }]);
  expect(await issuance()).toEqual(delivered);
  expect(await events(id)).toEqual(['claimed', 'probe_revocation_confirmed', 'issued', 'delivered', 'guest_claimed_revocation_confirmed']);

  // Two different first reports cannot both win.
  const contested = await deliver(await consent());
  const outcomes = await Promise.all((['failed', 'unknown'] as const).map(result =>
    ledger.claimRevocation({ ...first, ...signed(), issuanceId: contested, result }, now)));
  expect(outcomes.sort()).toEqual(['conflict', 'recorded']);

  // Expired nonces go with the next report; a clock that then goes back accepts nothing.
  clock = now + 90;
  expect(await ledger.claimRevocation({ ...first, ...signed(clock) }, clock)).toBe('recorded');
  expect((await reports())[1]).toHaveLength(1);
  clock = now;
  expect(await ledger.claimRevocation(first, now)).toBe('replayed');
  expect(await ledger.claimRevocation({ ...first, ...signed() }, now)).toBe('replayed');

  const settled = await reports();
  for (const sql of [
    "UPDATE OR REPLACE hyperv_direct_revocation_claims SET result = 'failed'",
    'DELETE FROM hyperv_direct_revocation_claims',
    `INSERT OR REPLACE INTO hyperv_direct_revocation_claims VALUES ('${id}', 'failed', ${now})`,
    `INSERT INTO hyperv_direct_revocation_claims VALUES ('${undelivered.id}', 'confirmed', ${now})`,
    'UPDATE hyperv_direct_revocation_nonces SET accept_until = accept_until + 1',
    'DELETE FROM hyperv_direct_revocation_nonces',
    'INSERT OR REPLACE INTO hyperv_direct_revocation_nonces SELECT * FROM hyperv_direct_revocation_nonces',
    `INSERT INTO hyperv_direct_revocation_nonces VALUES ('guest', '${random()}', '${id}', 'failed', ${now + 90}, ${now + 180})`,
    `INSERT INTO hyperv_direct_revocation_nonces VALUES ('neighbor', '${random()}', '${id}', 'confirmed', ${now}, ${now + 90})`,
    'UPDATE hyperv_direct_revocation_clocks SET accepted_at = accepted_at - 1',
    'DELETE FROM hyperv_direct_revocation_clocks',
    'INSERT OR REPLACE INTO hyperv_direct_revocation_clocks SELECT guest_id, 0 FROM hyperv_direct_revocation_clocks',
  ]) await expect(db.prepare(sql).run(), sql).rejects.toThrow('SQLITE_CONSTRAINT_TRIGGER');
  expect(await reports()).toEqual(settled);

  // A removed registration can no longer report, and a report needs its audit.
  const leaving = { guest: 'leaving', issuanceId: await deliver(await consent('leaving'), 'leaving'), result: 'unknown' as const };
  const before = await reports();
  await db.prepare("CREATE TRIGGER test_fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END").run();
  await expect(ledger.claimRevocation({ ...leaving, ...signed() }, now)).rejects.toThrow('synthetic audit failure');
  await db.prepare('DROP TRIGGER test_fault').run();
  expect(await reports()).toEqual(before);
  await db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'leaving'").bind(now).run();
  expect(await ledger.claimRevocation({ ...leaving, ...signed() }, now)).toBe('missing');
}, 60_000);
