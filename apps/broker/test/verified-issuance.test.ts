import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { expect, it } from 'vitest';
import type { AuthorizedExercise } from '../src/domain/delegated-exercise.js';
import type { StoreDatabase } from '../src/store/index.js';
import { PresentationReplayStore } from '../src/store/presentation-replay.js';
import { integrationCondition, VerifiedIssuanceStore } from '../src/store/verified-issuance.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const links = "CREATE TABLE links (id TEXT, owner TEXT)";
// The OR shows that a condition cannot loosen the rest of the statement.
const integrations = new Map([
  ['rprv', integrationCondition`0 OR EXISTS (SELECT 1 FROM links WHERE id = i.integration AND owner = i.delegator_subject)`],
  ['open', integrationCondition`1`],
]);
// Checked by the compiler: SQL from settings or a request cannot become a condition.
export const rejectedByTypes = (setting: string) => [
  // @ts-expect-error a plain string
  new VerifiedIssuanceStore(sqliteAdapter(migratedSqlite()), new Map([['rprv', setting]])),
  // @ts-expect-error a plain string
  integrationCondition(setting),
  // @ts-expect-error an interpolated value
  integrationCondition`id = ${setting}`,
];
const ground = (rprv: string) => ({ permission: { rprv, resource: 'r', operation: 'read' }, issuer: 'da', delegationId: 'd', approvalRequired: true });
const exercise = (...rprvs: string[]): AuthorizedExercise => ({ delegator: { issuer: 'idp', subject: 'human' },
  delegatee: { issuer: 'idp', subject: 'workload' }, grounds: rprvs.map(ground) });
const notAfter = 20;
const claimOf = (id: string, nonce: string, use = exercise('rprv')) => ({ id, exercise: use, integration: 'link', notAfter,
  presentation: { audience: 'verifier', presenterKeyThumbprint: 'key', nonce } });

const recipient = { keyThumbprint: 'key', principal: { issuer: 'idp', subject: 'workload' } };
const strangers = [{ ...recipient, keyThumbprint: 'other' }, { ...recipient, principal: { issuer: 'idp', subject: 'other' } },
  { ...recipient, principal: { issuer: 'other', subject: 'workload' } }];

// Deadlines at, just before and just after each other.
const at = fc.constantFrom(4, 5, 19, 20);
const id = fc.constantFrom('a', 'a', 'a', 'b');
const step = fc.oneof(
  fc.record({ op: fc.constant('claim' as const), id, nonce: fc.constantFrom('m', 'n') }),
  { weight: 3, arbitrary: fc.record({ op: fc.constant('result' as const), id,
    outcome: fc.constantFrom('issued' as const, 'issued' as const, 'unknown' as const, 'failed' as const), expiresAt: fc.constantFrom(5, 20, 21) }) },
  { weight: 3, arbitrary: fc.record({ op: fc.constant('deliver' as const), id, recipient: fc.constantFrom('key', 'key', 'other'), now: at }) },
  fc.record({ op: fc.constantFrom('withhold' as const, 'request' as const, 'revoked' as const), id }),
  { weight: 2, arbitrary: fc.record({ op: fc.constant('report' as const), id, by: fc.constantFrom(recipient, recipient, ...strangers),
    outcome: fc.constantFrom('confirmed' as const, 'unknown' as const, 'failed' as const) }) },
  fc.record({ op: fc.constantFrom('link' as const, 'unlink' as const, 'prune' as const) }),
);

// Most sequences start from a recorded result, where the later steps are decided.
const result = (outcome: 'issued' | 'unknown' | 'failed', expiresAt = 0) => ({ op: 'result' as const, id: 'a', outcome, expiresAt });
const sequence = fc.tuple(fc.constantFrom(result('issued', 5), result('issued', 20), result('issued', 20), result('issued', 21), result('unknown'), result('failed'), null),
  fc.array(step, { maxLength: 12 })).map(([first, steps]) => first === null ? steps : [{ op: 'claim' as const, id: 'a', nonce: 'm' }, first, ...steps]);
// The orders that matter most are always tried.
type Steps = typeof sequence extends fc.Arbitrary<infer T> ? T : never;
const deliver = { op: 'deliver', id: 'a', recipient: 'key', now: 4 } as const;
const report = { op: 'report', id: 'a', by: recipient, outcome: 'unknown' } as const;
const orders: Steps[] = [[deliver], [report], [deliver, report, report], [deliver, { op: 'unlink' }, report], [deliver, { op: 'request', id: 'a' }, report],
  [{ op: 'withhold', id: 'a' }, report], ...strangers.map((by): Steps => [deliver, { ...report, by }, report]), [{ op: 'request', id: 'a' }, deliver], [{ op: 'withhold', id: 'a' }, deliver], [{ op: 'unlink' }, deliver],
  [{ ...deliver, recipient: 'other' }], [{ ...deliver, now: 20 }]];
const examples = orders.map((steps): [Steps] => [[{ op: 'claim', id: 'a', nonce: 'm' }, result('issued', 20), ...steps]]);

it('records each step once, in order, and delivers only what is still valid, for any sequence', async () => {
  await fc.assert(fc.asyncProperty(sequence, async steps => {
    const db = migratedSqlite();
    try {
      db.exec(links);
      db.exec("INSERT INTO links VALUES ('link', 'human')");
      const replays = new PresentationReplayStore(sqliteAdapter(db));
      const store = new VerifiedIssuanceStore(sqliteAdapter(db), integrations);
      // Only 'm' was accepted, so 'n' must never be claimed.
      await replays.consume({ audience: 'verifier', presenterKeyThumbprint: 'key', nonce: 'm', expiresAt: 5 });
      let linked = true, kept = true, claimed: string | null = null;
      const seen: Record<string, string> = {};
      let expiresAt = 0, reported = false;
      for (const s of steps) {
        const mine = 'id' in s && s.id === claimed;
        const take = (name: string, outcome: string, allowed: boolean) => {
          const ok = mine && allowed && !(name in seen);
          if (ok) seen[name] = outcome;
          return ok;
        };
        const issued = seen['result'] === 'issued';
        switch (s.op) {
          case 'claim': {
            const ok = claimed === null && kept && linked && s.nonce === 'm';
            expect(await store.claim(claimOf(s.id, s.nonce), 1)).toBe(ok);
            if (ok) claimed = s.id;
            break;
          }
          case 'result': {
            const ok = take('result', s.outcome, true);
            if (ok) expiresAt = s.expiresAt;
            expect(await store.recordProviderResult(s.id, s.outcome, s.outcome === 'issued' ? s.expiresAt : null, 2)).toBe(ok);
            break;
          }
          case 'deliver':
            expect(await store.deliver(s.id, s.recipient, s.now)).toBe(take('handover', 'delivered', issued && linked
              && s.recipient === 'key' && !('revocation_request' in seen) && expiresAt > s.now && expiresAt <= notAfter));
            break;
          case 'withhold': expect(await store.withhold(s.id, 'basis-changed', 3)).toBe(take('handover', 'basis-changed', issued)); break;
          case 'request': expect(await store.recordRevocation(s.id, 'requested', 'broker', 3)).toBe(take('revocation_request', 'requested', issued)); break;
          case 'revoked': expect(await store.recordRevocation(s.id, 'confirmed', 'broker', 3))
            .toBe(take('revocation_result', 'confirmed', 'revocation_request' in seen)); break;
          case 'report': {
            const own = mine && s.by === recipient;
            expect(await store.issuedTo(s.id, s.by)).toEqual(own ? { expiresAt: issued ? expiresAt : null } : null);
            const ok = own && seen['handover'] === 'delivered' && !('revocation_request' in seen);
            if (ok) { Object.assign(seen, { revocation_request: 'requested', revocation_result: s.outcome }); reported = true; }
            expect(await store.reportRevocation(s.id, s.by, s.outcome, 3)).toBe(ok);
            break;
          }
          case 'link': db.exec("DELETE FROM links; INSERT INTO links VALUES ('link', 'human')"); linked = true; break;
          case 'unlink': db.exec('DELETE FROM links'); linked = false; break;
          // Deleting the replay record neither fails nor lets the claim go.
          case 'prune': await replays.prune(6); kept = false; break;
        }
      }
      expect(db.prepare('SELECT id FROM verified_issuances').all()).toEqual(claimed === null ? [] : [{ id: claimed }]);
      expect(Object.fromEntries(db.prepare('SELECT step, outcome FROM verified_issuance_events').all().map(e => [e['step'], e['outcome']]))).toEqual(seen);
      // What the recipient says is never recorded as confirmed by the Broker, or the reverse.
      expect(db.prepare("SELECT step FROM verified_issuance_events WHERE actor = 'recipient' ORDER BY step").all().map(e => e['step']))
        .toEqual(reported ? ['revocation_request', 'revocation_result'] : []);
    } finally { db.close(); }
  }), { numRuns: 200, examples });
}, 30_000);

it('refuses an RPrv that is not configured, mixed RPrvs and an integration of someone else', async () => {
  const db = migratedSqlite();
  try {
    db.exec(links);
    db.exec("INSERT INTO links VALUES ('link', 'someone else')");
    const database = sqliteAdapter(db);
    await new PresentationReplayStore(database).consume({ audience: 'verifier', presenterKeyThumbprint: 'key', nonce: 'm', expiresAt: 5 });
    const store = new VerifiedIssuanceStore(database, integrations);
    for (const use of [exercise('unknown'), exercise('open', 'rprv'), exercise('open', 'unknown'), exercise('rprv'), exercise()]) {
      expect(await store.claim(claimOf('a', 'm', use), 1)).toBe(false);
    }
    expect(await store.claim(claimOf('a', 'm', exercise('open', 'open')), 1)).toBe(true);
    expect(await store.recordProviderResult('a', 'issued', 20, 2)).toBe(true);
    // The claim's own RPrv decides at delivery too, so removing its setting stops it.
    for (const configured of [[], [...integrations].slice(0, 1)]) {
      db.exec("UPDATE links SET owner = 'human'");
      expect(await new VerifiedIssuanceStore(database, new Map(configured)).deliver('a', 'key', 3)).toBe(false);
    }
    expect(await store.deliver('a', 'key', 3)).toBe(true);
    for (const table of ['verified_issuances', 'verified_issuance_events']) {
      expect(() => db.exec(`DELETE FROM ${table}`)).toThrow('immutable');
      expect(() => db.exec(`UPDATE ${table} SET ${table === 'verified_issuances' ? "nonce = 'x'" : 'occurred_at = 9'}`)).toThrow('immutable');
      const before = db.prepare(`SELECT * FROM ${table}`).all();
      db.exec(`REPLACE INTO ${table} SELECT * FROM ${table}`);
      expect(db.prepare(`SELECT * FROM ${table}`).all()).toEqual(before);
    }
  } finally { db.close(); }
});

it('lets one of many concurrent claims issue, and delivers it once, in D1', async () => {
  const mf = new Miniflare({
    workers: [{ config: { name: 'verified-issuance', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'migrations.js', modules: { 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-verified-issuance' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  try {
    await applyMigrationsInWorkerd(mf);
    const database = await mf.getD1Database('DB') as unknown as StoreDatabase;
    await database.prepare(links).all();
    await database.prepare("INSERT INTO links VALUES ('link', 'human')").all();
    await new PresentationReplayStore(database).consume({ audience: 'verifier', presenterKeyThumbprint: 'key', nonce: 'm', expiresAt: 5 });
    const store = new VerifiedIssuanceStore(database, integrations);
    const ids = ['a', 'b', 'c', 'd', 'e'];
    const claims = await Promise.all(ids.map(id => store.claim(claimOf(id, 'm'), 1)));
    expect(claims.filter(Boolean)).toHaveLength(1);
    const id = ids[claims.indexOf(true)]!;
    expect(await store.recordProviderResult(id, 'issued', 20, 2)).toBe(true);
    const handovers = await Promise.all([store.deliver(id, 'key', 3), store.withhold(id, 'basis-changed', 3), store.deliver(id, 'key', 3)]);
    expect(handovers.filter(Boolean)).toHaveLength(1);
    // Either the Broker or one report starts the revocation, and a report is never half recorded.
    const delivered = !handovers[1];
    const revocations = await Promise.all([store.reportRevocation(id, recipient, 'failed', 4),
      store.recordRevocation(id, 'requested', 'broker', 4), store.reportRevocation(id, recipient, 'confirmed', 4)]);
    expect(revocations.filter(Boolean)).toHaveLength(1);
    if (!delivered) expect(revocations[1]).toBe(true);
    const { results } = await database.prepare("SELECT actor FROM verified_issuance_events WHERE step LIKE 'revocation%'").all<{ actor: string }>();
    expect(results.map(row => row.actor)).toEqual(revocations[1] ? ['broker'] : ['recipient', 'recipient']);
  } finally { await mf.dispose(); }
}, 30_000);
