import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { afterAll, beforeAll, expect, it } from 'vitest';
import type { RevocationResult } from '../src/domain/credential-delivery.js';
import type { ConfirmedApproval } from '../src/domain/delegated-exercise.js';
import { createAssertionSigner } from '../src/domain/delegation-assertion.js';
import { createDelegatedCredentialHandler, type ProviderAdapter, type ResolvedExercise } from '../src/http/delegated-credentials.js';
import { signPresentation, type PresentationMessage } from '../src/http/delegation-presentation.js';
import type { StoreDatabase, StoreStatement } from '../src/store/index.js';
import { integrationCondition } from '../src/store/verified-issuance.js';
import { createBroker } from '../src/app.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { createSigner } from './support/signer.js';

const url = 'https://verifier.example/v1/credentials';
const start = 100;
const proofEnds = start + 30;
const maxLifetime = 3660;
const secret = 'synthetic-credential';
const delegator = { issuer: 'urn:idp', subject: 'human' };
const delegatee = { issuer: 'urn:idp', subject: 'workload' };
const permission = (i: number, rprv = 'urn:rprv') => ({ rprv, resource: `r${i}`, operation: 'read' });
const condition = integrationCondition`EXISTS (SELECT 1 FROM links WHERE id = i.integration AND owner = i.delegator_subject)`;
const lost = (): never => { throw new Error(`lost: ${secret}`); };

// Each statement costs one request here, and several synchronous ones through getD1Database.
const worker = `import migrations from './migrations.js';
export default { async fetch(request, env) {
  if (new URL(request.url).pathname !== '/sql') return migrations.fetch(request, env);
  const { sql, values } = await request.json();
  try { return Response.json(await env.DB.prepare(sql).bind(...values).all()); }
  catch (error) { return new Response(String(error), { status: 500 }); }
} };`;
let mf: Miniflare;
/** Runs `around` in place of each statement. */
const d1 = (around = (_sql: string, run: () => Promise<unknown>) => run()): StoreDatabase => ({
  prepare(sql) {
    let values: (string | number | null)[] = [];
    const statement: StoreStatement = {
      bind(...bound) { values = bound; return statement; },
      all: <T>() => around(sql, async () => {
        const response = await mf.dispatchFetch('http://d1.invalid/sql', { method: 'POST', body: JSON.stringify({ sql, values }) });
        if (!response.ok) throw new Error(await response.text());
        return response.json();
      }) as Promise<{ results: T[] }>,
    };
    return statement;
  },
});
const database = d1();
let da: Awaited<ReturnType<typeof createSigner>>;
let presenter: typeof da;
let clock = start;
let runs = 0;
const query = async (sql: string, ...values: string[]) => (await database.prepare(sql).bind(...values).all<Record<string, unknown>>()).results;

beforeAll(async () => {
  mf = new Miniflare({
    workers: [{ config: { name: 'delegated-credentials', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'main.js', modules: { 'main.js': { type: 'esm', contents: worker }, 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-delegated-credentials' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  await applyMigrationsInWorkerd(mf);
  await query('CREATE TABLE links (id TEXT, owner TEXT)');
  [da, presenter] = await Promise.all([createSigner(), createSigner()]);
}, 30_000);
afterAll(() => mf?.dispose());

async function present(proven = [permission(0), permission(1)], requested = [permission(0)], recipient = delegatee) {
  const sign = await createAssertionSigner('urn:da', da.keys);
  const assertions = await Promise.all(proven.map((permission, i) => sign({ issuer: 'urn:da', audience: 'urn:verifier', presenterKey: presenter.keyId,
    issuedAt: start, expiresAt: start + 300, delegation: { id: `d${i}`, delegator, delegatee, permission, conditions: [] } })));
  return signPresentation(url, { recipient, permissions: requested, assertions }, presenter.keys, { createdAt: start, expiresAt: proofEnds });
}
const post = (message: PresentationMessage) => new Request(message.url, message);
const handlerFor = (providers: ReadonlyMap<string, ProviderAdapter>, db = database) => createBroker({ database: db, now: () => clock,
  verifier: { url, audience: 'urn:verifier', holds: () => undefined,
    trusted: [{ issuer: 'urn:da', publicKey: (da.publicJwk as { pub: string }).pub }], providers } }).fetch;
/** Rules under which the delegator holds all of `effective`. */
const evidence = (requested: readonly ReturnType<typeof permission>[], effective = [permission(0), permission(1)]) => ({ approvals: [] as ConfirmedApproval[],
  authority: { status: 'verified' as const, value: { delegator, requested, permissions: effective.map(permission => ({ permission, held: true, approvalRequired: false })) } } });

const clean = { response: 'issued', claimSeconds: 0, issueSeconds: 0, scope: [0, 1], expiresAt: start + 3600, unlinked: false,
  handOverFails: false, revocation: 'confirmed' as RevocationResult | 'lost', storage: null as { nth: number; when: string } | null };
/** Mostly as it should be, so that each defect is also met alone. */
const usually = <T>(good: T, bad: fc.Arbitrary<T>) => fc.oneof({ weight: 6, arbitrary: fc.constant(good) }, { weight: 1, arbitrary: bad });
/** What can go wrong between the final authorization and the recipient. */
const world: fc.Arbitrary<typeof clean> = fc.record({
  response: usually('issued', fc.constantFrom('failed', 'unknown', 'lost')),
  claimSeconds: usually(0, fc.constantFrom(29, 30)),
  issueSeconds: usually(0, fc.constantFrom(1, 30)),
  // 0 and 1 are authorized; 1 only as implied by 0.
  scope: usually([0, 1], fc.subarray([0, 1, 2])),
  expiresAt: usually(start + 3600, fc.constantFrom(start + maxLifetime, start + maxLifetime + 1, start, NaN)),
  unlinked: usually(false, fc.constant(true)),
  handOverFails: usually(false, fc.constant(true)),
  revocation: fc.constantFrom<(RevocationResult | 'lost')[]>('confirmed', 'failed', 'unknown', 'lost'),
  // The nth statement from the claim (0) on fails, either before or after it took effect.
  storage: usually<typeof clean.storage>(null, fc.record({ nth: fc.integer({ min: 0, max: 5 }), when: fc.constantFrom('before', 'after') })),
});
const examples = [{}, { response: 'failed' }, { response: 'unknown' }, { response: 'lost' }, { scope: [0, 1, 2] }, { scope: [0] },
  { expiresAt: start + maxLifetime + 1 }, { claimSeconds: 30 }, { issueSeconds: 30 }, { unlinked: true }, { handOverFails: true },
  { storage: { nth: 0, when: 'after' } }, { storage: { nth: 1, when: 'after' } }, { storage: { nth: 2, when: 'after' } },
  { unlinked: true, storage: { nth: 5, when: 'before' } }].map((defect): [typeof clean] => [{ ...clean, ...defect }]);

it('hands over only what was authorized, and answers for everything else without calling it a success', async () => {
  await fc.assert(fc.asyncProperty(world, async w => {
    clock = start;
    const link = `link-${runs++}`;
    await query("INSERT INTO links VALUES (?, 'human')", link);
    let statements = -1;
    const db = d1(async (sql, run) => {
      if (!sql.includes('INSERT INTO verified_issuance')) return run();
      const fault = ++statements === w.storage?.nth ? w.storage.when : null;
      if (fault === 'before') lost();
      const result = await run();
      if (statements === 0) clock += w.claimSeconds;
      return fault === 'after' ? lost() : result;
    });
    const calls = { issue: 0, revoke: 0 };
    const handle = await handlerFor(new Map([['urn:rprv', { condition, maxLifetime, resolve: async (_, requested) => ({
      ...evidence(requested), integration: link,
      issue: async exercise => {
        calls.issue++;
        expect(exercise.grounds.map(ground => ground.permission)).toEqual([permission(0), permission(1)]);
        clock += w.issueSeconds;
        if (w.unlinked) await query('DELETE FROM links WHERE id = ?', link);
        if (w.response === 'lost') return lost();
        if (w.response === 'failed' || w.response === 'unknown') return { status: w.response };
        return { status: 'issued', credential: { reveal: () => w.handOverFails ? lost() : secret }, expiresAt: w.expiresAt,
          observed: () => ({ status: 'verified', value: w.scope.map(i => permission(i)) }),
          revoke: async () => { calls.revoke++; return w.revocation === 'lost' ? lost() : w.revocation; } };
      },
    }) }]]), db);
    const message = await present();
    const response = await handle(post(message));
    const text = await response.text();
    const body = JSON.parse(text) as Record<string, unknown>;

    const claimed = w.storage?.nth !== 0;
    const asked = claimed && start + w.claimSeconds < proofEnds;
    expect(calls.issue).toBe(asked ? 1 : 0);
    const issued = asked && w.response === 'issued';
    const good = issued && clock < proofEnds && w.scope.join() === '0,1' && w.expiresAt > clock && w.expiresAt <= start + maxLifetime
      && !w.unlinked && !w.handOverFails && !(w.storage && w.storage.nth <= 2);
    expect(response.ok).toBe(good);
    expect(text.includes(secret)).toBe(good);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(calls.revoke).toBe(issued && !good ? 1 : 0);

    // The records agree with every definite answer, and never overstate an uncertain one.
    const rows = await query('SELECT * FROM verified_issuances WHERE integration = ?', link);
    const events = await query('SELECT e.* FROM verified_issuance_events e JOIN verified_issuances i ON i.id = e.issuance_id WHERE i.integration = ?', link);
    const steps = Object.fromEntries(events.map(e => [e.step, e.outcome]));
    const revocation = w.revocation === 'lost' ? 'unknown' : w.revocation;
    if (!claimed) {
      expect([response.status, body, steps]).toEqual([503, { status: 503, title: 'Service Unavailable' }, {}]);
    } else {
      const issuanceId = rows[0]!.id;
      expect(rows).toMatchObject([{ presenter_key_thumbprint: presenter.keyId, delegatee_subject: 'workload', not_after: start + maxLifetime }]);
      switch (response.status) {
        case 201:
          expect(body).toEqual({ issuanceId, credential: secret, expiresAt: w.expiresAt });
          expect(steps).toEqual({ result: 'issued', handover: 'delivered' });
          break;
        case 409: {
          const reason = w.scope.join() !== '0,1' ? 'scope-mismatch'
            : w.expiresAt > clock && w.expiresAt <= start + maxLifetime ? 'basis-changed' : 'expiry-out-of-range';
          expect(body).toEqual({ issuanceId, status: 'withheld', reason, revocation });
          expect(steps).toEqual({ result: 'issued', handover: reason, revocation_request: 'requested', revocation_result: revocation });
          break;
        }
        case 502:
          expect(body).toEqual({ issuanceId, status: !asked || w.response === 'failed' ? 'failed' : 'unknown' });
          expect(steps).toEqual({ result: body.status });
          break;
        default:
          expect([response.status, body]).toEqual([503, { issuanceId, status: 'unconfirmed', revocation: issued ? revocation : null }]);
          expect(w.storage !== null || w.handOverFails || Number.isNaN(w.expiresAt)).toBe(true);
      }
    }
    // Without a result, the claim itself says that it may have issued.
    if (asked && (w.response === 'lost' || w.response === 'unknown')) expect(['unknown', undefined]).toContain(steps.result);
    if (steps.revocation_result === 'confirmed') expect([calls.revoke, w.revocation]).toEqual([1, 'confirmed']);
    expect(JSON.stringify([rows, events])).not.toContain(secret);

    // The same request never issues again, whatever became of it.
    const before = { ...calls };
    clock = start;
    expect((await handle(post(message))).status).toBe(409);
    expect(calls).toEqual(before);
  }), { numRuns: 50, examples });
}, 60_000);

it('refuses before the Provider issues anything when what is registered, signed or held does not allow it', async () => {
  clock = start;
  await query("INSERT INTO links VALUES ('mine', 'human'), ('theirs', 'someone else')");
  let issues = 0;
  const adapter = (change: (requested: Parameters<ProviderAdapter['resolve']>[1]) => Partial<ResolvedExercise> = () => ({})): ProviderAdapter => ({
    condition, maxLifetime, resolve: async (_, requested) => ({ ...evidence(requested), integration: 'mine',
      issue: async () => { issues++; return { status: 'failed' }; }, ...change(requested) }) });
  const only = (provider: ProviderAdapter) => new Map([['urn:rprv', provider]]);
  const good = await present();
  const elsewhere = [permission(0), permission(1, 'urn:other')];
  const approvalRequired: ResolvedExercise['authority'] = { status: 'verified', value: { delegator, requested: [permission(0)],
    permissions: [{ permission: permission(0), held: true, approvalRequired: true }, { permission: permission(1), held: true, approvalRequired: false }] } };
  const notHeld: ResolvedExercise['authority'] = { status: 'verified', value: { delegator, requested: [permission(0)],
    permissions: [{ permission: permission(0), held: true, approvalRequired: false }, { permission: permission(1), held: false, approvalRequired: false }] } };

  const refusals: [string, number, ReadonlyMap<string, ProviderAdapter>, PresentationMessage][] = [
    ['no RPrv registered', 503, new Map(), await present()],
    ['another RPrv registered', 503, new Map([['urn:other', adapter()]]), await present()],
    ['several RPrvs requested', 503, new Map([['urn:rprv', adapter()], ['urn:other', adapter()]]), await present(elsewhere, elsewhere)],
    ['another RPrv implied', 403, only(adapter(requested => evidence(requested, elsewhere))), await present(elsewhere)],
    ['rules unavailable', 503, only(adapter(() => ({ authority: { status: 'unavailable', reason: 'timeout' } }))), await present()],
    ['resolving fails', 503, only(adapter(lost)), await present()],
    ['not held', 403, only(adapter(() => ({ authority: notHeld }))), await present()],
    ['approval missing', 403, only(adapter(() => ({ authority: approvalRequired }))), await present()],
    ['implied permission not delegated', 403, only(adapter()), await present([permission(0)])],
    ['integration of someone else', 403, only(adapter(() => ({ integration: 'theirs' }))), await present()],
    ['unknown integration', 403, only(adapter(() => ({ integration: 'none' }))), await present()],
    ['no lifetime', 503, only({ ...adapter(), maxLifetime: NaN }), await present()],
    ['another recipient', 403, only(adapter()), await present(undefined, undefined, delegator)],
    ['another body', 401, only(adapter()), { ...good, body: (await present(undefined, [permission(1)])).body }],
    ['too large', 413, only(adapter()), { ...good, body: new Uint8Array(64 * 1024 + 1) }],
  ];
  const claims = async () => (await query('SELECT count(*) AS n FROM verified_issuances'))[0]!.n;
  const before = await claims();
  for (const [name, status, providers, message] of refusals) {
    const response = await (await handlerFor(providers))(post(message));
    expect([name, response.status, response.headers.get('Content-Type')]).toEqual([name, status, 'application/problem+json']);
    expect([name, issues, await claims()]).toEqual([name, 0, before]);
  }
  // The same adapter and links do reach the Provider when nothing is wrong, even after the
  // altered copies, and only once for copies that arrive together.
  const handle = await handlerFor(only(adapter()));
  expect((await Promise.all([1, 2, 3].map(async () => (await handle(post(good))).status))).sort()).toEqual([409, 409, 502]);
  expect(issues).toBe(1);

  for (const unsafe of ['http://verifier.example/v1/credentials', 'https://VERIFIER.example/v1/credentials']) {
    await expect(createDelegatedCredentialHandler({ url: unsafe, audience: 'urn:verifier', database, now: () => clock, holds: () => undefined,
      trusted: [], providers: new Map() })).rejects.toThrow('Invalid verifier URL');
  }
}, 30_000);
