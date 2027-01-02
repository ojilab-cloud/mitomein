import * as fc from 'fast-check';
import { expect, it } from 'vitest';
import { deliverCredential, issueCredential, type ClaimedIssuance, type RevocationResult } from '../src/domain/credential-delivery.js';
import { carriesExactly } from '../src/domain/delegated-exercise.js';
import { createAssertionSigner } from '../src/domain/delegation-assertion.js';
import { signPresentation } from '../src/http/delegation-presentation.js';
import { createDelegationVerifier } from '../src/http/delegation-verifier.js';
import { integrationCondition, VerifiedIssuanceStore } from '../src/store/verified-issuance.js';
import { createSigner } from './support/signer.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const url = 'https://verifier.example/v1/credentials';
const start = 100;
const proofEnds = start + 30;
const notAfter = start + 3660;
const secret = 'synthetic-credential';
const delegator = { issuer: 'urn:idp', subject: 'human' };
const delegatee = { issuer: 'urn:idp', subject: 'workload' };
const permission = (i: number) => ({ rprv: 'urn:rprv', resource: `r${i}`, operation: 'read' });
const lost = (): never => { throw new Error(`lost: ${secret}`); };

const clean = { response: 'issued', claimSeconds: 0, issueSeconds: 0, scope: [0, 1], expiresAt: start + 3600, otherRecipient: false, unlinked: false,
  handOverFails: false, revocation: 'confirmed' as RevocationResult | 'lost', storage: null as { nth: number; when: string } | null };
/** Mostly as it should be, so that each defect is also met alone. */
const usually = <T>(good: T, bad: fc.Arbitrary<T>) => fc.oneof({ weight: 6, arbitrary: fc.constant(good) }, { weight: 1, arbitrary: bad });
/** What can go wrong between the final authorization and the recipient. */
const world: fc.Arbitrary<typeof clean> = fc.record({
  response: usually('issued', fc.constantFrom('failed', 'lost')),
  claimSeconds: usually(0, fc.constantFrom(29, 30)),
  issueSeconds: usually(0, fc.constantFrom(1, 30)),
  // 0 and 1 are authorized; 1 only as implied by 0.
  scope: usually([0, 1], fc.subarray([0, 1, 2])),
  expiresAt: usually(start + 3600, fc.constantFrom(notAfter, notAfter + 1, start, NaN)),
  otherRecipient: usually(false, fc.constant(true)),
  unlinked: usually(false, fc.constant(true)),
  handOverFails: usually(false, fc.constant(true)),
  revocation: fc.constantFrom<(RevocationResult | 'lost')[]>('confirmed', 'failed', 'unknown', 'lost'),
  // The nth statement after the claim fails, either before or after it took effect.
  storage: usually<typeof clean.storage>(null, fc.record({ nth: fc.integer({ min: 1, max: 5 }), when: fc.constantFrom('before', 'after') })),
});
const examples = [{}, { response: 'failed' }, { response: 'lost' }, { scope: [0, 1, 2] }, { scope: [0] }, { expiresAt: notAfter + 1 },
  { otherRecipient: true }, { claimSeconds: 30 }, { issueSeconds: 30 }, { unlinked: true }, { handOverFails: true },
  { storage: { nth: 1, when: 'after' } }, { storage: { nth: 2, when: 'after' } }, { unlinked: true, storage: { nth: 5, when: 'before' } }]
  .map((defect): [typeof clean] => [{ ...clean, ...defect }]);

it('hands over only what was authorized, to whom it was, and accounts for everything else', async () => {
  const [da, presenter] = await Promise.all([createSigner(), createSigner()]);
  const sign = await createAssertionSigner('urn:da', da.keys);
  const assertions = await Promise.all([0, 1].map(i => sign({ issuer: 'urn:da', audience: 'urn:verifier', presenterKey: presenter.keyId,
    issuedAt: start, expiresAt: start + 300, delegation: { id: `d${i}`, delegator, delegatee, permission: permission(i), conditions: [] } })));
  const message = await signPresentation(url, { recipient: delegatee, permissions: [permission(0)], assertions }, presenter.keys,
    { createdAt: start, expiresAt: proofEnds });

  await fc.assert(fc.asyncProperty(world, async w => {
    const db = migratedSqlite();
    try {
      db.exec("CREATE TABLE links (id TEXT, owner TEXT); INSERT INTO links VALUES ('link', 'human')");
      const integrations = new Map([['urn:rprv', integrationCondition`EXISTS (SELECT 1 FROM links WHERE id = i.integration AND owner = i.delegator_subject)`]]);

      let clock = start;
      let statements = 0;
      const fault = (when: string) => () => { if (w.storage?.nth === statements && w.storage.when === when) lost(); };
      const records = new VerifiedIssuanceStore(sqliteAdapter(db, { beforeAll: () => { statements++; fault('before')(); }, afterAll: fault('after') }), integrations);
      const calls = { issue: 0, revoke: 0 };
      const received: string[] = [];
      const verify = await createDelegationVerifier({ url, audience: 'urn:verifier', database: sqliteAdapter(db), now: () => clock, holds: () => undefined,
        trusted: [{ issuer: 'urn:da', publicKey: (da.publicJwk as { pub: string }).pub }] });
      const send = () => verify(message, async (_, requested) => ({ approvals: [], authority: { status: 'verified', value: { delegator, requested,
        permissions: [0, 1].map(i => ({ permission: permission(i), held: true, approvalRequired: false })) } } }),
      async (exercise, { presenterKeyThumbprint, nonce }, stillAuthorized) => {
        expect(await new VerifiedIssuanceStore(sqliteAdapter(db), integrations).claim({ id: 'issuance', integration: 'link', notAfter, exercise,
          presentation: { audience: 'urn:verifier', presenterKeyThumbprint, nonce } }, clock)).toBe(true);
        clock += w.claimSeconds;
        const claimed: ClaimedIssuance = { id: 'issuance', recipient: w.otherRecipient ? 'other' : presenterKeyThumbprint, records, now: () => clock, stillAuthorized };
        const result = await issueCredential(claimed, async () => {
          calls.issue++;
          clock += w.issueSeconds;
          if (w.unlinked) db.exec('DELETE FROM links');
          if (w.response === 'lost') return lost();
          if (w.response === 'failed') return { status: 'failed' };
          return { status: 'issued', credential: secret, expiresAt: w.expiresAt,
            scopeMatches: () => carriesExactly(exercise, { status: 'verified', value: w.scope.map(permission) }),
            revoke: async () => { calls.revoke++; return w.revocation === 'lost' ? lost() : w.revocation; } };
        });
        return result.status !== 'issued' ? result : deliverCredential(claimed, result, notAfter, credential => {
          if (w.handOverFails) lost();
          received.push(credential);
          return 'handed over';
        });
      });
      const sent = await send();
      if (!sent.ok) throw new Error(`Refused with ${sent.status}`);
      const outcome = sent.value;

      const asked = calls.issue === 1;
      expect(calls.issue).toBe(start + w.claimSeconds < proofEnds ? 1 : 0);
      const issued = asked && w.response === 'issued';
      const good = issued && clock < proofEnds && w.scope.join() === '0,1' && w.expiresAt > clock && w.expiresAt <= notAfter
        && !w.otherRecipient && !w.unlinked && !w.handOverFails && !(w.storage && w.storage.nth <= 2);
      expect(outcome.status === 'delivered').toBe(good);
      expect(received).toEqual(good ? [secret] : []);
      expect(calls.revoke).toBe(issued && !good ? 1 : 0);

      // The records agree with every definite outcome, and never overstate an uncertain one.
      const steps = Object.fromEntries(db.prepare('SELECT step, outcome FROM verified_issuance_events').all().map(e => [e.step, e.outcome]));
      const revocation = w.revocation === 'lost' ? 'unknown' : w.revocation;
      if (outcome.status === 'withheld') expect(steps).toEqual({ result: 'issued', handover: outcome.reason, revocation_request: 'requested', revocation_result: revocation });
      else if (outcome.status === 'delivered') expect(steps).toEqual({ result: 'issued', handover: 'delivered' });
      else if (outcome.status !== 'unconfirmed') expect(steps).toEqual({ result: outcome.status });
      // Without a result, the claim itself says that it may have issued.
      if (asked && w.response === 'lost') expect(['unknown', undefined]).toContain(steps.result);
      if (steps.revocation_result === 'confirmed') expect([calls.revoke, w.revocation]).toEqual([1, 'confirmed']);
      if (!w.storage && !w.handOverFails && !(issued && Number.isNaN(w.expiresAt))) expect(outcome.status).not.toBe('unconfirmed');

      // The same request never issues again, whatever became of it.
      const before = { ...calls };
      clock = start;
      expect(await send()).toEqual({ ok: false, status: 409 });
      expect({ calls, received: received.length }).toEqual({ calls: before, received: good ? 1 : 0 });
      const kept = ['verified_issuances', 'verified_issuance_events'].map(table => db.prepare(`SELECT * FROM ${table}`).all());
      expect(JSON.stringify([outcome, kept])).not.toContain(secret);
    } finally { db.close(); }
  }), { numRuns: 100, examples });
}, 30_000);
