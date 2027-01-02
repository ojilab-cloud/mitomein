import * as fc from 'fast-check';
import { expect, it } from 'vitest';
import { deliverCredential, issueCredential, type ClaimedIssuance, type RevocationResult } from '../src/domain/credential-delivery.js';
import { carriesExactly } from '../src/domain/delegated-exercise.js';
import { createAssertionSigner } from '../src/domain/delegation-assertion.js';
import { signPresentation } from '../src/http/delegation-presentation.js';
import { createDelegationVerifier } from '../src/http/delegation-verifier.js';
import { BrokerStore } from '../src/store/index.js';
import { seedDelegation } from './support/delegation.js';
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

const clean = { response: 'issued', claimSeconds: 0, issueSeconds: 0, scope: [0, 1], expiresAt: start + 3600, recipient: 'ws', basisRevoked: false,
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
  recipient: usually('ws', fc.constant('ws2')),
  basisRevoked: usually(false, fc.constant(true)),
  handOverFails: usually(false, fc.constant(true)),
  revocation: fc.constantFrom<(RevocationResult | 'lost')[]>('confirmed', 'failed', 'unknown', 'lost'),
  // The nth statement after the claim fails, either before or after it took effect.
  storage: usually<typeof clean.storage>(null, fc.record({ nth: fc.integer({ min: 1, max: 5 }), when: fc.constantFrom('before', 'after') })),
});
const examples = [{}, { response: 'failed' }, { response: 'lost' }, { scope: [0, 1, 2] }, { scope: [0] }, { expiresAt: notAfter + 1 },
  { recipient: 'ws2' }, { claimSeconds: 30 }, { issueSeconds: 30 }, { basisRevoked: true }, { handOverFails: true },
  { storage: { nth: 1, when: 'after' } }, { storage: { nth: 2, when: 'after' } }, { basisRevoked: true, storage: { nth: 5, when: 'before' } }]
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
      db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
        INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000), ('console', 'human', 'console', 1000);
        INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL), ('ws2', 'cli', 'key2', 'thumb2', 'ml-dsa-65', 1000, NULL);`);
      const capabilities = [{ resource: 'github:repository:3', operation: 'github:metadata:read' }];
      seedDelegation(db, { permissions: capabilities });
      const store = new BrokerStore(sqliteAdapter(db));
      await store.recordRequest({ id: 'grant', sessionId: 'ws', contentHash: 'hash', content: '{}', createdAt: start,
        approvalExpiresAt: 200, grantExpiresAt: 200, maxIssuances: 3 });
      await store.recordDecision({ id: 'decision', requestId: 'grant', reason: 'test', evaluatedAt: start, status: 'evaluated', outcome: 'permit',
        policies: [{ policyId: 'policy', capabilities }] });
      expect(await store.grantPermit('grant', 'hash', start)).toBe(true);

      let clock = start;
      let statements = 0;
      const fault = (when: string) => () => { if (w.storage?.nth === statements && w.storage.when === when) lost(); };
      const records = new BrokerStore(sqliteAdapter(db, { beforeAll: () => { statements++; fault('before')(); }, afterAll: fault('after') }));
      const calls = { issue: 0, revoke: 0 };
      const received: string[] = [];
      const verify = await createDelegationVerifier({ url, audience: 'urn:verifier', database: sqliteAdapter(db), now: () => clock, holds: () => undefined,
        trusted: [{ issuer: 'urn:da', publicKey: (da.publicJwk as { pub: string }).pub }] });
      const send = () => verify(message, async (_, requested) => ({ approvals: [], authority: { status: 'verified', value: { delegator, requested,
        permissions: [0, 1].map(i => ({ permission: permission(i), held: true, approvalRequired: false })) } } }),
      async (exercise, _, stillAuthorized) => {
        expect(await store.claim('issuance', 'grant', 'acquisition', 'ws', clock)).toBe(true);
        clock += w.claimSeconds;
        const claimed: ClaimedIssuance = { id: 'issuance', recipient: w.recipient, records, now: () => clock, stillAuthorized };
        const result = await issueCredential(claimed, async () => {
          calls.issue++;
          clock += w.issueSeconds;
          if (w.basisRevoked) await store.revoke('policy', 'policy', clock, { humanId: 'human', authorityReference: 'admin', humanSessionId: 'console' });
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
        && w.recipient === 'ws' && !w.basisRevoked && !w.handOverFails && !(w.storage && w.storage.nth <= 2);
      expect(outcome.status === 'delivered').toBe(good);
      expect(received).toEqual(good ? [secret] : []);
      expect(calls.revoke).toBe(issued && !good ? 1 : 0);

      // The records agree with every definite outcome, and never overstate an uncertain one.
      const row = (await store.issuanceStatus('grant', 'ws'))!.issuances[0]!;
      const revocation = w.revocation === 'lost' ? 'unknown' : w.revocation;
      if (outcome.status === 'withheld') expect(row).toMatchObject({ state: 'issued', withheldReason: outcome.reason, revocation: { state: revocation } });
      else if (outcome.status !== 'unconfirmed') expect(row.state).toBe(outcome.status);
      if (asked && w.response === 'lost') expect(['unknown', 'claimed']).toContain(row.state);
      if (row.revocation.state === 'confirmed') expect([calls.revoke, w.revocation]).toEqual([1, 'confirmed']);
      if (!w.storage && !w.handOverFails && !(issued && Number.isNaN(w.expiresAt))) expect(outcome.status).not.toBe('unconfirmed');

      // The same request never issues again, whatever became of it.
      const before = { ...calls };
      clock = start;
      expect(await send()).toEqual({ ok: false, status: 409 });
      expect({ calls, received: received.length }).toEqual({ calls: before, received: good ? 1 : 0 });
      const kept = ['issuances', 'audit_events'].map(table => db.prepare(`SELECT * FROM ${table}`).all());
      expect(JSON.stringify([outcome, kept])).not.toContain(secret);
    } finally { db.close(); }
  }), { numRuns: 100, examples });
}, 30_000);
