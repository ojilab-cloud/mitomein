import { expect, it } from 'vitest';
import { createCredentialHandlers } from '../src/http/credentials.js';
import { HistoricalActivity } from './support/historical-activity.js';
import { PresentationReplayStore } from '../src/store/presentation-replay.js';
import { integrationCondition, VerifiedIssuanceStore } from '../src/store/verified-issuance.js';
import { seedDelegation } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 100, cliIssuer = 'https://broker.test/cli';
const caller = { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1000, nonce: 'nonce' };
const other = { ...caller, workloadSessionId: 'other', keyThumbprint: 'other-key' };
const post = (body: unknown) => new Request('https://broker.test/', { method: 'POST', body: JSON.stringify(body) });

it('accepts reports only from the recipient, and refuses an ID shared with an outstanding Grant issuance', async () => {
  const db = migratedSqlite();
  try {
    const database = sqliteAdapter(db);
    const handlers = createCredentialHandlers({ database, now: () => now, cliIssuer });
    const report = (id: string, who = caller, body: unknown = { result: 'confirmed' }) => handlers.report(post(body), id, who);
    const verified = new VerifiedIssuanceStore(database, new Map([['github', integrationCondition`1`]]));
    const permission = { resource: 'github:repository:3', operation: 'github:contents:read' };
    const verifiedIssuance = async (id: string) => {
      const presentation = { audience: 'verifier', presenterKeyThumbprint: 'thumb', nonce: id };
      await new PresentationReplayStore(database).consume({ ...presentation, expiresAt: now + 5 });
      expect(await verified.claim({ id, presentation, integration: 'binding', notAfter: now + 3600, exercise: {
        delegator: { issuer: 'humans', subject: 'human' }, delegatee: { issuer: cliIssuer, subject: 'ws' },
        grounds: [{ permission: { rprv: 'github', ...permission }, issuer: 'da', delegationId: id, approvalRequired: false }],
      } }, now)).toBe(true);
      expect(await verified.recordProviderResult(id, 'issued', now + 3600, now)).toBe(true);
      expect(await verified.deliver(id, 'thumb', now)).toBe(true);
    };
    const reports = () => db.prepare("SELECT count(*) AS n FROM verified_issuance_events WHERE step LIKE 'revocation%'").get()!['n'];
    await verifiedIssuance('verified');
    for (const who of [other, { ...caller, keyThumbprint: 'thumb2' }, { ...other, keyThumbprint: 'thumb' }]) {
      expect((await report('verified', who)).status).toBe(404);
    }
    const unconfigured = createCredentialHandlers({ database, now: () => now });
    expect((await unconfigured.report(post({ result: 'confirmed' }), 'verified', caller)).status).toBe(404);
    expect((await report('verified', caller, { result: 'confirmed', extra: true })).status).toBe(400);
    expect(reports()).toBe(0);
    const accepted = await report('verified');
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual({ issuanceId: 'verified', expiresAt: now + 3600,
      revocation: { state: 'confirmed', actor: 'recipient', updatedAt: now } });
    expect((await report('verified')).status).toBe(409);
    expect(reports()).toBe(2);

    db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
      INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000);
      INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 1000, NULL);`);
    seedDelegation(db, { permissions: [permission], maxGrantDuration: 1000 });
    const store = new HistoricalActivity(database);
    for (const id of ['outstanding', 'ambiguous']) {
      db.prepare(`INSERT INTO archived_requests VALUES (?, 'ws', 'hash', '{}', 0, 90, 500, 1, 'pending', NULL, NULL)`).run(id);
      db.prepare(`INSERT INTO decisions VALUES (?, ?, ?, 'evaluation', 'evaluated', 'permit', 1)`)
        .run(id, id, JSON.stringify([{ policyId: 'policy', capabilities: [permission] }]));
      expect(await store.grantPermit(id, 'hash', 10)).toBe(true);
      expect(await store.claim(id, id, id, 'ws', 11)).toBe(true);
      expect((await report(id)).status).toBe(409);
      expect(await store.recordProviderResult(id, 'issued', 500, 12)).toBe(true);
      expect(await store.deliver(id, 'ws', 13)).toBe(true);
    }
    expect((await report('outstanding', other)).status).toBe(404);
    expect((await report('outstanding')).status).toBe(200);
    await verifiedIssuance('ambiguous');
    expect((await report('ambiguous')).status).toBe(409);
    expect(reports()).toBe(2);
    expect((await store.issuanceStatus('ambiguous', 'ws'))?.issuances[0]?.revocation.state).toBe('not_requested');
  } finally { db.close(); }
});
