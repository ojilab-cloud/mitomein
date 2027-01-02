import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, expect, it } from 'vitest';
import { bindRequestContent, type RequestSubmission } from '../src/domain/request-content.js';
import { createRequestHandlers, type VerifiedCaller } from '../src/http/requests.js';
import { seedDelegation } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

const caller = (suffix: string): VerifiedCaller => ({ workloadSessionId: `ws-${suffix}`, humanSessionId: `cli-${suffix}`,
  humanId: 'human', keyThumbprint: `thumb-${suffix}`, sessionExpiresAt: 1000, nonce: 'nonce' });
const allowed = caller('allowed'), other = caller('other');
const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' as const } };

function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec("INSERT INTO humans VALUES ('human', 'issuer', 'subject')");
  for (const c of [allowed, other]) {
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES (?, 'human', 'cli', 1000)").run(c.humanSessionId);
    db.prepare("INSERT INTO workload_sessions VALUES (?, ?, ?, ?, 'ml-dsa-65', 1000, NULL)")
      .run(c.workloadSessionId, c.humanSessionId, `key-${c.keyThumbprint}`, c.keyThumbprint);
  }
  // Only one registration is delegated to, so adopting a declared identity would change the decision.
  seedDelegation(db, { permissions: [{ resource: 'github:repository:3', operation: 'github:metadata:read' }],
    condition: { kind: 'cli-session', sessionId: allowed.workloadSessionId } });
  const handlers = createRequestHandlers({ database: sqliteAdapter(db), now: () => 10,
    limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 },
    resolveGithubScope: async value => ({ status: 'verified', value }) });
  const create = (subject: VerifiedCaller, declared: object) => handlers.create(new Request('https://broker.test/v1/requests', {
    method: 'POST', body: JSON.stringify({ intent: 'intent', environment: 'environment', github, grantDurationSeconds: 40, ...declared }),
  }), subject);
  return { db, create };
}

/** Arbitrary text, biased towards values that are real authenticated identities. */
const identities = [allowed, other].flatMap(c => [c.workloadSessionId, c.humanSessionId, c.keyThumbprint, c.humanId, JSON.stringify(c)]);
// Astral characters take two UTF-16 units; 100 keeps generated keys within the 256-unit limit.
const declaration = fc.oneof(fc.constantFrom(...identities), fc.string({ unit: 'binary', minLength: 1, maxLength: 100 }));

it('derives the applicant and decision from authentication for any declared intent, environment and key', async () => {
  const { db, create } = fixture();
  let run = 0;
  await fc.assert(fc.asyncProperty(declaration, declaration, declaration, async (intent, environment, key) => {
    // The prefix keeps runs independent; NUL is rejected in keys by the existing contract.
    const declared = { intent, environment, idempotencyKey: `${run++}:${key.replaceAll('\0', '')}` };
    for (const [subject, decision] of [[allowed, 'permit'], [other, 'deny']] as const) {
      const result = await (await create(subject, declared)).json() as { requestId: string };
      expect(result).toMatchObject({ decision });
      const row = db.prepare('SELECT session_id, content FROM permission_requests WHERE id = ?').get(result.requestId)!;
      expect(row['session_id']).toBe(subject.workloadSessionId);
      expect(JSON.parse(row['content'] as string)).toMatchObject({ workload: subject.workloadSessionId,
        recipient: subject.workloadSessionId, delegator: subject.humanId, intent, environment });
    }
  }));
});

it('binds a subject without a CLI session, whose registration differs from its principal', async () => {
  await fc.assert(fc.property(declaration, declaration, (intent, environment) => {
    const submission: RequestSubmission = { idempotencyKey: 'key', intent, environment, github, grantDurationSeconds: 40 };
    const subject = { principal: 'principal', delegator: 'owner', binding: { method: 'synthetic', id: 'registration', keyThumbprint: 'key', validUntil: 100 } };
    expect(bindRequestContent(subject, submission, { requestId: 'id', github, capabilities: [], approvalExpiresAt: 20, grantExpiresAt: 50, maxIssuances: 1 }))
      .toMatchObject({ workload: 'principal', recipient: 'principal', delegator: 'owner', intent, environment, submission });
  }));
});

it('rejects a submission that declares an authenticated field', async () => {
  const { db, create } = fixture();
  for (const field of ['principal', 'binding', 'delegator', 'workload', 'recipient', 'session', ...Object.keys(allowed)]) {
    expect((await create(other, { idempotencyKey: 'key', [field]: allowed.workloadSessionId })).status, field).toBe(400);
  }
  expect(db.prepare('SELECT count(*) AS n FROM permission_requests').get()!['n']).toBe(0);
});

it('does not authorize a session ID alone when its binding is inconsistent or revoked', async () => {
  const { db, create } = fixture();
  for (const [index, mismatch] of [{ ...other, workloadSessionId: allowed.workloadSessionId }, { ...allowed, humanId: 'someone' }].entries()) {
    expect(await (await create(mismatch, { idempotencyKey: `mismatch-${index}` })).json()).toMatchObject({ decision: 'failed', grantId: null });
  }
  db.prepare('UPDATE workload_sessions SET revoked_at = 10 WHERE id = ?').run(allowed.workloadSessionId);
  expect((await create(allowed, { idempotencyKey: 'revoked' })).status).toBe(503);
  expect(db.prepare('SELECT count(*) AS n FROM grants').get()!['n']).toBe(0);
});
