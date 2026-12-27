import { readFileSync } from 'node:fs';
import { Response as RuntimeResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { canonicalJson, hash, type RequestContent } from '../src/domain/request-content.js';
import { BrokerStore } from '../src/store/index.js';
import { hashCredential } from '../src/store/login.js';
import { delegationStatements } from './support/delegation.js';
import { applyD1Migrations } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

it('reads consistent token lifetime projections with real local D1 and cookie guards without provider calls or writes', async () => {
  const pending = JSON.parse(readFileSync(new URL('../../../fixtures/console-api/pending.json', import.meta.url), 'utf8'));
  const token = 'd'.repeat(43), origin = 'https://broker.test';
  let now = 30;
  const outbound: string[] = [];
  const runtime = await startWorkerd(new URL('./e2e/worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'console-overview-test' },
      CLOCK: { type: 'fetcher', handler: () => RuntimeResponse.json(now) } },
    outboundService: { type: 'fetcher', handler(request) {
      outbound.push(request.url);
      throw new Error('Provider calls are forbidden for read-only Console projections');
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.prepare("INSERT INTO humans (id, issuer, subject) VALUES ('human', 'issuer', 'subject')").run();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 10000)").run();
    await db.prepare(`INSERT INTO workload_sessions (id, human_session_id, public_key, key_thumbprint, signature_algorithm, expires_at)
      VALUES ('workload', 'cli', 'key', 'thumb', 'ml-dsa-65', 10000)`).run();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', 'human', 'console', 10000, ?)")
      .bind(await hashCredential(token)).run();
    for (const { sql, values } of delegationStatements({ permissions: pending.content.capabilities,
      rule: 'ApprovalRequest', maxGrantDuration: 300 })) await db.prepare(sql).bind(...values).run();
    const store = new BrokerStore(db);
    for (const state of ['delivered', 'issued', 'unknown', 'claimed', 'failed', 'revoked'] as const) {
      const content: RequestContent = { ...pending.content, requestId: state, intent: `intent-${state}` };
      const contentHash = await hash(canonicalJson(content));
      expect(await store.recordRequest({ id: state, sessionId: 'workload', contentHash,
        content: canonicalJson(content), createdAt: 10, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 })).toBe(true);
      expect(await store.recordDecision({ id: `decision-${state}`, requestId: state, status: 'evaluated', outcome: 'require_approval',
        reason: 'synthetic', evaluatedAt: 10, policies: [{ policyId: 'policy', capabilities: pending.content.capabilities }] })).toBe(true);
      expect(await store.approve(state, contentHash, 'console', 20)).toBe(true);
      expect(await store.claim(`token-${state}`, state, `acquisition-${state}`, 'workload', 21)).toBe(true);
      if (state !== 'claimed') expect(await store.recordProviderResult(`token-${state}`,
        state === 'delivered' || state === 'revoked' ? 'issued' : state,
        ['issued', 'delivered', 'revoked'].includes(state) ? 90 : null, 22)).toBe(true);
      if (state === 'delivered' || state === 'revoked') expect(await store.deliver(`token-${state}`, 'workload', 23)).toBe(true);
      if (state === 'revoked') {
        expect(await store.recordRevocation(`token-${state}`, 'requested', 'recipient', 24, 'workload')).toBe(true);
        expect(await store.recordRevocation(`token-${state}`, 'confirmed', 'recipient', 25, 'workload')).toBe(true);
      }
    }
    const before = await db.prepare('SELECT * FROM audit_events ORDER BY id').all();
    const dispatch = (path: string, method = 'GET', cookie = `__Host-mitomein-session=${token}`) =>
      runtime.dispatchFetch(`${origin}/v1/console/${path}`, { method, headers: { Cookie: cookie }, redirect: 'manual' });
    const overview = await dispatch('overview');
    expect(overview.status).toBe(200);
    expect(overview.headers.get('Cache-Control')).toBe('no-store');
    expect(await overview.json()).toMatchObject({ now: 30, tokens: { count: 1, uncertain: 3, nextExpiry: 90 },
      requests: [{ id: 'unknown' }, { id: 'revoked' }, { id: 'issued' }, { id: 'failed' }, { id: 'delivered' }] });
    const inventory = await dispatch('tokens');
    expect(inventory.status).toBe(200);
    const inventoryBody = await inventory.json() as { now: number; tokens: Record<string, unknown>[] };
    expect(inventoryBody.tokens).toHaveLength(4);
    expect(inventoryBody.tokens.find(row => row.id === 'token-delivered')).toEqual({
      id: 'token-delivered', requestId: 'delivered', intent: 'intent-delivered',
      repositoryIds: pending.content.github.repositoryIds, permissions: pending.content.github.permissions,
      issuedAt: 22, expiresAt: 90, status: 'active',
    });
    expect(JSON.stringify(inventoryBody)).not.toContain(token);
    expect(JSON.stringify(inventoryBody)).not.toContain('acquisition-');
    const head = await dispatch('delegation', 'HEAD');
    expect(head.status).toBe(200);
    expect(await head.text()).toBe('');
    for (const path of ['overview', 'tokens', 'delegation']) {
      const denied = await dispatch(path, path === 'delegation' ? 'HEAD' : 'GET', '');
      expect(denied.status).toBe(401);
      expect(await denied.text()).not.toContain('intent-');
    }
    await db.prepare("UPDATE human_sessions SET revoked_at = 26 WHERE id = 'cli'").run();
    const afterRevocation = await db.prepare('SELECT * FROM audit_events ORDER BY id').all();
    now = 90;
    expect(await (await dispatch('overview')).json()).toMatchObject({ tokens: { count: 0, uncertain: 2, nextExpiry: null } });
    now = 3621;
    expect((await (await dispatch('tokens')).json() as { tokens: unknown[] }).tokens).toHaveLength(2);
    now = 3622;
    expect((await (await dispatch('tokens')).json() as { tokens: unknown[] }).tokens).toMatchObject([
      { id: 'token-claimed', status: 'uncertain', expiresAt: null },
    ]);
    expect((await db.prepare('SELECT * FROM audit_events ORDER BY id').all()).results).toEqual(afterRevocation.results);
    expect(before.results.length).toBeLessThanOrEqual(afterRevocation.results.length);
    expect(outbound).toEqual([]);
  } finally { await runtime.dispose(); }
}, 30000);
