import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { createConsoleRequestHandlers } from '../src/http/console-requests.js';
import { canonicalJson, hash, type RequestContent } from '../src/domain/request-content.js';
import { BrokerStore, type StoreDatabase, type StoreStatement } from '../src/store/index.js';
import { hashCredential } from '../src/store/login.js';
import { githubImpacts } from '../src/github/impact.js';
import { classifyPermission } from '../src/github/scope.js';
import { parseList, parseRequest } from '../../console/src/requests/model.js';
import { createConsoleApi } from '../../console/src/requests/api.js';

const pending = JSON.parse(readFileSync(new URL('../../../fixtures/console-api/pending.json', import.meta.url), 'utf8'));
const directory = new URL('../src/store/migrations/', import.meta.url);
const migration = readdirSync(directory).filter(n => n.endsWith('.sql')).sort()
  .map(n => readFileSync(new URL(n, directory), 'utf8')).join('\n');
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const origin = 'https://broker.test';
const token = 'a'.repeat(43);
const otherToken = 'b'.repeat(43);
const secondToken = 'c'.repeat(43);
function http(path = 'requests/request', body?: unknown, credential = token, headers: Record<string, string> = {}) {
  return new Request(`${origin}/v1/console/${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { Cookie: `__Host-mitomein-session=${credential}`,
      ...(body === undefined ? {} : { Origin: origin, 'Content-Type': 'application/json' }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}
const decision = (action = 'approve', contentHash = pending.contentHash) => ({ action, contentHash });

async function fixture(outcome: 'require_approval' | 'permit' | 'deny' | 'failed' = 'require_approval') {
  const db = new DatabaseSync(':memory:');
  databases.push(db);
  db.exec(migration);
  db.exec(`INSERT INTO humans (id, issuer, subject) VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other');
    INSERT INTO human_sessions (id, human_id, kind, expires_at)
      VALUES ('cli', 'human', 'cli', 1000);
    INSERT INTO workload_sessions (id, human_session_id, public_key, key_thumbprint, signature_algorithm, expires_at)
      VALUES ('workload', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000);
    INSERT INTO delegation_permissions (id, human_id, version, scope, authority_reference, expires_at)
      VALUES ('dp', 'human', 1, '{}', 'shared-authority', 1000), ('other-dp', 'other', 1, '{}', 'shared-authority', 1000);
    INSERT INTO policy_versions (id, policy_id, version, content, expires_at) VALUES ('pv', 'policy', 1, '{}', 1000);
    INSERT INTO policy_approvals (id, policy_version_id, human_id, authority_reference, approved_at, expires_at)
      VALUES ('pa', 'pv', 'human', 'authority', 1, 1000);`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES (?, ?, 'console', 1000, ?)")
    .run('console', 'human', await hashCredential(token));
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES (?, ?, 'console', 1000, ?)")
    .run('other-console', 'other', await hashCredential(otherToken));
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES (?, ?, 'console', 1000, ?)")
    .run('console2', 'human', await hashCredential(secondToken));
  let beforeResolve: (() => void) | undefined;
  const adapter: StoreDatabase = {
    prepare(sql): StoreStatement {
      let bindings: (string | number | null)[] = [];
      return { bind(...values) { bindings = values; return this; },
        async all<T>() {
          if (beforeResolve && sql.startsWith('UPDATE permission_requests')) {
            const hook = beforeResolve;
            beforeResolve = undefined;
            hook();
          }
          return { results: db.prepare(sql).all(...bindings) as T[] };
        } };
    },
  };
  const content: RequestContent = pending.content;
  expect(await hash(canonicalJson(content))).toBe(pending.contentHash);
  const store = new BrokerStore(adapter);
  await store.recordRequest({ id: 'request', sessionId: 'workload', contentHash: pending.contentHash,
    content: canonicalJson(content), createdAt: 10, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 });
  await store.recordDecision(outcome === 'failed'
    ? { id: 'decision', requestId: 'request', status: 'failed', outcome: null, reason: 'test', evaluatedAt: 10,
      delegationPermissionId: null, policies: [] }
    : outcome === 'deny'
      ? { id: 'decision', requestId: 'request', status: 'evaluated', outcome, reason: 'test', evaluatedAt: 10,
        delegationPermissionId: null, policies: [] }
      : { id: 'decision', requestId: 'request', status: 'evaluated', outcome, reason: 'test', evaluatedAt: 10,
        delegationPermissionId: 'dp', policies: [{ policyVersionId: 'pv', policyApprovalId: 'pa' }] });
  let now = 20;
  const handlers = createConsoleRequestHandlers({ database: adapter, consoleOrigin: origin, now: () => now });
  const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
  return { db, handlers, store, count, setNow: (value: number) => { now = value; },
    beforeResolve: (hook: () => void) => { beforeResolve = hook; } };
}

describe('Console individual decision boundary', () => {
  it('serves the exact stored hash-bound content and shared fixture, without credentials', async () => {
    const { handlers } = await fixture();
    const response = await handlers.detail(http(), 'request');
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    const detail = await response.json();
    expect(detail).toEqual(pending);
    expect(parseRequest(detail)).toEqual(pending);
    expect(parseList(await (await handlers.list(http('requests?state=pending'))).json())).toEqual({ requests: [pending], nextCursor: null });
    expect(await (await handlers.list(http('requests?state=resolved'))).json()).toEqual({ requests: [], nextCursor: null });
    expect(await hash(canonicalJson(parseRequest(detail).content))).toBe(pending.contentHash);
  });
  it('allows the existing Console API to list, read, approve, detect a stale retry, and read history', async () => {
    const { handlers, count } = await fixture();
    const transport: typeof fetch = async (input, init) => {
      const request = new Request(new URL(String(input), origin), init);
      request.headers.set('Cookie', `__Host-mitomein-session=${token}`);
      request.headers.set('Origin', origin);
      const url = new URL(request.url);
      if (url.pathname.endsWith('/decision')) return handlers.decide(request, 'request');
      return url.pathname.endsWith('/request') ? handlers.detail(request, 'request') : handlers.list(request);
    };
    const api = createConsoleApi(transport);
    expect(await api.list('pending')).toEqual({ requests: [pending], nextCursor: null });
    expect(await api.detail('request')).toEqual(pending);
    expect(await api.decide('request', 'approve', pending.contentHash)).toBe('saved');
    expect(await api.decide('request', 'approve', pending.contentHash)).toBe('stale');
    expect((await api.list('resolved')).requests[0]).toMatchObject({ state: 'approved', resolvedAt: 20 });
    expect(count('grants')).toBe(1);
  });
  it.each([1000, 1001])('pages all %i requests through the real Console API, including expired history', async total => {
    const { handlers, store, setNow } = await fixture();
    for (let i = 1; i < total; i++) {
      const id = `request-${String(i).padStart(4, '0')}`;
      const content: RequestContent = { ...pending.content, requestId: id };
      await store.recordRequest({ id, sessionId: 'workload', contentHash: await hash(canonicalJson(content)),
        content: canonicalJson(content), createdAt: 10, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 });
      await store.recordDecision({ id: `decision-${i}`, requestId: id, status: 'evaluated', outcome: 'require_approval',
        reason: 'test', evaluatedAt: 10, delegationPermissionId: 'dp',
        policies: [{ policyVersionId: 'pv', policyApprovalId: 'pa' }] });
    }
    const transport: typeof fetch = async (input, init) => {
      const request = new Request(new URL(String(input), origin), init);
      request.headers.set('Cookie', `__Host-mitomein-session=${token}`);
      return handlers.list(request);
    };
    const api = createConsoleApi(transport);
    for (const state of ['pending', 'resolved'] as const) {
      if (state === 'resolved') setNow(100);
      const ids: string[] = [];
      const cursors = new Set<string>();
      let cursor: string | undefined;
      do {
        const page = await api.list(state, cursor);
        expect(page.requests.length).toBeGreaterThan(0);
        expect(page.requests.length).toBeLessThanOrEqual(100);
        if (page.nextCursor !== null) {
          expect(page.requests).toHaveLength(100);
          expect(cursors.has(page.nextCursor)).toBe(false);
          cursors.add(page.nextCursor);
        }
        for (const detail of page.requests) {
          expect(detail.state).toBe(state === 'pending' ? 'pending' : 'expired');
          expect(await hash(canonicalJson(detail.content))).toBe(detail.contentHash);
          ids.push(detail.content.requestId);
        }
        cursor = page.nextCursor ?? undefined;
      } while (cursor !== undefined);
      expect(ids).toHaveLength(total);
      expect(new Set(ids).size).toBe(total);
      // Every record shares a timestamp, so the ID tie-breaker must preserve all of them.
      expect(ids).toEqual([...ids].sort().reverse());
      expect(cursors.size).toBe(Math.ceil(total / 100) - 1);
    }
    expect((await api.list('pending')).requests).toEqual([]);
  });
  it('filters the requested state before materializing display content', async () => {
    const { handlers, store } = await fixture();
    await store.recordRequest({ id: 'broken-resolved', sessionId: 'workload', contentHash: 'invalid',
      content: '{}', createdAt: 11, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 });
    await store.recordDecision({ id: 'broken-decision', requestId: 'broken-resolved', status: 'evaluated',
      outcome: 'require_approval', reason: 'test', evaluatedAt: 11, delegationPermissionId: 'dp',
      policies: [{ policyVersionId: 'pv', policyApprovalId: 'pa' }] });
    await store.cancel('broken-resolved', 'workload', 12);
    const response = await handlers.list(http('requests?state=pending'));
    expect(response.status).toBe(200);
    expect(parseList(await response.json()).requests).toEqual([pending]);
  });
  it.each(['', 'not.a.cursor', 'e30', 'W10', btoa(JSON.stringify({ createdAt: 10, id: 'request', state: 'resolved' })).replace(/=+$/, '')])(
    'rejects invalid or wrong-state cursors: %s', async cursor => {
      const { handlers } = await fixture();
      expect((await handlers.list(http(`requests?state=pending&cursor=${cursor}`))).status).toBe(400);
    });
  it('hides another Human even with the same delegation authority, just as a missing ID', async () => {
    const { handlers, db, count } = await fixture();
    const hidden = await handlers.decide(http('requests/request/decision', decision(), otherToken), 'request');
    const missing = await handlers.decide(http('requests/missing/decision', decision(), otherToken), 'missing');
    expect(hidden.status).toBe(404);
    expect(await hidden.json()).toEqual(await missing.json());
    expect((await handlers.detail(http('requests/request', undefined, otherToken), 'request')).status).toBe(404);
    expect(await (await handlers.list(http('requests?state=pending', undefined, otherToken))).json()).toEqual({ requests: [], nextCursor: null });
    expect(db.prepare('SELECT state FROM permission_requests').get()!['state']).toBe('pending');
    expect(count('grants')).toBe(0);
  });
  it.each(['permit', 'deny', 'failed'] as const)('does not expose or allow overriding %s Decisions', async outcome => {
    const { handlers, count } = await fixture(outcome);
    expect(await (await handlers.list(http('requests?state=pending'))).json()).toEqual({ requests: [], nextCursor: null });
    expect((await handlers.detail(http(), 'request')).status).toBe(404);
    expect((await handlers.decide(http('requests/request/decision', decision()), 'request')).status).toBe(404);
    expect(count('grants')).toBe(0);
  });
  it.each(['delegation', 'policy', 'policy_approval', 'human_session', 'workload_session'] as const)(
    'rechecks %s revocation after the page was opened', async kind => {
      const { handlers, store, count } = await fixture();
      expect((await handlers.detail(http(), 'request')).status).toBe(200);
      await store.revoke(kind, { delegation: 'dp', policy: 'pv', policy_approval: 'pa', human_session: 'cli', workload_session: 'workload' }[kind], 21,
        { humanId: 'human', authorityReference: 'admin', humanSessionId: 'console' });
      const result = await handlers.decide(http('requests/request/decision', decision()), 'request');
      expect(result.status).toBe(409);
      expect(parseRequest(await result.json()).state).toBe('pending');
      expect(count('grants')).toBe(0);
    });
  it.each(['delegation', 'policy', 'approver', 'cancel', 'expire'])(
    'closes the %s race between authentication/read and the atomic approval write', async change => {
      const { handlers, db, beforeResolve, count } = await fixture();
      beforeResolve(() => {
        if (change === 'delegation') db.exec("UPDATE delegation_permissions SET revoked_at = 19 WHERE id = 'dp'");
        if (change === 'policy') db.exec("UPDATE policy_approvals SET revoked_at = 19 WHERE id = 'pa'");
        if (change === 'approver') db.exec("UPDATE human_sessions SET revoked_at = 19 WHERE id = 'console'");
        if (change === 'cancel') db.exec("UPDATE permission_requests SET state = 'cancelled', resolved_at = 19 WHERE id = 'request'");
        if (change === 'expire') db.exec("UPDATE permission_requests SET state = 'expired', resolved_at = 20 WHERE id = 'request'");
      });
      const response = await handlers.decide(http('requests/request/decision', decision()), 'request');
      expect(response.status).toBe(409);
      expect(parseRequest(await response.json()).state).toBe(change === 'cancel' ? 'cancelled' : change === 'expire' ? 'expired' : 'pending');
      expect(count('grants')).toBe(0);
      expect(count('request_approvals')).toBe(0);
    });
  it('rejects a stale hash without distinguishing it from changed authority', async () => {
    const { handlers, count } = await fixture();
    for (const action of ['approve', 'reject']) {
      const result = await handlers.decide(http('requests/request/decision', decision(action, 'z'.repeat(43))), 'request');
      expect(result.status).toBe(409);
      expect(await result.json()).toEqual(pending);
    }
    expect(count('grants')).toBe(0);
  });
  it.each([100, 101])('persists expiry on detail at %i without changing pending or resolved list membership', async now => {
    const { handlers, db, setNow, count } = await fixture();
    setNow(99);
    expect(parseRequest(await (await handlers.detail(http(), 'request')).json()).state).toBe('pending');
    expect(count('audit_events')).toBe(0);
    setNow(now);
    expect(parseList(await (await handlers.list(http('requests?state=pending'))).json()).requests).toEqual([]);
    expect(parseList(await (await handlers.list(http('requests?state=resolved'))).json()).requests[0]!.state).toBe('expired');
    expect(count('audit_events')).toBe(0);
    const responses = await Promise.all(Array.from({ length: 8 }, () => handlers.detail(http(), 'request')));
    for (const response of responses) expect(parseRequest(await response.json())).toMatchObject({ state: 'expired', resolvedAt: now });
    expect(db.prepare('SELECT state, resolved_at FROM permission_requests').get()).toMatchObject({ state: 'expired', resolved_at: now });
    expect(db.prepare('SELECT event, occurred_at FROM audit_events').all())
      .toEqual([expect.objectContaining({ event: 'expired', occurred_at: now })]);
    for (const action of ['approve', 'reject']) {
      expect((await handlers.decide(http('requests/request/decision', decision(action)), 'request')).status).toBe(409);
    }
    expect(count('audit_events')).toBe(1);
    expect(count('grants')).toBe(0);
  });
  it.each(['approve', 'reject'])('returns current state for %s after cancellation or expiry', async action => {
    for (const state of ['cancelled', 'expired']) {
      const { handlers, store, setNow, count } = await fixture();
      if (state === 'cancelled') await store.cancel('request', 'workload', 19);
      else setNow(100);
      const response = await handlers.decide(http('requests/request/decision', decision(action)), 'request');
      expect(response.status).toBe(409);
      expect(parseRequest(await response.json()).state).toBe(state);
      expect(parseList(await (await handlers.list(http('requests?state=resolved'))).json()).requests[0]!.state).toBe(state);
      expect(count('grants')).toBe(0);
      expect(count('request_approvals')).toBe(0);
      if (state === 'expired') {
        expect(count('audit_events')).toBe(1);
        expect(await store.expire('request', 101)).toBe(false);
      }
    }
  });
  it.each([
    ['approve', 'approve'], ['reject', 'reject'], ['approve', 'reject'], ['reject', 'approve'],
  ])('serializes concurrent %s then %s with one final result and at most one Grant', async (first, second) => {
    const { handlers, count } = await fixture();
    const responses = await Promise.all([first, second].map((action, index) =>
      handlers.decide(http('requests/request/decision', decision(action), index === 0 ? token : secondToken), 'request')));
    expect(responses.map(r => r.status).sort()).toEqual([200, 409]);
    const states = await Promise.all(responses.map(async r => parseRequest(await r.json()).state));
    expect(new Set(states).size).toBe(1);
    expect(count('grants')).toBe(states[0] === 'approved' ? 1 : 0);
    expect(count('request_approvals')).toBe(states[0] === 'approved' ? 1 : 0);
  });
  it.each([
    { Origin: '' }, { Origin: 'https://evil.test' }, { Origin: `${origin}/` },
    { 'Content-Type': 'text/plain' }, { 'Content-Type': 'application/x-www-form-urlencoded' },
  ])('rejects CSRF and non-JSON before reads or writes: %j', async headers => {
    let reads = 0;
    const handlers = createConsoleRequestHandlers({ database: { prepare() { reads++; throw new Error('must not read'); } },
      consoleOrigin: origin, now: () => 20 });
    const request = http('requests/request/decision', decision(), token, headers);
    if (headers.Origin === '') request.headers.delete('Origin');
    expect((await handlers.decide(request, 'request')).status).toBe(403);
    expect(reads).toBe(0);
  });
  it.each(['missing', 'duplicate', 'revoked', 'expired', 'cli'])('refuses %s Console credentials', async kind => {
    const { handlers, db, setNow } = await fixture();
    const request = http('requests/request/decision', decision());
    if (kind === 'missing') request.headers.delete('Cookie');
    if (kind === 'duplicate') request.headers.append('Cookie', `__Host-mitomein-session=${otherToken}`);
    if (kind === 'revoked') db.exec("UPDATE human_sessions SET revoked_at = 1 WHERE id = 'console'");
    if (kind === 'expired') setNow(1000);
    if (kind === 'cli') request.headers.set('Cookie', '__Host-mitomein-session=cli');
    expect((await handlers.decide(request, 'request')).status).toBe(401);
  });
  it.each([{}, { action: 'cancel', contentHash: pending.contentHash }, { ...decision(), extra: true },
    { action: 'approve', contentHash: '' }, null])('rejects invalid decision bodies: %j', async body => {
    const { handlers, count } = await fixture();
    expect((await handlers.decide(http('requests/request/decision', body), 'request')).status).toBe(400);
    expect(count('grants')).toBe(0);
  });
  it('rejects malformed JSON and invalid list selectors without resolving the request', async () => {
    const { handlers, count } = await fixture();
    const request = new Request(`${origin}/v1/console/requests/request/decision`, {
      method: 'POST', headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin,
        'Content-Type': 'application/json' }, body: '{',
    });
    expect((await handlers.decide(request, 'request')).status).toBe(400);
    for (const path of ['requests', 'requests?state=all', 'requests?state=pending&state=resolved', 'requests?state=pending&extra=true']) {
      expect((await handlers.list(http(path))).status).toBe(400);
    }
    expect(count('grants')).toBe(0);
  });
  it('returns 503 without a Grant if storage fails at the decision write', async () => {
    const { handlers, beforeResolve, count } = await fixture();
    beforeResolve(() => { throw new Error('simulated write outage'); });
    expect((await handlers.decide(http('requests/request/decision', decision()), 'request')).status).toBe(503);
    expect(count('grants')).toBe(0);
    expect(count('request_approvals')).toBe(0);
  });
  it('fails closed on storage failure and never returns its error details', async () => {
    const handlers = createConsoleRequestHandlers({ database: { prepare() { throw new Error('secret storage detail'); } },
      consoleOrigin: origin, now: () => 20 });
    const response = await handlers.detail(http(), 'request');
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain('secret');
  });
});

describe('GitHub impact display', () => {
  it('covers every supported permission and both levels, rejects unknowns', () => {
    const names = ['metadata', 'checks', 'statuses', 'contents', 'pull_requests', 'issues', 'actions', 'workflows', 'administration',
      'organization_administration', 'members', 'secrets', 'organization_secrets', 'repository_hooks',
      'organization_hooks', 'organization_self_hosted_runners'];
    for (const name of names) {
      expect(classifyPermission(name)).not.toBe('unsupported');
      for (const level of name === 'workflows' ? ['write'] as const
        : ['metadata', 'checks', 'statuses'].includes(name) ? ['read'] as const : ['read', 'write'] as const) {
        expect(githubImpacts({ [name]: level }).length).toBeGreaterThan(0);
      }
    }
    expect(() => githubImpacts({ unknown: 'write' })).toThrow();
    expect(() => githubImpacts({ workflows: 'read' })).toThrow();
    for (const name of ['metadata', 'checks', 'statuses']) expect(() => githubImpacts({ [name]: 'write' })).toThrow();
  });
  it('distinguishes read access and exposes deletion, persistence, Workflow and organization scope consequences', () => {
    expect(githubImpacts({ administration: 'read' }).join()).not.toContain('削除');
    expect(githubImpacts({ administration: 'write' }).join()).toMatch(/削除.*Deploy Key.*Collaborator.*T14/);
    expect(githubImpacts({ actions: 'write' }).join()).toMatch(/無効化.*成果物の削除.*初回/);
    expect(githubImpacts({ organization_administration: 'write' }).join()).toMatch(/組織の削除.*限定されません/);
    expect(githubImpacts({ contents: 'write', metadata: 'read', workflows: 'write' })).toEqual(pending.impacts);
  });
});
