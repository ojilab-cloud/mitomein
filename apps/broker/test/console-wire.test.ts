import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { createRequestHandlers, type VerifiedCaller } from '../src/http/requests.js';
import { createConsoleRequestHandlers } from '../src/http/console-requests.js';
import { canonicalJson, hash } from '../src/domain/request-content.js';
import { maxGithubRepositories, prepareInstallationTokenRequest, type ResolvedScope } from '../src/github/scope.js';
import { hashCredential } from '../src/store/login.js';
import type { StoreDatabase, StoreStatement } from '../src/store/index.js';
import { createConsoleApi } from '../../console/src/requests/api.js';
import { parseList, parseRequest } from '../../console/src/requests/model.js';

const directory = new URL('../src/store/migrations/', import.meta.url);
const migrations = readdirSync(directory).filter(n => n.endsWith('.sql')).sort()
  .map(n => readFileSync(new URL(n, directory), 'utf8')).join('\n');
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const origin = 'https://broker.test';
const token = 'a'.repeat(43);
const scope = (count: number, permissions: ResolvedScope['permissions']): ResolvedScope => ({
  installationId: 1, organizationId: 2,
  repositoryIds: Array.from({ length: count }, (_, i) => i + 1), permissions: { metadata: 'read', ...permissions },
});

/** Real producer, scope expansion, policy evaluation, persistence, Console handler and consumer. */
async function fixture(resolved: ResolvedScope, options: { longIds?: boolean; now?: number } = {}) {
  const db = new DatabaseSync(':memory:');
  databases.push(db);
  db.exec(migrations);
  const human = options.longIds ? 'h'.repeat(8193) : 'human';
  const workload = options.longIds ? 'w'.repeat(8193) : 'workload';
  db.prepare('INSERT INTO humans (id, issuer, subject) VALUES (?, ?, ?)').run(human, 'issuer', 'subject');
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', ?, 'cli', 1000)").run(human);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', ?, 'console', 1000, ?)")
    .run(human, await hashCredential(token));
  db.prepare(`INSERT INTO workload_sessions (id, human_session_id, public_key, key_thumbprint, signature_algorithm, expires_at)
    VALUES (?, 'cli', 'key', 'thumb', 'ml-dsa-65', 1000)`).run(workload);
  const prepared = prepareInstallationTokenRequest({ status: 'verified', value: resolved });
  if (prepared.status !== 'prepared') throw new Error('Invalid test scope');
  db.prepare(`INSERT INTO delegation_permissions (id, human_id, version, scope, authority_reference, expires_at)
    VALUES ('dp', ?, 1, ?, 'authority', 1000)`).run(human, JSON.stringify({ capabilities: prepared.capabilities }));
  db.prepare(`INSERT INTO policy_versions (id, policy_id, version, content, expires_at)
    VALUES ('pv', 'policy', 1, ?, 1000)`).run(JSON.stringify({ delegator: human,
    principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 0, maxGrantDuration: 100,
    rules: prepared.capabilities.map(c => ({ ...c, effect: 'RequireApproval' })),
  }));
  db.prepare(`INSERT INTO policy_approvals (id, policy_version_id, human_id, authority_reference, approved_at, expires_at)
    VALUES ('pa', 'pv', ?, 'authority', 0, 1000)`).run(human);
  const database: StoreDatabase = {
    prepare(sql): StoreStatement {
      let bindings: (string | number | null)[] = [];
      return { bind(...values) { bindings = values; return this; },
        async all<T>() { return { results: db.prepare(sql).all(...bindings) as T[] }; } };
    },
  };
  const now = () => options.now ?? 10;
  const producer = createRequestHandlers({ database, now, resolveGithubScope: async () => ({ status: 'verified', value: resolved }),
    limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 40, permitMaxIssuances: 3 } });
  const console = createConsoleRequestHandlers({ database, consoleOrigin: origin, now });
  const caller: VerifiedCaller = { workloadSessionId: workload, humanId: human, humanSessionId: 'cli', keyThumbprint: 'thumb', sessionExpiresAt: 1100, nonce: 'nonce' };
  const submission = { idempotencyKey: 'key', intent: 'test intent', environment: 'test environment', github: resolved, grantDurationSeconds: 40 };
  async function create(body = submission) {
    const response = await producer.create(new Request(`${origin}/v1/requests`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    }), caller);
    expect(response.status).toBe(201);
    const result = await response.json() as { requestId: string; contentHash: string; decision: string };
    expect(result.decision).toBe('require_approval');
    return result;
  }
  const transport: typeof fetch = async (input, init) => {
    const request = new Request(new URL(String(input), origin), init);
    request.headers.set('Cookie', `__Host-mitomein-session=${token}`);
    request.headers.set('Origin', origin);
    const parts = new URL(request.url).pathname.split('/');
    if (parts.at(-1) === 'decision') return console.decide(request, parts.at(-2)!);
    return parts.at(-1) === 'requests' ? console.list(request) : console.detail(request, parts.at(-1)!);
  };
  return { db, create, submission, api: createConsoleApi(transport), transport, prepared };
}

describe('producer-to-Console field contract', () => {
  it.each([maxGithubRepositories])('preserves all expanded capabilities and repository IDs for the maximum %i repositories in detail and list', async count => {
    const { create, api, transport } = await fixture(scope(count, { contents: 'write', workflows: 'write', issues: 'write' }));
    const result = await create();
    const detail = await api.detail(result.requestId);
    expect(detail.content.capabilities).toHaveLength(count * 4);
    expect(detail.content.github.repositoryIds).toHaveLength(count);
    expect(detail.content.submission.github.repositoryIds).toHaveLength(count);
    expect(await hash(canonicalJson(detail.content))).toBe(result.contentHash);
    const page = await api.list('pending');
    expect(page.requests).toEqual([detail]);
    expect(page.nextCursor).toBeNull();
    // Exercise the exported parsers on the real handler bodies, not just the API wrapper.
    expect(parseRequest(await (await transport(`/v1/console/requests/${result.requestId}`)).json())).toEqual(detail);
    expect(parseList(await (await transport('/v1/console/requests?state=pending')).json()).requests).toEqual([detail]);
  });
  it('rejects a verified scope exceeding the repository limit before creating a Console request', async () => {
    const resolved = scope(maxGithubRepositories + 1, { contents: 'write', workflows: 'write', issues: 'write' });
    expect(prepareInstallationTokenRequest({ status: 'verified', value: resolved }))
      .toEqual({ status: 'rejected', decision: 'Deny', reason: 'invalid-target' });
    await expect(fixture(resolved)).rejects.toThrow('Invalid test scope');
  });
  const repositoryPermissions = ['metadata', 'checks', 'statuses', 'contents', 'pull_requests', 'issues', 'actions', 'workflows', 'administration', 'secrets', 'repository_hooks'];
  const organizationPermissions = ['organization_administration', 'members', 'organization_secrets', 'organization_hooks', 'organization_self_hosted_runners'];
  it.each([...repositoryPermissions, ...organizationPermissions])('matches scope expansion and levels for %s', async name => {
    for (const level of name === 'workflows' ? ['write'] as const
      : ['metadata', 'checks', 'statuses'].includes(name) ? ['read'] as const : ['read', 'write'] as const) {
      const { create, api, prepared } = await fixture(scope(2, { [name]: level }));
      const result = await create();
      const detail = await api.detail(result.requestId);
      expect(detail.content.capabilities).toEqual(prepared.capabilities);
      expect(detail.content.capabilities).toHaveLength(name === 'metadata' ? 2 : repositoryPermissions.includes(name) ? 4 : 3);
      expect(await hash(canonicalJson(detail.content))).toBe(result.contentHash);
    }
  });
  it('accepts producer-valid self-report maxima and submitted permission names independently from verified scope', async () => {
    const { create, submission, api } = await fixture(scope(1, { workflows: 'write' }), { longIds: true });
    const submitted = { ...submission, idempotencyKey: 'k'.repeat(256), intent: 'i'.repeat(2000), environment: 'e'.repeat(2000),
      github: scope(1001, { ['Ω-'.repeat(50)]: 'read', ['__proto__']: 'write' }) };
    const result = await create(submitted);
    const detail = await api.detail(result.requestId);
    expect(detail.content.submission).toEqual(submitted);
    expect(detail.content.github.repositoryIds).toEqual([1]);
    expect(detail.content.workload).toHaveLength(8193);
    expect(detail.content.delegator).toHaveLength(8193);
    expect(await hash(canonicalJson(detail.content))).toBe(result.contentHash);
    expect((await api.list('pending')).requests).toEqual([detail]);
  });
  it('preserves minimum durations and maximum safe numeric IDs accepted by the producer', async () => {
    const resolved = { ...scope(1, { workflows: 'write' }), installationId: Number.MAX_SAFE_INTEGER,
      organizationId: Number.MAX_SAFE_INTEGER, repositoryIds: [Number.MAX_SAFE_INTEGER] };
    const { create, submission, api } = await fixture(resolved);
    const result = await create({ ...submission, grantDurationSeconds: 1 });
    const detail = await api.detail(result.requestId);
    expect(detail.content.github).toEqual(resolved);
    expect(detail.content.grantExpiresAt).toBe(11);
    expect(detail.content.submission.grantDurationSeconds).toBe(1);
    expect(await hash(canonicalJson(detail.content))).toBe(result.contentHash);
  });
  it('accepts a producer-valid resolution at Unix time zero', async () => {
    const { create, api } = await fixture(scope(1, { workflows: 'write' }), { now: 0 });
    const result = await create();
    expect(await api.decide(result.requestId, 'approve', result.contentHash)).toBe('saved');
    expect((await api.detail(result.requestId)).resolvedAt).toBe(0);
    expect((await api.list('resolved')).requests[0]!.resolvedAt).toBe(0);
  });
});
