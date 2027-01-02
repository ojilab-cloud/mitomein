import * as fc from 'fast-check';
import { beforeAll, expect, it } from 'vitest';
import { createBroker } from '../src/app.js';
import { githubAppConfig, type GithubAppConfig } from '../src/config/github.js';
import { createAssertionSigner, type Condition } from '../src/domain/delegation-assertion.js';
import { createGithubProviderAdapter, githubApplication, githubConditionHolds, GITHUB_BINDING_CONDITION, GITHUB_RPRV } from '../src/github/provider-adapter.js';
import type { PermissionLevel, ResolvedScope } from '../src/github/scope.js';
import type { Application } from '../src/domain/delegation-candidate.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { signPresentation } from '../src/http/delegation-presentation.js';
import { GithubBindingStore } from '../src/store/github-bindings.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { createSigner } from './support/signer.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 1_800_000_000;
const origin = 'https://broker.example';
const url = `${origin}/v1/credentials`;
const delegatee = { issuer: `${origin}/cli`, subject: 'session' };
const ids = { installationId: 17, organizationId: 29, repositoryIds: [31], userId: 7 };
const permission = (operation: string, resource = 'github:repository:31', rprv = GITHUB_RPRV) => ({ rprv, resource, operation });
const contents = permission('github:contents:read'), metadata = permission('github:metadata:read');
const on = (...bindings: string[]): Condition[] => bindings.map(value => ({ type: GITHUB_BINDING_CONDITION, value }));

const tokenRequest = { installationId: 17, body: { repository_ids: [31], permissions: { metadata: 'read', contents: 'read' } as Record<string, PermissionLevel> } };
const fake = fakeGithub(tokenRequest, now, 'synthetic-client', 29);
let app: GithubAppConfig;
let da: Awaited<ReturnType<typeof createSigner>>;
let presenter: typeof da;
beforeAll(async () => {
  app = (await githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: fake.pem }))!;
  [da, presenter] = await Promise.all([createSigner(), createSigner()]);
});

const release = `UPDATE github_installation_bindings SET unbound_by = 'human', unbound_at = ${now} WHERE id = 'binding'`;
const bind = (id: string, by: string) => `INSERT INTO github_installation_bindings
  (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('${id}', 17, 29, '${by}', 'explicit-human-decision', ${now})`;
const unlink = "UPDATE github_accounts SET linked_github_user_id = NULL, linked_login = NULL, linked_at = NULL WHERE human_id = 'human'";
/** What a Human can change at any moment, each of which ends the delegated use of `binding`. */
const changes = { none: '', released: release, rebound: `${release}; ${bind('again', 'human')}`,
  'rebound by another': `${release}; ${bind('again', 'other')}`, unlinked: unlink };
type Change = keyof typeof changes;

const clean = {
  delegator: { issuer: `${origin}/humans`, subject: 'human' },
  proofs: [{ permission: contents, conditions: on('binding') }, { permission: metadata, conditions: on('binding') }],
  requested: [contents],
  /** Applied before the presentation, once the delegator is confirmed, and while GitHub issues. */
  before: 'none' as Change, resolved: 'none' as Change, issuing: 'none' as Change,
  repositoryId: 31, permissions: { metadata: 'read', contents: 'read' } as Record<string, PermissionLevel>,
  installation: {} as object, role: 'admin', response: {} as object | 'rejected' | 'lost',
};

async function exchange(change: Partial<typeof clean>) {
  const w = { ...clean, ...change };
  tokenRequest.body = { repository_ids: [w.repositoryId], permissions: w.permissions };
  const sqlite = migratedSqlite();
  try {
    sqlite.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other');
      INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
        VALUES ('human', 7, 7, 'user', 1), ('other', 8, 8, 'other', 1);
      ${bind('binding', 'human')};`);
    sqlite.exec(changes[w.before]);
    const calls = { issue: 0, revoke: 0, others: 0 };
    const github: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (path === '/orgs/current-org/memberships/current-user' && w.role !== 'admin') {
        return Response.json({ state: 'active', role: w.role, user: { id: 7, login: 'current-user' }, organization: { id: 29, login: 'current-org' } });
      }
      const owner = githubOwnerResponse(String(input), init, { ...ids, repositoryIds: [w.repositoryId] });
      if (owner) { calls.others++; return owner; }
      if (path === '/app/installations/17') {
        calls.others++;
        return Response.json({ id: 17, account: { id: 29, type: 'Organization' }, suspended_at: null,
          permissions: { ...w.permissions, contents: 'write', members: 'read' }, ...w.installation });
      }
      const response = await fake.fetch(input, init);
      if (init?.method === 'DELETE') { calls.revoke++; return response; }
      calls.issue++;
      sqlite.exec(changes[w.issuing]);
      if (w.response === 'lost') throw new Error(fake.token);
      if (w.response === 'rejected') return new Response(fake.token, { status: 422 });
      return Response.json({ ...await response.json() as object, ...w.response }, { status: 201 });
    };
    const database = sqliteAdapter(sqlite);
    const resolve = createGithubScopeResolver({ app, store: new GitHubInstallationStore(database),
      identityStore: new GithubIdentityStore(database), fetch: github, now: () => now });
    const adapter = createGithubProviderAdapter({ delegators: `${origin}/humans`, app, bindings: new GithubBindingStore(database), fetch: github, now: () => now,
      resolve: async (scope, human) => { const result = await resolve(scope, human); sqlite.exec(changes[w.resolved]); return result; } });
    const broker = createBroker({ database, now: () => now, verifier: { url, audience: url, holds: githubConditionHolds,
      trusted: [{ issuer: origin, publicKey: (da.publicJwk as { pub: string }).pub }], providers: new Map([[GITHUB_RPRV, adapter]]) } });
    const sign = await createAssertionSigner(origin, da.keys);
    const assertions = await Promise.all(w.proofs.map(({ permission, conditions }, i) => sign({ issuer: origin, audience: url,
      presenterKey: presenter.keyId, issuedAt: now, expiresAt: now + 300, delegation: { id: `d${i}`, delegator: w.delegator, delegatee, permission, conditions } })));
    const message = await signPresentation(url, { recipient: delegatee, permissions: w.requested, assertions }, presenter.keys, { createdAt: now, expiresAt: now + 30 });
    const response = await broker.fetch(new Request(message.url, message));
    const text = await response.text();
    const records = JSON.stringify(['verified_issuances', 'verified_issuance_events', 'presentation_refusals']
      .map(table => sqlite.prepare(`SELECT * FROM ${table}`).all()));
    expect(records).not.toContain(fake.token);
    return { status: response.status, body: JSON.parse(text) as Record<string, unknown>, leaked: text.includes(fake.token), calls };
  } finally { sqlite.close(); }
}

it('resolves applications from their exact permissions and reviewed binding, including explicit repository policies', async () => {
  const sqlite = migratedSqlite();
  try {
    sqlite.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
      INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
        VALUES ('human', 7, 7, 'user', 1); ${bind('binding', 'human')};`);
    const store = new GithubBindingStore(sqliteAdapter(sqlite));
    const resolved: { input: ResolvedScope; human: string }[] = [];
    let available = true;
    const adapter = githubApplication(store, async (input, human) => {
      resolved.push({ input, human });
      return available ? { status: 'verified', value: input } : { status: 'unavailable', reason: 'not-owner' };
    });
    const requested = [permission('github:metadata:read', 'github:repository:32'), permission('github:contents:write', 'github:repository:32'),
      permission('github:workflows:write', 'github:repository:32')];
    const application: Application = { id: 'application', audience: url, expiresAt: now + 300,
      applicant: { principal: 'workload', delegator: 'human', binding: { method: 'cli', id: 'session', keyThumbprint: 'key', validUntil: now + 300 } },
      requests: requested.map(permission => ({ permission, conditions: on('binding') })) };
    for (const request of application.requests) expect(await adapter.accepts(application.applicant, request)).toBe(true);
    expect(requested.map(p => adapter.approvalRequired(p))).toEqual([false, false, true]);
    expect(adapter.approvalRequired(permission('github:administration:write'))).toBeUndefined();
    const explicit = [{ permissions: requested.map(({ resource, operation }) => ({ provider: 'github' as const, resource, operation })) }];
    expect(await adapter.resolvePolicies(application, explicit)).toEqual(explicit);
    expect(resolved).toEqual([{ human: 'human', input: { installationId: 17, organizationId: 29,
      repositoryIds: [32], permissions: { metadata: 'read', contents: 'write', workflows: 'write' } } }]);
    const group = explicit.map(p => ({ permissions: p.permissions.map(m => ({ ...m, resource: 'github:repositories:29' })) }));
    expect(await adapter.resolvePolicies(application, group)).toEqual(explicit);
    for (const requests of [application.requests.slice(1),
      [...application.requests, { permission: contents, conditions: on('binding') }],
      application.requests.map(r => ({ ...r, conditions: on('binding', 'binding') })),
      [...application.requests, { permission: permission('github:secrets:write', 'github:repository:32'), conditions: on('binding') }]]) {
      const count = resolved.length;
      expect(await adapter.resolvePolicies({ ...application, requests }, explicit)).toEqual([]);
      expect(resolved).toHaveLength(count);
    }
    available = false;
    await expect(adapter.resolvePolicies(application, explicit)).rejects.toThrow('GitHub target unavailable');
    available = true;
    sqlite.exec(release);
    expect(await adapter.accepts(application.applicant, application.requests[0]!)).toBe(false);
    expect(await adapter.resolvePolicies(application, explicit)).toEqual([]);
  } finally { sqlite.close(); }
});

it('issues one token for exactly the delegated repository', async () => {
  for (const requested of [[contents], [contents, metadata]]) {
    const { status, body, calls } = await exchange({ requested });
    expect([status, body.credential, body.expiresAt]).toEqual([201, fake.token, now + 3600]);
    expect(calls).toMatchObject({ issue: 1, revoke: 0 });
  }
});

it('uses exactly the delegated Developer permissions for any one repository, but never treats a Workflow proof as approval', async () => {
  const level = fc.constantFrom(undefined, 'read' as const, 'write' as const);
  const cases = fc.record({ repositoryId: fc.integer({ min: 1, max: 100_000 }), workflows: fc.boolean(),
    actions: level, contents: level, issues: level, pull_requests: level,
    checks: fc.boolean(), statuses: fc.boolean() });
  const base = { repositoryId: 32, workflows: false, actions: undefined, contents: undefined, issues: undefined,
    pull_requests: undefined, checks: false, statuses: false };
  await fc.assert(fc.asyncProperty(cases, async ({ repositoryId, workflows, checks, statuses, ...levels }) => {
    const permissions: Record<string, PermissionLevel> = { metadata: 'read' };
    for (const [name, level] of Object.entries(levels)) if (level) permissions[name] = level;
    if (checks) permissions.checks = 'read';
    if (statuses) permissions.statuses = 'read';
    if (workflows) permissions.workflows = 'write';
    const requested = Object.entries(permissions).map(([name, level]) => permission(`github:${name}:${level}`, `github:repository:${repositoryId}`));
    const result = await exchange({ repositoryId, permissions, requested,
      proofs: requested.map(permission => ({ permission, conditions: on('binding') })) });
    expect(result.status).toBe(workflows ? 403 : 201);
    expect(result.calls.issue).toBe(workflows ? 0 : 1);
    expect(result.leaked).toBe(!workflows);
  }), { numRuns: 20, examples: [[base], [{ ...base, workflows: true }],
    ...['actions', 'contents', 'issues', 'pull_requests'].flatMap(name =>
      (['read', 'write'] as const).map(level => [{ ...base, [name]: level }] as [typeof base])),
    [{ ...base, checks: true, statuses: true }],
  ] });
}, 60_000);

it('follows the reviewed binding through any change, and never another one', async () => {
  const change = fc.constantFrom(...Object.keys(changes) as Change[]);
  const conditions = fc.constantFrom(on('binding'), on('again'), on('none'), on(''), on(), on('binding', 'again'), on('binding', 'binding'));
  const world = fc.record({ before: change, moment: fc.constantFrom('resolved' as const, 'issuing' as const), then: change, first: conditions, second: conditions });
  const good = { before: 'none' as Change, moment: 'resolved' as const, then: 'none' as Change, first: on('binding'), second: on('binding') };
  const names = Object.keys(changes) as Change[];
  await fc.assert(fc.asyncProperty(world, async ({ before, moment, then, first, second }) => {
    // Only one change is applied, because a binding is released once.
    const later = before === 'none' ? then : 'none';
    const result = await exchange({ before, [moment]: later,
      proofs: [{ permission: contents, conditions: first }, { permission: metadata, conditions: second }] });
    const named = JSON.stringify(first) === JSON.stringify(second) && first.length === 1 ? first[0]!.value : null;
    const usable = named === 'binding' && before === 'none' || named === 'again' && before === 'rebound';
    const delivered = usable && later === 'none';
    expect(result.status === 201).toBe(delivered);
    expect(result.leaked).toBe(delivered);
    // A change before the claim prevents issuing; one during it withholds and revokes.
    expect(result.calls.issue).toBe(usable && (later === 'none' || moment === 'issuing') ? 1 : 0);
    expect(result.calls.revoke).toBe(result.calls.issue === 1 && !delivered ? 1 : 0);
  }), { numRuns: 60, examples: [
    [good], [{ ...good, before: 'rebound', first: on('again'), second: on('again') }],
    ...names.flatMap((name): [typeof good][] => [[{ ...good, before: name }], [{ ...good, then: name }]]),
    ...names.map((then): [Parameters<typeof exchange>[0] & typeof good] => [{ ...good, moment: 'issuing' as 'resolved', then }]),
  ] });
}, 60_000);

it('refuses before issuing when the proofs, the delegator or GitHub do not allow it', async () => {
  const proofs = (...permissions: ReturnType<typeof permission>[]) => permissions.map(permission => ({ permission, conditions: on('binding') }));
  const other = permission('github:contents:read', 'github:repository:32');
  const write = permission('github:contents:write');
  const padded = [permission('github:contents:read', 'github:repository:031'), permission('github:metadata:read', 'github:repository:031')];
  const organization = [permission('github:contents:read', 'github:repositories:29'), permission('github:metadata:read', 'github:repositories:29')];
  const refused: [string, number, Partial<typeof clean>][] = [
    ['metadata not delegated', 403, { proofs: proofs(contents) }],

    ['two repositories', 403, { proofs: proofs(contents, metadata, other), requested: [contents, other] }],
    ['a proof for another repository', 403, { proofs: proofs(contents, metadata, other) }],
    ['metadata of another repository', 403, { proofs: proofs(contents, permission('github:metadata:read', 'github:repository:32')) }],
    ['conflicting levels', 403, { proofs: proofs(contents, metadata, write), requested: [contents, write] }],
    ...['github:administration:write', 'github:secrets:read', 'github:members:read', 'github:unknown:read',
      'github:metadata:write', 'github:checks:write', 'github:statuses:write', 'github:workflows:read', 'github:contents:admin']
      .map((op): [string, number, Partial<typeof clean>] => [op, 403, { proofs: proofs(metadata, permission(op)), requested: [permission(op)] }]),
    ['another spelling', 403, { proofs: proofs(...padded), requested: [padded[0]!] }],
    ['all repositories', 403, { proofs: proofs(...organization), requested: [organization[0]!] }],
    ['an unknown condition', 403, { proofs: clean.proofs.map(p => ({ ...p, conditions: [...p.conditions, { type: 'urn:unknown', value: 'x' }] })) }],
    ['another issuer of the same subject', 403, { delegator: { issuer: `${origin}/cli`, subject: 'human' } }],
    ['the binding of someone else', 503, { delegator: { issuer: `${origin}/humans`, subject: 'other' } }],
    ['not an owner', 503, { role: 'member' }],
    ['suspended', 503, { installation: { suspended_at: '2027-01-01T00:00:00Z' } }],
    ['contents not installed', 503, { installation: { permissions: { metadata: 'read', members: 'read' } } }],
    ['another organization', 503, { installation: { account: { id: 30, type: 'Organization' } } }],
  ];
  for (const [name, status, change] of refused) {
    const result = await exchange(change);
    expect([name, result.status, result.calls.issue, result.leaked]).toEqual([name, status, 0, false]);
    if (status === 403) expect([name, result.calls.others]).toEqual([name, 0]);
  }
});

it('withholds and revokes a token that GitHub issued differently, and never calls a lost response a failure', async () => {
  const repository = (id: number, owner = 29) => ({ id, owner: { id: owner } });
  const different: object[] = [
    { permissions: { metadata: 'read', contents: 'write' } }, { permissions: { metadata: 'read', contents: 'read', issues: 'read' } },
    { permissions: { metadata: 'read', contents: 'read', unheard_of: 'read' } }, { permissions: { contents: 'read' } }, { permissions: undefined },
    { repositories: [repository(31), repository(32)] }, { repositories: [repository(32)] }, { repositories: [repository(31, 30)] },
    { repositories: [{ id: 31 }] }, { repositories: undefined }, { repository_selection: 'all' },
  ];
  for (const response of different) {
    const { status, body, leaked, calls } = await exchange({ response });
    expect([response, status, body.reason, body.revocation, leaked, calls.issue, calls.revoke])
      .toEqual([response, 409, 'scope-mismatch', 'confirmed', false, 1, 1]);
  }
  for (const [response, outcome] of [['rejected', 'failed'], ['lost', 'unknown']] as const) {
    const { status, body, leaked, calls } = await exchange({ response });
    expect([status, body.status, leaked, calls.issue]).toEqual([502, outcome, false, 1]);
  }
});
