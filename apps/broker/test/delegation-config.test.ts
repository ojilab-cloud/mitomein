import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import { productionDependencies, type ProductionEnvironment } from '../src/config/env.js';
import { createAssertionVerifier, type DelegationAssertion } from '../src/domain/delegation-assertion.js';
import { signPresentation } from '../src/http/delegation-presentation.js';
import worker from '../src/index.js';
import { ManagementStore } from '../src/store/management.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { hashCredential } from '../src/store/login.js';
import type { StoreDatabase } from '../src/store/index.js';
import { createSigner } from './support/signer.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = 'https://broker.example', endpoint = `${origin}/v1/credentials`, audience = 'urn:verifier', da = 'urn:da';
const token = 'a'.repeat(43);
const read = { rprv: 'rprv', resource: 'repository', operation: 'read' };
const principal = { issuer: 'urn:principals', subject: 'subject' };
const assertion: DelegationAssertion = { issuer: da, audience, presenterKey: 'key', issuedAt: 1, expiresAt: 2,
  delegation: { id: 'id', delegator: principal, delegatee: principal, permission: read, conditions: [] } };

type Signer = Awaited<ReturnType<typeof createSigner>>;
let workload: Signer;
let keys: { pub: string; secret: string }[];
beforeAll(async () => {
  workload = await createSigner();
  keys = await Promise.all([0, 1].map(async () => {
    const jwk = await crypto.subtle.exportKey('jwk', (await createSigner()).keys.privateKey) as JsonWebKey & { pub: string };
    return { pub: jwk.pub, secret: JSON.stringify(jwk) };
  }));
});
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

const store = (value: () => unknown) => ({ get: vi.fn(async () => value()) });
const trust = (key: number, issuer = da) => JSON.stringify({ issuer, publicKey: keys[key]!.pub });
const issuing = (binding: unknown) => ({ DELEGATION_AUDIENCE: audience, DELEGATION_ISSUER: da, DELEGATION_DELEGATOR_ISSUER: 'urn:humans',
  DELEGATION_CLI_ISSUER: 'urn:sessions', DELEGATION_ISSUER_PRIVATE_KEY_STORE: binding });
const verifying = (...trusted: (string | undefined)[]) => ({ PUBLIC_ORIGIN: origin, DELEGATION_AUDIENCE: audience,
  DELEGATION_TRUSTED_ISSUER_A: trusted[0], DELEGATION_TRUSTED_ISSUER_B: trusted[1] });

it('enables each side only by its own complete settings, and neither by default', async () => {
  const authoritySettings = ['DELEGATION_AUDIENCE', 'DELEGATION_ISSUER', 'DELEGATION_DELEGATOR_ISSUER', 'DELEGATION_CLI_ISSUER'];
  const verifierSettings = ['PUBLIC_ORIGIN', 'DELEGATION_AUDIENCE'];
  const slots = ['DELEGATION_TRUSTED_ISSUER_A', 'DELEGATION_TRUSTED_ISSUER_B'];
  const binding = store(() => keys[0]!.secret);
  const valid: ProductionEnvironment = { ...issuing(binding), ...verifying(trust(0), trust(1)) };
  const bad = fc.constantFrom<unknown>('', ' ', ' urn:x', '\ud800', 1, null, {});
  const badSlot = fc.oneof(bad, fc.constantFrom<unknown>('[]', '{}', 'null', '{"issuer":"urn:da"}', '{"issuer":"","publicKey":"x"}',
    '{"issuer":"urn:da","publicKey":"x","privateKey":"x"}'));
  const broken = fc.record(Object.fromEntries([
    ...[...authoritySettings, ...verifierSettings].map(name => [name, fc.oneof(fc.constant(undefined), bad)]),
    ...slots.map(name => [name, badSlot]), ['DELEGATION_ISSUER_PRIVATE_KEY_STORE', bad],
  ]) as Record<string, fc.Arbitrary<unknown>>, { requiredKeys: [] });
  await fc.assert(fc.property(broken, changes => {
    const { authority, verifier, applicationWindowSeconds } = productionDependencies({ ...valid, ...changes });
    expect(Number.isSafeInteger(applicationWindowSeconds)).toBe(false);
    expect(authority !== undefined).toBe(!authoritySettings.some(name => name in changes));
    expect(verifier !== undefined).toBe(![...verifierSettings, ...slots].some(name => name in changes));
    // No deployment target is configured.
    if (authority) expect(authority.approvalRequired(read)).toBeUndefined();
    if (verifier) expect([verifier.providers.size, verifier.holds({ type: 't', value: 'v' })]).toEqual([0, undefined]);
  }), { examples: [[{}]] });
  expect(productionDependencies({ ...valid, DELEGATION_CLI_ISSUER: 'urn:humans' })).not.toHaveProperty('authority');
  for (const value of ['http://broker.example', `${origin}/`, `${origin}/path`]) {
    expect(productionDependencies({ ...valid, PUBLIC_ORIGIN: value })).not.toHaveProperty('verifier');
  }
  // The DA's own settings, its key included, establish no trust.
  expect(productionDependencies({ ...valid, ...verifying() }).verifier!.trusted).toEqual([]);
  expect(binding.get).not.toHaveBeenCalled();
});

it('requires an explicit GitHub repository ceiling and confines binding conditions to GitHub', () => {
  const settings = (id: unknown) => productionDependencies({ ...verifying(trust(0)),
    DB: { prepare() { throw new Error('configuration must not query the DA'); } },
    DELEGATION_GITHUB_READ_REPOSITORY_ID: id }).verifier!;
  for (const invalid of [undefined, '', '0', '-1', '01', '1,2', '9007199254740992', 1]) {
    expect(settings(invalid).providers.size).toBe(0);
  }
  const verifier = settings('31');
  expect([...verifier.providers.keys()]).toEqual(['github']);
  const binding = { type: 'github:installation-binding', value: 'binding' };
  expect(verifier.holds(binding, 'github')).toBe(true);
  expect(verifier.holds(binding, 'other')).toBeUndefined();
});

it('accepts a signature exactly while its key is in a slot for this issuer, through any rotation', async () => {
  const slot = fc.option(fc.record({ key: fc.constantFrom(0, 1), issuer: fc.constantFrom(da, da, 'urn:other') }), { nil: undefined });
  // One key for two entries is refused as a whole.
  const slots = fc.tuple(slot, slot).filter(([a, b]) => !a || !b || a.key !== b.key);
  const signed = await Promise.all(keys.map(({ secret }) => productionDependencies(issuing(store(() => secret))).authority!.sign(assertion)));
  await fc.assert(fc.asyncProperty(slots, async trusted => {
    const verifier = productionDependencies(verifying(...trusted.map(entry => entry && trust(entry.key, entry.issuer)))).verifier!;
    const verify = await createAssertionVerifier(verifier.audience, verifier.trusted);
    for (const key of [0, 1]) {
      const accepted = trusted.some(entry => entry?.key === key && entry.issuer === da);
      expect(await verify(signed[key]!)).toEqual(accepted ? assertion : null);
    }
  }));
});

it('never signs with an unusable key, nor shows it in the error', async () => {
  const [first, second] = keys.map(({ secret }) => JSON.parse(secret) as Record<string, string>);
  const values: (() => unknown)[] = [() => undefined, () => '', () => 'synthetic-secret', () => 'null', () => '[]',
    () => JSON.stringify({ ...first, pub: second!.pub }), () => JSON.stringify({ ...first, alg: 'ML-DSA-87' }),
    () => JSON.stringify({ ...first, priv: undefined }), () => { throw new Error('synthetic-secret'); }];
  for (const binding of [undefined, null, keys[0]!.secret, {}, ...values.map(store)]) {
    const env = { ...issuing(binding), DELEGATION_ISSUER_PRIVATE_KEY: keys[0]!.secret };
    await expect(productionDependencies(env).authority!.sign(assertion)).rejects.toThrow(/^Delegation issuer key is unavailable$/);
  }
});

it('connects both sides through the Worker settings and reads the key only to sign', async () => {
  const now = Math.floor(Date.now() / 1000), db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('owner', 'https://op.test', 'owner');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'owner', 'cli', ${now + 900});`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', 'owner', 'console', ?, ?)").run(now + 900, await hashCredential(token));
  db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
    .run(JSON.stringify(workload.publicJwk), workload.keyId, now + 900);
  const adapter = sqliteAdapter(db);
  const database: StoreDatabase = { prepare: sql => adapter.prepare(sql), async batch(statements) {
    db.exec('BEGIN');
    try { for (const s of statements) await s.all(); db.exec('COMMIT'); } catch (error) { db.exec('ROLLBACK'); throw error; }
  } };
  const basis = new AssertionBasisStore(database), actor = { humanId: 'owner', sessionId: 'console' };
  const management = new ManagementStore(database);
  const permission = { rprv: 'github', resource: 'github:repository:31', operation: 'github:contents:read' };
  db.exec(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
    VALUES ('installed', 1, 2, 'owner', 'confirmed', ${now})`);
  const conditions = [{ type: 'github:installation-binding', value: 'installed' }];
  let secret: string | undefined;
  const binding = store(() => secret);
  const base = { DB: database, PUBLIC_ORIGIN: origin, SIGNATURE_CLOCK_SKEW_SECONDS: '0', SIGNATURE_MAX_VALIDITY_SECONDS: '60',
    DELEGATION_ACCEPTANCE_SECONDS: '600',
    OIDC_ISSUER: 'https://issuer.example', OIDC_CLIENT_ID: 'client', OIDC_CLIENT_SECRET_STORE: store(() => 'synthetic'), OIDC_HOSTED_DOMAIN: 'example.test',
    OIDC_ALGORITHMS: 'RS256', CONSOLE_SESSION_LIFETIME_SECONDS: '600', CONSOLE_LOGIN_LIFETIME_SECONDS: '300' };
  const env = { ...base, ...issuing(binding), ...verifying(trust(1), trust(0)), DELEGATION_GITHUB_READ_REPOSITORY_ID: '31' };
  const permissionSetId = await management.save('s'.repeat(43), actor.humanId, actor.sessionId, { kind: 'set_create', name: 'Read', description: '',
    permissions: [{ provider: 'github', resource: permission.resource, operation: permission.operation }] }, now);
  await management.save('p'.repeat(43), actor.humanId, actor.sessionId, { kind: 'policy_create', name: 'Review', description: '',
    condition: { kind: 'cli-session', sessionId: 'ws' }, permissionSetId, rule: 'ApprovalRequest', expiresAt: null }, now);

  let nonce = 0;
  const url = `${origin}/v1/requests`;
  const body = JSON.stringify({ applicationId: 'application', audience, expiresAt: now + 500, requests: [{ permission, conditions }], intent: null });
  const apply = async (settings: ProductionEnvironment) => worker.fetch(await workload.sign(Math.floor(Date.now() / 1000), { method: 'POST', url, body, nonce: `n-${nonce++}` }), settings);
  expect((await apply(base)).status).toBe(404);
  const pending = await apply(env);
  expect(pending.status).toBe(202);
  const { id } = await pending.json() as { id: string };
  await basis.decide(id, 'approved', actor, now);
  expect(binding.get).not.toHaveBeenCalled();
  expect((await apply(env)).status).toBe(503);
  expect(db.prepare('SELECT count(*) AS n FROM assertion_delegations').get()!.n).toBe(0);
  secret = keys[0]!.secret;
  const issued = await apply(env);
  expect(issued.status).toBe(200);
  const { assertions } = await issued.json() as { assertions: string[] };
  expect(binding.get).toHaveBeenCalledTimes(2);

  const at = Math.floor(Date.now() / 1000);
  const message = await signPresentation(endpoint, { recipient: { issuer: 'urn:sessions', subject: 'ws' }, permissions: [permission], assertions },
    workload.keys, { createdAt: at, expiresAt: at + 60 });
  const present = async (settings: ProductionEnvironment) => (await worker.fetch(new Request(endpoint, message), { ...base, ...settings })).status;
  const used = () => db.prepare('SELECT count(*) AS n FROM presentation_replays').get()!.n;
  expect(await present({})).toBe(404);
  // The key has not reached this verifier, was removed from it, or all trust was.
  for (const slots of [[trust(1)], [], [trust(0, 'urn:other')]]) expect(await present(verifying(...slots))).toBe(401);
  // Well-formed text that is no key, and one key given twice.
  for (const slots of [[JSON.stringify({ issuer: da, publicKey: 'x' }), trust(0)], [trust(0), trust(0)]]) expect(await present(verifying(...slots))).toBe(503);
  expect(used()).toBe(0);
  // Without a Provider the binding condition cannot be checked. With one, Metadata is still missing.
  expect(await present(verifying(trust(0)))).toBe(403);
  expect(await present({ ...verifying(trust(0)), DELEGATION_GITHUB_READ_REPOSITORY_ID: '31' })).toBe(403);
  expect(used()).toBe(1);
  expect(await present(env)).toBe(409);
  expect(db.prepare('SELECT count(*) AS n FROM verified_issuances').get()!.n).toBe(0);

  await worker.scheduled({ scheduledTime: now * 1000, cron: '', noRetry() {} } as ScheduledController, env);
  expect(binding.get).toHaveBeenCalledTimes(2);

  // Stopping the key stops new signatures only. What was issued is repeated until the basis is withdrawn.
  secret = undefined;
  expect(await (await apply(env)).json()).toEqual({ status: 'issued', assertions });
  const withdraw = async (settings: ProductionEnvironment) => (await worker.fetch(new Request(`${origin}/v1/console/requests/${id}/withdrawal`, {
    method: 'POST', headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json' }, body: '{}' }), settings)).status;
  const stopped = { ...env, DELEGATION_ACCEPTANCE_SECONDS: undefined };
  expect((await apply(stopped)).status).toBe(503);
  expect(await withdraw(stopped)).toBe(200);
  expect((await apply(env)).status).toBe(403);
  expect(binding.get).toHaveBeenCalledTimes(2);
});
