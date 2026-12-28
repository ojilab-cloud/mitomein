import { createHash } from 'node:crypto';
import { Miniflare } from 'miniflare';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { createBroker } from '../src/app.js';
import { createHypervGuestRegistrationVerifier, type HypervGuestChallenge, type HypervGuestTarget } from '../src/domain/hyperv-guest-registration.js';
import { HypervGuestEnrollmentStore } from '../src/store/hyperv-guest-enrollment.js';
import { HypervEnrollmentStore } from '../src/store/hyperv-enrollment.js';
import { HypervRegistry } from '../src/store/hyperv-registry.js';
import { ConsoleLoginStore, hashCredential, type ConsoleSession } from '../src/store/login.js';
import type { StoreDatabase } from '../src/store/index.js';
import { readMigrations, splitSql } from './support/migrations.js';

const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');

it('routes signed guest identity through one live Console challenge and atomically audits removal, re-registration, parent and session races in real D1', async () => {
  const mf = new Miniflare({ workers: [{ config: { name: 'guest-enrollment', compatibilityDate: '2026-10-01',
    manifest: { mainModule: 'empty.js', modules: { 'empty.js': { type: 'esm', contents: 'export default {};' } } },
    env: { DB: { type: 'd1', id: 'isolated-guest-enrollment' } },
  }, dev: { outboundService: { type: 'fetcher', handler() { throw Error('Outbound forbidden'); } } } }], host: '127.0.0.1', port: 0 });
  try {
    const d1 = await mf.getD1Database('DB'), db = d1 as unknown as D1Database;
    const persistence: StoreDatabase = db;
    for (const migration of readMigrations()) await d1.batch(splitSql(migration).map(sql => d1.prepare(sql)));
    await d1.prepare("INSERT INTO humans VALUES ('owner','https://op.test','subject')").run();
    let now = 1000;
    const session = { id: 'console', humanId: 'owner', expiresAt: 2000 };
    const token = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const other = { ...session, id: 'other-console' };
    const sessions = new ConsoleLoginStore(db);
    await sessions.createSession(session, await hashCredential(token));
    await sessions.createSession(other, '2'.repeat(64));
    const hostKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const point = base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', hostKey.publicKey)));
    // The only pre-established identity fixture is a registered owner host.
    const host = crypto.randomUUID();
    await d1.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').bind(host, session.humanId, point, now).run();
    const guestKey = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
    const pub = (await crypto.subtle.exportKey('jwk', guestKey.publicKey) as JsonWebKey & { pub: string }).pub;
    const thumbprint = await jwkThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub });
    const target: HypervGuestTarget = { host, vm: 'vm-id', uid: 1000, workload: 'workload', thumbprint };
    const origin = 'https://console.test';
    const unavailable = async () => ({ status: 'unavailable', reason: 'No mutation authority' } as const);
    const reader = new HypervRegistry(db, { verifyHost: unavailable, verifyGuest: unavailable, verifyRemoval: unavailable });
    function client(actor: ConsoleSession = session, database: StoreDatabase = db, commitClock: () => number = () => now) {
      const verifier = createHypervGuestRegistrationVerifier({ session: actor, origin, now: () => now,
        store: new HypervGuestEnrollmentStore(database), registry: reader });
      return { verifier, registry: new HypervRegistry(database, verifier, commitClock) };
    }
    const owner = client();
    const broker = createBroker({ database: db, now: () => now, consoleLogin: { issuer: 'https://op.test', clientId: 'broker',
      clientSecret: 'synthetic', hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin,
      sessionLifetimeSeconds: 600, loginLifetimeSeconds: 120 } });
    async function http(path: string, body?: unknown) {
      const response = await broker.fetch(new Request(`${origin}/v1/console/hyperv/guests${path}`, {
        headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json' },
        ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }) }));
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      return { status: response.status, body: await response.json() as unknown };
    }
    async function packet(t = target, actor = owner, lifetime = 60) {
      const c = await actor.verifier.challenge(t);
      expect(c).toBeDefined();
      return signed(c!, t, lifetime);
    }
    async function signed(c: HypervGuestChallenge, t: HypervGuestTarget, lifetime: number, parentKey = hostKey) {
      const payloadBytes = bytes(['mitomein-hyperv-guest-registration-v1', c.brokerOrigin, c.challenge,
        c.issuedAt, c.expiresAt, t.host, t.vm, t.uid, t.workload, pub]);
      const payload = base64urlEncode(payloadBytes);
      const signature = base64urlEncode(new Uint8Array(await crypto.subtle.sign('ML-DSA-65', guestKey.privateKey, payloadBytes)));
      const pop = { payload, signature, uid: t.uid, thumbprint };
      const popDigest = hash(bytes(['mitomein-hyperv-guest-pop-digest-v1', payload, signature]));
      const hostPayload = bytes(['mitomein-hyperv-guest-observation-v1', origin, t.host, t.vm, c.challenge,
        popDigest, now, Math.min(now + lifetime, c.expiresAt)]);
      const hostSignature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, parentKey.privateKey, hostPayload));
      return { target: { ...t }, challenge: c.challenge, issuedAt: c.issuedAt, expiresAt: c.expiresAt,
        pop, observation: { payload: hostPayload, signature: hostSignature }, confirmed: true };
    }
    const wire = (p: Awaited<ReturnType<typeof signed>>) => ({ ...p, observation: {
      payload: base64urlEncode(p.observation.payload), signature: base64urlEncode(p.observation.signature) } });
    const count = async (table: string) => (await d1.prepare(`SELECT count(*) AS n FROM ${table}`).all<{ n: number }>()).results[0]!.n;
    const remove = (id: string, who = owner) => who.registry.remove({ id, confirmed: true }, now);
    const pending = async () => count('hyperv_guest_challenges');
    const auditFailure = async (event = 'hyperv_guest_%') => d1.prepare(`CREATE TRIGGER reject_guest_audit BEFORE INSERT ON audit_events
      WHEN NEW.event LIKE '${event}' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`).run();
    const recoverAudit = async () => d1.prepare('DROP TRIGGER reject_guest_audit').run();

    expect(await owner.verifier.challenge({ ...target, uid: -1 })).toBeUndefined();
    expect(await owner.verifier.challenge({ ...target, host: crypto.randomUUID() })).toBeUndefined();
    const issued = await http('/challenges', target);
    expect(issued).toEqual({ status: 201, body: { brokerOrigin: origin, issuedAt: 1000, expiresAt: 1300,
      challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) } });
    const good = await signed(issued.body as HypervGuestChallenge, target, 60);
    for (const bad of [{ ...good, confirmed: false }, { ...good, target: { ...target, uid: 1001 } },
      { ...good, target: { ...target, thumbprint: 'A'.repeat(43) } },
      { ...good, observation: { ...good.observation, signature: new Uint8Array(64) } }]) {
      expect(await owner.registry.registerGuest(bad, now)).toBeNull();
    }
    expect(await client(other).registry.registerGuest(good, now)).toBeNull();
    expect(await client(session, { prepare: sql => db.prepare(sql) }).registry.registerGuest(good, now)).toBeNull();
    expect(await new HypervRegistry(db, owner.verifier).registerGuest(good, now)).toBeNull();
    expect(await reader.registerGuest(good, now)).toBeNull();
    const otherParentKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const otherParentPoint = base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', otherParentKey.publicKey)));
    const otherParent = crypto.randomUUID();
    await d1.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').bind(otherParent, session.humanId, otherParentPoint, now).run();
    // Both proofs are valid for the claimed target; only the challenge's fixed target can reject them.
    for (const [claimed, parentKey] of [[{ ...target, vm: 'other-vm' }, hostKey],
      [{ ...target, host: otherParent }, otherParentKey]] as const) {
      const retargeted = await signed({ ...good, brokerOrigin: origin }, claimed, 60, parentKey);
      expect(await owner.registry.registerGuest(retargeted, now)).toBeNull();
      expect(await count('hyperv_guests')).toBe(0);
      expect(await pending()).toBe(1);
    }
    // The rejected attempts must leave the original confirmation usable, exactly once.
    const simultaneous = await Promise.all(Array.from({ length: 4 }, () => http('', wire(good))));
    expect(simultaneous.map(response => response.status).sort()).toEqual([201, 409, 409, 409]);
    const { id } = simultaneous.find(response => response.status === 201)!.body as { id: string };
    const listed = { id, host, vm: 'vm-id', uid: '1000', workload: 'workload', thumbprint,
      createdAt: 1000, revokedAt: null, hostRevokedAt: null };
    expect(await http('')).toEqual({ status: 200, body: { guests: [listed] } });
    expect(await pending()).toBe(0);
    expect((await reader.resolveGuest('owner', host, id))).toMatchObject({ status: 'verified', value: { osUser: '1000', vm: 'vm-id', presenterKeyRef: thumbprint } });
    const actions = (await d1.prepare('SELECT * FROM hyperv_guest_actions').all()).results;
    expect(actions).toEqual([expect.objectContaining({ guest_id: id, human_id: 'owner', human_session_id: 'console',
      kind: 'register', pop_digest: hash(bytes(['mitomein-hyperv-guest-pop-digest-v1', good.pop.payload, good.pop.signature])),
      valid_until: 1060, confirmation_version: 'guest-fingerprint-pop-observation-v1' })]);
    for (const secret of [good.challenge, good.pop.payload, good.pop.signature, thumbprint, pub]) expect(JSON.stringify(actions)).not.toContain(secret);
    await expect(d1.prepare('INSERT OR REPLACE INTO hyperv_guest_actions SELECT * FROM hyperv_guest_actions').run()).rejects.toThrow();
    await expect(d1.prepare('DELETE FROM hyperv_guest_actions').run()).rejects.toThrow();
    await expect(d1.prepare("UPDATE hyperv_guest_actions SET target_digest = 'changed'").run()).rejects.toThrow();
    expect((await http('', wire(good))).status).toBe(409);
    const duplicate = await packet();
    expect(await owner.registry.registerGuest(duplicate, now)).toBeNull();
    expect(await pending()).toBe(1);
    await auditFailure();
    expect(await remove(id)).toBe(false);
    expect(await pending()).toBe(1);
    expect((await reader.resolveGuest('owner', host, id)).status).toBe('verified');
    await recoverAudit();
    expect((await http('/removals', { id, confirmed: false })).status).toBe(409);
    expect(await http('/removals', { id, confirmed: true })).toEqual({ status: 200, body: { id, revoked: true } });
    expect(await pending()).toBe(0);
    expect((await http('/removals', { id, confirmed: true })).status).toBe(409);
    expect(await http('')).toEqual({ status: 200, body: { guests: [{ ...listed, revokedAt: 1000 }] } });
    expect((await http('', wire(duplicate))).status).toBe(409);
    const replacement = await packet();
    await auditFailure();
    expect(await owner.registry.registerGuest(replacement, now)).toBeNull();
    expect(await count('hyperv_guests')).toBe(1);
    expect(await pending()).toBe(1);
    await recoverAudit();
    const nextId = await owner.registry.registerGuest(replacement, now);
    expect(nextId).not.toBeNull(); expect(nextId).not.toBe(id);
    expect((await reader.resolveGuest('owner', host, id)).status).toBe('unavailable');

    // Every proof has its own shorter observation deadline, including SQL's final check.
    expect(await remove(nextId!)).toBe(true);
    const timed = await packet();
    expect(await client(session, db, () => 1060).registry.registerGuest(timed, now)).toBeNull();
    const verified = await owner.verifier.verifyGuest(timed);
    expect(verified.status).toBe('verified');
    if (verified.status !== 'verified') throw Error('Expected real verified proof');
    await expect(new HypervGuestEnrollmentStore(db).register(crypto.randomUUID(), verified.value, thumbprint,
      verified.value.confirmation, 1060)).rejects.toThrow();
    expect(await count('hyperv_guests')).toBe(2);
    const timedId = await owner.registry.registerGuest(timed, now);
    expect(timedId).not.toBeNull();
    expect(await client(session, db, () => 2000).registry.remove({ id: timedId, confirmed: true }, now)).toBe(false);
    await expect(new HypervGuestEnrollmentStore(db).remove(timedId!, 'owner', { sessionId: session.id, checkedAt: now, validUntil: 2000 }, 2000)).rejects.toThrow();
    expect(await remove(timedId!)).toBe(true);

    // A live verification cannot bypass revocation at the atomic batch boundary.
    const revokeAtCommit: StoreDatabase = { prepare: sql => db.prepare(sql), async batch(statements) {
      await d1.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'other-console'").bind(now).run();
      return persistence.batch!(statements);
    } };
    const sessionRace = await packet(target, client(other));
    expect(await client(other, revokeAtCommit).registry.registerGuest(sessionRace, now)).toBeNull();
    expect(await count('hyperv_guests')).toBe(3);
    expect(await client(other).verifier.challenge(target)).toBeUndefined();
    const parentPending = await packet();
    await auditFailure('hyperv_host_remove');
    await expect(new HypervEnrollmentStore(db).remove(host, 'owner', { sessionId: session.id }, now)).rejects.toThrow();
    expect(await pending()).toBeGreaterThan(0);
    await recoverAudit();
    const removeParentAtCommit: StoreDatabase = { prepare: sql => db.prepare(sql), async batch(statements) {
      await new HypervEnrollmentStore(db).remove(host, 'owner', { sessionId: session.id }, now);
      return persistence.batch!(statements);
    } };
    expect(await client(session, removeParentAtCommit).registry.registerGuest(parentPending, now)).toBeNull();
    expect(await pending()).toBe(0);
    expect(await count('hyperv_guests')).toBe(3);
    expect(await owner.registry.registerGuest(parentPending, now)).toBeNull();
    const newHost = crypto.randomUUID();
    await d1.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').bind(newHost, 'owner', point, now).run();
    expect(await owner.registry.registerGuest({ ...parentPending, target: { ...target, host: newHost } }, now)).toBeNull();
    const newHostPacket = await packet({ ...target, host: newHost });
    const newHostGuest = await owner.registry.registerGuest(newHostPacket, now);
    expect(newHostGuest).not.toBeNull();
    await expect(new HypervGuestEnrollmentStore(db).remove(newHostGuest!, 'owner',
      { sessionId: other.id, checkedAt: now, validUntil: 2000 }, now)).rejects.toThrow();
    expect((await reader.resolveGuest('owner', newHost, newHostGuest!)).status).toBe('verified');
    expect((await reader.resolveGuest('owner', host, id)).status).toBe('unavailable');
    const waiting = await packet({ ...target, host: newHost });
    const competing = await Promise.all([
      new HypervEnrollmentStore(db).remove(newHost, 'owner', { sessionId: session.id }, now),
      owner.registry.registerGuest(waiting, now),
    ]);
    expect((await reader.resolveGuest('owner', newHost, newHostGuest!)).status).toBe('unavailable');
    if (competing[1]) expect((await reader.resolveGuest('owner', newHost, competing[1])).status).toBe('unavailable');
    expect(await pending()).toBe(0);

    // Session deadline constrains challenge lifetime; old and forged session contexts fail closed.
    now = 1990;
    const lastHost = crypto.randomUUID();
    await d1.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').bind(lastHost, 'owner', point, now).run();
    const short = await owner.verifier.challenge({ ...target, host: lastHost });
    expect(short?.expiresAt).toBe(2000);
    const stale = await signed(short!, { ...target, host: lastHost }, 60);
    now = 2000;
    expect(await owner.registry.registerGuest(stale, now)).toBeNull();
    expect(await owner.verifier.challenge(target)).toBeUndefined();
    expect(await client({ ...session, humanId: 'other' }).verifier.challenge({ ...target, host: lastHost })).toBeUndefined();
    expect(await client({ ...session, expiresAt: 3000 }).verifier.challenge({ ...target, host: lastHost })).toBeUndefined();
    for (const table of ['workload_sessions', 'delegation_policies', 'grants', 'issuances']) expect(await count(table)).toBe(0);
  } finally { await mf.dispose(); }
}, 30000);
