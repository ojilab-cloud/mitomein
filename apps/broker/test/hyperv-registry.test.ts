import { Miniflare } from 'miniflare';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { HypervRegistry, type HypervGuestEnrollment, type HypervHostEnrollment, type HypervRegistrationVerifier, type HypervRemoval } from '../src/store/hyperv-registry.js';
import type { Evidence } from '../src/domain/policy.js';
import { readMigrations, schemaQuery, splitSql } from './support/migrations.js';
import { HypervEnrollmentStore } from '../src/store/hyperv-enrollment.js';
import { HypervGuestEnrollmentStore } from '../src/store/hyperv-guest-enrollment.js';
import { ConsoleLoginStore } from '../src/store/login.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const unavailable = <T>(): Evidence<T> => ({ status: 'unavailable', reason: 'Not approved' });

it('keeps existing D1 data/schema and resolves only live, approved identity/key registrations', async () => {
  const mf = new Miniflare({
    workers: [{ config: { name: 'hyperv-registry', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'empty.js', modules: { 'empty.js': { type: 'esm', contents: 'export default {};' } } },
      env: { DB: { type: 'd1', id: 'isolated-hyperv-registry' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  try {
    const db = await mf.getD1Database('DB');
    const migrations = readMigrations();
    for (const migration of migrations.slice(0, 12)) await db.batch(splitSql(migration).map(sql => db.prepare(sql)));
    await db.prepare("INSERT INTO humans VALUES ('owner', 'https://op.test', 'subject')").run();
    await db.prepare(`INSERT INTO permission_sets VALUES ('existing-set', 'owner', 'Existing', '', '[{"resource":"repository:1","operation":"read"}]', 1, NULL)`).run();
    const before = await db.prepare(schemaQuery).all();
    for (const migration of migrations.slice(12)) await db.batch(splitSql(migration).map(sql => db.prepare(sql)));
    const after = await db.prepare(schemaQuery).all<{ name: string }>();
    expect(after.results.filter(r => !r.name.startsWith('hyperv_'))).toEqual(before.results);
    expect((await db.prepare("SELECT name FROM permission_sets WHERE id = 'existing-set'").all()).results).toEqual([{ name: 'Existing' }]);

    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const guestPair = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
    const exported = await crypto.subtle.exportKey('jwk', guestPair.publicKey);
    const publicJwk = { kty: 'AKP', alg: 'ML-DSA-65', pub: (exported as JsonWebKey & { pub: string }).pub } as const;
    const hosts = new Map<string, HypervHostEnrollment>();
    const guests = new Map<string, HypervGuestEnrollment>();
    const removals = new Map<string, HypervRemoval>();
    const verifier: HypervRegistrationVerifier = {
      async verifyHost(c) { return typeof c === 'string' && hosts.has(c) ? verified(hosts.get(c)!) : unavailable(); },
      async verifyGuest(c) { return typeof c === 'string' && guests.has(c) ? verified(guests.get(c)!) : unavailable(); },
      async verifyRemoval(c) { return typeof c === 'string' && removals.has(c) ? verified(removals.get(c)!) : unavailable(); },
    };
    let registrationNow = 1;
    const registry = new HypervRegistry(db as unknown as D1Database, verifier, () => registrationNow);
    const sessionId = 'synthetic-console';
    await new ConsoleLoginStore(db as unknown as D1Database).createSession(
      { id: sessionId, humanId: 'owner', expiresAt: 1000 }, '0'.repeat(64));
    const confirmation = async () => {
      const challengeHash = crypto.randomUUID().replaceAll('-', '').repeat(2);
      await new HypervEnrollmentStore(db as unknown as D1Database).challenge(challengeHash, 'owner', sessionId, 1, 301);
      return { sessionId, challengeHash, payloadDigest: '1'.repeat(64) };
    };
    const approved = { humanId: 'owner', publicKey, humanConfirmedHostTpmReport: true, confirmation: await confirmation() } as const;
    hosts.set('approved-host', approved);
    hosts.set('wrong-owner', { ...approved, humanId: 'other' });
    hosts.set('not-tpm', Object.assign(structuredClone(approved), { humanConfirmedHostTpmReport: false }));
    hosts.set('invalid-point', { ...approved, publicKey: new Uint8Array(65).fill(4) });
    expect(await registry.registerHost('not-tpm', 1)).toBeNull();
    expect(await registry.registerHost('invalid-point', 1)).toBeNull();
    expect(await registry.registerHost('unapproved', 1)).toBeNull();
    expect(await registry.registerHost('wrong-owner', 1)).toBeNull();
    const competing = await Promise.all(Array.from({ length: 4 }, () => registry.registerHost('approved-host', 1)));
    expect(competing.filter(Boolean)).toHaveLength(1);
    const host = competing.find(id => id !== null)!;
    expect(await registry.resolveHost('owner', host)).toEqual(verified({ humanId: 'owner', host, publicKey }));
    expect((await registry.resolveHost('other', host)).status).toBe('unavailable');
    // Synthetic authority fixture only; the enrollment test exercises real signatures.
    const guestConfirmation = async (parent: string) => {
      const challengeHash = crypto.randomUUID().replaceAll('-', '').repeat(2), targetDigest = '2'.repeat(64);
      await new HypervGuestEnrollmentStore(db as unknown as D1Database).challenge(challengeHash, 'owner', sessionId, parent, targetDigest, registrationNow, registrationNow + 300);
      return { sessionId, challengeHash, targetDigest, popDigest: '3'.repeat(64), observationDigest: '4'.repeat(64), checkedAt: registrationNow, validUntil: registrationNow + 300 };
    };
    registrationNow = 2;
    const guestIdentity = { humanId: 'owner', host, vm: 'vm-id', osUser: 'uid:1000', workload: 'workload', publicJwk };
    guests.set('approved-guest', { ...guestIdentity, confirmation: await guestConfirmation(host) });
    guests.set('wrong-guest-owner', { ...guests.get('approved-guest')!, humanId: 'other' });
    expect(await registry.registerGuest('unapproved', 2)).toBeNull();
    expect(await registry.registerGuest('wrong-guest-owner', 2)).toBeNull();
    guests.set('malformed-key', { ...guests.get('approved-guest')!, publicJwk: { ...publicJwk, pub: base64urlEncode(new Uint8Array(32)) } });
    expect(await registry.registerGuest('malformed-key', 2)).toBeNull();
    const guest = await registry.registerGuest('approved-guest', 2);
    expect(guest).not.toBeNull();
    expect(await registry.registerGuest('approved-guest', 2)).toBeNull();
    await expect(db.prepare(`INSERT OR REPLACE INTO hyperv_guests
      SELECT 'changed', host_id, 'other-vm', os_user, workload, public_jwk, thumbprint, created_at, NULL
      FROM hyperv_guests WHERE id = ?`).bind(guest).run()).rejects.toThrow();
    const resolved = await registry.resolveGuest('owner', host, guest!);
    expect(resolved).toEqual(verified({ ...guestIdentity, id: guest, presenterKeyRef: await jwkThumbprint(publicJwk) }));
    expect((await registry.resolveGuest('other', host, guest!)).status).toBe('unavailable');
    removals.set('wrong-removal', { kind: 'host', humanId: 'other', id: host, confirmation: { sessionId } });
    removals.set('remove-host', { kind: 'host', humanId: 'owner', id: host, confirmation: { sessionId } });
    expect(await registry.remove('unapproved', 3)).toBe(false);
    expect(await registry.remove('wrong-removal', 3)).toBe(false);
    registrationNow = 3;
    guests.set('racing-guest', { ...guests.get('approved-guest')!, workload: 'racing-workload',
      publicJwk: { ...publicJwk, pub: base64urlEncode(new Uint8Array(1952).fill(8)) }, confirmation: await guestConfirmation(host) });
    const otherClient = HypervRegistry.fromD1(db as unknown as D1Database, verifier);
    const [removed, racing] = await Promise.all([otherClient.remove('remove-host', 3), registry.registerGuest('racing-guest', 3)]);
    expect(removed).toBe(true);
    await expect(db.prepare(`INSERT OR REPLACE INTO hyperv_hosts
      SELECT id, human_id, public_key, created_at, NULL FROM hyperv_hosts WHERE id = ?`).bind(host).run()).rejects.toThrow();
    if (racing) expect((await registry.resolveGuest('owner', host, racing)).status).toBe('unavailable');
    expect((await registry.resolveHost('owner', host)).status).toBe('unavailable');
    expect((await registry.resolveGuest('owner', host, guest!)).status).toBe('unavailable');
    expect(await registry.registerGuest('approved-guest', 4)).toBeNull();
    expect(await registry.remove('remove-host', 4)).toBe(false);

    registrationNow = 4;
    hosts.set('approved-host', { ...approved, confirmation: await confirmation() });
    const newHost = await registry.registerHost('approved-host', 4);
    expect(newHost).not.toBeNull();
    expect(newHost).not.toBe(host);
    registrationNow = 5;
    guests.set('new-guest', { ...guests.get('approved-guest')!, host: newHost!, confirmation: await guestConfirmation(newHost!) });
    const newGuest = await registry.registerGuest('new-guest', 5);
    expect(newGuest).not.toBeNull();
    expect(newGuest).not.toBe(guest);
    expect((await registry.resolveGuest('owner', newHost!, guest!)).status).toBe('unavailable');
    registrationNow = 6;
    removals.set('remove-guest', { kind: 'guest', humanId: 'owner', id: newGuest!, confirmation: { sessionId, checkedAt: 6, validUntil: 1000 } });
    expect(await registry.remove('remove-guest', 6)).toBe(true);
    expect((await registry.resolveGuest('owner', newHost!, newGuest!)).status).toBe('unavailable');
    registrationNow = 7;
    guests.set('new-guest', { ...guests.get('new-guest')!, confirmation: await guestConfirmation(newHost!) });
    const replacement = await registry.registerGuest('new-guest', 7);
    expect(replacement).not.toBeNull();
    expect(replacement).not.toBe(newGuest);
    expect((await registry.resolveGuest('owner', newHost!, newGuest!)).status).toBe('unavailable');
    await expect(db.prepare('UPDATE hyperv_hosts SET revoked_at = NULL WHERE id = ?').bind(host).run()).rejects.toThrow();
    await expect(db.prepare('DELETE FROM hyperv_guests WHERE id = ?').bind(guest).run()).rejects.toThrow();
    expect((await db.prepare('SELECT count(*) AS n FROM delegation_policies').all()).results).toEqual([{ n: 0 }]);
  } finally { await mf.dispose(); }
});
