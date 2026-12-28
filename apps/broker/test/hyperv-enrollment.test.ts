import { Miniflare } from 'miniflare';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { createConsoleHypervHostHandlers } from '../src/http/console-hyperv-hosts.js';
import { HYPERV_PROTECTION_REPORT, HYPERV_REGISTRATION_DOMAIN, hypervDigest } from '../src/domain/hyperv-registration.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import type { StoreDatabase } from '../src/store/index.js';
import { readMigrations, splitSql } from './support/migrations.js';

it('binds physical confirmation and possession to one live Console challenge and atomically audits registration/removal', async () => {
  const mf = new Miniflare({
    workers: [{ config: { name: 'hyperv-enrollment', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'empty.js', modules: { 'empty.js': { type: 'esm', contents: 'export default {};' } } },
      env: { DB: { type: 'd1', id: 'isolated-hyperv-enrollment' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  try {
    const d1 = await mf.getD1Database('DB'), db = d1 as unknown as D1Database;
    for (const migration of readMigrations()) await d1.batch(splitSql(migration).map(sql => d1.prepare(sql)));
    await d1.prepare("INSERT INTO humans VALUES ('owner','https://op.test','subject')").run();
    const origin = 'https://console.example';
    const config: ConsoleLoginConfig = { issuer: 'https://op.test', clientId: 'broker', clientSecret: 'synthetic',
      hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 600, loginLifetimeSeconds: 120 };
    let now = 1000;
    const token = base64urlEncode(crypto.getRandomValues(new Uint8Array(32))), otherToken = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const sessions = new ConsoleLoginStore(db);
    await sessions.createSession({ id: 'console', humanId: 'owner', expiresAt: 2000 }, await hashCredential(token));
    await sessions.createSession({ id: 'other-console', humanId: 'owner', expiresAt: 2000 }, await hashCredential(otherToken));
    const handlers = createConsoleHypervHostHandlers({ database: db, config, now: () => now });
    const request = (body: unknown, credential = token, suppliedOrigin = origin) => new Request(`${origin}/v1/console/hyperv/hosts`, {
      method: 'POST', headers: { Cookie: `__Host-mitomein-session=${credential}`, Origin: suppliedOrigin, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const list = () => handlers.hosts(new Request(`${origin}/v1/console/hyperv/hosts`, { headers: { Cookie: `__Host-mitomein-session=${token}` } }));
    expect((await handlers.challenge(request({}, token, 'https://other.test'))).status).toBe(403);
    expect((await handlers.challenge(request({}, 'A'.repeat(43)))).status).toBe(401);
    const challenge = async () => {
      const response = await handlers.challenge(request({}));
      expect(response.status).toBe(201);
      return await response.json() as { challenge: string; issuedAt: number; expiresAt: number };
    };
    const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const point = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey));
    const fingerprint = await hypervDigest(point);
    async function packet(c: Awaited<ReturnType<typeof challenge>>, overrides: { domain?: string; report?: unknown; origin?: string } = {}, signingKey = key) {
      const publicPoint = new Uint8Array(await crypto.subtle.exportKey('raw', signingKey.publicKey));
      const payload = new TextEncoder().encode(JSON.stringify([overrides.domain ?? HYPERV_REGISTRATION_DOMAIN,
        overrides.origin ?? origin, c.challenge, c.issuedAt, c.expiresAt, base64urlEncode(publicPoint), overrides.report ?? HYPERV_PROTECTION_REPORT]));
      return { payload: base64urlEncode(payload), signature: base64urlEncode(new Uint8Array(await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' }, signingKey.privateKey, payload))), fingerprint: await hypervDigest(publicPoint), confirmedPhysicalTpm: true };
    }
    const c = await challenge(), good = await packet(c);
    for (const bad of [
      { ...good, confirmedPhysicalTpm: false }, { ...good, fingerprint: '0'.repeat(64) },
      { ...good, signature: base64urlEncode(new Uint8Array(64)) },
      await packet(c, { domain: 'mitomein-hyperv-host-evidence-v1' }),
      await packet(c, { origin: 'https://other.test' }), await packet(c, { report: [...HYPERV_PROTECTION_REPORT, 'extra'] }),
      await packet(c, { report: ['windows-pcp-tpm2-v1', 'Microsoft Platform Crypto Provider', false, 2, true, true, 0, 2, true] }),
    ]) expect((await handlers.register(request(bad))).status).toBe(409);
    expect((await handlers.register(request(good, otherToken))).status).toBe(409);
    const concurrent = await Promise.all(Array.from({ length: 4 }, () => handlers.register(request(good))));
    expect(concurrent.map(r => r.status).sort()).toEqual([201, 409, 409, 409]);
    const id = (await concurrent.find(r => r.status === 201)!.json() as { id: string }).id;
    expect(await (await list()).json()).toEqual({ hosts: [{ id, fingerprint, createdAt: now, revokedAt: null }] });
    const actions = await d1.prepare('SELECT * FROM hyperv_registration_actions').all();
    expect(actions.results).toEqual([expect.objectContaining({ host_id: id, human_id: 'owner', human_session_id: 'console',
      kind: 'register', confirmation_version: 'physical-tpm-fingerprint-v1' })]);
    for (const secret of [token, otherToken, c.challenge, good.payload, good.signature, base64urlEncode(point)]) {
      expect(JSON.stringify(actions.results)).not.toContain(secret);
    }
    await expect(d1.prepare(`INSERT OR REPLACE INTO hyperv_registration_actions SELECT * FROM hyperv_registration_actions`).run()).rejects.toThrow();
    const duplicate = await packet(await challenge());
    expect((await handlers.register(request(duplicate))).status).toBe(409);
    expect((await handlers.remove(request({ id, confirmed: false }))).status).toBe(409);
    expect((await handlers.remove(request({ id: crypto.randomUUID(), confirmed: true }))).status).toBe(409);
    await d1.prepare(`CREATE TRIGGER reject_hyperv_audit BEFORE INSERT ON audit_events
      WHEN NEW.event LIKE 'hyperv_host_%' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`).run();
    expect((await handlers.remove(request({ id, confirmed: true }))).status).toBe(409);
    expect(await (await list()).json()).toEqual({ hosts: [expect.objectContaining({ id, revokedAt: null })] });
    await d1.prepare('DROP TRIGGER reject_hyperv_audit').run();
    now++;
    expect((await handlers.remove(request({ id, confirmed: true }))).status).toBe(200);
    expect((await handlers.register(request(good))).status).toBe(409);
    // A packet rejected as a duplicate before removal cannot recreate the key afterward.
    expect((await handlers.register(request(duplicate))).status).toBe(409);
    expect((await handlers.remove(request({ id, confirmed: true }))).status).toBe(409);
    const next = await packet(await challenge());
    await d1.prepare(`CREATE TRIGGER reject_hyperv_audit BEFORE INSERT ON audit_events
      WHEN NEW.event LIKE 'hyperv_host_%' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`).run();
    expect((await handlers.register(request(next))).status).toBe(409);
    expect((await d1.prepare('SELECT count(*) AS n FROM hyperv_hosts').all()).results).toEqual([{ n: 1 }]);
    await d1.prepare('DROP TRIGGER reject_hyperv_audit').run();
    const replacement = await handlers.register(request(next));
    expect(replacement.status).toBe(201);
    const replacementId = (await replacement.json() as { id: string }).id;
    expect(replacementId).not.toBe(id);
    expect((await handlers.remove(request({ id: replacementId, confirmed: true }))).status).toBe(200);
    const sharedChallenge = await challenge();
    const alternateKeys = await Promise.all(Array.from({ length: 3 }, () =>
      crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])));
    const alternatePackets = await Promise.all(alternateKeys.map(k => packet(sharedChallenge, {}, k)));
    const singleUse = await Promise.all(alternatePackets.slice(0, 2).map(p => handlers.register(request(p))));
    expect(singleUse.map(r => r.status).sort()).toEqual([201, 409]);
    expect((await handlers.register(request(alternatePackets[2]))).status).toBe(409);
    const singleUseId = (await singleUse.find(r => r.status === 201)!.json() as { id: string }).id;
    expect((await handlers.remove(request({ id: singleUseId, confirmed: true }))).status).toBe(200);
    const stale = await packet(await challenge());
    let clockReads = 0;
    const delayed = createConsoleHypervHostHandlers({ database: db, config, now: () => now + (clockReads++ === 0 ? 0 : 300) });
    expect((await delayed.register(request(stale))).status).toBe(409);
    now += 300;
    expect((await handlers.register(request(stale))).status).toBe(409);
    const revokedSession = await packet(await challenge());
    const adapter: StoreDatabase = db;
    const racing = createConsoleHypervHostHandlers({ config, now: () => now, database: {
      prepare: sql => adapter.prepare(sql),
      async batch(statements) {
        await d1.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'console'").bind(now).run();
        return adapter.batch!(statements);
      },
    } });
    expect((await racing.register(request(revokedSession))).status).toBe(409);
    expect((await d1.prepare('SELECT count(*) AS n FROM hyperv_hosts').all()).results).toEqual([{ n: 3 }]);
    expect((await handlers.register(request(revokedSession))).status).toBe(401);
    expect((await list()).status).toBe(401);
    expect((await d1.prepare('SELECT count(*) AS n FROM delegation_policies').all()).results).toEqual([{ n: 0 }]);
  } finally { await mf.dispose(); }
}, 30000);
