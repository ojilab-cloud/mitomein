import { readFile } from 'node:fs/promises';
import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { canonicalJson } from '../src/domain/request-content.js';
import { hypervChallengeTrial } from '../src/http/hyperv-challenge.js';
import { hypervRequestTrial } from '../src/http/hyperv-request.js';
import { createSigner, type SigningOptions } from './support/signer.js';
import { applyD1Migrations, splitSql } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

const now = 1_800_000_000, url = 'https://broker.example' + hypervChallengeTrial.path;

it('issues at most one challenge per guest signature, across claim, cleanup, clock rollback and withdrawal', async () => {
  const guest = await createSigner(), other = await createSigner();
  let paused: (() => Promise<unknown>) | undefined;
  const runtime = await startWorkerd(new URL('./hyperv-direct-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'isolated-hyperv-challenge' }, APP_PEM: { type: 'text', value: 'unused' } },
    outboundService: { type: 'fetcher', async handler(request) {
      if (request.url !== 'https://api.github.com/__test/before-claim' || !paused) throw new Error('External access forbidden');
      const action = paused;
      paused = undefined;
      await action();
      return new MiniflareResponse(null, { status: 204 });
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.batch(splitSql(await readFile(new URL('./support/hyperv-direct-schema.sql', import.meta.url), 'utf8')).map(sql => db.prepare(sql)));
    const register = (id: string, host = 'host') => db.prepare("INSERT INTO hyperv_guests VALUES (?, ?, 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
      .bind(id, host, JSON.stringify(guest.publicJwk), guest.keyId, now - 60);
    await db.batch([
      db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
      // This path never reads the host key; only its registration matters.
      db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)").bind('A'.repeat(87), now - 60),
      register('guest'),
      db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', ?)").bind(now + 600),
      db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").bind(now),
      db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding', 17, 29, 'owner', 'fixture', 1)"),
    ]);
    const command = async (path: string, body: unknown) => (await runtime.dispatchFetch('https://broker.example/test/' + path,
      { method: 'POST', body: JSON.stringify(body) })).json();
    let permitId = '', serial = 0;
    const confirm = async () => { permitId = `permit-${++serial}`; expect(await command('confirm', permitId)).toBe(true); };
    const signed = (changes: object = {}, options: SigningOptions & { at?: number } = {}, signer = guest) => signer.sign(options.at ?? now, {
      method: 'POST', url, nonce: `nonce-${++serial}`,
      body: canonicalJson({ purpose: hypervChallengeTrial.purpose, permitId, humanId: 'owner', host: 'host', guest: 'guest', ...changes }), ...options });
    const send = async (request: Request, test: Record<string, string> = {}, changes: { url?: string; method?: string; body?: string } = {}) =>
      await (await runtime.dispatchFetch(changes.url ?? request.url, { method: changes.method ?? request.method, redirect: 'manual',
        headers: { ...Object.fromEntries(request.headers), ...test }, body: changes.body ?? await request.clone().text() }))
        .json() as { challenge: string; expiresAt: number } | null;
    const at = (...clocks: number[]) => ({ 'x-test-clock': clocks.join() });
    const state = async () => (await db.batch(['challenges', 'challenge_nonces', 'challenge_clocks']
      .map(name => db.prepare(`SELECT * FROM hyperv_direct_${name}`)))).map(r => r.results);
    const nonces = () => db.prepare('SELECT count(*) AS n FROM hyperv_direct_challenge_nonces WHERE permit_id = ?').bind(permitId).first('n');

    // Refusals change nothing, so the untouched request still works afterwards.
    await confirm();
    const valid = await signed(), firstPermit = permitId;
    await confirm();
    const secondPermit = permitId;
    permitId = firstPermit;
    await db.prepare("INSERT INTO hyperv_guests VALUES ('neighbor', 'host', 'vm-1', '1000', 'another', ?, ?, ?, NULL)")
      .bind(JSON.stringify(other.publicJwk), other.keyId, now - 60).run();
    const empty = await state();
    const body = await valid.clone().text();
    for (const [name, request, changes] of [
      ['body', valid, { body: body.replace(firstPermit, secondPermit) }],
      ['another registered guest', await signed({ guest: 'neighbor' }, {}, other)],
      ['query', valid, { url: `${url}?a=1` }],
      ['method', valid, { method: 'PUT' }],
      ['other origin', await signed({}, { url: 'https://other.example' + hypervChallengeTrial.path }), { url }],
      ['other path', await signed({}, { url: 'https://broker.example' + hypervRequestTrial.path }), { url }],
      ['purpose', await signed({ purpose: hypervRequestTrial.purpose })],
      ['extra member', await signed({ extra: true })],
      ['duplicate member', await signed({}, { body: body.replace('{', '{"guest":"guest",') })],
      ['permit', await signed({ permitId: 'missing' })],
      ['human', await signed({ humanId: 'other' })],
      ['host', await signed({ host: 'other' })],
      ['guest', await signed({ guest: 'other' })],
      ['unregistered key', await signed({}, {}, other)],
      ['expired', await signed({}, { at: now - 60 })],
      ['future', await signed({}, { at: now + 1 })],
      ['too long', await signed({}, { expires: now + 61 })],
    ] as [string, Request, object?][]) expect(await send(request, {}, changes), name).toBeNull();
    // Expired, or the clock went back, while the signature was being verified.
    expect(await send(valid, at(now, now + 60))).toBeNull();
    expect(await send(valid, at(now, now - 1))).toBeNull();
    expect(await send(await signed({}, { at: now + 600 }), at(now + 600))).toBeNull();
    expect(await state()).toEqual(empty);

    // One signature, one challenge; other signatures in the same second all work.
    const parallel = await Promise.all(Array.from({ length: 8 }, () => send(valid)));
    expect(parallel.filter(Boolean)).toHaveLength(1);
    const agents = await Promise.all(Array.from({ length: 8 }, () => signed()));
    const issued = await Promise.all(agents.map(request => send(request)));
    expect(new Set(issued.map(result => result?.challenge)).size).toBe(8);
    expect(issued).not.toContain(null);

    // Losing the challenge row, as a claim does, does not free its signature.
    await db.prepare('DELETE FROM hyperv_direct_challenges').run();
    expect(await send(valid)).toBeNull();
    // With skew the signature outlives a challenge issued at its start.
    const skewed = { 'x-test-skew': '30' };
    await confirm();
    const early = await signed();
    expect((await send(early, { ...skewed, ...at(now) }))!.expiresAt).toBe(now + 60);
    expect(await send(await signed({}, { at: now + 61 }), { ...skewed, ...at(now + 61) })).not.toBeNull();
    expect(await db.prepare('SELECT count(*) AS n FROM hyperv_direct_challenges WHERE permit_id = ?').bind(permitId).first('n')).toBe(1);
    expect(await nonces()).toBe(2);
    expect(await send(early, { ...skewed, ...at(now + 89) })).toBeNull();
    // Removed only once unacceptable. A rolled-back clock then accepts nothing.
    expect(await send(await signed({}, { at: now + 90 }), { ...skewed, ...at(now + 90) })).not.toBeNull();
    expect(await nonces()).toBe(2);
    const beforeRollback = await state();
    for (const clock of [now, now + 89]) {
      expect(await send(early, { ...skewed, ...at(clock) })).toBeNull();
      expect(await send(await signed({}, { at: clock }), { ...skewed, ...at(clock) })).toBeNull();
    }
    expect((await state()).slice(1)).toEqual(beforeRollback.slice(1));
    // A later skew increase must not revive a signature after nonce cleanup.
    permitId = secondPermit;
    const initial = await signed();
    expect(await send(initial)).not.toBeNull();
    const later = await signed({}, { at: now + 61 });
    expect(await send(later, at(now + 61))).not.toBeNull();
    expect(await send(initial, { ...skewed, ...at(now + 61) })).toBeNull();
    expect(await send(await signed({}, { at: now + 90 }), at(now + 90))).not.toBeNull();
    expect(await send(initial, { 'x-test-skew': '31', ...at(now + 90) })).toBeNull();
    // Another permit has its own clock.
    await confirm();
    expect(await send(await signed())).not.toBeNull();
    for (const sql of ['UPDATE hyperv_direct_challenge_clocks SET accepted_at = accepted_at - 1', 'UPDATE OR REPLACE hyperv_direct_challenge_clocks SET accepted_at = NULL', 'DELETE FROM hyperv_direct_challenge_clocks',
      'UPDATE hyperv_direct_challenge_nonces SET accept_until = 0', 'DELETE FROM hyperv_direct_challenge_nonces',
      'INSERT OR REPLACE INTO hyperv_direct_challenge_clocks SELECT permit_id, 0 FROM hyperv_direct_challenge_clocks LIMIT 1',
      'INSERT OR REPLACE INTO hyperv_direct_challenge_nonces SELECT permit_id, nonce_hash, 0 FROM hyperv_direct_challenge_nonces LIMIT 1']) {
      await expect(db.prepare(sql).run(), sql).rejects.toThrow('SQLITE_CONSTRAINT_TRIGGER');
    }

    // After an unlink and relink neither an accepted signature nor one not yet
    // delivered is accepted: the permit it names ended with the old link.
    const accepted = await signed(), undelivered = await signed();
    expect(await send(accepted)).not.toBeNull();
    expect(await command('relink', now)).toEqual([true, 'linked']);
    expect(await send(accepted)).toBeNull();
    expect(await send(undelivered)).toBeNull();
    await confirm();
    expect(await send(await signed())).not.toBeNull();

    // Withdrawal committed after verification and before issuance wins.
    const refusedAfter = async (action: () => Promise<unknown>) => {
      const before = await state(), request = await signed();
      paused = action;
      expect(await send(request, { 'x-test-pause': '1' })).toBeNull();
      expect(paused).toBeUndefined();
      expect(await send(request)).toBeNull();
      expect(await state()).toEqual(before);
    };
    await refusedAfter(() => command('withdraw', permitId));
    await confirm();
    await refusedAfter(() => db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'guest'").bind(now).run());
    // The same key registered again does not inherit the old permission.
    await register('guest-new').run();
    expect(await send(await signed({ guest: 'guest-new' }))).toBeNull();
    permitId = 'permit-reregistered';
    expect(await command('confirm', permitId)).toBe(true);
    expect(await send(await signed({ guest: 'guest-new' }))).not.toBeNull();
    const before = await state(), late = await signed({ guest: 'guest-new' });
    paused = () => db.prepare("UPDATE hyperv_hosts SET revoked_at = ? WHERE id = 'host'").bind(now).run();
    expect(await send(late, { 'x-test-pause': '1' })).toBeNull();
    expect(paused).toBeUndefined();
    expect(await state()).toEqual(before);
  } finally { await runtime.dispose(); }
}, 60_000);
