import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { base64urlEncode } from '@mitomein/base64url';
import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { canonicalJson } from '../src/domain/request-content.js';
import { hypervChallengeTrial } from '../src/http/hyperv-challenge.js';
import { hypervRequestTrial } from '../src/http/hyperv-request.js';
import { HypervDirectStore, type DirectBasis } from '../src/store/hyperv-direct.js';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { applyD1Migrations, splitSql } from './support/migrations.js';
import { createSigner } from './support/signer.js';
import { uvRegistrations } from './support/uv-registration.js';
import { startWorkerd } from './support/workerd.js';

const now = 1_800_000_000, origin = 'https://broker.example';
const permissions = { contents: 'read' as const, metadata: 'read' as const };

it('records Console permit decisions atomically with their audit, and orders withdrawal against issuance', async () => {
  const guest = await createSigner();
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const fake = fakeGithub({ installationId: 17, body: { repository_ids: [31], permissions } }, now, 'synthetic-client', 29);
  let minted = 0, revoked = 0;
  let repository: object = { private: true, visibility: 'private' };
  let paused: (() => Promise<unknown>) | undefined, onMint: (() => Promise<unknown>) | undefined, onRead: (() => Promise<unknown>) | undefined;
  const runtime = await startWorkerd(new URL('./hyperv-direct-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'isolated-hyperv-permits' }, APP_PEM: { type: 'text', value: fake.pem } },
    outboundService: { type: 'fetcher', async handler(request) {
      const url = new URL(request.url);
      if (url.origin !== 'https://api.github.com') throw new Error('External access forbidden');
      if (url.pathname === '/__test/before-claim') {
        const action = paused!;
        paused = undefined;
        await action();
        return new MiniflareResponse(null, { status: 204 });
      }
      if (url.pathname === '/app/installations/17' && request.method === 'GET') {
        const action = onRead;
        onRead = undefined;
        await action?.();
        return MiniflareResponse.json({ id: 17, account: { id: 29, type: 'Organization' }, suspended_at: null,
          permissions: { ...permissions, members: 'read' } });
      }
      const body = request.method === 'POST' ? await request.text() : null;
      const init = { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: 'manual' as const };
      const issuing = body !== null && (JSON.parse(body) as { permissions: { members?: string } }).permissions.members !== 'read';
      const revoking = request.method === 'DELETE' && request.headers.get('authorization') === `Bearer ${fake.token}`;
      if (issuing) {
        minted++;
        const action = onMint;
        onMint = undefined;
        await action?.();
      } else if (revoking) revoked++;
      const response = issuing || revoking ? await fake.fetch(request.url, init)
        : githubOwnerResponse(request.url, init, { installationId: 17, organizationId: 29, repositoryIds: [31], userId: 7, repository });
      if (!response) throw new Error('Unexpected GitHub request');
      if (issuing) {
        const value = await response.json() as { repositories: object[] };
        return MiniflareResponse.json({ ...value, repositories: value.repositories.map(r => ({ ...r, ...repository })) }, { status: response.status });
      }
      return new MiniflareResponse(response.status === 204 ? null : await response.text(),
        { status: response.status, headers: Object.fromEntries(response.headers) });
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.batch(splitSql(await readFile(new URL('./support/hyperv-direct-schema.sql', import.meta.url), 'utf8')).map(sql => db.prepare(sql)));
    const token = (name: string) => name.padEnd(43, '_');
    const session = (id: string, expiresAt = now + 600) => db.prepare(`INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash)
      VALUES (?, 'owner', 'console', ?, ?)`).bind(id, expiresAt, createHash('sha256').update(token(id)).digest('hex'));
    const register = (id: string, workload = id, createdAt = now - 60) => db.prepare("INSERT INTO hyperv_guests VALUES (?, 'host', 'vm-1', '1000', ?, ?, ?, ?, NULL)")
      .bind(id, workload, JSON.stringify(guest.publicJwk), id === 'guest' ? guest.keyId : id.padEnd(43, '_'), createdAt);
    const bind = (id: string) => db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES (?, 17, 29, 'owner', 'fixture', 1)`).bind(id);
    const unbind = (id: string) => db.prepare("UPDATE github_installation_bindings SET unbound_by = 'owner', unbound_at = ? WHERE id = ?").bind(now, id);
    const unlink = () => db.prepare("INSERT INTO github_identity_unlinks (human_id, github_user_id, human_session_id, unlinked_at) VALUES ('owner', 7, 'console', ?)").bind(now);
    await db.batch([
      db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
      db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)")
        .bind(base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey))), now - 60),
      register('guest', 'workload'), register('retired'), register('spare'), register('future', 'future', now + 1),
      db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'retired'").bind(now),
      session('console'), session('second'), session('third'), session('fourth'), session('expired', now),
      db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'owner', 'cli', ?)").bind(now + 600),
      db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").bind(now), bind('binding'),
      db.prepare(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
        VALUES ('elsewhere', 18, 30, 'owner', 'fixture', 1)`),
    ]);
    const uv = await uvRegistrations(db, 'console').register(now - 60);
    const command = async (path: string, body: unknown) => (await runtime.dispatchFetch(`${origin}/test/${path}`,
      { method: 'POST', body: JSON.stringify(body) })).json();
    const state = async () => (await db.batch<Record<string, unknown>>(['hyperv_direct_permit_actions', 'hyperv_direct_permits', 'audit_events', 'hyperv_direct_issuance_confirmations']
      .map(name => db.prepare(`SELECT * FROM ${name}`)))).map(r => r.results);
    let serial = 0, bindingId = 'binding';
    const permitId = () => `permit-${++serial}`.padEnd(43, '_');
    const decision = (changes: object = {}) => ({ confirmation: 'explicit-direct-read-permit-v1', permitId: permitId(), host: 'host', guest: 'guest',
      organizationId: 29, installationId: 17, repositoryId: 31, bindingId, githubUserId: 7, validUntil: now + 600, maxTtl: 300, ...changes });
    type Options = { as?: string; headers?: Record<string, string>; method?: string; query?: string };
    const decide = async (kind: 'confirm' | 'withdraw', body: object, { as = 'console', headers = {}, method = 'POST', query = '' }: Options = {}) => {
      const response = await runtime.dispatchFetch(`${origin}/v1/console/hyperv/permits${kind === 'withdraw' ? '/withdrawals' : ''}${query}`, { method, body: JSON.stringify(body),
        headers: { Cookie: `__Host-mitomein-session=${token(as)}`, Origin: origin, 'Content-Type': 'application/json', ...headers } });
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      return { status: response.status, body: await response.json() };
    };
    const list = async ({ as = 'console', headers = {}, query = '' }: Options = {}) => {
      const response = await runtime.dispatchFetch(`${origin}/v1/console/hyperv/permits${query}`,
        { headers: { Cookie: `__Host-mitomein-session=${token(as)}`, ...headers } });
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      return { status: response.status, body: await response.json() };
    };
    const confirm = async (options?: Options, changes?: object) => {
      const target = decision(changes);
      expect(await decide('confirm', target, options)).toEqual({ status: 201, body: { id: target.permitId, validFrom: now, validUntil: target.validUntil } });
      return target.permitId;
    };
    /** A trial basis, which the product router cannot create. It is withdrawn there all the same. */
    const issuable = async (session = 'console') => {
      const id = permitId();
      expect(await command(`confirm?session=${session}`, id)).toBe(true);
      return id;
    };
    const withdrawal = (id: string) => ({ confirmation: 'explicit-direct-permit-withdrawal-v1', permitId: id });
    const withdraw = async (id: string, options?: Options) => expect(await decide('withdraw', withdrawal(id), options))
      .toEqual({ status: 200, body: { id, revoked: true, tokenRevocation: 'unconfirmed' } });
    const challengeFor = async (id: string) => await command('challenge',
      { target: { permitId: id, humanId: 'owner', host: 'host', guest: 'guest' }, at: now }) as { challenge: string } | null;
    const issue = async (challenge: string, scenario?: string) => {
      const url = origin + hypervRequestTrial.path;
      const body = canonicalJson({ purpose: hypervRequestTrial.purpose, host: 'host', guest: 'guest', challenge, operation: {
        context: { request: `request-${++serial}`, delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload', recipient: 'workload', useMode: 'direct' },
        permissions: ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` })),
        ttl: 20, redelegates: false, parentId: null, approvalId: null } });
      const request = await guest.sign(now, { method: 'POST', url, body, nonce: `nonce-${serial}` });
      const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
        createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', 'workload', guest.keyId, now, now + 300]));
      const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload));
      return (await (await runtime.dispatchFetch(url, { method: 'POST', body, redirect: 'manual', headers: { ...Object.fromEntries(request.headers),
        'x-trial-host-payload': base64urlEncode(payload), 'x-trial-host-signature': base64urlEncode(signature),
        'x-test-challenge': challenge, 'x-test-uv-registration': uv.id, ...(scenario ? { 'x-test-environment': scenario } : {}) } })).json() as { status: string }).status;
    };

    // Refusals at the boundary and in the commit leave no trace.
    const refusals = async (cases: [string, number, object, Options?][], kind: 'confirm' | 'withdraw' = 'confirm') => {
      const before = await state();
      for (const [name, status, body, options] of cases) expect((await decide(kind, body, options)).status, name).toBe(status);
      expect(await state()).toEqual(before);
    };
    const { maxTtl: _, ...incomplete } = decision();
    await refusals([
      ['no session', 401, decision(), { as: 'missing' }],
      ['expired session', 401, decision(), { as: 'expired' }],
      ['other origin', 403, decision(), { headers: { Origin: 'https://other.example' } }],
      ['form post', 403, decision(), { headers: { 'Content-Type': 'text/plain' } }],
      ['method', 405, decision(), { method: 'PUT' }],
      ['query', 400, decision(), { query: '?a=1' }],
      ['missing member', 400, incomplete],
      ['write scope', 400, decision({ permissions: { contents: 'write' } })],
      ['other confirmation', 400, decision({ confirmation: 'explicit-direct-permit-withdrawal-v1' })],
      ['already ended', 400, decision({ validUntil: now })],
      ['unlimited', 400, decision({ validUntil: null })],
      ['ttl above the approved Grant limit', 400, decision({ maxTtl: 1201 })],
      ['period above the approved Grant limit', 400, decision({ validUntil: now + 1201 })],
      ['no approved limit', 503, decision(), { headers: { 'x-test-unlimited': '1' } }],
      ['repository the installation does not show', 409, decision({ repositoryId: 32 })],
      ['removed guest', 409, decision({ guest: 'retired' })],
      ['guest registered later', 409, decision({ guest: 'future' })],
      ['other host', 409, decision({ host: 'other' })],
      ['other organization', 409, decision({ organizationId: 30 })],
      ['other installation', 409, decision({ installationId: 18 })],
      ['missing binding', 409, decision({ bindingId: 'missing' })],
      ['live binding of another organization', 409, decision({ bindingId: 'elsewhere' })],
      ['other GitHub user', 409, decision({ githubUserId: 8 })],
      ['clock went back', 503, decision(), { headers: { 'x-test-clock': `${now},${now - 1}` } }],
      ['slow request', 409, decision(), { headers: { 'x-test-clock': `${now},${now + 60}` } }],
      ['session ended meanwhile', 403, decision({ validUntil: now + 900 }), { headers: { 'x-test-clock': `${now + 599},${now + 600}` } }],
    ]);
    await db.prepare("INSERT INTO humans VALUES ('another', 'issuer', 'another')").run();
    await refusals([['second Human', 401, decision()]]);
    await db.prepare("DELETE FROM humans WHERE id = 'another'").run();

    // A basis withdrawn after authentication and before commit wins.
    const pause = { headers: { 'x-test-pause': '1' } };
    const refusedAfter = async (status: number, change: () => Promise<unknown>, options: Options = {}, changes: object = {}) => {
      const permits = (await state()).slice(0, 2);
      paused = change;
      expect((await decide('confirm', decision(changes), { ...options, ...pause })).status).toBe(status);
      expect(paused).toBeUndefined();
      expect((await state()).slice(0, 2)).toEqual(permits);
    };
    await refusedAfter(403, () => db.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'second'").bind(now).run(), { as: 'second' });
    await register('leaving').run();
    await refusedAfter(409, () => db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'leaving'").bind(now).run(), {}, { guest: 'leaving' });
    await refusedAfter(409, () => unlink().run());
    expect(await command('reconfirm', now)).toBe('linked');
    // The same organization bound again is not the binding that was confirmed.
    await refusedAfter(409, () => db.batch([unbind('binding'), bind('binding-2')]));
    bindingId = 'binding-2';

    // Neither decision survives a failure to audit it.
    const failAudit = () => db.prepare("CREATE TRIGGER test_fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END").run();
    const restoreAudit = () => db.prepare('DROP TRIGGER test_fault').run();
    await failAudit();
    await refusals([['confirm without audit', 503, decision()]]);
    await restoreAudit();
    const audited = await issuable();
    await failAudit();
    await refusals([['withdraw without audit', 503, withdrawal(audited)]], 'withdraw');
    await restoreAudit();
    expect(await challengeFor(audited)).not.toBeNull();
    await withdraw(audited);

    // Names come from GitHub for the exact ID, and reading them records nothing.
    const target = async (body: object, { as = 'console', headers = {} }: Options = {}) => {
      const response = await runtime.dispatchFetch(`${origin}/v1/console/hyperv/permits/targets`, { method: 'POST', body: JSON.stringify(body),
        headers: { Cookie: `__Host-mitomein-session=${token(as)}`, Origin: origin, 'Content-Type': 'application/json', ...headers } });
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      return { status: response.status, body: await response.json() };
    };
    const ids = { organizationId: 29, installationId: 17, repositoryId: 31 }, unread = await state();
    expect(await target(ids)).toEqual({ status: 200, body: { ...ids, organizationLogin: 'current-org', repositoryName: 'repo-31', private: true,
      bindingId: 'binding-2', githubUserId: 7 } });
    for (const [status, body, options] of [[409, { ...ids, repositoryId: 32 }], [409, { ...ids, organizationId: 30 }], [400, { ...ids, name: 'x' }],
      [401, ids, { as: 'missing' }], [403, ids, { headers: { Origin: 'https://other.example' } }]] as [number, object, Options?][]) {
      expect((await target(body, options)).status).toBe(status);
    }
    // A Session that ends while GitHub answers sees neither the names nor the IDs.
    onRead = () => db.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'fourth'").bind(now).run();
    const ended = [await target(ids, { as: 'fourth' }), await target(ids, { headers: { 'x-test-clock': `${now},${now + 600}` } })];
    expect(onRead).toBeUndefined();
    for (const { status, body } of ended) {
      expect(status).toBe(401);
      expect(JSON.stringify(body)).not.toMatch(/repo-31|current-org|binding-2/);
    }
    expect((await target(ids, { headers: { 'x-test-clock': `${now},${now - 1}` } })).status).toBe(503);
    // Another link than the one GitHub was checked with is refused before the commit.
    for (const changes of [{ bindingId: 'binding' }, { githubUserId: 8 }]) {
      const reached = async () => undefined;
      paused = reached;
      expect((await decide('confirm', decision(changes), pause)).status).toBe(409);
      expect(paused).toBe(reached);
      paused = undefined;
    }
    // The only new row is the audit of the Session this test itself revoked.
    const seen = await state(), added = seen[2]!.pop();
    expect(seen).toEqual(unread);
    expect(added).toMatchObject({ event: 'human_session_revoked', entity_id: 'fourth' });

    // One decision per permit, also in parallel, and a withdrawn ID never returns.
    const contested = decision();
    const statuses = async (send: () => Promise<{ status: number }>) => (await Promise.all(Array.from({ length: 4 }, send))).map(r => r.status).sort();
    expect(await statuses(() => decide('confirm', contested))).toEqual([201, 409, 409, 409]);
    expect(await statuses(() => decide('withdraw', withdrawal(contested.permitId)))).toEqual([200, 409, 409, 409]);
    await refusals([['revival', 409, contested]]);

    // Only one permit holds at a time, also in parallel. Withdrawal, which needs no
    // configured limit, frees its place.
    const parallel = Array.from({ length: 4 }, () => decision());
    const single = await Promise.all(parallel.map(body => decide('confirm', body)));
    expect(single.map(r => r.status).sort()).toEqual([201, 409, 409, 409]);
    await refusals([['second permit', 409, decision()]]);
    await withdraw(parallel[single.findIndex(r => r.status === 201)]!.permitId, { headers: { 'x-test-unlimited': '1' } });
    const kept = await confirm();
    expect((await list()).body).toMatchObject({ now, limits: { maxDurationSeconds: 1200, maxTtl: 1200, maxActive: 1 } });
    expect((await list({ headers: { 'x-test-unlimited': '1' } })).body).toMatchObject({ limits: null });
    await refusals([
      ['unknown permit', 409, withdrawal(permitId())],
      ['no session', 401, withdrawal(kept), { as: 'missing' }],
      ['other confirmation', 400, { ...withdrawal(kept), confirmation: 'explicit-direct-read-permit-v1' }],
      ['other origin', 403, withdrawal(kept), { headers: { Origin: 'https://other.example' } }],
    ], 'withdraw');

    // Records name the decision only: no credential, target or request content.
    const [actions, , events] = await state();
    expect(Object.keys(actions![0]!).sort()).toEqual(['confirmation_version', 'human_session_id', 'id', 'kind', 'occurred_at', 'permit_id']);
    const recorded = actions!.filter(a => a.permit_id === contested.permitId);
    expect(events!.filter(e => recorded.some(a => a.id === e.entity_id)).map(({ event, occurred_at }) => [event, occurred_at]))
      .toEqual([['hyperv_direct_permit_confirm', now], ['hyperv_direct_permit_withdraw', now]]);
    expect(JSON.stringify([actions, events])).not.toContain(token('console'));

    // No other path creates, withdraws or rewrites.
    const settled = await state();
    const act = (values: string, verb = 'INSERT') => `${verb} INTO hyperv_direct_permit_actions VALUES (${values})`;
    const version = "'explicit-direct-read-permit-v1'", withdrawn = "'explicit-direct-permit-withdrawal-v1'";
    for (const [sql, code] of [
      [act(`'x', '${kept}', 'cli', 'withdraw', ${now}, ${withdrawn}`), 'forbidden actor'],
      [act(`'x', '${contested.permitId}', 'console', 'withdraw', ${now}, ${withdrawn}`, 'INSERT OR REPLACE'), 'target conflict'],
      [act(`'x', '${kept}', 'console', 'confirm', ${now}, ${version}`, 'INSERT OR REPLACE'), 'target conflict'],
      ["UPDATE hyperv_direct_permit_actions SET human_session_id = 'third'", 'immutable'],
      ['DELETE FROM hyperv_direct_permit_actions', 'immutable'],
      [`UPDATE hyperv_direct_permits SET revoked_at = ${now} WHERE id = '${kept}'`, 'missing withdrawal'],
      [`UPDATE hyperv_direct_permits SET unlink_count = unlink_count + 1 WHERE id = '${kept}'`, 'immutable except withdrawal'],
      [`DELETE FROM hyperv_direct_permits WHERE id = '${kept}'`, 'cannot be deleted'],
      [`INSERT OR REPLACE INTO hyperv_direct_permits SELECT * FROM hyperv_direct_permits WHERE id = '${kept}'`, 'target conflict'],
      [`INSERT INTO hyperv_direct_permits SELECT 'copy', human_id, host_id, guest_id, organization_id, installation_id, repository_id,
        binding_id, github_user_id, unlink_count, valid_from, valid_until, max_ttl, authority_reference, NULL FROM hyperv_direct_permits WHERE id = '${kept}'`, 'missing confirmation'],
      // Refused at commit by the deferred key, which workerd reports as internal.
      [act(`'orphan', 'missing', 'console', 'confirm', ${now}, ${version}`), 'internal error'],
    ] as const) await expect(db.prepare(sql).run(), sql).rejects.toThrow(code);
    // The schema refuses another installation or link generation without relying on the store.
    for (const [installation, unlinks] of [[19, 1], [17, 0], [17, 2]]) {
      await expect(db.batch([db.prepare(act(`'direct', 'direct', 'console', 'confirm', ${now}, ${version}`)),
        db.prepare(`INSERT INTO hyperv_direct_permits VALUES ('direct', 'owner', 'host', 'guest', 29, ${installation}, 31, '${bindingId}', 7,
          ${unlinks}, ${now}, ${now + 1}, 1, 'direct', NULL)`)])).rejects.toThrow('target conflict');
    }
    expect(await state()).toEqual(settled);

    // A permit confirmed in the Console is a basis at no step, even if an earlier one
    // had let it through. The same rows and calls succeed for a trial basis.
    const fixture = await issuable();
    const store = new HypervDirectStore(db, { challenge: async () => ({ status: 'unavailable', reason: 'Not used here' }) });
    let basis: DirectBasis | undefined;
    const steps = async (id: string, allowed: boolean) => {
      expect(await challengeFor(id) !== null, 'challenge').toBe(allowed);
      const challenge = id.replace('permit', 'direct');
      await db.prepare(`INSERT INTO hyperv_direct_challenges SELECT ?, id, binding_id, github_user_id, unlink_count, ?, ?, ?, ?
        FROM hyperv_direct_permits WHERE id = ?`).bind(challenge, now, now + 60, challenge, now + 90, id).run();
      const found = await store.challenged(challenge, now);
      expect(found !== null, 'lookup').toBe(allowed);
      basis ??= found!.basis;
      expect(await store.claim(id.replace('permit', 'claims'), { ...basis, permit: { ...basis.permit, id } }, uv.id,
        { id: 'claim', digest: 'digest', challenge }, now + 20, now), 'claim').toBe(allowed);
      await db.prepare(`INSERT INTO hyperv_direct_issuances (id, permit_id, request_id, request_digest, challenge, binding_id,
        github_user_id, unlink_count, uv_registration_id, valid_until, claimed_at, state)
        SELECT replace(id, 'permit', 'result'), id, 'delivery', 'digest', 'delivery-' || id, binding_id, github_user_id, unlink_count, ?, ?, ?, 'claimed'
        FROM hyperv_direct_permits WHERE id = ?`).bind(uv.id, now + 20, now, id).run();
      // The last check before GitHub is asked reads the same basis; it is recorded
      // directly where it refuses, so that delivery is still tested on its own.
      expect(await store.request(id.replace('permit', 'result'), 'confirmed', now), 'request').toBe(allowed);
      if (!allowed) await db.prepare("UPDATE hyperv_direct_issuances SET probe_revocation = 'confirmed', checked_at = ? WHERE id = ?")
        .bind(now, id.replace('permit', 'result')).run();
      expect(await store.result(id.replace('permit', 'result'), 'issued', now + 3600, now)).toBe(true);
      expect(await store.deliver(id.replace('permit', 'result'), now), 'delivery').toBe(allowed);
    };
    await steps(fixture, true);
    await steps(kept, false);
    for (const [sql, code] of [
      ...['INSERT', 'INSERT OR REPLACE'].map(verb => [`${verb} INTO hyperv_direct_trial_permits VALUES ('${kept}')`, 'existing permit']),
      ...['UPDATE', 'UPDATE OR REPLACE'].map(verb => [`${verb} hyperv_direct_trial_permits SET permit_id = '${kept}' WHERE permit_id = '${fixture}'`, 'existing permit']),
      ["INSERT INTO hyperv_direct_trial_permits VALUES ('reserved')", 'internal error'],
    ] as [string, string][]) await expect(db.prepare(sql).run(), sql).rejects.toThrow(code);
    await withdraw(fixture);

    // Only the version that states issuance makes a permit issuable, and no confirmed
    // permit is promoted to it. The trial, still the only issuer, uses neither.
    const issuance = { confirmation: 'explicit-direct-iat-issuance-v2', maxIssuances: 1 };
    const issuables = async () => (await db.prepare('SELECT id FROM hyperv_direct_issuable').all<{ id: string }>()).results.map(r => r.id);
    const consent = (values: string, verb = 'INSERT', max: number | null = 1) => `${verb} INTO hyperv_direct_issuance_confirmations VALUES (${values}, ${max})`;
    const issuing = "'explicit-direct-iat-issuance-v2'";
    expect(await issuables()).toEqual([]);
    await refusals([['issuance while a read permit holds', 409, decision(issuance)]]);
    const verbs = ['INSERT', 'INSERT OR IGNORE', 'INSERT OR REPLACE'];
    for (const verb of verbs) {
      await expect(db.prepare(consent(`'promote', '${kept}', 'console', ${now}, ${issuing}`, verb)).run()).rejects.toThrow('target conflict');
    }
    await withdraw(kept);
    for (const visibility of [{ private: false, visibility: 'public' }, { private: true, visibility: 'internal' },
      { private: true }, { visibility: 'private' }, { private: false, visibility: 'private' }, {}]) {
      repository = visibility;
      expect((await target(ids)).body).toMatchObject({ private: false });
      await refusals([[`issuance for ${JSON.stringify(visibility)}`, 409, decision(issuance)]]);
    }
    repository = { private: true, visibility: 'private' };
    await refusals([
      ['unknown version', 400, decision({ ...issuance, confirmation: 'explicit-direct-iat-issuance-v3' })],
      ['issuance without its limit', 400, decision({ confirmation: issuance.confirmation })],
      ...[0, 2, '1', true, null].map((maxIssuances): [string, number, object] => [`issuance limit ${JSON.stringify(maxIssuances)}`, 400, decision({ ...issuance, maxIssuances })]),
      ['issuance limit on a read permit', 400, decision({ maxIssuances: 1 })],
      ['issuance beyond the approved limit', 400, decision({ ...issuance, validUntil: now + 1201 })],
      ['issuance of a removed guest', 409, decision({ ...issuance, guest: 'retired' })],
      ['issuance after the session ended', 403, decision({ ...issuance, validUntil: now + 900 }), { headers: { 'x-test-clock': `${now + 599},${now + 600}` } }],
    ]);
    await failAudit();
    await refusals([['issuance without audit', 503, decision(issuance)]]);
    await restoreAudit();
    // Two confirmations of one permit would not tell which one the Human gave.
    await expect(db.batch([db.prepare(consent(`'both', 'both', 'console', ${now}, ${issuing}`)),
      db.prepare(act(`'both', 'both', 'console', 'confirm', ${now}, ${version}`)),
      db.prepare(`INSERT INTO hyperv_direct_permits VALUES ('both', 'owner', 'host', 'guest', 29, 17, 31, '${bindingId}', 7,
        1, ${now}, ${now + 1}, 1, 'both', NULL)`)])).rejects.toThrow('missing confirmation');
    // The one place is shared by both versions, also in parallel.
    const mixed = [issuance, {}, issuance, {}].map(changes => decision(changes));
    const settledMixed = await Promise.all(mixed.map(body => decide('confirm', body)));
    expect(settledMixed.map(r => r.status).sort()).toEqual([201, 409, 409, 409]);
    await withdraw(mixed[settledMixed.findIndex(r => r.status === 201)]!.permitId);
    const consented = await confirm({}, issuance);
    expect(await issuables()).toEqual([consented]);
    expect(await db.prepare('SELECT max_issuances FROM hyperv_direct_issuable').first('max_issuances')).toBe(1);
    expect((await list()).body).toMatchObject({ permits: expect.arrayContaining([
      expect.objectContaining({ id: consented, state: 'active', ...issuance }),
      expect.objectContaining({ id: kept, confirmation: 'explicit-direct-read-permit-v1' })]) });
    // Consent to issue does not open the trial, which has its own mark.
    await steps(consented, false);
    await expect(db.prepare(`INSERT INTO hyperv_direct_trial_permits VALUES ('${consented}')`).run()).rejects.toThrow('existing permit');
    const confirmed = await db.prepare('SELECT * FROM hyperv_direct_issuance_confirmations WHERE permit_id = ?').bind(consented).first<{ id: string }>();
    expect(confirmed).toEqual({ id: expect.any(String), permit_id: consented, human_session_id: 'console', occurred_at: now, confirmation_version: issuance.confirmation, max_issuances: 1 });
    expect((await db.prepare('SELECT event FROM audit_events WHERE entity_id = ?').bind(confirmed!.id).all()).results)
      .toEqual([{ event: 'hyperv_direct_issuance_permit_confirm' }]);
    for (const [sql, code] of [
      ["UPDATE hyperv_direct_issuance_confirmations SET human_session_id = 'third'", 'immutable'],
      ['DELETE FROM hyperv_direct_issuance_confirmations', 'immutable'],
      [consent(`'x', 'x', 'cli', ${now}, ${issuing}`), 'forbidden actor'],
      [consent(`'x', 'x', 'console', ${now}, ${version}`), 'CHECK constraint failed'],
      ...[0, 2].map(max => [consent(`'x', 'x', 'console', ${now}, ${issuing}`, 'INSERT', max), 'CHECK constraint failed'] as const),
      [consent(`'x', 'x', 'console', ${now}, ${issuing}`, 'INSERT', null), 'NOT NULL constraint failed'],
      [`INSERT INTO hyperv_direct_issuance_confirmations (id, permit_id, human_session_id, occurred_at, confirmation_version)
        VALUES ('x', 'x', 'console', ${now}, ${issuing})`, 'NOT NULL constraint failed'],
      [consent(`'orphan', 'missing', 'console', ${now}, ${issuing}`), 'internal error'],
    ] as const) await expect(db.prepare(sql).run(), sql).rejects.toThrow(code);
    // A confirmation stands for the one permit, and so the one target, it was committed with.
    const agreed = await state();
    const permitRow = (id: string, authority: string, { repository = 31, ttl = 1, verb = 'INSERT' } = {}) => `${verb} INTO hyperv_direct_permits
      VALUES ('${id}', 'owner', 'host', 'guest', 29, 17, ${repository}, '${bindingId}', 7, 1, ${now}, ${now + 1}, ${ttl}, '${authority}', NULL)`;
    const together = (...sql: string[]) => db.batch(sql.map(s => db.prepare(s)));
    for (const verb of verbs) {
      for (const [name, sql, code] of [
        ['same permit, other target', [permitRow(consented, confirmed!.id, { repository: 32, verb })], 'target conflict'],
        ['other permit, used confirmation', [permitRow('other', confirmed!.id, { verb })], 'missing confirmation'],
        ['used confirmation rewritten for another permit', [consent(`'${confirmed!.id}', 'other', 'console', ${now}, ${issuing}`, verb),
          permitRow('other', confirmed!.id, { verb })], 'target conflict'],
        ['second confirmation of the permit', [consent(`'again', '${consented}', 'console', ${now}, ${issuing}`, verb)], 'target conflict'],
        ['confirmation of another permit', [consent(`'one', 'one', 'console', ${now}, ${issuing}`, verb), permitRow('other', 'one', { verb })], 'missing confirmation'],
        ['no permit follows', [consent(`'one', 'one', 'console', ${now}, ${issuing}`, verb)], 'internal error'],
        // OR IGNORE skips the refused permit without an error; the deferred key still refuses the commit.
        ['refused permit', [consent(`'one', 'one', 'console', ${now}, ${issuing}`), permitRow('one', 'one', { ttl: 0, verb })],
          verb === 'INSERT OR IGNORE' ? 'internal error' : 'CHECK constraint failed'],
        ['interrupted after both rows', [consent(`'one', 'one', 'console', ${now}, ${issuing}`, verb), permitRow('one', 'one', { verb }),
          'INSERT INTO audit_events VALUES (NULL, NULL, NULL, NULL)'], 'NOT NULL constraint failed'],
        ['permit after the refused confirmation', [permitRow('one', 'one', { verb })], 'missing confirmation'],
      ] as [string, string[], string][]) await expect(together(...sql), `${verb}: ${name}`).rejects.toThrow(code);
    }
    await expect(db.prepare(`UPDATE OR REPLACE hyperv_direct_permits SET repository_id = 32 WHERE id = '${consented}'`).run()).rejects.toThrow('immutable except withdrawal');
    await expect(db.prepare(`UPDATE OR IGNORE hyperv_direct_issuance_confirmations SET permit_id = '${kept}'`).run()).rejects.toThrow('immutable');
    expect(await state()).toEqual(agreed);
    expect(await issuables()).toEqual([consented]);
    await refusals([['second permit after issuance', 409, decision()], ['second issuance permit', 409, decision(issuance)]]);
    await withdraw(consented);
    expect(await issuables()).toEqual([]);

    // The Session only authenticates the decision. Its end does not withdraw the
    // permit, and neither it nor the permit replaces the guest or environment proof.
    const lasting = await issuable('third');
    const cookieOnly = await runtime.dispatchFetch(origin + hypervChallengeTrial.path, { method: 'POST',
      headers: { Cookie: `__Host-mitomein-session=${token('third')}`, Origin: origin, 'Content-Type': 'application/json' },
      body: canonicalJson({ purpose: hypervChallengeTrial.purpose, permitId: lasting, humanId: 'owner', host: 'host', guest: 'guest' }) });
    expect(await cookieOnly.json()).toBeNull();
    const reserved = (await challengeFor(lasting))!.challenge;
    for (const scenario of ['login-mismatch', 'uv-expired', 'stopped']) expect(await issue(reserved, scenario), scenario).toBe('rejected');
    expect(minted).toBe(0);
    await db.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'third'").bind(now).run();
    await refusals([['ended session', 401, withdrawal(lasting), { as: 'third' }]], 'withdraw');
    expect(await issue(reserved)).toBe('delivered');
    expect([minted, revoked]).toEqual([1, 0]);

    // After delivery, withdrawal stops new issuance only; it does not recall the IAT.
    const unused = (await challengeFor(lasting))!.challenge;
    await withdraw(lasting);
    expect(await issue(unused)).toBe('rejected');
    expect(await challengeFor(lasting)).toBeNull();
    expect([minted, revoked]).toEqual([1, 0]);
    // Before the claim, nothing is requested from GitHub.
    const early = await issuable(), earlyChallenge = (await challengeFor(early))!.challenge;
    paused = () => withdraw(early);
    expect(await issue(earlyChallenge, 'change-before-claim')).toBe('rejected');
    expect(paused).toBeUndefined();
    expect([minted, revoked]).toEqual([1, 0]);
    // Between claim and delivery, the IAT is withheld and its revocation requested.
    const during = await issuable(), duringChallenge = (await challengeFor(during))!.challenge;
    onMint = () => withdraw(during);
    expect(await issue(duringChallenge)).toBe('withheld');
    expect([minted, revoked]).toEqual([2, 1]);
    // A withdrawal that could not be audited did not happen: issuance continues.
    const failing = await issuable(), failingChallenge = (await challengeFor(failing))!.challenge;
    onMint = async () => {
      await failAudit();
      expect((await decide('withdraw', withdrawal(failing))).status).toBe(503);
      await restoreAudit();
    };
    expect(await issue(failingChallenge)).toBe('delivered');
    expect(onMint).toBeUndefined();

    // Each unlink or unbind ends the permits confirmed on it for good. Linking the
    // same user, even in the same second, or the same organization revives none.
    const states = async (...ids: string[]) => {
      const { permits } = (await list()).body as { permits: { id: string; state: string }[] };
      return ids.map(id => permits.find(p => p.id === id)?.state);
    };
    expect(await states(failing, lasting)).toEqual(['active', 'withdrawn']);
    expect(await command('relink', now)).toEqual([true, 'linked']);
    expect(await states(failing)).toEqual(['invalidated']);
    expect(await challengeFor(failing)).toBeNull();
    // An ended permit no longer occupies the one place.
    const lapsed = await confirm({}, { validUntil: now + 1 });
    expect((await list({ headers: { 'x-test-clock': String(now + 1) } })).body).toMatchObject({
      permits: expect.arrayContaining([expect.objectContaining({ id: lapsed, state: 'expired' })]) });
    const later = decision();
    expect((await decide('confirm', later, { headers: { 'x-test-clock': String(now + 1) } })).status).toBe(201);
    for (const id of [lapsed, later.permitId]) await withdraw(id, { headers: { 'x-test-clock': String(now + 1) } });
    const relinked = await issuable();
    expect(await states(failing, relinked)).toEqual(['invalidated', 'active']);
    expect(await challengeFor(relinked)).not.toBeNull();
    // Reconfirming the link without an unlink ends nothing.
    expect(await command('reconfirm', now)).toBe('linked');
    expect(await states(relinked)).toEqual(['active']);
    await db.batch([unbind('binding-2'), bind('binding-3')]);
    bindingId = 'binding-3';
    expect(await states(relinked)).toEqual(['invalidated']);
    expect(await challengeFor(relinked)).toBeNull();
    // An issuance permit ends with the link or registration it was confirmed on, too.
    const issuanceStates: string[] = [];
    for (const end of [() => command('relink', now),
      async () => { await db.batch([unbind('binding-3'), bind('binding-4')]); bindingId = 'binding-4'; },
      () => db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'spare'").bind(now).run()]) {
      const id = await confirm({}, { ...issuance, guest: 'spare' });
      expect(await issuables()).toEqual([id]);
      await end();
      expect(await issuables()).toEqual([]);
      issuanceStates.push(...await states(id) as string[]);
    }
    expect(issuanceStates).toEqual(['invalidated', 'invalidated', 'invalidated']);
    const final = await confirm();
    expect((await list()).body).toMatchObject({ permits: expect.arrayContaining([{ id: final, host: 'host', guest: 'guest',
      organizationId: 29, installationId: 17, repositoryId: 31, bindingId: 'binding-4', githubUserId: 7, validFrom: now,
      validUntil: now + 600, maxTtl: 300, revokedAt: null, confirmation: 'explicit-direct-read-permit-v1', maxIssuances: null, state: 'active' }]) });
    for (const [status, options] of [[401, { as: 'missing' }], [401, { as: 'cli' }], [400, { query: '?a=1' }]] as const) {
      expect((await list(options)).status).toBe(status);
    }
    await db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'guest'").bind(now).run();
    expect(await states(final)).toEqual(['invalidated']);

    // Withdrawal needs neither a live link or registration nor a clock past the start.
    await db.batch([unlink(), unbind('binding-4'),
      db.prepare("UPDATE hyperv_hosts SET revoked_at = ? WHERE id = 'host'").bind(now)]);
    for (const id of [relinked, final]) await withdraw(id);
    await withdraw(failing, { headers: { 'x-test-clock': String(now - 1) } });
    expect(await db.prepare("SELECT count(*) AS n FROM hyperv_direct_permits WHERE revoked_at IS NULL AND guest_id = 'guest'").first('n')).toBe(0);
  } finally { await runtime.dispose(); }
}, 60_000);
