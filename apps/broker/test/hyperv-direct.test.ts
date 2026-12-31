import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { canonicalJson } from '../src/domain/request-content.js';
import { prepareGithubDaDirectExchange } from '../src/github/da-scope.js';
import { hostEvidenceHeader, hypervGuestUses } from '../src/http/hyperv-guest.js';
import { hypervRequestTrial } from '../src/http/hyperv-request.js';
import { createSigner } from './support/signer.js';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { applyD1Migrations, splitSql } from './support/migrations.js';
import { uvRegistrations } from './support/uv-registration.js';
import { startWorkerd } from './support/workerd.js';
import type { EnvironmentTimeline } from './hyperv-direct-worker.js';

const now = 1_800_000_000;
const scope = { installationId: 17, organizationId: 29, repositoryIds: [31], permissions: { contents: 'read' as const, metadata: 'read' as const } };
const permissions = ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` }));

it('issues only explicitly permitted registered-VM read IATs with real workerd/D1, and serializes withdrawal and one-time issuance', async () => {
  const guest = await createSigner(), other = await createSigner();
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  let githubClock = now;
  const fake = fakeGithub({ installationId: 17, body: { repository_ids: [31], permissions: scope.permissions } }, () => githubClock, 'synthetic-client', 29);
  let minted = 0, revoked = 0, probes = 0, probeDeletion = 204;
  let mode: 'normal' | 'unknown' | 'scope' | 'owner' | 'expiry' = 'normal';
  // What GitHub reports about the repository to the owner probe and for the IAT.
  const reported = { private: true, visibility: 'private' };
  let probed: object = reported, granted: object = reported;
  let onMint: (() => Promise<void>) | undefined;
  let onResolved: (() => Promise<void>) | undefined;
  let beforeClaim: (() => Promise<void>) | undefined;
  const runtime = await startWorkerd(new URL('./hyperv-direct-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'isolated-hyperv-direct' }, APP_PEM: { type: 'text', value: fake.pem } },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin !== 'https://api.github.com') throw new Error('External access forbidden');
      const path = new URL(request.url).pathname;
      if (path === '/__test/before-claim') { const action = beforeClaim!; beforeClaim = undefined; await action(); return new MiniflareResponse(null, { status: 204 }); }
      const body = request.method === 'POST' ? await request.text() : null;
      const init = { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: 'manual' as const };
      if (path === '/app/installations/17' && request.method === 'GET') return MiniflareResponse.json({ id: 17,
        account: { id: 29, type: 'Organization' }, suspended_at: null, permissions: { contents: 'read', metadata: 'read', members: 'read' } });
      const parsed = body === null ? null : JSON.parse(body) as { permissions: { members?: string }; repository_ids: number[] };
      const isProbe = parsed?.permissions.members === 'read';
      const isProbeDelete = request.method === 'DELETE' && request.headers.get('authorization') !== `Bearer ${fake.token}`;
      if (isProbe || isProbeDelete || request.method === 'GET') {
        const response = githubOwnerResponse(request.url, init, { installationId: 17, organizationId: mode === 'owner' ? 30 : 29,
          repositoryIds: [31], userId: 7, repository: probed });
        if (!response) throw new Error('Unexpected owner probe');
        if (isProbe) probes++;
        if (isProbeDelete && probeDeletion !== 204) return new MiniflareResponse(null, { status: probeDeletion });
        if (path.includes('/memberships/') && onResolved) { const action = onResolved; onResolved = undefined; await action(); }
        return new MiniflareResponse(response.status === 204 ? null : await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      if (request.method === 'POST') {
        minted++;
        if (onMint) { const action = onMint; onMint = undefined; await action(); }
        if (mode === 'unknown') return new MiniflareResponse(null, { status: 503 });
      } else if (request.method === 'DELETE') revoked++;
      const response = await fake.fetch(request.url, init);
      if (request.method === 'POST') {
        const value = await response.json() as { repositories: { id: number }[]; expires_at: string };
        value.repositories = value.repositories.map(repository => ({ ...repository, ...granted }));
        if (mode === 'scope') value.repositories = [{ id: 32 }];
        if (mode === 'expiry') value.expires_at = new Date((now + 7200) * 1000).toISOString().replace('.000Z', 'Z');
        return MiniflareResponse.json(value, { status: 201 });
      }
      return new MiniflareResponse(response.status === 204 ? null : await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
    } },
  });
  let permit = 'permit-1', serial = 0;
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    const schema = await readFile(new URL('./support/hyperv-direct-schema.sql', import.meta.url), 'utf8');
    await db.batch(splitSql(schema).map(sql => db.prepare(sql)));
    await db.batch([
      db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
      db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)")
        .bind(base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey))), now - 60),
      db.prepare("INSERT INTO hyperv_guests VALUES ('guest', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
        .bind(JSON.stringify(guest.publicJwk), guest.keyId, now - 60),
      db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', ?)").bind(now + 600),
      db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").bind(now - 60),
      db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding', 17, 29, 'owner', 'fixture', 1)"),
    ]);
    const registrations = uvRegistrations(db, 'console');
    let uv = await registrations.register(now - 60);
    const command = async (path: string, body: unknown = permit) => (await runtime.dispatchFetch('https://broker.example/test/' + path,
      { method: 'POST', body: JSON.stringify(body) })).json();
    const target = (changes: object = {}) => ({ permitId: permit, humanId: 'owner', host: 'host', guest: 'guest', ...changes });
    const challengeFor = async (changes: object = {}, at = now) =>
      await command('challenge', { target: target(changes), at }) as { challenge: string; expiresAt: number } | null;
    const unissued = 'A'.repeat(43);
    const outstanding = (challenge: string) => db.prepare('SELECT count(*) AS n FROM hyperv_direct_challenges WHERE challenge = ?').bind(challenge).first('n');
    const confirm = async () => { permit = `permit-${++serial}`; expect(await command('confirm')).toBe(true); };
    const operation = () => ({ context: { request: `request-${++serial}`, delegator: { kind: 'human', id: 'owner' },
      delegatee: 'workload', recipient: 'workload', useMode: 'direct' }, permissions, ttl: 20, redelegates: false, parentId: null, approvalId: null });
    const signed = async (changes: object = {}, scenario?: string, signer = guest, attestedAt = now, issued?: string) => {
      const age = scenario === 'challenge-expiry-during-provider' ? 50 : scenario === 'challenge-expiry-before-claim' ? 30 : 0;
      const challenge = issued ?? (await challengeFor({}, now - age))!.challenge;
      serial++;
      const document = { purpose: hypervRequestTrial.purpose, host: 'host', guest: 'guest', challenge, operation: operation(), ...changes };
      const body = canonicalJson(document), url = 'https://broker.example' + hypervRequestTrial.path;
      const request = await signer.sign(now, { method: 'POST', url, body, nonce: `nonce-${serial}`,
        ...(scenario?.startsWith('signature-expiry') ? { expires: now + 30 } : {}) });
      const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
        createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', 'workload', guest.keyId, attestedAt, attestedAt + 300]));
      request.headers.set('x-trial-host-payload', base64urlEncode(payload));
      request.headers.set('x-trial-host-signature', base64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload))));
      request.headers.set('x-test-challenge', challenge);
      request.headers.set('x-test-uv-registration', uv.id);
      if (scenario) request.headers.set('x-test-environment', scenario);
      return request;
    };
    const send = async (request: Pick<Request, 'url' | 'headers' | 'arrayBuffer'>) => (await runtime.dispatchFetch(request.url, { method: 'POST',
      headers: Object.fromEntries(request.headers), body: await request.arrayBuffer(), redirect: 'manual' })).json() as Promise<{ status: string; token?: string; expiresAt?: number }>;
    // Registration and linked GitHub authority do not confer VM permission.
    expect(await challengeFor()).toBeNull();
    expect((await send(await signed({}, undefined, guest, now, unissued))).status).toBe('rejected');
    expect(minted).toBe(0);
    // A future authorization must be cancellable before its first usable second.
    expect(await command('confirm', 'scheduled')).toBe(true);
    expect(await challengeFor({ permitId: 'scheduled' })).toBeNull();
    expect(await command('withdraw', 'scheduled')).toBe(true);
    expect(await db.prepare("SELECT id FROM hyperv_direct_live WHERE id = 'scheduled'").first()).toBeNull();
    await confirm();
    const success = await send(await signed());
    expect(success).toMatchObject({ status: 'delivered', token: fake.token, expiresAt: now + 3600 });
    const first = await db.prepare('SELECT * FROM hyperv_direct_issuances').first<{ valid_until: number; authority_reference: string }>();
    expect(first?.valid_until).toBe(now + 20); // The IAT is intentionally not bounded by this authorization deadline.
    // The transport copy only selects a row; the signed copy must be the same one.
    const swapped = await signed(), swappedFrom = swapped.headers.get('x-test-challenge')!, swappedTo = (await challengeFor())!.challenge;
    swapped.headers.set('x-test-challenge', swappedTo);
    expect((await send(swapped.clone())).status).toBe('rejected');
    swapped.headers.set('x-test-challenge', swappedFrom);
    expect((await send(swapped)).status).toBe('delivered');
    expect((await send(await signed({}, undefined, guest, now, swappedTo))).status).toBe('delivered');
    // Issuance requires authenticated selection of the permit's exact registrations.
    expect(await command('challenge', { target: null, at: now })).toBeNull();
    for (const changes of [{ guest: 'guest-new' }, { host: 'other-host' }, { humanId: 'other' }, { permitId: 'missing' }]) {
      expect(await challengeFor(changes)).toBeNull();
    }
    expect((await challengeFor())!.expiresAt).toBe(now + 60);
    expect(await command('confirm', 'short')).toBe(true);
    expect((await challengeFor({ permitId: 'short' }))!.expiresAt).toBe(now + 5);
    // Expired and, after a clock rollback, not-yet-issued challenges both fail.
    // The clock never goes back for one permit, so each case has its own.
    const beforeClock = minted;
    for (const issuedAt of [now - 60, now + 1]) {
      await confirm();
      const c = (await challengeFor({}, issuedAt))!.challenge;
      expect((await send(await signed({}, undefined, guest, now, c))).status).toBe('rejected');
    }
    expect(minted).toBe(beforeClock);
    // Both statements preserve the lifetime. Neither may move the validity window.
    // The error code tells a schema guard from a statement that became invalid.
    await confirm();
    const fixed = (await challengeFor({}, now - 1))!.challenge, guarded = 'SQLITE_CONSTRAINT_TRIGGER';
    await expect(db.prepare(`UPDATE hyperv_direct_challenges SET issued_at = issued_at + 1,
      expires_at = expires_at + 1 WHERE challenge = ?`).bind(fixed).run()).rejects.toThrow(guarded);
    const copyFixedAs = (key: string, nonce: string) => db.prepare(`INSERT OR REPLACE INTO hyperv_direct_challenges
      (challenge, permit_id, binding_id, github_user_id, unlink_count, issued_at, expires_at, request_nonce, request_until)
      SELECT ?, permit_id, binding_id, github_user_id, unlink_count, issued_at + 1, expires_at + 1, ?, request_until
      FROM hyperv_direct_challenges WHERE challenge = ?`).bind(key, nonce, fixed).run();
    await copyFixedAs('B'.repeat(43), 'N'.repeat(43)); // Control: only an existing key or nonce is refused.
    expect(await outstanding('B'.repeat(43))).toBe(1);
    await expect(copyFixedAs(fixed, 'M'.repeat(43))).rejects.toThrow(guarded);
    await expect(copyFixedAs('C'.repeat(43), 'N'.repeat(43))).rejects.toThrow(guarded);
    // Issuing again removes expired rows without touching live ones.
    await confirm();
    const stale = (await challengeFor({}, now - 60))!.challenge, live = (await challengeFor())!.challenge;
    await challengeFor();
    expect([await outstanding(live), await outstanding(stale)]).toEqual([1, 0]);
    const duplicate = await signed();
    const beforeConcurrent = minted;
    const concurrent = await Promise.all(Array.from({ length: 8 }, () => send(duplicate.clone())));
    expect(concurrent.filter(r => r.status === 'delivered')).toHaveLength(1);
    expect(minted - beforeConcurrent).toBe(1);
    // Different signed operations cannot share one challenge either.
    const shared = (await challengeFor())!.challenge, beforeShared = minted;
    const rivals = await Promise.all(Array.from({ length: 4 }, () => signed({}, undefined, guest, now, shared)));
    expect((await Promise.all(rivals.map(r => send(r)))).filter(r => r.status === 'delivered')).toHaveLength(1);
    expect(minted - beforeShared).toBe(1);
    expect((await send(await signed({}, undefined, guest, now, shared))).status).toBe('rejected');
    const beforeInvalid = minted;
    for (const changes of [
      { guest: 'old-guest' }, { host: 'other-host' },
      { operation: { ...operation(), permissions: [{ resource: 'github:repository:32', operation: 'github:contents:read' }] } },
      { operation: { ...operation(), permissions: [...permissions, { resource: 'github:repository:31', operation: 'github:contents:write' }] } },
      { operation: { ...operation(), context: { ...operation().context, recipient: 'other' } } },
      { operation: { ...operation(), redelegates: true } },
    ]) expect((await send(await signed(changes))).status).toBe('rejected');
    expect((await send(await signed({}, undefined, other))).status).toBe('rejected');
    expect((await send(await signed({}, 'refresh-attestation', guest, now - 300))).status).toBe('rejected');
    for (const scenario of ['uv-expired', 'run-mismatch', 'login-mismatch', 'stopped', 'signature-expiry-before-claim', 'challenge-expiry-before-claim']) {
      await confirm();
      expect((await send(await signed({}, scenario))).status).toBe('rejected');
    }
    mode = 'owner';
    expect((await send(await signed())).status).toBe('cancelled');
    expect(minted).toBe(beforeInvalid);
    mode = 'normal';

    // The claim precedes this independently committed withdrawal. The request for
    // the guest's IAT must not rely on that claim.
    onResolved = async () => { expect(await command('withdraw')).toBe(true); };
    const beforePreClaim = minted, pending = await signed(), idle = await signed();
    expect((await send(pending)).status).toBe('cancelled');
    expect(minted).toBe(beforePreClaim);
    // Withdrawal also stops an unused challenge and any further one.
    expect((await send(idle)).status).toBe('rejected');
    expect(await challengeFor()).toBeNull();
    expect(minted).toBe(beforePreClaim);
    await confirm();
    onMint = async () => { expect(await command('withdraw')).toBe(true); };
    const beforeRevoke = revoked;
    expect((await send(await signed())).status).toBe('withheld');
    expect(revoked).toBe(beforeRevoke + 1);
    await confirm();
    // Provider-result ambiguity consumes the signed operation permanently.
    mode = 'unknown';
    const attempted = operation(), uncertain = await signed({ operation: attempted });
    expect((await send(uncertain.clone())).status).toBe('unknown');
    const afterUnknown = minted;
    mode = 'normal';
    expect((await send(uncertain)).status).toBe('rejected');
    const fresh = (await challengeFor())!.challenge;
    expect((await send(await signed({ operation: attempted }, undefined, guest, now, fresh))).status).toBe('rejected');
    expect(minted).toBe(afterUnknown);
    // Refusing a reused request ID does not consume the new challenge.
    expect((await send(await signed({}, undefined, guest, now, fresh))).status).toBe('delivered');
    for (const mismatch of ['scope', 'expiry'] as const) {
      mode = mismatch;
      const before = revoked;
      expect((await send(await signed())).status).toBe('withheld');
      expect(revoked).toBe(before + 1);
    }
    mode = 'normal';
    for (const scenario of ['stop-during-provider', 'expiry-during-provider', 'signature-expiry-during-provider', 'challenge-expiry-during-provider']) {
      await confirm();
      const before = revoked;
      expect((await send(await signed({ operation: { ...operation(), ttl: 120 } }, scenario))).status).toBe('withheld');
      expect(revoked).toBe(before + 1);
    }
    const observe = async (timeline: EnvironmentTimeline) => {
      await confirm();
      const request = await signed(), counts = [minted, revoked] as const;
      request.headers.set('x-test-timeline', JSON.stringify(timeline));
      const { status } = await send(request);
      const row = await db.prepare('SELECT valid_until, withheld_reason FROM hyperv_direct_issuances WHERE challenge = ?')
        .bind(request.headers.get('x-test-challenge')).first<{ valid_until: number; withheld_reason: string | null }>();
      return { status, minted: minted - counts[0], revoked: revoked - counts[1], until: row?.valid_until, reason: row?.withheld_reason };
    };
    const active = { login: 'active' } as const, locked = { login: 'locked' } as const;
    // Locking or unlocking alone neither withholds the IAT nor moves the deadline.
    for (const [from, to] of [[active, locked], [locked, active], [locked, locked]] as const) {
      expect(await observe({ before: { current: from }, after: { current: to } }), `${from.login} to ${to.login}`)
        .toEqual({ status: 'delivered', minted: 1, revoked: 0, until: now + 20, reason: null });
    }
    // A lock hides no other change, including one that would extend a deadline.
    const withheld = { status: 'withheld', minted: 1, revoked: 1, until: now + 20, reason: 'environment-changed' };
    const changes: NonNullable<EnvironmentTimeline['after']>[] = [
      { current: locked, uvRegistrationId: 'other-registration' },
      { current: null }, { current: { login: 'logged-out' } }, { uv: { observedAt: now } },
      ...[{ loginGeneration: 'login-2' }, { runGeneration: 'run-2' }, { guestRegistrationId: 'guest-new' }, { revoked: true },
        { hostRegistered: false }, { loginUntil: now + 601 }].map(current => ({ current: { ...locked, ...current } })),
    ];
    for (const after of changes) {
      expect(await observe({ before: { current: active }, after }), JSON.stringify(after)).toEqual(withheld);
    }
    expect(await observe({ before: { current: locked }, after: { current: { login: 'logged-out' } } })).toEqual(withheld);
    // The deadline fixed before the lock still ends delivery.
    const before = { current: { loginUntil: now + 10 } };
    expect(await observe({ before, after: { current: { ...before.current, ...locked }, at: now + 10 } }))
      .toEqual({ ...withheld, until: now + 10, reason: 'basis-changed' });
    for (const current of [null, { login: 'logged-out' } as const]) {
      expect(await observe({ before: { current }, after: { current: locked } })).toMatchObject({ status: 'rejected', minted: 0 });
    }
    let binding = 'binding', linkedAt = now - 60; // Leaves room for each later link to precede `now`.
    const account = () => db.prepare("SELECT * FROM github_accounts WHERE human_id = 'owner'").first();
    const rebind = async () => {
      const next = `binding-${++serial}`;
      await db.prepare("UPDATE github_installation_bindings SET unbound_by = 'owner', unbound_at = ? WHERE id = ?").bind(now, binding).run();
      await db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES (?, 17, 29, 'owner', 'new-confirmation', ?)").bind(next, now).run();
      binding = next;
    };
    // The product store unlinks through migration 0010 and links the same user.
    const relink = async (at = ++linkedAt) => { expect(await command('relink', at)).toEqual([true, 'linked']); };
    // Same user and second: the resulting account row is indistinguishable.
    const relinkSameSecond = async () => {
      const before = await account();
      await relink(linkedAt);
      expect(await account()).toEqual(before);
    };
    // Reconfirming the link without an unlink changes only its time. It does not
    // stop a challenge before the lookup, before the claim or before delivery.
    const reconfirm = async () => { expect(await command('reconfirm', ++linkedAt)).toBe('linked'); };
    for (const [scenario, arrange] of [
      [undefined, reconfirm],
      ['change-before-claim', async () => { beforeClaim = reconfirm; }],
      [undefined, async () => { onMint = reconfirm; }],
    ] as const) {
      const request = await signed({}, scenario);
      await arrange();
      expect((await send(request)).status).toBe('delivered');
      expect([beforeClaim, onMint]).toEqual([undefined, undefined]);
    }
    // The shared resolver compares the link time around its GitHub reads, so this
    // attempt fails without a retry, and it is used up.
    const interrupted = await signed(), beforeInterrupted = minted;
    onResolved = reconfirm;
    expect((await send(interrupted.clone())).status).toBe('cancelled');
    expect(onResolved).toBeUndefined();
    expect((await send(interrupted)).status).toBe('rejected');
    expect(minted).toBe(beforeInterrupted);
    // Neither a permit nor its challenge survives an unlink and relink of the same
    // target, both before the lookup and between the lookup and the claim.
    for (const change of [rebind, () => relink(), relinkSameSecond]) {
      const before = minted, early = await signed();
      await change();
      expect((await send(early)).status).toBe('rejected');
      expect(await challengeFor()).toBeNull();
      await confirm();
      const during = await signed({}, 'change-before-claim');
      beforeClaim = change;
      expect((await send(during)).status).toBe('rejected');
      expect(beforeClaim).toBeUndefined();
      expect(minted).toBe(before);
      await confirm();
      expect((await send(await signed())).status).toBe('delivered');
    }
    // Nor can a claimed issuance be delivered on the replacement: its IAT is
    // revoked early, and only a newly confirmed permit serves a new challenge.
    for (const change of [rebind, () => relink(), relinkSameSecond]) {
      const before = revoked, claimed = await signed(), challenge = claimed.headers.get('x-test-challenge')!;
      onMint = change;
      expect(await send(claimed)).toEqual({ status: 'withheld' });
      expect(onMint).toBeUndefined();
      expect(revoked).toBe(before + 1);
      expect(await db.prepare('SELECT state, delivered_at, withheld_reason, revocation FROM hyperv_direct_issuances WHERE challenge = ?').bind(challenge).first())
        .toEqual({ state: 'issued', delivered_at: null, withheld_reason: 'basis-changed', revocation: 'confirmed' });
      expect(await challengeFor()).toBeNull();
      await confirm();
      expect((await send(await signed())).status).toBe('delivered');
    }
    // The UV holds only while its own registration is current. The environment port
    // keeps repeating the old ID, so these refusals come from the two statements.
    const reregister = async () => {
      const old = uv;
      await registrations.remove(old.id, now);
      uv = await registrations.register(now);
      expect(uv.id).not.toBe(old.id);
    };
    // One Human per instance makes a foreign registration unreachable through the
    // stores. Only a substituted view shows that both statements compare the Human.
    const current = 'webauthn_current_registrations';
    const view = (await db.prepare('SELECT sql FROM sqlite_master WHERE name = ?').bind(current).first<string>('sql'))!;
    const replaceView = (sql: string) => db.batch([db.prepare(`DROP VIEW ${current}`), db.prepare(sql)]);
    const disown = async () => { await replaceView(`CREATE VIEW ${current} AS SELECT id, 'other' AS human_id FROM webauthn_registrations WHERE revoked_at IS NULL`); };
    const issuance = (request: Request) => db.prepare(`SELECT uv_registration_id, state, delivered_at, withheld_reason, revocation
      FROM hyperv_direct_issuances WHERE challenge = ?`).bind(request.headers.get('x-test-challenge')).first();
    for (const [change, restore] of [[reregister, async () => {}], [disown, () => replaceView(view)]] as const) {
      // Before the claim nothing is requested, and the signed request stays unused.
      const counts = [minted, revoked], early = await signed({}, 'change-before-claim');
      if (change === reregister) early.headers.set('x-test-timeline', JSON.stringify({ before: { current: locked } }));
      beforeClaim = change;
      expect((await send(early.clone())).status).toBe('rejected');
      expect(beforeClaim).toBeUndefined();
      expect(await issuance(early)).toBeNull();
      expect([minted, revoked]).toEqual(counts);
      await restore();
      early.headers.delete('x-test-environment');
      early.headers.set('x-test-uv-registration', uv.id);
      expect((await send(early)).status).toBe('delivered');
      // After it, parallel copies still cause one IAT, withheld and revoked once.
      const before = [minted, revoked], claimed = await signed(), claimedUv = uv.id;
      if (change === reregister) claimed.headers.set('x-test-timeline', JSON.stringify({ after: { current: locked } }));
      onMint = change;
      const results = await Promise.all(Array.from({ length: 8 }, () => send(claimed.clone())));
      expect(onMint).toBeUndefined();
      await restore();
      expect(results.map(result => result.status).sort()).toEqual([...Array(7).fill('rejected'), 'withheld']);
      expect(results.some(result => result.token)).toBe(false);
      expect(await issuance(claimed)).toEqual({ uv_registration_id: claimedUv, state: 'issued', delivered_at: null,
        withheld_reason: 'basis-changed', revocation: 'confirmed' });
      claimed.headers.set('x-test-uv-registration', uv.id);
      expect((await send(claimed)).status).toBe('rejected');
      expect([minted, revoked]).toEqual(before.map(count => count + 1));
      expect((await send(await signed())).status).toBe('delivered');
    }
    // Evidence that names no registration, or only its key, is not enough.
    const beforeUnnamed = minted, unnamed = await signed();
    for (const id of ['', uv.publicKey]) {
      unnamed.headers.set('x-test-uv-registration', id);
      expect((await send(unnamed.clone())).status).toBe('rejected');
    }
    // An empty ID stays refused by the issuer itself, even if the view offered one.
    await replaceView(`CREATE VIEW ${current} AS SELECT '' AS id, 'owner' AS human_id`);
    unnamed.headers.set('x-test-uv-registration', '');
    expect((await send(unnamed)).status).toBe('rejected');
    await replaceView(view);
    expect(minted).toBe(beforeUnnamed);
    // If the result cannot be saved, the IAT is still revoked once and the claimed
    // row keeps that outcome, even when the 'requested' write fails as well.
    const recorded = (challenge: string) => db.prepare('SELECT * FROM hyperv_direct_issuances WHERE challenge = ?')
      .bind(challenge).first<{ id: string; state: string; expires_at: number | null; revocation: string }>();
    const unsaved: string[] = [];
    for (const fault of ["NEW.state != OLD.state", "NEW.state != OLD.state OR NEW.revocation = 'requested'"]) {
      const before = revoked, request = await signed(), challenge = request.headers.get('x-test-challenge')!;
      onMint = async () => { await db.prepare(`CREATE TRIGGER test_fault BEFORE UPDATE ON hyperv_direct_issuances
        WHEN ${fault} BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END`).run(); };
      expect(await send(request)).toEqual({ status: 'unavailable' });
      await db.prepare('DROP TRIGGER test_fault').run();
      expect(revoked).toBe(before + 1);
      expect(await recorded(challenge)).toMatchObject({ state: 'claimed', expires_at: null, revocation: 'confirmed' });
      unsaved.push(challenge);
    }
    // The schema, not only the store's WHERE clauses, keeps recorded facts final.
    const ledger = async () => (await db.prepare('SELECT * FROM hyperv_direct_issuances ORDER BY id').all()).results;
    const refused = async (challenge: string, statements: string[]) => {
      const before = await ledger();
      for (const sql of statements) await expect(db.prepare(sql).bind(challenge).run(), sql).rejects.toThrow(guarded);
      expect(await ledger()).toEqual(before);
    };
    const conflicts = ['', 'OR REPLACE', 'OR IGNORE'];
    const refuse = (challenge: string, changes: string[], modes = conflicts) => refused(challenge, modes.flatMap(or =>
      changes.map(change => `UPDATE ${or} hyperv_direct_issuances SET ${change} WHERE challenge = ?`)));
    const update = (challenge: string, change: string) => db.prepare(`UPDATE hyperv_direct_issuances SET ${change}
      ${change.startsWith('revocation') ? `, revocation_updated_at = ${now}` : change.startsWith('withheld') ? `, withheld_at = ${now}` : ''}
      WHERE challenge = ?`).bind(challenge).run();
    const issue = `state = 'issued', result_at = ${now}, expires_at = ${now + 3600}`;
    const deliver = `state = 'delivered', delivered_at = ${now}`;
    const claimOnly = unsaved[0]!;
    await refuse(claimOnly, ["probe_revocation = 'failed'", 'probe_revocation = NULL, checked_at = NULL', 'checked_at = checked_at + 1',
      "state = 'cancelled'", "state = 'issued'", `state = 'issued', result_at = ${now}`, `state = 'issued', expires_at = ${now}`,
      `state = 'unknown', result_at = ${now}, expires_at = ${now}`, `result_at = ${now}`, deliver, "withheld_reason = 'x'"]);
    // A late result may still be recorded as evidence, but never delivered.
    await update(claimOnly, issue);
    await refuse(claimOnly, [deliver]);
    const delivered = await signed(), done = delivered.headers.get('x-test-challenge')!;
    expect((await send(delivered)).status).toBe('delivered');
    const columns = 'permit_id, request_digest, binding_id, github_user_id, unlink_count, uv_registration_id, valid_until, claimed_at';
    const insert = (or: string, keys: string, extra: string, values: string, tail = '') => `INSERT ${or} INTO hyperv_direct_issuances
      (id, request_id, challenge, ${columns}, ${extra}) SELECT ${keys}, ${columns}, ${values} FROM hyperv_direct_issuances WHERE challenge = ? ${tail}`;
    let rows = 0;
    const unchecked = async () => {
      const key = `row-${rows++}`.padEnd(43, '_');
      await db.prepare(insert('', `'${key}', '${key}', '${key}'`, 'state', "'claimed'")).bind(done).run();
      return key;
    };
    const check = `probe_revocation = 'confirmed', checked_at = ${now}`;
    const row = async (...changes: string[]) => {
      const key = await unchecked();
      for (const change of [check, ...changes]) await update(key, change);
      return key;
    };
    // No result of a guest IAT can precede the recorded check, and cancelling is final.
    const waiting = await unchecked(), results = [issue, ...['unknown', 'failed', 'cancelled'].map(state => `state = '${state}', result_at = ${now}`)];
    await refuse(waiting, [...results, `${issue}, ${check}`, ...['not_issued', 'failed', 'unknown'].map(probe => `probe_revocation = '${probe}', checked_at = ${now}`)]);
    await update(waiting, `state = 'cancelled', result_at = ${now}, ${check}`);
    await refuse(waiting, [issue, "state = 'claimed'", deliver, `revocation = 'requested', revocation_updated_at = ${now}`]);
    // Revocation means the issuer obtained an IAT. A late contradictory result
    // must not strand the row before the revocation outcome can be saved.
    const revoking = await row("revocation = 'requested'");
    const contradictory = ['cancelled', 'unknown', 'failed'].map(state => `state = '${state}', result_at = ${now}`);
    await refuse(revoking, contradictory);
    await update(revoking, "revocation = 'confirmed'");
    await refuse(revoking, contradictory);
    await refuse(await row(issue), ["state = 'delivered'"]);
    // Moving either unique key onto another row must not replace that row.
    const occupied = await row();
    await refuse(done, ['expires_at = expires_at - 1', 'expires_at = expires_at + 1', 'expires_at = NULL', 'result_at = result_at + 1',
      'valid_until = valid_until + 1', 'delivered_at = delivered_at + 1', 'delivered_at = NULL', "withheld_reason = 'x'",
      `uv_registration_id = '${uv.id}-other'`, `challenge = '${occupied}'`, `id = '${occupied}'`]);
    // OR REPLACE turns NULL into the column default only after BEFORE triggers ran,
    // so a guard that evaluates to NULL would let revocation fall back to it.
    const outcomes = ['confirmed', 'failed', 'unknown'];
    for (const base of [[], [issue], [issue, deliver]]) for (const current of ['not_requested', 'requested', ...outcomes]) {
      const target = await row(...base, ...(current === 'not_requested' ? [] : ["revocation = 'requested'"]),
        ...(outcomes.includes(current) ? [`revocation = '${current}'`] : []));
      const changes = ['revocation = NULL', 'state = NULL', 'state = NULL, revocation = NULL', `${issue}, revocation = NULL`,
        `${deliver}, revocation = NULL`, `state = 'unknown', result_at = ${now}, revocation = NULL`, "withheld_reason = 'x', revocation = NULL"];
      if (current !== 'not_requested') changes.push(deliver.concat(", revocation = 'not_requested'"), "revocation = 'not_requested'",
        ...(base.length === 1 ? [deliver] : []));
      if (outcomes.includes(current)) changes.push(...['requested', ...outcomes].filter(value => value !== current).map(value => `revocation = '${value}'`));
      await refuse(target, changes, ['OR REPLACE']);
    }
    const held = await row(issue, "withheld_reason = 'basis-changed'");
    await refuse(held, ["withheld_reason = 'x'", 'withheld_reason = NULL', deliver, `${deliver}, withheld_reason = NULL`]);
    // INSERT can neither replace a row nor start one that already has results.
    await refused(done, [
      ...conflicts.flatMap(or => ['id, request_id, challenge', "'fresh', request_id, 'fresh'", "'fresh', 'fresh', challenge"]
        .map(keys => insert(or, keys, 'state', "'claimed'"))),
      ...([['state', "'issued'"], ['state', 'NULL'], ['state, expires_at', "'claimed', 1"], ['state, result_at', "'claimed', 1"],
        ['state, delivered_at', "'claimed', 1"], ['state, probe_revocation, checked_at', "'claimed', 'confirmed', 1"], ['state, withheld_reason', "'claimed', 'x'"], ['state, revocation', "'claimed', 'confirmed'"],
        ['state, revocation', "'claimed', NULL"]] as const).map(([extra, values]) => insert('OR REPLACE', "'fresh', 'fresh', 'fresh'", extra, values)),
      insert('', 'id, request_id, challenge', 'state', "'claimed'", 'ON CONFLICT (id) DO UPDATE SET expires_at = 1'),
      'DELETE FROM hyperv_direct_issuances WHERE challenge = ?',
    ]);
    // The product path: the real router, authorizer and ledgers on permits that consent to
    // issuing. The host key is a test key, so this does not show what a real host signs.
    const login = base64urlEncode(crypto.getRandomValues(new Uint8Array(32))), later = now + 2;
    const post = async (use: { path: string; purpose: string }, document: object, at: number, headers?: (body: string) => Promise<Record<string, string>>) => {
      const body = canonicalJson({ purpose: use.purpose, ...document });
      const request = await guest.sign(at, { method: 'POST', url: 'https://broker.example' + use.path, body, nonce: `nonce-${++serial}` });
      for (const [name, value] of Object.entries({ 'x-test-clock': String(at), ...await headers?.(body) })) request.headers.set(name, value);
      return request;
    };
    const answer = async (request: Pick<Request, 'url' | 'headers' | 'arrayBuffer'>) => {
      const response = await runtime.dispatchFetch(request.url, { method: 'POST', headers: Object.fromEntries(request.headers), body: await request.arrayBuffer() });
      return { status: response.status, type: response.headers.get('Content-Type'), body: await response.json() as Record<string, unknown> };
    };
    const consent = async () => { const id = `consent-${++serial}`; expect(await command('consent', id)).toBe(true); return id; };
    const ask = async (permitId: string, at = later) => answer(await post(hypervGuestUses.challenge, target({ permitId }), at));
    const credential = async (permitId: string, { at = later, generation = login, observedAt = at, checkedAt = at, from = undefined }: {
      at?: number; generation?: string | null; observedAt?: number; checkedAt?: number; from?: string } = {}) => {
      const challenge = from ?? String((await ask(permitId, at)).body.challenge);
      expect(challenge).toMatch(/^[\w-]{43}$/);
      return post(hypervGuestUses.credential, { host: 'host', guest: 'guest', challenge, operation: operation() }, at, async body => {
        // Without a generation this is a well-formed v1 of the trial.
        const payload = new TextEncoder().encode(JSON.stringify([`mitomein-hyperv-host-evidence-${generation === null ? 'v1' : 'v2'}`, 'host',
          createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', ...(generation === null ? [] : [generation]),
          'workload', guest.keyId, observedAt, at + 60]));
        const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload));
        return { [hostEvidenceHeader]: `${base64urlEncode(payload)}.${base64urlEncode(signature)}`, 'x-test-checked-at': String(checkedAt) };
      });
    };
    const issued = async (permitId: string) => (await db.prepare(`SELECT state, probe_revocation AS probe, withheld_reason, revocation FROM hyperv_direct_issuances
      WHERE permit_id = ?`).bind(permitId).all()).results;
    const attempts = () => db.prepare('SELECT count(*) AS n FROM hyperv_uv_attempts').first<number>('n');
    const confirmationRequired = { status: 403, type: 'application/json', body: { issuance: 'confirmation-required' } };
    // Neither a trial permit nor, without its mark, a consent serves the other path.
    await confirm();
    expect((await ask(permit)).status).toBe(409);
    const consented = await consent();
    expect(await challengeFor({ permitId: consented })).toBeNull();

    // Refused before the claim: GitHub is asked nothing and the one attempt stays unused.
    const productMinted = minted, productProbes = probes;
    for (const [name, status, options] of [['trial evidence', 401, { generation: null }], ['non-canonical generation', 401, { generation: 'B'.repeat(43) }],
      ['host clock ahead', 409, { observedAt: now + 1 }]] as const) {
      expect((await answer(await credential(consented, { at: now, ...options }))).status, name).toBe(status);
    }
    expect(await attempts()).toBe(0);
    // Without UV the request ends in one wait for the Human. Its challenge can never
    // issue, neither for a copy nor for another signed request, even after the UV.
    const early = await credential(consented, { at: now }), spentChallenge = (JSON.parse(await early.clone().text()) as { challenge: string }).challenge;
    const sameChallenge = await credential(consented, { at: later, from: spentChallenge });
    const firsts = await Promise.all(Array.from({ length: 4 }, () => answer(early.clone())));
    expect(firsts.filter(r => r.status === 403)).toEqual([confirmationRequired]);
    expect(firsts.filter(r => r.status === 409)).toHaveLength(3);
    expect(await attempts()).toBe(1);
    const verifyUser = async () => expect(await command('verify-user', now + 1)).toEqual({ validUntil: now + 86400 });
    await verifyUser();
    for (const again of [early, sameChallenge]) expect((await answer(again)).status).toBe(409);
    // A challenge as old as the UV, by the second, cannot use it and starts no new wait.
    expect((await answer(await credential(consented, { at: now + 1 }))).status).toBe(409);
    expect(await attempts()).toBe(0);
    // The UV names one logon. Another one needs its own.
    const relogged = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    expect(await answer(await credential(consented, { generation: relogged }))).toEqual(confirmationRequired);
    expect([minted, probes, await issued(consented)]).toEqual([productMinted, productProbes, []]);
    githubClock = later;
    // Copies of one request, and another signed request, still cause one IAT.
    const sent = await credential(consented), second = await credential(consented);
    const copies = await Promise.all([...Array.from({ length: 4 }, () => sent.clone()), second.clone()].map(answer));
    expect(copies.map(copy => copy.status).sort()).toEqual([201, 409, 409, 409, 409]);
    const won = copies.find(copy => copy.status === 201)!.body;
    expect(won).toEqual({ issuanceId: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), token: fake.token, expiresAt: later + 3600,
      revocation: { target: 'github-installation-access-token' } });
    expect((await answer(await credential(consented))).status).toBe(409);
    const unrevoked = { withheld_reason: null, revocation: 'not_requested' };
    expect([minted - productMinted, probes - productProbes, await issued(consented)])
      .toEqual([1, 1, [{ state: 'delivered', probe: 'confirmed', ...unrevoked }]]);
    expect(await answer(await post(hypervGuestUses.revocation, { humanId: 'owner', host: 'host', guest: 'guest', issuanceId: won.issuanceId, result: 'confirmed' }, later)))
      .toMatchObject({ status: 200, body: { issuanceId: won.issuanceId, result: 'confirmed' } });

    // After the claim, a failed check or anything it outlived requests no IAT for the
    // guest. It uses the attempt, so resending cannot multiply the probe IATs either.
    const cancelled: [string, (id: string) => void, number?, string?][] = [
      ['public', () => { probed = { private: false, visibility: 'public' }; }],
      ['internal', () => { probed = { private: true, visibility: 'internal' }; }],
      ['unreported', () => { probed = {}; }],
      ['owner', () => { mode = 'owner'; }],
      ['withdrawn', id => { onResolved = async () => { expect(await command('withdraw', id)).toBe(true); }; }],
      ['expired', () => {}, later + 20],
      // The check itself succeeds here: only a confirmed revocation may go on.
      ['probe not revoked', () => { probeDeletion = 403; }, later, 'failed'],
      ['probe revocation unknown', () => { probeDeletion = 500; }, later, 'unknown'],
      ['UV registration removed', () => { onResolved = reregister; }],
    ];
    for (const [name, change, checkedAt = later, probe = 'confirmed'] of cancelled) {
      const id = await consent(), request = await credential(id, { checkedAt }), other = await credential(id), before = [minted, probes];
      change(id);
      expect((await answer(request.clone())).status, name).toBe(502);
      expect(onResolved, name).toBeUndefined();
      probed = reported; mode = 'normal'; probeDeletion = 204;
      for (const again of [request, other]) expect((await answer(again)).status, name).toBe(409);
      expect(await issued(id), name).toEqual([{ state: 'cancelled', probe, ...unrevoked }]);
      expect([minted, probes], name).toEqual([before[0], before[1]! + 1]);
      expect((await db.prepare(`SELECT a.event FROM audit_events a JOIN hyperv_direct_issuances i ON i.id = a.entity_id
        WHERE i.permit_id = ? ORDER BY a.id`).bind(id).all<{ event: string }>()).results.map(r => r.event.replace('hyperv_direct_', '')))
        .toEqual(['claimed', `probe_revocation_${probe}`, 'cancelled']);
    }
    // The UV ended with the registration that made it. The new one needs a new UV.
    expect(await answer(await credential(await consent(), { at: now }))).toEqual(confirmationRequired);
    await verifyUser();

    // Once GitHub was asked for the guest's IAT, no outcome hands out the IAT or allows another attempt.
    const heldBack = (withheld_reason: string) => ({ state: 'issued', probe: 'confirmed', withheld_reason, revocation: 'confirmed' });
    const spent: [string, (id: string) => void, object][] = [
      ['made public', () => { granted = { private: false, visibility: 'public' }; }, heldBack('scope-mismatch')],
      ['made internal', () => { granted = { private: true, visibility: 'internal' }; }, heldBack('scope-mismatch')],
      ['other repository', () => { mode = 'scope'; }, heldBack('scope-mismatch')],
      ['withdrawn', id => { onMint = async () => { expect(await command('withdraw', id)).toBe(true); }; }, heldBack('basis-changed')],
      ['no answer', () => { mode = 'unknown'; }, { state: 'unknown', probe: 'confirmed', ...unrevoked }],
      ['UV registration removed', () => { onMint = reregister; }, heldBack('environment-changed')],
    ];
    for (const [name, change, expected] of spent) {
      const id = await consent(), request = await credential(id), other = await credential(id), before = [minted, revoked] as const;
      change(id);
      const failed = await answer(request);
      expect(failed.status, name).toBe(502);
      expect(JSON.stringify(failed.body), name).not.toContain(fake.token);
      granted = reported; mode = 'normal';
      expect((await answer(other)).status, name).toBe(409);
      expect(await issued(id), name).toEqual([expected]);
      expect([minted - before[0], revoked - before[1]], name).toEqual([1, name === 'no answer' ? 0 : 1]);
    }
    githubClock = now;
    // Registration removal also wins against delivery after a confirmed claim.
    const beforeRemoval = await signed(), retarget = await signed({ guest: 'guest-new' });
    onMint = async () => { await db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'guest'").bind(now).run(); };
    expect((await send(await signed())).status).toBe('withheld');
    expect((await send(beforeRemoval)).status).toBe('rejected');
    expect(await challengeFor()).toBeNull();
    // Re-registering the same VM/key does not revive the old exact-ID permit.
    await db.prepare("INSERT INTO hyperv_guests VALUES ('guest-new', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
      .bind(JSON.stringify(guest.publicJwk), guest.keyId, now).run();
    expect((await send(retarget)).status).toBe('rejected');
    expect(await challengeFor({ guest: 'guest-new' })).toBeNull();
    // A separate explicit permission for the new registration can work, but
    // revoking its parent host during issuance still blocks delivery.
    permit = 'permit-reregistered';
    expect(await command('confirm')).toBe(true);
    const newGuestRequest = async () => signed({ guest: 'guest-new' }, undefined, guest, now, (await challengeFor({ guest: 'guest-new' }))!.challenge);
    const beforeHostRemoval = await newGuestRequest();
    expect((await send(await newGuestRequest())).status).toBe('delivered');
    onMint = async () => { await db.prepare("UPDATE hyperv_hosts SET revoked_at = ? WHERE id = 'host'").bind(now).run(); };
    expect((await send(await newGuestRequest())).status).toBe('withheld');
    const afterHostRemoval = minted;
    expect((await send(beforeHostRemoval)).status).toBe('rejected');
    expect(await challengeFor({ guest: 'guest-new' })).toBeNull();
    expect(minted).toBe(afterHostRemoval);
    expect(await db.prepare('SELECT count(*) AS n FROM workload_sessions').first('n')).toBe(0);
    expect(await db.prepare('SELECT count(*) AS n FROM delegation_policies').first('n')).toBe(0);
    const history = await db.prepare('SELECT * FROM hyperv_direct_issuances').all();
    expect(JSON.stringify(history)).not.toContain(fake.token);
    expect(history.results).toEqual(expect.arrayContaining([expect.objectContaining({ state: 'unknown' }),
      expect.objectContaining({ withheld_reason: 'basis-changed', revocation: 'confirmed' })]));
    const exchange = prepareGithubDaDirectExchange({ status: 'verified', value: scope }, { audience: 'broker', delegatee: 'workload',
      recipient: 'workload', useMode: 'direct', permissions, expiresAt: now + 20 });
    expect(exchange).toMatchObject({ status: 'unavailable', reason: 'github-fixed-hour-unenforceable' });
  } finally { await runtime.dispose(); }
}, 60_000);
